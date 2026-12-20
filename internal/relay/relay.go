// Package relay exposes an upstream Streamable HTTP MCP server through
// pve-agent. Requests arrive on /relay/<name>/mcp, have already passed
// pve-agent's own authentication, are tunneled to the upstream through an SSH
// direct-tcpip channel to the SSH target's loopback interface, and are
// filtered by a tool allowlist.
//
// The upstream bearer token is only placed in the Authorization header sent
// over that tunnel. Client Authorization, cookies and unrelated headers are
// never forwarded.
package relay

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

const (
	defaultUpstreamPath = "/mcp"
	maxRequestBody      = 64 << 20
)

// DialFunc opens a TCP connection to destination (host:port) on the SSH
// target sshAddr (host or host:port) as sshUser. remote.Runner.Dial matches
// this signature.
type DialFunc func(ctx context.Context, sshAddr, sshUser, destination string) (net.Conn, error)

// Options configures one relay handler.
type Options struct {
	Name            string
	SSHAddress      string
	SSHUser         string
	UpstreamAddress string // loopback host:port
	UpstreamPath    string // defaults to /mcp
	UpstreamToken   string
	// Allowlist holds exact tool names and trailing-* prefixes. An empty
	// allowlist refuses every tool; "*" explicitly allows all tools.
	Allowlist []string
	Dial      DialFunc
	Log       *slog.Logger
}

type Handler struct {
	name            string
	sshAddress      string
	sshUser         string
	upstreamAddress string
	upstreamPath    string
	upstreamToken   string
	allowlist       []string
	dial            DialFunc
	log             *slog.Logger
}

// New validates options and builds a relay handler.
func New(o Options) (*Handler, error) {
	if o.Name == "" {
		return nil, errors.New("relay: name is required")
	}
	if o.SSHAddress == "" {
		return nil, errors.New("relay: ssh address is required")
	}
	if err := validateLoopbackAddress(o.UpstreamAddress); err != nil {
		return nil, fmt.Errorf("relay: upstream address: %w", err)
	}
	if o.UpstreamPath == "" {
		o.UpstreamPath = defaultUpstreamPath
	}
	if err := validatePath(o.UpstreamPath); err != nil {
		return nil, fmt.Errorf("relay: upstream path: %w", err)
	}
	if o.UpstreamToken == "" {
		return nil, errors.New("relay: upstream token is required")
	}
	if strings.ContainsAny(o.UpstreamToken, "\r\n") {
		return nil, errors.New("relay: upstream token contains a line break")
	}
	if o.Dial == nil {
		return nil, errors.New("relay: dial function is required")
	}
	allowlist, err := compileAllowlist(o.Allowlist)
	if err != nil {
		return nil, fmt.Errorf("relay: tool_allowlist: %w", err)
	}
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	return &Handler{
		name:            o.Name,
		sshAddress:      o.SSHAddress,
		sshUser:         o.SSHUser,
		upstreamAddress: o.UpstreamAddress,
		upstreamPath:    o.UpstreamPath,
		upstreamToken:   o.UpstreamToken,
		allowlist:       allowlist,
		dial:            o.Dial,
		log:             o.Log,
	}, nil
}

func compileAllowlist(patterns []string) ([]string, error) {
	out := make([]string, 0, len(patterns))
	for _, p := range patterns {
		if p == "" {
			return nil, errors.New("patterns must not be empty")
		}
		if strings.Count(p, "*") > 1 || (strings.Contains(p, "*") && !strings.HasSuffix(p, "*")) {
			return nil, fmt.Errorf("pattern %q: only a trailing * wildcard is supported", p)
		}
		out = append(out, p)
	}
	return out, nil
}

func (h *Handler) allowedTool(name string) bool {
	for _, pattern := range h.allowlist {
		if strings.HasSuffix(pattern, "*") {
			if strings.HasPrefix(name, strings.TrimSuffix(pattern, "*")) {
				return true
			}
		} else if name == pattern {
			return true
		}
	}
	return false
}

func validateLoopbackAddress(addr string) error {
	if addr == "" {
		return errors.New("is required")
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("must be host:port, got %q", addr)
	}
	host = strings.Trim(host, "[]")
	if !strings.EqualFold(host, "localhost") {
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			return fmt.Errorf("must point at the SSH target's loopback (127.0.0.1, ::1 or localhost), got %q", addr)
		}
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return fmt.Errorf("invalid port in %q", addr)
	}
	return nil
}

func validatePath(p string) error {
	u, err := url.ParseRequestURI(p)
	if err != nil || u.Scheme != "" || u.Host != "" || u.RawQuery != "" || u.Fragment != "" || !strings.HasPrefix(p, "/") {
		return fmt.Errorf("must be a path like /mcp, got %q", p)
	}
	return nil
}

var forwardedRequestHeaders = []string{
	"Accept",
	"Content-Type",
	"Mcp-Session-Id",
	"Mcp-Protocol-Version",
	"Last-Event-Id",
}

var hopByHopHeaders = map[string]bool{
	"Connection":          true,
	"Keep-Alive":          true,
	"Proxy-Authenticate":  true,
	"Proxy-Authorization": true,
	"Proxy-Connection":    true,
	"Te":                  true,
	"Trailer":             true,
	"Transfer-Encoding":   true,
	"Upgrade":             true,
}

// ServeHTTP relays one Streamable HTTP MCP request to the upstream.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost, http.MethodGet, http.MethodDelete:
	default:
		w.Header().Set("Allow", "GET, POST, DELETE")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	body, err := readRequestBody(w, r)
	if err != nil {
		if errors.Is(err, errBodyTooLarge) {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		if r.Context().Err() == nil {
			http.Error(w, "invalid request body", http.StatusBadRequest)
		}
		return
	}

	var summary *requestSummary
	if r.Method == http.MethodPost {
		summary, err = inspectRequest(body, h.allowedTool)
		if err != nil {
			http.Error(w, "invalid JSON-RPC request", http.StatusBadRequest)
			return
		}
		if len(summary.denied) > 0 {
			denied := summary.denied[0]
			attrs := []any{"relay", h.name}
			if denied.tool != "" {
				attrs = append(attrs, "tool", denied.tool)
			}
			h.log.Warn("relay tool call refused", attrs...)
			writeDenied(w, summary)
			return
		}
	}

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	transport := &http.Transport{
		Proxy:              nil,
		DisableCompression: true,
		DisableKeepAlives:  true,
		DialContext: func(dctx context.Context, network, _ string) (net.Conn, error) {
			if network != "tcp" && network != "tcp4" && network != "tcp6" {
				return nil, fmt.Errorf("unsupported network %q", network)
			}
			conn, err := h.dial(dctx, h.sshAddress, h.sshUser, h.upstreamAddress)
			if err != nil {
				if conn != nil {
					_ = conn.Close()
				}
				return nil, err
			}
			return conn, nil
		},
	}
	defer transport.CloseIdleConnections()

	target := &url.URL{
		Scheme:   "http",
		Host:     h.upstreamAddress,
		Path:     h.upstreamPath,
		RawQuery: r.URL.RawQuery,
	}
	var bodyReader io.Reader
	if len(body) > 0 {
		bodyReader = bytes.NewReader(body)
	}
	upReq, err := http.NewRequestWithContext(ctx, r.Method, target.String(), bodyReader)
	if err != nil {
		h.logError("relay upstream request build failed", err)
		http.Error(w, "relay upstream unavailable", http.StatusBadGateway)
		return
	}
	for _, key := range forwardedRequestHeaders {
		for _, v := range r.Header.Values(key) {
			upReq.Header.Add(key, v)
		}
	}
	upReq.Header.Set("Authorization", "Bearer "+h.upstreamToken)

	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(upReq)
	if err != nil {
		if r.Context().Err() != nil {
			return
		}
		h.logError("relay upstream request failed", err)
		http.Error(w, "relay upstream unavailable", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	isSSE := isEventStream(resp.Header)
	filtering := summary != nil && summary.filterToolsList

	if filtering && !isSSE {
		data, err := io.ReadAll(resp.Body)
		if err != nil {
			if r.Context().Err() == nil {
				h.logError("relay upstream response read failed", err)
				http.Error(w, "relay upstream read failed", http.StatusBadGateway)
			}
			return
		}
		data, _ = filterToolsListJSON(data, summary.toolsListIDs, h.allowedTool)
		copyResponseHeaders(w.Header(), resp.Header)
		w.WriteHeader(resp.StatusCode)
		if len(data) > 0 {
			if _, err := w.Write(data); err != nil && r.Context().Err() == nil {
				h.logError("relay response write failed", err)
			}
		}
		return
	}

	copyResponseHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	flusher, _ := w.(http.Flusher)
	if isSSE && flusher != nil {
		flusher.Flush()
	}

	if filtering {
		transform := func(data []byte) []byte {
			out, changed := filterToolsListJSON(data, summary.toolsListIDs, h.allowedTool)
			if !changed {
				return data
			}
			return out
		}
		if err := streamSSE(w, resp.Body, transform); err != nil && r.Context().Err() == nil {
			h.logError("relay SSE stream failed", err)
		}
		return
	}
	if err := streamCopy(w, resp.Body, isSSE); err != nil && r.Context().Err() == nil {
		h.logError("relay response stream failed", err)
	}
}

func (h *Handler) logError(msg string, err error) {
	text := err.Error()
	if h.upstreamToken != "" {
		text = strings.ReplaceAll(text, h.upstreamToken, "[redacted]")
	}
	h.log.Warn(msg, "relay", h.name, "error", text)
}

var errBodyTooLarge = errors.New("request body too large")

func readRequestBody(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	if r.Body == nil {
		return nil, nil
	}
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequestBody))
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return nil, errBodyTooLarge
		}
		return nil, err
	}
	return b, nil
}

func copyResponseHeaders(dst, src http.Header) {
	connectionTokens := map[string]bool{}
	for _, v := range src.Values("Connection") {
		for _, token := range strings.Split(v, ",") {
			if token = strings.TrimSpace(token); token != "" {
				connectionTokens[http.CanonicalHeaderKey(token)] = true
			}
		}
	}
	for k, vv := range src {
		ck := http.CanonicalHeaderKey(k)
		if hopByHopHeaders[ck] || connectionTokens[ck] || ck == "Content-Length" || ck == "Set-Cookie" {
			continue
		}
		for _, v := range vv {
			dst.Add(k, v)
		}
	}
}

func isEventStream(h http.Header) bool {
	ct := h.Get("Content-Type")
	mt, _, err := mime.ParseMediaType(ct)
	if err == nil {
		return strings.EqualFold(mt, "text/event-stream")
	}
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(ct)), "text/event-stream")
}

func streamCopy(w http.ResponseWriter, r io.Reader, flush bool) error {
	flusher, _ := w.(http.Flusher)
	buf := make([]byte, 32*1024)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return werr
			}
			if flush && flusher != nil {
				flusher.Flush()
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

type sseLine struct {
	raw   string
	data  bool
	value string
}

// streamSSE forwards Server-Sent Events event by event, applying transform to
// each event's data payload and flushing every event as it completes.
func streamSSE(w http.ResponseWriter, r io.Reader, transform func([]byte) []byte) error {
	flusher, _ := w.(http.Flusher)
	br := bufio.NewReader(r)
	var lines []sseLine

	flushEvent := func() error {
		if len(lines) == 0 {
			return nil
		}
		dataValues := make([]string, 0, len(lines))
		for _, l := range lines {
			if l.data {
				dataValues = append(dataValues, l.value)
			}
		}
		if len(dataValues) > 0 {
			joined := strings.Join(dataValues, "\n")
			filtered := transform([]byte(joined))
			if !bytes.Equal(filtered, []byte(joined)) {
				first := -1
				for i, l := range lines {
					if l.data {
						first = i
						break
					}
				}
				for i, l := range lines {
					if !l.data {
						if _, err := io.WriteString(w, l.raw); err != nil {
							return err
						}
						continue
					}
					if i == first {
						if _, err := io.WriteString(w, "data: "+string(filtered)+lineEnding(l.raw)); err != nil {
							return err
						}
					}
				}
				if flusher != nil {
					flusher.Flush()
				}
				lines = lines[:0]
				return nil
			}
		}
		for _, l := range lines {
			if _, err := io.WriteString(w, l.raw); err != nil {
				return err
			}
		}
		if flusher != nil {
			flusher.Flush()
		}
		lines = lines[:0]
		return nil
	}

	for {
		line, err := br.ReadString('\n')
		if len(line) > 0 {
			isData, value := parseSSELine(line)
			lines = append(lines, sseLine{raw: line, data: isData, value: value})
			if isBlankSSELine(line) {
				if werr := flushEvent(); werr != nil {
					return werr
				}
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				if len(lines) > 0 {
					return flushEvent()
				}
				return nil
			}
			return err
		}
	}
}

func parseSSELine(line string) (bool, string) {
	s := strings.TrimSuffix(line, "\n")
	s = strings.TrimSuffix(s, "\r")
	if strings.HasPrefix(s, "data:") {
		v := s[len("data:"):]
		if strings.HasPrefix(v, " ") {
			v = v[1:]
		}
		return true, v
	}
	if s == "data" {
		return true, ""
	}
	return false, ""
}

func isBlankSSELine(line string) bool {
	s := strings.TrimSuffix(line, "\n")
	s = strings.TrimSuffix(s, "\r")
	return s == ""
}

func lineEnding(raw string) string {
	if strings.HasSuffix(raw, "\r\n") {
		return "\r\n"
	}
	if strings.HasSuffix(raw, "\n") {
		return "\n"
	}
	return ""
}
