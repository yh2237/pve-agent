package relay

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const testUpstreamToken = "upstream-secret-token-0123456789"

func directDial(ctx context.Context, _, _, destination string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "tcp", destination)
}

func newTestRelay(t *testing.T, upstream http.Handler, allowlist []string) *httptest.Server {
	t.Helper()
	up := httptest.NewServer(upstream)
	t.Cleanup(up.Close)
	u, err := url.Parse(up.URL)
	if err != nil {
		t.Fatal(err)
	}
	h, err := New(Options{
		Name:            "test",
		SSHAddress:      "127.0.0.1:22",
		SSHUser:         "agent",
		UpstreamAddress: u.Host,
		UpstreamPath:    "/mcp",
		UpstreamToken:   testUpstreamToken,
		Allowlist:       allowlist,
		Dial:            directDial,
		Log:             slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)
	return ts
}

func doRelayRequest(t *testing.T, method, target, body string, headers map[string]string) *http.Response {
	t.Helper()
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, target, r)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

func TestRelayReplacesAuthForwardsSelectedHeadersAndPreservesSession(t *testing.T) {
	type seenRequest struct {
		method  string
		path    string
		query   string
		body    string
		headers http.Header
	}
	var seen seenRequest
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		seen = seenRequest{
			method: r.Method, path: r.URL.Path, query: r.URL.RawQuery, body: string(b),
			headers: r.Header.Clone(),
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Mcp-Session-Id", "session-from-upstream")
		w.Header().Set("MCP-Protocol-Version", r.Header.Get("MCP-Protocol-Version"))
		w.Header().Set("Set-Cookie", "upstream=1")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`))
	})
	ts := newTestRelay(t, upstream, []string{"*"})
	body := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`
	resp := doRelayRequest(t, http.MethodPost, ts.URL+"/mcp?x=1", body, map[string]string{
		"Authorization":        "Bearer client-token-must-not-forward",
		"Cookie":               "client=secret",
		"X-Unrelated":          "drop-me",
		"Accept":               "application/json, text/event-stream",
		"Content-Type":         "application/json",
		"Mcp-Session-Id":       "session-from-client",
		"MCP-Protocol-Version": "2025-06-18",
		"Last-Event-Id":        "event-7",
	})
	gotBody, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("status = %d, want 201; body=%s", resp.StatusCode, gotBody)
	}
	if resp.Header.Get("Mcp-Session-Id") != "session-from-upstream" || resp.Header.Get("MCP-Protocol-Version") != "2025-06-18" {
		t.Fatalf("response headers: %v", resp.Header)
	}
	if resp.Header.Get("Set-Cookie") != "" {
		t.Fatalf("upstream Set-Cookie forwarded: %v", resp.Header.Values("Set-Cookie"))
	}
	if seen.method != http.MethodPost || seen.path != "/mcp" || seen.query != "x=1" || seen.body != body {
		t.Fatalf("upstream saw method=%s path=%s query=%s body=%q", seen.method, seen.path, seen.query, seen.body)
	}
	if got := seen.headers.Get("Authorization"); got != "Bearer "+testUpstreamToken {
		t.Fatalf("upstream Authorization = %q", got)
	}
	if strings.Contains(seen.headers.Get("Authorization"), "client-token") {
		t.Fatal("client token leaked to upstream")
	}
	for _, key := range []string{"Cookie", "X-Unrelated"} {
		if got := seen.headers.Get(key); got != "" {
			t.Fatalf("upstream received %s: %q", key, got)
		}
	}
	for key, want := range map[string]string{
		"Accept":               "application/json, text/event-stream",
		"Content-Type":         "application/json",
		"Mcp-Session-Id":       "session-from-client",
		"MCP-Protocol-Version": "2025-06-18",
		"Last-Event-Id":        "event-7",
	} {
		if got := seen.headers.Get(key); got != want {
			t.Errorf("upstream header %s = %q, want %q", key, got, want)
		}
	}
}

func TestRelayForwardsGetAndDeleteStatus(t *testing.T) {
	var methods []string
	var mu sync.Mutex
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		methods = append(methods, r.Method)
		mu.Unlock()
		w.Header().Set("Mcp-Session-Id", "session-x")
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "data: hello\n\n")
	})
	ts := newTestRelay(t, upstream, []string{"*"})

	resp := doRelayRequest(t, http.MethodDelete, ts.URL+"/mcp", "", map[string]string{
		"Mcp-Session-Id": "session-x", "Authorization": "Bearer client",
	})
	if resp.StatusCode != http.StatusNoContent || resp.Header.Get("Mcp-Session-Id") != "session-x" {
		t.Fatalf("DELETE: status=%d headers=%v", resp.StatusCode, resp.Header)
	}

	resp = doRelayRequest(t, http.MethodGet, ts.URL+"/mcp", "", map[string]string{
		"Accept": "text/event-stream", "Authorization": "Bearer client",
	})
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(b), "data: hello") {
		t.Fatalf("GET: status=%d body=%q", resp.StatusCode, b)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(methods) != 2 || methods[0] != http.MethodDelete || methods[1] != http.MethodGet {
		t.Fatalf("upstream methods: %v", methods)
	}
}

func TestToolsListJSONFiltered(t *testing.T) {
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":2,"result":{"tools":[`+
			`{"name":"read_file"},{"name":"read_dir"},{"name":"write_file"},{"name":"exact_tool"}],"nextCursor":"next"}}`)
	})
	ts := newTestRelay(t, upstream, []string{"read_*", "exact_tool"})
	resp := doRelayRequest(t, http.MethodPost, ts.URL+"/mcp",
		`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`,
		map[string]string{"Content-Type": "application/json", "Accept": "application/json, text/event-stream"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status: %d", resp.StatusCode)
	}
	var out struct {
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
			NextCursor string `json:"nextCursor"`
		} `json:"result"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range out.Result.Tools {
		names = append(names, tool.Name)
	}
	want := []string{"read_file", "read_dir", "exact_tool"}
	if strings.Join(names, ",") != strings.Join(want, ",") || out.Result.NextCursor != "next" {
		t.Fatalf("tools=%v nextCursor=%q, want %v", names, out.Result.NextCursor, want)
	}
}

func TestToolsListSSEFiltered(t *testing.T) {
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
		f, _ := w.(http.Flusher)
		_, _ = io.WriteString(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{}}\n\n")
		_, _ = io.WriteString(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"tools\":[{\"name\":\"ok_one\"},{\"name\":\"bad_tool\"}]}}\n\n")
		if f != nil {
			f.Flush()
		}
	})
	ts := newTestRelay(t, upstream, []string{"ok_*"})
	resp := doRelayRequest(t, http.MethodPost, ts.URL+"/mcp",
		`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`,
		map[string]string{"Content-Type": "application/json", "Accept": "application/json, text/event-stream"})
	b, _ := io.ReadAll(resp.Body)
	body := string(b)
	if !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") || resp.Header.Get("Cache-Control") != "no-cache" {
		t.Fatalf("response headers: %v", resp.Header)
	}
	if !strings.Contains(body, "event: message") || !strings.Contains(body, "notifications/progress") {
		t.Fatalf("SSE framing/notification lost:\n%s", body)
	}
	if !strings.Contains(body, `"ok_one"`) || strings.Contains(body, `"bad_tool"`) {
		t.Fatalf("SSE tools/list not filtered:\n%s", body)
	}
	// Every data line must still be valid JSON.
	for _, line := range strings.Split(body, "\n") {
		if data, ok := strings.CutPrefix(line, "data: "); ok {
			var v any
			if err := json.Unmarshal([]byte(data), &v); err != nil {
				t.Fatalf("invalid SSE data JSON %q: %v", data, err)
			}
		}
	}
}

func TestSSEIsFlushedIncrementally(t *testing.T) {
	releaseCh := make(chan struct{})
	release := func() {
		select {
		case <-releaseCh:
		default:
			close(releaseCh)
		}
	}
	defer release()
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Mcp-Session-Id", "sse-session")
		w.WriteHeader(http.StatusOK)
		f, _ := w.(http.Flusher)
		_, _ = io.WriteString(w, "data: first\n\n")
		if f != nil {
			f.Flush()
		}
		<-releaseCh
		_, _ = io.WriteString(w, "data: second\n\n")
		if f != nil {
			f.Flush()
		}
	})
	ts := newTestRelay(t, upstream, []string{"*"})
	req, err := http.NewRequest(http.MethodGet, ts.URL+"/mcp", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Authorization", "Bearer client")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.Header.Get("Mcp-Session-Id") != "sse-session" {
		t.Fatalf("Mcp-Session-Id header lost: %v", resp.Header)
	}
	lines := make(chan string, 16)
	go func() {
		sc := bufio.NewScanner(resp.Body)
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
	}()
	nextData := func() string {
		for {
			select {
			case line, ok := <-lines:
				if !ok {
					t.Fatal("SSE stream ended early")
				}
				if line != "" {
					return line
				}
			case <-time.After(2 * time.Second):
				t.Fatal("timed out waiting for a flushed SSE line")
			}
		}
	}
	if got := nextData(); got != "data: first" {
		t.Fatalf("first event line = %q", got)
	}
	release()
	if got := nextData(); got != "data: second" {
		t.Fatalf("second event line = %q", got)
	}
}

func TestToolsCallAllowlist(t *testing.T) {
	var hits atomic.Int32
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"called"}]}}`)
	})
	ts := newTestRelay(t, upstream, []string{"allowed_tool", "prefix_*"})

	allowed := []string{"allowed_tool", "prefix_thing"}
	for i, name := range allowed {
		body := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":%q,"arguments":{}}}`, i+10, name)
		resp := doRelayRequest(t, http.MethodPost, ts.URL+"/mcp", body,
			map[string]string{"Content-Type": "application/json", "Accept": "application/json, text/event-stream"})
		b, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(b), "called") {
			t.Fatalf("allowed %q: status=%d body=%s", name, resp.StatusCode, b)
		}
	}
	if hits.Load() != int32(len(allowed)) {
		t.Fatalf("upstream hits = %d, want %d", hits.Load(), len(allowed))
	}

	resp := doRelayRequest(t, http.MethodPost, ts.URL+"/mcp",
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"forbidden_tool","arguments":{}}}`,
		map[string]string{"Content-Type": "application/json", "Accept": "application/json, text/event-stream"})
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("denied status = %d, body=%s", resp.StatusCode, b)
	}
	var out struct {
		ID    int `json:"id"`
		Error *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if out.ID != 5 || out.Error == nil || !strings.Contains(out.Error.Message, "not allowed") {
		t.Fatalf("denied response: %s", b)
	}
	if hits.Load() != int32(len(allowed)) {
		t.Fatalf("denied tools/call reached upstream; hits=%d", hits.Load())
	}
}

func TestDefaultAllowlistDeniesAll(t *testing.T) {
	var hits atomic.Int32
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		var msg struct {
			Method string `json:"method"`
		}
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &msg)
		if msg.Method == "tools/call" {
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":3,"result":{"content":[]}}`)
			return
		}
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"anything"},{"name":"other"}]}}`)
	})
	ts := newTestRelay(t, upstream, nil)

	resp := doRelayRequest(t, http.MethodPost, ts.URL+"/mcp",
		`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`,
		map[string]string{"Content-Type": "application/json", "Accept": "application/json"})
	b, _ := io.ReadAll(resp.Body)
	var list struct {
		Result struct {
			Tools []json.RawMessage `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(b, &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Result.Tools) != 0 {
		t.Fatalf("default allowlist returned tools: %s", b)
	}
	hitsBefore := hits.Load()

	resp = doRelayRequest(t, http.MethodPost, ts.URL+"/mcp",
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"anything","arguments":{}}}`,
		map[string]string{"Content-Type": "application/json", "Accept": "application/json"})
	b, _ = io.ReadAll(resp.Body)
	if !strings.Contains(string(b), "not allowed") || hits.Load() != hitsBefore {
		t.Fatalf("default allowlist tools/call: body=%s hits=%d", b, hits.Load())
	}
}

func TestWildcardAllowsAllTools(t *testing.T) {
	var hits atomic.Int32
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"ok"}]}}`)
	})
	ts := newTestRelay(t, upstream, []string{"*"})
	resp := doRelayRequest(t, http.MethodPost, ts.URL+"/mcp",
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"anything","arguments":{}}}`,
		map[string]string{"Content-Type": "application/json", "Accept": "application/json"})
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(b), "ok") || hits.Load() != 1 {
		t.Fatalf("wildcard call: status=%d body=%s hits=%d", resp.StatusCode, b, hits.Load())
	}
}

func TestUpstreamErrorDoesNotLeakDetailsOrLogToken(t *testing.T) {
	var logs bytes.Buffer
	h, err := New(Options{
		Name:            "test",
		SSHAddress:      "127.0.0.1:22",
		SSHUser:         "agent",
		UpstreamAddress: "127.0.0.1:65534",
		UpstreamPath:    "/mcp",
		UpstreamToken:   testUpstreamToken,
		Allowlist:       []string{"*"},
		Dial: func(context.Context, string, string, string) (net.Conn, error) {
			return nil, errors.New("dial failed at 10.0.0.5:8080 with " + testUpstreamToken)
		},
		Log: slog.New(slog.NewTextHandler(&logs, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(h)
	defer ts.Close()
	resp := doRelayRequest(t, http.MethodPost, ts.URL+"/mcp",
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		map[string]string{"Content-Type": "application/json", "Authorization": "Bearer client-secret-token"})
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d, body=%s", resp.StatusCode, b)
	}
	for _, detail := range []string{testUpstreamToken, "10.0.0.5", "dial failed", "client-secret-token"} {
		if strings.Contains(string(b), detail) {
			t.Fatalf("error response leaks %q: %s", detail, b)
		}
	}
	for _, secret := range []string{testUpstreamToken, "client-secret-token"} {
		if strings.Contains(logs.String(), secret) {
			t.Fatalf("log leaks %q: %s", secret, logs.String())
		}
	}
	if !strings.Contains(logs.String(), "relay upstream request failed") || !strings.Contains(logs.String(), "[redacted]") {
		t.Fatalf("failure was not logged with the token redacted: %s", logs.String())
	}
}
