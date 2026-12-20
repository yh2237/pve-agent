// Package pve is a thin Proxmox VE API client authenticated with an API token
// (Authorization: PVEAPIToken=user@realm!name=secret).
//
// Only the endpoints pve-agent uses are covered. Responses are the "data"
// member of the Proxmox JSON envelope.
package pve

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Kind is the guest type as Proxmox names it in API paths.
type Kind string

const (
	KindQEMU Kind = "qemu"
	KindLXC  Kind = "lxc"
)

type Options struct {
	BaseURL     string // https://host:8006
	TokenID     string // user@realm!name
	TokenSecret string
	CAFile      string // PEM; empty = system roots
	Insecure    bool   // skip TLS verification (explicit opt-in only)
	Timeout     time.Duration
	// PollInterval is how often tasks and guest agent commands are polled
	// (default 1s).
	PollInterval time.Duration
	// HTTPClient overrides the client built from the TLS options (tests).
	HTTPClient *http.Client
}

type Client struct {
	base   string
	auth   string
	http   *http.Client
	poll   time.Duration
	sleepF func(context.Context, time.Duration) error
}

func New(o Options) (*Client, error) {
	if o.BaseURL == "" || o.TokenID == "" || o.TokenSecret == "" {
		return nil, errors.New("pve: base URL, token ID and token secret are required")
	}
	hc := o.HTTPClient
	if hc == nil {
		tlsCfg, err := TLSConfig(o.CAFile, o.Insecure)
		if err != nil {
			return nil, err
		}
		timeout := o.Timeout
		if timeout == 0 {
			timeout = 60 * time.Second
		}
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.TLSClientConfig = tlsCfg
		// Proxmox API is LAN-only; never route it through a proxy from the
		// environment by accident.
		tr.Proxy = nil
		hc = &http.Client{Transport: tr, Timeout: timeout}
	}
	poll := o.PollInterval
	if poll <= 0 {
		poll = time.Second
	}
	return &Client{
		base:   strings.TrimRight(o.BaseURL, "/") + "/api2/json",
		auth:   "PVEAPIToken=" + o.TokenID + "=" + o.TokenSecret,
		http:   hc,
		poll:   poll,
		sleepF: sleepCtx,
	}, nil
}

// TLSConfig trusts caFile (the Proxmox root CA, /etc/pve/pve-root-ca.pem)
// when given, the system roots otherwise. insecure disables verification.
func TLSConfig(caFile string, insecure bool) (*tls.Config, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if insecure {
		cfg.InsecureSkipVerify = true //nolint:gosec // explicit opt-in via config
		return cfg, nil
	}
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("pve: read CA file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("pve: no PEM certificates in %s", caFile)
		}
		cfg.RootCAs = pool
	}
	return cfg, nil
}

// APIError is a non-2xx answer from Proxmox.
type APIError struct {
	Status  int
	Message string
	Errors  map[string]string
}

func (e *APIError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "proxmox API: HTTP %d", e.Status)
	if e.Message != "" {
		fmt.Fprintf(&b, ": %s", e.Message)
	}
	for k, v := range e.Errors {
		fmt.Fprintf(&b, "; %s: %s", k, strings.TrimSpace(v))
	}
	return b.String()
}

func (c *Client) do(ctx context.Context, method, path string, form url.Values, out any) error {
	u := c.base + path
	var body io.Reader
	if method == http.MethodGet || method == http.MethodDelete {
		if len(form) > 0 {
			u += "?" + form.Encode()
		}
	} else {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", c.auth)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		// Do not leak the token: url.Error only carries the URL, which has
		// no credentials.
		return fmt.Errorf("proxmox API %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return err
	}
	var env struct {
		Data    json.RawMessage   `json:"data"`
		Message string            `json:"message"`
		Errors  map[string]string `json:"errors"`
	}
	_ = json.Unmarshal(data, &env)
	if resp.StatusCode/100 != 2 {
		msg := env.Message
		if msg == "" {
			// Proxmox puts the reason in the status line ("HTTP/1.1 403
			// Permission check failed (...)").
			msg = strings.TrimSpace(strings.TrimPrefix(resp.Status, strconv.Itoa(resp.StatusCode)))
		}
		return &APIError{Status: resp.StatusCode, Message: msg, Errors: env.Errors}
	}
	if out == nil || len(env.Data) == 0 || string(env.Data) == "null" {
		return nil
	}
	if err := json.Unmarshal(env.Data, out); err != nil {
		return fmt.Errorf("proxmox API %s %s: decode: %w", method, path, err)
	}
	return nil
}

// Bool decodes the booleans Proxmox sends as 0/1, "0"/"1" or true/false
// depending on the endpoint and version.
type Bool bool

func (b *Bool) UnmarshalJSON(data []byte) error {
	switch strings.Trim(string(data), `"`) {
	case "1", "true":
		*b = true
	case "0", "false", "", "null":
		*b = false
	default:
		return fmt.Errorf("pve: cannot decode %s as a boolean", data)
	}
	return nil
}

// Resource is one guest from /cluster/resources?type=vm.
type Resource struct {
	VMID     int     `json:"vmid"`
	Name     string  `json:"name"`
	Node     string  `json:"node"`
	Type     Kind    `json:"type"`
	Status   string  `json:"status"`
	Template Bool    `json:"template,omitempty"`
	Tags     string  `json:"tags,omitempty"`
	CPU      float64 `json:"cpu,omitempty"`
	MaxCPU   float64 `json:"maxcpu,omitempty"`
	Mem      int64   `json:"mem,omitempty"`
	MaxMem   int64   `json:"maxmem,omitempty"`
	Uptime   int64   `json:"uptime,omitempty"`
	Pool     string  `json:"pool,omitempty"`
	Lock     string  `json:"lock,omitempty"`
}

// Guests lists all VMs and containers the token can see.
func (c *Client) Guests(ctx context.Context) ([]Resource, error) {
	var out []Resource
	err := c.do(ctx, http.MethodGet, "/cluster/resources", url.Values{"type": {"vm"}}, &out)
	return out, err
}

// ErrNotFound means the VMID is not visible to the token on this host.
var ErrNotFound = errors.New("guest not found")

// Locate finds the node and kind of a guest.
func (c *Client) Locate(ctx context.Context, vmid int) (*Resource, error) {
	all, err := c.Guests(ctx)
	if err != nil {
		return nil, err
	}
	for i := range all {
		if all[i].VMID == vmid {
			return &all[i], nil
		}
	}
	return nil, fmt.Errorf("%w: VMID %d", ErrNotFound, vmid)
}

func guestPath(node string, kind Kind, vmid int) (string, error) {
	if kind != KindQEMU && kind != KindLXC {
		return "", fmt.Errorf("unknown guest type %q", kind)
	}
	if node == "" || strings.ContainsAny(node, "/?#") {
		return "", fmt.Errorf("invalid node name %q", node)
	}
	return fmt.Sprintf("/nodes/%s/%s/%d", url.PathEscape(node), kind, vmid), nil
}

// Status returns status/current as Proxmox sends it.
func (c *Client) Status(ctx context.Context, node string, kind Kind, vmid int) (map[string]any, error) {
	p, err := guestPath(node, kind, vmid)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	err = c.do(ctx, http.MethodGet, p+"/status/current", nil, &out)
	return out, err
}

// PowerAction is one of the status/* endpoints.
type PowerAction string

const (
	ActionStart    PowerAction = "start"
	ActionStop     PowerAction = "stop"
	ActionShutdown PowerAction = "shutdown"
	ActionReboot   PowerAction = "reboot"
)

// Power runs a power action and returns the task UPID. params are passed
// through (e.g. timeout, forceStop for shutdown).
func (c *Client) Power(ctx context.Context, node string, kind Kind, vmid int, action PowerAction, params url.Values) (string, error) {
	switch action {
	case ActionStart, ActionStop, ActionShutdown, ActionReboot:
	default:
		return "", fmt.Errorf("unknown power action %q", action)
	}
	p, err := guestPath(node, kind, vmid)
	if err != nil {
		return "", err
	}
	var upid string
	err = c.do(ctx, http.MethodPost, p+"/status/"+string(action), params, &upid)
	return upid, err
}

// Snapshot is an entry of GET .../snapshot. The pseudo-entry "current"
// marks the running state.
type Snapshot struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Parent      string `json:"parent,omitempty"`
	SnapTime    int64  `json:"snaptime,omitempty"`
	VMState     Bool   `json:"vmstate,omitempty"`
}

func (c *Client) Snapshots(ctx context.Context, node string, kind Kind, vmid int) ([]Snapshot, error) {
	p, err := guestPath(node, kind, vmid)
	if err != nil {
		return nil, err
	}
	var out []Snapshot
	err = c.do(ctx, http.MethodGet, p+"/snapshot", nil, &out)
	return out, err
}

// CreateSnapshot starts a snapshot task and returns its UPID. vmstate (RAM)
// only applies to QEMU.
func (c *Client) CreateSnapshot(ctx context.Context, node string, kind Kind, vmid int, name, description string, vmstate bool) (string, error) {
	p, err := guestPath(node, kind, vmid)
	if err != nil {
		return "", err
	}
	form := url.Values{"snapname": {name}}
	if description != "" {
		form.Set("description", description)
	}
	if vmstate {
		if kind != KindQEMU {
			return "", errors.New("vmstate is only supported for VMs (qemu)")
		}
		form.Set("vmstate", "1")
	}
	var upid string
	err = c.do(ctx, http.MethodPost, p+"/snapshot", form, &upid)
	return upid, err
}

// Config returns the guest configuration (GET .../config). Values are
// strings or numbers as Proxmox sends them.
func (c *Client) Config(ctx context.Context, node string, kind Kind, vmid int) (map[string]any, error) {
	p, err := guestPath(node, kind, vmid)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	err = c.do(ctx, http.MethodGet, p+"/config", nil, &out)
	return out, err
}

// SetConfig changes the guest configuration synchronously (PUT .../config).
func (c *Client) SetConfig(ctx context.Context, node string, kind Kind, vmid int, params url.Values) error {
	p, err := guestPath(node, kind, vmid)
	if err != nil {
		return err
	}
	if len(params) == 0 {
		return nil
	}
	return c.do(ctx, http.MethodPut, p+"/config", params, nil)
}

// CloneOptions are the parameters of POST /nodes/{node}/qemu/{vmid}/clone.
type CloneOptions struct {
	NewID       int
	Name        string
	Full        bool
	Storage     string // full clones only
	Description string
}

// Clone clones a VM or template and returns the task UPID.
func (c *Client) Clone(ctx context.Context, node string, vmid int, o CloneOptions) (string, error) {
	p, err := guestPath(node, KindQEMU, vmid)
	if err != nil {
		return "", err
	}
	form := url.Values{"newid": {strconv.Itoa(o.NewID)}}
	if o.Name != "" {
		form.Set("name", o.Name)
	}
	if o.Full {
		form.Set("full", "1")
		if o.Storage != "" {
			form.Set("storage", o.Storage)
		}
	} else {
		if o.Storage != "" {
			return "", errors.New("storage only applies to full clones")
		}
		form.Set("full", "0")
	}
	if o.Description != "" {
		form.Set("description", o.Description)
	}
	var upid string
	err = c.do(ctx, http.MethodPost, p+"/clone", form, &upid)
	return upid, err
}

// Resize sets disk to size (e.g. "32G"). Depending on the Proxmox version
// the call is synchronous or returns a task UPID; upid is "" in the first
// case.
func (c *Client) Resize(ctx context.Context, node string, vmid int, disk, size string) (string, error) {
	p, err := guestPath(node, KindQEMU, vmid)
	if err != nil {
		return "", err
	}
	var upid string
	err = c.do(ctx, http.MethodPut, p+"/resize", url.Values{"disk": {disk}, "size": {size}}, &upid)
	return upid, err
}

// Delete destroys a guest and returns the task UPID. purge also removes it
// from backup jobs, replication and HA; destroyUnreferenced deletes disks on
// the storages that carry its VMID but are not in its config.
func (c *Client) Delete(ctx context.Context, node string, kind Kind, vmid int, purge, destroyUnreferenced bool) (string, error) {
	p, err := guestPath(node, kind, vmid)
	if err != nil {
		return "", err
	}
	form := url.Values{}
	if purge {
		form.Set("purge", "1")
	}
	if destroyUnreferenced {
		form.Set("destroy-unreferenced-disks", "1")
	}
	var upid string
	err = c.do(ctx, http.MethodDelete, p, form, &upid)
	return upid, err
}

// TaskStatus is GET /nodes/{node}/tasks/{upid}/status.
type TaskStatus struct {
	UPID       string `json:"upid"`
	Status     string `json:"status"`     // running | stopped
	ExitStatus string `json:"exitstatus"` // "OK" on success
	Type       string `json:"type"`
}

func (c *Client) Task(ctx context.Context, node, upid string) (*TaskStatus, error) {
	var out TaskStatus
	err := c.do(ctx, http.MethodGet, "/nodes/"+url.PathEscape(node)+"/tasks/"+url.PathEscape(upid)+"/status", nil, &out)
	return &out, err
}

// WaitTask polls a task until it stops or ctx ends.
func (c *Client) WaitTask(ctx context.Context, node, upid string) (*TaskStatus, error) {
	for {
		st, err := c.Task(ctx, node, upid)
		if err != nil {
			return nil, err
		}
		if st.Status == "stopped" {
			return st, nil
		}
		if err := c.sleepF(ctx, c.poll); err != nil {
			return st, err
		}
	}
}

// ExecResult is the final state of a guest agent exec.
type ExecResult struct {
	PID          int    `json:"pid"`
	Exited       Bool   `json:"exited"`
	ExitCode     int    `json:"exitcode"`
	Signal       int    `json:"signal,omitempty"`
	OutData      string `json:"out-data,omitempty"`
	ErrData      string `json:"err-data,omitempty"`
	OutTruncated Bool   `json:"out-truncated,omitempty"`
	ErrTruncated Bool   `json:"err-truncated,omitempty"`
}

// AgentExec runs argv inside a VM through the QEMU guest agent (as root in
// the guest, without a tty) and waits for it to exit. It is meant for
// bootstrap and recovery only.
func (c *Client) AgentExec(ctx context.Context, node string, vmid int, argv []string, input string) (*ExecResult, error) {
	if len(argv) == 0 {
		return nil, errors.New("command is empty")
	}
	p, err := guestPath(node, KindQEMU, vmid)
	if err != nil {
		return nil, err
	}
	form := url.Values{"command": argv}
	if input != "" {
		form.Set("input-data", input)
	}
	var started struct {
		PID int `json:"pid"`
	}
	if err := c.do(ctx, http.MethodPost, p+"/agent/exec", form, &started); err != nil {
		return nil, err
	}
	for {
		var res ExecResult
		err := c.do(ctx, http.MethodGet, p+"/agent/exec-status", url.Values{"pid": {strconv.Itoa(started.PID)}}, &res)
		if err != nil {
			return nil, err
		}
		res.PID = started.PID
		if res.Exited {
			return &res, nil
		}
		if err := c.sleepF(ctx, c.poll); err != nil {
			return &res, fmt.Errorf("guest agent exec pid %d still running: %w", started.PID, err)
		}
	}
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
