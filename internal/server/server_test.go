package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/yh2237/pve-agent/internal/config"
	"github.com/yh2237/pve-agent/internal/pve"
	"github.com/yh2237/pve-agent/internal/pve/pvetest"
	"github.com/yh2237/pve-agent/internal/remote/sshtest"
)

const authToken = "test-auth-token-0123456789abcdef"

type env struct {
	srv   *Server
	node1 *pvetest.Server
	node2 *pvetest.Server
	ssh   *sshtest.Server
	cs    *mcp.ClientSession
}

func quote(s string) string { b, _ := json.Marshal(s); return string(b) }

// newEnv starts two fake standalone Proxmox hosts (VMID 100 exists on both,
// protected only on node1), a fake SSH guest and an MCP session.
func newEnv(t *testing.T, extra string) *env {
	t.Helper()
	return newEnvWithHostCreate(t, extra, "")
}

// newEnvWithHostCreate is newEnv with a hosts[node1].create override (JSON
// object, or "" for none).
func newEnvWithHostCreate(t *testing.T, extra, node1Create string) *env {
	t.Helper()
	return newEnvWithHostCreateEnv(t, extra, node1Create, nil)
}

func newEnvWithHostCreateEnv(t *testing.T, extra, node1Create string, extraEnv map[string]string) *env {
	t.Helper()
	if node1Create != "" {
		node1Create = `, "create": ` + node1Create
	}
	e := &env{}
	e.node1 = pvetest.New(t,
		pvetest.Guest{VMID: 100, Name: "control", Node: "node1", Type: pve.KindQEMU, Status: "running"},
		pvetest.Guest{VMID: 101, Name: "edge", Node: "node1", Type: pve.KindLXC, Status: "running"},
		pvetest.Guest{VMID: 200, Name: "app", Node: "node1", Type: pve.KindLXC, Status: "running"},
		pvetest.Guest{VMID: 210, Name: "worker", Node: "node1", Type: pve.KindQEMU, Status: "running"},
		pvetest.Guest{VMID: 9000, Name: "cloudinit-template", Node: "node1", Type: pve.KindQEMU, Status: "stopped", Template: true,
			Config: map[string]any{
				"scsi0": "local-lvm:base-9000-disk-0,discard=on,iothread=1,size=3G",
				"ide2":  "local-lvm:vm-9000-cloudinit,media=cdrom",
				"net0":  "virtio=BC:24:11:00:00:01,bridge=vmbr0",
				"cores": 2, "memory": "2048", "agent": "enabled=1", "template": 1,
			}},
	)
	e.node2 = pvetest.New(t,
		pvetest.Guest{VMID: 100, Name: "other", Node: "node2", Type: pve.KindQEMU, Status: "running"},
		pvetest.Guest{VMID: 300, Name: "db", Node: "node2", Type: pve.KindLXC, Status: "stopped"},
	)
	e.ssh = sshtest.Start(t, func(user, cmd, stdin string) (string, string, uint32) {
		switch {
		case strings.Contains(cmd, "systemctl stop app-locked"):
			return "", "sudo: a password is required\n", 1
		case strings.Contains(cmd, "systemctl status"):
			return "● app-web.service - app\n     Active: inactive (dead)\n", "", 3
		}
		return "ran: " + cmd + "\n", "", 0
	})
	cfgJSON := fmt.Sprintf(`{
	  %s
	  "create": {"storage": "local-lvm", "network": {"mode": "vmid_offset", "base": "10.0.0.0", "prefix": 22, "gateway": "10.0.0.1"}},
	  "hosts": [
	    {"name": "node1", "url": %s, "token_id": "agent@pve!mgmt", "token_secret_env": "S1", "protected_vmids": [100, 101]%s},
	    {"name": "node2", "url": %s, "token_id": "agent@pve!mgmt", "token_secret_env": "S2"}
	  ],
	  "ssh": {"key_file": %s, "known_hosts_file": %s, "unit_pattern": "app-[a-z0-9_-]+", "targets": [
	    {"name": "app", "address": %s, "host": "node1", "vmid": 200},
	    {"name": "plain", "address": %s, "unit_pattern": "[a-z0-9_-]+"},
	    {"name": "nohost", "address": "127.0.0.1:1"}
	  ]}
	}`, extra, quote(e.node1.URL), node1Create, quote(e.node2.URL), quote(e.ssh.KeyFile), quote(e.ssh.KnownHostsFile), quote(e.ssh.Addr), quote(e.ssh.Addr))
	cfg, err := config.Parse([]byte(cfgJSON), func(k string) string {
		m := map[string]string{"PVE_AGENT_AUTH_TOKEN": authToken, "S1": e.node1.Secret, "S2": e.node2.Secret}
		for ek, ev := range extraEnv {
			m[ek] = ev
		}
		return m[k]
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg.TaskTimeoutSec = 5
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	e.srv, err = New(cfg, "test", log, map[string]*pve.Client{"node1": e.node1.Client(t), "node2": e.node2.Client(t)})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	ct, st := mcp.NewInMemoryTransports()
	ss, err := e.srv.MCP().Connect(ctx, st, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ss.Close() })
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, nil)
	e.cs, err = client.Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.cs.Close() })
	return e
}

// call runs a tool and returns its text and whether it was a tool error.
func (e *env) call(t *testing.T, name string, args map[string]any) (string, bool) {
	t.Helper()
	res, err := e.cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	var b strings.Builder
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			b.WriteString(tc.Text)
		}
	}
	return b.String(), res.IsError
}

func (e *env) mustCall(t *testing.T, name string, args map[string]any) string {
	t.Helper()
	text, isErr := e.call(t, name, args)
	if isErr {
		t.Fatalf("%s failed: %s", name, text)
	}
	return text
}

func (e *env) mustFail(t *testing.T, name string, args map[string]any, want string) {
	t.Helper()
	text, isErr := e.call(t, name, args)
	if !isErr || !strings.Contains(text, want) {
		t.Fatalf("%s: want error containing %q, got isError=%v %s", name, want, isErr, text)
	}
}

func TestToolList(t *testing.T) {
	e := newEnv(t, "")
	res, err := e.cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range res.Tools {
		names = append(names, tool.Name)
	}
	slices.Sort(names)
	want := []string{"pve_agent_exec", "pve_create_vm", "pve_delete_guest", "pve_guest_status", "pve_info", "pve_list_guests", "pve_reboot_guest",
		"pve_shutdown_guest", "pve_snapshot_create", "pve_snapshot_list", "pve_start_guest", "pve_stop_guest",
		"ssh_exec", "unit_journal", "unit_restart", "unit_start", "unit_status", "unit_stop"}
	if !slices.Equal(names, want) {
		t.Fatalf("tools:\n got %v\nwant %v", names, want)
	}
}

func TestInfoHasNoSecrets(t *testing.T) {
	e := newEnv(t, "")
	text := e.mustCall(t, "pve_info", nil)
	for _, secret := range []string{e.node1.Secret, authToken} {
		if strings.Contains(text, secret) {
			t.Fatal("pve_info leaks a secret")
		}
	}
	if !strings.Contains(text, `"protected_vmids": [`) || !strings.Contains(text, `"app"`) {
		t.Fatalf("info: %s", text)
	}
}

func TestListGuestsAcrossHosts(t *testing.T) {
	e := newEnv(t, "")
	var out struct {
		Guests []struct {
			Host      string `json:"host"`
			VMID      int    `json:"vmid"`
			Protected bool   `json:"protected"`
		} `json:"guests"`
	}
	if err := json.Unmarshal([]byte(e.mustCall(t, "pve_list_guests", nil)), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Guests) != 7 {
		t.Fatalf("want 7 guests, got %+v", out.Guests)
	}
	for _, g := range out.Guests {
		wantProt := g.Host == "node1" && (g.VMID == 100 || g.VMID == 101)
		if g.Protected != wantProt {
			t.Errorf("%s/%d protected=%v", g.Host, g.VMID, g.Protected)
		}
	}
	one := e.mustCall(t, "pve_list_guests", map[string]any{"host": "node2"})
	if strings.Contains(one, `"node1"`) {
		t.Fatalf("host filter ignored: %s", one)
	}
	e.mustFail(t, "pve_list_guests", map[string]any{"host": "pve9"}, "unknown host")
}

func TestProtectedGuestsRefuseDisruptiveOps(t *testing.T) {
	e := newEnv(t, "")
	for _, tool := range []string{"pve_stop_guest", "pve_shutdown_guest", "pve_reboot_guest"} {
		e.mustFail(t, tool, map[string]any{"host": "node1", "vmid": 100}, "protected")
		e.mustFail(t, tool, map[string]any{"vmid": 101}, "protected")
	}
	e.mustFail(t, "pve_agent_exec", map[string]any{"host": "node1", "vmid": 100, "command": []string{"id"}}, "protected")
	if p := e.node1.Posts(); len(p) != 0 {
		t.Fatalf("protected guest received POSTs: %+v", p)
	}
	// Starting and snapshotting a protected guest is fine.
	e.mustCall(t, "pve_snapshot_create", map[string]any{"host": "node1", "vmid": 100, "name": "nightly"})
	e.mustCall(t, "pve_start_guest", map[string]any{"vmid": 101})
}

func TestAmbiguousVMIDNeedsHost(t *testing.T) {
	e := newEnv(t, "")
	e.mustFail(t, "pve_guest_status", map[string]any{"vmid": 100}, "several hosts")
	// The same VMID on node2 is not protected.
	text := e.mustCall(t, "pve_stop_guest", map[string]any{"host": "node2", "vmid": 100})
	if !strings.Contains(text, "stop on node2/100") || !strings.Contains(text, "OK") {
		t.Fatalf("stop: %s", text)
	}
	if g, _ := e.node2.Guest(100); g.Status != "stopped" {
		t.Fatal("node2/100 not stopped")
	}
	if g, _ := e.node1.Guest(100); g.Status != "running" {
		t.Fatal("node1/100 touched")
	}
	e.mustFail(t, "pve_guest_status", map[string]any{"vmid": 999}, "not found on any host")
}

func TestShutdownPassesOptions(t *testing.T) {
	e := newEnv(t, "")
	e.mustCall(t, "pve_shutdown_guest", map[string]any{"vmid": 200, "timeout_sec": 30, "force_stop": true})
	p := e.node1.Posts()
	if len(p) != 1 || p[0].Path != "/nodes/node1/lxc/200/status/shutdown" || p[0].Form.Get("timeout") != "30" || p[0].Form.Get("forceStop") != "1" {
		t.Fatalf("posts: %+v", p)
	}
}

func TestFailedTaskIsAnError(t *testing.T) {
	e := newEnv(t, "")
	e.node2.TaskExit = "command 'lxc-start' failed: exit code 1"
	e.mustFail(t, "pve_start_guest", map[string]any{"vmid": 300}, "lxc-start")
	text := e.mustCall(t, "pve_start_guest", map[string]any{"vmid": 300, "no_wait": true})
	if !strings.Contains(text, "task: UPID:") {
		t.Fatalf("no_wait: %s", text)
	}
}

func TestSnapshots(t *testing.T) {
	e := newEnv(t, "")
	e.mustFail(t, "pve_snapshot_create", map[string]any{"vmid": 200, "name": "1bad name"}, "invalid snapshot name")
	e.mustCall(t, "pve_snapshot_create", map[string]any{"vmid": 200, "name": "pre-deploy", "description": "before v2"})
	text := e.mustCall(t, "pve_snapshot_list", map[string]any{"vmid": 200})
	if !strings.Contains(text, `"pre-deploy"`) || !strings.Contains(text, `"current"`) {
		t.Fatalf("list: %s", text)
	}
}

func TestAgentExec(t *testing.T) {
	e := newEnv(t, "")
	e.node1.ExecResult = pve.ExecResult{ExitCode: 0, OutData: "uid=0(root)\n"}
	text := e.mustCall(t, "pve_agent_exec", map[string]any{"vmid": 210, "command": []string{"id"}})
	if !strings.Contains(text, "exit_code: 0") || !strings.Contains(text, "uid=0(root)") {
		t.Fatalf("exec: %s", text)
	}
	e.mustFail(t, "pve_agent_exec", map[string]any{"vmid": 200, "command": []string{"id"}}, "pct exec 200")
	e.mustFail(t, "pve_agent_exec", map[string]any{"vmid": 210, "command": []string{}}, "must not be empty")
}

func TestSSHAndUnits(t *testing.T) {
	e := newEnv(t, "")
	text := e.mustCall(t, "ssh_exec", map[string]any{"target": "app", "command": "uname -a"})
	if !strings.Contains(text, "ran: uname -a") || !strings.Contains(text, "agent@") {
		t.Fatalf("ssh_exec: %s", text)
	}
	e.mustFail(t, "ssh_exec", map[string]any{"target": "nope", "command": "id"}, "unknown SSH target")

	e.mustCall(t, "unit_restart", map[string]any{"target": "app", "unit": "app-web"})
	e.mustCall(t, "unit_journal", map[string]any{"target": "app", "unit": "app-web.service", "lines": 20, "since": "-1h"})
	// status reports a stopped unit (exit 3) as data, not as a failure.
	status := e.mustCall(t, "unit_status", map[string]any{"target": "app", "unit": "app-web"})
	if !strings.Contains(status, "exit_code: 3") {
		t.Fatalf("status: %s", status)
	}
	e.mustFail(t, "unit_stop", map[string]any{"target": "app", "unit": "app-locked"}, "sudoers")
	e.mustFail(t, "unit_start", map[string]any{"target": "app", "unit": "x; reboot"}, "invalid unit name")
	e.mustFail(t, "unit_start", map[string]any{"target": "app", "unit": "sshd"}, "unit_pattern")

	got := e.ssh.Commands()
	want := []string{
		"uname -a",
		"sudo -n /usr/bin/systemctl restart app-web",
		"sudo -n /usr/bin/journalctl -u app-web --no-pager -o short-iso -n 20 --since=-1h",
		"sudo -n /usr/bin/systemctl status app-web --no-pager --lines=50",
		"sudo -n /usr/bin/systemctl stop app-locked",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("commands:\n got %q\nwant %q", got, want)
	}
}

func TestUnitPatternPerTarget(t *testing.T) {
	e := newEnv(t, "")
	// "plain" overrides the pattern; "nohost" inherits ssh.unit_pattern.
	e.mustCall(t, "unit_restart", map[string]any{"target": "plain", "unit": "nginx"})
	e.mustCall(t, "unit_journal", map[string]any{"target": "plain", "unit": "nginx.service"})
	e.mustFail(t, "unit_stop", map[string]any{"target": "plain", "unit": "--force"}, "invalid unit name")
	e.mustFail(t, "unit_restart", map[string]any{"target": "app", "unit": "nginx"}, "unit_pattern")
	got := e.ssh.Commands()
	want := []string{
		"sudo -n /usr/bin/systemctl restart nginx",
		"sudo -n /usr/bin/journalctl -u nginx --no-pager -o short-iso -n 50",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("commands:\n got %q\nwant %q", got, want)
	}
	info := e.mustCall(t, "pve_info", nil)
	if !strings.Contains(info, `"unit_pattern": "app-[a-z0-9_-]+"`) || !strings.Contains(info, `"unit_pattern": "[a-z0-9_-]+"`) {
		t.Fatalf("pve_info lacks unit patterns: %s", info)
	}
}

// --- HTTP layer ---

func initializeBody() io.Reader {
	return strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"curl","version":"0"}}}`)
}

func post(t *testing.T, url, host, token string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, url, initializeBody())
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if host != "" {
		req.Host = host
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func TestHTTPRequiresBearerToken(t *testing.T) {
	e := newEnv(t, "")
	ts := httptest.NewServer(e.srv.Handler())
	defer ts.Close()

	if resp, _ := http.Get(ts.URL + "/healthz"); resp.StatusCode != 200 {
		t.Fatalf("healthz: %d", resp.StatusCode)
	}
	if resp := post(t, ts.URL+"/mcp", "", ""); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no token: %d", resp.StatusCode)
	}
	if resp := post(t, ts.URL+"/mcp", "", "wrong-token-wrong-token"); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong token: %d", resp.StatusCode)
	}
	resp := post(t, ts.URL+"/mcp", "", authToken)
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || !strings.Contains(string(body), `"pve-agent"`) {
		t.Fatalf("initialize: %d %s", resp.StatusCode, body)
	}
}

func TestHTTPWithPublicURLEnablesOAuthAndHostCheck(t *testing.T) {
	e := newEnv(t, `"public_url": "https://pve-mcp.example.com",`)
	ts := httptest.NewServer(e.srv.Handler())
	defer ts.Close()
	const host = "pve-mcp.example.com"

	resp := post(t, ts.URL+"/mcp", host, "")
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(resp.Header.Get("WWW-Authenticate"), "/.well-known/oauth-protected-resource/mcp") {
		t.Fatalf("401 without resource metadata: %d %q", resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
	}
	if resp := post(t, ts.URL+"/mcp", "evil.example.net", authToken); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("foreign Host: %d", resp.StatusCode)
	}
	if resp := post(t, ts.URL+"/mcp", host, authToken); resp.StatusCode != 200 {
		t.Fatalf("static token behind tunnel: %d", resp.StatusCode)
	}

	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/.well-known/oauth-authorization-server", nil)
	req.Host = host
	r2, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer r2.Body.Close()
	var md map[string]any
	json.NewDecoder(r2.Body).Decode(&md)
	if md["issuer"] != "https://pve-mcp.example.com" || md["token_endpoint"] != "https://pve-mcp.example.com/oauth/token" {
		t.Fatalf("metadata: %v", md)
	}
}
