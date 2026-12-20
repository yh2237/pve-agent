package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestRelayEndpointAuthOAuthMetadataAndSSHForwarding(t *testing.T) {
	const upstreamToken = "relay-upstream-secret-0123456789"
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("Authorization") != "Bearer "+upstreamToken {
			http.Error(w, "upstream auth failed", http.StatusUnauthorized)
			return
		}
		if r.Header.Get("Cookie") != "" {
			http.Error(w, "cookie forwarded", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Mcp-Session-Id", "relay-session-1")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{},"serverInfo":{"name":"upstream-demo","version":"1"}}}`)
	}))
	defer upstream.Close()
	u, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}

	const host = "pve-mcp.example.com"
	stateFile := filepath.Join(t.TempDir(), "state.json")
	relayCfg := fmt.Sprintf(`"state_file": %s, "public_url": "https://pve-mcp.example.com", "mcp_relays": [{
	  "name": "demo",
	  "ssh_target": "app",
	  "upstream_address": %s,
	  "upstream_path": "/mcp",
	  "upstream_token_env": "RELAY_UPSTREAM",
	  "tool_allowlist": ["read_*"]
	}],`, quote(stateFile), quote(u.Host))
	e := newEnvWithHostCreateEnv(t, relayCfg, "", map[string]string{"RELAY_UPSTREAM": upstreamToken})
	ts := httptest.NewServer(e.srv.Handler())
	defer ts.Close()
	relayURL := ts.URL + "/relay/demo/mcp"

	// Missing token: 401 with relay-specific protected resource metadata and
	// nothing reaches the upstream.
	resp := post(t, relayURL, host, "")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no token: %d", resp.StatusCode)
	}
	wantMetadata := "https://pve-mcp.example.com/.well-known/oauth-protected-resource/relay/demo/mcp"
	if got := resp.Header.Get("WWW-Authenticate"); !strings.Contains(got, wantMetadata) {
		t.Fatalf("WWW-Authenticate = %q, want %q", got, wantMetadata)
	}
	if hits.Load() != 0 {
		t.Fatalf("unauthenticated request reached upstream: hits=%d", hits.Load())
	}

	// Host check still applies to relay routes.
	if resp := post(t, relayURL, "evil.example.net", authToken); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("foreign Host: %d", resp.StatusCode)
	}
	if hits.Load() != 0 {
		t.Fatalf("foreign-Host request reached upstream: hits=%d", hits.Load())
	}

	// Owner token and named PAT both authenticate; the upstream only receives
	// its own bearer token, through the real SSH direct-tcpip chain.
	resp = post(t, relayURL, host, authToken)
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"upstream-demo"`) {
		t.Fatalf("owner token relay initialize: %d %s", resp.StatusCode, body)
	}
	if resp.Header.Get("Mcp-Session-Id") != "relay-session-1" {
		t.Fatalf("Mcp-Session-Id not preserved: %v", resp.Header)
	}
	pat, _, err := e.srv.Store().CreateToken("relay-client", 0)
	if err != nil {
		t.Fatal(err)
	}
	resp = post(t, relayURL, host, pat)
	body, _ = io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"upstream-demo"`) {
		t.Fatalf("PAT relay initialize: %d %s", resp.StatusCode, body)
	}
	if hits.Load() != 2 {
		t.Fatalf("upstream hits = %d, want 2", hits.Load())
	}

	// Protected resource metadata for the relay path advertises that resource.
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/.well-known/oauth-protected-resource/relay/demo/mcp", nil)
	req.Host = host
	mdResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer mdResp.Body.Close()
	if mdResp.StatusCode != http.StatusOK {
		t.Fatalf("relay metadata status: %d", mdResp.StatusCode)
	}
	var md struct {
		Resource             string   `json:"resource"`
		AuthorizationServers []string `json:"authorization_servers"`
	}
	if err := json.NewDecoder(mdResp.Body).Decode(&md); err != nil {
		t.Fatal(err)
	}
	if md.Resource != "https://pve-mcp.example.com/relay/demo/mcp" ||
		len(md.AuthorizationServers) != 1 || md.AuthorizationServers[0] != "https://pve-mcp.example.com" {
		t.Fatalf("relay metadata: %+v", md)
	}
}

func TestPATScopesOnMCPAndRelays(t *testing.T) {
	const upstreamToken = "relay-upstream-secret-0123456789"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+upstreamToken {
			http.Error(w, "upstream auth failed", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{},"serverInfo":{"name":"upstream-demo","version":"1"}}}`)
	}))
	defer upstream.Close()
	u, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}

	stateFile := filepath.Join(t.TempDir(), "state.json")
	relayCfg := fmt.Sprintf(`"state_file": %s, "mcp_relays": [
	  {"name": "demo", "ssh_target": "app", "upstream_address": %s, "upstream_token_env": "RELAY_UPSTREAM", "tool_allowlist": ["*"]},
	  {"name": "other", "ssh_target": "app", "upstream_address": %s, "upstream_token_env": "RELAY_UPSTREAM", "tool_allowlist": ["*"]}
	],`, quote(stateFile), quote(u.Host), quote(u.Host))
	e := newEnvWithHostCreateEnv(t, relayCfg, "", map[string]string{"RELAY_UPSTREAM": upstreamToken})
	ts := httptest.NewServer(e.srv.Handler())
	defer ts.Close()

	create := func(name string, scopes ...string) string {
		t.Helper()
		plain, _, err := e.srv.Store().CreateToken(name, 0, scopes...)
		if err != nil {
			t.Fatal(err)
		}
		return plain
	}
	relayOnly := create("relay-only", "/relay/demo/mcp")
	wildcard := create("wildcard", "/relay/*/mcp")
	mcpOnly := create("mcp-only", "/mcp")
	unscoped := create("unscoped")

	check := func(path, token string, want int) {
		t.Helper()
		resp := post(t, ts.URL+path, "", token)
		if want == 0 {
			if resp.StatusCode != http.StatusUnauthorized && resp.StatusCode != http.StatusForbidden {
				t.Fatalf("%s: got %d, want 401 or 403", path, resp.StatusCode)
			}
			return
		}
		if resp.StatusCode != want {
			body, _ := io.ReadAll(resp.Body)
			t.Fatalf("%s: got %d, want %d (%s)", path, resp.StatusCode, want, body)
		}
	}

	check("/mcp", relayOnly, 0)
	check("/relay/demo/mcp", relayOnly, 200)
	check("/relay/other/mcp", relayOnly, 0)

	check("/mcp", wildcard, 0)
	check("/relay/demo/mcp", wildcard, 200)
	check("/relay/other/mcp", wildcard, 200)

	check("/mcp", mcpOnly, 200)
	check("/relay/demo/mcp", mcpOnly, 0)
	check("/relay/other/mcp", mcpOnly, 0)

	// Tokens issued before scopes existed stay unrestricted.
	check("/mcp", unscoped, 200)
	check("/relay/demo/mcp", unscoped, 200)
	check("/relay/other/mcp", unscoped, 200)

	// The owner token is unaffected by PAT scopes.
	check("/relay/other/mcp", authToken, 200)
}
