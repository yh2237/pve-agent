package server

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/yh2237/pve-agent/internal/config"
	"github.com/yh2237/pve-agent/internal/pve"
)

func stateEnv(t *testing.T, extra string) (*env, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "state", "state.json")
	return newEnv(t, `"state_file": `+quote(path)+`, `+extra), path
}

func TestNamedTokensOnMCP(t *testing.T) {
	e, _ := stateEnv(t, "")
	ts := httptest.NewServer(e.srv.Handler())
	defer ts.Close()

	pat, tok, err := e.srv.Store().CreateToken("ci", 0)
	if err != nil {
		t.Fatal(err)
	}
	if resp := post(t, ts.URL+"/mcp", "", pat); resp.StatusCode != 200 {
		t.Fatalf("PAT: %d", resp.StatusCode)
	}
	if resp := post(t, ts.URL+"/mcp", "", "pva_000000000000_"+strings.Repeat("A", 43)); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unknown PAT: %d", resp.StatusCode)
	}
	if err := e.srv.Store().RevokeToken(tok.ID); err != nil {
		t.Fatal(err)
	}
	if resp := post(t, ts.URL+"/mcp", "", pat); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked PAT: %d", resp.StatusCode)
	}
	// The owner token still works by default.
	if resp := post(t, ts.URL+"/mcp", "", authToken); resp.StatusCode != 200 {
		t.Fatalf("static token: %d", resp.StatusCode)
	}
}

func TestPATUserIDAndScope(t *testing.T) {
	e, _ := stateEnv(t, "")
	pat, tok, _ := e.srv.Store().CreateToken("laptop", 0)
	v := BearerVerifier(authToken, true, e.srv.Store(), nil)
	info, err := v(t.Context(), pat, nil)
	if err != nil || info.UserID != "pat:laptop#"+tok.ID || len(info.Scopes) != 1 || info.Scopes[0] != "mcp" {
		t.Fatalf("token info: %+v %v", info, err)
	}
	// Without a store, PAT-shaped tokens are refused (not passed to OAuth).
	if _, err := BearerVerifier(authToken, true, nil, nil)(t.Context(), pat, nil); err == nil {
		t.Fatal("PAT accepted without a store")
	}
}

func TestStaticTokenCanBeTurnedOff(t *testing.T) {
	e, _ := stateEnv(t, `"allow_static_token_mcp": false,`)
	ts := httptest.NewServer(e.srv.Handler())
	defer ts.Close()
	if resp := post(t, ts.URL+"/mcp", "", authToken); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("static token on /mcp: %d", resp.StatusCode)
	}
	pat, _, _ := e.srv.Store().CreateToken("ci", 0)
	if resp := post(t, ts.URL+"/mcp", "", pat); resp.StatusCode != 200 {
		t.Fatalf("PAT: %d", resp.StatusCode)
	}
	// The owner token still opens the admin page.
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.PostForm(ts.URL+"/admin/login", url.Values{"token": {authToken}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || len(resp.Cookies()) == 0 {
		t.Fatalf("admin login: %d", resp.StatusCode)
	}
	// A PAT does not.
	resp, _ = c.PostForm(ts.URL+"/admin/login", url.Values{"token": {pat}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("admin login with a PAT: %d", resp.StatusCode)
	}
}

// TestOAuthConnectionRevokedFromAdminPage runs the whole OAuth flow, then
// revokes the connection on the admin page and checks /mcp refuses it.
func TestOAuthConnectionRevokedFromAdminPage(t *testing.T) {
	e, path := stateEnv(t, `"public_url": "https://pve-mcp.example.com",`)
	ts := httptest.NewServer(e.srv.Handler())
	defer ts.Close()
	const host = "pve-mcp.example.com"
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	send := func(method, path string, form url.Values, ctype string, body string, cookie *http.Cookie) *http.Response {
		t.Helper()
		var req *http.Request
		if form != nil {
			req, _ = http.NewRequest(method, ts.URL+path, strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		} else {
			req, _ = http.NewRequest(method, ts.URL+path, strings.NewReader(body))
			if ctype != "" {
				req.Header.Set("Content-Type", ctype)
			}
		}
		req.Host = host
		if cookie != nil {
			req.AddCookie(cookie)
		}
		resp, err := noRedirect.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { resp.Body.Close() })
		return resp
	}
	readAll := func(resp *http.Response) string {
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}

	// Register, consent with the owner token, exchange the code.
	resp := send("POST", "/oauth/register", nil, "application/json", `{"redirect_uris":["https://client.example/cb"],"client_name":"Agent App","token_endpoint_auth_method":"none"}`, nil)
	var reg struct {
		ClientID string `json:"client_id"`
	}
	json.NewDecoder(resp.Body).Decode(&reg)
	verifier := strings.Repeat("v", 50)
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{"response_type": {"code"}, "client_id": {reg.ClientID}, "redirect_uri": {"https://client.example/cb"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"}, "state": {"s"}}
	page := readAll(send("GET", "/oauth/authorize?"+q.Encode(), nil, "", "", nil))
	m := regexp.MustCompile(`name="request" value="([^"]+)"`).FindStringSubmatch(page)
	if m == nil {
		t.Fatalf("consent page:\n%s", page)
	}
	resp = send("POST", "/oauth/authorize", url.Values{"request": {m[1]}, "password": {authToken}, "action": {"approve"}}, "", "", nil)
	loc, _ := url.Parse(resp.Header.Get("Location"))
	code := loc.Query().Get("code")
	resp = send("POST", "/oauth/token", url.Values{"grant_type": {"authorization_code"}, "code": {code}, "client_id": {reg.ClientID},
		"code_verifier": {verifier}, "redirect_uri": {"https://client.example/cb"}}, "", "", nil)
	var tk struct {
		Access  string `json:"access_token"`
		Refresh string `json:"refresh_token"`
	}
	json.NewDecoder(resp.Body).Decode(&tk)
	if tk.Access == "" {
		t.Fatalf("token exchange failed: %d", resp.StatusCode)
	}
	if r := post(t, ts.URL+"/mcp", host, tk.Access); r.StatusCode != 200 {
		t.Fatalf("OAuth access token: %d", r.StatusCode)
	}
	grants := e.srv.Store().Grants()
	if len(grants) != 1 || grants[0].ClientName != "Agent App" {
		t.Fatalf("grants: %+v", grants)
	}

	// Admin page: sign in, see the connection, revoke it.
	resp = send("POST", "/admin/login", url.Values{"token": {authToken}}, "", "", nil)
	var session *http.Cookie
	for _, c := range resp.Cookies() {
		session = c
	}
	if session == nil || session.Name != "__Host-pve-agent-admin" || !session.Secure {
		t.Fatalf("admin cookie: %+v", session)
	}
	dash := readAll(send("GET", "/admin/tokens", nil, "", "", session))
	if !strings.Contains(dash, "Agent App") || !strings.Contains(dash, grants[0].ID) {
		t.Fatalf("dashboard lacks the connection:\n%s", dash)
	}
	csrf := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(dash)[1]
	resp = send("POST", "/admin/grants/"+grants[0].ID+"/revoke", url.Values{"csrf": {csrf}}, "", "", session)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("revoke: %d", resp.StatusCode)
	}
	if r := post(t, ts.URL+"/mcp", host, tk.Access); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("access token after revocation: %d", r.StatusCode)
	}
	resp = send("POST", "/oauth/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tk.Refresh}, "client_id": {reg.ClientID}}, "", "", nil)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("refresh after revocation: %d", resp.StatusCode)
	}

	// Restart on the same state file: still revoked.
	e2 := newEnv(t, `"state_file": `+quote(path)+`, "public_url": "https://pve-mcp.example.com",`)
	ts2 := httptest.NewServer(e2.srv.Handler())
	defer ts2.Close()
	if r := post(t, ts2.URL+"/mcp", host, tk.Access); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("access token after restart: %d", r.StatusCode)
	}
}

func TestDamagedStateFileStopsStartup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(path, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Parse([]byte(`{"state_file": `+quote(path)+`,
	  "hosts":[{"name":"node1","url":"https://127.0.0.1:1","token_id":"a@pve!t","token_secret_env":"S1"}]}`),
		func(k string) string {
			return map[string]string{"PVE_AGENT_AUTH_TOKEN": authToken, "S1": "secret"}[k]
		})
	if err != nil {
		t.Fatal(err)
	}
	_, err = New(cfg, "test", slog.New(slog.DiscardHandler), map[string]*pve.Client{})
	if err == nil || !strings.Contains(err.Error(), "damaged") {
		t.Fatalf("want damaged state file error, got %v", err)
	}
	if b, _ := os.ReadFile(path); string(b) != "{broken" {
		t.Fatal("damaged state file was overwritten")
	}
}
