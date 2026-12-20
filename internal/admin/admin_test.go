package admin

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/yh2237/pve-agent/internal/store"
)

const owner = "owner-token-0123456789abcdef"

type rig struct {
	t   *testing.T
	h   *Handler
	mux *http.ServeMux
	st  *store.Store
	now time.Time
	log *bytes.Buffer
}

func newRig(t *testing.T, withStore, secure bool) *rig {
	t.Helper()
	r := &rig{t: t, now: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC), log: &bytes.Buffer{}}
	if withStore {
		st, _, err := store.Open(filepath.Join(t.TempDir(), "state.json"))
		if err != nil {
			t.Fatal(err)
		}
		st.SetClock(func() time.Time { return r.now })
		r.st = st
	}
	h, err := New(Options{
		OwnerToken: owner, Secure: secure, Store: r.st, OAuthKeyID: "key-now", StaticMCP: true,
		KnownPaths: []string{"/mcp", "/relay/example/mcp"},
		Log:        slog.New(slog.NewTextHandler(r.log, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	h.SetClock(func() time.Time { return r.now })
	r.h = h
	r.mux = http.NewServeMux()
	h.Register(r.mux)
	return r
}

func (r *rig) req(method, path string, form url.Values, cookie *http.Cookie, hdr ...string) *httptest.ResponseRecorder {
	var body *strings.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	} else {
		body = strings.NewReader("")
	}
	req := httptest.NewRequest(method, path, body)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	w := httptest.NewRecorder()
	r.mux.ServeHTTP(w, req)
	return w
}

func sessionCookie(w *httptest.ResponseRecorder) *http.Cookie {
	for _, c := range w.Result().Cookies() {
		if strings.Contains(c.Name, "pve-agent-admin") {
			return c
		}
	}
	return nil
}

func (r *rig) login() *http.Cookie {
	r.t.Helper()
	w := r.req("POST", "/admin/login", url.Values{"token": {owner}}, nil)
	c := sessionCookie(w)
	if w.Code != http.StatusSeeOther || c == nil || c.Value == "" {
		r.t.Fatalf("login: %d %v", w.Code, c)
	}
	return c
}

var csrfRe = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

func (r *rig) csrf(c *http.Cookie) string {
	r.t.Helper()
	w := r.req("GET", Path, nil, c)
	m := csrfRe.FindStringSubmatch(w.Body.String())
	if m == nil {
		r.t.Fatalf("no csrf token on the page:\n%s", w.Body)
	}
	return m[1]
}

func loggedIn(w *httptest.ResponseRecorder) bool {
	return strings.Contains(w.Body.String(), "<h1>MCP tokens</h1>")
}

func TestOnlyTheOwnerTokenSignsIn(t *testing.T) {
	r := newRig(t, true, false)
	pat, _, _ := r.st.CreateToken("cli", 0)
	for _, tok := range []string{"", "wrong", pat, "eyJrIjoiYWNjZXNzIn0.sig", owner + " ", strings.ToUpper(owner)} {
		w := r.req("POST", "/admin/login", url.Values{"token": {tok}}, nil)
		if w.Code != http.StatusUnauthorized || sessionCookie(w) != nil {
			t.Errorf("token %q: %d, cookie %v", tok, w.Code, sessionCookie(w))
		}
		r.now = r.now.Add(time.Minute) // stay under the rate limit
	}
	// A bearer header is not a sign-in either.
	w := r.req("GET", Path, nil, nil, "Authorization", "Bearer "+owner)
	if loggedIn(w) {
		t.Fatal("bearer header opened the admin page")
	}

	c := r.login()
	if !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Secure || c.Path != "/admin" || c.MaxAge != int(SessionTTL.Seconds()) {
		t.Fatalf("cookie attributes: %+v", c)
	}
	if strings.Contains(c.Value, owner) {
		t.Fatal("cookie carries the owner token")
	}
	if w := r.req("GET", Path, nil, c); !loggedIn(w) {
		t.Fatalf("dashboard after login:\n%s", w.Body)
	}
	if strings.Contains(r.log.String(), owner) || strings.Contains(r.log.String(), c.Value) {
		t.Fatal("log contains the owner token or the session")
	}

	s := newRig(t, true, true)
	sc := s.login()
	if sc.Name != "__Host-pve-agent-admin" || !sc.Secure || sc.Path != "/" {
		t.Fatalf("secure cookie: %+v", sc)
	}
}

func TestSessionTamperExpiryLogoutAndRotation(t *testing.T) {
	r := newRig(t, true, false)
	c := r.login()

	tampered := *c
	sid, sig, _ := strings.Cut(c.Value, ".")
	tampered.Value = sid + "x." + sig
	if loggedIn(r.req("GET", Path, nil, &tampered)) {
		t.Error("tampered session accepted")
	}
	forged := *c
	forged.Value = "AAAA." + sig
	if loggedIn(r.req("GET", Path, nil, &forged)) {
		t.Error("forged session accepted")
	}

	// Another owner token (a restart with a rotated token) rejects it.
	other, _ := New(Options{OwnerToken: owner + "-rotated"})
	m := http.NewServeMux()
	other.Register(m)
	req := httptest.NewRequest("GET", Path, nil)
	req.AddCookie(c)
	w := httptest.NewRecorder()
	m.ServeHTTP(w, req)
	if loggedIn(w) {
		t.Error("session survived an owner-token change")
	}

	// Logout ends the session server-side, even if the cookie is kept.
	csrf := r.csrf(c)
	w = r.req("POST", "/admin/logout", url.Values{"csrf": {csrf}}, c)
	if w.Code != http.StatusSeeOther || sessionCookie(w).MaxAge >= 0 {
		t.Fatalf("logout: %d %+v", w.Code, sessionCookie(w))
	}
	if loggedIn(r.req("GET", Path, nil, c)) {
		t.Error("session works after logout")
	}

	// Expiry.
	c = r.login()
	r.now = r.now.Add(SessionTTL - time.Second)
	if !loggedIn(r.req("GET", Path, nil, c)) {
		t.Error("session expired early")
	}
	r.now = r.now.Add(time.Second)
	if loggedIn(r.req("GET", Path, nil, c)) {
		t.Error("expired session accepted")
	}
}

func TestCSRFAndCrossOrigin(t *testing.T) {
	r := newRig(t, true, false)
	c := r.login()
	csrf := r.csrf(c)
	c2 := r.login()
	csrf2 := r.csrf(c2)
	form := func(tok string) url.Values {
		return url.Values{"csrf": {tok}, "name": {"x"}, "expiry": {"never"}}
	}
	for name, w := range map[string]*httptest.ResponseRecorder{
		"missing":        r.req("POST", Path, url.Values{"name": {"x"}, "expiry": {"never"}}, c),
		"wrong":          r.req("POST", Path, form("nope"), c),
		"other session":  r.req("POST", Path, form(csrf2), c),
		"cross-site":     r.req("POST", Path, form(csrf), c, "Sec-Fetch-Site", "cross-site"),
		"foreign origin": r.req("POST", Path, form(csrf), c, "Origin", "https://evil.example"),
		"no session":     r.req("POST", Path, form(csrf), nil),
	} {
		if w.Code == http.StatusOK || strings.Contains(w.Body.String(), "pva_") {
			t.Errorf("%s: %d", name, w.Code)
		}
	}
	if n := len(r.st.Tokens()); n != 0 {
		t.Fatalf("rejected requests created %d tokens", n)
	}
	if w := r.req("POST", Path, form(csrf), c); w.Code != http.StatusOK {
		t.Fatalf("valid request: %d", w.Code)
	}
	// Login and revoke forms are protected the same way.
	if w := r.req("POST", "/admin/login", url.Values{"token": {owner}}, nil, "Sec-Fetch-Site", "cross-site"); w.Code != http.StatusForbidden {
		t.Errorf("cross-site login: %d", w.Code)
	}
}

func TestLoginRateLimit(t *testing.T) {
	r := newRig(t, false, false)
	for range maxFailures {
		r.req("POST", "/admin/login", url.Values{"token": {"wrong"}}, nil)
	}
	w := r.req("POST", "/admin/login", url.Values{"token": {owner}}, nil)
	if w.Code != http.StatusTooManyRequests || sessionCookie(w) != nil {
		t.Fatalf("after %d failures: %d", maxFailures, w.Code)
	}
	r.now = r.now.Add(failureWindow + time.Second)
	r.login()
}

func TestIssueListAndRevokeTokens(t *testing.T) {
	r := newRig(t, true, false)
	c := r.login()
	csrf := r.csrf(c)
	w := r.req("POST", Path, url.Values{"csrf": {csrf}, "name": {"ci <runner>"}, "expiry": {"days"}, "days": {"7"}}, c)
	plain := regexp.MustCompile(`pva_[0-9a-f]{12}_[A-Za-z0-9_-]{43}`).FindString(w.Body.String())
	if w.Code != 200 || plain == "" {
		t.Fatalf("create: %d\n%s", w.Code, w.Body)
	}
	if strings.Contains(w.Body.String(), "ci <runner>") {
		t.Fatal("name not HTML-escaped")
	}
	if w.Header().Get("Location") != "" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("token response is cacheable or redirects")
	}
	tok, err := r.st.VerifyToken(plain)
	if err != nil || tok.Expires == nil || tok.Expires.Sub(r.now) != 7*24*time.Hour {
		t.Fatalf("issued token: %+v %v", tok, err)
	}

	page := r.req("GET", Path, nil, c).Body.String()
	if strings.Contains(page, plain) || strings.Contains(page, tok.Hash) || strings.Contains(page, plain[len(plain)-20:]) {
		t.Fatal("list shows the secret or its hash")
	}
	if !strings.Contains(page, tok.ID) || !strings.Contains(page, "ci &lt;runner&gt;") {
		t.Fatalf("list lacks the token:\n%s", page)
	}
	if strings.Contains(r.log.String(), plain) {
		t.Fatal("log contains the token")
	}

	w = r.req("POST", Path+"/"+tok.ID+"/revoke", url.Values{"csrf": {csrf}}, c)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("revoke: %d %s", w.Code, w.Body)
	}
	if _, err := r.st.VerifyToken(plain); err == nil {
		t.Fatal("revoked token still verifies")
	}
	if w := r.req("POST", Path+"/000000000000/revoke", url.Values{"csrf": {csrf}}, c); w.Code != http.StatusNotFound {
		t.Errorf("unknown token: %d", w.Code)
	}
	for _, bad := range []url.Values{
		{"csrf": {csrf}, "name": {""}, "expiry": {"never"}},
		{"csrf": {csrf}, "name": {"x"}, "expiry": {"days"}, "days": {"0"}},
		{"csrf": {csrf}, "name": {"x"}, "expiry": {"days"}, "days": {"9999"}},
		{"csrf": {csrf}, "name": {"x"}, "expiry": {"forever"}},
	} {
		if w := r.req("POST", Path, bad, c); w.Code != http.StatusBadRequest || strings.Contains(w.Body.String(), "pva_") {
			t.Errorf("%v: %d", bad, w.Code)
		}
	}
}

func TestIssueScopedTokenAndListScopes(t *testing.T) {
	r := newRig(t, true, false)
	c := r.login()
	csrf := r.csrf(c)
	page := r.req("GET", Path, nil, c).Body.String()
	if !strings.Contains(page, `value="/relay/example/mcp"`) || !strings.Contains(page, `value="/mcp"`) {
		t.Fatalf("known paths missing from form:\n%s", page)
	}

	// Comma-separated input, including a wildcard.
	w := r.req("POST", Path, url.Values{
		"csrf": {csrf}, "name": {"relay client"}, "expiry": {"never"},
		"scopes": {"/relay/example/mcp, /relay/*/mcp"},
	}, c)
	plain := regexp.MustCompile(`pva_[0-9a-f]{12}_[A-Za-z0-9_-]{43}`).FindString(w.Body.String())
	if w.Code != 200 || plain == "" {
		t.Fatalf("create scoped token: %d\n%s", w.Code, w.Body)
	}
	tok, err := r.st.VerifyToken(plain)
	if err != nil || len(tok.Scopes) != 2 || tok.Scopes[0] != "/relay/example/mcp" || tok.Scopes[1] != "/relay/*/mcp" {
		t.Fatalf("issued scopes: %+v %v", tok.Scopes, err)
	}
	if !strings.Contains(w.Body.String(), "<code>/relay/example/mcp</code>") || !strings.Contains(w.Body.String(), "<code>/relay/*/mcp</code>") {
		t.Fatalf("new token scopes missing from response:\n%s", w.Body)
	}

	// Checkbox quick pick works too.
	w = r.req("POST", Path, url.Values{
		"csrf": {csrf}, "name": {"quick pick"}, "expiry": {"never"},
		"paths": {"/relay/example/mcp"},
	}, c)
	plain2 := regexp.MustCompile(`pva_[0-9a-f]{12}_[A-Za-z0-9_-]{43}`).FindString(w.Body.String())
	tok2, err := r.st.VerifyToken(plain2)
	if w.Code != 200 || err != nil || len(tok2.Scopes) != 1 || tok2.Scopes[0] != "/relay/example/mcp" {
		t.Fatalf("checkbox scope: %d %+v %v\n%s", w.Code, tok2.Scopes, err, w.Body)
	}

	// The list shows allowed paths, and unscoped tokens are marked as all paths.
	w = r.req("POST", Path, url.Values{"csrf": {csrf}, "name": {"all"}, "expiry": {"never"}}, c)
	if w.Code != 200 {
		t.Fatalf("create unscoped: %d", w.Code)
	}
	list := r.req("GET", Path, nil, c).Body.String()
	if !strings.Contains(list, "<code>/relay/example/mcp</code>") || !strings.Contains(list, "<code>/relay/*/mcp</code>") ||
		!strings.Contains(list, "all paths") {
		t.Fatalf("scope list:\n%s", list)
	}

	// Invalid scopes are rejected before a token is created.
	before := len(r.st.Tokens())
	for _, bad := range []string{"mcp", "/mcp?x=1", "/relay/../mcp", "/relay//mcp", "/mcp/"} {
		w = r.req("POST", Path, url.Values{
			"csrf": {csrf}, "name": {"bad scope"}, "expiry": {"never"}, "scopes": {bad},
		}, c)
		if w.Code != http.StatusBadRequest || strings.Contains(w.Body.String(), "pva_") {
			t.Errorf("scope %q: %d", bad, w.Code)
		}
	}
	if got := len(r.st.Tokens()); got != before {
		t.Fatalf("invalid scope created tokens: %d -> %d", before, got)
	}
}

func TestOAuthGrantsAreListedAndRevocable(t *testing.T) {
	r := newRig(t, true, false)
	live, _ := r.st.CreateGrant("Example Client", "abcd1234", "key-now")
	old, _ := r.st.CreateGrant("Old Client", "ffff0000", "key-before")
	c := r.login()
	page := r.req("GET", Path, nil, c).Body.String()
	if !strings.Contains(page, "Example Client") || !strings.Contains(page, live.ID) || !strings.Contains(page, "owner token changed") {
		t.Fatalf("grants on the page:\n%s", page)
	}
	w := r.req("POST", "/admin/grants/"+live.ID+"/revoke", url.Values{"csrf": {r.csrf(c)}}, c)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("revoke grant: %d", w.Code)
	}
	if r.st.UseGrant(live.ID) || !r.st.UseGrant(old.ID) {
		t.Fatal("wrong grant revoked")
	}
}

func TestWithoutStateFile(t *testing.T) {
	r := newRig(t, false, false)
	c := r.login()
	page := r.req("GET", Path, nil, c)
	if !strings.Contains(page.Body.String(), "No state file is configured") || strings.Contains(page.Body.String(), "Issue token") {
		t.Fatalf("page without store:\n%s", page.Body)
	}
	w := r.req("POST", Path, url.Values{"csrf": {r.csrf(c)}, "name": {"x"}, "expiry": {"never"}}, c)
	if w.Code != http.StatusConflict {
		t.Fatalf("create without store: %d", w.Code)
	}
}

func TestSecurityHeaders(t *testing.T) {
	r := newRig(t, true, false)
	c := r.login()
	for name, w := range map[string]*httptest.ResponseRecorder{
		"login page": r.req("GET", Path, nil, nil),
		"dashboard":  r.req("GET", Path, nil, c),
		"redirect":   r.req("GET", "/admin/", nil, nil),
		"failure":    r.req("POST", "/admin/login", url.Values{"token": {"x"}}, nil),
	} {
		h := w.Header()
		csp := h.Get("Content-Security-Policy")
		if !strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "frame-ancestors 'none'") || strings.Contains(csp, "unsafe-inline") ||
			h.Get("Cache-Control") != "no-store" || h.Get("X-Frame-Options") != "DENY" ||
			h.Get("Referrer-Policy") != "no-referrer" || h.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s headers: %v", name, h)
		}
		if strings.Contains(w.Body.String(), "<script") && !strings.Contains(w.Body.String(), "<script nonce=") {
			t.Errorf("%s has a script without a nonce", name)
		}
	}
	if w := r.req("GET", "/admin", nil, nil); w.Code != http.StatusSeeOther || w.Header().Get("Location") != Path {
		t.Errorf("/admin: %d %q", w.Code, w.Header().Get("Location"))
	}
}
