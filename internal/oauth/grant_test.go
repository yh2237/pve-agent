package oauth

import (
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yh2237/pve-agent/internal/store"
)

const (
	testIssuer = "https://mcp.example.com"
	testSecret = "owner-secret-0123456789abcdef"
	testCB     = "https://client.example/cb"
)

type rig struct {
	t    *testing.T
	path string
	now  time.Time
	st   *store.Store
	s    *Server
	mux  *http.ServeMux
	cid  string
}

// newRig starts an authorization server backed by the state file at path
// (a restart when the file exists).
func newRig(t *testing.T, path string) *rig {
	t.Helper()
	r := &rig{t: t, path: path, now: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)}
	r.s = newTestServer(t, testIssuer, testSecret, &r.now)
	if path != "" {
		st, _, err := store.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		st.SetClock(func() time.Time { return r.now })
		r.st = st
		r.s.UseStore(st)
	}
	r.mux = http.NewServeMux()
	r.s.Register(r.mux, http.NewCrossOriginProtection())
	return r
}

func (r *rig) do(method, path string, body url.Values, jsonBody string) *httptest.ResponseRecorder {
	var req *http.Request
	if jsonBody != "" {
		req = httptest.NewRequest(method, path, strings.NewReader(jsonBody))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(method, path, strings.NewReader(body.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	w := httptest.NewRecorder()
	r.mux.ServeHTTP(w, req)
	return w
}

func (r *rig) register() string {
	r.t.Helper()
	w := r.do("POST", "/oauth/register", nil, `{"redirect_uris":["`+testCB+`"],"client_name":"Test Client","token_endpoint_auth_method":"none"}`)
	var out struct {
		ClientID string `json:"client_id"`
	}
	if w.Code != http.StatusCreated || json.Unmarshal(w.Body.Bytes(), &out) != nil {
		r.t.Fatalf("register: %d %s", w.Code, w.Body)
	}
	r.cid = out.ClientID
	return out.ClientID
}

type tokens struct {
	Access  string `json:"access_token"`
	Refresh string `json:"refresh_token"`
	Error   string `json:"error"`
}

// connect runs the code exchange (the consent step is signed directly).
func (r *rig) connect() tokens {
	r.t.Helper()
	verifier := "verifier-0123456789-0123456789-0123456789"
	sum := sha256.Sum256([]byte(verifier))
	code := r.s.sign(claims{Kind: kindCode, Client: r.cid, Redirect: testCB, Challenge: b64.EncodeToString(sum[:]), Expires: r.now.Add(codeTTL).Unix()})
	w := r.do("POST", "/oauth/token", url.Values{"grant_type": {"authorization_code"}, "code": {code}, "client_id": {r.cid}, "code_verifier": {verifier}, "redirect_uri": {testCB}}, "")
	var tk tokens
	json.Unmarshal(w.Body.Bytes(), &tk)
	if w.Code != 200 || tk.Access == "" || tk.Refresh == "" {
		r.t.Fatalf("code exchange: %d %s", w.Code, w.Body)
	}
	return tk
}

func (r *rig) refresh(rt string) (tokens, int) {
	w := r.do("POST", "/oauth/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}, "client_id": {r.cid}}, "")
	var tk tokens
	json.Unmarshal(w.Body.Bytes(), &tk)
	return tk, w.Code
}

func (r *rig) accepts(access string) bool {
	_, err := r.s.VerifyAccessToken(access)
	return err == nil
}

func TestGrantIsRecordedAndRevokesBothTokens(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	r := newRig(t, path)
	r.register()
	tk := r.connect()

	grants := r.st.Grants()
	if len(grants) != 1 || grants[0].ClientName != "Test Client" || grants[0].KeyID != r.s.KeyID() || grants[0].Revoked != nil {
		t.Fatalf("grants: %+v", grants)
	}
	g := grants[0]
	info, err := r.s.VerifyAccessToken(tk.Access)
	if err != nil || !strings.Contains(info.UserID, "grant-"+g.ID) {
		t.Fatalf("access: %+v %v", info, err)
	}
	// Refresh keeps the refresh token (no rotation) and stays on the grant.
	tk2, code := r.refresh(tk.Refresh)
	if code != 200 || tk2.Refresh != tk.Refresh || !r.accepts(tk2.Access) {
		t.Fatalf("refresh: %d %+v", code, tk2)
	}
	if len(r.st.Grants()) != 1 {
		t.Fatal("refresh created another grant")
	}

	if err := r.st.RevokeGrant(g.ID); err != nil {
		t.Fatal(err)
	}
	if r.accepts(tk.Access) || r.accepts(tk2.Access) {
		t.Fatal("access token works after its grant was revoked")
	}
	if _, code := r.refresh(tk.Refresh); code != http.StatusBadRequest {
		t.Fatalf("refresh after revocation: %d", code)
	}

	// Restart: still revoked.
	r2 := newRig(t, path)
	r2.cid = r.cid
	if r2.accepts(tk2.Access) {
		t.Fatal("access token works again after restart")
	}
	if _, code := r2.refresh(tk.Refresh); code != http.StatusBadRequest {
		t.Fatalf("refresh after restart: %d", code)
	}
}

func TestRFC7009RevocationIsPersistent(t *testing.T) {
	for _, which := range []string{"access", "refresh"} {
		t.Run(which, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "state.json")
			r := newRig(t, path)
			r.register()
			tk := r.connect()
			tok := tk.Access
			if which == "refresh" {
				tok = tk.Refresh
			}
			w := r.do("POST", "/oauth/revoke", url.Values{"token": {tok}, "client_id": {r.cid}}, "")
			if w.Code != 200 {
				t.Fatalf("revoke: %d %s", w.Code, w.Body)
			}
			if g := r.st.Grants(); len(g) != 1 || g[0].Revoked == nil {
				t.Fatalf("grant not revoked: %+v", g)
			}
			r2 := newRig(t, path)
			r2.cid = r.cid
			if r2.accepts(tk.Access) {
				t.Error("access token accepted after revocation and restart")
			}
			if _, code := r2.refresh(tk.Refresh); code != http.StatusBadRequest {
				t.Errorf("refresh token accepted after revocation and restart: %d", code)
			}
		})
	}
}

func TestLegacyRefreshTokenIsMigrated(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	r := newRig(t, path)
	r.register()
	// Tokens from before grants existed carry no grant ID.
	legacyRefresh := r.s.sign(claims{Kind: kindRefresh, Client: r.cid})
	legacyAccess := r.s.sign(claims{Kind: kindAccess, Client: r.cid, Expires: r.now.Add(accessTTL).Unix()})
	if !r.accepts(legacyAccess) {
		t.Fatal("legacy access token rejected before it expires")
	}

	tk, code := r.refresh(legacyRefresh)
	if code != 200 || tk.Refresh != legacyRefresh {
		t.Fatalf("legacy refresh: %d %+v (the refresh token must not rotate)", code, tk)
	}
	if _, code := r.refresh(legacyRefresh); code != 200 {
		t.Fatalf("second legacy refresh: %d", code)
	}
	grants := r.st.Grants()
	if len(grants) != 1 || grants[0].LegacyRefresh == "" {
		t.Fatalf("want one imported grant, got %+v", grants)
	}
	info, err := r.s.VerifyAccessToken(tk.Access)
	if err != nil || !strings.Contains(info.UserID, "grant-"+grants[0].ID) {
		t.Fatalf("access from a migrated refresh token: %+v %v", info, err)
	}

	// Revoking the imported grant ends the legacy refresh token for good.
	if err := r.st.RevokeGrant(grants[0].ID); err != nil {
		t.Fatal(err)
	}
	r2 := newRig(t, path)
	r2.cid = r.cid
	if _, code := r2.refresh(legacyRefresh); code != http.StatusBadRequest {
		t.Fatalf("legacy refresh after revocation and restart: %d", code)
	}
	if r2.accepts(tk.Access) {
		t.Fatal("access token of the revoked imported grant accepted")
	}
	if len(r2.st.Grants()) != 1 {
		t.Fatal("revoked legacy token created a new grant")
	}
}

func TestLegacyRefreshRevokedThroughRFC7009(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	r := newRig(t, path)
	r.register()
	legacyRefresh := r.s.sign(claims{Kind: kindRefresh, Client: r.cid})
	w := r.do("POST", "/oauth/revoke", url.Values{"token": {legacyRefresh}, "client_id": {r.cid}}, "")
	if w.Code != 200 {
		t.Fatalf("revoke: %d", w.Code)
	}
	r2 := newRig(t, path)
	r2.cid = r.cid
	if _, code := r2.refresh(legacyRefresh); code != http.StatusBadRequest {
		t.Fatalf("legacy refresh revoked via RFC 7009 works after restart: %d", code)
	}
}

func TestGrantTokensNeedTheStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	r := newRig(t, path)
	r.register()
	tk := r.connect()
	// Same owner token and issuer, but the state file is gone from the
	// config: grant-bound tokens cannot be checked, so they are refused.
	bare := newRig(t, "")
	bare.cid = r.cid
	if bare.accepts(tk.Access) {
		t.Error("grant-bound access token accepted without a store")
	}
	if _, code := bare.refresh(tk.Refresh); code != http.StatusBadRequest {
		t.Errorf("grant-bound refresh accepted without a store: %d", code)
	}
	// Without a store the server still works as before (no grants).
	tk2 := bare.connect()
	if !bare.accepts(tk2.Access) {
		t.Error("stateless access token rejected")
	}
}

func TestKeyIDFollowsOwnerToken(t *testing.T) {
	now := time.Now()
	a := newTestServer(t, testIssuer, testSecret, &now)
	b := newTestServer(t, testIssuer, testSecret+"-rotated", &now)
	if a.KeyID() == "" || a.KeyID() == b.KeyID() {
		t.Fatalf("key ids: %q %q", a.KeyID(), b.KeyID())
	}
	if strings.Contains(testSecret, a.KeyID()) {
		t.Fatal("key id leaks the secret")
	}
}
