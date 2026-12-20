// Package oauth is a minimal OAuth 2.1 authorization server for a single
// owner, so remote MCP clients that only speak OAuth (such as Gemini) can
// connect. The owner approves a client by entering the server's auth token
// on the consent page.
//
// Client registrations, authorization codes and tokens are HMAC-signed with
// a key derived from the auth token, so they survive restarts, and changing
// the auth token invalidates everything. With a state store (UseStore) every
// authorization-code exchange records a grant, the grant ID is signed into
// the refresh token and every access token issued from it, and revoking the
// grant (admin page or RFC 7009) ends both, persistently. Without a store
// (or for tokens issued before grants existed) revocations are kept in
// memory only. Single-use codes are always tracked in memory.
//
// Ported from sh-mcp (internal/oauth) so both servers behave the same behind
// a tunnel or reverse proxy; only the names and the key-derivation label
// differ.
package oauth

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/oauthex"

	"github.com/yh2237/pve-agent/internal/store"
)

const (
	Scope = "mcp"

	codeTTL    = 2 * time.Minute
	requestTTL = 10 * time.Minute
	accessTTL  = time.Hour

	maxFailures   = 5
	failureWindow = time.Minute

	kindClient  = "client"
	kindRequest = "request"
	kindCode    = "code"
	kindAccess  = "access"
	kindRefresh = "refresh"

	authNone   = "none"
	authBasic  = "client_secret_basic"
	authPost   = "client_secret_post"
	pathPrefix = "/oauth"
)

type Server struct {
	issuer   string
	resource string
	// resourcePaths are the protected resource paths under issuer, starting
	// with the primary MCP path. Relays add their own paths.
	resourcePaths []string
	access        string
	owner         [32]byte
	key           []byte
	keyID         string
	now           func() time.Time
	store         *store.Store

	mu        sync.Mutex
	usedCodes map[string]time.Time
	revoked   map[string]time.Time
	failures  []time.Time
}

// New returns an authorization server for the MCP endpoint at
// publicURL+mcpPath. ownerSecret is both the consent password and the root of
// the signing key. access describes what an approved client may do, for the
// consent page.
func New(publicURL *url.URL, mcpPath, ownerSecret, access string) (*Server, error) {
	issuer := strings.TrimRight(publicURL.String(), "/")
	// The issuer is part of the key so that two servers sharing an auth token
	// (say a read-only and a full one) do not accept each other's tokens.
	key, err := hkdf.Key(sha256.New, []byte(ownerSecret), []byte("pve-agent oauth"), "token signing v2\x00"+issuer, 32)
	if err != nil {
		return nil, err
	}
	kid := sha256.Sum256(append([]byte("key id\x00"), key...))
	return &Server{
		issuer:        issuer,
		resource:      issuer + mcpPath,
		resourcePaths: []string{mcpPath},
		access:        access,
		owner:         sha256.Sum256([]byte(ownerSecret)),
		key:           key,
		keyID:         fmt.Sprintf("%x", kid[:6]),
		now:           time.Now,
		usedCodes:     map[string]time.Time{},
		revoked:       map[string]time.Time{},
	}, nil
}

// AddResource registers another protected resource path under the same issuer
// (for example a relay path such as /relay/name/mcp). Call it before Register.
func (s *Server) AddResource(path string) {
	if path == "" || !strings.HasPrefix(path, "/") || slices.Contains(s.resourcePaths, path) {
		return
	}
	s.resourcePaths = append(s.resourcePaths, path)
}

// UseStore records grants in st, making connections listable and their
// revocation persistent. Call it before serving.
func (s *Server) UseStore(st *store.Store) { s.store = st }

// KeyID identifies the current signing key; grants recorded under another
// key belong to an earlier owner token and no longer work.
func (s *Server) KeyID() string { return s.keyID }

// SetClock replaces time.Now (tests).
func (s *Server) SetClock(now func() time.Time) { s.now = now }

func (s *Server) Resource() string { return s.resource }

// ResourceMetadataURL is the RFC 9728 metadata location advertised in
// WWW-Authenticate challenges for the primary MCP path.
func (s *Server) ResourceMetadataURL() string {
	u, _ := url.Parse(s.resource)
	return s.ResourceMetadataURLFor(u.Path)
}

// ResourceMetadataURLFor returns the RFC 9728 metadata location for a
// protected resource path under this issuer (e.g. /relay/name/mcp).
func (s *Server) ResourceMetadataURLFor(path string) string {
	return s.issuer + "/.well-known/oauth-protected-resource" + path
}

func (s *Server) Register(mux *http.ServeMux, csrf *http.CrossOriginProtection) {
	prmFor := func(path string) http.Handler {
		return auth.ProtectedResourceMetadataHandler(&oauthex.ProtectedResourceMetadata{
			Resource:               s.issuer + path,
			AuthorizationServers:   []string{s.issuer},
			ScopesSupported:        []string{Scope},
			BearerMethodsSupported: []string{"header"},
			ResourceName:           "pve-agent",
		})
	}
	// The root location advertises the primary resource for compatibility;
	// path-specific metadata is served for every registered resource.
	mux.Handle("/.well-known/oauth-protected-resource", prmFor(s.resourcePaths[0]))
	for _, path := range s.resourcePaths {
		mux.Handle("/.well-known/oauth-protected-resource"+path, prmFor(path))
	}
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", s.metadata)
	mux.HandleFunc("POST "+pathPrefix+"/register", s.register)
	mux.HandleFunc("GET "+pathPrefix+"/authorize", s.authorizeForm)
	mux.Handle("POST "+pathPrefix+"/authorize", csrf.Handler(http.HandlerFunc(s.authorizeSubmit)))
	mux.HandleFunc("POST "+pathPrefix+"/token", s.token)
	mux.HandleFunc("POST "+pathPrefix+"/revoke", s.revoke)
}

func (s *Server) metadata(w http.ResponseWriter, _ *http.Request) {
	methods := []string{authNone, authBasic, authPost}
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                     s.issuer,
		"authorization_endpoint":                     s.issuer + pathPrefix + "/authorize",
		"token_endpoint":                             s.issuer + pathPrefix + "/token",
		"registration_endpoint":                      s.issuer + pathPrefix + "/register",
		"revocation_endpoint":                        s.issuer + pathPrefix + "/revoke",
		"response_types_supported":                   []string{"code"},
		"grant_types_supported":                      []string{"authorization_code", "refresh_token"},
		"code_challenge_methods_supported":           []string{"S256"},
		"token_endpoint_auth_methods_supported":      methods,
		"revocation_endpoint_auth_methods_supported": methods,
		"scopes_supported":                           []string{Scope},
	})
}

// claims is the payload of every signed value; Kind keeps one kind from
// being accepted as another.
type claims struct {
	Kind       string   `json:"k"`
	ID         string   `json:"id,omitempty"`
	Client     string   `json:"c,omitempty"`
	Name       string   `json:"n,omitempty"`
	Redirects  []string `json:"rs,omitempty"`
	AuthMethod string   `json:"am,omitempty"`
	Redirect   string   `json:"r,omitempty"`
	Challenge  string   `json:"pc,omitempty"`
	State      string   `json:"st,omitempty"`
	// Grant ties refresh and access tokens to a recorded grant ("" for
	// tokens issued without a store, or before grants existed).
	Grant   string `json:"g,omitempty"`
	Issued  int64  `json:"iat"`
	Expires int64  `json:"exp,omitempty"`
}

var b64 = base64.RawURLEncoding

func (s *Server) sign(c claims) string {
	c.Issued = s.now().Unix()
	if c.ID == "" {
		c.ID = randomID()
	}
	payload, _ := json.Marshal(c)
	p := b64.EncodeToString(payload)
	return p + "." + b64.EncodeToString(s.mac(p))
}

func (s *Server) mac(data string) []byte {
	m := hmac.New(sha256.New, s.key)
	m.Write([]byte(data))
	return m.Sum(nil)
}

var errInvalid = errors.New("invalid or expired")

func (s *Server) verify(token, kind string) (*claims, error) {
	p, sig, ok := strings.Cut(token, ".")
	if !ok {
		return nil, errInvalid
	}
	got, err := b64.DecodeString(sig)
	if err != nil || !hmac.Equal(got, s.mac(p)) {
		return nil, errInvalid
	}
	payload, err := b64.DecodeString(p)
	if err != nil {
		return nil, errInvalid
	}
	var c claims
	if json.Unmarshal(payload, &c) != nil || c.Kind != kind {
		return nil, errInvalid
	}
	if c.Expires != 0 && s.now().Unix() >= c.Expires {
		return nil, errInvalid
	}
	return &c, nil
}

func (s *Server) clientSecret(clientID string) string {
	return b64.EncodeToString(s.mac("client-secret:" + clientID))
}

func randomID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return b64.EncodeToString(b[:])
}

func (s *Server) VerifyAccessToken(token string) (*auth.TokenInfo, error) {
	c, err := s.verify(token, kindAccess)
	if err != nil {
		return nil, auth.ErrInvalidToken
	}
	client, err := s.verify(c.Client, kindClient)
	if err != nil {
		return nil, auth.ErrInvalidToken
	}
	user := fmt.Sprintf("oauth:%s#%s", client.Name, client.ID[:8])
	if c.Grant != "" {
		// A grant ID can only be checked against the store; without it the
		// token is refused rather than trusted.
		if s.store == nil || !s.store.UseGrant(c.Grant) {
			return nil, auth.ErrInvalidToken
		}
		user = fmt.Sprintf("oauth:%s#grant-%s", client.Name, c.Grant)
	} else if s.isRevoked(c.ID) {
		return nil, auth.ErrInvalidToken
	}
	return &auth.TokenInfo{
		Scopes:     []string{Scope},
		Expiration: time.Unix(c.Expires, 0),
		UserID:     user,
	}, nil
}

// clientRef is a short, non-secret label for a registered client.
func clientRef(client *claims) string { return client.ID[:8] }

// refreshGrant checks a refresh token's grant and returns the grant ID to
// put into new access tokens. A pre-grant (legacy) refresh token is mapped
// to a grant record on first use when a store is present, so it becomes
// listable and revocable; the token itself is not rotated.
func (s *Server) refreshGrant(c, client *claims) (string, bool) {
	if c.Grant != "" {
		return c.Grant, s.store != nil && s.store.UseGrant(c.Grant)
	}
	if s.isRevoked(c.ID) {
		return "", false
	}
	if s.store == nil {
		return "", true
	}
	g, err := s.store.LegacyGrant(c.ID, client.Name, clientRef(client), s.keyID)
	if err != nil || !s.store.UseGrant(g.ID) {
		return "", false
	}
	return g.ID, true
}

func (s *Server) isRevoked(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.revoked[id]
	return ok
}

// --- Dynamic client registration (RFC 7591) ---

func (s *Server) register(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RedirectURIs []string `json:"redirect_uris"`
		ClientName   string   `json:"client_name"`
		AuthMethod   string   `json:"token_endpoint_auth_method"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_client_metadata", "body must be JSON client metadata")
		return
	}
	if len(req.RedirectURIs) == 0 || len(req.RedirectURIs) > 10 {
		oauthError(w, http.StatusBadRequest, "invalid_redirect_uri", "1 to 10 redirect_uris are required")
		return
	}
	for _, u := range req.RedirectURIs {
		if err := checkRedirectURI(u); err != nil {
			oauthError(w, http.StatusBadRequest, "invalid_redirect_uri", err.Error())
			return
		}
	}
	if req.AuthMethod == "" {
		req.AuthMethod = authBasic
	}
	if !slices.Contains([]string{authNone, authBasic, authPost}, req.AuthMethod) {
		oauthError(w, http.StatusBadRequest, "invalid_client_metadata", "unsupported token_endpoint_auth_method")
		return
	}
	name := strings.TrimSpace(req.ClientName)
	if name == "" {
		name = "unnamed client"
	}
	name = truncate(name, 80)
	clientID := s.sign(claims{Kind: kindClient, Name: name, Redirects: req.RedirectURIs, AuthMethod: req.AuthMethod})
	resp := map[string]any{
		"client_id":                  clientID,
		"client_id_issued_at":        s.now().Unix(),
		"client_name":                name,
		"redirect_uris":              req.RedirectURIs,
		"token_endpoint_auth_method": req.AuthMethod,
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"},
		"scope":                      Scope,
	}
	if req.AuthMethod != authNone {
		resp["client_secret"] = s.clientSecret(clientID)
		resp["client_secret_expires_at"] = 0
	}
	writeJSON(w, http.StatusCreated, resp)
}

// checkRedirectURI allows https, http on loopback (native apps) and private
// URI schemes, and rejects schemes that run code or read local files.
func checkRedirectURI(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Fragment != "" {
		return fmt.Errorf("invalid redirect_uri %q", raw)
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		if u.Host == "" {
			return fmt.Errorf("invalid redirect_uri %q", raw)
		}
	case "http":
		h := u.Hostname()
		if h != "localhost" && h != "127.0.0.1" && h != "::1" {
			return fmt.Errorf("http redirect_uri must be on localhost: %q", raw)
		}
	case "javascript", "data", "file", "vbscript", "blob", "about":
		return fmt.Errorf("redirect_uri scheme not allowed: %q", raw)
	}
	return nil
}

// --- Authorization endpoint ---

type authzError struct {
	code, desc string
}

func (s *Server) authorizeForm(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	client, redirect, err := s.clientAndRedirect(q.Get("client_id"), q.Get("redirect_uri"))
	if err != nil {
		// Without a trusted redirect_uri, errors must not be redirected.
		s.renderError(w, http.StatusBadRequest, err.Error())
		return
	}
	state := q.Get("state")
	if e := s.checkAuthzRequest(q); e != nil {
		redirectWith(w, r, redirect, url.Values{"error": {e.code}, "error_description": {e.desc}, "state": {state}, "iss": {s.issuer}})
		return
	}
	req := s.sign(claims{
		Kind:      kindRequest,
		Client:    q.Get("client_id"),
		Redirect:  redirect,
		Challenge: q.Get("code_challenge"),
		State:     state,
		Expires:   s.now().Add(requestTTL).Unix(),
	})
	s.renderConsent(w, http.StatusOK, client.Name, redirect, req, "")
}

func (s *Server) clientAndRedirect(clientID, redirect string) (*claims, string, error) {
	client, err := s.verify(clientID, kindClient)
	if err != nil {
		return nil, "", errors.New("unknown client_id; register the client again")
	}
	if redirect == "" {
		if len(client.Redirects) != 1 {
			return nil, "", errors.New("redirect_uri is required")
		}
		return client, client.Redirects[0], nil
	}
	if !slices.Contains(client.Redirects, redirect) {
		return nil, "", errors.New("redirect_uri is not registered for this client")
	}
	return client, redirect, nil
}

func (s *Server) checkAuthzRequest(q url.Values) *authzError {
	if q.Get("response_type") != "code" {
		return &authzError{"unsupported_response_type", "only response_type=code is supported"}
	}
	if q.Get("code_challenge") == "" || q.Get("code_challenge_method") != "S256" {
		return &authzError{"invalid_request", "PKCE with code_challenge_method=S256 is required"}
	}
	if res := q.Get("resource"); res != "" && !s.validResource(res) {
		return &authzError{"invalid_target", "unknown resource"}
	}
	return nil
}

func (s *Server) validResource(res string) bool {
	res = strings.TrimRight(res, "/")
	if res == s.issuer {
		return true
	}
	for _, path := range s.resourcePaths {
		if res == strings.TrimRight(s.issuer+path, "/") {
			return true
		}
	}
	return false
}

func (s *Server) authorizeSubmit(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		s.renderError(w, http.StatusBadRequest, "invalid form")
		return
	}
	req, err := s.verify(r.PostForm.Get("request"), kindRequest)
	if err != nil {
		s.renderError(w, http.StatusBadRequest, "this approval page has expired; start the connection again from the client")
		return
	}
	client, err := s.verify(req.Client, kindClient)
	if err != nil {
		s.renderError(w, http.StatusBadRequest, "unknown client")
		return
	}
	if r.PostForm.Get("action") != "approve" {
		redirectWith(w, r, req.Redirect, url.Values{"error": {"access_denied"}, "state": {req.State}, "iss": {s.issuer}})
		return
	}
	if !s.allowAttempt() {
		s.renderConsent(w, http.StatusTooManyRequests, client.Name, req.Redirect, r.PostForm.Get("request"),
			"Too many wrong attempts. Wait a minute and try again.")
		return
	}
	got := sha256.Sum256([]byte(r.PostForm.Get("password")))
	if subtle.ConstantTimeCompare(got[:], s.owner[:]) != 1 {
		s.recordFailure()
		s.renderConsent(w, http.StatusUnauthorized, client.Name, req.Redirect, r.PostForm.Get("request"), "Wrong token.")
		return
	}
	code := s.sign(claims{
		Kind:      kindCode,
		Client:    req.Client,
		Redirect:  req.Redirect,
		Challenge: req.Challenge,
		Expires:   s.now().Add(codeTTL).Unix(),
	})
	redirectWith(w, r, req.Redirect, url.Values{"code": {code}, "state": {req.State}, "iss": {s.issuer}})
}

func (s *Server) allowAttempt() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	cutoff := s.now().Add(-failureWindow)
	s.failures = slices.DeleteFunc(s.failures, func(t time.Time) bool { return t.Before(cutoff) })
	return len(s.failures) < maxFailures
}

func (s *Server) recordFailure() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failures = append(s.failures, s.now())
}

func redirectWith(w http.ResponseWriter, r *http.Request, redirect string, params url.Values) {
	u, err := url.Parse(redirect)
	if err != nil {
		http.Error(w, "invalid redirect_uri", http.StatusBadRequest)
		return
	}
	q := u.Query()
	for k, v := range params {
		if len(v) > 0 && v[0] != "" {
			q.Set(k, v[0])
		}
	}
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

// --- Token endpoint ---

func (s *Server) token(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_request", "invalid form body")
		return
	}
	client, clientID, ok := s.authenticateClient(w, r)
	if !ok {
		return
	}
	if res := r.PostForm.Get("resource"); res != "" && !s.validResource(res) {
		oauthError(w, http.StatusBadRequest, "invalid_target", "unknown resource")
		return
	}
	switch r.PostForm.Get("grant_type") {
	case "authorization_code":
		code, err := s.verify(r.PostForm.Get("code"), kindCode)
		if err != nil || code.Client != clientID {
			oauthError(w, http.StatusBadRequest, "invalid_grant", "invalid or expired code")
			return
		}
		if ru := r.PostForm.Get("redirect_uri"); ru != "" && ru != code.Redirect {
			oauthError(w, http.StatusBadRequest, "invalid_grant", "redirect_uri does not match")
			return
		}
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if subtle.ConstantTimeCompare([]byte(b64.EncodeToString(sum[:])), []byte(code.Challenge)) != 1 {
			oauthError(w, http.StatusBadRequest, "invalid_grant", "code_verifier does not match")
			return
		}
		if !s.useCode(code) {
			oauthError(w, http.StatusBadRequest, "invalid_grant", "code was already used")
			return
		}
		grant := ""
		if s.store != nil {
			g, err := s.store.CreateGrant(client.Name, clientRef(client), s.keyID)
			if err != nil {
				oauthError(w, http.StatusInternalServerError, "server_error", "could not record the connection")
				return
			}
			grant = g.ID
		}
		refresh := s.sign(claims{Kind: kindRefresh, Client: clientID, Grant: grant})
		s.issueAccess(w, clientID, refresh, grant)
	case "refresh_token":
		rt := r.PostForm.Get("refresh_token")
		c, err := s.verify(rt, kindRefresh)
		if err != nil || c.Client != clientID {
			oauthError(w, http.StatusBadRequest, "invalid_grant", "invalid refresh_token")
			return
		}
		grant, ok := s.refreshGrant(c, client)
		if !ok {
			oauthError(w, http.StatusBadRequest, "invalid_grant", "invalid refresh_token")
			return
		}
		// The same refresh token is returned: Gemini requires refresh tokens
		// not to rotate.
		s.issueAccess(w, clientID, rt, grant)
	default:
		oauthError(w, http.StatusBadRequest, "unsupported_grant_type", "use authorization_code or refresh_token")
	}
}

func (s *Server) issueAccess(w http.ResponseWriter, clientID, refresh, grant string) {
	access := s.sign(claims{Kind: kindAccess, Client: clientID, Grant: grant, Expires: s.now().Add(accessTTL).Unix()})
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token":  access,
		"token_type":    "Bearer",
		"expires_in":    int(accessTTL.Seconds()),
		"refresh_token": refresh,
		"scope":         Scope,
	})
}

func (s *Server) useCode(c *claims) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for id, exp := range s.usedCodes {
		if now.After(exp) {
			delete(s.usedCodes, id)
		}
	}
	if _, used := s.usedCodes[c.ID]; used {
		return false
	}
	s.usedCodes[c.ID] = time.Unix(c.Expires, 0)
	return true
}

// authenticateClient checks the client_id and, for confidential clients, the
// secret from HTTP Basic auth or the form body.
func (s *Server) authenticateClient(w http.ResponseWriter, r *http.Request) (*claims, string, bool) {
	clientID, secret, basic := r.BasicAuth()
	if basic {
		clientID, _ = url.QueryUnescape(clientID)
		secret, _ = url.QueryUnescape(secret)
	} else {
		clientID, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	client, err := s.verify(clientID, kindClient)
	if err != nil {
		oauthError(w, http.StatusUnauthorized, "invalid_client", "unknown client")
		return nil, "", false
	}
	if client.AuthMethod != authNone {
		want := s.clientSecret(clientID)
		if subtle.ConstantTimeCompare([]byte(secret), []byte(want)) != 1 {
			oauthError(w, http.StatusUnauthorized, "invalid_client", "client authentication failed")
			return nil, "", false
		}
	}
	return client, clientID, true
}

// --- Revocation (RFC 7009) ---

func (s *Server) revoke(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_request", "invalid form body")
		return
	}
	client, clientID, ok := s.authenticateClient(w, r)
	if !ok {
		return
	}
	tok := r.PostForm.Get("token")
	for _, kind := range []string{kindRefresh, kindAccess} {
		if c, err := s.verify(tok, kind); err == nil && c.Client == clientID {
			if err := s.revokeToken(c, client, kind); err != nil {
				oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "could not record the revocation; try again")
				return
			}
		}
	}
	// RFC 7009: unknown or invalid tokens also get 200.
	w.WriteHeader(http.StatusOK)
}

// revokeToken ends a token. A token tied to a grant (or a legacy refresh
// token, which gets one) revokes the whole grant persistently: the refresh
// token and every access token issued from it. Other tokens (legacy access
// tokens, or anything without a store) are revoked in memory.
func (s *Server) revokeToken(c, client *claims, kind string) error {
	switch {
	case s.store != nil && c.Grant != "":
		if err := s.store.RevokeGrant(c.Grant); err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		return nil
	case s.store != nil && kind == kindRefresh:
		g, err := s.store.LegacyGrant(c.ID, client.Name, clientRef(client), s.keyID)
		if err != nil {
			return err
		}
		return s.store.RevokeGrant(g.ID)
	}
	s.mu.Lock()
	s.revoked[c.ID] = s.now()
	s.mu.Unlock()
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func oauthError(w http.ResponseWriter, status int, code, desc string) {
	writeJSON(w, status, map[string]string{"error": code, "error_description": desc})
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}
