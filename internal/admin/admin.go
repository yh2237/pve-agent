// Package admin serves the token management page at /admin/tokens: the
// owner signs in with the server's auth token (and only with it) and can
// issue and revoke named MCP bearer tokens and revoke OAuth connections.
//
// Sessions live in memory: the cookie carries a random session ID plus an
// HMAC keyed from the owner token, so a session ends on logout, after
// SessionTTL, on restart, and when the owner token changes. Every POST needs
// the session's CSRF token and passes Go's cross-origin protection; pages
// are no-store with a strict CSP; the only script is a nonce-tagged
// copy/confirm helper.
package admin

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/yh2237/pve-agent/internal/store"
)

const (
	// Path is the management page.
	Path = "/admin/tokens"

	// SessionTTL is the absolute lifetime of a sign-in.
	SessionTTL = 12 * time.Hour

	maxSessions   = 64
	maxFailures   = 5
	failureWindow = time.Minute
	maxBody       = 16 << 10
	maxDays       = 3650
)

// Options configures the admin page.
type Options struct {
	// OwnerToken is the server's auth token, the only credential accepted.
	OwnerToken string
	// Secure marks the cookie Secure (and __Host-); set it when the page is
	// reached over https.
	Secure bool
	// Store holds the tokens and grants; nil disables issuing.
	Store *store.Store
	// OAuthKeyID is the current OAuth signing key ID ("" without OAuth),
	// to tell live grants from ones signed under an earlier owner token.
	OAuthKeyID string
	// StaticMCP reports whether the owner token is accepted on /mcp.
	StaticMCP bool
	// KnownPaths are endpoint paths offered as allowed-path choices when
	// issuing a named token (typically /mcp and configured relays).
	KnownPaths []string
	Log        *slog.Logger
}

// Handler is the admin page.
type Handler struct {
	opt    Options
	owner  [32]byte
	key    []byte
	cookie string
	path   string
	now    func() time.Time

	mu       sync.Mutex
	sessions map[string]time.Time
	failures []time.Time
}

// New builds the handler.
func New(opt Options) (*Handler, error) {
	if opt.OwnerToken == "" {
		return nil, errors.New("admin: owner token is empty")
	}
	if opt.Log == nil {
		opt.Log = slog.New(slog.DiscardHandler)
	}
	key, err := hkdf.Key(sha256.New, []byte(opt.OwnerToken), []byte("pve-agent admin"), "session v1", 32)
	if err != nil {
		return nil, err
	}
	h := &Handler{
		opt:      opt,
		owner:    sha256.Sum256([]byte(opt.OwnerToken)),
		key:      key,
		cookie:   "pve-agent-admin",
		path:     "/admin",
		now:      time.Now,
		sessions: map[string]time.Time{},
	}
	if opt.Secure {
		// __Host- cookies must be Secure, host-only and Path=/.
		h.cookie, h.path = "__Host-pve-agent-admin", "/"
	}
	return h, nil
}

// SetClock replaces time.Now (tests).
func (h *Handler) SetClock(now func() time.Time) { h.now = now }

// Register adds the admin routes to mux.
func (h *Handler) Register(mux *http.ServeMux) {
	csrf := http.NewCrossOriginProtection()
	post := func(f http.HandlerFunc) http.Handler { return csrf.Handler(f) }
	mux.HandleFunc("GET /admin", h.toTokens)
	mux.HandleFunc("GET /admin/{$}", h.toTokens)
	mux.HandleFunc("GET "+Path, h.page)
	mux.Handle("POST /admin/login", post(h.login))
	mux.Handle("POST /admin/logout", post(h.logout))
	mux.Handle("POST "+Path, post(h.createToken))
	mux.Handle("POST "+Path+"/{id}/revoke", post(h.revokeToken))
	mux.Handle("POST /admin/grants/{id}/revoke", post(h.revokeGrant))
}

func (h *Handler) toTokens(w http.ResponseWriter, r *http.Request) {
	securityHeaders(w, "")
	http.Redirect(w, r, Path, http.StatusSeeOther)
}

// --- sessions ---

var b64 = base64.RawURLEncoding

func (h *Handler) mac(s string) string {
	m := hmac.New(sha256.New, h.key)
	m.Write([]byte(s))
	return b64.EncodeToString(m.Sum(nil))
}

// session returns the session ID of a valid sign-in, or "".
func (h *Handler) session(r *http.Request) string {
	c, err := r.Cookie(h.cookie)
	if err != nil {
		return ""
	}
	sid, sig, ok := strings.Cut(c.Value, ".")
	if !ok || !hmac.Equal([]byte(sig), []byte(h.mac("session:"+sid))) {
		return ""
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	exp, ok := h.sessions[sid]
	if !ok {
		return ""
	}
	if !h.now().Before(exp) {
		delete(h.sessions, sid)
		return ""
	}
	return sid
}

func (h *Handler) newSession() (string, time.Time) {
	var b [32]byte
	_, _ = rand.Read(b[:])
	sid := b64.EncodeToString(b[:])
	now := h.now()
	exp := now.Add(SessionTTL)
	h.mu.Lock()
	defer h.mu.Unlock()
	for id, e := range h.sessions {
		if !now.Before(e) {
			delete(h.sessions, id)
		}
	}
	if len(h.sessions) >= maxSessions {
		// Drop the oldest sign-in rather than refuse a new one.
		oldest := ""
		for id, e := range h.sessions {
			if oldest == "" || e.Before(h.sessions[oldest]) {
				oldest = id
			}
		}
		delete(h.sessions, oldest)
	}
	h.sessions[sid] = exp
	return sid, exp
}

func (h *Handler) setCookie(w http.ResponseWriter, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     h.cookie,
		Value:    value,
		Path:     h.path,
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   h.opt.Secure,
		SameSite: http.SameSiteStrictMode,
	})
}

func (h *Handler) csrfToken(sid string) string { return h.mac("csrf:" + sid) }

// authorized checks the session and the CSRF token of a POST form.
func (h *Handler) authorized(w http.ResponseWriter, r *http.Request) (string, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	if err := r.ParseForm(); err != nil {
		h.fail(w, http.StatusBadRequest, "Invalid form.")
		return "", false
	}
	sid := h.session(r)
	if sid == "" {
		h.render(w, http.StatusUnauthorized, pageData{Error: "Your session has ended. Sign in again."})
		return "", false
	}
	if subtle.ConstantTimeCompare([]byte(r.PostForm.Get("csrf")), []byte(h.csrfToken(sid))) != 1 {
		h.fail(w, http.StatusForbidden, "The form is out of date. Reload the page and try again.")
		return "", false
	}
	return sid, true
}

// --- sign in / out ---

func (h *Handler) allowAttempt() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	cutoff := h.now().Add(-failureWindow)
	h.failures = slices.DeleteFunc(h.failures, func(t time.Time) bool { return t.Before(cutoff) })
	return len(h.failures) < maxFailures
}

func (h *Handler) recordFailure() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.failures = append(h.failures, h.now())
}

func (h *Handler) login(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	if err := r.ParseForm(); err != nil {
		h.render(w, http.StatusBadRequest, pageData{Error: "Invalid form."})
		return
	}
	if !h.allowAttempt() {
		h.opt.Log.Warn("admin: sign-in rate limited")
		h.render(w, http.StatusTooManyRequests, pageData{Error: "Too many wrong attempts. Wait a minute and try again."})
		return
	}
	got := sha256.Sum256([]byte(r.PostForm.Get("token")))
	if subtle.ConstantTimeCompare(got[:], h.owner[:]) != 1 {
		h.recordFailure()
		h.opt.Log.Warn("admin: sign-in failed")
		h.render(w, http.StatusUnauthorized, pageData{Error: "Wrong token. Only the server's owner auth token can sign in here."})
		return
	}
	sid, _ := h.newSession()
	h.setCookie(w, sid+"."+h.mac("session:"+sid), int(SessionTTL.Seconds()))
	h.opt.Log.Info("admin: signed in")
	securityHeaders(w, "")
	http.Redirect(w, r, Path, http.StatusSeeOther)
}

func (h *Handler) logout(w http.ResponseWriter, r *http.Request) {
	sid, ok := h.authorized(w, r)
	if !ok {
		return
	}
	h.mu.Lock()
	delete(h.sessions, sid)
	h.mu.Unlock()
	h.setCookie(w, "", -1)
	h.opt.Log.Info("admin: signed out")
	securityHeaders(w, "")
	http.Redirect(w, r, Path, http.StatusSeeOther)
}

// --- pages and actions ---

func (h *Handler) page(w http.ResponseWriter, r *http.Request) {
	sid := h.session(r)
	if sid == "" {
		h.render(w, http.StatusOK, pageData{})
		return
	}
	h.render(w, http.StatusOK, h.dashboard(sid))
}

func (h *Handler) fail(w http.ResponseWriter, status int, msg string) {
	h.render(w, status, pageData{Error: msg})
}

// expiry turns the form's choice into a lifetime (0: none).
func expiry(choice, days string) (time.Duration, error) {
	switch choice {
	case "never":
		return 0, nil
	case "30", "90", "365":
		n, _ := strconv.Atoi(choice)
		return time.Duration(n) * 24 * time.Hour, nil
	case "days":
		n, err := strconv.Atoi(strings.TrimSpace(days))
		if err != nil || n < 1 || n > maxDays {
			return 0, errors.New("enter a number of days between 1 and 3650")
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	return 0, errors.New("choose an expiry")
}

func (h *Handler) createToken(w http.ResponseWriter, r *http.Request) {
	sid, ok := h.authorized(w, r)
	if !ok {
		return
	}
	d := h.dashboard(sid)
	if h.opt.Store == nil {
		d.Error = "Issuing tokens needs a state file (state_file in the config)."
		h.render(w, http.StatusConflict, d)
		return
	}
	ttl, err := expiry(r.PostForm.Get("expiry"), r.PostForm.Get("days"))
	if err != nil {
		d.Error = err.Error()
		h.render(w, http.StatusBadRequest, d)
		return
	}
	var scopes []string
	scopes = append(scopes, r.PostForm["paths"]...)
	for _, raw := range r.PostForm["scopes"] {
		for _, part := range strings.Split(raw, ",") {
			if part = strings.TrimSpace(part); part != "" {
				scopes = append(scopes, part)
			}
		}
	}
	plain, t, err := h.opt.Store.CreateToken(r.PostForm.Get("name"), ttl, scopes...)
	if err != nil {
		d.Error = "Could not create the token: " + err.Error()
		h.render(w, http.StatusBadRequest, d)
		return
	}
	h.opt.Log.Info("admin: token created", "token_id", t.ID, "name", t.Name, "expires", t.Expires, "scopes", t.Scopes)
	d = h.dashboard(sid)
	d.NewToken, d.NewTokenName, d.NewTokenScopes = plain, t.Name, t.Scopes
	// The plaintext appears in this response only (no redirect, no-store).
	h.render(w, http.StatusOK, d)
}

func (h *Handler) revokeToken(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.authorized(w, r); !ok {
		return
	}
	if h.opt.Store == nil {
		h.fail(w, http.StatusConflict, "No state file is configured.")
		return
	}
	id := r.PathValue("id")
	if err := h.opt.Store.RevokeToken(id); err != nil {
		h.fail(w, statusFor(err), "Could not revoke the token: "+err.Error())
		return
	}
	h.opt.Log.Info("admin: token revoked", "token_id", id)
	securityHeaders(w, "")
	http.Redirect(w, r, Path, http.StatusSeeOther)
}

func (h *Handler) revokeGrant(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.authorized(w, r); !ok {
		return
	}
	if h.opt.Store == nil {
		h.fail(w, http.StatusConflict, "No state file is configured.")
		return
	}
	id := r.PathValue("id")
	if err := h.opt.Store.RevokeGrant(id); err != nil {
		h.fail(w, statusFor(err), "Could not revoke the connection: "+err.Error())
		return
	}
	h.opt.Log.Info("admin: OAuth grant revoked", "grant_id", id)
	securityHeaders(w, "")
	http.Redirect(w, r, Path+"#oauth", http.StatusSeeOther)
}

func statusFor(err error) int {
	if errors.Is(err, store.ErrNotFound) {
		return http.StatusNotFound
	}
	return http.StatusInternalServerError
}

// dashboard collects what a signed-in page shows. It never includes a
// token's hash or plaintext.
func (h *Handler) dashboard(sid string) pageData {
	d := pageData{
		LoggedIn:   true,
		CSRF:       h.csrfToken(sid),
		StaticMCP:  h.opt.StaticMCP,
		OAuth:      h.opt.OAuthKeyID != "",
		KnownPaths: h.opt.KnownPaths,
	}
	h.mu.Lock()
	d.SessionEnds = fmtTime(h.sessions[sid])
	h.mu.Unlock()
	st := h.opt.Store
	if st == nil {
		return d
	}
	d.Store = true
	for _, t := range st.Tokens() {
		status := st.TokenStatus(t)
		d.Tokens = append(d.Tokens, tokenRow{
			ID: t.ID, Name: t.Name, Created: fmtTime(t.Created), Expires: fmtPtr(t.Expires, "never"),
			LastUsed: fmtPtr(t.LastUsed, "never"), Status: status, Scopes: t.Scopes, Active: status == "active",
			ExpiresSoon: status == "active" && t.Expires != nil && t.Expires.Before(h.now().Add(14*24*time.Hour)),
		})
	}
	for _, g := range st.Grants() {
		row := grantRow{
			ID: g.ID, Client: g.ClientName, ClientRef: g.ClientRef, Created: fmtTime(g.Created),
			LastUsed: fmtPtr(g.LastUsed, "never"), Legacy: g.LegacyRefresh != "",
		}
		switch {
		case g.Revoked != nil:
			row.Status = "revoked"
		case h.opt.OAuthKeyID == "":
			row.Status, row.Active = "OAuth off", true
		case g.KeyID != h.opt.OAuthKeyID:
			row.Status, row.Active = "invalid (owner token changed)", true
		default:
			row.Status, row.Active = "active", true
		}
		d.Grants = append(d.Grants, row)
	}
	return d
}

func fmtTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format("2006-01-02 15:04 UTC")
}

func fmtPtr(t *time.Time, none string) string {
	if t == nil {
		return none
	}
	return fmtTime(*t)
}
