package admin

import (
	"crypto/rand"
	_ "embed"
	"html/template"
	"net/http"
)

//go:embed admin.html
var pageHTML string

var pageTmpl = template.Must(template.New("admin").Parse(pageHTML))

type tokenRow struct {
	ID, Name, Created, Expires, LastUsed, Status string
	Scopes                                       []string
	Active, ExpiresSoon                          bool
}

type grantRow struct {
	ID, Client, ClientRef, Created, LastUsed, Status string
	Active, Legacy                                   bool
}

type pageData struct {
	Nonce          string
	LoggedIn       bool
	Error          string
	CSRF           string
	SessionEnds    string
	Store          bool
	OAuth          bool
	StaticMCP      bool
	NewToken       string
	NewTokenName   string
	NewTokenScopes []string
	KnownPaths     []string
	Tokens         []tokenRow
	Grants         []grantRow
}

// securityHeaders sets the headers every admin response carries. nonce, when
// set, is the only style and script allowed (copy button, revoke confirm).
func securityHeaders(w http.ResponseWriter, nonce string) {
	h := w.Header()
	style := "'none'"
	if nonce != "" {
		style = "'nonce-" + nonce + "'"
	}
	h.Set("Content-Security-Policy", "default-src 'none'; style-src "+style+"; script-src "+style+"; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
	h.Set("Cache-Control", "no-store")
	h.Set("Pragma", "no-cache")
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
}

func (h *Handler) render(w http.ResponseWriter, status int, d pageData) {
	var b [16]byte
	_, _ = rand.Read(b[:])
	d.Nonce = b64.EncodeToString(b[:])
	securityHeaders(w, d.Nonce)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = pageTmpl.Execute(w, d)
}
