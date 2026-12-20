// Package store keeps pve-agent's revocable credentials in one JSON state
// file: named MCP bearer tokens (personal access tokens, PATs) and OAuth
// grants (one per authorized client connection).
//
// Only SHA-256 hashes of PATs are stored; the plaintext is returned once at
// creation. Writes are atomic (temp file + rename, 0600) and serialized by a
// mutex, so one pve-agent process owns the file. A file that does not parse
// is an error, never silently replaced.
package store

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
)

const (
	// FileVersion is the state file format version.
	FileVersion = 1

	// TokenPrefix starts every PAT, so it can be told apart from OAuth
	// tokens and found by secret scanners.
	TokenPrefix = "pva_"

	// touchInterval bounds how often last-used times are written: a busy
	// client does not cause a write per request.
	touchInterval = 5 * time.Minute
	// pruneAfter drops revoked or expired entries this long after they
	// stopped working (unknown IDs are rejected just the same).
	pruneAfter = 90 * 24 * time.Hour

	maxNameLen = 64
	maxEntries = 1000
)

// Token is a named MCP bearer token. Hash is hex SHA-256 of the full token.
// Scopes limits the request paths the token may use; an empty list means
// every path (the behavior of tokens issued before scopes existed).
type Token struct {
	ID       string     `json:"id"`
	Name     string     `json:"name"`
	Hash     string     `json:"hash"`
	Created  time.Time  `json:"created"`
	Expires  *time.Time `json:"expires,omitempty"`
	LastUsed *time.Time `json:"last_used,omitempty"`
	Revoked  *time.Time `json:"revoked,omitempty"`
	Scopes   []string   `json:"scopes,omitempty"`
}

// Grant is an OAuth connection: the refresh token and every access token
// issued from it carry its ID, so revoking it ends both.
type Grant struct {
	ID         string `json:"id"`
	ClientName string `json:"client_name"`
	// ClientRef is a short, non-secret reference to the registered client.
	ClientRef string `json:"client_ref"`
	// KeyID identifies the OAuth signing key (derived from the owner token)
	// the grant's tokens were signed with; after an owner-token rotation
	// they no longer verify.
	KeyID    string     `json:"key_id"`
	Created  time.Time  `json:"created"`
	LastUsed *time.Time `json:"last_used,omitempty"`
	Revoked  *time.Time `json:"revoked,omitempty"`
	// LegacyRefresh is the ID of a refresh token issued before grants
	// existed; such a token is mapped to this grant when it is used.
	LegacyRefresh string `json:"legacy_refresh,omitempty"`
}

type fileState struct {
	Version int     `json:"version"`
	Tokens  []Token `json:"tokens"`
	Grants  []Grant `json:"grants"`
}

// Store is the open state file. All methods are safe for concurrent use.
type Store struct {
	path string
	now  func() time.Time

	mu    sync.Mutex
	state fileState
}

// ErrNotFound is returned for an unknown token or grant ID.
var ErrNotFound = errors.New("not found")

// Open loads path, or starts empty if it does not exist (creating its
// directory with mode 0700; the file is written on the first change). Any
// other read or parse error is returned. Warnings report loose permissions.
func Open(path string) (*Store, []string, error) {
	if path == "" {
		return nil, nil, errors.New("state file path is empty")
	}
	s := &Store{path: path, now: time.Now, state: fileState{Version: FileVersion}}
	var warnings []string
	data, err := os.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, nil, fmt.Errorf("state file directory: %w", err)
		}
		return s, nil, nil
	case err != nil:
		return nil, nil, fmt.Errorf("state file: %w", err)
	}
	if err := decode(data, &s.state); err != nil {
		return nil, nil, fmt.Errorf("state file %s is damaged (%v); restore it from a backup or move it away to start empty (all named tokens and OAuth connections are then lost)", path, err)
	}
	// Pruned entries disappear from the file with the next write.
	s.prune()
	if runtime.GOOS != "windows" {
		if st, err := os.Stat(path); err == nil && st.Mode().Perm()&0o077 != 0 {
			warnings = append(warnings, fmt.Sprintf("state file %s is accessible by group/others (mode %v); it is rewritten as 0600 on the next change, or chmod 600 it", path, st.Mode().Perm()))
		}
	}
	return s, warnings, nil
}

func decode(data []byte, st *fileState) error {
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(st); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("trailing data")
	}
	if st.Version != FileVersion {
		return fmt.Errorf("unsupported version %d (want %d)", st.Version, FileVersion)
	}
	seen := map[string]bool{}
	for _, t := range st.Tokens {
		if !idRe.MatchString(t.ID) || len(t.Hash) != 64 || seen["t"+t.ID] {
			return fmt.Errorf("invalid token entry %q", t.ID)
		}
		for _, scope := range t.Scopes {
			if err := validateScope(scope); err != nil {
				return fmt.Errorf("invalid token entry %q: %v", t.ID, err)
			}
		}
		seen["t"+t.ID] = true
	}
	for _, g := range st.Grants {
		if !idRe.MatchString(g.ID) || seen["g"+g.ID] {
			return fmt.Errorf("invalid grant entry %q", g.ID)
		}
		seen["g"+g.ID] = true
	}
	return nil
}

// Path is the state file location.
func (s *Store) Path() string { return s.path }

// SetClock replaces time.Now (tests).
func (s *Store) SetClock(now func() time.Time) { s.now = now }

// save writes the state atomically. Callers hold s.mu.
func (s *Store) save() error {
	data, err := json.MarshalIndent(s.state, "", "  ")
	if err != nil {
		return err
	}
	return WriteFileAtomic(s.path, append(data, '\n'))
}

// WriteFileAtomic replaces path with data through a temp file in the same
// directory (mode 0600), synced before the rename, so a crash leaves either
// the old or the new content.
func WriteFileAtomic(path string, data []byte) (err error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			f.Close()
			os.Remove(tmp)
		}
	}()
	if err = f.Chmod(0o600); err != nil && runtime.GOOS != "windows" {
		return err
	}
	if _, err = f.Write(data); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp, path); err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		if d, err := os.Open(dir); err == nil {
			_ = d.Sync()
			d.Close()
		}
	}
	return nil
}

// prune drops entries that stopped working long ago. It runs only at load
// time, so it never moves entries under a caller.
func (s *Store) prune() {
	cutoff := s.now().Add(-pruneAfter)
	old := func(t *time.Time) bool { return t != nil && t.Before(cutoff) }
	s.state.Tokens = slices.DeleteFunc(s.state.Tokens, func(t Token) bool { return old(t.Revoked) || old(t.Expires) })
	s.state.Grants = slices.DeleteFunc(s.state.Grants, func(g Grant) bool { return old(g.Revoked) })
}

var idRe = regexp.MustCompile(`^[0-9a-f]{12}$`)

func newID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func hashToken(tok string) string {
	h := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(h[:])
}

// CleanName trims a display name and checks it is printable and short.
func CleanName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", errors.New("name is required")
	}
	if len([]rune(name)) > maxNameLen {
		return "", fmt.Errorf("name is longer than %d characters", maxNameLen)
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return "", errors.New("name contains control characters")
		}
	}
	return name, nil
}

// --- Personal access tokens ---

// CleanScopes trims, validates and deduplicates allowed-path patterns. Each
// pattern is an absolute path whose segments are literals or contain "*"
// wildcards matching any run of characters within one segment.
func CleanScopes(scopes []string) ([]string, error) {
	if len(scopes) == 0 {
		return nil, nil
	}
	var out []string
	seen := make(map[string]bool, len(scopes))
	for _, raw := range scopes {
		p := strings.TrimSpace(raw)
		if err := validateScope(p); err != nil {
			return nil, err
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out, nil
}

func validateScope(p string) error {
	if p == "" {
		return errors.New("scope must not be empty")
	}
	if !strings.HasPrefix(p, "/") {
		return fmt.Errorf("invalid scope %q: must start with / (examples: /mcp, /relay/*/mcp)", p)
	}
	for _, r := range p {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return fmt.Errorf("invalid scope %q: contains whitespace or control characters", p)
		}
		if r == '?' || r == '#' || r == '\\' {
			return fmt.Errorf("invalid scope %q: must be a plain path without query or fragment", p)
		}
	}
	for _, seg := range strings.Split(p[1:], "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("invalid scope %q: must not contain empty, '.' or '..' segments", p)
		}
	}
	return nil
}

// AllowsPath reports whether the token may be used for requestPath. A token
// without scopes allows every path.
func (t Token) AllowsPath(requestPath string) bool {
	if len(t.Scopes) == 0 {
		return true
	}
	for _, pattern := range t.Scopes {
		if matchPath(pattern, requestPath) {
			return true
		}
	}
	return false
}

func matchPath(pattern, requestPath string) bool {
	if !strings.HasPrefix(pattern, "/") || !strings.HasPrefix(requestPath, "/") {
		return false
	}
	ps := strings.Split(pattern[1:], "/")
	rs := strings.Split(requestPath[1:], "/")
	if len(ps) != len(rs) {
		return false
	}
	for i := range ps {
		if rs[i] == "" || !matchSegment(ps[i], rs[i]) {
			return false
		}
	}
	return true
}

// matchSegment matches s against pat, where "*" matches any run of
// characters (possibly empty) within the segment.
func matchSegment(pat, s string) bool {
	pi, si := 0, 0
	star, mark := -1, 0
	for si < len(s) {
		switch {
		case pi < len(pat) && pat[pi] == s[si]:
			pi++
			si++
		case pi < len(pat) && pat[pi] == '*':
			star, mark = pi, si
			pi++
		case star >= 0:
			pi = star + 1
			mark++
			si = mark
		default:
			return false
		}
	}
	for pi < len(pat) && pat[pi] == '*' {
		pi++
	}
	return pi == len(pat)
}

// CreateToken issues a PAT named name, valid for ttl (0: no expiry). The
// optional scopes restrict the request paths it may use; none means all
// paths. The plaintext is returned only here.
func (s *Store) CreateToken(name string, ttl time.Duration, scopes ...string) (string, Token, error) {
	name, err := CleanName(name)
	if err != nil {
		return "", Token{}, err
	}
	if ttl < 0 {
		return "", Token{}, errors.New("negative lifetime")
	}
	scopes, err = CleanScopes(scopes)
	if err != nil {
		return "", Token{}, err
	}
	var secret [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		return "", Token{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.state.Tokens) >= maxEntries {
		return "", Token{}, errors.New("too many tokens; revoke unused ones first")
	}
	id := newID()
	for s.findToken(id) >= 0 {
		id = newID()
	}
	plain := TokenPrefix + id + "_" + base64.RawURLEncoding.EncodeToString(secret[:])
	now := s.now().UTC().Truncate(time.Second)
	t := Token{ID: id, Name: name, Hash: hashToken(plain), Created: now, Scopes: scopes}
	if ttl > 0 {
		exp := now.Add(ttl)
		t.Expires = &exp
	}
	s.state.Tokens = append(s.state.Tokens, t)
	if err := s.save(); err != nil {
		s.state.Tokens = s.state.Tokens[:len(s.state.Tokens)-1]
		return "", Token{}, fmt.Errorf("save state file: %w", err)
	}
	return plain, t, nil
}

func (s *Store) findToken(id string) int {
	return slices.IndexFunc(s.state.Tokens, func(t Token) bool { return t.ID == id })
}

// LooksLikeToken reports whether tok has the PAT shape (it may still be
// invalid).
func LooksLikeToken(tok string) bool { return strings.HasPrefix(tok, TokenPrefix) }

// VerifyToken returns the PAT tok if it exists, matches, is not revoked and
// has not expired, and records its use. Path scopes are checked by the caller
// with Token.AllowsPath.
func (s *Store) VerifyToken(tok string) (Token, error) {
	rest, ok := strings.CutPrefix(tok, TokenPrefix)
	id, _, ok2 := strings.Cut(rest, "_")
	if !ok || !ok2 || !idRe.MatchString(id) {
		return Token{}, ErrNotFound
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.findToken(id)
	if i < 0 {
		return Token{}, ErrNotFound
	}
	t := &s.state.Tokens[i]
	if subtle.ConstantTimeCompare([]byte(hashToken(tok)), []byte(t.Hash)) != 1 {
		return Token{}, ErrNotFound
	}
	now := s.now()
	if t.Revoked != nil || (t.Expires != nil && !now.Before(*t.Expires)) {
		return Token{}, ErrNotFound
	}
	if t.LastUsed == nil || now.Sub(*t.LastUsed) >= touchInterval {
		prev := t.LastUsed
		used := now.UTC().Truncate(time.Second)
		t.LastUsed = &used
		if err := s.save(); err != nil {
			t.LastUsed = prev // keep serving; the time is cosmetic
		}
	}
	return *t, nil
}

// RevokeToken revokes the PAT id at once and persistently.
func (s *Store) RevokeToken(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.findToken(id)
	if i < 0 {
		return ErrNotFound
	}
	if s.state.Tokens[i].Revoked != nil {
		return nil
	}
	now := s.now().UTC().Truncate(time.Second)
	s.state.Tokens[i].Revoked = &now
	if err := s.save(); err != nil {
		s.state.Tokens[i].Revoked = nil
		return fmt.Errorf("save state file: %w", err)
	}
	return nil
}

// Tokens lists PATs, newest first (hashes included; never shown).
func (s *Store) Tokens() []Token {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := slices.Clone(s.state.Tokens)
	slices.SortStableFunc(out, func(a, b Token) int { return b.Created.Compare(a.Created) })
	return out
}

// TokenStatus is "active", "expired" or "revoked".
func (s *Store) TokenStatus(t Token) string {
	switch {
	case t.Revoked != nil:
		return "revoked"
	case t.Expires != nil && !s.now().Before(*t.Expires):
		return "expired"
	}
	return "active"
}

// --- OAuth grants ---

// CreateGrant records a new OAuth connection.
func (s *Store) CreateGrant(clientName, clientRef, keyID string) (Grant, error) {
	return s.createGrant(Grant{ClientName: clientName, ClientRef: clientRef, KeyID: keyID})
}

func (s *Store) createGrant(g Grant) (Grant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.createGrantLocked(g)
}

func (s *Store) createGrantLocked(g Grant) (Grant, error) {
	if len(s.state.Grants) >= maxEntries {
		return Grant{}, errors.New("too many OAuth connections; revoke unused ones first")
	}
	g.ID = newID()
	for s.findGrant(g.ID) >= 0 {
		g.ID = newID()
	}
	if n, err := CleanName(g.ClientName); err == nil {
		g.ClientName = n
	} else {
		g.ClientName = "unnamed client"
	}
	now := s.now().UTC().Truncate(time.Second)
	g.Created, g.LastUsed = now, &now
	s.state.Grants = append(s.state.Grants, g)
	if err := s.save(); err != nil {
		s.state.Grants = s.state.Grants[:len(s.state.Grants)-1]
		return Grant{}, fmt.Errorf("save state file: %w", err)
	}
	return g, nil
}

// LegacyGrant returns the grant a pre-grant refresh token (identified by
// its token ID) maps to, creating it on first use. The caller checks
// Revoked.
func (s *Store) LegacyGrant(refreshID, clientName, clientRef, keyID string) (Grant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if i := slices.IndexFunc(s.state.Grants, func(g Grant) bool { return g.LegacyRefresh == refreshID }); i >= 0 {
		return s.state.Grants[i], nil
	}
	return s.createGrantLocked(Grant{ClientName: clientName, ClientRef: clientRef, KeyID: keyID, LegacyRefresh: refreshID})
}

func (s *Store) findGrant(id string) int {
	return slices.IndexFunc(s.state.Grants, func(g Grant) bool { return g.ID == id })
}

// UseGrant reports whether grant id exists and is not revoked, and records
// its use (throttled).
func (s *Store) UseGrant(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.findGrant(id)
	if i < 0 || s.state.Grants[i].Revoked != nil {
		return false
	}
	g := &s.state.Grants[i]
	now := s.now()
	if g.LastUsed == nil || now.Sub(*g.LastUsed) >= touchInterval {
		prev := g.LastUsed
		used := now.UTC().Truncate(time.Second)
		g.LastUsed = &used
		if err := s.save(); err != nil {
			g.LastUsed = prev
		}
	}
	return true
}

// RevokeGrant revokes an OAuth connection at once and persistently.
func (s *Store) RevokeGrant(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.findGrant(id)
	if i < 0 {
		return ErrNotFound
	}
	if s.state.Grants[i].Revoked != nil {
		return nil
	}
	now := s.now().UTC().Truncate(time.Second)
	s.state.Grants[i].Revoked = &now
	if err := s.save(); err != nil {
		s.state.Grants[i].Revoked = nil
		return fmt.Errorf("save state file: %w", err)
	}
	return nil
}

// Grants lists OAuth connections, newest first.
func (s *Store) Grants() []Grant {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := slices.Clone(s.state.Grants)
	slices.SortStableFunc(out, func(a, b Grant) int { return b.Created.Compare(a.Created) })
	return out
}
