package store

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func open(t *testing.T, path string, c *clock) *Store {
	t.Helper()
	s, _, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	s.SetClock(c.now)
	return s
}

func newClock() *clock { return &clock{t: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)} }

func TestTokensStoreOnlyHashes(t *testing.T) {
	c := newClock()
	path := filepath.Join(t.TempDir(), "sub", "state.json")
	s := open(t, path, c)
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("state file written before any change")
	}
	plain, tok, err := s.CreateToken("  laptop CLI ", 90*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(plain, "pva_"+tok.ID+"_") || len(plain) < 50 || tok.Name != "laptop CLI" {
		t.Fatalf("token shape: %d chars, %+v", len(plain), tok)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	secret := plain[len("pva_"+tok.ID+"_"):]
	if strings.Contains(string(data), secret) || strings.Contains(string(data), plain) {
		t.Fatal("plaintext token in the state file")
	}
	if !strings.Contains(string(data), tok.Hash) {
		t.Fatal("hash not stored")
	}
	got, err := s.VerifyToken(plain)
	if err != nil || got.ID != tok.ID {
		t.Fatalf("verify: %+v %v", got, err)
	}
	for _, bad := range []string{"", "pva_", plain + "x", plain[:len(plain)-1] + "A", "pva_" + tok.ID + "_" + strings.Repeat("A", 43), "pva_zzzzzzzzzzzz_x"} {
		if bad == plain {
			continue
		}
		if _, err := s.VerifyToken(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	for _, l := range s.Tokens() {
		b, _ := json.Marshal(l)
		if strings.Contains(string(b), secret) {
			t.Fatal("listing contains the secret")
		}
	}
}

func TestTokenExpiryRevocationAndReload(t *testing.T) {
	c := newClock()
	path := filepath.Join(t.TempDir(), "state.json")
	s := open(t, path, c)
	short, st, _ := s.CreateToken("short", 24*time.Hour)
	forever, ft, _ := s.CreateToken("forever", 0)
	revoked, rt, _ := s.CreateToken("revoked", 0)
	if err := s.RevokeToken(rt.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.VerifyToken(revoked); err == nil {
		t.Fatal("revoked token accepted")
	}
	if err := s.RevokeToken("000000000000"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown id: %v", err)
	}
	c.add(24 * time.Hour)
	if _, err := s.VerifyToken(short); err == nil {
		t.Fatal("expired token accepted")
	}
	if _, err := s.VerifyToken(forever); err != nil {
		t.Fatal(err)
	}

	// Restart: the state survives.
	s2 := open(t, path, c)
	if _, err := s2.VerifyToken(revoked); err == nil {
		t.Fatal("revocation lost on reload")
	}
	if _, err := s2.VerifyToken(forever); err != nil {
		t.Fatalf("token lost on reload: %v", err)
	}
	status := map[string]string{}
	for _, tok := range s2.Tokens() {
		status[tok.ID] = s2.TokenStatus(tok)
	}
	if status[st.ID] != "expired" || status[ft.ID] != "active" || status[rt.ID] != "revoked" {
		t.Fatalf("status: %v", status)
	}

	// Long-dead entries are pruned at load time.
	c.add(pruneAfter + time.Hour)
	s3 := open(t, path, c)
	s3.prune() // Open pruned with the real clock; prune again with ours
	if n := len(s3.Tokens()); n != 1 {
		t.Fatalf("after pruning want 1 token, got %d", n)
	}
}

func TestLastUsedIsThrottled(t *testing.T) {
	c := newClock()
	path := filepath.Join(t.TempDir(), "state.json")
	s := open(t, path, c)
	plain, _, _ := s.CreateToken("busy", 0)
	if _, err := s.VerifyToken(plain); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(path)
	for range 50 {
		c.add(time.Second)
		if _, err := s.VerifyToken(plain); err != nil {
			t.Fatal(err)
		}
	}
	after, _ := os.ReadFile(path)
	if string(before) != string(after) {
		t.Fatal("state file rewritten on every use")
	}
	c.add(touchInterval)
	s.VerifyToken(plain)
	after, _ = os.ReadFile(path)
	if string(before) == string(after) {
		t.Fatal("last_used never persisted")
	}
}

func TestGrants(t *testing.T) {
	c := newClock()
	path := filepath.Join(t.TempDir(), "state.json")
	s := open(t, path, c)
	g, err := s.CreateGrant("Some Client", "abcd1234", "key1")
	if err != nil {
		t.Fatal(err)
	}
	if !s.UseGrant(g.ID) || s.UseGrant("000000000000") {
		t.Fatal("UseGrant")
	}
	// A legacy refresh token maps to one grant, however often it is used.
	l1, _ := s.LegacyGrant("refresh-id-1", "Old Client", "ffff0000", "key1")
	l2, _ := s.LegacyGrant("refresh-id-1", "Old Client", "ffff0000", "key1")
	if l1.ID != l2.ID || l1.LegacyRefresh != "refresh-id-1" {
		t.Fatalf("legacy grants: %+v %+v", l1, l2)
	}
	if err := s.RevokeGrant(g.ID); err != nil {
		t.Fatal(err)
	}
	if s.UseGrant(g.ID) {
		t.Fatal("revoked grant usable")
	}
	s2 := open(t, path, c)
	if s2.UseGrant(g.ID) || !s2.UseGrant(l1.ID) || len(s2.Grants()) != 2 {
		t.Fatal("grant state lost on reload")
	}
}

func TestDamagedStateFileIsAnError(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{
		"garbage":   "{not json",
		"truncated": `{"version":1,"tokens":[`,
		"version":   `{"version":99,"tokens":[],"grants":[]}`,
		"unknown":   `{"version":1,"tokens":[],"grants":[],"extra":1}`,
		"bad entry": `{"version":1,"tokens":[{"id":"x","name":"n","hash":"h","created":"2026-01-01T00:00:00Z"}],"grants":[]}`,
		"bad scope": `{"version":1,"tokens":[{"id":"0123456789ab","name":"n","hash":"` + strings.Repeat("a", 64) + `","created":"2026-01-01T00:00:00Z","scopes":["relative"]}],"grants":[]}`,
		"trailing":  `{"version":1,"tokens":[],"grants":[]} {}`,
		"empty":     ``,
	} {
		path := filepath.Join(dir, strings.ReplaceAll(name, " ", "_")+".json")
		os.WriteFile(path, []byte(content), 0o600)
		if _, _, err := Open(path); err == nil || !strings.Contains(err.Error(), "damaged") {
			t.Errorf("%s: want damaged error, got %v", name, err)
		}
		if got, _ := os.ReadFile(path); string(got) != content {
			t.Errorf("%s: damaged file was modified", name)
		}
	}
	if _, _, err := Open(""); err == nil {
		t.Error("empty path accepted")
	}
}

func TestAtomicWriteAndPermissions(t *testing.T) {
	c := newClock()
	dir := filepath.Join(t.TempDir(), "state")
	path := filepath.Join(dir, "state.json")
	s := open(t, path, c)
	for i := range 5 {
		if _, _, err := s.CreateToken("t"+string(rune('a'+i)), 0); err != nil {
			t.Fatal(err)
		}
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 || entries[0].Name() != "state.json" {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("leftover temp files: %v", names)
	}
	if runtime.GOOS != "windows" {
		st, _ := os.Stat(path)
		if st.Mode().Perm() != 0o600 {
			t.Errorf("state file mode %v", st.Mode().Perm())
		}
		dst, _ := os.Stat(dir)
		if dst.Mode().Perm() != 0o700 {
			t.Errorf("state dir mode %v", dst.Mode().Perm())
		}
		os.Chmod(path, 0o644)
		if _, warnings, err := Open(path); err != nil || len(warnings) != 1 {
			t.Errorf("loose permissions: %v %v", warnings, err)
		}
	}
	// A failed write keeps the old content and the in-memory state.
	if err := WriteFileAtomic(filepath.Join(path, "not-a-dir", "x"), []byte("x")); err == nil {
		t.Error("write below a file succeeded")
	}
}

func TestConcurrentUse(t *testing.T) {
	c := newClock()
	path := filepath.Join(t.TempDir(), "state.json")
	s := open(t, path, c)
	plain, _, _ := s.CreateToken("shared", 0)
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Go(func() {
			if i%2 == 0 {
				s.CreateToken("w", 0)
			} else {
				s.VerifyToken(plain)
				c.add(touchInterval)
			}
		})
	}
	wg.Wait()
	s2 := open(t, path, c)
	if n := len(s2.Tokens()); n != 11 {
		t.Fatalf("want 11 tokens after concurrent writes, got %d", n)
	}
}

func TestCleanName(t *testing.T) {
	for _, bad := range []string{"", "   ", strings.Repeat("x", 65), "a\nb", "tab\there"} {
		if _, err := CleanName(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if n, err := CleanName(" ノート PC "); err != nil || n != "ノート PC" {
		t.Errorf("unicode name: %q %v", n, err)
	}
}

func TestTokenScopes(t *testing.T) {
	c := newClock()
	path := filepath.Join(t.TempDir(), "state.json")
	s := open(t, path, c)

	for _, bad := range []string{
		"", "   ", "mcp", "/", "//", "/mcp/", "/mcp//x", "/mcp?x=1", "/mcp#frag",
		"/mcp/../admin", "/mcp/./x", "/a b", "/a\nb", "/a\\b",
	} {
		if _, _, err := s.CreateToken("bad", 0, bad); err == nil {
			t.Errorf("accepted invalid scope %q", bad)
		}
	}
	got, err := CleanScopes([]string{" /mcp ", "/relay/*/mcp", "/mcp", "/relay/app-*/mcp"})
	if err != nil || len(got) != 3 || got[0] != "/mcp" || got[1] != "/relay/*/mcp" || got[2] != "/relay/app-*/mcp" {
		t.Fatalf("CleanScopes: %v %v", got, err)
	}

	plain, tok, err := s.CreateToken("relay-only", 0, "/relay/*/mcp")
	if err != nil {
		t.Fatal(err)
	}
	if !tok.AllowsPath("/relay/mt5/mcp") || !tok.AllowsPath("/relay/demo/mcp") {
		t.Fatal("wildcard scope did not match a relay path")
	}
	for _, p := range []string{"/mcp", "/relay/mt5/mcp/extra", "/relay//mcp", "/relay/mt5/mcp/", "/relay/mt5", "/relay/mt5/"} {
		if tok.AllowsPath(p) {
			t.Errorf("relay-only token allowed %q", p)
		}
	}

	// Scopes survive a reload, and older entries without them stay unrestricted.
	all, allTok, err := s.CreateToken("all", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(allTok.Scopes) != 0 || !allTok.AllowsPath("/anything") {
		t.Fatalf("unscoped token: %+v", allTok)
	}
	s2 := open(t, path, c)
	reloaded, err := s2.VerifyToken(plain)
	if err != nil || len(reloaded.Scopes) != 1 || reloaded.Scopes[0] != "/relay/*/mcp" {
		t.Fatalf("reloaded scopes: %+v %v", reloaded, err)
	}
	if _, err := s2.VerifyToken(all); err != nil {
		t.Fatal(err)
	}

	// A pre-scope state file (no "scopes" key) still opens and allows every path.
	oldPath := filepath.Join(t.TempDir(), "old.json")
	oldPlain := "pva_0123456789ab_" + strings.Repeat("A", 43)
	oldJSON := `{"version":1,"tokens":[{"id":"0123456789ab","name":"old","hash":"` + hashToken(oldPlain) +
		`","created":"2026-01-01T00:00:00Z"}],"grants":[]}`
	if err := os.WriteFile(oldPath, []byte(oldJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	s3, _, err := Open(oldPath)
	if err != nil {
		t.Fatal(err)
	}
	oldTok, err := s3.VerifyToken(oldPlain)
	if err != nil || oldTok.AllowsPath("/mcp") != true || oldTok.AllowsPath("/relay/mt5/mcp") != true {
		t.Fatalf("old state file token: %+v %v", oldTok, err)
	}
}
