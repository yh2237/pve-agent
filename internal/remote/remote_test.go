package remote_test

import (
	"context"
	"crypto/ed25519"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/yh2237/pve-agent/internal/remote"
	"github.com/yh2237/pve-agent/internal/remote/sshtest"
)

func TestQuote(t *testing.T) {
	cases := map[string]string{
		"app-web":       "app-web",
		"--lines=50":    "--lines=50",
		"":              "''",
		"a b":           "'a b'",
		"it's":          `'it'\''s'`,
		"$(rm -rf /)":   "'$(rm -rf /)'",
		"x;reboot":      "'x;reboot'",
		"/usr/bin/sudo": "/usr/bin/sudo",
	}
	for in, want := range cases {
		if got := remote.Quote(in); got != want {
			t.Errorf("Quote(%q) = %q, want %q", in, got, want)
		}
	}
}

// units allows app-* units, as an operator might configure.
var units = remote.NewUnits(`app-[a-z0-9_-]+`)

func TestUnitPattern(t *testing.T) {
	for in, want := range map[string]string{"app-web": "app-web", "app-web.service": "app-web", "app-my_app-2": "app-my_app-2"} {
		got, err := units.Name(in)
		if err != nil || got != want {
			t.Errorf("Name(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "App", "app web", "app;reboot", "../x", "app-", "-x", "a*", "nginx", "sshd"} {
		if _, err := units.Name(bad); err == nil {
			t.Errorf("Name(%q) accepted", bad)
		}
	}
	// No pattern configured: every unit is refused.
	if _, err := remote.NewUnits("").Name("nginx"); err == nil {
		t.Error("empty pattern accepted a unit")
	}
	// A permissive pattern still cannot smuggle options or extra units.
	any := remote.NewUnits(`[a-z0-9_@.-]+`)
	for _, bad := range []string{"-x", "--help", "a b", "x;y", "a..b"} {
		if _, err := any.Name(bad); err == nil {
			t.Errorf("permissive pattern accepted %q", bad)
		}
	}
}

func TestUnitCommands(t *testing.T) {
	cmd, err := units.SystemctlCommand(remote.UnitRestart, "app-web", 0)
	if err != nil || cmd != "sudo -n /usr/bin/systemctl restart app-web" {
		t.Fatalf("restart: %q %v", cmd, err)
	}
	cmd, _ = units.SystemctlCommand(remote.UnitStatus, "app-web", 0)
	if cmd != "sudo -n /usr/bin/systemctl status app-web --no-pager --lines=50" {
		t.Fatalf("status: %q", cmd)
	}
	if _, err := units.SystemctlCommand("enable", "app-web", 0); err == nil {
		t.Fatal("enable accepted")
	}
	cmd, _ = units.JournalCommand("app-web", 5000, "2026-01-02 03:04:05")
	if cmd != "sudo -n /usr/bin/journalctl -u app-web --no-pager -o short-iso -n 2000 '--since=2026-01-02 03:04:05'" {
		t.Fatalf("journal: %q", cmd)
	}
	if _, err := units.JournalCommand("app-web", 10, "today'; reboot"); err == nil {
		t.Fatal("since with quote accepted")
	}
}

func newRunner(t *testing.T, srv *sshtest.Server, knownHosts string) *remote.Runner {
	t.Helper()
	r, err := remote.New(remote.Options{KeyFile: srv.KeyFile, KnownHostsFile: knownHosts, Timeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestRunExecutesAndReportsExitCode(t *testing.T) {
	srv := sshtest.Start(t, func(user, cmd, stdin string) (string, string, uint32) {
		return "out:" + cmd + ":" + stdin, "err\n", 3
	})
	r := newRunner(t, srv, srv.KnownHostsFile)
	res, err := r.Run(context.Background(), srv.Addr, "agent", "systemctl is-active app-web", "input", 0)
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 3 || res.Stdout != "out:systemctl is-active app-web:input" || res.Stderr != "err\n" {
		t.Fatalf("result: %+v", res)
	}
	if u := srv.Users(); len(u) != 1 || u[0] != "agent" {
		t.Fatalf("users: %v", u)
	}
}

func TestRunTruncatesOutput(t *testing.T) {
	big := strings.Repeat("x", remote.MaxOutput+10)
	srv := sshtest.Start(t, func(string, string, string) (string, string, uint32) { return big, "", 0 })
	res, err := newRunner(t, srv, srv.KnownHostsFile).Run(context.Background(), srv.Addr, "agent", "cat big", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if !res.StdoutTruncated || len(res.Stdout) != remote.MaxOutput {
		t.Fatalf("truncated=%v len=%d", res.StdoutTruncated, len(res.Stdout))
	}
}

func TestRunRejectsUnknownAndChangedHostKeys(t *testing.T) {
	srv := sshtest.Start(t, func(string, string, string) (string, string, uint32) { return "", "", 0 })

	// A known_hosts that does not list the server.
	empty := t.TempDir() + "/known_hosts"
	os.WriteFile(empty, nil, 0o600)
	_, err := newRunner(t, srv, empty).Run(context.Background(), srv.Addr, "agent", "true", "", 0)
	if err == nil || !strings.Contains(err.Error(), "not in known_hosts") {
		t.Fatalf("unknown host: %v", err)
	}

	// A known_hosts with a different key for the server.
	pub, _, _ := ed25519.GenerateKey(nil)
	other, _ := ssh.NewPublicKey(pub)
	wrong := t.TempDir() + "/known_hosts"
	os.WriteFile(wrong, []byte(knownhosts.Line([]string{knownhosts.Normalize(srv.Addr)}, other)+"\n"), 0o600)
	_, err = newRunner(t, srv, wrong).Run(context.Background(), srv.Addr, "agent", "true", "", 0)
	if err == nil || !strings.Contains(err.Error(), "knownhosts: key mismatch") {
		t.Fatalf("changed host key: %v", err)
	}
	if n := len(srv.Commands()); n != 0 {
		t.Fatalf("commands ran despite host key failure: %d", n)
	}
}

func TestNewRejectsMissingFiles(t *testing.T) {
	srv := sshtest.Start(t, func(string, string, string) (string, string, uint32) { return "", "", 0 })
	if _, err := remote.New(remote.Options{KeyFile: "nope", KnownHostsFile: srv.KnownHostsFile}); err == nil {
		t.Fatal("missing key accepted")
	}
	if _, err := remote.New(remote.Options{KeyFile: srv.KeyFile, KnownHostsFile: "nope"}); err == nil {
		t.Fatal("missing known_hosts accepted")
	}
}

func startEchoTCP(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return ln.Addr().String()
}

func TestDialForwardsDirectTCPIPAndVerifiesHostKey(t *testing.T) {
	srv := sshtest.Start(t, func(string, string, string) (string, string, uint32) { return "", "", 0 })
	destination := startEchoTCP(t)

	conn, err := newRunner(t, srv, srv.KnownHostsFile).Dial(context.Background(), srv.Addr, "agent", destination)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("ping")); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	got := make(chan string, 1)
	readErr := make(chan error, 1)
	go func() {
		buf := make([]byte, 4)
		if _, err := io.ReadFull(conn, buf); err != nil {
			readErr <- err
			return
		}
		got <- string(buf)
	}()
	select {
	case s := <-got:
		if s != "ping" {
			_ = conn.Close()
			t.Fatalf("echo = %q", s)
		}
	case err := <-readErr:
		_ = conn.Close()
		t.Fatal(err)
	case <-time.After(5 * time.Second):
		_ = conn.Close()
		t.Fatal("timed out reading forwarded connection")
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	// An unknown host must not be forwarded.
	empty := t.TempDir() + "/known_hosts"
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if conn, err := newRunner(t, srv, empty).Dial(context.Background(), srv.Addr, "agent", destination); err == nil || conn != nil || !strings.Contains(err.Error(), "not in known_hosts") {
		t.Fatalf("unknown host: conn=%v err=%v", conn, err)
	}
	// A changed host key must be rejected too.
	pub, _, _ := ed25519.GenerateKey(nil)
	other, _ := ssh.NewPublicKey(pub)
	wrong := t.TempDir() + "/known_hosts"
	if err := os.WriteFile(wrong, []byte(knownhosts.Line([]string{knownhosts.Normalize(srv.Addr)}, other)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if conn, err := newRunner(t, srv, wrong).Dial(context.Background(), srv.Addr, "agent", destination); err == nil || conn != nil || !strings.Contains(err.Error(), "key mismatch") {
		t.Fatalf("changed host key: conn=%v err=%v", conn, err)
	}
}
