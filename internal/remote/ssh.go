// Package remote runs commands on guests over SSH as the shared agent user.
//
// Host keys are always verified against a known_hosts file; there is no
// option to skip the check.
package remote

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// MaxOutput caps stdout and stderr each.
const MaxOutput = 1 << 20

type Options struct {
	KeyFile        string
	KnownHostsFile string
	Timeout        time.Duration // whole command, including connect
	// Dial overrides the TCP dialer (tests).
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

type Runner struct {
	signer     ssh.Signer
	knownHosts string
	timeout    time.Duration
	dial       func(ctx context.Context, network, addr string) (net.Conn, error)
}

func New(o Options) (*Runner, error) {
	pem, err := os.ReadFile(o.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("ssh key: %w", err)
	}
	signer, err := ssh.ParsePrivateKey(pem)
	if err != nil {
		var pp *ssh.PassphraseMissingError
		if errors.As(err, &pp) {
			return nil, errors.New("ssh key: passphrase-protected keys are not supported; use a dedicated key without a passphrase and chmod 600 it")
		}
		return nil, fmt.Errorf("ssh key: %w", err)
	}
	if _, err := knownhosts.New(o.KnownHostsFile); err != nil {
		return nil, fmt.Errorf("known_hosts: %w", err)
	}
	d := o.Dial
	if d == nil {
		var nd net.Dialer
		d = nd.DialContext
	}
	t := o.Timeout
	if t <= 0 {
		t = time.Minute
	}
	return &Runner{signer: signer, knownHosts: o.KnownHostsFile, timeout: t, dial: d}, nil
}

// Result of a remote command. ExitCode is -1 when the command ended without
// an exit status (killed by a signal or the connection dropped).
type Result struct {
	Stdout          string
	Stderr          string
	ExitCode        int
	Signal          string
	StdoutTruncated bool
	StderrTruncated bool
}

// Run executes command (a shell command line, run by the user's login shell)
// on addr as user. timeout <= 0 uses the runner default.
func (r *Runner) Run(ctx context.Context, addr, user, command, stdin string, timeout time.Duration) (*Result, error) {
	if timeout <= 0 {
		timeout = r.timeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	addr = withPort(addr)
	// Reloaded on every call so newly added guests need no restart.
	hostKeys, err := knownhosts.New(r.knownHosts)
	if err != nil {
		return nil, fmt.Errorf("known_hosts: %w", err)
	}
	algos, err := hostKeyAlgorithms(hostKeys, addr)
	if err != nil {
		return nil, err
	}
	conn, err := r.dial(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("ssh dial %s: %w", addr, err)
	}
	// Close the connection when ctx ends so a hung handshake or command
	// returns.
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()

	cfg := &ssh.ClientConfig{
		User:              user,
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(r.signer)},
		HostKeyCallback:   hostKeys,
		HostKeyAlgorithms: algos,
		Timeout:           timeout,
	}
	c, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		conn.Close()
		if ctx.Err() != nil {
			return nil, fmt.Errorf("ssh %s: %w", addr, ctx.Err())
		}
		return nil, fmt.Errorf("ssh %s: %w", addr, err)
	}
	client := ssh.NewClient(c, chans, reqs)
	defer client.Close()

	sess, err := client.NewSession()
	if err != nil {
		return nil, fmt.Errorf("ssh session: %w", err)
	}
	defer sess.Close()
	stdout := &capBuffer{max: MaxOutput}
	stderr := &capBuffer{max: MaxOutput}
	sess.Stdout = stdout
	sess.Stderr = stderr
	if stdin != "" {
		sess.Stdin = strings.NewReader(stdin)
	}
	runErr := sess.Run(command)
	res := &Result{
		Stdout:          stdout.String(),
		Stderr:          stderr.String(),
		StdoutTruncated: stdout.truncated,
		StderrTruncated: stderr.truncated,
	}
	var exitErr *ssh.ExitError
	var missing *ssh.ExitMissingError
	switch {
	case runErr == nil:
		res.ExitCode = 0
	case errors.As(runErr, &exitErr):
		res.ExitCode = exitErr.ExitStatus()
		res.Signal = exitErr.Signal()
	case errors.As(runErr, &missing):
		res.ExitCode = -1
	default:
		if ctx.Err() != nil {
			return res, fmt.Errorf("ssh command timed out after %s: %w", timeout, ctx.Err())
		}
		return res, fmt.Errorf("ssh command: %w", runErr)
	}
	return res, nil
}

// Dial opens an SSH connection to addr as user, verifies the host key against
// known_hosts and opens a direct-tcpip channel to destination (host:port as
// seen from the SSH server, typically a loopback address). The returned
// net.Conn streams over that channel; closing it closes both the channel and
// the SSH connection. The runner timeout bounds connecting, the SSH handshake
// and opening the channel, not the lifetime of the returned connection.
func (r *Runner) Dial(ctx context.Context, addr, user, destination string) (net.Conn, error) {
	if _, _, err := net.SplitHostPort(destination); err != nil {
		return nil, fmt.Errorf("ssh forward destination %q: %w", destination, err)
	}
	addr = withPort(addr)
	// Reloaded on every call so newly added guests need no restart.
	hostKeys, err := knownhosts.New(r.knownHosts)
	if err != nil {
		return nil, fmt.Errorf("known_hosts: %w", err)
	}
	algos, err := hostKeyAlgorithms(hostKeys, addr)
	if err != nil {
		return nil, err
	}

	dialCtx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	conn, err := r.dial(dialCtx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("ssh dial %s: %w", addr, err)
	}
	stop := context.AfterFunc(dialCtx, func() { _ = conn.Close() })
	cfg := &ssh.ClientConfig{
		User:              user,
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(r.signer)},
		HostKeyCallback:   hostKeys,
		HostKeyAlgorithms: algos,
		Timeout:           r.timeout,
	}
	c, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		stop()
		_ = conn.Close()
		if dialCtx.Err() != nil {
			return nil, fmt.Errorf("ssh %s: %w", addr, dialCtx.Err())
		}
		return nil, fmt.Errorf("ssh %s: %w", addr, err)
	}
	if !stop() {
		// The context ended while the handshake finished; do not return a
		// connection whose underlying socket may already be closing.
		_ = conn.Close()
		if err := dialCtx.Err(); err != nil {
			return nil, fmt.Errorf("ssh %s: %w", addr, err)
		}
		return nil, fmt.Errorf("ssh %s: connection closed", addr)
	}
	client := ssh.NewClient(c, chans, reqs)
	forwarded, err := client.DialContext(dialCtx, "tcp", destination)
	if err != nil {
		_ = client.Close()
		if dialCtx.Err() != nil {
			return nil, fmt.Errorf("ssh forward to %s: %w", destination, dialCtx.Err())
		}
		return nil, fmt.Errorf("ssh forward to %s: %w", destination, err)
	}
	return &sshClientConn{Conn: forwarded, client: client}, nil
}

type sshClientConn struct {
	net.Conn
	client *ssh.Client
	once   sync.Once
	err    error
}

func (c *sshClientConn) Close() error {
	c.once.Do(func() {
		if c.Conn != nil {
			c.err = c.Conn.Close()
		}
		if err := c.client.Close(); err != nil && c.err == nil {
			c.err = err
		}
	})
	return c.err
}

func withPort(addr string) string {
	if _, _, err := net.SplitHostPort(addr); err == nil {
		return addr
	}
	return net.JoinHostPort(strings.Trim(addr, "[]"), "22")
}

var (
	probeOnce sync.Once
	probeKey  ssh.PublicKey
)

// hostKeyAlgorithms asks known_hosts which key types it holds for addr, so
// the handshake negotiates a type we can verify (otherwise a server offering
// RSA first fails against an ed25519-only entry). An unknown host is an error.
func hostKeyAlgorithms(cb ssh.HostKeyCallback, addr string) ([]string, error) {
	probeOnce.Do(func() {
		pub, _, _ := ed25519.GenerateKey(nil)
		probeKey, _ = ssh.NewPublicKey(pub)
	})
	_, port, _ := net.SplitHostPort(addr)
	p, _ := strconv.Atoi(port)
	err := cb(addr, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: p}, probeKey)
	var ke *knownhosts.KeyError
	if !errors.As(err, &ke) {
		if err == nil {
			return nil, nil
		}
		return nil, fmt.Errorf("known_hosts: %w", err)
	}
	if len(ke.Want) == 0 {
		return nil, fmt.Errorf("host %s is not in known_hosts; add it after checking its fingerprint (ssh-keyscan -t ed25519 <host> >> known_hosts)", addr)
	}
	var algos []string
	seen := map[string]bool{}
	add := func(a ...string) {
		for _, x := range a {
			if !seen[x] {
				seen[x] = true
				algos = append(algos, x)
			}
		}
	}
	for _, k := range ke.Want {
		switch t := k.Key.Type(); t {
		case ssh.KeyAlgoRSA:
			add(ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA)
		default:
			add(t)
		}
	}
	return algos, nil
}

// capBuffer keeps the first max bytes and drops the rest.
type capBuffer struct {
	buf       bytes.Buffer
	max       int
	truncated bool
}

func (b *capBuffer) Write(p []byte) (int, error) {
	if room := b.max - b.buf.Len(); room > 0 {
		if len(p) > room {
			b.buf.Write(p[:room])
			b.truncated = true
		} else {
			b.buf.Write(p)
		}
	} else if len(p) > 0 {
		b.truncated = true
	}
	return len(p), nil
}

func (b *capBuffer) String() string { return b.buf.String() }

var _ io.Writer = (*capBuffer)(nil)

// Quote quotes s for a POSIX shell.
func Quote(s string) string {
	if s != "" && strings.IndexFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("@%+=:,./_-", r))
	}) < 0 {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// Join quotes argv into one shell command line.
func Join(argv ...string) string {
	q := make([]string, len(argv))
	for i, a := range argv {
		q[i] = Quote(a)
	}
	return strings.Join(q, " ")
}
