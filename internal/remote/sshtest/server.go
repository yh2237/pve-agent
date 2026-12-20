// Package sshtest runs an in-process SSH server for tests. It accepts one
// client key, answers "exec" requests through a handler and records the
// commands it received; it never runs anything.
package sshtest

import (
	"crypto/ed25519"
	"encoding/binary"
	"encoding/pem"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// Handler returns what a command prints and its exit status.
type Handler func(user, command, stdin string) (stdout, stderr string, exit uint32)

type Server struct {
	Addr           string // 127.0.0.1:port
	KeyFile        string // client private key (OpenSSH PEM)
	KnownHostsFile string // contains Addr's host key
	HostKey        ssh.PublicKey

	mu       sync.Mutex
	commands []string
	users    []string
}

// Start starts a server whose exec requests are answered by h.
func Start(t testing.TB, h Handler) *Server {
	t.Helper()
	dir := t.TempDir()

	_, hostPriv, _ := ed25519.GenerateKey(nil)
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}
	clientPub, clientPriv, _ := ed25519.GenerateKey(nil)
	clientSSHPub, _ := ssh.NewPublicKey(clientPub)
	block, err := ssh.MarshalPrivateKey(clientPriv, "test")
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(dir, "id_ed25519")
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	// The public half, as ssh-keygen would write it (used for cloud-init).
	if err := os.WriteFile(keyFile+".pub", ssh.MarshalAuthorizedKey(clientSSHPub), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if string(key.Marshal()) == string(clientSSHPub.Marshal()) {
				return nil, nil
			}
			return nil, os.ErrPermission
		},
	}
	cfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	s := &Server{Addr: ln.Addr().String(), KeyFile: keyFile, HostKey: hostSigner.PublicKey()}

	s.KnownHostsFile = filepath.Join(dir, "known_hosts")
	line := knownhosts.Line([]string{knownhosts.Normalize(s.Addr)}, s.HostKey)
	if err := os.WriteFile(s.KnownHostsFile, []byte(line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serveConn(c, cfg, h)
		}
	}()
	return s
}

// Commands returns the exec commands received so far.
func (s *Server) Commands() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.commands...)
}

// Users returns the login user of each exec, in order.
func (s *Server) Users() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.users...)
}

func (s *Server) serveConn(c net.Conn, cfg *ssh.ServerConfig, h Handler) {
	defer c.Close()
	conn, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		return
	}
	defer conn.Close()
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		switch nc.ChannelType() {
		case "session":
			ch, creqs, err := nc.Accept()
			if err != nil {
				return
			}
			go s.serveSession(conn.User(), ch, creqs, h)
		case "direct-tcpip":
			go serveDirectTCPIP(nc)
		default:
			_ = nc.Reject(ssh.UnknownChannelType, "unsupported channel type")
		}
	}
}

// serveDirectTCPIP accepts a direct-tcpip channel and forwards it to the
// requested destination on the local machine, for tunnel tests.
func serveDirectTCPIP(nc ssh.NewChannel) {
	var p struct {
		DestAddr   string
		DestPort   uint32
		OriginAddr string
		OriginPort uint32
	}
	if err := ssh.Unmarshal(nc.ExtraData(), &p); err != nil {
		_ = nc.Reject(ssh.Prohibited, "invalid direct-tcpip request")
		return
	}
	dst := net.JoinHostPort(p.DestAddr, strconv.FormatUint(uint64(p.DestPort), 10))
	target, err := net.Dial("tcp", dst)
	if err != nil {
		_ = nc.Reject(ssh.ConnectionFailed, "connect failed")
		return
	}
	ch, reqs, err := nc.Accept()
	if err != nil {
		_ = target.Close()
		return
	}
	go ssh.DiscardRequests(reqs)
	go func() {
		defer target.Close()
		_, _ = io.Copy(target, ch)
		if tc, ok := target.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer ch.Close()
		_, _ = io.Copy(ch, target)
		_ = ch.CloseWrite()
	}()
}

func (s *Server) serveSession(user string, ch ssh.Channel, reqs <-chan *ssh.Request, h Handler) {
	defer ch.Close()
	for req := range reqs {
		if req.Type != "exec" {
			_ = req.Reply(false, nil)
			continue
		}
		var p struct{ Command string }
		if err := ssh.Unmarshal(req.Payload, &p); err != nil {
			_ = req.Reply(false, nil)
			return
		}
		_ = req.Reply(true, nil)
		s.mu.Lock()
		s.commands = append(s.commands, p.Command)
		s.users = append(s.users, user)
		s.mu.Unlock()

		// Read stdin until the client closes it (it does right away when
		// there is none).
		var in []byte
		buf := make([]byte, 4096)
		for {
			n, err := ch.Read(buf)
			in = append(in, buf[:n]...)
			if err != nil {
				break
			}
		}
		stdout, stderr, code := h(user, p.Command, string(in))
		_, _ = ch.Write([]byte(stdout))
		_, _ = ch.Stderr().Write([]byte(stderr))
		status := make([]byte, 4)
		binary.BigEndian.PutUint32(status, code)
		_, _ = ch.SendRequest("exit-status", false, status)
		return
	}
}
