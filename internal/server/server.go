// Package server wires the MCP server, authentication and HTTP transport.
package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/yh2237/pve-agent/internal/admin"
	"github.com/yh2237/pve-agent/internal/config"
	"github.com/yh2237/pve-agent/internal/guard"
	"github.com/yh2237/pve-agent/internal/oauth"
	"github.com/yh2237/pve-agent/internal/pve"
	"github.com/yh2237/pve-agent/internal/relay"
	"github.com/yh2237/pve-agent/internal/remote"
	"github.com/yh2237/pve-agent/internal/store"
	"github.com/yh2237/pve-agent/internal/tools"
)

const instructions = `pve-agent manages Proxmox VE guests (VMs and LXC containers) for you.
Start with pve_info to see the hosts, protected VMIDs and SSH targets, then pve_list_guests.
Proxmox-level work (status, start, shutdown, snapshots) uses the pve_* tools. Work inside a guest uses ssh_exec and the unit_* tools as the configured SSH user; unit_* only accepts units matching the configured unit_pattern (see pve_info).
pve_agent_exec runs as root in a VM and is only for bootstrap and recovery when SSH does not work.
Protected guests (protected_vmids, e.g. the guest running this server) refuse disruptive operations; do not try to work around that.
Take a snapshot (pve_snapshot_create) before risky changes.`

type Server struct {
	cfg    *config.Config
	log    *slog.Logger
	mcp    *mcp.Server
	oauth  *oauth.Server
	store  *store.Store
	admin  *admin.Handler
	deps   *tools.Deps
	relays []relayRoute
}

type relayRoute struct {
	path    string
	handler http.Handler
}

// New builds the server. clients overrides the Proxmox clients built from the
// config (tests); pass nil normally.
func New(cfg *config.Config, version string, log *slog.Logger, clients map[string]*pve.Client) (*Server, error) {
	if clients == nil {
		clients = map[string]*pve.Client{}
		for _, h := range cfg.Hosts {
			c, err := pve.New(pve.Options{
				BaseURL:     h.URL,
				TokenID:     h.TokenID,
				TokenSecret: h.TokenSecret,
				CAFile:      h.CAFile,
				Insecure:    h.InsecureSkipVerify,
			})
			if err != nil {
				return nil, fmt.Errorf("host %s: %w", h.Name, err)
			}
			clients[h.Name] = c
		}
	}
	protected := map[string][]int{}
	templates := map[string][]int{}
	for _, h := range cfg.Hosts {
		protected[h.Name] = h.ProtectedVMIDs
		templates[h.Name] = []int{h.VM.TemplateVMID}
	}
	var runner *remote.Runner
	if cfg.SSHEnabled() {
		var err error
		runner, err = remote.New(remote.Options{
			KeyFile:        cfg.SSH.KeyFile,
			KnownHostsFile: cfg.SSH.KnownHostsFile,
			Timeout:        time.Duration(cfg.SSH.TimeoutSec) * time.Second,
		})
		if err != nil {
			return nil, err
		}
	}
	var relayRoutes []relayRoute
	for _, rc := range cfg.MCPRelays {
		if runner == nil {
			return nil, fmt.Errorf("mcp_relays[%s]: ssh.key_file is required", rc.Name)
		}
		target, ok := cfg.Target(rc.SSHTarget)
		if !ok {
			return nil, fmt.Errorf("mcp_relays[%s]: ssh target %q is not in ssh.targets", rc.Name, rc.SSHTarget)
		}
		user := target.User
		if user == "" {
			user = cfg.SSH.User
		}
		rh, err := relay.New(relay.Options{
			Name:            rc.Name,
			SSHAddress:      target.Address,
			SSHUser:         user,
			UpstreamAddress: rc.UpstreamAddress,
			UpstreamPath:    rc.UpstreamPath,
			UpstreamToken:   rc.UpstreamToken,
			Allowlist:       rc.ToolAllowlist,
			Dial:            runner.Dial,
			Log:             log,
		})
		if err != nil {
			return nil, fmt.Errorf("mcp_relays[%s]: %w", rc.Name, err)
		}
		relayRoutes = append(relayRoutes, relayRoute{path: config.RelayPath(rc.Name), handler: rh})
	}
	deps := &tools.Deps{
		Version: version,
		Cfg:     cfg,
		PVE:     clients,
		Guard:   guard.New(protected, templates),
		SSH:     runner,
		Log:     log,
	}
	s := mcp.NewServer(&mcp.Implementation{Name: "pve-agent", Version: version}, &mcp.ServerOptions{
		Instructions: instructions,
		Logger:       log,
	})
	tools.Register(s, deps)

	srv := &Server{cfg: cfg, log: log, mcp: s, deps: deps, relays: relayRoutes}
	if cfg.StateFile != "" {
		st, warnings, err := store.Open(cfg.StateFile)
		if err != nil {
			return nil, err
		}
		for _, w := range warnings {
			log.Warn(w)
		}
		srv.store = st
	}
	keyID := ""
	if cfg.Public != nil {
		oa, err := oauth.New(cfg.Public, config.MCPPath, cfg.AuthToken, "manage Proxmox guests and run commands in them")
		if err != nil {
			return nil, err
		}
		if srv.store != nil {
			oa.UseStore(srv.store)
		}
		for _, route := range srv.relays {
			oa.AddResource(route.path)
		}
		srv.oauth = oa
		keyID = oa.KeyID()
	}
	knownPaths := []string{config.MCPPath}
	for _, route := range srv.relays {
		knownPaths = append(knownPaths, route.path)
	}
	adm, err := admin.New(admin.Options{
		OwnerToken: cfg.AuthToken,
		Secure:     cfg.Public != nil && cfg.Public.Scheme == "https",
		Store:      srv.store,
		OAuthKeyID: keyID,
		StaticMCP:  *cfg.AllowStaticTokenMCP,
		KnownPaths: knownPaths,
		Log:        log,
	})
	if err != nil {
		return nil, err
	}
	srv.admin = adm
	log.Info("pve-agent configured",
		"hosts", len(cfg.Hosts),
		"protected", protected,
		"ssh", runner != nil,
		"ssh_targets", len(cfg.SSH.Targets),
		"mcp_relays", len(cfg.MCPRelays),
		"oauth", srv.oauth != nil,
		"state_file", cfg.StateFile,
		"static_token_mcp", *cfg.AllowStaticTokenMCP,
		"tools", tools.Names(runner != nil),
	)
	return srv, nil
}

func (s *Server) MCP() *mcp.Server { return s.mcp }

// Store is the token/grant state (nil without a state file).
func (s *Server) Store() *store.Store { return s.store }

// OAuth is the authorization server (nil without public_url).
func (s *Server) OAuth() *oauth.Server { return s.oauth }

// Admin is the management page handler.
func (s *Server) Admin() *admin.Handler { return s.admin }

// Handler serves /mcp, /relay/<name>/mcp (owner token, named token or OAuth
// access token), /healthz, the admin page and, with public_url, the OAuth
// endpoints.
func (s *Server) Handler() http.Handler {
	public := s.cfg.Public
	var mcpHandler http.Handler = mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s.mcp }, &mcp.StreamableHTTPOptions{
		Logger:         s.log,
		SessionTimeout: time.Hour,
		// CheckHost replaces the SDK's loopback-only check when the
		// server sits behind a tunnel with a public host name.
		DisableLocalhostProtection: public != nil,
	})
	var verifyOAuth func(string) (*auth.TokenInfo, error)
	if s.oauth != nil {
		verifyOAuth = s.oauth.VerifyAccessToken
	}
	verifier := BearerVerifier(s.cfg.AuthToken, *s.cfg.AllowStaticTokenMCP, s.store, verifyOAuth)
	csrf := http.NewCrossOriginProtection()
	protect := func(next http.Handler, path string) http.Handler {
		metadataURL := ""
		if s.oauth != nil {
			metadataURL = s.oauth.ResourceMetadataURLFor(path)
		}
		h := auth.RequireBearerToken(verifier, &auth.RequireBearerTokenOptions{
			ResourceMetadataURL:    metadataURL,
			AllowMissingExpiration: true,
		})(next)
		return csrf.Handler(h)
	}
	h := protect(mcpHandler, config.MCPPath)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.Handle(config.MCPPath, h)
	mux.Handle(config.MCPPath+"/", h)
	for _, route := range s.relays {
		mux.Handle(route.path, protect(route.handler, route.path))
	}
	if s.oauth != nil {
		s.oauth.Register(mux, csrf)
	}
	s.admin.Register(mux)
	if public != nil {
		return CheckHost([]string{public.Host}, mux)
	}
	return mux
}

// Run serves HTTP until ctx ends.
func (s *Server) Run(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.cfg.Listen)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	if s.oauth != nil {
		s.log.Info("OAuth enabled", "mcp_url", s.oauth.Resource())
	}
	s.log.Info("listening", "addr", ln.Addr().String(), "path", config.MCPPath)
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(ln) }()
	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil && !errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return nil
}

// BearerVerifier accepts the owner's static auth token (if allowStatic), a
// named token from pats (if non-nil) or, if oauth is non-nil, an OAuth
// access token. Named tokens with path scopes are accepted only for a
// matching request path. The static token is hashed first so the comparison
// time does not depend on its length.
func BearerVerifier(static string, allowStatic bool, pats *store.Store, oauthVerify func(string) (*auth.TokenInfo, error)) auth.TokenVerifier {
	want := sha256.Sum256([]byte(static))
	return func(_ context.Context, got string, req *http.Request) (*auth.TokenInfo, error) {
		h := sha256.Sum256([]byte(got))
		if subtle.ConstantTimeCompare(h[:], want[:]) == 1 {
			if !allowStatic {
				return nil, auth.ErrInvalidToken
			}
			return &auth.TokenInfo{UserID: "static-token", Scopes: []string{oauth.Scope}}, nil
		}
		if store.LooksLikeToken(got) {
			if pats == nil {
				return nil, auth.ErrInvalidToken
			}
			t, err := pats.VerifyToken(got)
			if err != nil {
				return nil, auth.ErrInvalidToken
			}
			path := ""
			if req != nil && req.URL != nil {
				path = req.URL.Path
			}
			if !t.AllowsPath(path) {
				return nil, auth.ErrInvalidToken
			}
			info := &auth.TokenInfo{UserID: fmt.Sprintf("pat:%s#%s", t.Name, t.ID), Scopes: []string{oauth.Scope}}
			if t.Expires != nil {
				info.Expiration = *t.Expires
			}
			return info, nil
		}
		if oauthVerify != nil {
			return oauthVerify(got)
		}
		return nil, auth.ErrInvalidToken
	}
}

// CheckHost rejects requests whose Host header is neither loopback nor in
// allowed (DNS-rebinding protection that still works behind a tunnel).
func CheckHost(allowed []string, next http.Handler) http.Handler {
	set := map[string]bool{}
	for _, h := range allowed {
		set[strings.ToLower(h)] = true
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := strings.ToLower(r.Host)
		name := host
		if h, _, err := net.SplitHostPort(host); err == nil {
			name = h
		}
		if !set[host] && !set[name] && !isLoopbackName(name) {
			http.Error(w, "Forbidden: invalid Host header", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func isLoopbackName(name string) bool {
	name = strings.Trim(name, "[]")
	if name == "localhost" {
		return true
	}
	ip := net.ParseIP(name)
	return ip != nil && ip.IsLoopback()
}
