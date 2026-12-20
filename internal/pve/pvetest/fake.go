// Package pvetest is an in-memory fake of the parts of the Proxmox VE API
// that pve-agent uses, served over TLS with httptest, for unit tests.
package pvetest

import (
	"encoding/json"
	"encoding/pem"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yh2237/pve-agent/internal/pve"
)

type Guest struct {
	VMID     int
	Name     string
	Node     string
	Type     pve.Kind
	Status   string
	Template bool
	// Config is returned by GET .../config and updated by PUT .../config
	// and resize. Clones copy it.
	Config map[string]any
}

// Call is one request the fake received.
type Call struct {
	Method string
	Path   string // without /api2/json
	Form   url.Values
}

type Server struct {
	*httptest.Server
	TokenID string
	Secret  string

	mu        sync.Mutex
	guests    []Guest
	snapshots map[int][]pve.Snapshot
	calls     []Call
	// TaskExit is the exitstatus of every task (default "OK").
	TaskExit string
	// TaskRunningPolls is how many task status polls report "running" first.
	TaskRunningPolls int
	taskPolls        map[string]int
	// ExecRunningPolls is how many exec-status polls report not exited.
	ExecRunningPolls int
	ExecResult       pve.ExecResult
	execPolls        int
	// Forbidden makes every request fail with 403 (permission tests).
	Forbidden bool
	// ResizeSync makes resize answer null (older Proxmox) instead of a UPID.
	ResizeSync bool
}

// AddGuest adds a guest after the fake has started.
func (s *Server) AddGuest(g Guest) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.guests = append(s.guests, g)
}

// Writes returns the requests that change state (everything but GET).
func (s *Server) Writes() []Call {
	var out []Call
	for _, c := range s.Calls() {
		if c.Method != http.MethodGet {
			out = append(out, c)
		}
	}
	return out
}

// New starts a fake API on a TLS test server. guests are its initial guests.
func New(t testing.TB, guests ...Guest) *Server {
	t.Helper()
	s := &Server{
		TokenID:   "agent@pve!mgmt",
		Secret:    "00000000-1111-2222-3333-444444444444",
		guests:    guests,
		snapshots: map[int][]pve.Snapshot{},
		taskPolls: map[string]int{},
		TaskExit:  "OK",
	}
	s.Server = httptest.NewTLSServer(http.HandlerFunc(s.serve))
	t.Cleanup(s.Close)
	return s
}

// CAFile writes the server's certificate as a PEM file (like
// /etc/pve/pve-root-ca.pem) and returns its path.
func (s *Server) CAFile(t testing.TB) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "pve-root-ca.pem")
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw})
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// Client returns a pve.Client that trusts the fake via its CA file.
func (s *Server) Client(t testing.TB) *pve.Client {
	t.Helper()
	c, err := pve.New(pve.Options{
		BaseURL:      s.URL,
		TokenID:      s.TokenID,
		TokenSecret:  s.Secret,
		CAFile:       s.CAFile(t),
		PollInterval: time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// Calls returns the requests received so far.
func (s *Server) Calls() []Call {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Call(nil), s.calls...)
}

// Posts returns the POST requests received so far.
func (s *Server) Posts() []Call {
	var out []Call
	for _, c := range s.Calls() {
		if c.Method == http.MethodPost {
			out = append(out, c)
		}
	}
	return out
}

func (s *Server) Guest(vmid int) (Guest, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, g := range s.guests {
		if g.VMID == vmid {
			return g, true
		}
	}
	return Guest{}, false
}

func writeData(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"data": v})
}

func writeErr(w http.ResponseWriter, code int, msg string, errs map[string]string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	body := map[string]any{"data": nil}
	if msg != "" {
		body["message"] = msg
	}
	if errs != nil {
		body["errors"] = errs
	}
	_ = json.NewEncoder(w).Encode(body)
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "PVEAPIToken="+s.TokenID+"="+s.Secret {
		writeErr(w, http.StatusUnauthorized, "authentication failure", nil)
		return
	}
	_ = r.ParseForm()
	form := r.PostForm
	if r.Method == http.MethodGet || r.Method == http.MethodDelete {
		form = r.URL.Query()
	}
	path := strings.TrimPrefix(r.URL.Path, "/api2/json")
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, Call{Method: r.Method, Path: path, Form: form})
	if s.Forbidden {
		writeErr(w, http.StatusForbidden, "Permission check failed", nil)
		return
	}

	seg := strings.Split(strings.Trim(path, "/"), "/")
	switch {
	case r.Method == http.MethodGet && path == "/cluster/resources":
		if form.Get("type") != "vm" {
			writeErr(w, http.StatusBadRequest, "", map[string]string{"type": "expected vm in this fake"})
			return
		}
		var out []map[string]any
		for _, g := range s.guests {
			r := map[string]any{
				"id": fmt.Sprintf("%s/%d", g.Type, g.VMID), "vmid": g.VMID, "name": g.Name,
				"node": g.Node, "type": g.Type, "status": g.Status, "maxmem": 2 << 30, "mem": 1 << 30,
			}
			if g.Template {
				r["template"] = 1
			}
			out = append(out, r)
		}
		writeData(w, out)
	case len(seg) == 5 && seg[0] == "nodes" && seg[2] == "tasks" && seg[4] == "status":
		upid, _ := url.PathUnescape(seg[3])
		n := s.taskPolls[upid]
		s.taskPolls[upid] = n + 1
		if n < s.TaskRunningPolls {
			writeData(w, map[string]any{"upid": upid, "status": "running"})
			return
		}
		writeData(w, map[string]any{"upid": upid, "status": "stopped", "exitstatus": s.TaskExit})
	case len(seg) >= 4 && seg[0] == "nodes" && (seg[2] == "qemu" || seg[2] == "lxc"):
		s.guestEndpoint(w, r.Method, seg, form)
	default:
		writeErr(w, http.StatusNotImplemented, "Method '"+r.Method+" "+path+"' not implemented", nil)
	}
}

func (s *Server) find(node string, kind pve.Kind, vmid int) *Guest {
	for i := range s.guests {
		g := &s.guests[i]
		if g.VMID == vmid && g.Node == node && g.Type == kind {
			return g
		}
	}
	return nil
}

func upid(node, typ string, vmid int) string {
	return fmt.Sprintf("UPID:%s:0000ABCD:00001234:676A0000:%s:%d:agent@pve!mgmt:", node, typ, vmid)
}

func (s *Server) guestEndpoint(w http.ResponseWriter, method string, seg []string, form url.Values) {
	node, kind := seg[1], pve.Kind(seg[2])
	vmid, err := strconv.Atoi(seg[3])
	if err != nil {
		writeErr(w, http.StatusBadRequest, "", map[string]string{"vmid": "invalid"})
		return
	}
	g := s.find(node, kind, vmid)
	if g == nil {
		writeErr(w, http.StatusInternalServerError, fmt.Sprintf("Configuration file 'nodes/%s/%s/%d.conf' does not exist", node, kind, vmid), nil)
		return
	}
	rest := strings.Join(seg[4:], "/")
	switch {
	case method == http.MethodDelete && rest == "":
		if g.Status != "stopped" {
			writeErr(w, http.StatusInternalServerError, fmt.Sprintf("VM %d is running - destroy failed", vmid), nil)
			return
		}
		for i := range s.guests {
			if &s.guests[i] == g {
				s.guests = append(s.guests[:i], s.guests[i+1:]...)
				break
			}
		}
		writeData(w, upid(node, string(kind)+"destroy", vmid))
	case method == http.MethodGet && rest == "config":
		cfg := map[string]any{"name": g.Name}
		maps.Copy(cfg, g.Config)
		writeData(w, cfg)
	case method == http.MethodPut && rest == "config":
		if g.Config == nil {
			g.Config = map[string]any{}
		}
		for k := range form {
			g.Config[k] = form.Get(k)
		}
		writeData(w, nil)
	case method == http.MethodPost && rest == "clone" && kind == pve.KindQEMU:
		newid, err := strconv.Atoi(form.Get("newid"))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "", map[string]string{"newid": "property is missing"})
			return
		}
		for _, o := range s.guests {
			if o.VMID == newid {
				writeErr(w, http.StatusInternalServerError, fmt.Sprintf("unable to create VM %d: config file already exists", newid), nil)
				return
			}
		}
		cfg := maps.Clone(g.Config)
		if cfg == nil {
			cfg = map[string]any{}
		}
		if d, ok := cfg["scsi0"].(string); ok {
			cfg["scsi0"] = strings.Replace(d, fmt.Sprintf("base-%d-disk-0", vmid), fmt.Sprintf("vm-%d-disk-0", newid), 1)
		}
		s.guests = append(s.guests, Guest{VMID: newid, Name: form.Get("name"), Node: node, Type: pve.KindQEMU, Status: "stopped", Config: cfg})
		writeData(w, upid(node, "qmclone", vmid))
	case method == http.MethodPut && rest == "resize" && kind == pve.KindQEMU:
		disk := form.Get("disk")
		cur, _ := g.Config[disk].(string)
		if cur == "" {
			writeErr(w, http.StatusBadRequest, "", map[string]string{"disk": "no such disk"})
			return
		}
		g.Config[disk] = regexp.MustCompile(`size=[^,]*`).ReplaceAllString(cur, "size="+form.Get("size"))
		if s.ResizeSync {
			writeData(w, nil)
			return
		}
		writeData(w, upid(node, "resize", vmid))
	case method == http.MethodGet && rest == "status/current":
		writeData(w, map[string]any{"vmid": g.VMID, "name": g.Name, "status": g.Status, "agent": 1, "uptime": 3600})
	case method == http.MethodPost && strings.HasPrefix(rest, "status/"):
		action := strings.TrimPrefix(rest, "status/")
		switch action {
		case "start", "reboot":
			g.Status = "running"
		case "stop", "shutdown":
			g.Status = "stopped"
		default:
			writeErr(w, http.StatusNotImplemented, "unknown action", nil)
			return
		}
		writeData(w, upid(node, string(kind)+action, vmid))
	case method == http.MethodGet && rest == "snapshot":
		list := append([]pve.Snapshot(nil), s.snapshots[vmid]...)
		parent := ""
		if len(list) > 0 {
			parent = list[len(list)-1].Name
		}
		list = append(list, pve.Snapshot{Name: "current", Description: "You are here!", Parent: parent})
		writeData(w, list)
	case method == http.MethodPost && rest == "snapshot":
		name := form.Get("snapname")
		if name == "" {
			writeErr(w, http.StatusBadRequest, "", map[string]string{"snapname": "property is missing"})
			return
		}
		s.snapshots[vmid] = append(s.snapshots[vmid], pve.Snapshot{Name: name, Description: form.Get("description"), SnapTime: 1766000000})
		writeData(w, upid(node, string(kind)+"snapshot", vmid))
	case method == http.MethodPost && rest == "agent/exec" && kind == pve.KindQEMU:
		if len(form["command"]) == 0 {
			writeErr(w, http.StatusBadRequest, "", map[string]string{"command": "property is missing"})
			return
		}
		s.execPolls = 0
		writeData(w, map[string]any{"pid": 4242})
	case method == http.MethodGet && rest == "agent/exec-status" && kind == pve.KindQEMU:
		if form.Get("pid") != "4242" {
			writeErr(w, http.StatusInternalServerError, "unknown pid", nil)
			return
		}
		s.execPolls++
		if s.execPolls <= s.ExecRunningPolls {
			writeData(w, map[string]any{"exited": 0})
			return
		}
		res := s.ExecResult
		res.Exited = true
		writeData(w, res)
	default:
		writeErr(w, http.StatusNotImplemented, "Method '"+method+" "+rest+"' not implemented", nil)
	}
}
