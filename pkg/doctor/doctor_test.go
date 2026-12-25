package doctor

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/radryc/fencepost/pkg/api"
	"github.com/radryc/fencepost/pkg/ipc"
)

func testSocket(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		var b [8]byte
		_, _ = rand.Read(b[:])
		return `\\.\pipe\fencepost-doctor-test-` + hex.EncodeToString(b[:])
	}
	return filepath.Join(t.TempDir(), "fencepostd.sock")
}

func startMockIPC(t *testing.T, handler ipc.Handler) string {
	t.Helper()
	sock := testSocket(t)
	ln, err := ipc.Listen(sock, 0o660)
	if err != nil {
		t.Fatalf("ipc.Listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		_ = ipc.Serve(ctx, ln, handler)
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return sock
}

func findCheck(t *testing.T, r *Report, name string) Check {
	t.Helper()
	for _, c := range r.Checks {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("check %q not found in %+v", name, r.Checks)
	return Check{}
}

func TestHelpers(t *testing.T) {
	sHint, dHint, nHint := Hints()
	if sHint == "" || dHint == "" || nHint == "" {
		t.Fatal("Hints returned empty string")
	}
	for _, live := range []string{"lan", "wan", "relay", "LAN", " Wan "} {
		if !IsLivePath(live) {
			t.Fatalf("expected IsLivePath(%q) = true", live)
		}
	}
	for _, dead := range []string{"", "none", "punching", "down"} {
		if IsLivePath(dead) {
			t.Fatalf("expected IsLivePath(%q) = false", dead)
		}
	}
	if FormatAge(-time.Second) != "0s ago" {
		t.Fatalf("FormatAge negative = %q", FormatAge(-time.Second))
	}
	if FormatAge(42*time.Second) != "42s ago" {
		t.Fatalf("FormatAge 42s = %q", FormatAge(42*time.Second))
	}
	if FormatAge(5*time.Minute) != "5m ago" {
		t.Fatalf("FormatAge 5m = %q", FormatAge(5*time.Minute))
	}
	if FormatAge(3*time.Hour) != "3h ago" {
		t.Fatalf("FormatAge 3h = %q", FormatAge(3*time.Hour))
	}
	if FormatAge(48*time.Hour) != "2d ago" {
		t.Fatalf("FormatAge 48h = %q", FormatAge(48*time.Hour))
	}
}

func TestNodeConnectivityStates(t *testing.T) {
	dir := t.TempDir()
	missingSock := testSocket(t)

	// Offline daemon.
	r := Run(context.Background(), Options{StateDir: dir, IPCSocket: missingSock})
	c := findCheck(t, r, "Node connectivity")
	if c.Status != StatusWarn || !strings.Contains(c.Detail, "not running") {
		t.Fatalf("offline check = %+v", c)
	}

	// Not enrolled.
	sock := startMockIPC(t, func(_ context.Context, _ api.IPCRequest) api.IPCResponse {
		return api.IPCResponse{OK: true, Status: &api.DaemonStatus{Enrolled: false}}
	})
	r = Run(context.Background(), Options{StateDir: dir, IPCSocket: sock})
	c = findCheck(t, r, "Node connectivity")
	if c.Status != StatusWarn || !strings.Contains(c.Detail, "not enrolled") && !strings.Contains(c.Detail, "enrolled") {
		t.Fatalf("not enrolled check = %+v", c)
	}

	// Disconnected.
	sockDisc := startMockIPC(t, func(_ context.Context, _ api.IPCRequest) api.IPCResponse {
		return api.IPCResponse{OK: true, Status: &api.DaemonStatus{Enrolled: true, Connected: false}}
	})
	r = Run(context.Background(), Options{StateDir: dir, IPCSocket: sockDisc})
	c = findCheck(t, r, "Node connectivity")
	if c.Status != StatusFail || !strings.Contains(c.Detail, "disconnected") {
		t.Fatalf("disconnected check = %+v", c)
	}

	// Connected with 0 peers.
	sockEmpty := startMockIPC(t, func(_ context.Context, _ api.IPCRequest) api.IPCResponse {
		return api.IPCResponse{OK: true, Status: &api.DaemonStatus{Enrolled: true, Connected: true}}
	})
	r = Run(context.Background(), Options{StateDir: dir, IPCSocket: sockEmpty})
	c = findCheck(t, r, "Node connectivity")
	if c.Status != StatusWarn || !strings.Contains(c.Detail, "no other nodes") {
		t.Fatalf("zero peers check = %+v", c)
	}
}

func TestRunProbePeersScenarios(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()
	dir := t.TempDir()
	now := time.Now().UTC()

	// All peers reachable (1 direct, 1 relay).
	sockAll := startMockIPC(t, func(_ context.Context, req api.IPCRequest) api.IPCResponse {
		st := &api.DaemonStatus{
			Enrolled:      true,
			Connected:     true,
			ControlURL:    ts.URL,
			LastHeartbeat: &now,
			Peers:         2,
			PeerList: []api.DaemonPeer{
				{ID: "p1", Hostname: "alpha", IPv4: "100.120.0.2", Path: "lan", RTTMs: 4},
				{ID: "p2", Hostname: "beta", IPv4: "100.120.0.3", Path: "relay", RTTMs: 38},
			},
		}
		if req.Command == api.IPCCommandPing {
			return api.IPCResponse{OK: true, Message: "pong from " + req.Target, Status: st}
		}
		return api.IPCResponse{OK: true, Status: st}
	})
	r := Run(context.Background(), Options{StateDir: dir, IPCSocket: sockAll, ProbePeers: true, HealthClient: ts.Client()})
	c := findCheck(t, r, "Node connectivity")
	if c.Status != StatusPass || !strings.Contains(c.Detail, "all 2 peer(s) reachable (1 direct, 1 relay)") {
		t.Fatalf("all reachable check = %+v", c)
	}
	if r.ReachablePeers != 2 || r.TotalPeers != 2 {
		t.Fatalf("counts = %d/%d, want 2/2", r.ReachablePeers, r.TotalPeers)
	}

	// Partial reachability: pong + punch initiated + error.
	sockPartial := startMockIPC(t, func(_ context.Context, req api.IPCRequest) api.IPCResponse {
		st := &api.DaemonStatus{
			Enrolled:      true,
			Connected:     true,
			ControlURL:    ts.URL,
			LastHeartbeat: &now,
			Peers:         3,
			PeerList: []api.DaemonPeer{
				{ID: "p1", Hostname: "alpha", IPv4: "100.120.0.2", Path: "wan", RTTMs: 18},
				{ID: "p2", Hostname: "beta", IPv4: "100.120.0.3", Path: "none"},
				{ID: "p3", Hostname: "gamma", IPv4: "100.120.0.4", Path: "none"},
			},
		}
		if req.Command == api.IPCCommandPing {
			switch req.Target {
			case "p1":
				return api.IPCResponse{OK: true, Message: "pong from p1: 1.2.3.4:41820 via wan (18ms)", Status: st}
			case "p2":
				return api.IPCResponse{OK: true, Message: "punch initiated to p2; waiting for direct path", Status: st}
			default:
				return api.IPCResponse{OK: false, Error: "peer unreachable", Status: st}
			}
		}
		return api.IPCResponse{OK: true, Status: st}
	})
	r = Run(context.Background(), Options{StateDir: dir, IPCSocket: sockPartial, ProbePeers: true, HealthClient: ts.Client()})
	c = findCheck(t, r, "Node connectivity")
	if c.Status != StatusWarn || !strings.Contains(c.Detail, "1 of 3 peer(s) reachable (2 unreachable)") {
		t.Fatalf("partial check = %+v", c)
	}
	if !r.PeerProbes[0].Reachable || !r.PeerProbes[1].Initiated || r.PeerProbes[2].Error == "" {
		t.Fatalf("unexpected probes: %+v", r.PeerProbes)
	}

	// All unreachable (error).
	sockNone := startMockIPC(t, func(_ context.Context, req api.IPCRequest) api.IPCResponse {
		st := &api.DaemonStatus{
			Enrolled:      true,
			Connected:     true,
			ControlURL:    ts.URL,
			LastHeartbeat: &now,
			Peers:         1,
			PeerList: []api.DaemonPeer{
				{ID: "p1", Hostname: "alpha", IPv4: "100.120.0.2", Path: "none"},
			},
		}
		if req.Command == api.IPCCommandPing {
			return api.IPCResponse{OK: false, Error: "timeout waiting for pong", Status: st}
		}
		return api.IPCResponse{OK: true, Status: st}
	})
	r = Run(context.Background(), Options{StateDir: dir, IPCSocket: sockNone, ProbePeers: true, HealthClient: ts.Client()})
	c = findCheck(t, r, "Node connectivity")
	if c.Status != StatusFail || !strings.Contains(c.Detail, "0 of 1 peer(s) reachable") {
		t.Fatalf("none reachable check = %+v", c)
	}

	text := FormatReportText(r)
	if !strings.Contains(text, "Fencepost Doctor Report") || !strings.Contains(text, "Node Reachability Probes") || !strings.Contains(text, "alpha") {
		t.Fatalf("FormatReportText missing expected sections:\n%s", text)
	}
}

func TestStrataGatewayChecks(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()
	dir := t.TempDir()
	now := time.Now().UTC()

	sock := startMockIPC(t, func(_ context.Context, req api.IPCRequest) api.IPCResponse {
		st := &api.DaemonStatus{
			Enrolled:      true,
			Connected:     true,
			ControlURL:    ts.URL,
			LastHeartbeat: &now,
			ActiveCluster: "strata-dev",
			StrataClusters: []api.StrataCluster{
				{Name: "strata-dev", IPv4: "100.120.0.1", ConnectorID: "conn-1", ConnectorHostname: "connector-strata-dev"},
			},
			Peers: 1,
			PeerList: []api.DaemonPeer{
				{ID: "conn-1", Hostname: "connector-strata-dev", IPv4: "100.120.0.1", Path: "lan", RTTMs: 1},
			},
		}
		if req.Command == api.IPCCommandPing {
			return api.IPCResponse{OK: true, Message: "pong from conn-1: 172.21.63.46:41820 via lan (1ms)", Status: st}
		}
		return api.IPCResponse{OK: true, Status: st}
	})

	// 1. PASS: DNS matches and TCP :80 succeeds.
	r := Run(context.Background(), Options{
		StateDir:     dir,
		IPCSocket:    sock,
		ProbePeers:   true,
		HealthClient: ts.Client(),
		LookupHost: func(_ context.Context, _ string) ([]string, error) {
			return []string{"100.120.0.1"}, nil
		},
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		},
	})
	sc := findCheck(t, r, "Strata gateway")
	if sc.Status != StatusPass || !strings.Contains(sc.Detail, "100.120.0.1:80 is reachable") {
		t.Fatalf("strata pass check = %+v", sc)
	}
	nc := findCheck(t, r, "Node connectivity")
	if nc.Status != StatusPass {
		t.Fatalf("node connectivity should PASS when gateway TCP succeeds, got %+v", nc)
	}

	// 2. FAIL on DNS mismatch.
	r = Run(context.Background(), Options{
		StateDir:     dir,
		IPCSocket:    sock,
		ProbePeers:   true,
		HealthClient: ts.Client(),
		LookupHost: func(_ context.Context, _ string) ([]string, error) {
			return []string{"192.168.1.99"}, nil
		},
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			t.Fatal("dial should not run when DNS check fails")
			return nil, nil
		},
	})
	sc = findCheck(t, r, "Strata gateway")
	if sc.Status != StatusFail || !strings.Contains(sc.Detail, "expected 100.120.0.1") {
		t.Fatalf("strata dns mismatch check = %+v", sc)
	}

	// 3. FAIL when Disco UDP ping succeeds but VPN tunnel TCP :80 fails:
	// connector PeerProbe flips to unreachable and Node connectivity is NOT PASS.
	r = Run(context.Background(), Options{
		StateDir:     dir,
		IPCSocket:    sock,
		ProbePeers:   true,
		HealthClient: ts.Client(),
		LookupHost: func(_ context.Context, _ string) ([]string, error) {
			return []string{"100.120.0.1"}, nil
		},
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			return nil, errors.New("i/o timeout")
		},
	})
	sc = findCheck(t, r, "Strata gateway")
	if sc.Status != StatusFail || !strings.Contains(sc.Detail, "Disco UDP succeeded, but VPN tunnel TCP") {
		t.Fatalf("strata tcp fail check = %+v", sc)
	}
	if len(r.PeerProbes) != 1 || r.PeerProbes[0].Reachable || !strings.Contains(r.PeerProbes[0].Error, "Disco OK, but VPN tunnel TCP :80 failed") {
		t.Fatalf("expected connector probe flipped to unreachable, got %+v", r.PeerProbes)
	}
	nc = findCheck(t, r, "Node connectivity")
	if nc.Status == StatusPass {
		t.Fatalf("Node connectivity must not PASS when Strata TCP :80 failed, got %+v", nc)
	}
}
