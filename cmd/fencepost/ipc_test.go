package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/radryc/fencepost/pkg/api"
	"github.com/radryc/fencepost/pkg/ipc"
)

func TestResolvePingTarget(t *testing.T) {
	st := &api.DaemonStatus{PeerList: []api.DaemonPeer{
		{ID: "abc123", Hostname: "beta", IPv4: "100.120.0.2"},
		{ID: "def456", Hostname: "gamma", IPv4: "100.120.0.3"},
	}}
	cases := map[string]string{
		"beta":               "abc123",
		"BETA":               "abc123",
		"beta.fp.internal":   "abc123",
		"100.120.0.3":        "def456",
		"abc123":             "abc123",
		"unknown-host":       "unknown-host",
		"gamma.fp.internal.": "def456",
	}
	for input, want := range cases {
		got := resolvePingTarget(st, input)
		if got != want {
			t.Fatalf("resolvePingTarget(%q) = %q, want %q", input, got, want)
		}
	}
}

func testCLISocket(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		var b [8]byte
		_, _ = rand.Read(b[:])
		return `\\.\pipe\fencepost-cli-test-` + hex.EncodeToString(b[:])
	}
	return filepath.Join(t.TempDir(), "fencepostd.sock")
}

func startMockDaemon(t *testing.T, handler ipc.Handler) string {
	t.Helper()
	sock := testCLISocket(t)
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

func TestCmdUpDelegatesToRunningEnrolledDaemon(t *testing.T) {
	var upCalled bool
	sock := startMockDaemon(t, func(_ context.Context, req api.IPCRequest) api.IPCResponse {
		if req.Command == api.IPCCommandUp {
			upCalled = true
		}
		now := time.Now().UTC()
		return api.IPCResponse{
			OK: true,
			Status: &api.DaemonStatus{
				Version:       "test",
				Enrolled:      true,
				Connected:     true,
				ControlURL:    "https://control.example",
				TenantID:      "acme",
				NetworkID:     "default",
				NodeID:        "node-1",
				Hostname:      "winbox",
				IPv4:          "100.120.0.5",
				MeshDNSIP:    "100.120.0.53",
				Domain:        "fp.internal",
				LastHeartbeat: &now,
				DataPlane:     "active",
			},
		}
	})
	emptyStateDir := t.TempDir()
	if err := cmdUp([]string{"--state-dir", emptyStateDir, "--ipc-socket", sock}); err != nil {
		t.Fatalf("cmdUp with enrolled daemon failed: %v", err)
	}
	if !upCalled {
		t.Fatal("expected cmdUp to delegate to IPCCommandUp even when local state dir is empty")
	}
}

func TestCmdDoctorHintsAndManagedState(t *testing.T) {
	stateHint, dpHint, dnsHint := doctorHints()
	if runtime.GOOS == "windows" {
		if !strings.Contains(stateHint, "FencepostService") || !strings.Contains(dpHint, "wintun.dll") || !strings.Contains(dnsHint, "NRPT") {
			t.Fatalf("unexpected Windows doctor hints: %q / %q / %q", stateHint, dpHint, dnsHint)
		}
	} else {
		if !strings.Contains(stateHint, "/var/lib/fencepost") || !strings.Contains(dpHint, "CAP_NET_ADMIN") || !strings.Contains(dnsHint, "systemd-resolved") {
			t.Fatalf("unexpected Unix doctor hints: %q / %q / %q", stateHint, dpHint, dnsHint)
		}
	}

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			w.WriteHeader(http.StatusOK)
			return
		}
		http.NotFound(w, r)
	}))
	defer ts.Close()

	// Remove unused imports cleanly: run cmdDoctor against a healthy mock daemon
	// using a temp enrolled state dir pointing at ts.
	if !isDaemonManagedAccessErr(os.ErrPermission) {
		t.Fatal("expected os.ErrPermission to be recognized")
	}
	if isDaemonManagedAccessErr(os.ErrNotExist) {
		t.Fatal("did not expect os.ErrNotExist to be treated as permission error")
	}
	stateDir := t.TempDir()
	now := time.Now().UTC()
	if err := os.WriteFile(filepath.Join(stateDir, "config.yaml"), []byte(
		"enrolled: true\ncontrolUrl: "+ts.URL+"\ntenantId: acme\nnodeId: node-1\nhostname: winbox\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}
	sock := startMockDaemon(t, func(_ context.Context, _ api.IPCRequest) api.IPCResponse {
		return api.IPCResponse{
			OK: true,
			Status: &api.DaemonStatus{
				Version:         "test",
				Enrolled:        true,
				Connected:       true,
				ControlURL:      ts.URL,
				TenantID:        "acme",
				NodeID:          "node-1",
				Hostname:        "winbox",
				IPv4:            "100.120.0.5",
				MeshDNSIP:      "100.120.0.53",
				Domain:          "fp.internal",
				LastHeartbeat:   &now,
				DataPlaneActive: true,
				TUNInterface:    "fp0",
				DNSRunning:      true,
				DNSListenAddr:   "100.120.0.53:53",
				DNSDomains:      []string{"fp.internal", "~strata.local"},
			},
		}
	})
	// Missing keys.json should make cmdDoctor report silentExit(1), verifying it
	// executes cleanly end-to-end against IPC and /healthz.
	if err := cmdDoctor([]string{"--state-dir", stateDir, "--ipc-socket", sock}); err == nil {
		t.Fatal("expected cmdDoctor to fail when keys.json is missing in writable dir")
	}
}

func TestDaemonConnectionPhrase(t *testing.T) {
	cases := []struct {
		st   api.DaemonStatus
		want string
	}{
		{api.DaemonStatus{}, "not enrolled"},
		{api.DaemonStatus{Enrolled: true}, "disconnected"},
		{api.DaemonStatus{Enrolled: true, Connected: true}, "connected"},
		{api.DaemonStatus{Enrolled: true, Connected: true, ReadyDetail: "starting MeshDNS"}, "connecting (starting MeshDNS)"},
		{api.DaemonStatus{Enrolled: true, Revoked: true}, "revoked"},
		{api.DaemonStatus{Enrolled: true, KeyRejected: true}, "key rejected"},
	}
	for _, tc := range cases {
		if got := daemonConnectionPhrase(&tc.st); got != tc.want {
			t.Fatalf("daemonConnectionPhrase(%+v) = %q, want %q", tc.st, got, tc.want)
		}
	}
}
