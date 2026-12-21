package daemon

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/radryc/fencepost/pkg/api"
	"github.com/radryc/fencepost/pkg/client"
	"github.com/radryc/fencepost/pkg/keys"
)

func startTestDaemon(t *testing.T, opts Options) (string, func() error) {
	t.Helper()
	opts.SocketPath = filepath.Join(t.TempDir(), "fencepostd.sock")
	if opts.DNSListen == "" {
		opts.DNSListen = "off"
	}
	if opts.Logger == nil {
		opts.Logger = quietLogger()
	}
	d, err := New(opts)
	if err != nil {
		t.Fatalf("daemon.New: %v", err)
	}
	runCtx, cancel := context.WithCancel(context.Background())
	var runErr error
	done := make(chan struct{})
	go func() {
		runErr = d.Run(runCtx)
		close(done)
	}()
	stop := func() error {
		cancel()
		select {
		case <-done:
			return runErr
		case <-time.After(5 * time.Second):
			return context.DeadlineExceeded
		}
	}
	t.Cleanup(func() { _ = stop() })
	return opts.SocketPath, stop
}

func meshOptions(stateDir string) Options {
	return Options{
		StateDir:             stateDir,
		DNSListen:            "off",
		DiscoListen:          "127.0.0.1:0",
		HeartbeatInterval:    45 * time.Millisecond,
		MapRefreshInterval:   45 * time.Millisecond,
		DiscoRefreshInterval: time.Hour,
		EndpointDebounce:     5 * time.Millisecond,
		DiscoProbeTimeout:    250 * time.Millisecond,
		FastPollInterval:     45 * time.Millisecond,
		PunchLeadTime:        15 * time.Millisecond,
		PollInterval:         45 * time.Millisecond,
	}
}

func findPeer(st *api.DaemonStatus, id string) (*api.DaemonPeer, bool) {
	if st == nil {
		return nil, false
	}
	for i := range st.PeerList {
		if st.PeerList[i].ID == id {
			return &st.PeerList[i], true
		}
	}
	return nil, false
}

func daemonReady(sock string) *api.DaemonStatus {
	resp := tryIPCStatus(sock)
	if resp == nil || !resp.OK || resp.Status == nil {
		return nil
	}
	st := resp.Status
	if !st.Enrolled || !st.Connected || !st.MeshRunning || st.DiscoListenAddr == "" || len(st.Endpoints) == 0 {
		return nil
	}
	return st
}

func TestDaemonMeshPingAndPunchInitiation(t *testing.T) {
	ctx := context.Background()
	controlURL, _, token := startControl(t, 5)
	dirA, dirB := t.TempDir(), t.TempDir()
	nodeA := enrollNode(t, controlURL, token, dirA, "alpha")
	nodeB := enrollNode(t, controlURL, token, dirB, "beta")

	// A third node with an unreachable endpoint that never runs a daemon, to
	// exercise the initiated-punch fallback path.
	ghostID, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.New(controlURL, nil).Register(ctx, &api.RegisterRequest{
		NodeID:      ghostID.NodeID,
		Hostname:    "ghost",
		MachineKey:  ghostID.MachinePublic,
		NodeKey:     ghostID.NodePublic,
		DiscoKey:    ghostID.DiscoPublic,
		OS:          api.OSLinux,
		InviteToken: token,
		Endpoints:   []string{"127.0.0.1:1"},
	}); err != nil {
		t.Fatalf("register ghost: %v", err)
	}

	sockA, stopA := startTestDaemon(t, meshOptions(dirA))
	sockB, stopB := startTestDaemon(t, meshOptions(dirB))

	// Wait until both daemons have started MagicSock, published endpoints to
	// the control plane, and learned the peer's endpoints from the netmap.
	waitFor(t, "both daemons mesh-ready with peer endpoints", func() bool {
		stA := daemonReady(sockA)
		stB := daemonReady(sockB)
		if stA == nil || stB == nil {
			return false
		}
		peerB, okB := findPeer(stA, nodeB.id.NodeID)
		peerA, okA := findPeer(stB, nodeA.id.NodeID)
		return okB && len(peerB.Endpoints) > 0 && okA && len(peerA.Endpoints) > 0 && stA.Peers == 2
	})

	// Direct Disco ping over the discovered loopback endpoint.
	pingResp := ipcCallReq(t, sockA, api.IPCRequest{Command: api.IPCCommandPing, Target: nodeB.id.NodeID})
	if !pingResp.OK || pingResp.Status == nil {
		t.Fatalf("ipc ping = %+v", pingResp)
	}
	if !strings.Contains(pingResp.Message, "via lan") {
		t.Fatalf("ping message = %q, want direct lan pong", pingResp.Message)
	}
	peerB, ok := findPeer(pingResp.Status, nodeB.id.NodeID)
	if !ok || peerB.Path != "lan" || peerB.PathEndpoint == "" {
		t.Fatalf("peer B path after ping = %+v", peerB)
	}
	if pingResp.Status.DiscoListenAddr == "" || pingResp.Status.NATMapping == "" {
		t.Fatalf("status mesh fields = %+v", pingResp.Status)
	}

	// Ghost has an unreachable endpoint: direct probe fails, so the daemon
	// falls back to posting a control-plane punch and enters fast-poll mode.
	ghostResp := ipcCallReq(t, sockA, api.IPCRequest{Command: api.IPCCommandPing, Target: ghostID.NodeID})
	if !ghostResp.OK || !strings.Contains(ghostResp.Message, "punch initiated") {
		t.Fatalf("ghost ping = %+v", ghostResp)
	}
	if ghostResp.Status == nil || !ghostResp.Status.FastPolling {
		t.Fatalf("expected fast polling after punch initiation: %+v", ghostResp.Status)
	}

	// down suspends the daemon (no mesh, no heartbeat) and up reconnects it.
	downResp := ipcCall(t, sockA, api.IPCCommandDown)
	if !downResp.OK || downResp.Status == nil || downResp.Status.Connected || downResp.Status.MeshRunning || downResp.Status.DiscoListenAddr != "" {
		t.Fatalf("mesh down = %+v status=%+v", downResp, downResp.Status)
	}
	upResp := ipcCall(t, sockA, api.IPCCommandUp)
	if !upResp.OK || upResp.Status == nil || !upResp.Status.Connected || !upResp.Status.MeshRunning || upResp.Status.DiscoListenAddr == "" {
		t.Fatalf("mesh up = %+v status=%+v", upResp, upResp.Status)
	}

	if err := stopA(); err != nil {
		t.Fatalf("stop A: %v", err)
	}
	if err := stopB(); err != nil {
		t.Fatalf("stop B: %v", err)
	}
}

func TestDaemonPQRotationOverMesh(t *testing.T) {
	controlURL, _, token := startControl(t, 3)
	dirA, dirB := t.TempDir(), t.TempDir()
	nodeA := enrollNode(t, controlURL, token, dirA, "pq-alpha")
	nodeB := enrollNode(t, controlURL, token, dirB, "pq-beta")
	optsA := meshOptions(dirA)
	optsB := meshOptions(dirB)
	optsA.PQRotationInterval = time.Hour
	optsB.PQRotationInterval = time.Hour
	sockA, stopA := startTestDaemon(t, optsA)
	sockB, stopB := startTestDaemon(t, optsB)

	waitFor(t, "PQ PSK epoch committed on both daemons", func() bool {
		ra := tryIPCStatus(sockA)
		rb := tryIPCStatus(sockB)
		if ra == nil || rb == nil || ra.Status == nil || rb.Status == nil {
			return false
		}
		pa, okA := findPeer(ra.Status, nodeB.id.NodeID)
		pb, okB := findPeer(rb.Status, nodeA.id.NodeID)
		return okA && okB && pa.PQEpoch >= 1 && pb.PQEpoch >= 1
	})
	ra := tryIPCStatus(sockA)
	rb := tryIPCStatus(sockB)
	pa, _ := findPeer(ra.Status, nodeB.id.NodeID)
	pb, _ := findPeer(rb.Status, nodeA.id.NodeID)
	if pa.PQEpoch != pb.PQEpoch {
		t.Fatalf("PQ epochs diverged: A peer epoch=%d B peer epoch=%d", pa.PQEpoch, pb.PQEpoch)
	}
	if err := stopA(); err != nil {
		t.Fatalf("stop A: %v", err)
	}
	if err := stopB(); err != nil {
		t.Fatalf("stop B: %v", err)
	}
}

func TestDaemonTwoPhasePunchProbesBothPeers(t *testing.T) {
	ctx := context.Background()
	controlURL, _, token := startControl(t, 5)
	dirC, dirD := t.TempDir(), t.TempDir()
	nodeC := enrollNode(t, controlURL, token, dirC, "gamma")
	nodeD := enrollNode(t, controlURL, token, dirD, "delta")
	sockC, stopC := startTestDaemon(t, meshOptions(dirC))
	sockD, stopD := startTestDaemon(t, meshOptions(dirD))

	var stC, stD *api.DaemonStatus
	waitFor(t, "daemons mesh-ready with peer endpoints", func() bool {
		stC = daemonReady(sockC)
		stD = daemonReady(sockD)
		if stC == nil || stD == nil {
			return false
		}
		peerD, okD := findPeer(stC, nodeD.id.NodeID)
		peerC, okC := findPeer(stD, nodeC.id.NodeID)
		return okD && len(peerD.Endpoints) > 0 && okC && len(peerC.Endpoints) > 0
	})
	if stC == nil || stD == nil {
		t.Fatal("daemons did not become ready")
	}

	// C posts a Phase 1 punch to D using C's advertised endpoints.
	idC, err := keys.Load(client.Paths(dirC).KeysPath)
	if err != nil {
		t.Fatal(err)
	}
	punchResp, err := client.New(controlURL, idC).Punch(ctx, "acme", nodeD.id.NodeID, api.PunchRequest{
		PunchID:   "punch-two-phase",
		Endpoints: stC.Endpoints,
		TTLSec:    120,
	})
	if err != nil {
		t.Fatalf("initiate punch: %v", err)
	}
	if !punchResp.OK {
		t.Fatalf("punch response = %+v", punchResp)
	}

	// D picks up the punch on its next heartbeat, replies with fresh endpoints,
	// and both sides eventually probe each other at the synchronized startAt.
	waitFor(t, "D probes C after handling punch", func() bool {
		resp := tryIPCStatus(sockD)
		if resp == nil || !resp.OK || resp.Status == nil {
			return false
		}
		peerC, ok := findPeer(resp.Status, nodeC.id.NodeID)
		return ok && peerC.Path == "lan" && peerC.PathEndpoint != ""
	})
	waitFor(t, "C probes D after receiving punchAck", func() bool {
		resp := tryIPCStatus(sockC)
		if resp == nil || !resp.OK || resp.Status == nil {
			return false
		}
		peerD, ok := findPeer(resp.Status, nodeD.id.NodeID)
		return ok && peerD.Path == "lan" && peerD.PathEndpoint != ""
	})
	// After successful probes the daemon leaves fast-poll mode.
	waitFor(t, "fast poll cleared after direct path", func() bool {
		resp := tryIPCStatus(sockC)
		return resp != nil && resp.Status != nil && !resp.Status.FastPolling
	})

	if err := stopC(); err != nil {
		t.Fatalf("stop C: %v", err)
	}
	if err := stopD(); err != nil {
		t.Fatalf("stop D: %v", err)
	}
}
