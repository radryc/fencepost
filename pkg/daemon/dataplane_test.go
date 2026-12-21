package daemon

import (
	"context"
	"errors"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	wgtun "golang.zx2c4.com/wireguard/tun"

	"github.com/radryc/fencepost/pkg/api"
	"github.com/radryc/fencepost/pkg/wgengine"
)

type daemonFakeTUN struct {
	name   string
	mtu    int
	events chan wgtun.Event
	closed chan struct{}
	once   sync.Once
}

func newDaemonFakeTUN(name string, mtu int) *daemonFakeTUN {
	return &daemonFakeTUN{
		name: name, mtu: mtu,
		events: make(chan wgtun.Event, 1),
		closed: make(chan struct{}),
	}
}

func (f *daemonFakeTUN) File() *os.File { return nil }
func (f *daemonFakeTUN) Read(_ [][]byte, _ []int, _ int) (int, error) {
	<-f.closed
	return 0, net.ErrClosed
}
func (f *daemonFakeTUN) Write(_ [][]byte, _ int) (int, error) {
	select {
	case <-f.closed:
		return 0, net.ErrClosed
	default:
		return 0, nil
	}
}
func (f *daemonFakeTUN) MTU() (int, error)          { return f.mtu, nil }
func (f *daemonFakeTUN) Name() (string, error)      { return f.name, nil }
func (f *daemonFakeTUN) Events() <-chan wgtun.Event { return f.events }
func (f *daemonFakeTUN) BatchSize() int             { return 1 }
func (f *daemonFakeTUN) Close() error {
	f.once.Do(func() {
		close(f.closed)
		close(f.events)
	})
	return nil
}

func TestDaemonDataPlaneUnavailableDegradesGracefully(t *testing.T) {
	controlURL, _, token := startControl(t, 2)
	dir := t.TempDir()
	enrollNode(t, controlURL, token, dir, "alpha")
	opts := meshOptions(dir)
	opts.TUNName = "fp0"
	opts.NewEngine = func(wgengine.EngineConfig) (*wgengine.Engine, error) {
		return nil, errors.New("operation not permitted")
	}
	sock, _ := startTestDaemon(t, opts)
	waitFor(t, "graceful data plane failure status", func() bool {
		resp := tryIPCStatus(sock)
		if resp == nil || !resp.OK || resp.Status == nil {
			return false
		}
		st := resp.Status
		return st.Enrolled && st.Connected && st.MeshRunning && !st.DataPlaneActive &&
			st.DataPlaneLastError == "operation not permitted" && strings.Contains(st.DataPlane, "unavailable")
	})
	ev := ipcCallReq(t, sock, api.IPCRequest{Command: api.IPCCommandEvents})
	if !ev.OK || !hasEvent(ev.Events, api.DaemonEventDoctorWarning) {
		t.Fatalf("expected doctor_warning event for unavailable data plane: %+v", ev)
	}
	// The engine creation failure is remembered instead of retried every tick.
	st := ipcCall(t, sock, api.IPCCommandStatus).Status
	if st == nil || !st.Connected {
		t.Fatalf("daemon should remain connected in metadata-only mode: %+v", st)
	}
}

func TestDaemonDataPlaneEngineWiring(t *testing.T) {
	ctx := context.Background()
	controlURL, admin, token := startControl(t, 5)
	dirA, dirB := t.TempDir(), t.TempDir()
	nodeA := enrollNode(t, controlURL, token, dirA, "alpha")
	nodeB := enrollNode(t, controlURL, token, dirB, "beta")

	optsA := meshOptions(dirA)
	optsA.TUNName = "fp0"
	optsA.TUNMTU = 1280
	optsA.NewEngine = func(cfg wgengine.EngineConfig) (*wgengine.Engine, error) {
		if cfg.Tun == nil {
			cfg.Tun = newDaemonFakeTUN("fp0", 1280)
		}
		return wgengine.NewEngine(cfg)
	}
	sockA, stopA := startTestDaemon(t, optsA)
	sockB, stopB := startTestDaemon(t, meshOptions(dirB))

	waitFor(t, "daemon A data plane active with peer configured", func() bool {
		resp := tryIPCStatus(sockA)
		if resp == nil || !resp.OK || resp.Status == nil {
			return false
		}
		st := resp.Status
		return st.DataPlaneActive && st.TUNInterface == "fp0" && st.DataPlanePeers == 1 &&
			st.DataPlaneLastError == "" && st.Hostname == nodeA.res.Hostname
	})
	// B has no TUN configured, so it must remain in metadata-only mode.
	if st := daemonReady(sockB); st == nil || st.DataPlaneActive || st.DataPlanePeers != 0 {
		t.Fatalf("B data plane status = %+v", st)
	}
	if resp := tryIPCStatus(sockB); resp == nil || resp.Status == nil || !resp.Status.MeshRunning {
		t.Fatalf("B mesh status = %+v", resp)
	}

	// Revoking B must remove its WireGuard peer from A's engine once the
	// bumped keyEpoch netmap is fetched.
	if err := admin.DeleteNode(ctx, "acme", nodeB.id.NodeID); err != nil {
		t.Fatalf("revoke B: %v", err)
	}
	waitFor(t, "engine peer removed after revocation", func() bool {
		resp := tryIPCStatus(sockA)
		return resp != nil && resp.OK && resp.Status != nil && resp.Status.DataPlaneActive &&
			resp.Status.DataPlanePeers == 0
	})
	if err := admin.DeleteNode(ctx, "acme", nodeA.id.NodeID); err != nil {
		t.Fatalf("revoke A: %v", err)
	}
	waitFor(t, "daemon A saw revocation", func() bool {
		resp := tryIPCStatus(sockA)
		return resp != nil && resp.OK && resp.Status != nil && resp.Status.Revoked && !resp.Status.Connected
	})
	// Down closes the WireGuard engine and MagicSock.
	downResp := ipcCall(t, sockA, api.IPCCommandDown)
	if !downResp.OK || downResp.Status == nil || downResp.Status.DataPlaneActive || downResp.Status.MeshRunning {
		t.Fatalf("down after engine start = %+v status=%+v", downResp, downResp.Status)
	}

	// Closing the daemon must tear down the engine and MagicSock cleanly.
	if err := stopA(); err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("stop A: %v", err)
	}
	if err := stopB(); err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("stop B: %v", err)
	}
	time.Sleep(20 * time.Millisecond)
}
