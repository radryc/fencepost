package daemon

import (
	"context"
	"net"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/radryc/fencepost/pkg/api"
	"github.com/radryc/fencepost/pkg/relay"
	"github.com/radryc/fencepost/pkg/wgengine"
)

type daemonKernelRunner struct {
	mu   sync.Mutex
	cmds []string
}

func (r *daemonKernelRunner) Run(_ context.Context, name string, args []string, _ []byte) error {
	r.mu.Lock()
	r.cmds = append(r.cmds, name+" "+strings.Join(args, " "))
	r.mu.Unlock()
	return nil
}

func (r *daemonKernelRunner) joined() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return strings.Join(r.cmds, "\n")
}

func TestDaemonKernelWireGuardFastPathWiring(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("kernel WireGuard fast path is Linux-only")
	}
	controlURL, _, token := startControl(t, 3)
	dir := t.TempDir()
	enrollNode(t, controlURL, token, dir, "kernel-node")
	runner := &daemonKernelRunner{}
	opts := meshOptions(dir)
	opts.PQRotationInterval = -1
	opts.TUNName = "fpk0"
	opts.KernelWireGuard = true
	opts.KernelListenPort = 41899
	opts.NewEngine = func(cfg wgengine.EngineConfig) (*wgengine.Engine, error) {
		cfg.KernelRunner = runner
		return wgengine.NewEngine(cfg)
	}
	sock, stop := startTestDaemon(t, opts)
	defer stop()
	waitFor(t, "kernel data plane active", func() bool {
		resp := tryIPCStatus(sock)
		if resp == nil || resp.Status == nil {
			return false
		}
		st := resp.Status
		return st.DataPlaneActive && st.DataPlanePeers == 0 && !st.MeshRunning
	})
	if cmds := runner.joined(); !strings.Contains(cmds, "ip link add dev fpk0 type wireguard") || !strings.Contains(cmds, "listen-port 41899") {
		t.Fatalf("kernel commands missing:\n%s", cmds)
	}
}

func TestDaemonRelayListenerServesWebSocketPath(t *testing.T) {
	controlURL, _, token := startControl(t, 3)
	dir := t.TempDir()
	enrollNode(t, controlURL, token, dir, "relay-node")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	opts := meshOptions(dir)
	opts.PQRotationInterval = -1
	opts.RelayListen = addr
	sock, stop := startTestDaemon(t, opts)
	defer stop()
	waitFor(t, "relay listener reachable", func() bool {
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return true
		}
		return false
	})
	resp, err := http.Get("http://" + addr + relay.Path)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		t.Fatalf("relay path not routed: status %d", resp.StatusCode)
	}
	// Status still reports relay config resolution helper safely without netmap peers.
	resp2 := ipcCallReq(t, sock, api.IPCRequest{Command: api.IPCCommandStatus})
	if !resp2.OK || resp2.Status == nil || !resp2.Status.Enrolled {
		t.Fatalf("daemon status after relay startup = %+v", resp2)
	}
}
