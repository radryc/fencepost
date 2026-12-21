package daemon

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/radryc/fencepost/pkg/api"
	"github.com/radryc/fencepost/pkg/client"
	"github.com/radryc/fencepost/pkg/keys"
)

func TestDaemonExitNodeSelectionAndAdvertisedRoutes(t *testing.T) {
	controlURL, _, token := startControl(t, 5)
	dir := t.TempDir()
	enrollNode(t, controlURL, token, dir, "laptop")

	// Register an exit-capable node with an advertised subnet route.
	exitID, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	exitResp, err := client.New(controlURL, exitID).Register(context.Background(), &api.RegisterRequest{
		NodeID: exitID.NodeID, Hostname: "exit-gw", MachineKey: exitID.MachinePublic,
		NodeKey: exitID.NodePublic, DiscoKey: exitID.DiscoPublic, OS: api.OSLinux,
		InviteToken: token, ExitNode: true, AdvertiseRoutes: []string{"10.77.0.0/24"},
	})
	if err != nil {
		t.Fatal(err)
	}

	opts := meshOptions(dir)
	opts.SocketPath = filepath.Join(t.TempDir(), "fencepostd.sock")
	opts.Logger = quietLogger()
	opts.PQRotationInterval = -1
	d, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	runCtx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = d.Run(runCtx); close(done) }()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
	}()
	sock := opts.SocketPath
	waitFor(t, "exit node visible in peer list", func() bool {
		resp := tryIPCStatus(sock)
		if resp == nil || resp.Status == nil {
			return false
		}
		p, ok := findPeer(resp.Status, exitResp.NodeID)
		return ok && p.ExitNode && len(p.AdvertiseRoutes) == 1 && p.AdvertiseRoutes[0] == "10.77.0.0/24"
	})
	// Selecting by hostname resolves to the node ID and persists config.
	resp := ipcCallReq(t, sock, api.IPCRequest{Command: api.IPCCommandExitNodeUse, Target: "exit-gw"})
	if !resp.OK || resp.Status == nil || resp.Status.ExitNode != exitResp.NodeID {
		t.Fatalf("exit-node use = %+v", resp)
	}
	cfg, err := client.LoadConfig(client.Paths(dir).ConfigPath)
	if err != nil || cfg.ExitNode != exitResp.NodeID {
		t.Fatalf("persisted exit node config = %+v err=%v", cfg, err)
	}
	// Non-exit peers are rejected.
	resp = ipcCallReq(t, sock, api.IPCRequest{Command: api.IPCCommandExitNodeUse, Target: "laptop"})
	if resp.OK {
		t.Fatalf("selecting non-exit node succeeded: %+v", resp)
	}
	// Clearing restores no exit node.
	resp = ipcCallReq(t, sock, api.IPCRequest{Command: api.IPCCommandExitNodeUse, Target: "none"})
	if !resp.OK || resp.Status == nil || resp.Status.ExitNode != "" {
		t.Fatalf("exit-node clear = %+v", resp)
	}
	cfg, _ = client.LoadConfig(client.Paths(dir).ConfigPath)
	if cfg.ExitNode != "" {
		t.Fatalf("exit node not cleared in config: %+v", cfg)
	}
}
