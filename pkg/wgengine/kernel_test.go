package wgengine

import (
	"context"
	"crypto/ecdh"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/radryc/fencepost/pkg/api"
)

type kernelFakeRunner struct {
	mu   sync.Mutex
	cmds []string
}

func (f *kernelFakeRunner) Run(_ context.Context, name string, args []string, _ []byte) error {
	f.mu.Lock()
	f.cmds = append(f.cmds, name+" "+strings.Join(args, " "))
	f.mu.Unlock()
	return nil
}

func (f *kernelFakeRunner) joined() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return strings.Join(f.cmds, "\n")
}

func TestEngineKernelWireGuardFastPath(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("kernel WireGuard fast path is Linux-only")
	}
	id := newKeyIdentity(t)
	runner := &kernelFakeRunner{}
	eng, err := NewEngine(EngineConfig{
		NodeID:           "kernel-node",
		NodeKey:          id.NodeKey(),
		InterfaceName:    "fpk0",
		MTU:              1280,
		Logger:           quietLog(),
		KernelWireGuard:  true,
		KernelListenPort: 41820,
		KernelRunner:     runner,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.Start(context.Background()); err != nil {
		t.Fatalf("Start kernel engine: %v", err)
	}
	closed := false
	t.Cleanup(func() {
		if !closed {
			_ = eng.Close()
		}
	})
	if !eng.KernelMode() {
		t.Fatal("engine should report KernelMode")
	}
	if err := eng.SetExitNode("peer-b"); err != nil {
		t.Fatal(err)
	}
	nm := &api.Netmap{
		Peers: []api.NodeView{{
			ID: "peer-b", Hostname: "exit", IPv4: "100.120.0.2",
			NodeKey: id.NodePublic, ExitNode: true,
			AdvertiseRoutes: []string{"10.50.0.0/24"},
			Endpoints:       []string{"192.0.2.10:41820"},
		}},
	}
	if err := eng.UpdateNetmap(nm); err != nil {
		t.Fatalf("UpdateNetmap kernel: %v", err)
	}
	if eng.PeerCount() != 1 {
		t.Fatalf("peer count = %d", eng.PeerCount())
	}
	cmds := runner.joined()
	for _, want := range []string{
		"ip link add dev fpk0 type wireguard",
		"wg set fpk0 listen-port 41820 private-key",
		"wg set fpk0 peer ",
		"allowed-ips 100.120.0.2/32,10.50.0.0/24,0.0.0.0/0,::/0",
		"endpoint 192.0.2.10:41820",
	} {
		if !strings.Contains(cmds, want) {
			t.Fatalf("kernel commands missing %q:\n%s", want, cmds)
		}
	}
	var psk [32]byte
	psk[0] = 9
	if err := eng.SetPeerPSK("peer-b", psk); err != nil {
		t.Fatalf("SetPeerPSK kernel: %v", err)
	}
	if err := eng.SetPeerEndpoint("peer-b", "192.0.2.11:41820"); err != nil {
		t.Fatalf("SetPeerEndpoint kernel: %v", err)
	}
	cmds = runner.joined()
	if !strings.Contains(cmds, "preshared-key") || !strings.Contains(cmds, "endpoint 192.0.2.11:41820") {
		t.Fatalf("kernel update commands missing:\n%s", cmds)
	}
	// Netmap refresh retains PSKs and removes peers when emptied.
	if err := eng.UpdateNetmap(nm); err != nil {
		t.Fatal(err)
	}
	if _, ok := eng.PeerPSK("peer-b"); !ok {
		t.Fatal("PSK not retained in kernel mode")
	}
	if err := eng.UpdateNetmap(&api.Netmap{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(runner.joined(), "remove") {
		t.Fatalf("peer removal command missing:\n%s", runner.joined())
	}
	if err := eng.Close(); err != nil {
		t.Fatal(err)
	}
	closed = true
	if !strings.Contains(runner.joined(), "ip link del dev fpk0") {
		t.Fatalf("kernel link cleanup missing:\n%s", runner.joined())
	}
	var _ *ecdh.PrivateKey = id.NodeKey()
}
