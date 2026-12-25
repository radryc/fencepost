package wgengine

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	wgtun "golang.zx2c4.com/wireguard/tun"

	"github.com/radryc/fencepost/pkg/api"
)

type fakeTUN struct {
	name   string
	mtu    int
	in     chan []byte
	out    chan []byte
	events chan wgtun.Event
	closed chan struct{}
	once   sync.Once
}

var _ wgtun.Device = (*fakeTUN)(nil)

func newFakeTUN(name string, mtu int) *fakeTUN {
	return &fakeTUN{
		name:   name,
		mtu:    mtu,
		in:     make(chan []byte, 64),
		out:    make(chan []byte, 64),
		events: make(chan wgtun.Event, 4),
		closed: make(chan struct{}),
	}
}

func (f *fakeTUN) File() *os.File { return nil }

func (f *fakeTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	if len(bufs) == 0 || len(sizes) == 0 {
		return 0, errors.New("fakeTUN: no buffers")
	}
	select {
	case pkt := <-f.in:
		if len(pkt)+offset > len(bufs[0]) {
			return 0, errors.New("fakeTUN: packet exceeds buffer")
		}
		copy(bufs[0][offset:], pkt)
		sizes[0] = len(pkt)
		return 1, nil
	case <-f.closed:
		return 0, net.ErrClosed
	}
}

func (f *fakeTUN) Write(bufs [][]byte, offset int) (int, error) {
	n := 0
	for _, buf := range bufs {
		if offset > len(buf) {
			continue
		}
		pkt := append([]byte(nil), buf[offset:]...)
		select {
		case f.out <- pkt:
			n++
		case <-f.closed:
			return n, net.ErrClosed
		}
	}
	return n, nil
}

func (f *fakeTUN) MTU() (int, error)          { return f.mtu, nil }
func (f *fakeTUN) Name() (string, error)      { return f.name, nil }
func (f *fakeTUN) Events() <-chan wgtun.Event { return f.events }
func (f *fakeTUN) BatchSize() int             { return 1 }
func (f *fakeTUN) Close() error {
	f.once.Do(func() {
		close(f.closed)
		close(f.events)
	})
	return nil
}

func (f *fakeTUN) inject(pkt []byte) error {
	cp := append([]byte(nil), pkt...)
	select {
	case f.in <- cp:
		return nil
	case <-f.closed:
		return net.ErrClosed
	case <-time.After(2 * time.Second):
		return errors.New("fakeTUN: inject timed out")
	}
}

func (f *fakeTUN) nextPacket(timeout time.Duration) ([]byte, error) {
	select {
	case pkt := <-f.out:
		return pkt, nil
	case <-f.closed:
		return nil, net.ErrClosed
	case <-time.After(timeout):
		return nil, errors.New("fakeTUN: timed out waiting for outbound packet")
	}
}

func testIPv4Packet(t *testing.T, src, dst, payload string) []byte {
	t.Helper()
	srcIP := netip.MustParseAddr(src).As4()
	dstIP := netip.MustParseAddr(dst).As4()
	total := 20 + len(payload)
	pkt := make([]byte, total)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(total))
	pkt[8] = 64
	pkt[9] = 17 // UDP
	copy(pkt[12:16], srcIP[:])
	copy(pkt[16:20], dstIP[:])
	copy(pkt[20:], payload)
	return pkt
}

func TestEngineWireGuardDataPlaneOverMeshSock(t *testing.T) {
	idA := newKeyIdentity(t)
	idB := newKeyIdentity(t)
	sockA := startSock(t, "node-a", idA)
	sockB := startSock(t, "node-b", idB)
	tunA := newFakeTUN("fp0", 1280)
	tunB := newFakeTUN("fp0", 1280)

	engA, err := NewEngine(EngineConfig{
		NodeID: "node-a", NodeKey: idA.NodeKey(), MeshSock: sockA, Tun: tunA,
		InterfaceName: "fp0", MTU: 1280, Logger: quietLog(),
	})
	if err != nil {
		t.Fatalf("NewEngine A: %v", err)
	}
	engB, err := NewEngine(EngineConfig{
		NodeID: "node-b", NodeKey: idB.NodeKey(), MeshSock: sockB, Tun: tunB,
		InterfaceName: "fp0", MTU: 1280, Logger: quietLog(),
	})
	if err != nil {
		t.Fatalf("NewEngine B: %v", err)
	}
	t.Cleanup(func() {
		_ = engB.Close()
		_ = engA.Close()
	})
	if err := engA.Start(context.Background()); err != nil {
		t.Fatalf("Start A: %v", err)
	}
	if err := engB.Start(context.Background()); err != nil {
		t.Fatalf("Start B: %v", err)
	}
	if engA.InterfaceName() != "fp0" || engB.InterfaceName() != "fp0" {
		t.Fatalf("interface names = %q %q", engA.InterfaceName(), engB.InterfaceName())
	}

	nmA := &api.Netmap{Peers: []api.NodeView{{
		ID: "node-b", Hostname: "beta", IPv4: "100.120.0.2",
		NodeKey: idB.NodePublic, DiscoKey: idB.DiscoPublic, Endpoints: sockB.Endpoints(),
	}}}
	nmB := &api.Netmap{Peers: []api.NodeView{{
		ID: "node-a", Hostname: "alpha", IPv4: "100.120.0.1",
		NodeKey: idA.NodePublic, DiscoKey: idA.DiscoPublic, Endpoints: sockA.Endpoints(),
	}}}
	sockA.UpdateNetmap(nmA)
	sockB.UpdateNetmap(nmB)
	// Configure B first so it is ready to answer A's handshake initiation.
	if err := engB.UpdateNetmap(nmB); err != nil {
		t.Fatalf("UpdateNetmap B: %v", err)
	}
	if err := engA.UpdateNetmap(nmA); err != nil {
		t.Fatalf("UpdateNetmap A: %v", err)
	}
	if engA.PeerCount() != 1 || engB.PeerCount() != 1 {
		t.Fatalf("peer counts = %d/%d", engA.PeerCount(), engB.PeerCount())
	}

	pktAB := testIPv4Packet(t, "100.120.0.1", "100.120.0.2", "hello-through-wireguard-A-to-B")
	if err := tunA.inject(pktAB); err != nil {
		t.Fatalf("inject A->B: %v", err)
	}
	gotB, err := tunB.nextPacket(8 * time.Second)
	if err != nil {
		t.Fatalf("receive on B: %v", err)
	}
	if !bytes.Equal(gotB, pktAB) {
		t.Fatalf("B received %x, want %x", gotB, pktAB)
	}

	pktBA := testIPv4Packet(t, "100.120.0.2", "100.120.0.1", "reply-through-wireguard-B-to-A")
	if err := tunB.inject(pktBA); err != nil {
		t.Fatalf("inject B->A: %v", err)
	}
	gotA, err := tunA.nextPacket(8 * time.Second)
	if err != nil {
		t.Fatalf("receive on A: %v", err)
	}
	if !bytes.Equal(gotA, pktBA) {
		t.Fatalf("A received %x, want %x", gotA, pktBA)
	}

	// Rotated preshared keys are retained across netmap refresh and used by
	// subsequent WireGuard handshakes.
	var psk [32]byte
	for i := range psk {
		psk[i] = byte(0x40 + i)
	}
	if err := engA.SetPeerPSK("node-b", psk); err != nil {
		t.Fatalf("SetPeerPSK A: %v", err)
	}
	if err := engB.SetPeerPSK("node-a", psk); err != nil {
		t.Fatalf("SetPeerPSK B: %v", err)
	}
	if got, ok := engA.PeerPSK("node-b"); !ok || got != psk {
		t.Fatalf("PeerPSK = %x, %v; want %x", got, ok, psk)
	}
	if err := engB.UpdateNetmap(nmB); err != nil {
		t.Fatalf("UpdateNetmap B with PSK: %v", err)
	}
	if err := engA.UpdateNetmap(nmA); err != nil {
		t.Fatalf("UpdateNetmap A with PSK: %v", err)
	}
	if got, ok := engA.PeerPSK("node-b"); !ok || got != psk {
		t.Fatal("PSK was not retained across UpdateNetmap")
	}
	pktPSK := testIPv4Packet(t, "100.120.0.1", "100.120.0.2", "psk-rotated-traffic")
	if err := tunA.inject(pktPSK); err != nil {
		t.Fatal(err)
	}
	gotPSK, err := tunB.nextPacket(8 * time.Second)
	if err != nil {
		t.Fatalf("receive after PSK rotation: %v", err)
	}
	if !bytes.Equal(gotPSK, pktPSK) {
		t.Fatalf("received %x, want %x", gotPSK, pktPSK)
	}

	// Endpoint updates from Disco paths reconfigure the existing peer.
	if err := engA.SetPeerEndpoint("node-b", sockB.LocalAddr().String()); err != nil {
		t.Fatalf("SetPeerEndpoint: %v", err)
	}
	if err := engA.SetPeerEndpoint("missing", sockB.LocalAddr().String()); err != nil {
		t.Fatalf("SetPeerEndpoint missing peer: %v", err)
	}
	if err := engA.SetPeerEndpoint("node-b", "not-an-endpoint"); err == nil {
		t.Fatal("expected invalid endpoint error")
	}
	if err := engA.UpdateNetmap(&api.Netmap{}); err != nil {
		t.Fatalf("clear peers: %v", err)
	}
	if engA.PeerCount() != 0 {
		t.Fatalf("peers after clear = %d", engA.PeerCount())
	}
}

func TestEngineOSConfigErrorSurfaced(t *testing.T) {
	id := newKeyIdentity(t)
	sock := startSock(t, "node-os", id)
	tunDev := newFakeTUN("fp0", 1280)
	eng, err := NewEngine(EngineConfig{NodeID: "node-os", NodeKey: id.NodeKey(), MeshSock: sock, Tun: tunDev, Logger: quietLog()})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()
	if err := eng.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Simulate a managed TUN whose interface does not exist so ApplyNetwork
	// fails without touching real host networking.
	eng.mu.Lock()
	eng.managedTun = true
	eng.iface = "fp-missing-test0"
	eng.mu.Unlock()
	eng.reconcileOS(&api.Netmap{
		Network: api.NetworkInfo{CIDR: "100.120.0.0/13"},
		Self:    api.NodeView{IPv4: "100.120.0.1"},
	})
	if eng.OSConfigError() == "" {
		t.Fatal("expected OSConfigError after ApplyNetwork failure")
	}
	if len(eng.Routes()) != 0 || len(eng.ExcludedUplinks()) != 0 {
		t.Fatalf("failed plan should not be recorded: routes=%v excluded=%v", eng.Routes(), eng.ExcludedUplinks())
	}
}

func TestEngineReceiverACLPolicy(t *testing.T) {
	idA := newKeyIdentity(t)
	idB := newKeyIdentity(t)
	sockA := startSock(t, "node-a", idA)
	sockB := startSock(t, "node-b", idB)
	tunA := newFakeTUN("fp0", 1280)
	tunB := newFakeTUN("fp0", 1280)

	engA, err := NewEngine(EngineConfig{NodeID: "node-a", NodeKey: idA.NodeKey(), MeshSock: sockA, Tun: tunA, Logger: quietLog()})
	if err != nil {
		t.Fatal(err)
	}
	engB, err := NewEngine(EngineConfig{NodeID: "node-b", NodeKey: idB.NodeKey(), MeshSock: sockB, Tun: tunB, Logger: quietLog()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = engB.Close()
		_ = engA.Close()
	})
	if err := engA.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := engB.Start(context.Background()); err != nil {
		t.Fatal(err)
	}

	nmA := &api.Netmap{Peers: []api.NodeView{{
		ID: "node-b", Hostname: "beta", IPv4: "100.120.0.2",
		NodeKey: idB.NodePublic, DiscoKey: idB.DiscoPublic, Endpoints: sockB.Endpoints(),
	}}}
	nmB := &api.Netmap{
		Self: api.NodeView{ID: "node-b", Hostname: "beta", IPv4: "100.120.0.2", Tags: []string{"tag:server"}},
		Peers: []api.NodeView{{
			ID: "node-a", Hostname: "alpha", IPv4: "100.120.0.1", Tags: []string{"tag:client"},
			NodeKey: idA.NodePublic, DiscoKey: idA.DiscoPublic, Endpoints: sockA.Endpoints(),
		}},
		Policy: json.RawMessage(`{"acls":[{"action":"accept","src":["tag:client"],"dst":["tag:server:443"]}]}`),
	}
	sockA.UpdateNetmap(nmA)
	sockB.UpdateNetmap(nmB)
	if err := engB.UpdateNetmap(nmB); err != nil {
		t.Fatalf("UpdateNetmap B: %v", err)
	}
	if err := engA.UpdateNetmap(nmA); err != nil {
		t.Fatalf("UpdateNetmap A: %v", err)
	}

	// Port 22 is denied; the packet must not reach B's TUN.
	denied := testTCPPacket(t, "100.120.0.1", "100.120.0.2", 22, "ssh-denied")
	if err := tunA.inject(denied); err != nil {
		t.Fatal(err)
	}
	if pkt, err := tunB.nextPacket(500 * time.Millisecond); err == nil {
		t.Fatalf("denied packet reached B TUN: %x", pkt)
	}

	// Port 443 is accepted.
	allowed := testTCPPacket(t, "100.120.0.1", "100.120.0.2", 443, "https-allowed")
	if err := tunA.inject(allowed); err != nil {
		t.Fatal(err)
	}
	got, err := tunB.nextPacket(5 * time.Second)
	if err != nil {
		t.Fatalf("allowed packet not delivered: %v", err)
	}
	if !bytes.Equal(got, allowed) {
		t.Fatalf("received %x, want %x", got, allowed)
	}

	// An invalid policy must fail closed (deny all).
	badNM := *nmB
	badNM.Policy = json.RawMessage(`{"acls":[{"action":"bogus","src":["*"],"dst":["*:*"]}]}`)
	if err := engB.UpdateNetmap(&badNM); err == nil {
		t.Fatal("expected invalid policy error")
	}
	if err := tunA.inject(allowed); err != nil {
		t.Fatal(err)
	}
	if pkt, err := tunB.nextPacket(500 * time.Millisecond); err == nil {
		t.Fatalf("packet reached TUN despite fail-closed policy: %x", pkt)
	}
}

func testTCPPacket(t *testing.T, src, dst string, dstPort uint16, payload string) []byte {
	t.Helper()
	srcIP := netip.MustParseAddr(src).As4()
	dstIP := netip.MustParseAddr(dst).As4()
	total := 24 + len(payload)
	pkt := make([]byte, total)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(total))
	pkt[8] = 64
	pkt[9] = 6 // TCP
	copy(pkt[12:16], srcIP[:])
	copy(pkt[16:20], dstIP[:])
	binary.BigEndian.PutUint16(pkt[20:22], 12345)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	copy(pkt[24:], payload)
	return pkt
}

func TestEngineDNSConfigErrorSurfaced(t *testing.T) {
	id := newKeyIdentity(t)
	sock := startSock(t, "node-dns", id)
	tunDev := newFakeTUN("fp0", 1280)
	eng, err := NewEngine(EngineConfig{NodeID: "node-dns", NodeKey: id.NodeKey(), MeshSock: sock, Tun: tunDev, Logger: quietLog()})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()
	if err := eng.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	eng.mu.Lock()
	eng.managedTun = true
	eng.iface = "fp-missing-test0"
	eng.mu.Unlock()
	eng.reconcileDNS(&api.Netmap{
		Network:   api.NetworkInfo{CIDR: "100.120.0.0/13", Domain: "fp.internal"},
		MeshDNSIP: "100.120.0.53",
	})
	if eng.DNSConfigError() == "" {
		t.Fatal("expected DNSConfigError after split-DNS apply failure")
	}
	if len(eng.SplitDNSDomains()) != 0 {
		t.Fatalf("failed plan should not be recorded: %v", eng.SplitDNSDomains())
	}
}

func TestEngineRequiresStartedMeshSock(t *testing.T) {
	id := newKeyIdentity(t)
	m, err := New(Config{NodeID: "node", DiscoKey: id.DiscoKey(), ListenAddr: "127.0.0.1:0", Logger: quietLog()})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	tunDev := newFakeTUN("fp0", 1280)
	eng, err := NewEngine(EngineConfig{NodeID: "node", NodeKey: id.NodeKey(), MeshSock: m, Tun: tunDev, Logger: quietLog()})
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.Start(context.Background()); err == nil {
		t.Fatal("expected Start to fail before MeshSock is started")
	}
}

func TestEngineIncrementalUpdateNetmapPreservesPeers(t *testing.T) {
	idA := newKeyIdentity(t)
	idB := newKeyIdentity(t)
	sockA := startSock(t, "node-a", idA)
	sockB := startSock(t, "node-b", idB)
	tunA := newFakeTUN("fp0", 1200)
	tunB := newFakeTUN("fp0", 1200)

	engA, err := NewEngine(EngineConfig{
		NodeID: "node-a", NodeKey: idA.NodeKey(), MeshSock: sockA, Tun: tunA,
		InterfaceName: "fp0", MTU: 1200, Logger: quietLog(),
	})
	if err != nil {
		t.Fatal(err)
	}
	engB, err := NewEngine(EngineConfig{
		NodeID: "node-b", NodeKey: idB.NodeKey(), MeshSock: sockB, Tun: tunB,
		InterfaceName: "fp0", MTU: 1200, Logger: quietLog(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = engB.Close()
		_ = engA.Close()
	})
	if err := engA.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := engB.Start(context.Background()); err != nil {
		t.Fatal(err)
	}

	nmA := &api.Netmap{Peers: []api.NodeView{{
		ID: "node-b", Hostname: "beta", IPv4: "100.120.0.2",
		NodeKey: idB.NodePublic, DiscoKey: idB.DiscoPublic, Endpoints: sockB.Endpoints(),
	}}}
	nmB := &api.Netmap{Peers: []api.NodeView{{
		ID: "node-a", Hostname: "alpha", IPv4: "100.120.0.1",
		NodeKey: idA.NodePublic, DiscoKey: idA.DiscoPublic, Endpoints: sockA.Endpoints(),
	}}}
	sockA.UpdateNetmap(nmA)
	sockB.UpdateNetmap(nmB)
	if err := engB.UpdateNetmap(nmB); err != nil {
		t.Fatal(err)
	}
	if err := engA.UpdateNetmap(nmA); err != nil {
		t.Fatal(err)
	}

	// Establish handshake and verify traffic flows.
	pkt1 := testIPv4Packet(t, "100.120.0.1", "100.120.0.2", "before-refresh")
	if err := tunA.inject(pkt1); err != nil {
		t.Fatal(err)
	}
	if got, err := tunB.nextPacket(8 * time.Second); err != nil || !bytes.Equal(got, pkt1) {
		t.Fatalf("before refresh: got=%x err=%v", got, err)
	}

	// Capture WireGuard peer handshake timestamp; incremental refreshes must
	// not tear down the peer or clear its session.
	ipcBefore, err := engA.dev.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains([]byte(ipcBefore), []byte("public_key=")) {
		t.Fatalf("expected peer in IpcGet before refresh, got: %s", ipcBefore)
	}

	for i := 0; i < 3; i++ {
		if err := engA.UpdateNetmap(nmA); err != nil {
			t.Fatalf("repeat UpdateNetmap %d: %v", i, err)
		}
	}
	ipcAfter, err := engA.dev.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains([]byte(ipcAfter), []byte("last_handshake_time_sec=0\nlast_handshake_time_nsec=0")) {
		t.Fatalf("UpdateNetmap cleared active WireGuard peer handshake:\n%s", ipcAfter)
	}

	pkt2 := testIPv4Packet(t, "100.120.0.1", "100.120.0.2", "after-refresh")
	if err := tunA.inject(pkt2); err != nil {
		t.Fatal(err)
	}
	if got, err := tunB.nextPacket(5 * time.Second); err != nil || !bytes.Equal(got, pkt2) {
		t.Fatalf("after refresh: got=%x err=%v", got, err)
	}

	// Removing the peer removes it cleanly from both engine state and wireguard-go.
	if err := engA.UpdateNetmap(&api.Netmap{}); err != nil {
		t.Fatal(err)
	}
	if engA.PeerCount() != 0 {
		t.Fatalf("PeerCount after removal = %d, want 0", engA.PeerCount())
	}
	ipcRemoved, err := engA.dev.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains([]byte(ipcRemoved), []byte("public_key=")) {
		t.Fatalf("expected no peers after removal, got:\n%s", ipcRemoved)
	}
}
