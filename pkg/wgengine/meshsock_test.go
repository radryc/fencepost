package wgengine

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/radryc/fencepost/pkg/api"
	"github.com/radryc/fencepost/pkg/disco"
	"github.com/radryc/fencepost/pkg/keys"
	"github.com/radryc/fencepost/pkg/nat"
)

func quietLog() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
}

func newKeyIdentity(t *testing.T) *keys.Identity {
	t.Helper()
	id, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func startSock(t *testing.T, nodeID string, id *keys.Identity, extra ...func(*Config)) *MeshSock {
	t.Helper()
	cfg := Config{
		NodeID:           nodeID,
		DiscoKey:         id.DiscoKey(),
		ListenAddr:       "127.0.0.1:0",
		DebounceInterval: 0,
		ProbeTimeout:     500 * time.Millisecond,
		Logger:           quietLog(),
	}
	for _, fn := range extra {
		fn(&cfg)
	}
	m, err := New(cfg)
	if err != nil {
		t.Fatalf("New MeshSock: %v", err)
	}
	if err := m.Start(context.Background()); err != nil {
		t.Fatalf("Start MeshSock: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	return m
}

func TestMeshSockEndpointsProbeAndNetmapUpdates(t *testing.T) {
	idA := newKeyIdentity(t)
	idB := newKeyIdentity(t)
	idC := newKeyIdentity(t)
	sockA := startSock(t, "node-a", idA)
	sockB := startSock(t, "node-b", idB)

	if sockA.LocalAddr().Addr().Unmap() != netip.MustParseAddr("127.0.0.1") || sockA.LocalAddr().Port() == 0 {
		t.Fatalf("unexpected local addr %s", sockA.LocalAddr())
	}
	if eps := sockA.Endpoints(); len(eps) != 1 || eps[0] != sockA.LocalAddr().String() {
		t.Fatalf("local endpoints = %v, want [%s]", eps, sockA.LocalAddr())
	}

	sockA.UpdateNetmap(&api.Netmap{Peers: []api.NodeView{{
		ID: "node-b", Hostname: "beta", IPv4: "100.120.0.2",
		DiscoKey: idB.DiscoPublic, Endpoints: sockB.Endpoints(),
	}}})
	sockB.UpdateNetmap(&api.Netmap{Peers: []api.NodeView{{
		ID: "node-a", Hostname: "alpha", IPv4: "100.120.0.1",
		DiscoKey: idA.DiscoPublic, Endpoints: sockA.Endpoints(),
	}}})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	state, err := sockA.ProbePeer(ctx, "node-b", nil, 2*time.Second)
	if err != nil {
		t.Fatalf("ProbePeer: %v", err)
	}
	if state.Type != PathLan || state.Endpoint != sockB.LocalAddr().String() || state.RTTMs < 0 {
		t.Fatalf("path state = %+v", state)
	}
	paths := sockA.Paths()
	if p, ok := paths["node-b"]; !ok || p.Endpoint != state.Endpoint {
		t.Fatalf("Paths = %+v", paths)
	}
	// B authenticated the Ping from A and recorded last-receive activity.
	waitFor(t, "B last recv recorded", func() bool {
		p, ok := sockB.Paths()["node-a"]
		return ok && !p.LastRecv.IsZero()
	})

	// Unknown peer and unreachable endpoint fail cleanly.
	if _, err := sockA.ProbePeer(ctx, "missing", nil, 100*time.Millisecond); err == nil {
		t.Fatal("expected unknown peer probe error")
	}
	sockA.UpdateNetmap(&api.Netmap{Peers: []api.NodeView{{
		ID: "ghost", DiscoKey: idC.DiscoPublic, Endpoints: []string{"127.0.0.1:1"},
	}}})
	if _, err := sockA.ProbePeer(ctx, "ghost", nil, 150*time.Millisecond); err == nil {
		t.Fatal("expected unreachable peer probe error")
	}
	if _, err := sockA.ProbePeer(ctx, "node-b", nil, time.Second); err == nil {
		t.Fatal("expected node-b to be removed after netmap update")
	}
	if len(sockA.Paths()) != 0 {
		t.Fatalf("stale paths after netmap update: %+v", sockA.Paths())
	}
}

func TestMeshSockSTUNDiscoveryAndFallbackPort(t *testing.T) {
	mapped := netip.MustParseAddrPort("203.0.113.7:41820")
	stunAddr := startTestSTUN(t, mapped)
	updated := make(chan struct{}, 4)
	id := newKeyIdentity(t)
	sock := startSock(t, "node-stun", id, func(cfg *Config) {
		cfg.STUNServers = []string{stunAddr}
		cfg.OnUpdate = func() {
			select {
			case updated <- struct{}{}:
			default:
			}
		}
	})
	eps := sock.Endpoints()
	if len(eps) != 2 || eps[0] != sock.LocalAddr().String() || eps[1] != mapped.String() {
		t.Fatalf("STUN endpoints = %v, want local + %s", eps, mapped)
	}
	if sock.ReflexiveEndpoint() != mapped {
		t.Fatalf("reflexive = %s, want %s", sock.ReflexiveEndpoint(), mapped)
	}
	select {
	case <-updated:
	default:
		t.Fatal("OnUpdate was not called for initial endpoint discovery")
	}

	// RefreshEndpoints always notifies subscribers.
	select {
	case <-updated:
		// drain any earlier notification
	default:
	}
	if _, _, err := sock.RefreshEndpoints(context.Background()); err != nil {
		t.Fatalf("RefreshEndpoints: %v", err)
	}
	select {
	case <-updated:
	case <-time.After(time.Second):
		t.Fatal("OnUpdate not called on refresh")
	}

	// If the configured UDP port is busy, Start falls back to an ephemeral port.
	busy, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	busyAddr := busy.LocalAddr().(*net.UDPAddr).AddrPort()
	id2 := newKeyIdentity(t)
	fallback, err := New(Config{
		NodeID: "fallback", DiscoKey: id2.DiscoKey(), ListenAddr: busyAddr.String(),
		ProbeTimeout: 200 * time.Millisecond, Logger: quietLog(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := fallback.Start(context.Background()); err != nil {
		t.Fatalf("fallback Start: %v", err)
	}
	defer fallback.Close()
	if fallback.LocalAddr().Port() == busyAddr.Port() {
		t.Fatalf("fallback reused busy port %d", busyAddr.Port())
	}
	if fallback.LocalAddr().Port() == 0 {
		t.Fatal("fallback got zero port")
	}
}

func waitFor(t *testing.T, what string, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func startTestSTUN(t *testing.T, mapped netip.AddrPort) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 20 {
				continue
			}
			msg := buf[:n]
			if binary.BigEndian.Uint16(msg[0:2]) != 0x0001 || binary.BigEndian.Uint32(msg[4:8]) != 0x2112A442 {
				continue
			}
			var tx [12]byte
			copy(tx[:], msg[8:20])
			var a [4]byte
			ip := mapped.Addr().As4()
			port := mapped.Port() ^ uint16(0x2112A442>>16)
			var cookie [4]byte
			binary.BigEndian.PutUint32(cookie[:], 0x2112A442)
			for i := 0; i < 4; i++ {
				a[i] = ip[i] ^ cookie[i]
			}
			resp := make([]byte, 20+4+8)
			binary.BigEndian.PutUint16(resp[0:2], 0x0101)
			binary.BigEndian.PutUint16(resp[2:4], 12)
			binary.BigEndian.PutUint32(resp[4:8], 0x2112A442)
			copy(resp[8:20], tx[:])
			binary.BigEndian.PutUint16(resp[20:22], 0x0020)
			binary.BigEndian.PutUint16(resp[22:24], 8)
			resp[25] = 0x01
			binary.BigEndian.PutUint16(resp[26:28], port)
			copy(resp[28:32], a[:])
			_, _ = pc.WriteTo(resp, from)
		}
	}()
	t.Cleanup(func() {
		_ = pc.Close()
		<-done
	})
	return pc.LocalAddr().String()
}

func TestMeshSockAutomaticPortMapping(t *testing.T) {
	var mu sync.Mutex
	added, deleted := false, false
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/desc.xml" {
			io.WriteString(w, `<root><device><serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/ctl</controlURL></service></serviceList></device></root>`)
			return
		}
		action := r.Header.Get("SOAPAction")
		w.Header().Set("Content-Type", "text/xml")
		mu.Lock()
		switch {
		case strings.Contains(action, "GetExternalIPAddress"):
			io.WriteString(w, `<root><NewExternalIPAddress>198.51.100.7</NewExternalIPAddress></root>`)
		case strings.Contains(action, "AddPortMapping"):
			added = true
			io.WriteString(w, `<ok/>`)
		case strings.Contains(action, "DeletePortMapping"):
			deleted = true
			io.WriteString(w, `<ok/>`)
		}
		mu.Unlock()
	}))
	defer ts.Close()

	id := newKeyIdentity(t)
	mapper := &nat.AutoMapper{
		Gateway:        func(context.Context) (netip.Addr, error) { return netip.Addr{}, errors.New("no gateway") },
		DescriptionURL: ts.URL + "/desc.xml",
		Timeout:        time.Second,
	}
	sock, err := New(Config{
		NodeID: "mapped-node", DiscoKey: id.DiscoKey(), ListenAddr: "127.0.0.1:0",
		PortMapping: true, PortMapLifetime: time.Hour,
		PortMapClientIP:  netip.MustParseAddr("192.168.1.42"),
		AutoMapper:       mapper,
		DebounceInterval: 0, ProbeTimeout: 500 * time.Millisecond, Logger: quietLog(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := sock.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	wantPrefix := "198.51.100.7:"
	waitFor(t, "mapped endpoint advertised", func() bool {
		for _, ep := range sock.Endpoints() {
			if strings.HasPrefix(ep, wantPrefix) {
				return true
			}
		}
		return false
	})
	localPort := sock.LocalAddr().Port()
	expected := netip.AddrPortFrom(netip.MustParseAddr("198.51.100.7"), localPort).String()
	found := false
	for _, ep := range sock.Endpoints() {
		if ep == expected {
			found = true
		}
	}
	if !found {
		t.Fatalf("endpoints = %v, want mapped %s", sock.Endpoints(), expected)
	}
	if err := sock.Close(); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if !added || !deleted {
		t.Fatalf("UPnP calls added=%v deleted=%v, want both true", added, deleted)
	}
}

func TestMeshSockRejectsInvalidConfigAndPeerKey(t *testing.T) {
	if _, err := New(Config{}); err == nil || !strings.Contains(err.Error(), "NodeID") {
		t.Fatalf("New empty config error = %v", err)
	}
	id := newKeyIdentity(t)
	sock := startSock(t, "node", id)
	sock.UpdateNetmap(&api.Netmap{Peers: []api.NodeView{{ID: "nokey", Hostname: "nokey"}}})
	if _, err := sock.ProbePeer(context.Background(), "nokey", []string{"127.0.0.1:1"}, 100*time.Millisecond); err == nil {
		t.Fatal("expected error for peer without DiscoKey")
	}
	if sock.MappingBehavior() != nat.MappingUnknown {
		t.Fatalf("mapping = %s, want unknown", sock.MappingBehavior())
	}
}

func TestMeshSockUnknownPeerCallbackDebounced(t *testing.T) {
	idA := newKeyIdentity(t)
	idB := newKeyIdentity(t)

	var mu sync.Mutex
	calls := 0
	sockA, err := New(Config{
		NodeID: "node-a", DiscoKey: idA.DiscoKey(), ListenAddr: "127.0.0.1:0",
		DebounceInterval: 0, ProbeTimeout: 200 * time.Millisecond, Logger: quietLog(),
		OnUnknownPeer: func() {
			mu.Lock()
			calls++
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := sockA.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sockA.Close() })

	// Unknown peer B sends two Disco pings back-to-back.
	sockB := startSock(t, "node-b", idB)
	epB, err := disco.NewEndpoint("node-b", idB.DiscoKey())
	if err != nil {
		t.Fatal(err)
	}
	var pubA [32]byte
	copy(pubA[:], idA.DiscoKey().PublicKey().Bytes())
	pkt, err := epB.Seal(pubA, disco.Message{
		Type: disco.TypePing, NodeID: "node-b", TxID: "tx-unknown-1", SentUnixMs: time.Now().UnixMilli(),
	})
	if err != nil {
		t.Fatal(err)
	}
	dst := net.UDPAddrFromAddrPort(sockA.LocalAddr())
	if _, err := sockB.conn.WriteTo(pkt, dst); err != nil {
		t.Fatal(err)
	}
	if _, err := sockB.conn.WriteTo(pkt, dst); err != nil {
		t.Fatal(err)
	}

	waitFor(t, "OnUnknownPeer fired", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return calls == 1
	})
	time.Sleep(80 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if calls != 1 {
		t.Fatalf("expected debounced OnUnknownPeer count = 1, got %d", calls)
	}
}

func TestEndpointPriorityWithLocal(t *testing.T) {
	localNets := []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}
	got := []struct {
		addr string
		want int
	}{
		{"127.0.0.1:41820", 0},
		{"192.168.1.25:41820", 1},
		{"203.0.113.10:41820", 2},
		{"10.244.0.15:41820", 3}, // foreign K8s pod CIDR ranked below public WAN
		{"172.17.0.2:41820", 3},  // foreign Docker CIDR ranked below public WAN
	}
	for _, tc := range got {
		ap := netip.MustParseAddrPort(tc.addr)
		if prio := endpointPriorityWithLocal(ap, localNets); prio != tc.want {
			t.Errorf("endpointPriorityWithLocal(%s) = %d, want %d", tc.addr, prio, tc.want)
		}
	}
}

func TestMeshSockLearnsDirectPathFromAuthenticatedPayload(t *testing.T) {
	idA := newKeyIdentity(t)
	idB := newKeyIdentity(t)
	gotA := make(chan disco.Message, 1)
	gotB := make(chan disco.Message, 1)
	sockA := startSock(t, "node-a", idA, func(cfg *Config) {
		cfg.OnPeerMessage = func(_ string, msg disco.Message) {
			select {
			case gotA <- msg:
			default:
			}
		}
	})
	sockB := startSock(t, "node-b", idB, func(cfg *Config) {
		cfg.OnPeerMessage = func(_ string, msg disco.Message) {
			select {
			case gotB <- msg:
			default:
			}
		}
	})
	// B advertises only an unreachable endpoint. A still reaches B when B
	// initiates, and must learn B's observed UDP source for replies.
	sockA.UpdateNetmap(&api.Netmap{Peers: []api.NodeView{{
		ID: "node-b", Hostname: "beta", IPv4: "100.120.0.2",
		DiscoKey: idB.DiscoPublic, Endpoints: []string{"192.0.2.10:41820"},
	}}})
	sockB.UpdateNetmap(&api.Netmap{Peers: []api.NodeView{{
		ID: "node-a", Hostname: "alpha", IPv4: "100.120.0.1",
		DiscoKey: idA.DiscoPublic, Endpoints: sockA.Endpoints(),
	}}})
	// Seed A with a stale non-empty path endpoint: authenticated payloads must
	// overwrite it with the source address they actually arrived from.
	sockA.mu.Lock()
	sockA.paths["node-b"] = PathState{Type: PathWan, Endpoint: "192.0.2.10:41820"}
	sockA.mu.Unlock()

	if err := sockB.SendPeerMessage("node-a", disco.Message{
		Type: disco.TypePayload, PayloadKind: "test", PayloadTotal: 1, PayloadData: []byte("ping"),
	}); err != nil {
		t.Fatalf("SendPeerMessage B->A: %v", err)
	}
	select {
	case <-gotA:
	case <-time.After(3 * time.Second):
		t.Fatal("A did not receive payload from B")
	}
	want := sockB.LocalAddr().String()
	waitFor(t, "A path endpoint updated to observed source", func() bool {
		return sockA.Paths()["node-b"].Endpoint == want
	})
	// Reply must now follow the learned source even though A's netmap has no
	// usable endpoint for B.
	if err := sockA.SendPeerMessage("node-b", disco.Message{
		Type: disco.TypePayload, PayloadKind: "reply", PayloadTotal: 1, PayloadData: []byte("pong"),
	}); err != nil {
		t.Fatalf("SendPeerMessage A->B: %v", err)
	}
	select {
	case <-gotB:
	case <-time.After(3 * time.Second):
		t.Fatal("B did not receive reply from A via learned source endpoint")
	}
}

func TestSkipInterfaceAllowsWindowsVEthernet(t *testing.T) {
	allowed := []string{
		"vEthernet (WSL (Hyper-V firewall))",
		"vEthernet (Default Switch)",
		"WiFi",
		"Ethernet 2",
	}
	for _, name := range allowed {
		if skipInterface(name) {
			t.Errorf("skipInterface(%q) = true, want false", name)
		}
	}
	skipped := []string{
		"veth0",
		"veth123abc",
		"fp0",
		"fencepost0",
		"docker0",
		"wg0",
		"tun0",
		"br-12345",
		"lo",
	}
	for _, name := range skipped {
		if !skipInterface(name) {
			t.Errorf("skipInterface(%q) = false, want true", name)
		}
	}
}

func TestMeshSockOnPeerPathFiresOnSourceChange(t *testing.T) {
	idA := newKeyIdentity(t)
	idB := newKeyIdentity(t)
	pathCh := make(chan string, 4)
	sockA := startSock(t, "node-a", idA, func(cfg *Config) {
		cfg.OnPeerPath = func(peerID, endpoint string) {
			if peerID == "node-b" {
				pathCh <- endpoint
			}
		}
	})
	sockB := startSock(t, "node-b", idB)
	sockA.UpdateNetmap(&api.Netmap{Peers: []api.NodeView{{
		ID: "node-b", Hostname: "beta", IPv4: "100.120.0.2",
		DiscoKey: idB.DiscoPublic, Endpoints: []string{"192.0.2.10:41820"},
	}}})
	sockB.UpdateNetmap(&api.Netmap{Peers: []api.NodeView{{
		ID: "node-a", Hostname: "alpha", IPv4: "100.120.0.1",
		DiscoKey: idA.DiscoPublic, Endpoints: sockA.Endpoints(),
	}}})
	sockA.mu.Lock()
	sockA.paths["node-b"] = PathState{Type: PathWan, Endpoint: "192.0.2.10:41820"}
	sockA.mu.Unlock()

	if err := sockB.SendPeerMessage("node-a", disco.Message{
		Type: disco.TypePayload, PayloadKind: "test", PayloadTotal: 1, PayloadData: []byte("hello"),
	}); err != nil {
		t.Fatalf("SendPeerMessage: %v", err)
	}
	want := sockB.LocalAddr().String()
	select {
	case got := <-pathCh:
		if got != want {
			t.Fatalf("OnPeerPath endpoint = %q, want %q", got, want)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for OnPeerPath callback")
	}

	// Second message from the same source endpoint must not re-fire OnPeerPath.
	if err := sockB.SendPeerMessage("node-a", disco.Message{
		Type: disco.TypePayload, PayloadKind: "test", PayloadTotal: 1, PayloadData: []byte("again"),
	}); err != nil {
		t.Fatalf("SendPeerMessage 2: %v", err)
	}
	select {
	case got := <-pathCh:
		t.Fatalf("unexpected duplicate OnPeerPath callback for unchanged endpoint %q", got)
	case <-time.After(150 * time.Millisecond):
	}
}
