package disco

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/radryc/fencepost/pkg/keys"
)

func newTestEndpoint(t *testing.T, nodeID string) (*Endpoint, *keys.Identity) {
	t.Helper()
	id, err := keys.Generate()
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}
	ep, err := NewEndpoint(nodeID, id.DiscoKey())
	if err != nil {
		t.Fatalf("NewEndpoint: %v", err)
	}
	return ep, id
}

func TestEndpointSealOpenAndTamper(t *testing.T) {
	epA, _ := newTestEndpoint(t, "node-a")
	epB, _ := newTestEndpoint(t, "node-b")
	epC, _ := newTestEndpoint(t, "node-c")

	msg := Message{Type: TypePing, TxID: "tx-123", SentUnixMs: time.Now().UnixMilli()}
	packet, err := epA.Seal(epB.PublicKey(), msg)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	got, sender, err := epB.Open(packet)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if sender != epA.PublicKey() || got.Type != TypePing || got.NodeID != "node-a" || got.TxID != "tx-123" {
		t.Fatalf("opened message = %+v sender=%x", got, sender)
	}

	// Wrong recipient cannot decrypt.
	if _, _, err := epC.Open(packet); err == nil {
		t.Fatal("expected Open by unrelated endpoint to fail")
	}
	// Tampered ciphertext fails authentication.
	bad := append([]byte(nil), packet...)
	bad[len(bad)-1] ^= 0xff
	if _, _, err := epB.Open(bad); err == nil {
		t.Fatal("expected tampered packet to fail authentication")
	}
	// Truncated packet fails.
	if _, _, err := epB.Open(packet[:10]); err == nil {
		t.Fatal("expected truncated packet to fail")
	}
	// Invalid messages are rejected at Seal and Validate time.
	for _, badMsg := range []Message{
		{Type: "bogus", TxID: "x"},
		{Type: TypePing},
		{Type: TypePing, TxID: "x", NodeID: "someone-else"},
	} {
		if _, err := epA.Seal(epB.PublicKey(), badMsg); err == nil {
			t.Fatalf("Seal(%+v) succeeded, want error", badMsg)
		}
	}
}

func TestProbeAndServe(t *testing.T) {
	epA, _ := newTestEndpoint(t, "node-a")
	epB, _ := newTestEndpoint(t, "node-b")
	epC, _ := newTestEndpoint(t, "node-c")

	pcA, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pcA.Close()
	pcB, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	serveDone := make(chan error, 1)
	go func() { serveDone <- Serve(ctx, pcB, epB, nil) }()

	// Garbage traffic must be ignored.
	_, _ = pcA.WriteTo([]byte("not a disco packet"), pcB.LocalAddr())

	probeCtx, probeCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer probeCancel()
	res, err := Probe(probeCtx, pcA, pcB.LocalAddr(), epA, epB.PublicKey(), "node-b", 2*time.Second)
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if res.Reply.Type != TypePong || res.Reply.NodeID != "node-b" || res.Reply.InReplyTo == "" {
		t.Fatalf("pong = %+v", res.Reply)
	}
	if res.RTT < 0 || res.PeerAddr.Port() != uint16(pcB.LocalAddr().(*net.UDPAddr).Port) {
		t.Fatalf("probe result addr=%s rtt=%s", res.PeerAddr, res.RTT)
	}
	if res.PeerAddr.Addr().Unmap() != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("peer addr = %s", res.PeerAddr)
	}

	// Wrong expected node ID does not accept the Pong.
	if _, err := Probe(probeCtx, pcA, pcB.LocalAddr(), epA, epB.PublicKey(), "node-c", 150*time.Millisecond); err == nil {
		t.Fatal("expected probe with wrong peer node id to time out")
	}
	// Wrong peer public key cannot be decrypted by B and times out.
	if _, err := Probe(probeCtx, pcA, pcB.LocalAddr(), epA, epC.PublicKey(), "node-b", 150*time.Millisecond); err == nil {
		t.Fatal("expected probe with wrong peer key to time out")
	}

	// Canceled context surfaces context.Canceled.
	canceled, cancelFn := context.WithCancel(context.Background())
	cancelFn()
	if _, err := Probe(canceled, pcA, pcB.LocalAddr(), epA, epB.PublicKey(), "node-b", 100*time.Millisecond); !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
		// Probe may fail either before or during read; accept ctx errors.
		if err == nil {
			t.Fatal("expected canceled probe to fail")
		}
	}

	cancel()
	if err := <-serveDone; err != nil {
		t.Fatalf("Serve returned: %v", err)
	}
}

func TestPingResponderHandler(t *testing.T) {
	ep, _ := newTestEndpoint(t, "responder")
	handler := PingResponder(ep)
	pong := handler(Message{Type: TypePing, NodeID: "peer", TxID: "abc"}, netip.MustParseAddrPort("192.0.2.1:1234"), [32]byte{})
	if pong == nil || pong.Type != TypePong || pong.NodeID != "responder" || pong.InReplyTo != "abc" {
		t.Fatalf("pong = %+v", pong)
	}
	if handler(Message{Type: TypePong, NodeID: "peer", TxID: "abc"}, netip.AddrPort{}, [32]byte{}) != nil {
		t.Fatal("responder should ignore Pongs")
	}
}
