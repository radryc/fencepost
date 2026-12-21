package relay

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/radryc/fencepost/pkg/api"
	"github.com/radryc/fencepost/pkg/keys"
)

func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
}

type testPeer struct {
	nodeID string
	priv   ed25519.PrivateKey
	pub    string
	peer   Peer
}

func newTestPeer(t *testing.T, seed byte) testPeer {
	t.Helper()
	var seedBytes [ed25519.SeedSize]byte
	for i := range seedBytes {
		seedBytes[i] = seed + byte(i)
	}
	priv := ed25519.NewKeyFromSeed(seedBytes[:])
	pub := priv.Public().(ed25519.PublicKey)
	nodeID := keys.DeriveNodeID(pub)
	var nk [32]byte
	for i := range nk {
		nk[i] = seed*7 + byte(i)
	}
	nodeKey := base64.StdEncoding.EncodeToString(nk[:])
	return testPeer{
		nodeID: nodeID,
		priv:   priv,
		pub:    base64.StdEncoding.EncodeToString(pub),
		peer: Peer{
			NodeID: nodeID, MachineKey: base64.StdEncoding.EncodeToString(pub),
			NodeKey: nodeKey, NodeKeyBytes: nk,
		},
	}
}

func waitConnected(t *testing.T, c *Client) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if c.Connected() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("relay client did not connect: %v", c.LastError())
}

func TestRelayForwardingBetweenAuthenticatedPeers(t *testing.T) {
	peerA := newTestPeer(t, 1)
	peerB := newTestPeer(t, 2)
	srv := NewServer(NewStaticDirectory([]Peer{peerA.peer, peerB.peer}, nil))
	srv.Logger = quietLogger()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws://" + strings.TrimPrefix(ts.URL, "http://") + Path

	clientA, err := NewClient(wsURL, peerA.nodeID, peerA.priv, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	clientB, err := NewClient(wsURL, peerB.nodeID, peerB.priv, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := clientA.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if err := clientB.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer clientA.Close()
	defer clientB.Close()
	waitConnected(t, clientA)
	waitConnected(t, clientB)

	payload := []byte("opaque-wireguard-ciphertext")
	if err := clientA.Send(peerB.peer.NodeKeyBytes, payload); err != nil {
		t.Fatalf("send A->B: %v", err)
	}
	select {
	case frame := <-clientB.Recv():
		if frame.SrcKey != peerA.peer.NodeKeyBytes || string(frame.Payload) != string(payload) {
			t.Fatalf("B received frame src=%x payload=%q", frame.SrcKey, frame.Payload)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for relayed frame at B")
	}
	reply := []byte("reply-ciphertext")
	if err := clientB.Send(peerA.peer.NodeKeyBytes, reply); err != nil {
		t.Fatalf("send B->A: %v", err)
	}
	select {
	case frame := <-clientA.Recv():
		if frame.SrcKey != peerB.peer.NodeKeyBytes || string(frame.Payload) != string(reply) {
			t.Fatalf("A received frame src=%x payload=%q", frame.SrcKey, frame.Payload)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for relayed frame at A")
	}
	if srv.ActiveSessions() != 2 {
		t.Fatalf("active sessions = %d, want 2", srv.ActiveSessions())
	}
}

func TestRelayRejectsUnknownPeerAndACLDeniedForward(t *testing.T) {
	peerA := newTestPeer(t, 3)
	peerB := newTestPeer(t, 4)
	peerEvil := newTestPeer(t, 5)
	srv := NewServer(NewStaticDirectory([]Peer{peerA.peer, peerB.peer}, func(src, dst Peer) bool { return false }))
	srv.Logger = quietLogger()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws://" + strings.TrimPrefix(ts.URL, "http://") + Path

	evil, _ := NewClient(wsURL, peerEvil.nodeID, peerEvil.priv, quietLogger())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_ = evil.Start(ctx)
	defer evil.Close()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if !evil.Connected() && evil.LastError() != nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if evil.Connected() || evil.LastError() == nil {
		t.Fatalf("unknown peer should be rejected: connected=%v err=%v", evil.Connected(), evil.LastError())
	}

	clientA, _ := NewClient(wsURL, peerA.nodeID, peerA.priv, quietLogger())
	clientB, _ := NewClient(wsURL, peerB.nodeID, peerB.priv, quietLogger())
	_ = clientA.Start(ctx)
	_ = clientB.Start(ctx)
	defer clientA.Close()
	defer clientB.Close()
	waitConnected(t, clientA)
	waitConnected(t, clientB)
	if err := clientA.Send(peerB.peer.NodeKeyBytes, []byte("denied-payload")); err != nil {
		t.Fatal(err)
	}
	select {
	case frame := <-clientB.Recv():
		t.Fatalf("ACL-denied frame was forwarded: %+v", frame)
	case <-time.After(250 * time.Millisecond):
	}
}

func TestNetmapDirectoryAuthAndACL(t *testing.T) {
	peerA := newTestPeer(t, 6)
	peerB := newTestPeer(t, 7)
	nm := &api.Netmap{
		Self: api.NodeView{ID: peerA.peer.NodeID, Hostname: "a", IPv4: "100.120.0.1", MachineKey: peerA.peer.MachineKey, NodeKey: peerA.peer.NodeKey, OS: api.OSLinux, OwnerUID: "alice"},
		Peers: []api.NodeView{{
			ID: peerB.peer.NodeID, Hostname: "b", IPv4: "100.120.0.2", MachineKey: peerB.peer.MachineKey, NodeKey: peerB.peer.NodeKey, OS: api.OSLinux, OwnerUID: "bob",
		}},
		Policy: json.RawMessage(`{"acls":[{"action":"accept","src":["autogroup:member"],"dst":["autogroup:member:443"]}]}`),
	}
	dir := NewNetmapDirectory(func() *api.Netmap { return nm })
	got, err := dir.Authenticate(peerA.peer.NodeID, peerA.peer.MachineKey)
	if err != nil || got.NodeKeyBytes != peerA.peer.NodeKeyBytes {
		t.Fatalf("authenticate = %+v, %v", got, err)
	}
	if _, err := dir.Authenticate(peerA.peer.NodeID, peerB.peer.MachineKey); err == nil {
		t.Fatal("mismatched machine key should fail")
	}
	dst, err := dir.AuthorizeForward(got, peerB.peer.NodeKeyBytes)
	if err != nil || dst.NodeID != peerB.peer.NodeID {
		t.Fatalf("authorize allowed = %+v, %v", dst, err)
	}
	// Explicit deny rule for tag blocks forwarding from tagged source.
	nm.Self.Tags = []string{"tag:blocked"}
	nm.Policy = json.RawMessage(`{"acls":[{"action":"deny","src":["tag:blocked"],"dst":["*:*"]},{"action":"accept","src":["*"],"dst":["*:*"]}]}`)
	if _, err := dir.AuthorizeForward(got, peerB.peer.NodeKeyBytes); err == nil {
		t.Fatal("deny ACL should reject forwarding")
	}
}

func TestAuthSignatureAndFramingValidation(t *testing.T) {
	p := newTestPeer(t, 8)
	now := time.Now().UTC()
	challenge := "0123456789abcdef0123456789abcdef"
	msg, err := SignAuth(p.priv, p.nodeID, p.pub, challenge, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAuth(msg, challenge, now); err != nil {
		t.Fatalf("verify auth: %v", err)
	}
	if _, err := VerifyAuth(msg, "different-challenge", now); err == nil {
		t.Fatal("wrong challenge should fail")
	}
	msg.NodeID = "forged"
	if _, err := VerifyAuth(msg, challenge, now); err == nil {
		t.Fatal("forged node id should fail")
	}
	if _, err := EncodeData(p.peer.NodeKeyBytes, make([]byte, MaxCiphertextBytes+1)); err == nil {
		t.Fatal("oversized ciphertext should fail")
	}
	frame, err := EncodeData(p.peer.NodeKeyBytes, []byte("cipher"))
	if err != nil {
		t.Fatal(err)
	}
	key, payload, err := DecodeData(frame)
	if err != nil || key != p.peer.NodeKeyBytes || string(payload) != "cipher" {
		t.Fatalf("decode = %x %q %v", key, payload, err)
	}
	frame[4] = 0xff
	if _, _, err := DecodeData(frame); err == nil {
		t.Fatal("corrupt length frame should fail")
	}
	if _, _, err := DecodeData(frame[:10]); err == nil {
		t.Fatal("truncated frame should fail")
	}
	_ = rand.Reader
}
