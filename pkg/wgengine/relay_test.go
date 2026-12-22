package wgengine

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/radryc/fencepost/pkg/api"
	"github.com/radryc/fencepost/pkg/keys"
	"github.com/radryc/fencepost/pkg/relay"
)

func peerForRelay(id *keysIdentityAlias) relay.Peer {
	raw, _ := base64.StdEncoding.DecodeString(id.NodePublic)
	var key [32]byte
	copy(key[:], raw)
	return relay.Peer{
		NodeID: id.NodeID, MachineKey: id.MachinePublic, NodeKey: id.NodePublic, NodeKeyBytes: key,
	}
}

// keysIdentityAlias is an alias to keep test helpers readable without changing
// production types.
type keysIdentityAlias = keys.Identity

func TestEngineWireGuardDataPlaneOverRelay(t *testing.T) {
	idA := newKeyIdentity(t)
	idB := newKeyIdentity(t)
	peerA := peerForRelay(idA)
	peerB := peerForRelay(idB)
	relaySrv := relay.NewServer(relay.NewStaticDirectory([]relay.Peer{peerA, peerB}, nil))
	relaySrv.Logger = quietLog()
	ts := httptest.NewServer(relaySrv.Handler())
	defer ts.Close()
	relayURL := "ws://" + strings.TrimPrefix(ts.URL, "http://") + relay.Path

	var _ ed25519.PrivateKey = idA.MachineKey()
	sockA := startSock(t, idA.NodeID, idA, func(c *Config) {
		c.RelayURL = relayURL
		c.MachineKey = idA.MachineKey()
	})
	sockB := startSock(t, idB.NodeID, idB, func(c *Config) {
		c.RelayURL = relayURL
		c.MachineKey = idB.MachineKey()
	})
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		ca := sockA.relayClientPtr()
		cb := sockB.relayClientPtr()
		if ca != nil && cb != nil && ca.Connected() && cb.Connected() {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if ca := sockA.relayClientPtr(); ca == nil || !ca.Connected() {
		t.Fatalf("sock A relay not connected: %v", func() error {
			if ca != nil {
				return ca.LastError()
			}
			return nil
		}())
	}
	tunA := newFakeTUN("fp0", 1280)
	tunB := newFakeTUN("fp0", 1280)
	engA, err := NewEngine(EngineConfig{NodeID: idA.NodeID, NodeKey: idA.NodeKey(), MeshSock: sockA, Tun: tunA, Logger: quietLog()})
	if err != nil {
		t.Fatal(err)
	}
	engB, err := NewEngine(EngineConfig{NodeID: idB.NodeID, NodeKey: idB.NodeKey(), MeshSock: sockB, Tun: tunB, Logger: quietLog()})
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
	// Intentionally no direct endpoints: WireGuard must use relay:<peerID>.
	nmA := &api.Netmap{Peers: []api.NodeView{{
		ID: idB.NodeID, Hostname: "beta", IPv4: "100.120.0.2",
		NodeKey: idB.NodePublic, DiscoKey: idB.DiscoPublic,
	}}}
	nmB := &api.Netmap{Peers: []api.NodeView{{
		ID: idA.NodeID, Hostname: "alpha", IPv4: "100.120.0.1",
		NodeKey: idA.NodePublic, DiscoKey: idA.DiscoPublic,
	}}}
	sockA.UpdateNetmap(nmA)
	sockB.UpdateNetmap(nmB)
	if err := engB.UpdateNetmap(nmB); err != nil {
		t.Fatal(err)
	}
	if err := engA.UpdateNetmap(nmA); err != nil {
		t.Fatal(err)
	}
	pkt := testIPv4Packet(t, "100.120.0.1", "100.120.0.2", "hello-through-relay")
	if err := tunA.inject(pkt); err != nil {
		t.Fatal(err)
	}
	got, err := tunB.nextPacket(8 * time.Second)
	if err != nil {
		t.Fatalf("receive over relay: %v", err)
	}
	if !bytes.Equal(got, pkt) {
		t.Fatalf("relay packet mismatch: got %x want %x", got, pkt)
	}
	reply := testIPv4Packet(t, "100.120.0.2", "100.120.0.1", "reply-through-relay")
	if err := tunB.inject(reply); err != nil {
		t.Fatal(err)
	}
	gotA, err := tunA.nextPacket(8 * time.Second)
	if err != nil {
		t.Fatalf("reply over relay: %v", err)
	}
	if !bytes.Equal(gotA, reply) {
		t.Fatalf("relay reply mismatch: got %x want %x", gotA, reply)
	}
	if path := sockA.Paths()[idB.NodeID]; path.Type != PathRelay {
		t.Fatalf("relay path status = %+v, want type relay", path)
	}
}
