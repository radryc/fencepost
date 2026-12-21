package wgengine

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/radryc/fencepost/pkg/api"
)

func TestEngineSubnetRoutesAndExitNodeAllowedIPs(t *testing.T) {
	idA := newKeyIdentity(t)
	idB := newKeyIdentity(t)
	sockA := startSock(t, "route-a", idA)
	sockB := startSock(t, "route-b", idB)
	tunA := newFakeTUN("fp0", 1280)
	tunB := newFakeTUN("fp0", 1280)
	engA, err := NewEngine(EngineConfig{NodeID: "route-a", NodeKey: idA.NodeKey(), MeshSock: sockA, Tun: tunA, Logger: quietLog()})
	if err != nil {
		t.Fatal(err)
	}
	engB, err := NewEngine(EngineConfig{NodeID: "route-b", NodeKey: idB.NodeKey(), MeshSock: sockB, Tun: tunB, Logger: quietLog()})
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
		ID: "route-b", Hostname: "beta", IPv4: "100.120.0.2",
		NodeKey: idB.NodePublic, DiscoKey: idB.DiscoPublic,
		Endpoints:       sockB.Endpoints(),
		AdvertiseRoutes: []string{"10.50.0.0/24", "192.168.50.0/24"},
		ExitNode:        true,
	}}}
	nmB := &api.Netmap{Peers: []api.NodeView{{
		ID: "route-a", Hostname: "alpha", IPv4: "100.120.0.1",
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

	// Traffic to an advertised subnet is carried inside WireGuard to B.
	subnetPkt := testIPv4Packet(t, "100.120.0.1", "10.50.0.10", "subnet-route")
	if err := tunA.inject(subnetPkt); err != nil {
		t.Fatal(err)
	}
	got, err := tunB.nextPacket(8 * time.Second)
	if err != nil || !bytes.Equal(got, subnetPkt) {
		t.Fatalf("subnet packet = %x err=%v", got, err)
	}

	// Enabling the exit node adds 0.0.0.0/0 for the selected peer, so traffic
	// to arbitrary public destinations reaches the exit node TUN.
	if err := engA.SetExitNode("route-b"); err != nil {
		t.Fatal(err)
	}
	exitPkt := testIPv4Packet(t, "100.120.0.1", "198.51.100.7", "exit-route")
	if err := tunA.inject(exitPkt); err != nil {
		t.Fatal(err)
	}
	got, err = tunB.nextPacket(8 * time.Second)
	if err != nil || !bytes.Equal(got, exitPkt) {
		t.Fatalf("exit packet = %x err=%v", got, err)
	}
	// Clearing the exit node drops the 0/0 allowed IP; a new public packet
	// must not be accepted by B.
	if err := engA.SetExitNode(""); err != nil {
		t.Fatal(err)
	}
	if err := engA.SetPeerEndpoint("route-b", sockB.LocalAddr().String()); err != nil {
		t.Fatal(err)
	}
	clearedPkt := testIPv4Packet(t, "100.120.0.1", "198.51.100.8", "after-clear")
	if err := tunA.inject(clearedPkt); err != nil {
		t.Fatal(err)
	}
	if pkt, err := tunB.nextPacket(600 * time.Millisecond); err == nil {
		t.Fatalf("public packet reached B after clearing exit node: %x", pkt)
	}
}
