package tun

import (
	"net/netip"
	"reflect"
	"testing"
)

func mustAddr(t *testing.T, s string) netip.Addr {
	t.Helper()
	a, err := netip.ParseAddr(s)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func mustPrefix(t *testing.T, s string) netip.Prefix {
	t.Helper()
	p, err := netip.ParsePrefix(s)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPlanNetworkNormalMeshRoute(t *testing.T) {
	plan, err := PlanNetwork(NetworkConfig{
		InterfaceName: "fp0",
		IPv4:          mustAddr(t, "100.120.0.5"),
		MeshCIDR:      mustPrefix(t, "100.120.0.0/13"),
		PeerIPs:       []netip.Addr{mustAddr(t, "100.120.0.6"), mustAddr(t, "100.120.0.7"), mustAddr(t, "10.0.0.99")},
		UplinkPrefixes: []netip.Prefix{
			mustPrefix(t, "192.168.1.0/24"),
			mustPrefix(t, "10.0.0.0/8"),
		},
		MTU: 1280,
	})
	if err != nil {
		t.Fatalf("PlanNetwork: %v", err)
	}
	if plan.InterfaceName != "fp0" || plan.MTU != 1280 || plan.SplitPeerRoutes {
		t.Fatalf("plan = %+v", plan)
	}
	if len(plan.Addresses) != 1 || plan.Addresses[0].String() != "100.120.0.5/32" {
		t.Fatalf("addresses = %v", plan.Addresses)
	}
	if len(plan.Routes) != 1 || plan.Routes[0].String() != "100.120.0.0/13" {
		t.Fatalf("routes = %v, want mesh CIDR", plan.Routes)
	}
	if len(plan.ExcludedUplinks) != 0 {
		t.Fatalf("excluded uplinks = %v", plan.ExcludedUplinks)
	}
}

func TestPlanNetworkCGNATOverlapUsesPerPeerRoutes(t *testing.T) {
	plan, err := PlanNetwork(NetworkConfig{
		InterfaceName: "fp0",
		IPv4:          mustAddr(t, "100.120.0.5"),
		IPv6:          mustAddr(t, "fd46:706f:7374::5"),
		MagicDNSIP:    mustAddr(t, "100.120.0.53"),
		MeshCIDR:      mustPrefix(t, "100.120.0.0/13"),
		PeerIPs: []netip.Addr{
			mustAddr(t, "100.120.0.7"),
			mustAddr(t, "100.120.0.6"),
			mustAddr(t, "100.120.0.6"), // duplicate
			mustAddr(t, "100.120.0.5"), // self
			mustAddr(t, "100.121.0.8"),
			mustAddr(t, "192.168.1.9"), // outside mesh
		},
		UplinkPrefixes: []netip.Prefix{
			mustPrefix(t, "100.64.0.0/10"), // overlaps 100.120.0.0/13
			mustPrefix(t, "192.168.1.0/24"),
			mustPrefix(t, "100.64.0.0/10"), // duplicate
		},
		MTU: 1400,
	})
	if err != nil {
		t.Fatalf("PlanNetwork: %v", err)
	}
	if !plan.SplitPeerRoutes {
		t.Fatalf("expected split peer routes: %+v", plan)
	}
	if plan.MTU != 1400 {
		t.Fatalf("MTU = %d", plan.MTU)
	}
	if len(plan.Addresses) != 3 || plan.Addresses[0].String() != "100.120.0.5/32" || plan.Addresses[1].String() != "100.120.0.53/32" || plan.Addresses[2].String() != "fd46:706f:7374::5/128" {
		t.Fatalf("addresses = %v", plan.Addresses)
	}
	// MagicDNS IP outside the mesh CIDR is rejected.
	if _, err := PlanNetwork(NetworkConfig{
		InterfaceName: "fp0",
		IPv4:          mustAddr(t, "100.120.0.5"),
		MagicDNSIP:    mustAddr(t, "10.0.0.53"),
		MeshCIDR:      mustPrefix(t, "100.120.0.0/13"),
	}); err == nil {
		t.Fatal("expected MagicDNS IP outside mesh CIDR to fail plan")
	}
	wantRoutes := []string{"100.120.0.6/32", "100.120.0.7/32", "100.121.0.8/32"}
	gotRoutes := make([]string, len(plan.Routes))
	for i, r := range plan.Routes {
		gotRoutes[i] = r.String()
	}
	if !reflect.DeepEqual(gotRoutes, wantRoutes) {
		t.Fatalf("routes = %v, want %v", gotRoutes, wantRoutes)
	}
	if len(plan.ExcludedUplinks) != 1 || plan.ExcludedUplinks[0].String() != "100.64.0.0/10" {
		t.Fatalf("excluded = %v", plan.ExcludedUplinks)
	}
}

func TestPlanNetworkValidationAndPlanKey(t *testing.T) {
	base := NetworkConfig{
		InterfaceName: "fp0",
		IPv4:          mustAddr(t, "100.120.0.5"),
		MeshCIDR:      mustPrefix(t, "100.120.0.0/13"),
	}
	p1, err := PlanNetwork(base)
	if err != nil {
		t.Fatal(err)
	}
	if p1.MTU != 1280 {
		t.Fatalf("default MTU = %d", p1.MTU)
	}
	base.MTU = 1400
	p2, err := PlanNetwork(base)
	if err != nil {
		t.Fatal(err)
	}
	if p1.Key() == p2.Key() {
		t.Fatal("plan key should change with MTU")
	}

	bad := []NetworkConfig{
		{IPv4: mustAddr(t, "100.120.0.5"), MeshCIDR: mustPrefix(t, "100.120.0.0/13")},
		{InterfaceName: "fp0", MeshCIDR: mustPrefix(t, "100.120.0.0/13")},
		{InterfaceName: "fp0", IPv4: mustAddr(t, "100.120.0.5")},
		{InterfaceName: "fp0", IPv4: mustAddr(t, "10.0.0.5"), MeshCIDR: mustPrefix(t, "100.120.0.0/13")},
		{InterfaceName: "fp0", IPv4: mustAddr(t, "fd46:706f:7374::5"), MeshCIDR: mustPrefix(t, "100.120.0.0/13")},
	}
	for i, cfg := range bad {
		if _, err := PlanNetwork(cfg); err == nil {
			t.Fatalf("case %d: expected error for %+v", i, cfg)
		}
	}
}

func TestApplyNetworkMissingInterface(t *testing.T) {
	plan, err := PlanNetwork(NetworkConfig{
		InterfaceName: "fp-missing-test0",
		IPv4:          mustAddr(t, "100.120.0.5"),
		MeshCIDR:      mustPrefix(t, "100.120.0.0/13"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := ApplyNetwork(plan); err == nil {
		t.Fatal("expected error applying plan to missing interface")
	}
}

func TestPlanNetworkSubnetRoutesAndExitNode(t *testing.T) {
	plan, err := PlanNetwork(NetworkConfig{
		InterfaceName: "fp0",
		IPv4:          mustAddr(t, "100.120.0.5"),
		MeshCIDR:      mustPrefix(t, "100.120.0.0/13"),
		ExtraRoutes: []netip.Prefix{
			mustPrefix(t, "10.50.0.7/24"), // normalized to 10.50.0.0/24
			mustPrefix(t, "192.168.0.0/16"),
			mustPrefix(t, "0.0.0.0/0"), // ignored; exit node uses /1 split
		},
		ExitNode: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !plan.ExitNode {
		t.Fatal("expected exit node plan")
	}
	seen := make(map[string]bool)
	for _, r := range plan.Routes {
		seen[r.String()] = true
	}
	for _, want := range []string{"100.120.0.0/13", "10.50.0.0/24", "192.168.0.0/16", "0.0.0.0/1", "128.0.0.0/1"} {
		if !seen[want] {
			t.Fatalf("route %s missing from %v", want, plan.Routes)
		}
	}
	if seen["0.0.0.0/0"] {
		t.Fatalf("unexpected default route in %v", plan.Routes)
	}
	plan2, _ := PlanNetwork(NetworkConfig{
		InterfaceName: "fp0",
		IPv4:          mustAddr(t, "100.120.0.5"),
		MeshCIDR:      mustPrefix(t, "100.120.0.0/13"),
		ExtraRoutes:   []netip.Prefix{mustPrefix(t, "10.50.0.0/24"), mustPrefix(t, "192.168.0.0/16")},
		ExitNode:      true,
	})
	if plan.Key() != plan2.Key() {
		t.Fatal("route plan key should be stable for equivalent routes")
	}
}
