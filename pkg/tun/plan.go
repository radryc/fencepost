package tun

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/radryc/fencepost/pkg/api"
)

// NetworkConfig describes the desired OS interface/route state for a mesh
// node. It is platform-independent so the routing decisions can be unit
// tested without privileges.
type NetworkConfig struct {
	InterfaceName  string
	IPv4           netip.Addr
	IPv6           netip.Addr
	MeshDNSIP      netip.Addr
	MeshCIDR       netip.Prefix
	PeerIPs        []netip.Addr
	ExtraRoutes    []netip.Prefix // subnet routes advertised by peers
	ExitNode       bool           // route default traffic through the tunnel (exit node)
	UplinkPrefixes []netip.Prefix
	MTU            int
}

// RoutePlan is the concrete interface configuration derived from a
// NetworkConfig.
type RoutePlan struct {
	InterfaceName   string
	MTU             int
	MeshCIDR        netip.Prefix
	Addresses       []netip.Prefix
	Routes          []netip.Prefix
	ExcludedUplinks []netip.Prefix
	SplitPeerRoutes bool
	ExitNode        bool
}

// Key returns a stable string identifying the plan so callers can skip
// redundant OS updates.
func (p RoutePlan) Key() string {
	var b strings.Builder
	b.WriteString(p.InterfaceName)
	fmt.Fprintf(&b, "|%d|", p.MTU)
	b.WriteString("m:")
	b.WriteString(p.MeshCIDR.String())
	b.WriteByte(';')
	for _, a := range p.Addresses {
		b.WriteString("a:")
		b.WriteString(a.String())
		b.WriteByte(';')
	}
	for _, r := range p.Routes {
		b.WriteString("r:")
		b.WriteString(r.String())
		b.WriteByte(';')
	}
	for _, e := range p.ExcludedUplinks {
		b.WriteString("x:")
		b.WriteString(e.String())
		b.WriteByte(';')
	}
	if p.ExitNode {
		b.WriteString("exit:1;")
	}
	return b.String()
}

// PlanNetwork computes interface addresses and routes for cfg.
//
// The node receives its own mesh IPv4 as a /32 (plus IPv6 /128 when present).
// Normally the entire mesh CIDR is routed through the interface. If any local
// uplink prefix overlaps the mesh CIDR (for example ISP CGNAT using
// 100.64.0.0/10), routing the whole mesh prefix would loop traffic back into
// the uplink. In that case the plan falls back to per-peer /32 routes and
// reports the overlapping uplinks as excluded.
func PlanNetwork(cfg NetworkConfig) (RoutePlan, error) {
	if strings.TrimSpace(cfg.InterfaceName) == "" {
		return RoutePlan{}, errors.New("tun: interface name is required")
	}
	ipv4 := cfg.IPv4.Unmap()
	if !ipv4.IsValid() || !ipv4.Is4() {
		return RoutePlan{}, errors.New("tun: mesh IPv4 address is required")
	}
	if !cfg.MeshCIDR.IsValid() || !cfg.MeshCIDR.Addr().Is4() {
		return RoutePlan{}, errors.New("tun: mesh CIDR must be a valid IPv4 prefix")
	}
	mesh := cfg.MeshCIDR.Masked()
	if !mesh.Contains(ipv4) {
		return RoutePlan{}, fmt.Errorf("tun: node IPv4 %s is outside mesh CIDR %s", ipv4, mesh)
	}
	mtu := cfg.MTU
	if mtu <= 0 {
		mtu = api.DefaultMTU
	}
	plan := RoutePlan{
		InterfaceName: cfg.InterfaceName,
		MTU:           mtu,
		MeshCIDR:      mesh,
		Addresses:     []netip.Prefix{netip.PrefixFrom(ipv4, 32)},
	}
	// The reserved MeshDNS IP is assigned locally as a /32 so the embedded
	// resolver can bind it and the kernel delivers queries locally instead of
	// sending them out the tunnel. This is not routed onto the wire.
	if dnsIP := cfg.MeshDNSIP.Unmap(); dnsIP.IsValid() && dnsIP.Is4() {
		if !mesh.Contains(dnsIP) {
			return RoutePlan{}, fmt.Errorf("tun: MeshDNS IP %s is outside mesh CIDR %s", dnsIP, mesh)
		}
		if dnsIP != ipv4 {
			plan.Addresses = append(plan.Addresses, netip.PrefixFrom(dnsIP, 32))
		}
	}
	if ipv6 := cfg.IPv6.Unmap(); ipv6.IsValid() && ipv6.Is6() {
		plan.Addresses = append(plan.Addresses, netip.PrefixFrom(ipv6, 128))
	}

	excludedSet := make(map[netip.Prefix]struct{})
	for _, up := range cfg.UplinkPrefixes {
		if !up.IsValid() || !up.Addr().Is4() {
			continue
		}
		up = up.Masked()
		if up.Overlaps(mesh) {
			excludedSet[up] = struct{}{}
		}
	}
	for p := range excludedSet {
		plan.ExcludedUplinks = append(plan.ExcludedUplinks, p)
	}
	sortPrefixes(plan.ExcludedUplinks)

	routeSet := make(map[netip.Prefix]struct{})
	if len(plan.ExcludedUplinks) > 0 {
		plan.SplitPeerRoutes = true
		for _, p := range cfg.PeerIPs {
			p = p.Unmap()
			if !p.IsValid() || !p.Is4() || p == ipv4 {
				continue
			}
			// Only route peer addresses that belong to this mesh.
			if !mesh.Contains(p) {
				continue
			}
			routeSet[netip.PrefixFrom(p, 32)] = struct{}{}
		}
	} else {
		routeSet[mesh] = struct{}{}
	}
	for _, pfx := range cfg.ExtraRoutes {
		if !pfx.IsValid() || pfx.Bits() == 0 {
			continue
		}
		routeSet[pfx.Masked()] = struct{}{}
	}
	if cfg.ExitNode {
		plan.ExitNode = true
		// Split default routes keep the existing default uplink route intact
		// while steering all IPv4 Internet traffic through the exit node TUN.
		routeSet[netip.MustParsePrefix("0.0.0.0/1")] = struct{}{}
		routeSet[netip.MustParsePrefix("128.0.0.0/1")] = struct{}{}
	}
	for p := range routeSet {
		plan.Routes = append(plan.Routes, p)
	}
	sortPrefixes(plan.Routes)
	return plan, nil
}

func sortPrefixes(ps []netip.Prefix) {
	sort.Slice(ps, func(i, j int) bool {
		if c := ps[i].Addr().Compare(ps[j].Addr()); c != 0 {
			return c < 0
		}
		return ps[i].Bits() < ps[j].Bits()
	})
}
