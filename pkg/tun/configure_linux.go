//go:build linux

package tun

import (
	"fmt"
	"net"
	"net/netip"
	"strings"

	"github.com/vishvananda/netlink"
)

var virtualLinkPrefixes = []string{
	"fp", "fencepost", "tun", "wg", "tailscale", "docker", "veth",
	"br-", "virbr", "podman", "cni", "flannel", "calico", "lo",
}

func isVirtualLink(name string) bool {
	n := strings.ToLower(name)
	for _, prefix := range virtualLinkPrefixes {
		if strings.HasPrefix(n, prefix) {
			return true
		}
	}
	return false
}

// UplinkPrefixes enumerates IPv4 prefixes assigned to physical/uplink
// interfaces. These are compared with the mesh CIDR to avoid routing loops
// when the ISP uses overlapping CGNAT space.
func UplinkPrefixes() ([]netip.Prefix, error) {
	links, err := netlink.LinkList()
	if err != nil {
		return nil, fmt.Errorf("tun: list links: %w", err)
	}
	out := make([]netip.Prefix, 0)
	for _, link := range links {
		attrs := link.Attrs()
		if attrs == nil || attrs.Flags&net.FlagUp == 0 || isVirtualLink(attrs.Name) {
			continue
		}
		if attrs.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := netlink.AddrList(link, netlink.FAMILY_V4)
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if a.IPNet == nil {
				continue
			}
			v4 := a.IPNet.IP.To4()
			if v4 == nil {
				continue
			}
			ones, bits := a.IPNet.Mask.Size()
			if bits != 32 {
				continue
			}
			addr, ok := netip.AddrFromSlice(v4)
			if !ok {
				continue
			}
			out = append(out, netip.PrefixFrom(addr.Unmap(), ones).Masked())
		}
	}
	return out, nil
}

// ApplyNetwork reconciles the TUN interface addresses and mesh routes with
// plan using netlink. It requires CAP_NET_ADMIN (or root).
func ApplyNetwork(plan RoutePlan) error {
	if strings.TrimSpace(plan.InterfaceName) == "" {
		return fmt.Errorf("tun: interface name is required")
	}
	link, err := netlink.LinkByName(plan.InterfaceName)
	if err != nil {
		return fmt.Errorf("tun: find interface %s: %w", plan.InterfaceName, err)
	}
	attrs := link.Attrs()
	if attrs == nil {
		return fmt.Errorf("tun: interface %s has no attributes", plan.InterfaceName)
	}
	if plan.MTU > 0 {
		if err := netlink.LinkSetMTU(link, plan.MTU); err != nil {
			return fmt.Errorf("tun: set %s MTU %d: %w", plan.InterfaceName, plan.MTU, err)
		}
	}
	for _, pfx := range plan.Addresses {
		ipNet, err := prefixToIPNet(pfx)
		if err != nil {
			return err
		}
		addr := &netlink.Addr{IPNet: ipNet}
		if err := netlink.AddrReplace(link, addr); err != nil {
			return fmt.Errorf("tun: assign %s to %s: %w", pfx, plan.InterfaceName, err)
		}
	}
	if err := netlink.LinkSetUp(link); err != nil {
		return fmt.Errorf("tun: bring up %s: %w", plan.InterfaceName, err)
	}

	desired := make(map[string]bool, len(plan.Routes))
	for _, pfx := range plan.Routes {
		ipNet, err := prefixToIPNet(pfx)
		if err != nil {
			return err
		}
		desired[pfx.String()] = true
		route := &netlink.Route{
			LinkIndex: attrs.Index,
			Dst:       ipNet,
			Scope:     netlink.SCOPE_LINK,
		}
		if err := netlink.RouteReplace(route); err != nil {
			return fmt.Errorf("tun: route %s via %s: %w", pfx, plan.InterfaceName, err)
		}
	}

	// Remove stale routes that this plan previously managed on the interface
	// (routes within the mesh CIDR that are no longer desired).
	if plan.MeshCIDR.IsValid() && plan.MeshCIDR.Addr().Is4() {
		existing, err := netlink.RouteList(link, netlink.FAMILY_V4)
		if err == nil {
			for i := range existing {
				r := existing[i]
				if r.LinkIndex != attrs.Index || r.Dst == nil || r.Dst.IP == nil {
					continue
				}
				v4 := r.Dst.IP.To4()
				if v4 == nil {
					continue
				}
				addr, ok := netip.AddrFromSlice(v4)
				if !ok {
					continue
				}
				ones, bits := r.Dst.Mask.Size()
				if bits != 32 {
					continue
				}
				pfx := netip.PrefixFrom(addr.Unmap(), ones).Masked()
				if !plan.MeshCIDR.Contains(pfx.Addr()) {
					continue
				}
				if desired[pfx.String()] {
					continue
				}
				_ = netlink.RouteDel(&r)
			}
		}
	}
	return nil
}

func prefixToIPNet(pfx netip.Prefix) (*net.IPNet, error) {
	if !pfx.IsValid() {
		return nil, fmt.Errorf("tun: invalid prefix")
	}
	addr := pfx.Addr()
	raw := addr.AsSlice()
	if raw == nil {
		return nil, fmt.Errorf("tun: invalid address %s", addr)
	}
	bits := addr.BitLen()
	mask := net.CIDRMask(pfx.Bits(), bits)
	return &net.IPNet{IP: append(net.IP(nil), raw...), Mask: mask}, nil
}
