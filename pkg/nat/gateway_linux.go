//go:build linux && !android

package nat

import (
	"context"
	"fmt"
	"net"
	"net/netip"

	"github.com/vishvananda/netlink"
)

// DefaultGateway finds the IPv4 default gateway used for external traffic.
func DefaultGateway(_ context.Context) (netip.Addr, error) {
	routes, err := netlink.RouteGet(net.IPv4(8, 8, 8, 8))
	if err != nil {
		return netip.Addr{}, fmt.Errorf("route lookup: %w", err)
	}
	for _, r := range routes {
		if r.Gw == nil {
			continue
		}
		ip, ok := netip.AddrFromSlice(r.Gw.To4())
		if ok && ip.Unmap().Is4() && !ip.Unmap().IsUnspecified() {
			return ip.Unmap(), nil
		}
	}
	return netip.Addr{}, fmt.Errorf("no IPv4 default gateway found")
}
