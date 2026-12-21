//go:build windows

package tun

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"strings"
	"time"
)

func isVirtualWindowsAdapter(name string) bool {
	n := strings.ToLower(name)
	for _, marker := range []string{"fp", "fencepost", "tailscale", "wintun", "tun", "wg", "vpn", "vethernet", "docker", "loopback"} {
		if strings.HasPrefix(n, marker) || strings.Contains(n, marker) {
			return true
		}
	}
	return false
}

// UplinkPrefixes enumerates IPv4 prefixes on physical Windows interfaces for
// CGNAT overlap detection.
func UplinkPrefixes() ([]netip.Prefix, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("tun: enumerate interfaces: %w", err)
	}
	var out []netip.Prefix
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 || isVirtualWindowsAdapter(iface.Name) {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			v4 := ipNet.IP.To4()
			if v4 == nil {
				continue
			}
			ones, bits := ipNet.Mask.Size()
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

// ApplyNetwork configures Wintun addresses, MTU, link state, and routes using
// Windows netsh/route commands. It requires Administrator privileges.
func ApplyNetwork(plan RoutePlan) error {
	if strings.TrimSpace(plan.InterfaceName) == "" {
		return fmt.Errorf("tun: interface name is required")
	}
	iface := plan.InterfaceName
	link, err := net.InterfaceByName(iface)
	if err != nil {
		// Wintun registration can lag briefly after CreateTUN.
		deadline := time.Now().Add(2 * time.Second)
		for err != nil && time.Now().Before(deadline) {
			time.Sleep(100 * time.Millisecond)
			link, err = net.InterfaceByName(iface)
		}
		if err != nil {
			return fmt.Errorf("tun: find Windows interface %s: %w", iface, err)
		}
	}
	if plan.MTU > 0 {
		if err := runWinCommand("netsh", "interface", "ipv4", "set", "subinterface", iface,
			fmt.Sprintf("mtu=%d", plan.MTU), "store=persistent"); err != nil {
			return fmt.Errorf("tun: set Windows MTU: %w", err)
		}
	}
	for _, pfx := range plan.Addresses {
		addr := pfx.Addr()
		if addr.Is4() {
			if err := runWinCommand("netsh", "interface", "ipv4", "add", "address",
				"name="+iface, "address="+addr.String(), "mask=255.255.255.255", "store=active"); err != nil {
				return fmt.Errorf("tun: assign Windows IPv4 %s: %w", addr, err)
			}
		} else if addr.Is6() {
			if err := runWinCommand("netsh", "interface", "ipv6", "add", "address",
				"interface="+iface, "address="+addr.String()+"/128", "store=active"); err != nil {
				return fmt.Errorf("tun: assign Windows IPv6 %s: %w", addr, err)
			}
		}
	}
	// Enabling an already-up interface can exit non-zero on some Windows
	// versions; treat it as best effort.
	_ = runWinCommand("netsh", "interface", "set", "interface", "name="+iface, "admin=enable")
	for _, pfx := range plan.Routes {
		if !pfx.IsValid() || !pfx.Addr().Is4() {
			continue
		}
		maskIP := net.IP(net.CIDRMask(pfx.Bits(), 32))
		mask := maskIP.String()
		args := []string{"ADD", pfx.Addr().String(), "MASK", mask, "0.0.0.0", "IF", fmt.Sprintf("%d", link.Index), "METRIC", "1"}
		if err := runWinCommand("route", args...); err != nil {
			changeArgs := append([]string{"CHANGE"}, args[1:]...)
			if cerr := runWinCommand("route", changeArgs...); cerr != nil {
				return fmt.Errorf("tun: add Windows route %s: %w", pfx, err)
			}
		}
	}
	return nil
}

func runWinCommand(name string, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}
