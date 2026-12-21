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
	for _, marker := range []string{"fp", "fencepost", "wintun", "tun", "wg", "vpn", "vethernet", "docker", "loopback"} {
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

var (
	winCmdRunner        = runWinCommand
	findInterfaceByName = net.InterfaceByName
)

// ApplyNetwork configures Wintun addresses, MTU, link state, and routes using
// Windows netsh commands. It requires Administrator privileges.
func ApplyNetwork(plan RoutePlan) error {
	if strings.TrimSpace(plan.InterfaceName) == "" {
		return fmt.Errorf("tun: interface name is required")
	}
	iface := plan.InterfaceName
	link, err := findInterfaceByName(iface)
	if err != nil {
		// Wintun registration can lag briefly after CreateTUN.
		deadline := time.Now().Add(2 * time.Second)
		for err != nil && time.Now().Before(deadline) {
			time.Sleep(100 * time.Millisecond)
			link, err = findInterfaceByName(iface)
		}
		if err != nil {
			return fmt.Errorf("tun: find Windows interface %s: %w", iface, err)
		}
	}
	ifIdx := fmt.Sprintf("%d", link.Index)
	if plan.MTU > 0 {
		if err := winCmdRunner("netsh", "interface", "ipv4", "set", "subinterface",
			"interface="+ifIdx, fmt.Sprintf("mtu=%d", plan.MTU), "store=active"); err != nil {
			return fmt.Errorf("tun: set Windows MTU: %w", err)
		}
	}
	existingV6 := make(map[netip.Addr]bool)
	if addrs, aerr := link.Addrs(); aerr == nil {
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP.To4() == nil {
				if addr, ok := netip.AddrFromSlice(ipNet.IP.To16()); ok {
					existingV6[addr.Unmap()] = true
				}
			}
		}
	}
	firstV4 := true
	for _, pfx := range plan.Addresses {
		addr := pfx.Addr().Unmap()
		if addr.Is4() {
			if firstV4 {
				firstV4 = false
				if err := winCmdRunner("netsh", "interface", "ipv4", "set", "address",
					"name="+iface, "source=static", "address="+addr.String(), "mask=255.255.255.255", "store=active"); err != nil {
					return fmt.Errorf("tun: set Windows IPv4 %s: %w", addr, err)
				}
			} else {
				if err := winCmdRunner("netsh", "interface", "ipv4", "add", "address",
					"name="+iface, "address="+addr.String(), "mask=255.255.255.255", "skipassource=true", "store=active"); err != nil {
					return fmt.Errorf("tun: assign Windows IPv4 %s: %w", addr, err)
				}
			}
		} else if addr.Is6() {
			if existingV6[addr] {
				continue
			}
			if err := winCmdRunner("netsh", "interface", "ipv6", "add", "address",
				"interface="+iface, "address="+addr.String()+"/128", "store=active"); err != nil {
				if strings.Contains(strings.ToLower(err.Error()), "already exists") {
					continue
				}
				return fmt.Errorf("tun: assign Windows IPv6 %s: %w", addr, err)
			}
		}
	}
	// Enabling an already-up interface can exit non-zero on some Windows
	// versions; treat it as best effort.
	_ = winCmdRunner("netsh", "interface", "set", "interface", "name="+iface, "admin=enable")
	for _, pfx := range plan.Routes {
		if !pfx.IsValid() || !pfx.Addr().Is4() {
			continue
		}
		pfxStr := pfx.Masked().String()
		addArgs := []string{"interface", "ipv4", "add", "route", "prefix=" + pfxStr, "interface=" + ifIdx, "metric=1", "store=active"}
		if err := winCmdRunner("netsh", addArgs...); err != nil {
			setArgs := []string{"interface", "ipv4", "set", "route", "prefix=" + pfxStr, "interface=" + ifIdx, "metric=1", "store=active"}
			if serr := winCmdRunner("netsh", setArgs...); serr != nil {
				return fmt.Errorf("tun: add Windows route %s: %w", pfxStr, err)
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
