//go:build linux

package tun

import (
	"fmt"

	wgtun "golang.zx2c4.com/wireguard/tun"
)

// Create creates a Linux TUN interface named name with the given MTU. It
// requires CAP_NET_ADMIN (or root).
func Create(name string, mtu int) (Device, error) {
	if name == "" {
		return nil, fmt.Errorf("tun: interface name is required")
	}
	if mtu <= 0 {
		return nil, fmt.Errorf("tun: mtu must be positive")
	}
	dev, err := wgtun.CreateTUN(name, mtu)
	if err != nil {
		return nil, fmt.Errorf("tun: create %s: %w", name, err)
	}
	return dev, nil
}
