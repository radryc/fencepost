//go:build windows

package tun

import (
	"fmt"

	wgtun "golang.zx2c4.com/wireguard/tun"
)

// Create creates a Windows Wintun interface via wireguard-go. The wintun.dll
// runtime library must be installed alongside the executable (bundled by the
// Windows installer).
func Create(name string, mtu int) (Device, error) {
	if name == "" {
		return nil, fmt.Errorf("tun: interface name is required")
	}
	if mtu <= 0 {
		return nil, fmt.Errorf("tun: mtu must be positive")
	}
	dev, err := wgtun.CreateTUN(name, mtu)
	if err != nil {
		return nil, fmt.Errorf("tun: create Wintun interface %s: %w", name, err)
	}
	return dev, nil
}
