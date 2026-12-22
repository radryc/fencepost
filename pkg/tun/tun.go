// Package tun provides platform TUN/Wintun device creation. OS address, route,
// and DNS configuration adapters build on top of the wireguard-go tun.Device
// abstraction.
package tun

import wgtun "golang.zx2c4.com/wireguard/tun"

// Device is the platform TUN device interface consumed by wireguard-go.
type Device = wgtun.Device
