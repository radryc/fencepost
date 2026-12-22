//go:build (!linux && !windows) || android

package tun

import (
	"fmt"
	"net/netip"
	"runtime"
)

// UplinkPrefixes is not implemented on this platform yet.
func UplinkPrefixes() ([]netip.Prefix, error) { return nil, nil }

// ApplyNetwork applies TUN addresses/routes; not implemented on this platform
// yet.
func ApplyNetwork(_ RoutePlan) error {
	return fmt.Errorf("tun: OS interface/route configuration is not implemented on %s in this build", runtime.GOOS)
}
