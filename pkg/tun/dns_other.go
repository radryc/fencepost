//go:build (!linux && !windows) || android

package tun

import (
	"fmt"
	"runtime"
)

// DNSHandle represents an applied split-DNS configuration.
type DNSHandle struct{}

// Backend reports which resolver integration was used.
func (h *DNSHandle) Backend() string { return "" }

// Revert removes the split-DNS configuration.
func (h *DNSHandle) Revert() error { return nil }

// ApplyDNS is not implemented on this platform yet.
func ApplyDNS(_ DNSPlan) (*DNSHandle, error) {
	return nil, fmt.Errorf("tun: split-DNS configuration is not implemented on %s in this build", runtime.GOOS)
}
