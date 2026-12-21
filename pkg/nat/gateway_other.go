//go:build !linux || android

package nat

import (
	"context"
	"fmt"
	"net/netip"
	"runtime"
)

// DefaultGateway is not implemented on this platform yet.
func DefaultGateway(_ context.Context) (netip.Addr, error) {
	return netip.Addr{}, fmt.Errorf("nat: default gateway discovery is not implemented on %s in this build", runtime.GOOS)
}
