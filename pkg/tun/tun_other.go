//go:build !linux && !windows

package tun

import (
	"fmt"
	"runtime"
)

// Create is not implemented on this platform yet.
func Create(_ string, _ int) (Device, error) {
	return nil, fmt.Errorf("tun: native TUN creation is not implemented on %s in this build", runtime.GOOS)
}
