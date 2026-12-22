//go:build !linux && !android

package tun

import (
	"fmt"
	"runtime"
)

// CreateFromFD wraps an OS-owned TUN file descriptor; unsupported on this platform.
func CreateFromFD(_ int) (Device, error) {
	return nil, fmt.Errorf("tun: CreateFromFD is not supported on %s", runtime.GOOS)
}
