//go:build linux || android

package tun

import (
	"fmt"

	wgtun "golang.zx2c4.com/wireguard/tun"
)

// CreateFromFD wraps an existing OS-owned TUN file descriptor (for example one
// returned by Android's VpnService.Builder.establish().detachFd()) as a
// wireguard-go Device without applying OS netlink configuration.
func CreateFromFD(fd int) (Device, error) {
	if fd < 0 {
		return nil, fmt.Errorf("tun: invalid file descriptor %d", fd)
	}
	dev, _, err := wgtun.CreateUnmonitoredTUNFromFD(fd)
	if err != nil {
		return nil, fmt.Errorf("tun: create from fd %d: %w", fd, err)
	}
	return dev, nil
}
