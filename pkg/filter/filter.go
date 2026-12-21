// Package filter implements the receiver-side packet filter applied to
// decrypted mesh packets before they are written to the local TUN device.
package filter

import (
	"encoding/binary"
	"net/netip"
	"os"
	"sync"

	wgtun "golang.zx2c4.com/wireguard/tun"

	"github.com/radryc/fencepost/pkg/policy"
)

// Device wraps a TUN device and filters inbound writes using a compiled ACL
// policy. Reads (locally originated outbound traffic) pass through unfiltered.
type Device struct {
	base wgtun.Device

	mu     sync.RWMutex
	policy *policy.Compiled
}

var _ wgtun.Device = (*Device)(nil)

// Wrap returns a filtering wrapper around base. Traffic is allowed until a
// policy is installed.
func Wrap(base wgtun.Device) *Device {
	return &Device{base: base, policy: policy.AllowAllCompiled()}
}

// SetPolicy installs a compiled policy. A nil policy is treated as allow-all;
// callers wanting fail-closed behavior should pass policy.DenyAllCompiled().
func (d *Device) SetPolicy(p *policy.Compiled) {
	if p == nil {
		p = policy.AllowAllCompiled()
	}
	d.mu.Lock()
	d.policy = p
	d.mu.Unlock()
}

// SetDenyAll installs a fail-closed policy.
func (d *Device) SetDenyAll() {
	d.SetPolicy(policy.DenyAllCompiled())
}

// PolicyAllowAll reports whether the current policy is allow-all.
func (d *Device) PolicyAllowAll() bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.policy == nil || d.policy.AllowAll
}

// Write filters decrypted inbound packets before delivering them to the TUN.
func (d *Device) Write(bufs [][]byte, offset int) (int, error) {
	d.mu.RLock()
	pol := d.policy
	d.mu.RUnlock()
	if pol == nil || pol.AllowAll {
		return d.base.Write(bufs, offset)
	}
	allowed := make([][]byte, 0, len(bufs))
	for _, buf := range bufs {
		if offset > len(buf) {
			continue
		}
		pkt := buf[offset:]
		src, dst, proto, port, ok := parsePacket(pkt)
		if !ok {
			continue
		}
		if pol.Evaluate(src, dst, proto, port) {
			allowed = append(allowed, buf)
		}
	}
	if len(allowed) == 0 {
		return 0, nil
	}
	return d.base.Write(allowed, offset)
}

// File delegates to the underlying device.
func (d *Device) File() *os.File { return d.base.File() }

// Read delegates outbound packet reads to the underlying device.
func (d *Device) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	return d.base.Read(bufs, sizes, offset)
}

// MTU delegates to the underlying device.
func (d *Device) MTU() (int, error) { return d.base.MTU() }

// Name delegates to the underlying device.
func (d *Device) Name() (string, error) { return d.base.Name() }

// Events delegates to the underlying device.
func (d *Device) Events() <-chan wgtun.Event { return d.base.Events() }

// Close closes the underlying device.
func (d *Device) Close() error { return d.base.Close() }

// BatchSize delegates to the underlying device.
func (d *Device) BatchSize() int { return d.base.BatchSize() }

func parsePacket(pkt []byte) (netip.Addr, netip.Addr, uint8, uint16, bool) {
	if len(pkt) < 1 {
		return netip.Addr{}, netip.Addr{}, 0, 0, false
	}
	switch pkt[0] >> 4 {
	case 4:
		if len(pkt) < 20 {
			return netip.Addr{}, netip.Addr{}, 0, 0, false
		}
		ihl := int(pkt[0]&0x0f) * 4
		if ihl < 20 || len(pkt) < ihl {
			return netip.Addr{}, netip.Addr{}, 0, 0, false
		}
		src, ok1 := netip.AddrFromSlice(pkt[12:16])
		dst, ok2 := netip.AddrFromSlice(pkt[16:20])
		if !ok1 || !ok2 {
			return netip.Addr{}, netip.Addr{}, 0, 0, false
		}
		proto := pkt[9]
		var dstPort uint16
		if proto == 6 || proto == 17 {
			if len(pkt) < ihl+4 {
				return netip.Addr{}, netip.Addr{}, 0, 0, false
			}
			dstPort = binary.BigEndian.Uint16(pkt[ihl+2 : ihl+4])
		}
		return src.Unmap(), dst.Unmap(), proto, dstPort, true
	case 6:
		if len(pkt) < 40 {
			return netip.Addr{}, netip.Addr{}, 0, 0, false
		}
		src, ok1 := netip.AddrFromSlice(pkt[8:24])
		dst, ok2 := netip.AddrFromSlice(pkt[24:40])
		if !ok1 || !ok2 {
			return netip.Addr{}, netip.Addr{}, 0, 0, false
		}
		proto := pkt[6]
		var dstPort uint16
		if proto == 6 || proto == 17 {
			if len(pkt) < 44 {
				return netip.Addr{}, netip.Addr{}, 0, 0, false
			}
			dstPort = binary.BigEndian.Uint16(pkt[42:44])
		}
		return src, dst, proto, dstPort, true
	default:
		return netip.Addr{}, netip.Addr{}, 0, 0, false
	}
}
