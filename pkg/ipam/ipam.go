// Package ipam implements deterministic IPv4 mesh address allocation.
package ipam

import (
	"encoding/binary"
	"fmt"
	"net/netip"
)

// Allocator hands out host addresses inside an IPv4 CIDR while skipping the
// network and broadcast addresses plus any reserved addresses (for example
// the embedded MagicDNS IP).
type Allocator struct {
	base      uint32
	broadcast uint32
	first     uint32
	bits      int
	reserved  map[uint32]struct{}
}

// New parses cidr (which must be IPv4) and records reserved literal addresses.
func New(cidr string, reserved ...string) (*Allocator, error) {
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil {
		return nil, fmt.Errorf("parse cidr %q: %w", cidr, err)
	}
	if !prefix.Addr().Is4() {
		return nil, fmt.Errorf("cidr %q is not IPv4", cidr)
	}
	prefix = prefix.Masked()
	if prefix.Bits() > 30 {
		return nil, fmt.Errorf("cidr %q is too small for a mesh", cidr)
	}
	base := ipToUint32(prefix.Addr())
	hostBits := 32 - prefix.Bits()
	size := uint32(1) << hostBits
	broadcast := base + size - 1
	a := &Allocator{
		base:      base,
		broadcast: broadcast,
		first:     base + 1,
		bits:      prefix.Bits(),
		reserved:  make(map[uint32]struct{}, len(reserved)),
	}
	for _, r := range reserved {
		ip, err := netip.ParseAddr(r)
		if err != nil {
			return nil, fmt.Errorf("parse reserved ip %q: %w", r, err)
		}
		if !ip.Is4() {
			continue
		}
		u := ipToUint32(ip)
		if u > base && u < broadcast {
			a.reserved[u] = struct{}{}
		}
	}
	return a, nil
}

// Contains reports whether ip lies inside the allocator's prefix.
func (a *Allocator) Contains(ip netip.Addr) bool {
	if !ip.Is4() {
		return false
	}
	u := ipToUint32(ip)
	return u >= a.base && u <= a.broadcast
}

// First returns the first candidate host address after the network address.
func (a *Allocator) First() uint32 { return a.first }

// PrefixLen returns the prefix length of the allocator's CIDR.
func (a *Allocator) PrefixLen() int { return a.bits }

// Next finds the next free address starting at cursor. When cursor is zero or
// out of range it wraps to First. used reports whether a candidate is already
// assigned. It returns the allocated address and the next cursor position.
func (a *Allocator) Next(cursor uint32, used func(netip.Addr) bool) (netip.Addr, uint32, error) {
	total := a.broadcast - a.base - 1
	if total == 0 {
		return netip.Addr{}, 0, fmt.Errorf("cidr exhausted")
	}
	if cursor <= a.base || cursor >= a.broadcast {
		cursor = a.first
	}
	candidate := cursor
	for i := uint32(0); i < total; i++ {
		if candidate > a.base && candidate < a.broadcast {
			if _, skip := a.reserved[candidate]; !skip {
				ip := uint32ToIP(candidate)
				if used == nil || !used(ip) {
					next := candidate + 1
					if next >= a.broadcast {
						next = a.first
					}
					return ip, next, nil
				}
			}
		}
		candidate++
		if candidate >= a.broadcast {
			candidate = a.first
		}
	}
	return netip.Addr{}, cursor, fmt.Errorf("address pool exhausted")
}

func ipToUint32(ip netip.Addr) uint32 {
	b := ip.As4()
	return binary.BigEndian.Uint32(b[:])
}

func uint32ToIP(u uint32) netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], u)
	return netip.AddrFrom4(b)
}
