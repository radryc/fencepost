// Package nat implements the public STUN client used for reflexive endpoint
// discovery and NAT mapping classification.
package nat

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"
)

const (
	stunHeaderSize = 20
	stunMagic      = uint32(0x2112A442)

	stunBindingRequest = 0x0001
	stunBindingSuccess = 0x0101
	stunBindingError   = 0x0111

	attrMappedAddress    = 0x0001
	attrXORMappedAddress = 0x0020
)

// MappingBehavior classifies how a NAT assigns external ports for a single
// local UDP socket across multiple STUN servers.
type MappingBehavior string

const (
	// MappingConsistent means every STUN server observed the same external
	// ip:port (endpoint-independent mapping, typical of easy cone NATs).
	MappingConsistent MappingBehavior = "consistent"
	// MappingSymmetric means probes observed different external endpoints
	// (symmetric/hard NAT; coordinated hole punching or a relay is needed).
	MappingSymmetric MappingBehavior = "symmetric"
	MappingUnknown   MappingBehavior = "unknown"
)

// Prober performs STUN Binding requests. Zero values use sensible defaults.
type Prober struct {
	Timeout  time.Duration
	Attempts int
}

func (p *Prober) timeout() time.Duration {
	if p != nil && p.Timeout > 0 {
		return p.Timeout
	}
	return 2 * time.Second
}

func (p *Prober) attempts() int {
	if p != nil && p.Attempts > 0 {
		return p.Attempts
	}
	return 3
}

// Discover sends a STUN Binding request from a fresh IPv4 UDP socket to
// server (host:port) and returns the reflexive address reported by the server.
func (p *Prober) Discover(ctx context.Context, server string) (netip.AddrPort, error) {
	raddr, err := net.ResolveUDPAddr("udp", server)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("resolve stun server %q: %w", server, err)
	}
	pc, err := net.ListenPacket("udp", ":0")
	if err != nil {
		return netip.AddrPort{}, err
	}
	defer pc.Close()
	return p.DiscoverConn(ctx, pc, raddr.String())
}

// DiscoverConn sends a STUN Binding request using an existing UDP socket,
// allowing the caller to reuse the same local port for multiple probes.
func (p *Prober) DiscoverConn(ctx context.Context, pc net.PacketConn, server string) (netip.AddrPort, error) {
	raddr, err := net.ResolveUDPAddr("udp", server)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("resolve stun server %q: %w", server, err)
	}
	var tx [12]byte
	if _, err := rand.Read(tx[:]); err != nil {
		return netip.AddrPort{}, err
	}
	req := buildBindingRequest(tx)
	buf := make([]byte, 1500)
	attempts := p.attempts()
	timeout := p.timeout()
	for attempt := 0; attempt < attempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return netip.AddrPort{}, err
		}
		if _, err := pc.WriteTo(req, raddr); err != nil {
			if ctx.Err() != nil {
				return netip.AddrPort{}, ctx.Err()
			}
			return netip.AddrPort{}, fmt.Errorf("send stun request to %s: %w", raddr, err)
		}
		deadline := time.Now().Add(timeout)
		if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
			deadline = ctxDeadline
		}
		_ = pc.SetReadDeadline(deadline)
		for {
			n, _, err := pc.ReadFrom(buf)
			if err != nil {
				if ctx.Err() != nil {
					return netip.AddrPort{}, ctx.Err()
				}
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() {
					break // next attempt
				}
				return netip.AddrPort{}, err
			}
			addr, err := parseBindingResponse(buf[:n], tx)
			if err != nil {
				continue // ignore unrelated or malformed datagrams
			}
			return addr, nil
		}
	}
	return netip.AddrPort{}, fmt.Errorf("stun server %s did not respond after %d attempt(s)", server, attempts)
}

// ClassifyMapping probes each STUN server from the same local UDP socket and
// compares the observed reflexive ip:port values.
func ClassifyMapping(ctx context.Context, servers []string) (MappingBehavior, []netip.AddrPort, error) {
	if len(servers) < 2 {
		return MappingUnknown, nil, errors.New("at least two STUN servers are required to classify NAT mapping")
	}
	pc, err := net.ListenPacket("udp", ":0")
	if err != nil {
		return MappingUnknown, nil, err
	}
	defer pc.Close()
	var p Prober
	seen := make([]netip.AddrPort, 0, len(servers))
	for _, server := range servers {
		addr, err := p.DiscoverConn(ctx, pc, server)
		if err != nil {
			return MappingUnknown, seen, err
		}
		seen = append(seen, addr)
	}
	first := seen[0]
	for _, addr := range seen[1:] {
		if addr != first {
			return MappingSymmetric, seen, nil
		}
	}
	return MappingConsistent, seen, nil
}

func buildBindingRequest(tx [12]byte) []byte {
	msg := make([]byte, stunHeaderSize)
	binary.BigEndian.PutUint16(msg[0:2], stunBindingRequest)
	binary.BigEndian.PutUint32(msg[4:8], stunMagic)
	copy(msg[8:20], tx[:])
	return msg
}

// NewTransactionID returns a cryptographically random STUN transaction ID.
func NewTransactionID() ([12]byte, error) {
	var tx [12]byte
	_, err := rand.Read(tx[:])
	return tx, err
}

// BindingRequest builds a STUN Binding request carrying tx.
func BindingRequest(tx [12]byte) []byte { return buildBindingRequest(tx) }

// LooksLikeBindingResponse reports whether msg has a STUN Binding response
// header (success or error) and the STUN magic cookie.
func LooksLikeBindingResponse(msg []byte) bool {
	if len(msg) < stunHeaderSize {
		return false
	}
	typ := binary.BigEndian.Uint16(msg[0:2])
	if typ != stunBindingSuccess && typ != stunBindingError {
		return false
	}
	return binary.BigEndian.Uint32(msg[4:8]) == stunMagic
}

// ParseBindingResponse validates a STUN Binding response against tx and
// returns the reflexive ip:port from XOR-MAPPED-ADDRESS (or MAPPED-ADDRESS).
func ParseBindingResponse(msg []byte, tx [12]byte) (netip.AddrPort, error) {
	return parseBindingResponse(msg, tx)
}

func parseBindingResponse(msg []byte, tx [12]byte) (netip.AddrPort, error) {
	if len(msg) < stunHeaderSize {
		return netip.AddrPort{}, errors.New("short stun message")
	}
	typ := binary.BigEndian.Uint16(msg[0:2])
	if typ != stunBindingSuccess && typ != stunBindingError {
		return netip.AddrPort{}, errors.New("not a stun binding response")
	}
	if binary.BigEndian.Uint32(msg[4:8]) != stunMagic {
		return netip.AddrPort{}, errors.New("bad stun magic cookie")
	}
	if string(msg[8:20]) != string(tx[:]) {
		return netip.AddrPort{}, errors.New("stun transaction id mismatch")
	}
	length := int(binary.BigEndian.Uint16(msg[2:4]))
	if length%4 != 0 || stunHeaderSize+length > len(msg) {
		return netip.AddrPort{}, errors.New("invalid stun message length")
	}
	if typ == stunBindingError {
		return netip.AddrPort{}, errors.New("stun server returned an error response")
	}
	var mapped, xorMapped netip.AddrPort
	haveMapped, haveXor := false, false
	off := stunHeaderSize
	end := stunHeaderSize + length
	for off+4 <= end {
		attrType := binary.BigEndian.Uint16(msg[off : off+2])
		attrLen := int(binary.BigEndian.Uint16(msg[off+2 : off+4]))
		valStart := off + 4
		valEnd := valStart + attrLen
		if valEnd > end {
			break
		}
		val := msg[valStart:valEnd]
		switch attrType {
		case attrXORMappedAddress:
			if addr, err := parseAddressAttr(val, true, tx); err == nil {
				xorMapped = addr
				haveXor = true
			}
		case attrMappedAddress:
			if addr, err := parseAddressAttr(val, false, tx); err == nil {
				mapped = addr
				haveMapped = true
			}
		}
		off = valStart + ((attrLen + 3) &^ 3)
	}
	if haveXor {
		return xorMapped, nil
	}
	if haveMapped {
		return mapped, nil
	}
	return netip.AddrPort{}, errors.New("stun response has no mapped address")
}

func parseAddressAttr(val []byte, xor bool, tx [12]byte) (netip.AddrPort, error) {
	if len(val) < 4 {
		return netip.AddrPort{}, errors.New("short stun address attribute")
	}
	family := val[1]
	port := binary.BigEndian.Uint16(val[2:4])
	if xor {
		port ^= uint16(stunMagic >> 16)
	}
	var ip netip.Addr
	switch family {
	case 0x01:
		if len(val) < 8 {
			return netip.AddrPort{}, errors.New("short stun IPv4 address")
		}
		var raw [4]byte
		copy(raw[:], val[4:8])
		if xor {
			var cookie [4]byte
			binary.BigEndian.PutUint32(cookie[:], stunMagic)
			for i := range raw {
				raw[i] ^= cookie[i]
			}
		}
		ip = netip.AddrFrom4(raw)
	case 0x02:
		if len(val) < 20 {
			return netip.AddrPort{}, errors.New("short stun IPv6 address")
		}
		var raw [16]byte
		copy(raw[:], val[4:20])
		if xor {
			var mask [16]byte
			binary.BigEndian.PutUint32(mask[:4], stunMagic)
			copy(mask[4:], tx[:])
			for i := range raw {
				raw[i] ^= mask[i]
			}
		}
		ip = netip.AddrFrom16(raw)
	default:
		return netip.AddrPort{}, fmt.Errorf("unsupported stun address family 0x%02x", family)
	}
	return netip.AddrPortFrom(ip, port), nil
}
