package nat

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"
)

const natpmpPort uint16 = 5351

// Mapping describes an external UDP port mapping established on a gateway.
type Mapping struct {
	Method       string // "natpmp" or "upnp"
	Protocol     string // "udp"
	InternalPort uint16
	ExternalPort uint16
	ExternalAddr netip.Addr
	Lifetime     time.Duration
	Gateway      netip.Addr
}

// ExternalEndpoint returns the advertised external ip:port when known.
func (m *Mapping) ExternalEndpoint() (netip.AddrPort, bool) {
	if m == nil || !m.ExternalAddr.IsValid() || m.ExternalPort == 0 {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(m.ExternalAddr.Unmap(), m.ExternalPort), true
}

// NATPMPClient implements the NAT Port Mapping Protocol (RFC 6886) over UDP.
type NATPMPClient struct {
	Gateway netip.Addr
	Port    uint16
	Timeout time.Duration
}

func (c *NATPMPClient) gatewayPort() netip.AddrPort {
	port := c.Port
	if port == 0 {
		port = natpmpPort
	}
	return netip.AddrPortFrom(c.Gateway.Unmap(), port)
}

func (c *NATPMPClient) timeout() time.Duration {
	if c.Timeout > 0 {
		return c.Timeout
	}
	return 2 * time.Second
}

// ExternalAddress requests the gateway's external IPv4 address.
func (c *NATPMPClient) ExternalAddress(ctx context.Context) (netip.Addr, error) {
	if !c.Gateway.IsValid() || !c.Gateway.Unmap().Is4() {
		return netip.Addr{}, errors.New("natpmp: gateway must be an IPv4 address")
	}
	resp, err := c.exchange(ctx, []byte{0, 0})
	if err != nil {
		return netip.Addr{}, err
	}
	if len(resp) < 12 || resp[1] != 128 {
		return netip.Addr{}, fmt.Errorf("natpmp: malformed external address response")
	}
	if err := natpmpResult(resp[2]); err != nil {
		return netip.Addr{}, err
	}
	ip, ok := netip.AddrFromSlice(resp[8:12])
	if !ok {
		return netip.Addr{}, errors.New("natpmp: invalid external address")
	}
	return ip.Unmap(), nil
}

// MapUDP creates or renews a UDP port mapping on the gateway and returns the
// gateway's external address and mapped port.
func (c *NATPMPClient) MapUDP(ctx context.Context, internalPort uint16, lifetime time.Duration) (*Mapping, error) {
	if internalPort == 0 {
		return nil, errors.New("natpmp: internal port is required")
	}
	ext, err := c.ExternalAddress(ctx)
	if err != nil {
		return nil, err
	}
	secs := uint32(lifetime / time.Second)
	if secs == 0 {
		secs = 3600
	}
	req := make([]byte, 12)
	req[0] = 0 // version
	req[1] = 1 // opcode: map UDP
	binary.BigEndian.PutUint16(req[4:6], internalPort)
	binary.BigEndian.PutUint16(req[6:8], internalPort)
	binary.BigEndian.PutUint32(req[8:12], secs)
	resp, err := c.exchange(ctx, req)
	if err != nil {
		return nil, err
	}
	if len(resp) < 16 || resp[1] != 129 {
		return nil, fmt.Errorf("natpmp: malformed mapping response")
	}
	if err := natpmpResult(resp[2]); err != nil {
		return nil, err
	}
	mappedInternal := binary.BigEndian.Uint16(resp[8:10])
	mappedExternal := binary.BigEndian.Uint16(resp[10:12])
	granted := time.Duration(binary.BigEndian.Uint32(resp[12:16])) * time.Second
	if mappedInternal != 0 && mappedInternal != internalPort {
		return nil, fmt.Errorf("natpmp: gateway mapped unexpected internal port %d", mappedInternal)
	}
	if mappedExternal == 0 {
		return nil, errors.New("natpmp: gateway returned zero external port")
	}
	if granted <= 0 {
		granted = time.Duration(secs) * time.Second
	}
	return &Mapping{
		Method:       "natpmp",
		Protocol:     "udp",
		InternalPort: internalPort,
		ExternalPort: mappedExternal,
		ExternalAddr: ext,
		Lifetime:     granted,
		Gateway:      c.Gateway.Unmap(),
	}, nil
}

// UnmapUDP deletes the UDP mapping by requesting a zero-lifetime mapping.
func (c *NATPMPClient) UnmapUDP(ctx context.Context, internalPort uint16) error {
	if internalPort == 0 {
		return nil
	}
	req := make([]byte, 12)
	req[0] = 0
	req[1] = 1
	binary.BigEndian.PutUint16(req[4:6], internalPort)
	// suggested external port and lifetime are zero
	resp, err := c.exchange(ctx, req)
	if err != nil {
		return err
	}
	if len(resp) < 16 || resp[1] != 129 {
		return fmt.Errorf("natpmp: malformed unmap response")
	}
	return natpmpResult(resp[2])
}

func (c *NATPMPClient) exchange(ctx context.Context, payload []byte) ([]byte, error) {
	dialer := net.Dialer{Timeout: c.timeout()}
	conn, err := dialer.DialContext(ctx, "udp4", c.gatewayPort().String())
	if err != nil {
		return nil, fmt.Errorf("natpmp: dial gateway: %w", err)
	}
	defer conn.Close()
	deadline := time.Now().Add(c.timeout())
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)
	if _, err := conn.Write(payload); err != nil {
		return nil, fmt.Errorf("natpmp: send request: %w", err)
	}
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, fmt.Errorf("natpmp: read response: %w", err)
	}
	if n < 8 {
		return nil, errors.New("natpmp: short response")
	}
	if buf[0] != 0 {
		return nil, fmt.Errorf("natpmp: unsupported response version %d", buf[0])
	}
	return append([]byte(nil), buf[:n]...), nil
}

func natpmpResult(code byte) error {
	switch code {
	case 0:
		return nil
	case 1:
		return errors.New("natpmp: unsupported version")
	case 2:
		return errors.New("natpmp: not authorized")
	case 3:
		return errors.New("natpmp: network failure")
	case 4:
		return errors.New("natpmp: out of resources")
	case 5:
		return errors.New("natpmp: unsupported opcode")
	default:
		return fmt.Errorf("natpmp: gateway returned result code %d", code)
	}
}
