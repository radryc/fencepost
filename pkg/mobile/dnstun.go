// Package mobile implements the embedded Fencepost VPN controller and in-TUN
// MeshDNS interceptor used by mobile clients (Android VpnService via gomobile).
package mobile

import (
	"encoding/binary"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"

	wgtun "golang.zx2c4.com/wireguard/tun"

	"github.com/radryc/fencepost/pkg/meshdns"
)

// DNSInterceptDevice wraps a wireguard-go TUN device and answers IPv4 UDP DNS
// queries sent to dnsIP:53 in-process using MeshDNS, writing the synthesized
// IPv4/UDP reply straight back into the TUN without sending DNS over WireGuard.
// All other packets pass through untouched.
type DNSInterceptDevice struct {
	base     wgtun.Device
	resolver *meshdns.Resolver
	dnsIP    netip.Addr
	offset   int

	writeMu sync.Mutex
	closed  atomic.Bool
}

var _ wgtun.Device = (*DNSInterceptDevice)(nil)

// NewDNSInterceptDevice wraps base to intercept UDP/53 queries for dnsIP.
// When dnsIP is invalid, 100.120.0.53 is used.
func NewDNSInterceptDevice(base wgtun.Device, resolver *meshdns.Resolver, dnsIP netip.Addr) *DNSInterceptDevice {
	if !dnsIP.IsValid() || !dnsIP.Is4() {
		dnsIP = netip.MustParseAddr("100.120.0.53")
	}
	return &DNSInterceptDevice{
		base:     base,
		resolver: resolver,
		dnsIP:    dnsIP.Unmap(),
	}
}

// Read reads outbound packets from base, intercepts IPv4 UDP/53 queries aimed
// at dnsIP, and returns only non-DNS packets to wireguard-go.
func (d *DNSInterceptDevice) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	if offset >= 0 {
		d.offset = offset
	}
	for {
		n, err := d.base.Read(bufs, sizes, offset)
		if n <= 0 || d.resolver == nil {
			return n, err
		}
		kept := 0
		for i := 0; i < n; i++ {
			sz := sizes[i]
			if sz <= 0 || offset+sz > len(bufs[i]) {
				continue
			}
			pkt := bufs[i][offset : offset+sz]
			if q, ok := parseIPv4DNSQuery(pkt, d.dnsIP); ok {
				go d.replyDNS(q, offset)
				continue
			}
			if kept != i {
				copy(bufs[kept][offset:offset+sz], pkt)
				sizes[kept] = sz
			}
			kept++
		}
		if kept > 0 || err != nil {
			return kept, err
		}
		// Entire batch consisted of intercepted DNS queries; read again so
		// wireguard-go never observes an empty (0, nil) read.
	}
}

func (d *DNSInterceptDevice) replyDNS(q dnsQuery, offset int) {
	if d.closed.Load() || d.resolver == nil {
		return
	}
	resp := d.resolver.Handle(q.payload)
	if len(resp) == 0 || d.closed.Load() {
		return
	}
	pkt := buildIPv4UDPReply(q.dstIP, q.srcIP, q.dstPort, q.srcPort, resp)
	if len(pkt) == 0 {
		return
	}
	if offset < 0 {
		offset = 0
	}
	buf := make([]byte, offset+len(pkt))
	copy(buf[offset:], pkt)
	_, _ = d.Write([][]byte{buf}, offset)
}

// Write serializes writes to the underlying TUN device.
func (d *DNSInterceptDevice) Write(bufs [][]byte, offset int) (int, error) {
	d.writeMu.Lock()
	defer d.writeMu.Unlock()
	if d.closed.Load() {
		return 0, os.ErrClosed
	}
	return d.base.Write(bufs, offset)
}

// File delegates to base.
func (d *DNSInterceptDevice) File() *os.File { return d.base.File() }

// MTU delegates to base.
func (d *DNSInterceptDevice) MTU() (int, error) { return d.base.MTU() }

// Name delegates to base.
func (d *DNSInterceptDevice) Name() (string, error) { return d.base.Name() }

// Events delegates to base.
func (d *DNSInterceptDevice) Events() <-chan wgtun.Event { return d.base.Events() }

// BatchSize delegates to base.
func (d *DNSInterceptDevice) BatchSize() int { return d.base.BatchSize() }

// Close marks the wrapper closed and closes base.
func (d *DNSInterceptDevice) Close() error {
	if d.closed.Swap(true) {
		return nil
	}
	return d.base.Close()
}

type dnsQuery struct {
	srcIP   [4]byte
	dstIP   [4]byte
	srcPort uint16
	dstPort uint16
	payload []byte
}

func parseIPv4DNSQuery(pkt []byte, targetIP netip.Addr) (dnsQuery, bool) {
	if len(pkt) < 28 || pkt[0]>>4 != 4 {
		return dnsQuery{}, false
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl+8 {
		return dnsQuery{}, false
	}
	// UDP only.
	if pkt[9] != 17 {
		return dnsQuery{}, false
	}
	// Ignore fragmented IPv4 packets.
	frag := binary.BigEndian.Uint16(pkt[6:8])
	if frag&0x3fff != 0 {
		return dnsQuery{}, false
	}
	var dstIP [4]byte
	copy(dstIP[:], pkt[16:20])
	if dstIP != targetIP.As4() {
		return dnsQuery{}, false
	}
	totalLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if totalLen > len(pkt) || totalLen < ihl+8 {
		totalLen = len(pkt)
	}
	udp := pkt[ihl:totalLen]
	srcPort := binary.BigEndian.Uint16(udp[0:2])
	dstPort := binary.BigEndian.Uint16(udp[2:4])
	if dstPort != 53 {
		return dnsQuery{}, false
	}
	udpLen := int(binary.BigEndian.Uint16(udp[4:6]))
	if udpLen < 8 || udpLen > len(udp) {
		return dnsQuery{}, false
	}
	payload := make([]byte, udpLen-8)
	copy(payload, udp[8:udpLen])
	var srcIP [4]byte
	copy(srcIP[:], pkt[12:16])
	return dnsQuery{
		srcIP:   srcIP,
		dstIP:   dstIP,
		srcPort: srcPort,
		dstPort: dstPort,
		payload: payload,
	}, true
}

func buildIPv4UDPReply(srcIP, dstIP [4]byte, srcPort, dstPort uint16, payload []byte) []byte {
	udpLen := 8 + len(payload)
	totalLen := 20 + udpLen
	if totalLen > 65535 {
		return nil
	}
	pkt := make([]byte, totalLen)
	// IPv4 header.
	pkt[0] = 0x45 // version 4, IHL 5 (20 bytes)
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	pkt[8] = 64 // TTL
	pkt[9] = 17 // UDP
	copy(pkt[12:16], srcIP[:])
	copy(pkt[16:20], dstIP[:])
	binary.BigEndian.PutUint16(pkt[10:12], ipv4Checksum(pkt[:20]))

	// UDP header.
	udp := pkt[20:]
	binary.BigEndian.PutUint16(udp[0:2], srcPort)
	binary.BigEndian.PutUint16(udp[2:4], dstPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(udpLen))
	copy(udp[8:], payload)
	csum := udpIPv4Checksum(srcIP, dstIP, udp)
	if csum == 0 {
		csum = 0xffff
	}
	binary.BigEndian.PutUint16(udp[6:8], csum)
	return pkt
}

func ipv4Checksum(hdr []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(hdr); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(hdr[i : i+2]))
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func udpIPv4Checksum(srcIP, dstIP [4]byte, udp []byte) uint16 {
	var sum uint32
	sum += uint32(binary.BigEndian.Uint16(srcIP[0:2]))
	sum += uint32(binary.BigEndian.Uint16(srcIP[2:4]))
	sum += uint32(binary.BigEndian.Uint16(dstIP[0:2]))
	sum += uint32(binary.BigEndian.Uint16(dstIP[2:4]))
	sum += 17 // UDP protocol
	sum += uint32(len(udp))
	for i := 0; i+1 < len(udp); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(udp[i : i+2]))
	}
	if len(udp)%2 == 1 {
		sum += uint32(udp[len(udp)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}
