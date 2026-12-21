package nat

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
)

type stunMock struct {
	pc       net.PacketConn
	observed chan netip.AddrPort
}

func startSTUNMock(t *testing.T, mapped func(observed netip.AddrPort) netip.AddrPort) *stunMock {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	m := &stunMock{pc: pc, observed: make(chan netip.AddrPort, 4)}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			tx, ok := parseTestRequest(buf[:n])
			if !ok {
				continue
			}
			ua := from.(*net.UDPAddr)
			ip, _ := netip.AddrFromSlice(ua.IP)
			observed := netip.AddrPortFrom(ip.Unmap(), uint16(ua.Port))
			select {
			case m.observed <- observed:
			default:
			}
			respAddr := mapped(observed)
			resp := buildTestResponse(tx, true, respAddr)
			_, _ = pc.WriteTo(resp, from)
		}
	}()
	t.Cleanup(func() {
		_ = pc.Close()
		<-done
	})
	return m
}

func parseTestRequest(msg []byte) ([12]byte, bool) {
	var tx [12]byte
	if len(msg) < 20 {
		return tx, false
	}
	if binary.BigEndian.Uint16(msg[0:2]) != stunBindingRequest || binary.BigEndian.Uint32(msg[4:8]) != stunMagic {
		return tx, false
	}
	copy(tx[:], msg[8:20])
	return tx, true
}

func buildTestResponse(tx [12]byte, xor bool, addr netip.AddrPort) []byte {
	var attrType uint16 = attrMappedAddress
	if xor {
		attrType = attrXORMappedAddress
	}
	var value []byte
	if addr.Addr().Is4() {
		value = make([]byte, 8)
		value[1] = 0x01
		port := addr.Port()
		a := addr.Addr().As4()
		if xor {
			port ^= uint16(stunMagic >> 16)
			var cookie [4]byte
			binary.BigEndian.PutUint32(cookie[:], stunMagic)
			for i := 0; i < 4; i++ {
				a[i] ^= cookie[i]
			}
		}
		binary.BigEndian.PutUint16(value[2:4], port)
		copy(value[4:8], a[:])
	} else {
		value = make([]byte, 20)
		value[1] = 0x02
		port := addr.Port()
		a := addr.Addr().As16()
		if xor {
			port ^= uint16(stunMagic >> 16)
			var mask [16]byte
			binary.BigEndian.PutUint32(mask[:4], stunMagic)
			copy(mask[4:], tx[:])
			for i := 0; i < 16; i++ {
				a[i] ^= mask[i]
			}
		}
		binary.BigEndian.PutUint16(value[2:4], port)
		copy(value[4:20], a[:])
	}
	total := 20 + 4 + len(value)
	msg := make([]byte, total)
	binary.BigEndian.PutUint16(msg[0:2], stunBindingSuccess)
	binary.BigEndian.PutUint16(msg[2:4], uint16(4+len(value)))
	binary.BigEndian.PutUint32(msg[4:8], stunMagic)
	copy(msg[8:20], tx[:])
	binary.BigEndian.PutUint16(msg[20:22], attrType)
	binary.BigEndian.PutUint16(msg[22:24], uint16(len(value)))
	copy(msg[24:], value)
	return msg
}

func TestProberDiscoverXORMapped(t *testing.T) {
	want := netip.MustParseAddrPort("203.0.113.10:41820")
	mock := startSTUNMock(t, func(netip.AddrPort) netip.AddrPort { return want })
	p := &Prober{Timeout: 300 * time.Millisecond, Attempts: 2}
	got, err := p.Discover(context.Background(), mock.pc.LocalAddr().String())
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if got != want {
		t.Fatalf("Discover = %s, want %s", got, want)
	}
}

func TestProberDiscoverMappedFallbackAndIPv6(t *testing.T) {
	// MAPPED-ADDRESS fallback (non-XOR).
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	want4 := netip.MustParseAddrPort("198.51.100.7:51000")
	go func() {
		buf := make([]byte, 1500)
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		tx, ok := parseTestRequest(buf[:n])
		if !ok {
			return
		}
		_, _ = pc.WriteTo(buildTestResponse(tx, false, want4), from)
	}()
	p := &Prober{Timeout: 500 * time.Millisecond, Attempts: 1}
	got, err := p.Discover(context.Background(), pc.LocalAddr().String())
	if err != nil || got != want4 {
		t.Fatalf("MAPPED fallback = %s, err=%v; want %s", got, err, want4)
	}

	// IPv6 XOR-MAPPED-ADDRESS parsing.
	tx := [12]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	want6 := netip.MustParseAddrPort("[2001:db8::42]:41820")
	parsed, err := parseBindingResponse(buildTestResponse(tx, true, want6), tx)
	if err != nil || parsed != want6 {
		t.Fatalf("IPv6 parse = %s, err=%v; want %s", parsed, err, want6)
	}
}

func TestClassifyMapping(t *testing.T) {
	same := netip.MustParseAddrPort("203.0.113.5:41820")
	a := startSTUNMock(t, func(netip.AddrPort) netip.AddrPort { return same })
	b := startSTUNMock(t, func(netip.AddrPort) netip.AddrPort { return same })
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	behavior, seen, err := ClassifyMapping(ctx, []string{a.pc.LocalAddr().String(), b.pc.LocalAddr().String()})
	if err != nil {
		t.Fatalf("ClassifyMapping consistent: %v", err)
	}
	if behavior != MappingConsistent || len(seen) != 2 || seen[0] != same || seen[1] != same {
		t.Fatalf("consistent result = %s %v", behavior, seen)
	}

	c := startSTUNMock(t, func(netip.AddrPort) netip.AddrPort {
		return netip.MustParseAddrPort("203.0.113.5:41821")
	})
	behavior, seen, err = ClassifyMapping(ctx, []string{a.pc.LocalAddr().String(), c.pc.LocalAddr().String()})
	if err != nil {
		t.Fatalf("ClassifyMapping symmetric: %v", err)
	}
	if behavior != MappingSymmetric || len(seen) != 2 || seen[0] == seen[1] {
		t.Fatalf("symmetric result = %s %v", behavior, seen)
	}

	if _, _, err := ClassifyMapping(ctx, []string{a.pc.LocalAddr().String()}); err == nil {
		t.Fatal("expected error with fewer than two servers")
	}
}

func TestProberTimeoutAndContextCancel(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	p := &Prober{Timeout: 30 * time.Millisecond, Attempts: 2}
	start := time.Now()
	_, err = p.Discover(context.Background(), pc.LocalAddr().String())
	if err == nil {
		t.Fatal("expected timeout error from silent server")
	}
	if time.Since(start) > time.Second {
		t.Fatalf("timeout took too long: %s", time.Since(start))
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = p.Discover(ctx, pc.LocalAddr().String())
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled Discover error = %v, want context.Canceled", err)
	}
}
