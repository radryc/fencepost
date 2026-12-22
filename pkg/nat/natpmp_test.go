package nat

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func startNATPMPMock(t *testing.T, result byte) (string, func() []byte) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var lastMap []byte
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 64)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 2 || buf[0] != 0 {
				continue
			}
			op := buf[1]
			var resp []byte
			switch op {
			case 0:
				resp = make([]byte, 12)
				resp[1] = 128
				resp[2] = result
				copy(resp[8:12], []byte{203, 0, 113, 1})
			case 1:
				if n < 12 {
					continue
				}
				mu.Lock()
				lastMap = append([]byte(nil), buf[:n]...)
				mu.Unlock()
				internal := binary.BigEndian.Uint16(buf[4:6])
				life := binary.BigEndian.Uint32(buf[8:12])
				resp = make([]byte, 16)
				resp[1] = 129
				resp[2] = result
				binary.BigEndian.PutUint16(resp[8:10], internal)
				if life > 0 {
					binary.BigEndian.PutUint16(resp[10:12], internal)
					binary.BigEndian.PutUint32(resp[12:16], life)
				} else {
					binary.BigEndian.PutUint16(resp[10:12], 0)
					binary.BigEndian.PutUint32(resp[12:16], 0)
				}
			}
			if resp != nil {
				_, _ = pc.WriteTo(resp, from)
			}
		}
	}()
	t.Cleanup(func() {
		_ = pc.Close()
		<-done
	})
	return pc.LocalAddr().String(), func() []byte {
		mu.Lock()
		defer mu.Unlock()
		return append([]byte(nil), lastMap...)
	}
}

func TestNATPMPMapAndUnmap(t *testing.T) {
	addr, getLastMap := startNATPMPMock(t, 0)
	ap := netip.MustParseAddrPort(addr)
	c := &NATPMPClient{Gateway: ap.Addr(), Port: ap.Port(), Timeout: time.Second}
	ctx := context.Background()
	mapping, err := c.MapUDP(ctx, 41820, time.Hour)
	if err != nil {
		t.Fatalf("MapUDP: %v", err)
	}
	if mapping.Method != "natpmp" || mapping.Protocol != "udp" || mapping.InternalPort != 41820 || mapping.ExternalPort != 41820 {
		t.Fatalf("mapping = %+v", mapping)
	}
	if mapping.ExternalAddr.String() != "203.0.113.1" || mapping.Lifetime != time.Hour {
		t.Fatalf("mapping external/lifetime = %s / %s", mapping.ExternalAddr, mapping.Lifetime)
	}
	ep, ok := mapping.ExternalEndpoint()
	if !ok || ep.String() != "203.0.113.1:41820" {
		t.Fatalf("ExternalEndpoint = %s ok=%v", ep, ok)
	}
	if err := c.UnmapUDP(ctx, 41820); err != nil {
		t.Fatalf("UnmapUDP: %v", err)
	}
	lastMap := getLastMap()
	// Last map request must have lifetime zero.
	if len(lastMap) < 12 || binary.BigEndian.Uint32(lastMap[8:12]) != 0 {
		t.Fatalf("last map request = %x, want lifetime 0", lastMap)
	}
}

func TestNATPMPErrorResults(t *testing.T) {
	addr, _ := startNATPMPMock(t, 2) // not authorized
	ap := netip.MustParseAddrPort(addr)
	c := &NATPMPClient{Gateway: ap.Addr(), Port: ap.Port(), Timeout: time.Second}
	if _, err := c.ExternalAddress(context.Background()); err == nil {
		t.Fatal("expected not-authorized error")
	}
	if _, err := c.MapUDP(context.Background(), 41820, time.Hour); err == nil {
		t.Fatal("expected mapping error")
	}
	if _, err := (&NATPMPClient{Gateway: netip.MustParseAddr("::1")}).ExternalAddress(context.Background()); err == nil {
		t.Fatal("expected non-IPv4 gateway error")
	}
	if _, err := (&NATPMPClient{Gateway: ap.Addr(), Port: ap.Port()}).MapUDP(context.Background(), 0, time.Hour); err == nil {
		t.Fatal("expected zero internal port error")
	}
}
