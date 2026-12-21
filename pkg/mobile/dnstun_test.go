package mobile

import (
	"encoding/binary"
	"net/netip"
	"os"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	wgtun "golang.zx2c4.com/wireguard/tun"

	"github.com/radryc/fencepost/pkg/api"
	"github.com/radryc/fencepost/pkg/meshdns"
)

type fakeTUN struct {
	readCh  chan []byte
	writeCh chan []byte
	events  chan wgtun.Event
}

func newFakeTUN() *fakeTUN {
	return &fakeTUN{
		readCh:  make(chan []byte, 8),
		writeCh: make(chan []byte, 8),
		events:  make(chan wgtun.Event),
	}
}

func (f *fakeTUN) File() *os.File              { return nil }
func (f *fakeTUN) MTU() (int, error)           { return 1280, nil }
func (f *fakeTUN) Name() (string, error)       { return "tun0", nil }
func (f *fakeTUN) Events() <-chan wgtun.Event  { return f.events }
func (f *fakeTUN) BatchSize() int              { return 1 }
func (f *fakeTUN) Close() error                { close(f.events); return nil }

func (f *fakeTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	pkt, ok := <-f.readCh
	if !ok {
		return 0, os.ErrClosed
	}
	copy(bufs[0][offset:], pkt)
	sizes[0] = len(pkt)
	return 1, nil
}

func (f *fakeTUN) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		cp := make([]byte, len(b)-offset)
		copy(cp, b[offset:])
		f.writeCh <- cp
	}
	return len(bufs), nil
}

func buildTestDNSQuery(t *testing.T, name string) []byte {
	t.Helper()
	var msg dnsmessage.Message
	msg.Header = dnsmessage.Header{ID: 0x4242, RecursionDesired: true}
	msg.Questions = []dnsmessage.Question{{
		Name:  dnsmessage.MustNewName(name + "."),
		Type:  dnsmessage.TypeA,
		Class: dnsmessage.ClassINET,
	}}
	raw, err := msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestDNSInterceptDeviceAnswersMeshQueryAndPassesNonDNS(t *testing.T) {
	resolver := meshdns.NewResolver()
	resolver.Update(&api.Netmap{
		Network: api.NetworkInfo{Domain: "fp.internal"},
		Self:    api.NodeView{ID: "self", Hostname: "phone", IPv4: "100.120.0.10"},
		Peers: []api.NodeView{
			{ID: "gw", Hostname: "connector-strata-dev", IPv4: "100.120.0.1", ClusterName: "strata-dev"},
		},
		DNSRecords: []api.DNSRecord{
			{Name: "guardian.strata.local", TargetIPv4: "100.120.0.1"},
		},
	})
	base := newFakeTUN()
	dnsIP := netip.MustParseAddr("100.120.0.53")
	dev := NewDNSInterceptDevice(base, resolver, dnsIP)
	defer dev.Close()

	// 1. Send a DNS query for guardian.strata.local followed by a regular IPv4 packet.
	query := buildTestDNSQuery(t, "guardian.strata.local")
	dnsPkt := buildIPv4UDPReply([4]byte{100, 120, 0, 10}, [4]byte{100, 120, 0, 53}, 51234, 53, query)
	nonDNS := buildIPv4UDPReply([4]byte{100, 120, 0, 10}, [4]byte{100, 120, 0, 1}, 40000, 8080, []byte("hello"))
	base.readCh <- dnsPkt
	base.readCh <- nonDNS

	const offset = 16
	bufs := [][]byte{make([]byte, 2048)}
	sizes := []int{0}
	n, err := dev.Read(bufs, sizes, offset)
	if err != nil || n != 1 {
		t.Fatalf("Read = (%d, %v), want (1, nil)", n, err)
	}
	gotPass := bufs[0][offset : offset+sizes[0]]
	if gotPass[19] != 1 || binary.BigEndian.Uint16(gotPass[22:24]) != 8080 {
		t.Fatalf("expected non-DNS packet to pass through, got dst=%v port=%d", gotPass[16:20], binary.BigEndian.Uint16(gotPass[22:24]))
	}

	// 2. Verify synthesized DNS reply written back to TUN.
	select {
	case reply := <-base.writeCh:
		if ipv4Checksum(reply[:20]) != 0 {
			t.Fatalf("invalid IPv4 header checksum in DNS reply")
		}
		var srcIP, dstIP [4]byte
		copy(srcIP[:], reply[12:16])
		copy(dstIP[:], reply[16:20])
		if srcIP != [4]byte{100, 120, 0, 53} || dstIP != [4]byte{100, 120, 0, 10} {
			t.Fatalf("unexpected reply src/dst: %v -> %v", srcIP, dstIP)
		}
		if binary.BigEndian.Uint16(reply[20:22]) != 53 || binary.BigEndian.Uint16(reply[22:24]) != 51234 {
			t.Fatalf("unexpected reply ports: %d -> %d", binary.BigEndian.Uint16(reply[20:22]), binary.BigEndian.Uint16(reply[22:24]))
		}
		if udpIPv4Checksum(srcIP, dstIP, reply[20:]) != 0 {
			t.Fatalf("invalid UDP checksum in DNS reply")
		}
		var p dnsmessage.Parser
		hdr, err := p.Start(reply[28:])
		if err != nil || !hdr.Response || hdr.ID != 0x4242 {
			t.Fatalf("bad DNS header: %+v err=%v", hdr, err)
		}
		if err := p.SkipAllQuestions(); err != nil {
			t.Fatal(err)
		}
		ans, err := p.Answer()
		if err != nil {
			t.Fatalf("expected A answer: %v", err)
		}
		aRec, ok := ans.Body.(*dnsmessage.AResource)
		if !ok || aRec.A != [4]byte{100, 120, 0, 1} {
			t.Fatalf("unexpected answer: %#v", ans.Body)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for DNS reply")
	}
}
