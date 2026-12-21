package filter

import (
	"encoding/binary"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"testing"

	wgtun "golang.zx2c4.com/wireguard/tun"

	"github.com/radryc/fencepost/pkg/api"
	"github.com/radryc/fencepost/pkg/policy"
)

type recordingTUN struct {
	written [][]byte
}

func (r *recordingTUN) File() *os.File { return nil }
func (r *recordingTUN) Read(_ [][]byte, _ []int, _ int) (int, error) {
	return 0, net.ErrClosed
}
func (r *recordingTUN) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		if offset > len(b) {
			continue
		}
		r.written = append(r.written, append([]byte(nil), b[offset:]...))
	}
	return len(bufs), nil
}
func (r *recordingTUN) MTU() (int, error)          { return 1280, nil }
func (r *recordingTUN) Name() (string, error)      { return "fptest0", nil }
func (r *recordingTUN) Events() <-chan wgtun.Event { return make(chan wgtun.Event) }
func (r *recordingTUN) Close() error               { return nil }
func (r *recordingTUN) BatchSize() int             { return 1 }

func tcpPacket(src, dst string, dstPort uint16) []byte {
	srcIP := netip.MustParseAddr(src).As4()
	dstIP := netip.MustParseAddr(dst).As4()
	pkt := make([]byte, 24)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], 24)
	pkt[9] = 6 // TCP
	copy(pkt[12:16], srcIP[:])
	copy(pkt[16:20], dstIP[:])
	binary.BigEndian.PutUint16(pkt[20:22], 12345)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	return pkt
}

func TestFilterWriteAllowsAndDropsPackets(t *testing.T) {
	self := api.NodeView{ID: "self", Hostname: "server", IPv4: "100.120.0.2", Tags: []string{"tag:server"}}
	peers := []api.NodeView{{
		ID: "client", Hostname: "laptop", IPv4: "100.120.0.1", Tags: []string{"tag:client"},
	}}
	compiled, err := policy.Compile(json.RawMessage(`{"acls":[{"action":"accept","src":["tag:client"],"dst":["tag:server:443"]}]}`), self, peers)
	if err != nil {
		t.Fatalf("policy.Compile: %v", err)
	}
	base := &recordingTUN{}
	dev := Wrap(base)
	dev.SetPolicy(compiled)

	allowed := tcpPacket("100.120.0.1", "100.120.0.2", 443)
	if n, err := dev.Write([][]byte{allowed}, 0); err != nil || n != 1 {
		t.Fatalf("allowed Write = %d, %v", n, err)
	}
	if len(base.written) != 1 {
		t.Fatalf("written count = %d, want 1", len(base.written))
	}
	denied := tcpPacket("100.120.0.1", "100.120.0.2", 22)
	if _, err := dev.Write([][]byte{denied}, 0); err != nil {
		t.Fatal(err)
	}
	if len(base.written) != 1 {
		t.Fatalf("denied packet reached TUN; written=%d", len(base.written))
	}
	// Malformed non-IP packets fail closed once a restrictive policy is set.
	if _, err := dev.Write([][]byte{[]byte{0x01, 0x02, 0x03}}, 0); err != nil {
		t.Fatal(err)
	}
	if len(base.written) != 1 {
		t.Fatalf("malformed packet reached TUN; written=%d", len(base.written))
	}

	dev.SetDenyAll()
	if _, err := dev.Write([][]byte{allowed}, 0); err != nil {
		t.Fatal(err)
	}
	if len(base.written) != 1 {
		t.Fatalf("deny-all policy allowed packet; written=%d", len(base.written))
	}

	// Offset handling and allow-all reset.
	dev.SetPolicy(nil)
	pkt := tcpPacket("100.120.0.1", "100.120.0.2", 22)
	padded := append([]byte{0xaa, 0xbb, 0xcc, 0xdd}, pkt...)
	if _, err := dev.Write([][]byte{padded}, 4); err != nil {
		t.Fatal(err)
	}
	if len(base.written) != 2 || string(base.written[1]) != string(pkt) {
		t.Fatalf("offset write mismatch: written=%d", len(base.written))
	}
	if name, _ := dev.Name(); name != "fptest0" || dev.BatchSize() != 1 {
		t.Fatal("delegated methods mismatch")
	}
	if mtu, _ := dev.MTU(); mtu != 1280 {
		t.Fatalf("MTU = %d", mtu)
	}
}
