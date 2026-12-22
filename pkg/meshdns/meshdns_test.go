package meshdns

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/radryc/fencepost/pkg/api"
)

func testNetmap() *api.Netmap {
	return &api.Netmap{
		Network: api.NetworkInfo{
			ID:               "default",
			Name:             "default",
			CIDR:             api.DefaultCIDR,
			Domain:           api.DefaultDomain,
			PublicMeshDomain: "mesh.example.test",
		},
		Self: api.NodeView{ID: "n1", Hostname: "Laptop", IPv4: "100.120.0.10", IPv6: "fd46:706f:7374::a"},
		Peers: []api.NodeView{
			{ID: "n2", Hostname: "server", IPv4: "100.120.0.20"},
		},
		DNSRecords: []api.DNSRecord{
			{ID: "r1", Name: "guardian.strata.local", TargetNodeID: "n2", TargetIPv4: "100.120.0.20"},
			{ID: "r2", Name: "fixed.fp.internal", TargetIPv4: "100.120.0.99"},
		},
	}
}

func makeQuery(t *testing.T, id uint16, name string, qtype dnsmessage.Type) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true})
	if err := b.StartQuestions(); err != nil {
		t.Fatal(err)
	}
	if err := b.Question(dnsmessage.Question{
		Name:  dnsmessage.MustNewName(name),
		Type:  qtype,
		Class: dnsmessage.ClassINET,
	}); err != nil {
		t.Fatal(err)
	}
	raw, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

type parsedResponse struct {
	header  dnsmessage.Header
	answers []dnsmessage.Resource
}

func parseResponse(t *testing.T, raw []byte) parsedResponse {
	t.Helper()
	var p dnsmessage.Parser
	hdr, err := p.Start(raw)
	if err != nil {
		t.Fatalf("parse response header: %v", err)
	}
	if _, err := p.AllQuestions(); err != nil {
		t.Fatalf("parse response question: %v", err)
	}
	answers, err := p.AllAnswers()
	if err != nil {
		t.Fatalf("parse response answers: %v", err)
	}
	return parsedResponse{header: hdr, answers: answers}
}

func TestResolverAResponses(t *testing.T) {
	r := NewResolver()
	r.Update(testNetmap())

	cases := []struct {
		name string
		ip   string
	}{
		{"laptop.fp.internal.", "100.120.0.10"},
		{"LAPTOP.FP.INTERNAL.", "100.120.0.10"},
		{"laptop.", "100.120.0.10"},
		{"server.fp.internal.", "100.120.0.20"},
		{"laptop.mesh.example.test.", "100.120.0.10"},
		{"guardian.strata.local.", "100.120.0.20"},
		{"fixed.fp.internal.", "100.120.0.99"},
	}
	for _, tc := range cases {
		resp := r.Handle(makeQuery(t, 0x1234, tc.name, dnsmessage.TypeA))
		if resp == nil {
			t.Fatalf("%s: nil response", tc.name)
		}
		got := parseResponse(t, resp)
		if got.header.ID != 0x1234 || !got.header.Response || !got.header.Authoritative || got.header.RCode != dnsmessage.RCodeSuccess {
			t.Fatalf("%s: header = %+v", tc.name, got.header)
		}
		if len(got.answers) != 1 {
			t.Fatalf("%s: answers = %d, want 1", tc.name, len(got.answers))
		}
		a, ok := got.answers[0].Body.(*dnsmessage.AResource)
		if !ok {
			t.Fatalf("%s: body type = %T, want A", tc.name, got.answers[0].Body)
		}
		ip := net.IPv4(a.A[0], a.A[1], a.A[2], a.A[3]).String()
		if ip != tc.ip {
			t.Fatalf("%s: A = %s, want %s", tc.name, ip, tc.ip)
		}
		if got.answers[0].Header.TTL != DefaultTTL {
			t.Fatalf("%s: TTL = %d, want %d", tc.name, got.answers[0].Header.TTL, DefaultTTL)
		}
	}
}

func TestResolverAAAAPTRAndNegative(t *testing.T) {
	r := NewResolver()
	r.Update(testNetmap())

	// AAAA for the node with IPv6.
	resp := parseResponse(t, r.Handle(makeQuery(t, 1, "laptop.fp.internal.", dnsmessage.TypeAAAA)))
	if resp.header.RCode != dnsmessage.RCodeSuccess || len(resp.answers) != 1 {
		t.Fatalf("AAAA response = %+v", resp)
	}
	aaaa, ok := resp.answers[0].Body.(*dnsmessage.AAAAResource)
	if !ok {
		t.Fatalf("AAAA body type = %T", resp.answers[0].Body)
	}
	if got := net.IP(aaaa.AAAA[:]).String(); got != "fd46:706f:7374::a" {
		t.Fatalf("AAAA = %s", got)
	}

	// AAAA for a node without IPv6 is NODATA (NOERROR, zero answers).
	resp = parseResponse(t, r.Handle(makeQuery(t, 2, "server.fp.internal.", dnsmessage.TypeAAAA)))
	if resp.header.RCode != dnsmessage.RCodeSuccess || len(resp.answers) != 0 {
		t.Fatalf("NODATA response = %+v", resp)
	}

	// PTR reverse lookup.
	resp = parseResponse(t, r.Handle(makeQuery(t, 3, "10.0.120.100.in-addr.arpa.", dnsmessage.TypePTR)))
	if resp.header.RCode != dnsmessage.RCodeSuccess || len(resp.answers) != 1 {
		t.Fatalf("PTR response = %+v", resp)
	}
	ptr, ok := resp.answers[0].Body.(*dnsmessage.PTRResource)
	if !ok || ptr.PTR.String() != "laptop.fp.internal." {
		t.Fatalf("PTR = %#v", resp.answers[0].Body)
	}

	// Unknown name is NXDOMAIN.
	resp = parseResponse(t, r.Handle(makeQuery(t, 4, "missing.fp.internal.", dnsmessage.TypeA)))
	if resp.header.RCode != dnsmessage.RCodeNameError || len(resp.answers) != 0 {
		t.Fatalf("missing name response = %+v", resp)
	}

	// Unsupported record type for a known name is NODATA.
	resp = parseResponse(t, r.Handle(makeQuery(t, 5, "laptop.fp.internal.", dnsmessage.TypeMX)))
	if resp.header.RCode != dnsmessage.RCodeSuccess || len(resp.answers) != 0 {
		t.Fatalf("MX response = %+v", resp)
	}

	// Malformed or response packets are ignored.
	if got := r.Handle([]byte{1, 2, 3}); got != nil {
		t.Fatalf("malformed query response = %x, want nil", got)
	}

	// Update(nil) clears the index.
	r.Update(nil)
	resp = parseResponse(t, r.Handle(makeQuery(t, 6, "laptop.fp.internal.", dnsmessage.TypeA)))
	if resp.header.RCode != dnsmessage.RCodeNameError {
		t.Fatalf("after clear response = %+v", resp)
	}
}

func TestResolverUpdateAndTTL(t *testing.T) {
	r := NewResolver()
	r.SetTTL(60)
	r.Update(testNetmap())
	resp := parseResponse(t, r.Handle(makeQuery(t, 1, "laptop.fp.internal.", dnsmessage.TypeA)))
	if resp.answers[0].Header.TTL != 60 {
		t.Fatalf("TTL = %d, want 60", resp.answers[0].Header.TTL)
	}

	// Replacing the netmap removes stale overrides and adds new nodes.
	nm := testNetmap()
	nm.Peers = append(nm.Peers, api.NodeView{ID: "n3", Hostname: "phone", IPv4: "100.120.0.30"})
	nm.DNSRecords = nil
	r.Update(nm)
	resp = parseResponse(t, r.Handle(makeQuery(t, 2, "phone.fp.internal.", dnsmessage.TypeA)))
	if resp.header.RCode != dnsmessage.RCodeSuccess || len(resp.answers) != 1 {
		t.Fatalf("new node response = %+v", resp)
	}
	resp = parseResponse(t, r.Handle(makeQuery(t, 3, "guardian.strata.local.", dnsmessage.TypeA)))
	if resp.header.RCode != dnsmessage.RCodeNameError {
		t.Fatalf("stale DNS record still resolved: %+v", resp)
	}
}

func TestResolverStrataClusterAliases(t *testing.T) {
	nm := &api.Netmap{
		Network: api.NetworkInfo{ID: "default", Domain: api.DefaultDomain},
		Self:    api.NodeView{ID: "laptop", Hostname: "laptop", IPv4: "100.120.0.10", OS: api.OSUbuntu},
		Peers: []api.NodeView{
			{ID: "c1", Hostname: "strata-dev-0", IPv4: "100.120.0.20", OS: api.OSK8s, ClusterName: "strata-dev", Tags: []string{"tag:strata-cluster"}},
			{ID: "c2", Hostname: "prod-eu-0", IPv4: "100.120.0.30", OS: api.OSK8s, ClusterName: "prod-eu", Tags: []string{"tag:strata-cluster"}},
		},
		Policy: []byte(`{"strataClusters":{"default":"strata-dev"}}`),
	}
	r := NewResolver()
	r.SetServedDomains([]string{"fp.internal", "strata.local", "strata.internal"})
	r.UpdateWithStrata(nm, "")

	checkA := func(name, want string) {
		t.Helper()
		resp := parseResponse(t, r.Handle(makeQuery(t, 9, name, dnsmessage.TypeA)))
		if resp.header.RCode != dnsmessage.RCodeSuccess || len(resp.answers) != 1 {
			t.Fatalf("%s: response = %+v", name, resp)
		}
		a, ok := resp.answers[0].Body.(*dnsmessage.AResource)
		if !ok {
			t.Fatalf("%s: body = %T", name, resp.answers[0].Body)
		}
		if got := net.IPv4(a.A[0], a.A[1], a.A[2], a.A[3]).String(); got != want {
			t.Fatalf("%s: A = %s, want %s", name, got, want)
		}
	}
	checkA("guardian.strata.local.", "100.120.0.20")
	checkA("8080.lb.strata.local.", "100.120.0.20")
	checkA("monofs-router.strata-dev.strata.internal.", "100.120.0.20")
	checkA("monofs-router.prod-eu.strata.internal.", "100.120.0.30")

	// Switching the active default cluster re-points *.strata.local and keeps
	// per-cluster *.strata.internal names mapped to their own connectors.
	r.UpdateWithStrata(nm, "prod-eu")
	checkA("guardian.strata.local.", "100.120.0.30")
	checkA("3000.lb.strata.local.", "100.120.0.30")
	checkA("monofs-router.strata-dev.strata.internal.", "100.120.0.20")

	// Unknown hostnames under strata.local still return NXDOMAIN.
	resp := parseResponse(t, r.Handle(makeQuery(t, 10, "missing.strata.local.", dnsmessage.TypeA)))
	if resp.header.RCode != dnsmessage.RCodeNameError {
		t.Fatalf("missing strata host = %+v", resp)
	}
}

func TestResolverUpstreamForwarding(t *testing.T) {
	upstreamAddr, hits := startFakeUpstream(t)
	r := NewResolver()
	r.Update(testNetmap())
	r.SetUpstreams([]netip.AddrPort{netip.MustParseAddrPort(upstreamAddr)})
	r.SetServedDomains([]string{"fp.internal", "strata.local", "strata.internal", "mesh.example.test"})

	resp := parseResponse(t, r.Handle(makeQuery(t, 0x55, "example.com.", dnsmessage.TypeA)))
	if resp.header.ID != 0x55 || resp.header.RCode != dnsmessage.RCodeSuccess || len(resp.answers) != 1 {
		t.Fatalf("forwarded response = %+v", resp)
	}
	a, ok := resp.answers[0].Body.(*dnsmessage.AResource)
	if !ok || net.IPv4(a.A[0], a.A[1], a.A[2], a.A[3]).String() != "203.0.113.5" {
		t.Fatalf("forwarded answer = %#v", resp.answers[0].Body)
	}
	if got := hits(); got != 1 {
		t.Fatalf("upstream hits = %d, want 1", got)
	}

	// Unknown names under served mesh domains stay local NXDOMAIN.
	resp = parseResponse(t, r.Handle(makeQuery(t, 0x56, "missing.fp.internal.", dnsmessage.TypeA)))
	if resp.header.RCode != dnsmessage.RCodeNameError || len(resp.answers) != 0 {
		t.Fatalf("served missing response = %+v", resp)
	}
	resp = parseResponse(t, r.Handle(makeQuery(t, 0x57, "missing.strata.local.", dnsmessage.TypeA)))
	if resp.header.RCode != dnsmessage.RCodeNameError {
		t.Fatalf("served strata response = %+v", resp)
	}
	if got := hits(); got != 1 {
		t.Fatalf("served-domain queries should not be forwarded; hits = %d", got)
	}

	// Known mesh names still resolve locally even with upstreams configured.
	resp = parseResponse(t, r.Handle(makeQuery(t, 0x58, "server.fp.internal.", dnsmessage.TypeA)))
	if resp.header.RCode != dnsmessage.RCodeSuccess || len(resp.answers) != 1 {
		t.Fatalf("local name response = %+v", resp)
	}
	if got := hits(); got != 1 {
		t.Fatalf("local query forwarded; hits = %d", got)
	}

	// Unreachable upstream returns SERVFAIL rather than an empty response.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := pc.LocalAddr().String()
	_ = pc.Close()
	r.upstreamTimeout = 100 * time.Millisecond
	r.SetUpstreams([]netip.AddrPort{netip.MustParseAddrPort(deadAddr)})
	resp = parseResponse(t, r.Handle(makeQuery(t, 0x59, "example.org.", dnsmessage.TypeA)))
	if resp.header.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("unreachable upstream response = %+v", resp)
	}
}

func startFakeUpstream(t *testing.T) (string, func() int) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	count := 0
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 2048)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var p dnsmessage.Parser
			hdr, err := p.Start(buf[:n])
			if err != nil {
				continue
			}
			q, err := p.Question()
			if err != nil {
				continue
			}
			mu.Lock()
			count++
			mu.Unlock()
			b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
				ID: hdr.ID, Response: true, RecursionAvailable: true, RCode: dnsmessage.RCodeSuccess,
			})
			_ = b.StartQuestions()
			_ = b.Question(q)
			_ = b.StartAnswers()
			_ = b.AResource(dnsmessage.ResourceHeader{
				Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60,
			}, dnsmessage.AResource{A: [4]byte{203, 0, 113, 5}})
			resp, err := b.Finish()
			if err != nil {
				continue
			}
			_, _ = pc.WriteTo(resp, from)
		}
	}()
	t.Cleanup(func() {
		_ = pc.Close()
		<-done
	})
	return pc.LocalAddr().String(), func() int {
		mu.Lock()
		defer mu.Unlock()
		return count
	}
}

func TestServeUDPAndTCP(t *testing.T) {
	r := NewResolver()
	r.Update(testNetmap())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	udpDone := make(chan error, 1)
	go func() { udpDone <- ServeUDP(ctx, pc, r) }()

	conn, err := net.Dial("udp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write(makeQuery(t, 0x77, "server.fp.internal.", dnsmessage.TypeA)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read UDP response: %v", err)
	}
	resp := parseResponse(t, buf[:n])
	if len(resp.answers) != 1 {
		t.Fatalf("UDP answers = %d", len(resp.answers))
	}
	cancel()
	if err := <-udpDone; err != nil {
		t.Fatalf("ServeUDP returned: %v", err)
	}

	// TCP framing round trip.
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tcpDone := make(chan error, 1)
	go func() { tcpDone <- ServeTCP(ctx2, ln, r) }()

	tconn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer tconn.Close()
	_ = tconn.SetDeadline(time.Now().Add(3 * time.Second))
	q := makeQuery(t, 0x88, "fixed.fp.internal.", dnsmessage.TypeA)
	var prefix [2]byte
	binary.BigEndian.PutUint16(prefix[:], uint16(len(q)))
	if _, err := tconn.Write(append(prefix[:], q...)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(tconn, prefix[:]); err != nil {
		t.Fatal(err)
	}
	size := int(binary.BigEndian.Uint16(prefix[:]))
	raw := make([]byte, size)
	if _, err := io.ReadFull(tconn, raw); err != nil {
		t.Fatal(err)
	}
	resp = parseResponse(t, raw)
	if len(resp.answers) != 1 {
		t.Fatalf("TCP answers = %d", len(resp.answers))
	}
	cancel2()
	if err := <-tcpDone; err != nil {
		t.Fatalf("ServeTCP returned: %v", err)
	}
}

func TestEntriesSources(t *testing.T) {
	nm := &api.Netmap{
		Network: api.NetworkInfo{
			ID:               "default",
			Domain:           api.DefaultDomain,
			PublicMeshDomain: "mesh.example.test",
		},
		Self: api.NodeView{ID: "n1", Hostname: "Laptop", IPv4: "100.120.0.10", IPv6: "fd46:706f:7374::a"},
		Peers: []api.NodeView{
			{ID: "c1", Hostname: "connector-strata-dev", IPv4: "100.120.0.20", OS: api.OSK8s, ClusterName: "strata-dev", Tags: []string{"tag:strata-cluster"}},
		},
		DNSRecords: []api.DNSRecord{
			{ID: "r1", Name: "fixed.fp.internal", TargetIPv4: "100.120.0.99"},
		},
	}
	entries := Entries(nm, "")
	if len(entries) == 0 {
		t.Fatal("expected entries")
	}
	if entries[0].Source != EntrySourceClusterAlias {
		t.Fatalf("first entry source = %q (%q), want cluster-alias", entries[0].Source, entries[0].Name)
	}
	byName := make(map[string]Entry, len(entries))
	for _, e := range entries {
		byName[e.Name] = e
	}
	alias, ok := byName["guardian.strata.local"]
	if !ok || alias.Source != EntrySourceClusterAlias || alias.TargetIPv4 != "100.120.0.20" || !strings.Contains(alias.Detail, "strata-dev") || !strings.Contains(alias.Detail, "connector-strata-dev") {
		t.Fatalf("guardian alias entry = %+v (ok=%v)", alias, ok)
	}
	wildcard, ok := byName["*.lb.strata.local"]
	if !ok || !wildcard.Wildcard || wildcard.Source != EntrySourceClusterAlias || wildcard.TargetIPv4 != "100.120.0.20" {
		t.Fatalf("wildcard alias entry = %+v (ok=%v)", wildcard, ok)
	}
	internal, ok := byName["strata-dev.strata.internal"]
	if !ok || internal.Source != EntrySourceClusterInternal || internal.TargetIPv4 != "100.120.0.20" {
		t.Fatalf("internal entry = %+v (ok=%v)", internal, ok)
	}
	internalWildcard, ok := byName["*.strata-dev.strata.internal"]
	if !ok || !internalWildcard.Wildcard || internalWildcard.Source != EntrySourceClusterInternal {
		t.Fatalf("internal wildcard entry = %+v (ok=%v)", internalWildcard, ok)
	}
	laptop, ok := byName["laptop.fp.internal"]
	if !ok || laptop.Source != EntrySourceNode || laptop.TargetIPv4 != "100.120.0.10" || laptop.TargetIPv6 != "fd46:706f:7374::a" {
		t.Fatalf("node entry = %+v (ok=%v)", laptop, ok)
	}
	public, ok := byName["laptop.mesh.example.test"]
	if !ok || public.Source != EntrySourceNode || public.TargetIPv4 != "100.120.0.10" {
		t.Fatalf("public node entry = %+v (ok=%v)", public, ok)
	}
	custom, ok := byName["fixed.fp.internal"]
	if !ok || custom.Source != EntrySourceCustom || custom.TargetIPv4 != "100.120.0.99" {
		t.Fatalf("custom entry = %+v (ok=%v)", custom, ok)
	}
	if got := Entries(nil, ""); got == nil || len(got) != 0 {
		t.Fatalf("nil netmap entries = %#v, want empty slice", got)
	}
}
