// Package meshdns implements the embedded MeshDNS responder that resolves
// mesh node names and custom overrides from a cached Fencepost netmap.
package meshdns

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/radryc/fencepost/pkg/api"
	"github.com/radryc/fencepost/pkg/strata"
)

// DefaultTTL is the DNS TTL used for mesh answers.
const DefaultTTL uint32 = 30

type record struct {
	ipv4 netip.Addr
	ipv6 netip.Addr
}

// Resolver answers DNS queries from an in-memory netmap index. Update swaps
// the index atomically, so readers never observe a partially updated netmap.
type Resolver struct {
	mu              sync.RWMutex
	names           map[string]record // canonical lowercase FQDN (no trailing dot) -> addresses
	suffixes        map[string]record // leading-dot wildcard suffixes (for example .lb.strata.local)
	rev             map[string]string // in-addr.arpa name -> canonical FQDN
	ttl             uint32
	upstreams       []netip.AddrPort
	servedDomains   []string
	upstreamTimeout time.Duration
}

// NewResolver returns a resolver with no records loaded.
func NewResolver() *Resolver {
	return &Resolver{
		names:           make(map[string]record),
		suffixes:        make(map[string]record),
		rev:             make(map[string]string),
		ttl:             DefaultTTL,
		upstreamTimeout: 2 * time.Second,
	}
}

// SetUpstreams configures recursive upstream DNS servers used when a query is
// outside the locally served split-DNS domains (for example when the OS uses
// the direct resolv.conf fallback and sends all queries to MeshDNS).
func (r *Resolver) SetUpstreams(upstreams []netip.AddrPort) {
	out := make([]netip.AddrPort, 0, len(upstreams))
	seen := make(map[netip.AddrPort]bool, len(upstreams))
	for _, up := range upstreams {
		if !up.IsValid() || up.Port() == 0 {
			continue
		}
		up = netip.AddrPortFrom(up.Addr().Unmap(), up.Port())
		if seen[up] {
			continue
		}
		seen[up] = true
		out = append(out, up)
	}
	r.mu.Lock()
	r.upstreams = out
	r.mu.Unlock()
}

// SetServedDomains configures the domain suffixes that are authoritative in
// this resolver. Unknown names under these suffixes return NXDOMAIN locally
// instead of being forwarded upstream.
func (r *Resolver) SetServedDomains(domains []string) {
	out := make([]string, 0, len(domains))
	seen := make(map[string]bool, len(domains))
	for _, d := range domains {
		n := normalizeName(d)
		if n == "" || seen[n] {
			continue
		}
		seen[n] = true
		out = append(out, n)
	}
	sort.Strings(out)
	r.mu.Lock()
	r.servedDomains = out
	r.mu.Unlock()
}

// SetTTL overrides the answer TTL for future updates.
func (r *Resolver) SetTTL(ttl uint32) {
	r.mu.Lock()
	r.ttl = ttl
	r.mu.Unlock()
}

// Update rebuilds the lookup index from nm. Passing nil clears all records.
func (r *Resolver) Update(nm *api.Netmap) {
	r.UpdateWithStrata(nm, "")
}

// UpdateWithStrata rebuilds the lookup index and resolves Strata cluster
// aliases to the connector for activeCluster (falling back to the policy
// default or sole discovered cluster).
func (r *Resolver) UpdateWithStrata(nm *api.Netmap, activeCluster string) {
	names := make(map[string]record)
	suffixes := make(map[string]record)
	rev := make(map[string]string)
	if nm != nil {
		domain := normalizeName(nm.Network.Domain)
		publicDomain := normalizeName(nm.Network.PublicMeshDomain)
		nodeIPs := make(map[string]netip.Addr, len(nm.Peers)+1)
		nodes := make([]api.NodeView, 0, len(nm.Peers)+1)
		nodes = append(nodes, nm.Self)
		nodes = append(nodes, nm.Peers...)

		for _, n := range nodes {
			ip4, _ := parseIPv4(n.IPv4)
			ip6, _ := parseIPv6(n.IPv6)
			if !ip4.IsValid() && !ip6.IsValid() {
				continue
			}
			if ip4.IsValid() {
				nodeIPs[n.ID] = ip4
			}
			host := normalizeName(n.Hostname)
			if host == "" {
				continue
			}
			rec := record{ipv4: ip4, ipv6: ip6}
			// Bare hostnames support clients whose resolver sends single-label
			// queries despite the search suffix.
			names[host] = rec
			var canonical string
			if domain != "" && !strings.Contains(host, ".") {
				canonical = host + "." + domain
				names[canonical] = rec
			} else if strings.Contains(host, ".") {
				canonical = host
			} else {
				canonical = host
			}
			if publicDomain != "" && !strings.Contains(host, ".") {
				names[host+"."+publicDomain] = rec
			}
			if ip4.IsValid() {
				key := reverseIPv4(ip4)
				if rev[key] == "" {
					rev[key] = canonical
				}
			}
		}

		// Strata cluster aliases resolve to the active connector. They sit
		// between node hostnames and admin DNS overrides so explicit custom
		// records still win.
		strataDNS := strata.DNS(nm, activeCluster)
		for name, ip := range strataDNS.Exact {
			if ip4, ok := parseIPv4(ip); ok {
				names[normalizeName(name)] = record{ipv4: ip4}
			}
		}
		for suffix, ip := range strataDNS.Suffixes {
			if ip4, ok := parseIPv4(ip); ok {
				suffix = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(suffix), "."))
				if !strings.HasPrefix(suffix, ".") {
					suffix = "." + suffix
				}
				suffixes[suffix] = record{ipv4: ip4}
			}
		}

		// Custom overrides win over node hostnames and cluster aliases.
		for _, d := range nm.DNSRecords {
			name := normalizeName(d.Name)
			if name == "" {
				continue
			}
			ip4, ok := parseIPv4(d.TargetIPv4)
			if !ok && d.TargetNodeID != "" {
				ip4, ok = nodeIPs[d.TargetNodeID]
			}
			if !ok {
				continue
			}
			names[name] = record{ipv4: ip4}
			key := reverseIPv4(ip4)
			if rev[key] == "" {
				rev[key] = name
			}
		}
	}

	r.mu.Lock()
	r.names = names
	r.suffixes = suffixes
	r.rev = rev
	r.mu.Unlock()
}

// Sources for synthesized MeshDNS entries.
const (
	EntrySourceNode            = "node"
	EntrySourceClusterAlias    = "cluster-alias"
	EntrySourceClusterInternal = "cluster-internal"
	EntrySourceCustom          = "custom"
)

// Entry describes one effective MeshDNS answer for inventory/display.
type Entry struct {
	Name       string
	TargetIPv4 string
	TargetIPv6 string
	Wildcard   bool
	Source     string
	Detail     string
}

// Entries returns the effective MeshDNS answers for nm annotated with their
// source. It uses the same index builder as UpdateWithStrata so the listing
// matches what clients resolve. Custom records are included with Source
// EntrySourceCustom so callers can keep overrides separate if desired.
func Entries(nm *api.Netmap, activeCluster string) []Entry {
	r := NewResolver()
	r.UpdateWithStrata(nm, activeCluster)
	entries := make([]Entry, 0, len(r.names)+len(r.suffixes))
	if len(r.names) == 0 && len(r.suffixes) == 0 {
		return entries
	}

	nodeDetails := make(map[string]string)
	aliasExact := make(map[string]string)
	aliasSuffix := make(map[string]string)
	internalExact := make(map[string]string)
	internalSuffix := make(map[string]string)
	customNames := make(map[string]bool)
	if nm != nil {
		domain := normalizeName(nm.Network.Domain)
		publicDomain := normalizeName(nm.Network.PublicMeshDomain)
		nodes := make([]api.NodeView, 0, len(nm.Peers)+1)
		nodes = append(nodes, nm.Self)
		nodes = append(nodes, nm.Peers...)
		for _, n := range nodes {
			ip4, _ := parseIPv4(n.IPv4)
			ip6, _ := parseIPv6(n.IPv6)
			if !ip4.IsValid() && !ip6.IsValid() {
				continue
			}
			host := normalizeName(n.Hostname)
			if host == "" {
				continue
			}
			detail := "Enrolled node " + host
			if cluster := strings.TrimSpace(n.ClusterName); cluster != "" {
				detail += " (cluster " + cluster + ")"
			}
			nodeDetails[host] = detail
			if domain != "" && !strings.Contains(host, ".") {
				nodeDetails[host+"."+domain] = detail
			}
			if publicDomain != "" && !strings.Contains(host, ".") {
				nodeDetails[host+"."+publicDomain] = detail
			}
		}
		for _, d := range nm.DNSRecords {
			if name := normalizeName(d.Name); name != "" {
				customNames[name] = true
			}
		}
		clusters := strata.Clusters(nm)
		strataDNS := strata.DNS(nm, activeCluster)
		if c, ok := strata.FindCluster(clusters, strataDNS.Active); ok && c.Name != "" {
			detail := "Strata cluster " + c.Name
			if c.ConnectorHostname != "" {
				detail += " via connector " + c.ConnectorHostname
			}
			for name := range strataDNS.Exact {
				if !strings.HasSuffix(name, ".strata.internal") {
					aliasExact[normalizeName(name)] = detail
				}
			}
			for suffix := range strataDNS.Suffixes {
				if !strings.HasSuffix(suffix, ".strata.internal") {
					aliasSuffix[suffix] = detail
				}
			}
		}
		for _, c := range clusters {
			base := normalizeName(c.Name)
			if base == "" || c.IPv4 == "" {
				continue
			}
			detail := "Strata cluster " + c.Name
			if c.ConnectorHostname != "" {
				detail += " via connector " + c.ConnectorHostname
			}
			internalExact[base+".strata.internal"] = detail
			internalSuffix["."+base+".strata.internal"] = detail
		}
	}

	for name, rec := range r.names {
		source, detail := classifyEntry(name, nodeDetails, aliasExact, internalExact, customNames)
		e := Entry{Name: name, Source: source, Detail: detail}
		if rec.ipv4.IsValid() {
			e.TargetIPv4 = rec.ipv4.String()
		}
		if rec.ipv6.IsValid() {
			e.TargetIPv6 = rec.ipv6.String()
		}
		entries = append(entries, e)
	}
	for suffix, rec := range r.suffixes {
		source := EntrySourceClusterAlias
		detail := aliasSuffix[suffix]
		if d := internalSuffix[suffix]; d != "" {
			source = EntrySourceClusterInternal
			detail = d
		}
		e := Entry{Name: "*" + suffix, TargetIPv4: rec.ipv4.String(), Wildcard: true, Source: source, Detail: detail}
		entries = append(entries, e)
	}
	sort.Slice(entries, func(i, j int) bool {
		ri, rj := entrySourceRank(entries[i].Source), entrySourceRank(entries[j].Source)
		if ri != rj {
			return ri < rj
		}
		if entries[i].Name != entries[j].Name {
			return entries[i].Name < entries[j].Name
		}
		return !entries[i].Wildcard && entries[j].Wildcard
	})
	return entries
}

func classifyEntry(name string, nodeDetails, aliasExact, internalExact map[string]string, customNames map[string]bool) (string, string) {
	if customNames[name] {
		detail := "Custom record stored in tenant DNS overrides"
		if _, ok := nodeDetails[name]; ok {
			detail = "Custom override of built-in node name"
		} else if _, ok := aliasExact[name]; ok {
			detail = "Custom override of Strata alias"
		} else if _, ok := internalExact[name]; ok {
			detail = "Custom override of cluster internal name"
		}
		return EntrySourceCustom, detail
	}
	if detail, ok := nodeDetails[name]; ok {
		return EntrySourceNode, detail
	}
	if detail, ok := aliasExact[name]; ok {
		return EntrySourceClusterAlias, detail
	}
	if detail, ok := internalExact[name]; ok {
		return EntrySourceClusterInternal, detail
	}
	return "built-in", "Built-in MeshDNS name"
}

func entrySourceRank(source string) int {
	switch source {
	case EntrySourceClusterAlias:
		return 0
	case EntrySourceClusterInternal:
		return 1
	case EntrySourceNode:
		return 2
	case EntrySourceCustom:
		return 3
	default:
		return 4
	}
}

func (r *Resolver) lookup(key string) (record, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if rec, ok := r.names[key]; ok {
		return rec, true
	}
	best := ""
	var bestRec record
	for suffix, rec := range r.suffixes {
		if len(key) > len(suffix) && strings.HasSuffix(key, suffix) && len(suffix) > len(best) {
			best = suffix
			bestRec = rec
		}
	}
	if best != "" {
		return bestRec, true
	}
	return record{}, false
}

// Handle processes a single DNS wire-format query and returns the response.
// It returns nil when the input is not a parseable DNS query.
func (r *Resolver) Handle(query []byte) []byte {
	var p dnsmessage.Parser
	hdr, err := p.Start(query)
	if err != nil || hdr.Response {
		return nil
	}
	q, err := p.Question()
	if err != nil {
		return nil
	}
	if hdr.OpCode != 0 {
		return buildResponse(hdr, q, dnsmessage.RCodeNotImplemented, nil)
	}
	if q.Class != dnsmessage.ClassINET && q.Class != dnsmessage.ClassANY {
		return buildResponse(hdr, q, dnsmessage.RCodeRefused, nil)
	}

	key := normalizeName(q.Name.String())
	var answers []dnsmessage.Resource
	rcode := dnsmessage.RCodeSuccess

	switch q.Type {
	case dnsmessage.TypePTR:
		r.mu.RLock()
		target := r.rev[key]
		ttl := r.ttl
		r.mu.RUnlock()
		if target == "" {
			return r.forwardOrNameError(query, hdr, q, key)
		} else if ptr, err := dnsmessage.NewName(target + "."); err == nil {
			answers = append(answers, dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypePTR, Class: dnsmessage.ClassINET, TTL: ttl},
				Body:   &dnsmessage.PTRResource{PTR: ptr},
			})
		}
	case dnsmessage.TypeA, dnsmessage.TypeAAAA, dnsmessage.TypeALL:
		rec, ok := r.lookup(key)
		r.mu.RLock()
		ttl := r.ttl
		r.mu.RUnlock()
		if !ok {
			return r.forwardOrNameError(query, hdr, q, key)
		}
		if (q.Type == dnsmessage.TypeA || q.Type == dnsmessage.TypeALL) && rec.ipv4.IsValid() && rec.ipv4.Is4() {
			answers = append(answers, dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: ttl},
				Body:   &dnsmessage.AResource{A: rec.ipv4.As4()},
			})
		}
		if (q.Type == dnsmessage.TypeAAAA || q.Type == dnsmessage.TypeALL) && rec.ipv6.IsValid() && rec.ipv6.Is6() {
			answers = append(answers, dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET, TTL: ttl},
				Body:   &dnsmessage.AAAAResource{AAAA: rec.ipv6.As16()},
			})
		}
	default:
		// Validate existence so unsupported types return NODATA for known
		// names and NXDOMAIN for unknown names.
		if _, ok := r.lookup(key); !ok {
			return r.forwardOrNameError(query, hdr, q, key)
		}
	}
	return buildResponse(hdr, q, rcode, answers)
}

func (r *Resolver) forwardOrNameError(query []byte, hdr dnsmessage.Header, q dnsmessage.Question, key string) []byte {
	r.mu.RLock()
	served := append([]string(nil), r.servedDomains...)
	upstreams := append([]netip.AddrPort(nil), r.upstreams...)
	timeout := r.upstreamTimeout
	r.mu.RUnlock()
	for _, d := range served {
		if key == d || strings.HasSuffix(key, "."+d) {
			return buildResponse(hdr, q, dnsmessage.RCodeNameError, nil)
		}
	}
	if len(upstreams) == 0 {
		return buildResponse(hdr, q, dnsmessage.RCodeNameError, nil)
	}
	for _, up := range upstreams {
		if resp := exchangeUDP(query, up.String(), timeout); resp != nil {
			return resp
		}
	}
	return buildResponse(hdr, q, dnsmessage.RCodeServerFailure, nil)
}

func exchangeUDP(query []byte, addr string, timeout time.Duration) []byte {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	conn, err := net.DialTimeout("udp", addr, timeout)
	if err != nil {
		return nil
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(query); err != nil {
		return nil
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil || n < 12 || len(query) < 2 {
		return nil
	}
	if buf[0] != query[0] || buf[1] != query[1] {
		return nil
	}
	return append([]byte(nil), buf[:n]...)
}

func buildResponse(req dnsmessage.Header, q dnsmessage.Question, rcode dnsmessage.RCode, answers []dnsmessage.Resource) []byte {
	hdr := dnsmessage.Header{
		ID:                 req.ID,
		Response:           true,
		Authoritative:      true,
		RecursionDesired:   req.RecursionDesired,
		RecursionAvailable: false,
		RCode:              rcode,
	}
	b := dnsmessage.NewBuilder(nil, hdr)
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		return nil
	}
	if err := b.Question(q); err != nil {
		return nil
	}
	if len(answers) > 0 {
		if err := b.StartAnswers(); err != nil {
			return nil
		}
		for _, ans := range answers {
			var err error
			switch body := ans.Body.(type) {
			case *dnsmessage.AResource:
				err = b.AResource(ans.Header, *body)
			case *dnsmessage.AAAAResource:
				err = b.AAAAResource(ans.Header, *body)
			case *dnsmessage.PTRResource:
				err = b.PTRResource(ans.Header, *body)
			default:
				continue
			}
			if err != nil {
				return nil
			}
		}
	}
	raw, err := b.Finish()
	if err != nil {
		return nil
	}
	return raw
}

func normalizeName(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimSuffix(s, ".")
	return s
}

func parseIPv4(s string) (netip.Addr, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return netip.Addr{}, false
	}
	ip, err := netip.ParseAddr(s)
	if err != nil || !ip.Is4() {
		return netip.Addr{}, false
	}
	return ip, true
}

func parseIPv6(s string) (netip.Addr, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return netip.Addr{}, false
	}
	ip, err := netip.ParseAddr(s)
	if err != nil || !ip.Is6() {
		return netip.Addr{}, false
	}
	return ip, true
}

func reverseIPv4(ip netip.Addr) string {
	b := ip.As4()
	return fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa", b[3], b[2], b[1], b[0])
}

// ServeUDP answers DNS queries read from pc until ctx is canceled or pc is
// closed. Each query is handled concurrently.
func ServeUDP(ctx context.Context, pc net.PacketConn, r *Resolver) error {
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = pc.Close()
		case <-done:
		}
	}()
	buf := make([]byte, 4096)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		query := append([]byte(nil), buf[:n]...)
		go func(q []byte, peer net.Addr) {
			if resp := r.Handle(q); resp != nil {
				_, _ = pc.WriteTo(resp, peer)
			}
		}(query, addr)
	}
}

// ListenAndServeUDP binds addr over UDP and serves DNS until ctx ends.
func ListenAndServeUDP(ctx context.Context, addr string, r *Resolver) error {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	defer pc.Close()
	return ServeUDP(ctx, pc, r)
}

// ServeTCP answers length-prefixed DNS queries from ln until ctx is canceled.
func ServeTCP(ctx context.Context, ln net.Listener, r *Resolver) error {
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = ln.Close()
		case <-done:
		}
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		go serveTCPConn(conn, r)
	}
}

func serveTCPConn(conn net.Conn, r *Resolver) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	for {
		var lenBuf [2]byte
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return
		}
		size := int(binary.BigEndian.Uint16(lenBuf[:]))
		if size == 0 {
			return
		}
		query := make([]byte, size)
		if _, err := io.ReadFull(conn, query); err != nil {
			return
		}
		resp := r.Handle(query)
		if resp == nil {
			return
		}
		if len(resp) > 0xffff {
			return
		}
		var out [2]byte
		binary.BigEndian.PutUint16(out[:], uint16(len(resp)))
		if _, err := conn.Write(append(out[:], resp...)); err != nil {
			return
		}
	}
}

// ListenAndServeTCP binds addr over TCP and serves DNS until ctx ends.
func ListenAndServeTCP(ctx context.Context, addr string, r *Resolver) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	defer ln.Close()
	return ServeTCP(ctx, ln, r)
}
