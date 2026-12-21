// Package magicdns implements the embedded MagicDNS responder that resolves
// mesh node names and custom overrides from a cached Fencepost netmap.
package magicdns

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/radryc/fencepost/pkg/api"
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
	mu    sync.RWMutex
	names map[string]record // canonical lowercase FQDN (no trailing dot) -> addresses
	rev   map[string]string // in-addr.arpa name -> canonical FQDN
	ttl   uint32
}

// NewResolver returns a resolver with no records loaded.
func NewResolver() *Resolver {
	return &Resolver{
		names: make(map[string]record),
		rev:   make(map[string]string),
		ttl:   DefaultTTL,
	}
}

// SetTTL overrides the answer TTL for future updates.
func (r *Resolver) SetTTL(ttl uint32) {
	r.mu.Lock()
	r.ttl = ttl
	r.mu.Unlock()
}

// Update rebuilds the lookup index from nm. Passing nil clears all records.
func (r *Resolver) Update(nm *api.Netmap) {
	names := make(map[string]record)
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

		// Custom overrides win over node hostnames.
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
	r.rev = rev
	r.mu.Unlock()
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
			rcode = dnsmessage.RCodeNameError
		} else if ptr, err := dnsmessage.NewName(target + "."); err == nil {
			answers = append(answers, dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypePTR, Class: dnsmessage.ClassINET, TTL: ttl},
				Body:   &dnsmessage.PTRResource{PTR: ptr},
			})
		}
	case dnsmessage.TypeA, dnsmessage.TypeAAAA, dnsmessage.TypeALL:
		r.mu.RLock()
		rec, ok := r.names[key]
		ttl := r.ttl
		r.mu.RUnlock()
		if !ok {
			rcode = dnsmessage.RCodeNameError
			break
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
		r.mu.RLock()
		_, ok := r.names[key]
		r.mu.RUnlock()
		if !ok {
			rcode = dnsmessage.RCodeNameError
		}
	}
	return buildResponse(hdr, q, rcode, answers)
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
