package ipam

import (
	"net/netip"
	"testing"
)

func TestAllocatorSkipsReservedAndUsed(t *testing.T) {
	alloc, err := New("100.120.0.0/29", "100.120.0.2")
	if err != nil {
		t.Fatal(err)
	}
	// .0 network, .2 reserved, .7 broadcast.
	used := map[string]bool{"100.120.0.5": true}
	usedFn := func(ip netip.Addr) bool { return used[ip.String()] }

	ip, cursor, err := alloc.Next(0, usedFn)
	if err != nil {
		t.Fatal(err)
	}
	if got := ip.String(); got != "100.120.0.1" {
		t.Fatalf("first allocation = %s, want 100.120.0.1", got)
	}
	used[ip.String()] = true
	ip, cursor, err = alloc.Next(cursor, usedFn)
	if err != nil {
		t.Fatal(err)
	}
	if got := ip.String(); got != "100.120.0.3" {
		t.Fatalf("second allocation = %s, want 100.120.0.3", got)
	}
	used[ip.String()] = true
	ip, cursor, err = alloc.Next(cursor, usedFn)
	if err != nil {
		t.Fatal(err)
	}
	if got := ip.String(); got != "100.120.0.4" {
		t.Fatalf("third allocation = %s, want 100.120.0.4 (skipping used .5)", got)
	}
	used[ip.String()] = true
	ip, cursor, err = alloc.Next(cursor, usedFn)
	if err != nil {
		t.Fatal(err)
	}
	if got := ip.String(); got != "100.120.0.6" {
		t.Fatalf("fourth allocation = %s, want 100.120.0.6", got)
	}
	used[ip.String()] = true
	if _, _, err := alloc.Next(cursor, usedFn); err == nil {
		t.Fatal("expected exhaustion error once all host addresses are used")
	}
}

func TestAllocatorDefaultCIDR(t *testing.T) {
	alloc, err := New("100.120.0.0/13", "100.120.0.53")
	if err != nil {
		t.Fatal(err)
	}
	if alloc.PrefixLen() != 13 {
		t.Fatalf("prefix len = %d, want 13", alloc.PrefixLen())
	}
	seen := make(map[string]bool)
	cursor := uint32(0)
	var last netip.Addr
	for i := 0; i < 52; i++ {
		ip, next, err := alloc.Next(cursor, func(ip netip.Addr) bool { return seen[ip.String()] })
		if err != nil {
			t.Fatalf("allocation %d: %v", i, err)
		}
		seen[ip.String()] = true
		cursor = next
		last = ip
	}
	if last.String() != "100.120.0.52" {
		t.Fatalf("52nd allocation = %s, want 100.120.0.52", last)
	}
	ip, _, err := alloc.Next(cursor, func(ip netip.Addr) bool { return seen[ip.String()] })
	if err != nil {
		t.Fatal(err)
	}
	if ip.String() == "100.120.0.53" {
		t.Fatal("allocator handed out reserved MagicDNS IP")
	}
	if ip.String() != "100.120.0.54" {
		t.Fatalf("after reserved IP got %s, want 100.120.0.54", ip)
	}
}
