//go:build linux

package tun

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/godbus/dbus/v5"
)

func TestApplyDNSResolvconfFallbackAndRevert(t *testing.T) {
	oldBus, oldLook, oldRun := systemBusConnect, resolvconfLookPath, commandRunner
	t.Cleanup(func() {
		systemBusConnect, resolvconfLookPath, commandRunner = oldBus, oldLook, oldRun
	})
	systemBusConnect = func() (*dbus.Conn, error) { return nil, errors.New("no system bus") }
	resolvconfLookPath = func(string) (string, error) { return "/fake/resolvconf", nil }
	type call struct {
		name  string
		args  []string
		stdin string
	}
	var calls []call
	commandRunner = func(_ context.Context, name string, args []string, stdin string) ([]byte, error) {
		calls = append(calls, call{name: name, args: append([]string(nil), args...), stdin: stdin})
		return nil, nil
	}

	plan, err := PlanDNS(DNSConfig{
		InterfaceName: "lo",
		DNSAddresses:  []netip.Addr{netip.MustParseAddr("100.120.0.53")},
		NetworkDomain: "fp.internal",
	})
	if err != nil {
		t.Fatal(err)
	}
	handle, err := ApplyDNS(plan)
	if err != nil {
		t.Fatalf("ApplyDNS fallback: %v", err)
	}
	if handle.Backend() != "resolvconf" {
		t.Fatalf("backend = %q, want resolvconf", handle.Backend())
	}
	if len(calls) != 1 || len(calls[0].args) != 2 || calls[0].args[0] != "-a" || calls[0].args[1] != "lo.fencepost" {
		t.Fatalf("resolvconf apply calls = %+v", calls)
	}
	if !strings.Contains(calls[0].stdin, "nameserver 100.120.0.53") || !strings.Contains(calls[0].stdin, "search fp.internal") {
		t.Fatalf("resolvconf stdin = %q", calls[0].stdin)
	}
	if err := handle.Revert(); err != nil {
		t.Fatalf("Revert: %v", err)
	}
	if len(calls) != 2 || calls[1].args[0] != "-d" || calls[1].args[1] != "lo.fencepost" || calls[1].stdin != "" {
		t.Fatalf("resolvconf revert calls = %+v", calls)
	}
}

func TestApplyDNSFailureWithoutBackends(t *testing.T) {
	oldBus, oldLook := systemBusConnect, resolvconfLookPath
	t.Cleanup(func() { systemBusConnect, resolvconfLookPath = oldBus, oldLook })
	systemBusConnect = func() (*dbus.Conn, error) { return nil, errors.New("no system bus") }
	resolvconfLookPath = func(string) (string, error) { return "", errors.New("resolvconf not found") }

	plan, err := PlanDNS(DNSConfig{
		InterfaceName: "lo",
		DNSAddresses:  []netip.Addr{netip.MustParseAddr("100.120.0.53")},
		NetworkDomain: "fp.internal",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyDNS(plan); err == nil || !strings.Contains(err.Error(), "configure split DNS") {
		t.Fatalf("ApplyDNS error = %v", err)
	}
}

func TestApplyDNSMissingInterface(t *testing.T) {
	plan, err := PlanDNS(DNSConfig{
		InterfaceName: "fp-missing-test0",
		DNSAddresses:  []netip.Addr{netip.MustParseAddr("100.120.0.53")},
		NetworkDomain: "fp.internal",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyDNS(plan); err == nil || !strings.Contains(err.Error(), "find interface") {
		t.Fatalf("ApplyDNS missing interface error = %v", err)
	}
}
