//go:build linux && !android

package tun

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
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
	oldBus, oldLook, oldPath := systemBusConnect, resolvconfLookPath, resolvConfPath
	t.Cleanup(func() { systemBusConnect, resolvconfLookPath, resolvConfPath = oldBus, oldLook, oldPath })
	systemBusConnect = func() (*dbus.Conn, error) { return nil, errors.New("no system bus") }
	resolvconfLookPath = func(string) (string, error) { return "", errors.New("resolvconf not found") }
	resolvConfPath = filepath.Join(t.TempDir(), "missing", "resolv.conf")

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

func TestApplyDNSDirectResolvConfFallbackAndRevert(t *testing.T) {
	oldBus, oldLook, oldPath := systemBusConnect, resolvconfLookPath, resolvConfPath
	t.Cleanup(func() { systemBusConnect, resolvconfLookPath, resolvConfPath = oldBus, oldLook, oldPath })
	systemBusConnect = func() (*dbus.Conn, error) { return nil, errors.New("no system bus") }
	resolvconfLookPath = func(string) (string, error) { return "", errors.New("resolvconf not found") }
	dir := t.TempDir()
	resolvConfPath = filepath.Join(dir, "resolv.conf")
	original := []byte("# original\nnameserver 9.9.9.9\noptions ndots:1\n")
	if err := os.WriteFile(resolvConfPath, original, 0o644); err != nil {
		t.Fatal(err)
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
		t.Fatalf("ApplyDNS direct fallback: %v", err)
	}
	if handle.Backend() != "resolv.conf" {
		t.Fatalf("backend = %q, want resolv.conf", handle.Backend())
	}
	got, err := os.ReadFile(resolvConfPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != plan.ResolvConf() {
		t.Fatalf("resolv.conf content = %q, want %q", got, plan.ResolvConf())
	}
	info, err := os.Stat(resolvConfPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("resolv.conf mode = %o, want 644", info.Mode().Perm())
	}
	backup, err := os.ReadFile(resolvConfPath + ".fencepost.bak")
	if err != nil {
		t.Fatalf("backup file: %v", err)
	}
	if string(backup) != string(original) {
		t.Fatalf("backup = %q, want original", backup)
	}
	if err := handle.Revert(); err != nil {
		t.Fatalf("Revert: %v", err)
	}
	restored, err := os.ReadFile(resolvConfPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(restored) != string(original) {
		t.Fatalf("restored resolv.conf = %q, want original", restored)
	}
	if _, err := os.Stat(resolvConfPath + ".fencepost.bak"); !os.IsNotExist(err) {
		t.Fatalf("backup file should be removed after revert: %v", err)
	}
}

func TestApplyDNSRefusesSymlinkResolvConf(t *testing.T) {
	oldBus, oldLook, oldPath := systemBusConnect, resolvconfLookPath, resolvConfPath
	t.Cleanup(func() { systemBusConnect, resolvconfLookPath, resolvConfPath = oldBus, oldLook, oldPath })
	systemBusConnect = func() (*dbus.Conn, error) { return nil, errors.New("no system bus") }
	resolvconfLookPath = func(string) (string, error) { return "", errors.New("resolvconf not found") }
	dir := t.TempDir()
	target := filepath.Join(dir, "stub-resolv.conf")
	if err := os.WriteFile(target, []byte("nameserver 127.0.0.53\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	resolvConfPath = filepath.Join(dir, "resolv.conf")
	if err := os.Symlink(target, resolvConfPath); err != nil {
		t.Fatal(err)
	}
	plan, err := PlanDNS(DNSConfig{
		InterfaceName: "lo",
		DNSAddresses:  []netip.Addr{netip.MustParseAddr("100.120.0.53")},
		NetworkDomain: "fp.internal",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyDNS(plan); err == nil || !strings.Contains(err.Error(), "configure split DNS") {
		t.Fatalf("ApplyDNS symlink error = %v", err)
	}
	data, err := os.ReadFile(target)
	if err != nil || string(data) != "nameserver 127.0.0.53\n" {
		t.Fatalf("symlink target modified: %q err=%v", data, err)
	}
	if info, err := os.Lstat(resolvConfPath); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("resolv.conf symlink was replaced: info=%v err=%v", info, err)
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
