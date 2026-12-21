//go:build windows

package tun

import (
	"errors"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

func TestApplyNetworkCommandsAndRouteFallback(t *testing.T) {
	oldRunner, oldFind := winCmdRunner, findInterfaceByName
	t.Cleanup(func() {
		winCmdRunner = oldRunner
		findInterfaceByName = oldFind
	})
	findInterfaceByName = func(name string) (*net.Interface, error) {
		return &net.Interface{Index: 42, Name: name}, nil
	}
	var calls []string
	winCmdRunner = func(name string, args ...string) error {
		cmd := name + " " + strings.Join(args, " ")
		calls = append(calls, cmd)
		if strings.Contains(cmd, "add route prefix=100.120.0.0/13") {
			return errors.New("The object already exists")
		}
		return nil
	}

	plan, err := PlanNetwork(NetworkConfig{
		InterfaceName: "fp0",
		IPv4:          netip.MustParseAddr("100.120.0.5"),
		IPv6:          netip.MustParseAddr("fd46:706f:7374::5"),
		MeshDNSIP:    netip.MustParseAddr("100.120.0.53"),
		MeshCIDR:      netip.MustParsePrefix("100.120.0.0/13"),
		MTU:           1280,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := ApplyNetwork(plan); err != nil {
		t.Fatalf("ApplyNetwork: %v", err)
	}
	want := []string{
		"netsh interface ipv4 set subinterface interface=42 mtu=1280 store=active",
		"netsh interface ipv4 set address name=fp0 source=static address=100.120.0.5 mask=255.255.255.255 store=active",
		"netsh interface ipv4 add address name=fp0 address=100.120.0.53 mask=255.255.255.255 skipassource=true store=active",
		"netsh interface ipv6 add address interface=fp0 address=fd46:706f:7374::5/128 store=active",
		"netsh interface set interface name=fp0 admin=enable",
		"netsh interface ipv4 add route prefix=100.120.0.0/13 interface=42 metric=1 store=active",
		"netsh interface ipv4 set route prefix=100.120.0.0/13 interface=42 metric=1 store=active",
	}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("commands mismatch:\ngot:\n  %s\nwant:\n  %s", strings.Join(calls, "\n  "), strings.Join(want, "\n  "))
	}
}

func TestIsVirtualWindowsAdapter(t *testing.T) {
	virtual := []string{"fp0", "Fencepost", "Wintun Userspace Tunnel", "vEthernet (Default Switch)", "vEthernet (FSE HostVnic)", "Loopback Pseudo-Interface 1"}
	for _, name := range virtual {
		if !isVirtualWindowsAdapter(name) {
			t.Errorf("expected %q to be classified as virtual", name)
		}
	}
	physical := []string{"WiFi", "Ethernet 2", "Ethernet"}
	for _, name := range physical {
		if isVirtualWindowsAdapter(name) {
			t.Errorf("expected %q to be classified as physical", name)
		}
	}
}
