//go:build linux && !android

package tun

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/vishvananda/netlink"
)

const (
	resolve1Name  = "org.freedesktop.resolve1"
	resolve1Path  = dbus.ObjectPath("/org/freedesktop/resolve1")
	resolve1Iface = "org.freedesktop.resolve1.Manager"
)

type resolveAddress struct {
	Family  int32
	Address []byte
}

type resolveDomain struct {
	Domain      string
	RoutingOnly bool
}

// DNSHandle represents an applied split-DNS configuration and knows how to
// revert it on disconnect/shutdown.
type DNSHandle struct {
	plan           DNSPlan
	backend        string
	linkIndex      int
	resolvconfPath string
	original       []byte
	originalMode   os.FileMode
}

// Backend reports which resolver integration was used.
func (h *DNSHandle) Backend() string {
	if h == nil {
		return ""
	}
	return h.backend
}

// Revert removes the split-DNS configuration for this handle.
func (h *DNSHandle) Revert() error {
	if h == nil {
		return nil
	}
	switch h.backend {
	case "systemd-resolved":
		conn, err := systemBusConnect()
		if err != nil {
			return fmt.Errorf("resolve1 connect: %w", err)
		}
		defer conn.Close()
		return revertSystemdResolved(conn, h.linkIndex)
	case "resolvconf":
		return runResolvconf(context.Background(), h.resolvconfPath, []string{"-d", h.plan.InterfaceName + ".fencepost"}, "")
	case "resolv.conf":
		if err := writeFileAtomic(h.resolvconfPath, h.original, h.originalMode); err != nil {
			return fmt.Errorf("restore %s: %w", h.resolvconfPath, err)
		}
		_ = os.Remove(h.resolvconfPath + ".fencepost.bak")
		return nil
	}
	return nil
}

// Test seams (overridden in unit tests).
var (
	systemBusConnect   = dbus.SystemBus
	resolvconfLookPath = exec.LookPath
	commandRunner      = defaultRunCommand
	resolvConfPath     = "/etc/resolv.conf"
)

func defaultRunCommand(ctx context.Context, name string, args []string, stdin string) ([]byte, error) {
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, name, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	return cmd.CombinedOutput()
}

// ApplyDNS applies split-DNS configuration for plan. It prefers
// systemd-resolved over D-Bus and falls back to resolvconf(8).
func ApplyDNS(plan DNSPlan) (*DNSHandle, error) {
	link, err := netlink.LinkByName(plan.InterfaceName)
	if err != nil {
		return nil, fmt.Errorf("tun: find interface %s for split DNS: %w", plan.InterfaceName, err)
	}
	if link.Attrs() == nil {
		return nil, fmt.Errorf("tun: interface %s has no attributes", plan.InterfaceName)
	}
	linkIndex := link.Attrs().Index

	var dbusErr error
	if conn, err := systemBusConnect(); err != nil {
		dbusErr = err
	} else {
		if err := applySystemdResolved(conn, linkIndex, plan); err == nil {
			_ = conn.Close()
			return &DNSHandle{plan: plan, backend: "systemd-resolved", linkIndex: linkIndex}, nil
		} else {
			dbusErr = err
			_ = revertSystemdResolved(conn, linkIndex)
			_ = conn.Close()
		}
	}

	var rcErr, directErr error
	if path, err := resolvconfLookPath("resolvconf"); err != nil {
		rcErr = err
	} else if err := runResolvconf(context.Background(), path, []string{"-a", plan.InterfaceName + ".fencepost"}, plan.ResolvConf()); err != nil {
		rcErr = err
	} else {
		return &DNSHandle{plan: plan, backend: "resolvconf", resolvconfPath: path}, nil
	}

	if handle, err := applyDirectResolvConf(plan); err == nil {
		return handle, nil
	} else {
		directErr = err
	}

	return nil, fmt.Errorf("tun: configure split DNS: systemd-resolved unavailable (%v); resolvconf fallback unavailable (%v); direct resolv.conf fallback unavailable (%v)", dbusErr, rcErr, directErr)
}

func applyDirectResolvConf(plan DNSPlan) (*DNSHandle, error) {
	path := resolvConfPath
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("stat %s: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("refusing to replace symlink %s", path)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	original, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	mode := info.Mode().Perm()
	if mode == 0 {
		mode = 0o644
	}
	backupPath := path + ".fencepost.bak"
	if err := writeFileAtomic(backupPath, original, 0o600); err != nil {
		return nil, fmt.Errorf("write backup %s: %w", backupPath, err)
	}
	if err := writeFileAtomic(path, []byte(plan.ResolvConf()), mode); err != nil {
		_ = os.Remove(backupPath)
		return nil, fmt.Errorf("write %s: %w", path, err)
	}
	return &DNSHandle{
		plan:           plan,
		backend:        "resolv.conf",
		resolvconfPath: path,
		original:       append([]byte(nil), original...),
		originalMode:   mode,
	}, nil
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".fencepost-resolv-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

func applySystemdResolved(conn *dbus.Conn, linkIndex int, plan DNSPlan) error {
	addrs := make([]resolveAddress, 0, len(plan.Addresses))
	for _, a := range plan.Addresses {
		if a.Is4() {
			raw := a.As4()
			addrs = append(addrs, resolveAddress{Family: 2, Address: raw[:]})
		} else if a.Is6() {
			raw := a.As16()
			addrs = append(addrs, resolveAddress{Family: 10, Address: raw[:]})
		}
	}
	domains := make([]resolveDomain, 0, len(plan.Domains))
	for _, d := range plan.Domains {
		domains = append(domains, resolveDomain{Domain: d.Domain, RoutingOnly: d.RoutingOnly})
	}
	obj := conn.Object(resolve1Name, resolve1Path)
	if call := obj.Call(resolve1Iface+".SetLinkDNS", 0, int32(linkIndex), addrs); call.Err != nil {
		return fmt.Errorf("SetLinkDNS: %w", call.Err)
	}
	if call := obj.Call(resolve1Iface+".SetLinkDomains", 0, int32(linkIndex), domains); call.Err != nil {
		return fmt.Errorf("SetLinkDomains: %w", call.Err)
	}
	return nil
}

func revertSystemdResolved(conn *dbus.Conn, linkIndex int) error {
	obj := conn.Object(resolve1Name, resolve1Path)
	if call := obj.Call(resolve1Iface+".RevertLink", 0, int32(linkIndex)); call.Err != nil {
		return fmt.Errorf("RevertLink: %w", call.Err)
	}
	return nil
}

func runResolvconf(ctx context.Context, path string, args []string, stdin string) error {
	out, err := commandRunner(ctx, path, args, stdin)
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return fmt.Errorf("resolvconf %v: %w: %s", args, err, msg)
		}
		return fmt.Errorf("resolvconf %v: %w", args, err)
	}
	return nil
}
