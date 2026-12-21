package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/radryc/fencepost/pkg/api"
	"github.com/radryc/fencepost/pkg/ipc"
)

func ipcSocketFor(flagVal string) string {
	if v := strings.TrimSpace(flagVal); v != "" {
		return v
	}
	return ipc.DefaultSocketPath()
}

// daemonCall returns (response, true) when the IPC endpoint was reachable.
// A structured daemon error (OK=false) still counts as reachable.
func daemonCall(sock string, req api.IPCRequest, timeout time.Duration) (*api.IPCResponse, bool) {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	resp, err := ipc.Call(ctx, "unix", ipcSocketFor(sock), req)
	if err != nil {
		return nil, false
	}
	return resp, true
}

func tryDaemonStatus(sock string) *api.DaemonStatus {
	resp, ok := daemonCall(sock, api.IPCRequest{Command: api.IPCCommandStatus}, time.Second)
	if !ok || resp == nil || !resp.OK || resp.Status == nil {
		return nil
	}
	return resp.Status
}

func printDaemonStatus(st *api.DaemonStatus, asJSON bool) {
	if asJSON {
		raw, _ := json.MarshalIndent(st, "", "  ")
		fmt.Println(string(raw))
		return
	}
	fmt.Printf("Status: %s\n", daemonConnectionPhrase(st))
	fmt.Printf("  Daemon:         fencepostd %s\n", st.Version)
	if !st.Enrolled {
		fmt.Println("Run `fencepost join <invite-link>` or `fencepost up --auth-key-file <path>` to enroll.")
		fmt.Printf("  Data plane:     %s\n", st.DataPlane)
		return
	}
	fmt.Printf("  Control server: %s\n", st.ControlURL)
	fmt.Printf("  Tenant:         %s (network %s)\n", st.TenantID, st.NetworkID)
	fmt.Printf("  Node:           %s (%s)\n", st.Hostname, st.NodeID)
	fmt.Printf("  IPv4:           %s\n", st.IPv4)
	dns := st.MeshDNSIP
	if dns == "" {
		dns = "(unknown)"
	}
	fmt.Printf("  MeshDNS:       %s, domain %s", dns, st.Domain)
	if st.DNSRunning {
		fmt.Printf(" (listening on %s)\n", st.DNSListenAddr)
	} else if st.DNSLastError != "" {
		fmt.Printf(" (disabled: %s)\n", st.DNSLastError)
	} else {
		fmt.Println(" (disabled)")
	}
	fmt.Printf("  Peers:          %d\n", st.Peers)
	for _, p := range st.PeerList {
		path := p.Path
		if path == "" {
			path = "none"
		}
		detail := fmt.Sprintf("    - %-20s %-15s path=%s", p.Hostname, p.IPv4, path)
		if p.RTTMs > 0 {
			detail += fmt.Sprintf(" rtt=%dms", p.RTTMs)
		}
		if p.PathEndpoint != "" {
			detail += " via " + p.PathEndpoint
		}
		if p.ExitNode {
			detail += " [exit-node]"
		}
		if len(p.AdvertiseRoutes) > 0 {
			detail += " routes=" + strings.Join(p.AdvertiseRoutes, ",")
		}
		fmt.Println(detail)
	}
	if len(st.Endpoints) > 0 {
		fmt.Printf("  Endpoints:      %s\n", strings.Join(st.Endpoints, ", "))
	}
	if st.ReflexiveEndpoint != "" {
		fmt.Printf("  Reflexive:      %s (NAT mapping: %s)\n", st.ReflexiveEndpoint, st.NATMapping)
	}
	if st.DataPlaneActive {
		fmt.Printf("  Data plane:     active (tun %s, %d WireGuard peer(s))\n", st.TUNInterface, st.DataPlanePeers)
	} else {
		fmt.Printf("  Data plane:     %s\n", st.DataPlane)
	}
	if len(st.DNSDomains) > 0 {
		fmt.Printf("  Split DNS:      %s via %s\n", strings.Join(st.DNSDomains, ", "), dns)
	}
	if st.DNSConfigError != "" {
		fmt.Printf("  Split DNS warn: %s\n", st.DNSConfigError)
	}
	if len(st.Routes) > 0 {
		fmt.Printf("  Routes:         %s\n", strings.Join(st.Routes, ", "))
	}
	if len(st.ExcludedUplinks) > 0 {
		fmt.Printf("  Split routes:   uplink overlap excluded: %s\n", strings.Join(st.ExcludedUplinks, ", "))
	}
	if st.OSConfigError != "" {
		fmt.Printf("  Route warning:  %s\n", st.OSConfigError)
	}
	if st.LastHeartbeat != nil {
		fmt.Printf("  Last heartbeat: %s\n", formatAge(time.Since(*st.LastHeartbeat)))
	}
	if st.LastSync != nil {
		fmt.Printf("  Last sync:      %s\n", formatAge(time.Since(*st.LastSync)))
	}
	if st.PendingPunches > 0 {
		fmt.Printf("  Pending punch:  %d signal(s)\n", st.PendingPunches)
	}
	if st.ExitNode != "" {
		fmt.Printf("  Exit node:      %s\n", st.ExitNode)
	}
	if st.ExitNodeAdvertised {
		fmt.Println("  Exit advertise: yes")
	}
	if len(st.AdvertiseRoutes) > 0 {
		fmt.Printf("  Advertised nets:%s\n", strings.Join(st.AdvertiseRoutes, ", "))
	}
	if st.ActiveCluster != "" {
		ip := ""
		for _, c := range st.StrataClusters {
			if c.Name == st.ActiveCluster {
				ip = c.IPv4
				break
			}
		}
		if ip != "" {
			fmt.Printf("  Strata cluster: %s (%s)\n", st.ActiveCluster, ip)
		} else {
			fmt.Printf("  Strata cluster: %s\n", st.ActiveCluster)
		}
	}
	if st.FastPolling {
		fmt.Println("  Fast poll:      active (punch rendezvous)")
	}
	if st.LastError != "" {
		fmt.Printf("  Last error:     %s\n", st.LastError)
	}
}

func daemonConnectionPhrase(st *api.DaemonStatus) string {
	if !st.Enrolled {
		return "not enrolled"
	}
	if st.Revoked {
		return "revoked"
	}
	if st.KeyRejected {
		return "key rejected"
	}
	if st.Connected {
		if detail := strings.TrimSpace(st.ReadyDetail); detail != "" {
			return "connecting (" + detail + ")"
		}
		return "connected"
	}
	return "disconnected"
}

func resolvePingTarget(st *api.DaemonStatus, input string) string {
	target := strings.TrimSpace(input)
	if target == "" || st == nil {
		return target
	}
	compact := target
	if idx := strings.IndexByte(compact, '.'); idx > 0 {
		// Allow FQDN-style names such as beta.fp.internal.
		if candidate := compact[:idx]; candidate != "" {
			compact = candidate
		}
	}
	for _, p := range st.PeerList {
		switch {
		case p.ID == target:
			return p.ID
		case strings.EqualFold(p.Hostname, target), strings.EqualFold(p.Hostname, compact):
			return p.ID
		case p.IPv4 == target:
			return p.ID
		}
	}
	return target
}

func cmdPing(args []string) error {
	fs := newFlagSet("ping")
	stateDir := fs.String("state-dir", "", "state directory (unused; resolves control config if needed)")
	ipcSocket := fs.String("ipc-socket", "", "fencepostd IPC socket path")
	asJSON := fs.Bool("json", false, "print daemon status as JSON")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	_ = stateDir
	if len(pos) != 1 {
		return errors.New("usage: fencepost ping <node|ip> [--ipc-socket <path>]")
	}
	sock := ipcSocketFor(*ipcSocket)
	st := tryDaemonStatus(sock)
	if st == nil {
		return errors.New("fencepostd is not running or its IPC socket is unavailable; start fencepostd to use ping")
	}
	if !st.Enrolled {
		return errors.New("not enrolled yet: run `fencepost join <invite-link>` first")
	}
	target := resolvePingTarget(st, pos[0])
	resp, ok := daemonCall(sock, api.IPCRequest{Command: api.IPCCommandPing, Target: target}, 20*time.Second)
	if !ok || resp == nil {
		return errors.New("fencepostd IPC call failed")
	}
	if !resp.OK {
		return errors.New(resp.Error)
	}
	if *asJSON {
		if resp.Status != nil {
			printDaemonStatus(resp.Status, true)
		}
		return nil
	}
	fmt.Println(resp.Message)
	return nil
}
