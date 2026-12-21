//go:build windows

package tun

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

// DNSHandle represents an applied Windows NRPT split-DNS configuration.
type DNSHandle struct {
	plan DNSPlan
}

// Backend reports which resolver integration was used.
func (h *DNSHandle) Backend() string {
	if h == nil {
		return ""
	}
	return "nrpt"
}

var psRunner = runPowerShell

// Revert removes the Fencepost NRPT rules.
func (h *DNSHandle) Revert() error {
	return psRunner(buildRevertDNSScript())
}

// ApplyDNS configures Windows Name Resolution Policy Table (NRPT) rules for
// the mesh domains, pointing only those suffixes at the embedded MeshDNS
// resolver. Requires Administrator privileges.
func ApplyDNS(plan DNSPlan) (*DNSHandle, error) {
	if len(plan.Addresses) == 0 {
		return nil, fmt.Errorf("tun: at least one DNS server address is required")
	}
	if strings.TrimSpace(plan.InterfaceName) == "" {
		return nil, fmt.Errorf("tun: interface name is required")
	}
	if err := psRunner(buildApplyDNSScript(plan)); err != nil {
		return nil, err
	}
	return &DNSHandle{plan: plan}, nil
}

func nrptNamespace(domain string) string {
	d := strings.TrimPrefix(strings.TrimSpace(domain), ".")
	if d == "" {
		return ""
	}
	return "." + d
}

func buildRevertDNSScript() string {
	return `$ErrorActionPreference='SilentlyContinue'
Get-DnsClientNrptRule | Where-Object { $_.Comment -eq 'Fencepost' } | Remove-DnsClientNrptRule -Force
Clear-DnsClientCache -ErrorAction SilentlyContinue | Out-Null
exit 0`
}

func buildApplyDNSScript(plan DNSPlan) string {
	var servers []string
	for _, a := range plan.Addresses {
		servers = append(servers, "'"+psQuote(a.String())+"'")
	}
	serverList := "@(" + strings.Join(servers, ",") + ")"
	var b strings.Builder
	b.WriteString("$ErrorActionPreference='Stop'\n")
	b.WriteString("Get-DnsClientNrptRule | Where-Object { $_.Comment -eq 'Fencepost' } | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue\n")
	searchDomain := ""
	for _, d := range plan.Domains {
		ns := nrptNamespace(d.Domain)
		if ns == "" {
			continue
		}
		fmt.Fprintf(&b, "Add-DnsClientNrptRule -Namespace '%s' -NameServers %s -Comment 'Fencepost' | Out-Null\n", psQuote(ns), serverList)
		if !d.RoutingOnly && searchDomain == "" {
			searchDomain = strings.TrimPrefix(strings.TrimSpace(d.Domain), ".")
		}
	}
	if searchDomain != "" {
		// Best-effort search suffix on the Wintun adapter; the adapter is
		// removed when the TUN closes, so no global host state is modified.
		fmt.Fprintf(&b, "Set-DnsClient -InterfaceAlias '%s' -ConnectionSpecificSuffix '%s' -ErrorAction SilentlyContinue | Out-Null\n",
			psQuote(plan.InterfaceName), psQuote(searchDomain))
	}
	b.WriteString("Clear-DnsClientCache -ErrorAction SilentlyContinue | Out-Null\n")
	b.WriteString("exit 0\n")
	return b.String()
}

func runPowerShell(script string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("tun: powershell NRPT configuration: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func psQuote(s string) string {
	return strings.ReplaceAll(s, "'", "''")
}
