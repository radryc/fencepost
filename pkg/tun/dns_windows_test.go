//go:build windows

package tun

import (
	"net/netip"
	"strings"
	"testing"
)

func TestApplyDNSAndRevertScripts(t *testing.T) {
	oldRunner := psRunner
	t.Cleanup(func() { psRunner = oldRunner })
	var scripts []string
	psRunner = func(script string) error {
		scripts = append(scripts, script)
		return nil
	}

	plan, err := PlanDNS(DNSConfig{
		InterfaceName: "fp0",
		DNSAddresses:  []netip.Addr{netip.MustParseAddr("100.120.0.53")},
		NetworkDomain: "fp.internal",
	})
	if err != nil {
		t.Fatal(err)
	}
	h, err := ApplyDNS(plan)
	if err != nil {
		t.Fatalf("ApplyDNS: %v", err)
	}
	if h.Backend() != "nrpt" {
		t.Fatalf("backend = %q, want nrpt", h.Backend())
	}
	if len(scripts) != 1 {
		t.Fatalf("expected 1 apply script, got %d", len(scripts))
	}
	apply := scripts[0]
	for _, want := range []string{
		"Where-Object { $_.Comment -eq 'Fencepost' } | Remove-DnsClientNrptRule -Force",
		"Add-DnsClientNrptRule -Namespace '.fp.internal' -NameServers @('100.120.0.53') -Comment 'Fencepost'",
		"Add-DnsClientNrptRule -Namespace '.strata.local' -NameServers @('100.120.0.53') -Comment 'Fencepost'",
		"Add-DnsClientNrptRule -Namespace '.strata.internal' -NameServers @('100.120.0.53') -Comment 'Fencepost'",
		"Set-DnsClient -InterfaceAlias 'fp0' -ConnectionSpecificSuffix 'fp.internal'",
		"Clear-DnsClientCache",
	} {
		if !strings.Contains(apply, want) {
			t.Errorf("apply script missing %q\nscript:\n%s", want, apply)
		}
	}
	if strings.Contains(apply, "-Namespace 'fp.internal'") || strings.Contains(apply, "-Namespace 'strata.local'") {
		t.Errorf("apply script contains NRPT namespace without leading dot:\n%s", apply)
	}
	if err := h.Revert(); err != nil {
		t.Fatalf("Revert: %v", err)
	}
	if len(scripts) != 2 {
		t.Fatalf("expected 2 scripts after revert, got %d", len(scripts))
	}
	if !strings.Contains(scripts[1], "Where-Object { $_.Comment -eq 'Fencepost' } | Remove-DnsClientNrptRule -Force") {
		t.Errorf("revert script unexpected:\n%s", scripts[1])
	}
	if !strings.Contains(scripts[1], "Clear-DnsClientCache") {
		t.Errorf("revert script missing Clear-DnsClientCache:\n%s", scripts[1])
	}
}
