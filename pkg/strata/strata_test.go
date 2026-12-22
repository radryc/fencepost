package strata

import (
	"encoding/json"
	"testing"

	"github.com/radryc/fencepost/pkg/api"
)

func testNetmap() *api.Netmap {
	policy := json.RawMessage(`{"strataClusters":{"default":"prod-eu","aliases":["guardian.strata.local","*.lb.strata.local"]}}`)
	return &api.Netmap{
		Policy: policy,
		Self:   api.NodeView{ID: "laptop", Hostname: "laptop", IPv4: "100.120.0.10", OS: api.OSUbuntu},
		Peers: []api.NodeView{
			{ID: "conn-a", Hostname: "strata-dev-0", IPv4: "100.120.0.20", OS: api.OSK8s, ClusterName: "strata-dev", Tags: []string{ClusterTag}},
			{ID: "conn-b", Hostname: "prod-eu-0", IPv4: "100.120.0.30", OS: api.OSK8s, ClusterName: "prod-eu", Tags: []string{ClusterTag}},
			{ID: "conn-b2", Hostname: "prod-eu-1", IPv4: "100.120.0.31", OS: api.OSK8s, ClusterName: "prod-eu", Tags: []string{ClusterTag}},
			{ID: "plain", Hostname: "workstation", IPv4: "100.120.0.40", OS: api.OSUbuntu, Tags: []string{"tag:workstation"}},
		},
	}
}

func TestClustersDiscoveryAndSelection(t *testing.T) {
	nm := testNetmap()
	clusters := Clusters(nm)
	if len(clusters) != 2 {
		t.Fatalf("clusters = %+v", clusters)
	}
	if clusters[0].Name != "prod-eu" || clusters[0].IPv4 != "100.120.0.30" || clusters[0].Connectors != 2 {
		t.Fatalf("prod-eu cluster = %+v", clusters[0])
	}
	if clusters[1].Name != "strata-dev" || clusters[1].IPv4 != "100.120.0.20" {
		t.Fatalf("strata-dev cluster = %+v", clusters[1])
	}
	if got := ResolveActive(nm, ""); got != "prod-eu" {
		t.Fatalf("default active = %q, want prod-eu", got)
	}
	if got := ResolveActive(nm, "strata-dev"); got != "strata-dev" {
		t.Fatalf("selected active = %q", got)
	}
	if got := ResolveActive(nm, "missing"); got != "prod-eu" {
		t.Fatalf("unknown selection should fall back to policy default, got %q", got)
	}
}

func TestDNSAliasesAndClusterSuffixes(t *testing.T) {
	nm := testNetmap()
	data := DNS(nm, "strata-dev")
	if data.Active != "strata-dev" {
		t.Fatalf("active = %q", data.Active)
	}
	if data.Exact["guardian.strata.local"] != "100.120.0.20" {
		t.Fatalf("guardian = %+v", data.Exact)
	}
	if data.Suffixes[".lb.strata.local"] != "100.120.0.20" {
		t.Fatalf("lb suffix = %+v", data.Suffixes)
	}
	if data.Suffixes[".strata-dev.strata.internal"] != "100.120.0.20" ||
		data.Suffixes[".prod-eu.strata.internal"] != "100.120.0.30" {
		t.Fatalf("cluster suffixes = %+v", data.Suffixes)
	}
	if data.Exact["strata-dev.strata.internal"] != "100.120.0.20" {
		t.Fatalf("cluster exact = %+v", data.Exact)
	}
	// Unknown selection falls back to policy default.
	data = DNS(nm, "unknown")
	if data.Active != "prod-eu" || data.Exact["guardian.strata.local"] != "100.120.0.30" {
		t.Fatalf("fallback DNS = %+v", data)
	}
	// Default aliases are used when the policy does not customize them.
	nm.Policy = json.RawMessage(`{}`)
	data = DNS(nm, "")
	if data.Exact["authentik.strata.local"] == "" || data.Exact["grafana.strata.local"] == "" {
		t.Fatalf("default aliases missing: %+v", data.Exact)
	}
}
