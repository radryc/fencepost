// Package strata discovers Strata cluster connector nodes in a Fencepost
// netmap and derives the MeshDNS aliases and per-cluster service suffixes used
// by the client and connector.
package strata

import (
	"encoding/json"
	"net/netip"
	"sort"
	"strings"

	"github.com/radryc/fencepost/pkg/api"
)

// ClusterTag is assigned to fencepost-connector nodes through their pre-auth
// key so Strata cluster gateways are distinguishable from personal devices.
const ClusterTag = "tag:strata-cluster"

// DefaultAliases are the Strata UI and service hostnames that resolve to the
// active default cluster's connector VPN IP.
var DefaultAliases = []string{
	"guardian.strata.local",
	"monofs.strata.local",
	"doctor.strata.local",
	"authentik.strata.local",
	"kestrel.strata.local",
	"agent.strata.local",
	"lb.strata.local",
	"fcb.strata.local",
	"atlas.strata.local",
	"atlas-gateway.strata.local",
	"grafana.strata.local",
	"prometheus.strata.local",
	"fencepost.strata.local",
	"*.lb.strata.local",
}

// Cluster is a discovered Strata cluster connector.
type Cluster struct {
	Name              string `json:"name"`
	IPv4              string `json:"ipv4,omitempty"`
	ConnectorID       string `json:"connectorId,omitempty"`
	ConnectorHostname string `json:"connectorHostname,omitempty"`
	Connectors        int    `json:"connectors,omitempty"`
}

// PolicyConfig is the optional Strata-related extension in the network ACL
// policy JSON.
type PolicyConfig struct {
	Default string   `json:"default,omitempty"`
	Aliases []string `json:"aliases,omitempty"`
}

// ParsePolicy returns the Strata cluster settings embedded in a netmap policy.
func ParsePolicy(nm *api.Netmap) PolicyConfig {
	if nm == nil || len(nm.Policy) == 0 {
		return PolicyConfig{}
	}
	var doc struct {
		StrataClusters PolicyConfig `json:"strataClusters,omitempty"`
	}
	if err := json.Unmarshal(nm.Policy, &doc); err != nil {
		return PolicyConfig{}
	}
	doc.StrataClusters.Default = strings.TrimSpace(doc.StrataClusters.Default)
	aliases := make([]string, 0, len(doc.StrataClusters.Aliases))
	for _, a := range doc.StrataClusters.Aliases {
		a = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(a), "."))
		if a != "" {
			aliases = append(aliases, a)
		}
	}
	doc.StrataClusters.Aliases = aliases
	return doc.StrataClusters
}

// IsConnector reports whether a netmap node is a Strata cluster connector.
func IsConnector(v api.NodeView) bool {
	if strings.TrimSpace(v.ClusterName) != "" {
		if strings.EqualFold(v.OS, api.OSK8s) || hasTag(v.Tags, ClusterTag) {
			return true
		}
	}
	return false
}

func hasTag(tags []string, want string) bool {
	for _, t := range tags {
		if strings.EqualFold(strings.TrimSpace(t), want) {
			return true
		}
	}
	return false
}

// Clusters returns the discovered Strata clusters sorted by name. Multiple
// connector nodes for the same cluster are collapsed to one deterministic
// representative while preserving the connector count.
func Clusters(nm *api.Netmap) []Cluster {
	if nm == nil {
		return nil
	}
	type candidate struct {
		view api.NodeView
		ip   netip.Addr
	}
	byName := make(map[string][]candidate)
	nodes := make([]api.NodeView, 0, len(nm.Peers)+1)
	nodes = append(nodes, nm.Self)
	nodes = append(nodes, nm.Peers...)
	for _, n := range nodes {
		if !IsConnector(n) {
			continue
		}
		name := strings.TrimSpace(n.ClusterName)
		if name == "" {
			continue
		}
		ip, err := netip.ParseAddr(strings.TrimSpace(n.IPv4))
		if err != nil || !ip.Is4() {
			continue
		}
		byName[name] = append(byName[name], candidate{view: n, ip: ip.Unmap()})
	}
	out := make([]Cluster, 0, len(byName))
	for name, list := range byName {
		sort.Slice(list, func(i, j int) bool {
			if list[i].view.Hostname != list[j].view.Hostname {
				return list[i].view.Hostname < list[j].view.Hostname
			}
			return list[i].view.ID < list[j].view.ID
		})
		primary := list[0]
		out = append(out, Cluster{
			Name:              name,
			IPv4:              primary.ip.String(),
			ConnectorID:       primary.view.ID,
			ConnectorHostname: primary.view.Hostname,
			Connectors:        len(list),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// FindCluster looks up a cluster by name (case-insensitive).
func FindCluster(clusters []Cluster, name string) (Cluster, bool) {
	name = strings.TrimSpace(name)
	if name == "" {
		return Cluster{}, false
	}
	for _, c := range clusters {
		if c.Name == name {
			return c, true
		}
	}
	for _, c := range clusters {
		if strings.EqualFold(c.Name, name) {
			return c, true
		}
	}
	return Cluster{}, false
}

// ResolveActive chooses the active Strata cluster. The explicit selected
// value wins when it names a known cluster; otherwise the policy default is
// used, falling back to the sole discovered cluster.
func ResolveActive(nm *api.Netmap, selected string) string {
	clusters := Clusters(nm)
	if c, ok := FindCluster(clusters, selected); ok {
		return c.Name
	}
	p := ParsePolicy(nm)
	if c, ok := FindCluster(clusters, p.Default); ok {
		return c.Name
	}
	if len(clusters) > 0 {
		return clusters[0].Name
	}
	return ""
}

// DNSData is the set of MeshDNS entries derived from Strata connectors.
type DNSData struct {
	Active   string
	Exact    map[string]string // lowercase FQDN -> IPv4
	Suffixes map[string]string // leading-dot suffix -> IPv4
}

// DNS builds the Strata MeshDNS aliases and per-cluster service suffixes for
// the given active cluster selection.
func DNS(nm *api.Netmap, selected string) DNSData {
	data := DNSData{Exact: map[string]string{}, Suffixes: map[string]string{}}
	if nm == nil {
		return data
	}
	clusters := Clusters(nm)
	active := ResolveActive(nm, selected)
	data.Active = active
	if c, ok := FindCluster(clusters, active); ok && c.IPv4 != "" {
		p := ParsePolicy(nm)
		aliases := p.Aliases
		if len(aliases) == 0 {
			aliases = DefaultAliases
		}
		for _, raw := range aliases {
			alias := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
			if alias == "" {
				continue
			}
			if strings.HasPrefix(alias, "*.") && len(alias) > 2 {
				data.Suffixes[alias[1:]] = c.IPv4 // keep leading dot
				continue
			}
			data.Exact[alias] = c.IPv4
		}
	}
	for _, c := range clusters {
		if c.IPv4 == "" || c.Name == "" {
			continue
		}
		base := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(c.Name), "."))
		if base == "" {
			continue
		}
		data.Suffixes["."+base+".strata.internal"] = c.IPv4
		data.Exact[base+".strata.internal"] = c.IPv4
	}
	return data
}
