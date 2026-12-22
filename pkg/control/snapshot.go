package control

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"

	"github.com/radryc/fencepost/pkg/api"
)

func networkETag(net *api.Network) string {
	return fmt.Sprintf("%d:%d:%d", net.NetmapVersion, net.PolicyVersion, net.KeyEpoch)
}

func nodeView(n *api.Node) api.NodeView {
	var tags []string
	if n.Tags != nil {
		tags = append([]string(nil), n.Tags...)
	}
	var endpoints []string
	if n.Endpoints != nil {
		endpoints = append([]string(nil), n.Endpoints...)
	}
	return api.NodeView{
		ID:              n.ID,
		Hostname:        n.Hostname,
		IPv4:            n.IPv4,
		IPv6:            n.IPv6,
		OwnerUID:        n.OwnerUID,
		MachineKey:      n.MachineKey,
		NodeKey:         n.NodeKey,
		DiscoKey:        n.DiscoKey,
		PQPublicKey:     n.PQPublicKey,
		OS:              n.OS,
		ClientVersion:   n.ClientVersion,
		Tags:            tags,
		ClusterName:     n.ClusterName,
		RelayPeer:       n.RelayPeer,
		AdvertiseRoutes: append([]string(nil), n.AdvertiseRoutes...),
		ExitNode:        n.ExitNode,
		Ephemeral:       n.Ephemeral,
		Endpoints:       endpoints,
	}
}

// getOrBuildSnapshot returns the materialized presence-free snapshot for a
// network, rebuilding it when the network version tuple has advanced.
func (s *Server) getOrBuildSnapshot(ctx context.Context, tenantID string, net *api.Network) (*api.Snapshot, error) {
	etag := networkETag(net)
	existing, err := s.store.GetSnapshot(ctx, tenantID, net.ID)
	if err != nil {
		return nil, err
	}
	if existing != nil && existing.ETag == etag {
		return existing, nil
	}
	nodes, err := s.store.ListNodes(ctx, tenantID, net.ID)
	if err != nil {
		return nil, err
	}
	dnsRecords, err := s.store.ListDNSRecords(ctx, tenantID, net.ID)
	if err != nil {
		return nil, err
	}
	views := make([]api.NodeView, 0, len(nodes))
	for _, n := range nodes {
		views = append(views, nodeView(n))
	}
	sort.Slice(views, func(i, j int) bool {
		if views[i].Hostname != views[j].Hostname {
			return views[i].Hostname < views[j].Hostname
		}
		return views[i].ID < views[j].ID
	})
	snap := &api.Snapshot{
		ETag:          etag,
		NetmapVersion: net.NetmapVersion,
		PolicyVersion: net.PolicyVersion,
		KeyEpoch:      net.KeyEpoch,
		Network: api.NetworkInfo{
			ID:               net.ID,
			Name:             net.Name,
			CIDR:             net.CIDR,
			Domain:           net.Domain,
			PublicMeshDomain: net.PublicMeshDomain,
		},
		Nodes:      views,
		DNSRecords: dnsRecords,
		Policy:     append(json.RawMessage(nil), net.PolicyJSON...),
		UpdatedAt:  s.now(),
	}
	if err := s.store.PutSnapshot(ctx, tenantID, net.ID, snap); err != nil {
		return nil, err
	}
	return snap, nil
}
