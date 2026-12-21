// Package store defines the control-plane state interface and its backends.
package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/radryc/fencepost/pkg/api"
)

// RegisterNodeRequest carries everything needed to atomically enroll or
// refresh a node. Credentials are supplied as SHA-256 hex hashes so plaintext
// secrets never reach the store.
type RegisterNodeRequest struct {
	TenantID    string
	NetworkID   string
	Node        *api.Node
	InviteHash  string
	AuthKeyHash string
	Now         time.Time
}

// RegisterNodeResult is the outcome of a registration transaction.
type RegisterNodeResult struct {
	Node    *api.Node
	Tenant  *api.Tenant
	Network *api.Network
	Created bool
}

// HeartbeatResult bundles presence updates with version state for the hot
// path response.
type HeartbeatResult struct {
	Node           *api.Node
	Network        *api.Network
	PendingPunches []api.Punch
	ServerTime     time.Time
}

// Store is the persistence boundary for the control plane. Implementations
// must make RegisterNode and DeleteNode atomic with respect to tenant quota
// enforcement and activeEndpointCount maintenance. Presence updates
// (Heartbeat/AddPunch) must never bump network netmapVersion.
type Store interface {
	// Tenants.
	CreateTenant(ctx context.Context, t *api.Tenant, n *api.Network) error
	GetTenant(ctx context.Context, id string) (*api.Tenant, error)
	ListTenants(ctx context.Context) ([]*api.Tenant, error)
	UpdateTenant(ctx context.Context, id string, fn func(*api.Tenant) error) (*api.Tenant, error)
	DeleteTenant(ctx context.Context, id string) error

	// Tenant members / roles.
	ListMembers(ctx context.Context, tenantID string) ([]api.Member, error)
	GetMember(ctx context.Context, tenantID, uid string) (*api.Member, error)
	PutMember(ctx context.Context, tenantID string, m api.Member) (*api.Member, error)
	DeleteMember(ctx context.Context, tenantID, uid string) error

	// Networks and policy.
	GetNetwork(ctx context.Context, tenantID, networkID string) (*api.Network, error)
	UpdateNetwork(ctx context.Context, tenantID, networkID string, fn func(*api.Network) error) (*api.Network, error)
	PutPolicy(ctx context.Context, tenantID, networkID string, policy json.RawMessage) (*api.Network, error)

	// Custom MagicDNS records.
	ListDNSRecords(ctx context.Context, tenantID, networkID string) ([]api.DNSRecord, error)
	PutDNSRecord(ctx context.Context, tenantID, networkID string, rec api.DNSRecord) (*api.DNSRecord, error)
	DeleteDNSRecord(ctx context.Context, tenantID, networkID, recordID string) error

	// Nodes.
	RegisterNode(ctx context.Context, req RegisterNodeRequest) (*RegisterNodeResult, error)
	GetNode(ctx context.Context, tenantID, nodeID string) (*api.Node, error)
	ListNodes(ctx context.Context, tenantID, networkID string) ([]*api.Node, error)
	DeleteNode(ctx context.Context, tenantID, nodeID string) (*api.Node, *api.Tenant, error)
	UpdateEndpoints(ctx context.Context, tenantID, nodeID string, endpoints []string, now time.Time) (*api.Node, *api.Network, error)

	// Presence and rendezvous signaling.
	Heartbeat(ctx context.Context, tenantID, nodeID, clientVersion string, path *api.PathSummary, now time.Time) (*HeartbeatResult, error)
	AddPunch(ctx context.Context, tenantID, targetNodeID string, p *api.Punch, now time.Time) (*api.Punch, error)

	// Invites.
	CreateInvite(ctx context.Context, tenantID string, inv *api.Invite, tokenHash string) error
	GetInvite(ctx context.Context, tenantID, id string) (*api.Invite, error)
	ListInvites(ctx context.Context, tenantID string) ([]*api.Invite, error)
	RevokeInvite(ctx context.Context, tenantID, id string) error

	// Pre-auth keys.
	CreateAuthKey(ctx context.Context, tenantID string, k *api.AuthKey, keyHash string) error
	ListAuthKeys(ctx context.Context, tenantID string) ([]*api.AuthKey, error)
	RevokeAuthKey(ctx context.Context, tenantID, id string) error

	// Materialized netmap snapshots.
	GetSnapshot(ctx context.Context, tenantID, networkID string) (*api.Snapshot, error)
	PutSnapshot(ctx context.Context, tenantID, networkID string, s *api.Snapshot) error

	// Nonce replay protection. It returns false when the nonce was already
	// consumed and has not yet expired.
	UseNonce(ctx context.Context, nodeID, nonce string, expires time.Time) (bool, error)

	// Device login flow.
	CreateDeviceAuth(ctx context.Context, deviceCodeHash string, rec api.DeviceAuth) error
	GetDeviceAuthByHash(ctx context.Context, deviceCodeHash string) (*api.DeviceAuth, error)
	GetDeviceAuthByUserCode(ctx context.Context, userCode string) (*api.DeviceAuth, error)
	UpdateDeviceAuth(ctx context.Context, deviceCodeHash string, fn func(*api.DeviceAuth) error) (*api.DeviceAuth, error)
}

// Clone helpers keep store boundaries copy-safe.

func cloneTenant(t *api.Tenant) *api.Tenant {
	if t == nil {
		return nil
	}
	c := *t
	return &c
}

func cloneNetwork(n *api.Network) *api.Network {
	if n == nil {
		return nil
	}
	c := *n
	if n.PolicyJSON != nil {
		c.PolicyJSON = append(json.RawMessage(nil), n.PolicyJSON...)
	}
	return &c
}

func cloneStrings(in []string) []string {
	if in == nil {
		return nil
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func cloneNode(n *api.Node) *api.Node {
	if n == nil {
		return nil
	}
	c := *n
	c.Tags = cloneStrings(n.Tags)
	c.Endpoints = cloneStrings(n.Endpoints)
	c.AdvertiseRoutes = cloneStrings(n.AdvertiseRoutes)
	if n.LeaseExpiresAt != nil {
		lease := *n.LeaseExpiresAt
		c.LeaseExpiresAt = &lease
	}
	return &c
}

func cloneNodeView(v api.NodeView) api.NodeView {
	v.Tags = cloneStrings(v.Tags)
	v.Endpoints = cloneStrings(v.Endpoints)
	v.AdvertiseRoutes = cloneStrings(v.AdvertiseRoutes)
	return v
}

func cloneInvite(inv *api.Invite) *api.Invite {
	if inv == nil {
		return nil
	}
	c := *inv
	return &c
}

func cloneAuthKey(k *api.AuthKey) *api.AuthKey {
	if k == nil {
		return nil
	}
	c := *k
	c.Tags = cloneStrings(k.Tags)
	return &c
}

func clonePresence(p *api.Presence) *api.Presence {
	if p == nil {
		return nil
	}
	c := *p
	if p.PathSummary != nil {
		ps := *p.PathSummary
		c.PathSummary = &ps
	}
	if p.PendingPunches != nil {
		c.PendingPunches = make(map[string]api.Punch, len(p.PendingPunches))
		for k, v := range p.PendingPunches {
			c.PendingPunches[k] = clonePunch(v)
		}
	}
	return &c
}

func clonePunch(p api.Punch) api.Punch {
	c := p
	c.Endpoints = cloneStrings(p.Endpoints)
	if p.StartAt != nil {
		t := *p.StartAt
		c.StartAt = &t
	}
	return c
}

func cloneSnapshot(s *api.Snapshot) *api.Snapshot {
	if s == nil {
		return nil
	}
	c := *s
	c.Nodes = make([]api.NodeView, len(s.Nodes))
	for i, n := range s.Nodes {
		c.Nodes[i] = cloneNodeView(n)
	}
	if s.DNSRecords != nil {
		c.DNSRecords = make([]api.DNSRecord, len(s.DNSRecords))
		copy(c.DNSRecords, s.DNSRecords)
	}
	if s.Policy != nil {
		c.Policy = append(json.RawMessage(nil), s.Policy...)
	}
	return &c
}
