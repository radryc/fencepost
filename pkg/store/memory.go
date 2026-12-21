package store

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/radryc/fencepost/pkg/api"
	"github.com/radryc/fencepost/pkg/ipam"
)

const (
	defaultLeaseTTLSeconds = 1800
	maxLeaseTTLSeconds     = 86400
	maxPendingPunches      = 8
	reapBatchSize          = 10
)

type inviteRecord struct {
	meta *api.Invite
	hash string
}

type authKeyRecord struct {
	meta *api.AuthKey
	hash string
}

// Memory is an in-process Store implementation. It is concurrency-safe and
// used for tests, local development, and as the reference semantics for
// durable backends.
type Memory struct {
	mu         sync.RWMutex
	tenants    map[string]*api.Tenant
	members    map[string]map[string]api.Member
	networks   map[string]map[string]*api.Network
	nodes      map[string]map[string]*api.Node
	presences  map[string]map[string]*api.Presence
	invites    map[string]map[string]*inviteRecord
	authKeys   map[string]map[string]*authKeyRecord
	snapshots  map[string]map[string]*api.Snapshot
	nonces     map[string]time.Time
	dns        map[string]map[string]map[string]api.DNSRecord
	deviceAuth map[string]api.DeviceAuth
}

// NewMemory returns an empty in-memory store.
func NewMemory() *Memory {
	return &Memory{
		tenants:    make(map[string]*api.Tenant),
		members:    make(map[string]map[string]api.Member),
		networks:   make(map[string]map[string]*api.Network),
		nodes:      make(map[string]map[string]*api.Node),
		presences:  make(map[string]map[string]*api.Presence),
		invites:    make(map[string]map[string]*inviteRecord),
		authKeys:   make(map[string]map[string]*authKeyRecord),
		snapshots:  make(map[string]map[string]*api.Snapshot),
		nonces:     make(map[string]time.Time),
		dns:        make(map[string]map[string]map[string]api.DNSRecord),
		deviceAuth: make(map[string]api.DeviceAuth),
	}
}

var _ Store = (*Memory)(nil)

func (m *Memory) CreateTenant(_ context.Context, t *api.Tenant, n *api.Network) error {
	if t == nil || n == nil {
		return api.ErrBadRequest("invalid_request", "tenant and network are required")
	}
	if t.ID == "" {
		return api.ErrBadRequest("invalid_request", "tenant id is required")
	}
	if n.TenantID == "" {
		n.TenantID = t.ID
	}
	if n.ID == "" {
		return api.ErrBadRequest("invalid_request", "network id is required")
	}
	if _, err := ipam.New(n.CIDR, n.MagicDNSIP); err != nil {
		return api.ErrBadRequest("invalid_cidr", "%s", err.Error())
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.tenants[t.ID]; ok {
		return api.ErrConflict("tenant_exists", "tenant %q already exists", t.ID)
	}
	if m.networks[t.ID] == nil {
		m.networks[t.ID] = make(map[string]*api.Network)
	}
	if _, ok := m.networks[t.ID][n.ID]; ok {
		return api.ErrConflict("network_exists", "network %q already exists", n.ID)
	}
	if t.DefaultNetworkID == "" {
		t.DefaultNetworkID = n.ID
	}
	if t.Status == "" {
		t.Status = api.StatusActive
	}
	m.tenants[t.ID] = cloneTenant(t)
	m.networks[t.ID][n.ID] = cloneNetwork(n)
	return nil
}

func (m *Memory) GetTenant(_ context.Context, id string) (*api.Tenant, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	t, ok := m.tenants[id]
	if !ok {
		return nil, api.ErrNotFound("tenant")
	}
	return cloneTenant(t), nil
}

func (m *Memory) ListTenants(_ context.Context) ([]*api.Tenant, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*api.Tenant, 0, len(m.tenants))
	for _, t := range m.tenants {
		out = append(out, cloneTenant(t))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (m *Memory) UpdateTenant(_ context.Context, id string, fn func(*api.Tenant) error) (*api.Tenant, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.tenants[id]
	if !ok {
		return nil, api.ErrNotFound("tenant")
	}
	c := cloneTenant(t)
	if err := fn(c); err != nil {
		return nil, err
	}
	c.ID = id
	c.UpdatedAt = time.Now().UTC()
	m.tenants[id] = c
	return cloneTenant(c), nil
}

func (m *Memory) DeleteTenant(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.tenants[id]; !ok {
		return api.ErrNotFound("tenant")
	}
	delete(m.tenants, id)
	delete(m.members, id)
	delete(m.networks, id)
	delete(m.nodes, id)
	delete(m.presences, id)
	delete(m.invites, id)
	delete(m.authKeys, id)
	delete(m.snapshots, id)
	delete(m.dns, id)
	return nil
}

func (m *Memory) ListMembers(_ context.Context, tenantID string) ([]api.Member, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, ok := m.tenants[tenantID]; !ok {
		return nil, api.ErrNotFound("tenant")
	}
	out := make([]api.Member, 0, len(m.members[tenantID]))
	for _, mem := range m.members[tenantID] {
		out = append(out, mem)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UID < out[j].UID })
	return out, nil
}

func (m *Memory) GetMember(_ context.Context, tenantID, uid string) (*api.Member, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, ok := m.tenants[tenantID]; !ok {
		return nil, api.ErrNotFound("tenant")
	}
	mem, ok := m.members[tenantID][uid]
	if !ok {
		return nil, api.ErrNotFound("member")
	}
	cp := mem
	return &cp, nil
}

func (m *Memory) PutMember(_ context.Context, tenantID string, mem api.Member) (*api.Member, error) {
	if strings.TrimSpace(mem.UID) == "" {
		return nil, api.ErrBadRequest("invalid_request", "member uid is required")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.tenants[tenantID]; !ok {
		return nil, api.ErrNotFound("tenant")
	}
	if m.members[tenantID] == nil {
		m.members[tenantID] = make(map[string]api.Member)
	}
	mem.TenantID = tenantID
	if existing, ok := m.members[tenantID][mem.UID]; ok && !existing.AddedAt.IsZero() {
		mem.AddedAt = existing.AddedAt
	}
	if mem.AddedAt.IsZero() {
		mem.AddedAt = time.Now().UTC()
	}
	mem.UpdatedAt = time.Now().UTC()
	m.members[tenantID][mem.UID] = mem
	cp := mem
	return &cp, nil
}

func (m *Memory) DeleteMember(_ context.Context, tenantID, uid string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.tenants[tenantID]; !ok {
		return api.ErrNotFound("tenant")
	}
	if _, ok := m.members[tenantID][uid]; !ok {
		return api.ErrNotFound("member")
	}
	delete(m.members[tenantID], uid)
	return nil
}

func (m *Memory) GetNetwork(_ context.Context, tenantID, networkID string) (*api.Network, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, ok := m.tenants[tenantID]; !ok {
		return nil, api.ErrNotFound("tenant")
	}
	n, ok := m.networks[tenantID][networkID]
	if !ok {
		return nil, api.ErrNotFound("network")
	}
	return cloneNetwork(n), nil
}

func (m *Memory) UpdateNetwork(_ context.Context, tenantID, networkID string, fn func(*api.Network) error) (*api.Network, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.tenants[tenantID]; !ok {
		return nil, api.ErrNotFound("tenant")
	}
	n, ok := m.networks[tenantID][networkID]
	if !ok {
		return nil, api.ErrNotFound("network")
	}
	c := cloneNetwork(n)
	if err := fn(c); err != nil {
		return nil, err
	}
	c.ID = networkID
	c.TenantID = tenantID
	c.UpdatedAt = time.Now().UTC()
	m.networks[tenantID][networkID] = c
	return cloneNetwork(c), nil
}

func (m *Memory) PutPolicy(_ context.Context, tenantID, networkID string, policy json.RawMessage) (*api.Network, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.tenants[tenantID]; !ok {
		return nil, api.ErrNotFound("tenant")
	}
	n, ok := m.networks[tenantID][networkID]
	if !ok {
		return nil, api.ErrNotFound("network")
	}
	if policy == nil {
		policy = json.RawMessage(`{}`)
	}
	n.PolicyJSON = append(json.RawMessage(nil), policy...)
	n.PolicyVersion++
	n.UpdatedAt = time.Now().UTC()
	return cloneNetwork(n), nil
}

func (m *Memory) ListDNSRecords(_ context.Context, tenantID, networkID string) ([]api.DNSRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, ok := m.tenants[tenantID]; !ok {
		return nil, api.ErrNotFound("tenant")
	}
	if _, ok := m.networks[tenantID][networkID]; !ok {
		return nil, api.ErrNotFound("network")
	}
	recs := make([]api.DNSRecord, 0)
	for _, rec := range m.dns[tenantID][networkID] {
		recs = append(recs, rec)
	}
	sort.Slice(recs, func(i, j int) bool {
		if recs[i].Name != recs[j].Name {
			return recs[i].Name < recs[j].Name
		}
		return recs[i].ID < recs[j].ID
	})
	return recs, nil
}

func (m *Memory) PutDNSRecord(_ context.Context, tenantID, networkID string, rec api.DNSRecord) (*api.DNSRecord, error) {
	if strings.TrimSpace(rec.ID) == "" || strings.TrimSpace(rec.Name) == "" {
		return nil, api.ErrBadRequest("invalid_request", "dns record id and name are required")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.tenants[tenantID]; !ok {
		return nil, api.ErrNotFound("tenant")
	}
	net, ok := m.networks[tenantID][networkID]
	if !ok {
		return nil, api.ErrNotFound("network")
	}
	if m.dns[tenantID] == nil {
		m.dns[tenantID] = make(map[string]map[string]api.DNSRecord)
	}
	if m.dns[tenantID][networkID] == nil {
		m.dns[tenantID][networkID] = make(map[string]api.DNSRecord)
	}
	m.dns[tenantID][networkID][rec.ID] = rec
	net.NetmapVersion++
	net.UpdatedAt = time.Now().UTC()
	out := rec
	return &out, nil
}

func (m *Memory) DeleteDNSRecord(_ context.Context, tenantID, networkID, recordID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.tenants[tenantID]; !ok {
		return api.ErrNotFound("tenant")
	}
	net, ok := m.networks[tenantID][networkID]
	if !ok {
		return api.ErrNotFound("network")
	}
	if _, ok := m.dns[tenantID][networkID][recordID]; !ok {
		return api.ErrNotFound("dns record")
	}
	delete(m.dns[tenantID][networkID], recordID)
	net.NetmapVersion++
	net.UpdatedAt = time.Now().UTC()
	return nil
}

func (m *Memory) RegisterNode(_ context.Context, req RegisterNodeRequest) (*RegisterNodeResult, error) {
	if req.Node == nil {
		return nil, api.ErrBadRequest("invalid_request", "node is required")
	}
	if req.InviteHash != "" && req.AuthKeyHash != "" {
		return nil, api.ErrBadRequest("invalid_request", "provide either an invite token or an auth key, not both")
	}
	now := req.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()

	m.mu.Lock()
	defer m.mu.Unlock()

	var invTenant string
	var invRec *inviteRecord
	if req.InviteHash != "" {
		invTenant, invRec = m.findInviteLocked(req.InviteHash)
		if invRec == nil {
			return nil, api.ErrForbidden("invalid_invite", "invite token is invalid or unknown")
		}
	}
	var keyTenant string
	var keyRec *authKeyRecord
	if req.AuthKeyHash != "" {
		keyTenant, keyRec = m.findAuthKeyLocked(req.AuthKeyHash)
		if keyRec == nil {
			return nil, api.ErrForbidden("invalid_auth_key", "auth key is invalid or unknown")
		}
	}

	tenantID := req.TenantID
	if tenantID == "" {
		switch {
		case invRec != nil:
			tenantID = invTenant
		case keyRec != nil:
			tenantID = keyTenant
		}
	}
	if tenantID == "" {
		return nil, api.ErrForbidden("enrollment_required", "an invite token or auth key is required to enroll a new node")
	}
	t, ok := m.tenants[tenantID]
	if !ok {
		return nil, api.ErrNotFound("tenant")
	}
	if invRec != nil && invTenant != tenantID {
		return nil, api.ErrForbidden("invalid_invite", "invite token does not belong to this tenant")
	}
	if keyRec != nil && keyTenant != tenantID {
		return nil, api.ErrForbidden("invalid_auth_key", "auth key does not belong to this tenant")
	}
	if req.Node.ID == "" {
		return nil, api.ErrBadRequest("invalid_request", "node id is required")
	}
	if req.Node.MachineKey == "" {
		return nil, api.ErrBadRequest("invalid_request", "machine key is required")
	}

	// Re-registration of an existing node never consumes quota, never
	// double-counts, and requires the same MachineKey to prevent hijacking.
	if existing := m.nodes[tenantID][req.Node.ID]; existing != nil {
		if existing.MachineKey != req.Node.MachineKey {
			return nil, api.ErrConflict("node_key_conflict", "node %q is already registered with a different machine key", existing.ID)
		}
		networkID := existing.NetworkID
		if req.NetworkID != "" && req.NetworkID != networkID {
			return nil, api.ErrConflict("node_network_conflict", "node %q belongs to a different network", existing.ID)
		}
		net, ok := m.networks[tenantID][networkID]
		if !ok {
			return nil, api.ErrNotFound("network")
		}
		upd := cloneNode(existing)
		applyNodeRefresh(upd, req.Node)
		if req.Node.Hostname != "" {
			upd.Hostname = m.uniqueHostnameLocked(tenantID, networkID, req.Node.Hostname, upd.ID)
		}
		upd.LastSeen = now
		upd.UpdatedAt = now
		if upd.Ephemeral || req.Node.Ephemeral {
			applyLease(upd, true, now)
		}
		m.nodes[tenantID][upd.ID] = upd
		net.NetmapVersion++
		net.UpdatedAt = now
		t.UpdatedAt = now
		return &RegisterNodeResult{
			Node:    cloneNode(upd),
			Tenant:  cloneTenant(t),
			Network: cloneNetwork(net),
			Created: false,
		}, nil
	}

	if t.Status != api.StatusActive {
		return nil, api.ErrForbidden("tenant_suspended", "tenant %q is suspended and cannot accept new enrollments", t.ID)
	}

	networkID := req.NetworkID
	if networkID == "" {
		networkID = t.DefaultNetworkID
	}
	net, ok := m.networks[tenantID][networkID]
	if !ok {
		return nil, api.ErrNotFound("network")
	}

	var consumeInvite *inviteRecord
	var consumeKey *authKeyRecord
	switch {
	case invRec != nil:
		if invRec.meta.Revoked {
			return nil, api.ErrForbidden("invalid_invite", "invite token has been revoked")
		}
		if !invRec.meta.ExpiresAt.After(now) {
			return nil, api.ErrForbidden("invalid_invite", "invite token has expired")
		}
		if invRec.meta.MaxUses > 0 && invRec.meta.Uses >= invRec.meta.MaxUses {
			return nil, api.ErrForbidden("invalid_invite", "invite token has no remaining uses")
		}
		if invRec.meta.NetworkID != "" && invRec.meta.NetworkID != networkID {
			return nil, api.ErrForbidden("invalid_invite", "invite token targets a different network")
		}
		consumeInvite = invRec
	case keyRec != nil:
		if keyRec.meta.Revoked {
			return nil, api.ErrForbidden("invalid_auth_key", "auth key has been revoked or already used")
		}
		if !keyRec.meta.ExpiresAt.After(now) {
			return nil, api.ErrForbidden("invalid_auth_key", "auth key has expired")
		}
		if keyRec.meta.NetworkID != "" && keyRec.meta.NetworkID != networkID {
			return nil, api.ErrForbidden("invalid_auth_key", "auth key targets a different network")
		}
		consumeKey = keyRec
	default:
		return nil, api.ErrForbidden("enrollment_required", "an invite token or auth key is required to enroll a new node")
	}

	// Lazily reap expired ephemeral nodes in a bounded batch so dead pods do
	// not permanently lock a tenant out of its endpoint quota. Reaping is
	// persisted even when the quota check below still rejects the enrollment.
	m.reapLocked(tenantID, now)
	used := len(m.nodes[tenantID])
	t.ActiveEndpointCount = used
	if limit := t.MaxEndpoints; limit >= 0 && used >= limit {
		return nil, api.QuotaExceededError(t.ID, used, limit)
	}

	alloc, err := ipam.New(net.CIDR, net.MagicDNSIP)
	if err != nil {
		return nil, api.NewError(http.StatusInternalServerError, "internal_error", "network CIDR is invalid: %v", err)
	}
	usedIPs := make(map[string]bool, used)
	for _, other := range m.nodes[tenantID] {
		if other.NetworkID == networkID {
			usedIPs[other.IPv4] = true
		}
	}
	addr, nextCursor, err := alloc.Next(net.NextIPv4Cursor, func(ip netip.Addr) bool {
		return usedIPs[ip.String()]
	})
	if err != nil {
		return nil, api.NewError(http.StatusServiceUnavailable, "address_pool_exhausted", "network %q has no free addresses: %v", net.ID, err)
	}

	node := cloneNode(req.Node)
	node.ID = req.Node.ID
	node.TenantID = tenantID
	node.NetworkID = networkID
	node.IPv4 = addr.String()
	node.Hostname = m.uniqueHostnameLocked(tenantID, networkID, req.Node.Hostname, node.ID)
	node.Endpoints = cloneStrings(req.Node.Endpoints)
	node.LastSeen = now
	node.CreatedAt = now
	node.UpdatedAt = now
	if consumeKey != nil {
		node.Tags = cloneStrings(consumeKey.meta.Tags)
		if consumeKey.meta.Ephemeral {
			node.Ephemeral = true
		}
		if consumeKey.meta.ClusterName != "" && node.ClusterName == "" {
			node.ClusterName = consumeKey.meta.ClusterName
		}
	}
	applyLease(node, node.Ephemeral, now)

	if consumeInvite != nil {
		consumeInvite.meta.Uses++
	}
	if consumeKey != nil && !consumeKey.meta.Reusable {
		consumeKey.meta.Revoked = true
	}

	if m.nodes[tenantID] == nil {
		m.nodes[tenantID] = make(map[string]*api.Node)
	}
	m.nodes[tenantID][node.ID] = node
	if m.presences[tenantID] == nil {
		m.presences[tenantID] = make(map[string]*api.Presence)
	}
	m.presences[tenantID][node.ID] = &api.Presence{
		NodeID:    node.ID,
		NetworkID: networkID,
		LastSeen:  now,
	}
	net.NextIPv4Cursor = nextCursor
	net.NetmapVersion++
	net.UpdatedAt = now
	t.ActiveEndpointCount = len(m.nodes[tenantID])
	t.UpdatedAt = now

	return &RegisterNodeResult{
		Node:    cloneNode(node),
		Tenant:  cloneTenant(t),
		Network: cloneNetwork(net),
		Created: true,
	}, nil
}

func applyNodeRefresh(dst, src *api.Node) {
	if src.NodeKey != "" {
		dst.NodeKey = src.NodeKey
	}
	if src.DiscoKey != "" {
		dst.DiscoKey = src.DiscoKey
	}
	if src.PQPublicKey != "" {
		dst.PQPublicKey = src.PQPublicKey
	}
	if src.OS != "" {
		dst.OS = src.OS
	}
	if src.ClientVersion != "" {
		dst.ClientVersion = src.ClientVersion
	}
	// Tags are intentionally preserved across re-registration; they can only
	// be changed by re-enrolling with an appropriately tagged auth key.
	if src.ClusterName != "" {
		dst.ClusterName = src.ClusterName
	}
	if len(src.Endpoints) > 0 {
		dst.Endpoints = cloneStrings(src.Endpoints)
	}
	if len(src.AdvertiseRoutes) > 0 {
		dst.AdvertiseRoutes = cloneStrings(src.AdvertiseRoutes)
	}
	dst.RelayPeer = src.RelayPeer
	dst.ExitNode = src.ExitNode
}

func applyLease(node *api.Node, ephemeral bool, now time.Time) {
	node.Ephemeral = ephemeral
	if !ephemeral {
		node.LeaseTTLSeconds = 0
		node.LeaseExpiresAt = nil
		return
	}
	ttl := node.LeaseTTLSeconds
	if ttl <= 0 {
		ttl = defaultLeaseTTLSeconds
	}
	if ttl > maxLeaseTTLSeconds {
		ttl = maxLeaseTTLSeconds
	}
	node.LeaseTTLSeconds = ttl
	lease := now.Add(time.Duration(ttl) * time.Second)
	node.LeaseExpiresAt = &lease
}

func (m *Memory) reapLocked(tenantID string, now time.Time) {
	nodes := m.nodes[tenantID]
	if len(nodes) == 0 {
		return
	}
	reaped := 0
	for _, n := range nodes {
		if reaped >= reapBatchSize {
			break
		}
		if n.Ephemeral && n.LeaseExpiresAt != nil && !n.LeaseExpiresAt.After(now) {
			delete(nodes, n.ID)
			delete(m.presences[tenantID], n.ID)
			if net := m.networks[tenantID][n.NetworkID]; net != nil {
				net.NetmapVersion++
				net.UpdatedAt = now
			}
			reaped++
		}
	}
	if reaped > 0 {
		if t := m.tenants[tenantID]; t != nil {
			t.ActiveEndpointCount = len(nodes)
			t.UpdatedAt = now
		}
	}
}

func (m *Memory) GetNode(_ context.Context, tenantID, nodeID string) (*api.Node, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	n, ok := m.nodes[tenantID][nodeID]
	if !ok {
		return nil, api.ErrNotFound("node")
	}
	return cloneNode(n), nil
}

func (m *Memory) ListNodes(_ context.Context, tenantID, networkID string) ([]*api.Node, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, ok := m.tenants[tenantID]; !ok {
		return nil, api.ErrNotFound("tenant")
	}
	out := make([]*api.Node, 0, len(m.nodes[tenantID]))
	for _, n := range m.nodes[tenantID] {
		if networkID != "" && n.NetworkID != networkID {
			continue
		}
		out = append(out, cloneNode(n))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Hostname != out[j].Hostname {
			return out[i].Hostname < out[j].Hostname
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func (m *Memory) DeleteNode(_ context.Context, tenantID, nodeID string) (*api.Node, *api.Tenant, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.tenants[tenantID]
	if !ok {
		return nil, nil, api.ErrNotFound("tenant")
	}
	n, ok := m.nodes[tenantID][nodeID]
	if !ok {
		return nil, nil, api.ErrNotFound("node")
	}
	delete(m.nodes[tenantID], nodeID)
	delete(m.presences[tenantID], nodeID)
	t.ActiveEndpointCount = len(m.nodes[tenantID])
	t.UpdatedAt = time.Now().UTC()
	if net := m.networks[tenantID][n.NetworkID]; net != nil {
		net.NetmapVersion++
		net.KeyEpoch++
		net.UpdatedAt = t.UpdatedAt
	}
	return cloneNode(n), cloneTenant(t), nil
}

func (m *Memory) UpdateEndpoints(_ context.Context, tenantID, nodeID string, endpoints []string, now time.Time) (*api.Node, *api.Network, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	n, ok := m.nodes[tenantID][nodeID]
	if !ok {
		return nil, nil, api.ErrNotFound("node")
	}
	net, ok := m.networks[tenantID][n.NetworkID]
	if !ok {
		return nil, nil, api.ErrNotFound("network")
	}
	n.Endpoints = cloneStrings(endpoints)
	n.LastSeen = now
	n.UpdatedAt = now
	if p := m.presences[tenantID][nodeID]; p != nil {
		p.LastSeen = now
	}
	net.NetmapVersion++
	net.UpdatedAt = now
	return cloneNode(n), cloneNetwork(net), nil
}

func (m *Memory) Heartbeat(_ context.Context, tenantID, nodeID, clientVersion string, path *api.PathSummary, now time.Time) (*HeartbeatResult, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	n, ok := m.nodes[tenantID][nodeID]
	if !ok {
		return nil, &api.Error{Status: http.StatusNotFound, Code: "node_not_found", Message: "node not found or revoked", Revoked: true}
	}
	net, ok := m.networks[tenantID][n.NetworkID]
	if !ok {
		return nil, api.ErrNotFound("network")
	}
	if m.presences[tenantID] == nil {
		m.presences[tenantID] = make(map[string]*api.Presence)
	}
	p := m.presences[tenantID][nodeID]
	if p == nil {
		p = &api.Presence{NodeID: nodeID, NetworkID: n.NetworkID}
		m.presences[tenantID][nodeID] = p
	}
	p.NetworkID = n.NetworkID
	p.LastSeen = now
	if clientVersion != "" {
		p.ClientVersion = clientVersion
	}
	if path != nil {
		cp := *path
		p.PathSummary = &cp
	}

	// Atomically pop all live pending punch signals. They are cleared from
	// presence so subsequent 2s fast-polls never replay stale rendezvous.
	var delivered []api.Punch
	for from, punch := range p.PendingPunches {
		delete(p.PendingPunches, from)
		if !punch.ExpiresAt.After(now) {
			continue
		}
		delivered = append(delivered, clonePunch(punch))
	}
	sort.Slice(delivered, func(i, j int) bool {
		if !delivered[i].ExpiresAt.Equal(delivered[j].ExpiresAt) {
			return delivered[i].ExpiresAt.Before(delivered[j].ExpiresAt)
		}
		return delivered[i].FromNodeID < delivered[j].FromNodeID
	})

	// Presence updates never bump netmapVersion. Refresh an ephemeral lease
	// only when less than half of it remains.
	n.LastSeen = now
	n.UpdatedAt = now
	if n.Ephemeral && n.LeaseExpiresAt != nil {
		ttl := time.Duration(n.LeaseTTLSeconds) * time.Second
		if ttl <= 0 {
			ttl = defaultLeaseTTLSeconds * time.Second
		}
		if n.LeaseExpiresAt.Sub(now) < ttl/2 {
			lease := now.Add(ttl)
			n.LeaseExpiresAt = &lease
		}
	}

	return &HeartbeatResult{
		Node:           cloneNode(n),
		Network:        cloneNetwork(net),
		PendingPunches: delivered,
		ServerTime:     now,
	}, nil
}

func (m *Memory) AddPunch(_ context.Context, tenantID, targetNodeID string, p *api.Punch, now time.Time) (*api.Punch, error) {
	if p == nil {
		return nil, api.ErrBadRequest("invalid_request", "punch is required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	target, ok := m.nodes[tenantID][targetNodeID]
	if !ok {
		return nil, api.ErrNotFound("target node")
	}
	if m.presences[tenantID] == nil {
		m.presences[tenantID] = make(map[string]*api.Presence)
	}
	pres := m.presences[tenantID][targetNodeID]
	if pres == nil {
		pres = &api.Presence{NodeID: targetNodeID, NetworkID: target.NetworkID, LastSeen: now}
		m.presences[tenantID][targetNodeID] = pres
	}
	if pres.PendingPunches == nil {
		pres.PendingPunches = make(map[string]api.Punch)
	}
	for from, existing := range pres.PendingPunches {
		if !existing.ExpiresAt.After(now) {
			delete(pres.PendingPunches, from)
		}
	}
	stored := clonePunch(*p)
	if existing, ok := pres.PendingPunches[stored.FromNodeID]; ok {
		// Replace the previous signal from the same sender.
		_ = existing
	} else if len(pres.PendingPunches) >= maxPendingPunches {
		var evict string
		var oldest time.Time
		for from, existing := range pres.PendingPunches {
			if evict == "" || existing.ExpiresAt.Before(oldest) {
				evict = from
				oldest = existing.ExpiresAt
			}
		}
		delete(pres.PendingPunches, evict)
	}
	pres.PendingPunches[stored.FromNodeID] = stored
	out := clonePunch(stored)
	return &out, nil
}

func (m *Memory) CreateInvite(_ context.Context, tenantID string, inv *api.Invite, tokenHash string) error {
	if inv == nil || tokenHash == "" {
		return api.ErrBadRequest("invalid_request", "invite and token hash are required")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.tenants[tenantID]
	if !ok {
		return api.ErrNotFound("tenant")
	}
	if m.invites[tenantID] == nil {
		m.invites[tenantID] = make(map[string]*inviteRecord)
	}
	if _, exists := m.invites[tenantID][tokenHash]; exists {
		return api.ErrConflict("invite_exists", "invite already exists")
	}
	c := cloneInvite(inv)
	c.TenantID = tenantID
	if c.ID == "" {
		c.ID = tokenHash
	}
	if c.NetworkID == "" {
		c.NetworkID = t.DefaultNetworkID
	}
	m.invites[tenantID][tokenHash] = &inviteRecord{meta: c, hash: tokenHash}
	return nil
}

func (m *Memory) GetInvite(_ context.Context, tenantID, id string) (*api.Invite, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	rec := m.findInviteByIDLocked(tenantID, id)
	if rec == nil {
		return nil, api.ErrNotFound("invite")
	}
	return cloneInvite(rec.meta), nil
}

func (m *Memory) ListInvites(_ context.Context, tenantID string) ([]*api.Invite, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, ok := m.tenants[tenantID]; !ok {
		return nil, api.ErrNotFound("tenant")
	}
	out := make([]*api.Invite, 0, len(m.invites[tenantID]))
	for _, rec := range m.invites[tenantID] {
		out = append(out, cloneInvite(rec.meta))
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func (m *Memory) RevokeInvite(_ context.Context, tenantID, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec := m.findInviteByIDLocked(tenantID, id)
	if rec == nil {
		return api.ErrNotFound("invite")
	}
	rec.meta.Revoked = true
	return nil
}

func (m *Memory) findInviteByIDLocked(tenantID, id string) *inviteRecord {
	for _, rec := range m.invites[tenantID] {
		if rec.meta.ID == id || rec.hash == id {
			return rec
		}
	}
	return nil
}

func (m *Memory) findInviteLocked(hash string) (string, *inviteRecord) {
	for tenantID, invs := range m.invites {
		if rec := invs[hash]; rec != nil {
			return tenantID, rec
		}
	}
	return "", nil
}

func (m *Memory) CreateAuthKey(_ context.Context, tenantID string, k *api.AuthKey, keyHash string) error {
	if k == nil || keyHash == "" {
		return api.ErrBadRequest("invalid_request", "auth key and hash are required")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.tenants[tenantID]
	if !ok {
		return api.ErrNotFound("tenant")
	}
	if m.authKeys[tenantID] == nil {
		m.authKeys[tenantID] = make(map[string]*authKeyRecord)
	}
	if _, exists := m.authKeys[tenantID][keyHash]; exists {
		return api.ErrConflict("auth_key_exists", "auth key already exists")
	}
	c := cloneAuthKey(k)
	c.TenantID = tenantID
	if c.ID == "" {
		c.ID = keyHash
	}
	if c.NetworkID == "" {
		c.NetworkID = t.DefaultNetworkID
	}
	m.authKeys[tenantID][keyHash] = &authKeyRecord{meta: c, hash: keyHash}
	return nil
}

func (m *Memory) ListAuthKeys(_ context.Context, tenantID string) ([]*api.AuthKey, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, ok := m.tenants[tenantID]; !ok {
		return nil, api.ErrNotFound("tenant")
	}
	out := make([]*api.AuthKey, 0, len(m.authKeys[tenantID]))
	for _, rec := range m.authKeys[tenantID] {
		out = append(out, cloneAuthKey(rec.meta))
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func (m *Memory) RevokeAuthKey(_ context.Context, tenantID, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, rec := range m.authKeys[tenantID] {
		if rec.meta.ID == id || rec.hash == id {
			rec.meta.Revoked = true
			return nil
		}
	}
	return api.ErrNotFound("auth key")
}

func (m *Memory) findAuthKeyLocked(hash string) (string, *authKeyRecord) {
	for tenantID, keys := range m.authKeys {
		if rec := keys[hash]; rec != nil {
			return tenantID, rec
		}
	}
	return "", nil
}

func (m *Memory) GetSnapshot(_ context.Context, tenantID, networkID string) (*api.Snapshot, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	snap := m.snapshots[tenantID][networkID]
	if snap == nil {
		return nil, nil
	}
	return cloneSnapshot(snap), nil
}

func (m *Memory) PutSnapshot(_ context.Context, tenantID, networkID string, s *api.Snapshot) error {
	if s == nil {
		return api.ErrBadRequest("invalid_request", "snapshot is required")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.snapshots[tenantID] == nil {
		m.snapshots[tenantID] = make(map[string]*api.Snapshot)
	}
	m.snapshots[tenantID][networkID] = cloneSnapshot(s)
	return nil
}

func (m *Memory) CreateDeviceAuth(_ context.Context, deviceCodeHash string, rec api.DeviceAuth) error {
	if strings.TrimSpace(deviceCodeHash) == "" {
		return api.ErrBadRequest("invalid_request", "device code hash is required")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.deviceAuth[deviceCodeHash]; exists {
		return api.ErrConflict("device_auth_exists", "device authorization already exists")
	}
	rec.DeviceCodeHash = deviceCodeHash
	m.deviceAuth[deviceCodeHash] = rec
	return nil
}

func (m *Memory) GetDeviceAuthByHash(_ context.Context, deviceCodeHash string) (*api.DeviceAuth, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	rec, ok := m.deviceAuth[deviceCodeHash]
	if !ok {
		return nil, api.ErrNotFound("device authorization")
	}
	cp := rec
	return &cp, nil
}

func (m *Memory) GetDeviceAuthByUserCode(_ context.Context, userCode string) (*api.DeviceAuth, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, rec := range m.deviceAuth {
		if strings.EqualFold(rec.UserCode, userCode) {
			cp := rec
			return &cp, nil
		}
	}
	return nil, api.ErrNotFound("device authorization")
}

func (m *Memory) UpdateDeviceAuth(_ context.Context, deviceCodeHash string, fn func(*api.DeviceAuth) error) (*api.DeviceAuth, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.deviceAuth[deviceCodeHash]
	if !ok {
		return nil, api.ErrNotFound("device authorization")
	}
	cp := rec
	if err := fn(&cp); err != nil {
		return nil, err
	}
	cp.DeviceCodeHash = deviceCodeHash
	m.deviceAuth[deviceCodeHash] = cp
	out := cp
	return &out, nil
}

func (m *Memory) UseNonce(_ context.Context, nodeID, nonce string, expires time.Time) (bool, error) {
	key := nodeID + "\x00" + nonce
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	if exp, ok := m.nonces[key]; ok {
		if exp.After(now) {
			return false, nil
		}
		delete(m.nonces, key)
	}
	if len(m.nonces) > 100000 {
		for k, exp := range m.nonces {
			if !exp.After(now) {
				delete(m.nonces, k)
			}
		}
	}
	m.nonces[key] = expires
	return true, nil
}

func (m *Memory) uniqueHostnameLocked(tenantID, networkID, desired, selfID string) string {
	nodes := make([]*api.Node, 0, len(m.nodes[tenantID]))
	for _, n := range m.nodes[tenantID] {
		nodes = append(nodes, n)
	}
	return uniqueHostnameIn(nodes, networkID, desired, selfID)
}

func uniqueHostnameIn(nodes []*api.Node, networkID, desired, selfID string) string {
	base := sanitizeHostname(desired)
	if base == "" {
		base = "node-" + selfID
		if len(base) > 63 {
			base = base[:63]
		}
	}
	used := make(map[string]bool)
	for _, n := range nodes {
		if n.ID == selfID || n.NetworkID != networkID {
			continue
		}
		used[n.Hostname] = true
	}
	if !used[base] {
		return base
	}
	for i := 2; i < 1000; i++ {
		suffix := fmt.Sprintf("-%d", i)
		candidate := base
		if len(candidate)+len(suffix) > 63 {
			candidate = strings.TrimRight(candidate[:63-len(suffix)], "-")
		}
		candidate += suffix
		if !used[candidate] {
			return candidate
		}
	}
	return base + "-" + selfID
}

func sanitizeHostname(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	prevDash := false
	for _, r := range s {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
			prevDash = false
		case r == '-' || r == '_' || r == '.':
			if !prevDash && b.Len() > 0 {
				b.WriteByte('-')
				prevDash = true
			}
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 63 {
		out = strings.TrimRight(out[:63], "-")
	}
	return out
}
