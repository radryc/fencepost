package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/radryc/fencepost/pkg/api"
)

type monoInvite struct {
	Meta *api.Invite `json:"meta"`
	Hash string      `json:"hash"`
}

type monoAuthKey struct {
	Meta *api.AuthKey `json:"meta"`
	Hash string       `json:"hash"`
}

type monoSnapshot struct {
	Version    uint64                                         `json:"version"`
	Tenants    map[string]*api.Tenant                         `json:"tenants"`
	Members    map[string]map[string]api.Member               `json:"members"`
	Networks   map[string]map[string]*api.Network             `json:"networks"`
	Nodes      map[string]map[string]*api.Node                `json:"nodes"`
	Presences  map[string]map[string]*api.Presence            `json:"presences"`
	Invites    map[string]map[string]monoInvite               `json:"invites"`
	AuthKeys   map[string]map[string]monoAuthKey              `json:"authKeys"`
	Snapshots  map[string]map[string]*api.Snapshot            `json:"snapshots"`
	DNS        map[string]map[string]map[string]api.DNSRecord `json:"dnsRecords"`
	Nonces     map[string]time.Time                           `json:"nonces"`
	DeviceAuth map[string]api.DeviceAuth                      `json:"deviceAuth"`
}

// MonoFS is a durable single-file store using atomic rename snapshots. It is
// intended for small self-hosted deployments; SQLite is the preferred local
// transactional backend for larger deployments.
type MonoFS struct {
	mu   sync.Mutex
	mem  *Memory
	path string
}

var _ Store = (*MonoFS)(nil)

// NewMonoFS opens or creates a MonoFS database file.
func NewMonoFS(path string) (*MonoFS, error) {
	if path == "" {
		return nil, errors.New("store: monofs path is required")
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("create monofs directory: %w", err)
		}
	}
	s := &MonoFS{mem: NewMemory(), path: path}
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return s, nil
		}
		return nil, fmt.Errorf("read monofs %s: %w", path, err)
	}
	if len(raw) == 0 {
		return s, nil
	}
	var snap monoSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return nil, fmt.Errorf("parse monofs %s: %w", path, err)
	}
	s.loadSnapshot(&snap)
	return s, nil
}

// Close is a no-op for the atomic snapshot backend (all mutations are
// synchronous).
func (s *MonoFS) Close() error { return nil }

func memoryFromSnapshot(snap *monoSnapshot) *Memory {
	m := NewMemory()
	if snap == nil {
		return m
	}
	if snap.Tenants != nil {
		m.tenants = snap.Tenants
	}
	if snap.Members != nil {
		m.members = snap.Members
	}
	if snap.Networks != nil {
		m.networks = snap.Networks
	}
	if snap.Nodes != nil {
		m.nodes = snap.Nodes
	}
	if snap.Presences != nil {
		m.presences = snap.Presences
	}
	if snap.Invites != nil {
		m.invites = make(map[string]map[string]*inviteRecord, len(snap.Invites))
		for tenant, recs := range snap.Invites {
			m.invites[tenant] = make(map[string]*inviteRecord, len(recs))
			for hash, rec := range recs {
				m.invites[tenant][hash] = &inviteRecord{meta: rec.Meta, hash: rec.Hash}
			}
		}
	}
	if snap.AuthKeys != nil {
		m.authKeys = make(map[string]map[string]*authKeyRecord, len(snap.AuthKeys))
		for tenant, recs := range snap.AuthKeys {
			m.authKeys[tenant] = make(map[string]*authKeyRecord, len(recs))
			for hash, rec := range recs {
				m.authKeys[tenant][hash] = &authKeyRecord{meta: rec.Meta, hash: rec.Hash}
			}
		}
	}
	if snap.Snapshots != nil {
		m.snapshots = snap.Snapshots
	}
	if snap.DNS != nil {
		m.dns = snap.DNS
	}
	if snap.Nonces != nil {
		m.nonces = snap.Nonces
	}
	if snap.DeviceAuth != nil {
		m.deviceAuth = make(map[string]api.DeviceAuth, len(snap.DeviceAuth))
		for hash, rec := range snap.DeviceAuth {
			rec.DeviceCodeHash = hash
			m.deviceAuth[hash] = rec
		}
	}
	return m
}

func snapshotFromMemory(m *Memory) *monoSnapshot {
	snap := &monoSnapshot{
		Version:    1,
		Tenants:    m.tenants,
		Members:    m.members,
		Networks:   m.networks,
		Nodes:      m.nodes,
		Presences:  m.presences,
		Snapshots:  m.snapshots,
		DNS:        m.dns,
		Nonces:     m.nonces,
		DeviceAuth: m.deviceAuth,
	}
	if m.invites != nil {
		snap.Invites = make(map[string]map[string]monoInvite, len(m.invites))
		for tenant, recs := range m.invites {
			snap.Invites[tenant] = make(map[string]monoInvite, len(recs))
			for hash, rec := range recs {
				snap.Invites[tenant][hash] = monoInvite{Meta: rec.meta, Hash: rec.hash}
			}
		}
	}
	if m.authKeys != nil {
		snap.AuthKeys = make(map[string]map[string]monoAuthKey, len(m.authKeys))
		for tenant, recs := range m.authKeys {
			snap.AuthKeys[tenant] = make(map[string]monoAuthKey, len(recs))
			for hash, rec := range recs {
				snap.AuthKeys[tenant][hash] = monoAuthKey{Meta: rec.meta, Hash: rec.hash}
			}
		}
	}
	return snap
}

func (s *MonoFS) loadSnapshot(snap *monoSnapshot) {
	s.mem = memoryFromSnapshot(snap)
}

func (s *MonoFS) buildSnapshot() *monoSnapshot {
	return snapshotFromMemory(s.mem)
}

func (s *MonoFS) saveLocked() error {
	raw, err := json.MarshalIndent(s.buildSnapshot(), "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	dir := filepath.Dir(s.path)
	tmp, err := os.CreateTemp(dir, ".monofs-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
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
	return os.Rename(tmpName, s.path)
}

func (s *MonoFS) write(fn func(*Memory) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := fn(s.mem); err != nil {
		return err
	}
	return s.saveLocked()
}

func monoRead[T any](s *MonoFS, fn func(*Memory) (T, error)) (T, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return fn(s.mem)
}

func monoWrite[T any](s *MonoFS, fn func(*Memory) (T, error)) (T, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, err := fn(s.mem)
	if err != nil {
		var zero T
		return zero, err
	}
	if err := s.saveLocked(); err != nil {
		var zero T
		return zero, err
	}
	return v, nil
}

// Store interface delegation.

func (s *MonoFS) CreateTenant(ctx context.Context, t *api.Tenant, n *api.Network) error {
	return s.write(func(m *Memory) error { return m.CreateTenant(ctx, t, n) })
}
func (s *MonoFS) GetTenant(ctx context.Context, id string) (*api.Tenant, error) {
	return monoRead(s, func(m *Memory) (*api.Tenant, error) { return m.GetTenant(ctx, id) })
}
func (s *MonoFS) ListTenants(ctx context.Context) ([]*api.Tenant, error) {
	return monoRead(s, func(m *Memory) ([]*api.Tenant, error) { return m.ListTenants(ctx) })
}
func (s *MonoFS) UpdateTenant(ctx context.Context, id string, fn func(*api.Tenant) error) (*api.Tenant, error) {
	return monoWrite(s, func(m *Memory) (*api.Tenant, error) { return m.UpdateTenant(ctx, id, fn) })
}
func (s *MonoFS) DeleteTenant(ctx context.Context, id string) error {
	return s.write(func(m *Memory) error { return m.DeleteTenant(ctx, id) })
}

func (s *MonoFS) ListMembers(ctx context.Context, tenantID string) ([]api.Member, error) {
	return monoRead(s, func(m *Memory) ([]api.Member, error) { return m.ListMembers(ctx, tenantID) })
}
func (s *MonoFS) GetMember(ctx context.Context, tenantID, uid string) (*api.Member, error) {
	return monoRead(s, func(m *Memory) (*api.Member, error) { return m.GetMember(ctx, tenantID, uid) })
}
func (s *MonoFS) PutMember(ctx context.Context, tenantID string, mem api.Member) (*api.Member, error) {
	return monoWrite(s, func(m *Memory) (*api.Member, error) { return m.PutMember(ctx, tenantID, mem) })
}
func (s *MonoFS) DeleteMember(ctx context.Context, tenantID, uid string) error {
	return s.write(func(m *Memory) error { return m.DeleteMember(ctx, tenantID, uid) })
}

func (s *MonoFS) GetNetwork(ctx context.Context, tenantID, networkID string) (*api.Network, error) {
	return monoRead(s, func(m *Memory) (*api.Network, error) { return m.GetNetwork(ctx, tenantID, networkID) })
}
func (s *MonoFS) UpdateNetwork(ctx context.Context, tenantID, networkID string, fn func(*api.Network) error) (*api.Network, error) {
	return monoWrite(s, func(m *Memory) (*api.Network, error) { return m.UpdateNetwork(ctx, tenantID, networkID, fn) })
}
func (s *MonoFS) PutPolicy(ctx context.Context, tenantID, networkID string, policy json.RawMessage) (*api.Network, error) {
	return monoWrite(s, func(m *Memory) (*api.Network, error) { return m.PutPolicy(ctx, tenantID, networkID, policy) })
}
func (s *MonoFS) ListDNSRecords(ctx context.Context, tenantID, networkID string) ([]api.DNSRecord, error) {
	return monoRead(s, func(m *Memory) ([]api.DNSRecord, error) { return m.ListDNSRecords(ctx, tenantID, networkID) })
}
func (s *MonoFS) PutDNSRecord(ctx context.Context, tenantID, networkID string, rec api.DNSRecord) (*api.DNSRecord, error) {
	return monoWrite(s, func(m *Memory) (*api.DNSRecord, error) { return m.PutDNSRecord(ctx, tenantID, networkID, rec) })
}
func (s *MonoFS) DeleteDNSRecord(ctx context.Context, tenantID, networkID, recordID string) error {
	return s.write(func(m *Memory) error { return m.DeleteDNSRecord(ctx, tenantID, networkID, recordID) })
}

func (s *MonoFS) RegisterNode(ctx context.Context, req RegisterNodeRequest) (*RegisterNodeResult, error) {
	return monoWrite(s, func(m *Memory) (*RegisterNodeResult, error) { return m.RegisterNode(ctx, req) })
}
func (s *MonoFS) GetNode(ctx context.Context, tenantID, nodeID string) (*api.Node, error) {
	return monoRead(s, func(m *Memory) (*api.Node, error) { return m.GetNode(ctx, tenantID, nodeID) })
}
func (s *MonoFS) ListNodes(ctx context.Context, tenantID, networkID string) ([]*api.Node, error) {
	return monoRead(s, func(m *Memory) ([]*api.Node, error) { return m.ListNodes(ctx, tenantID, networkID) })
}
func (s *MonoFS) DeleteNode(ctx context.Context, tenantID, nodeID string) (*api.Node, *api.Tenant, error) {
	type out struct {
		node   *api.Node
		tenant *api.Tenant
	}
	v, err := monoWrite(s, func(m *Memory) (out, error) {
		node, tenant, err := m.DeleteNode(ctx, tenantID, nodeID)
		return out{node: node, tenant: tenant}, err
	})
	return v.node, v.tenant, err
}
func (s *MonoFS) UpdateEndpoints(ctx context.Context, tenantID, nodeID string, endpoints []string, now time.Time) (*api.Node, *api.Network, error) {
	type out struct {
		node *api.Node
		net  *api.Network
	}
	v, err := monoWrite(s, func(m *Memory) (out, error) {
		node, net, err := m.UpdateEndpoints(ctx, tenantID, nodeID, endpoints, now)
		return out{node: node, net: net}, err
	})
	return v.node, v.net, err
}
func (s *MonoFS) Heartbeat(ctx context.Context, tenantID, nodeID, clientVersion string, path *api.PathSummary, now time.Time) (*HeartbeatResult, error) {
	return monoWrite(s, func(m *Memory) (*HeartbeatResult, error) {
		return m.Heartbeat(ctx, tenantID, nodeID, clientVersion, path, now)
	})
}
func (s *MonoFS) AddPunch(ctx context.Context, tenantID, targetNodeID string, p *api.Punch, now time.Time) (*api.Punch, error) {
	return monoWrite(s, func(m *Memory) (*api.Punch, error) { return m.AddPunch(ctx, tenantID, targetNodeID, p, now) })
}

func (s *MonoFS) CreateInvite(ctx context.Context, tenantID string, inv *api.Invite, tokenHash string) error {
	return s.write(func(m *Memory) error { return m.CreateInvite(ctx, tenantID, inv, tokenHash) })
}
func (s *MonoFS) GetInvite(ctx context.Context, tenantID, id string) (*api.Invite, error) {
	return monoRead(s, func(m *Memory) (*api.Invite, error) { return m.GetInvite(ctx, tenantID, id) })
}
func (s *MonoFS) ListInvites(ctx context.Context, tenantID string) ([]*api.Invite, error) {
	return monoRead(s, func(m *Memory) ([]*api.Invite, error) { return m.ListInvites(ctx, tenantID) })
}
func (s *MonoFS) RevokeInvite(ctx context.Context, tenantID, id string) error {
	return s.write(func(m *Memory) error { return m.RevokeInvite(ctx, tenantID, id) })
}
func (s *MonoFS) CreateAuthKey(ctx context.Context, tenantID string, k *api.AuthKey, keyHash string) error {
	return s.write(func(m *Memory) error { return m.CreateAuthKey(ctx, tenantID, k, keyHash) })
}
func (s *MonoFS) ListAuthKeys(ctx context.Context, tenantID string) ([]*api.AuthKey, error) {
	return monoRead(s, func(m *Memory) ([]*api.AuthKey, error) { return m.ListAuthKeys(ctx, tenantID) })
}
func (s *MonoFS) RevokeAuthKey(ctx context.Context, tenantID, id string) error {
	return s.write(func(m *Memory) error { return m.RevokeAuthKey(ctx, tenantID, id) })
}

func (s *MonoFS) GetSnapshot(ctx context.Context, tenantID, networkID string) (*api.Snapshot, error) {
	return monoRead(s, func(m *Memory) (*api.Snapshot, error) { return m.GetSnapshot(ctx, tenantID, networkID) })
}
func (s *MonoFS) PutSnapshot(ctx context.Context, tenantID, networkID string, snap *api.Snapshot) error {
	return s.write(func(m *Memory) error { return m.PutSnapshot(ctx, tenantID, networkID, snap) })
}
func (s *MonoFS) UseNonce(ctx context.Context, nodeID, nonce string, expires time.Time) (bool, error) {
	return monoWrite(s, func(m *Memory) (bool, error) { return m.UseNonce(ctx, nodeID, nonce, expires) })
}

func (s *MonoFS) CreateDeviceAuth(ctx context.Context, hash string, rec api.DeviceAuth) error {
	return s.write(func(m *Memory) error { return m.CreateDeviceAuth(ctx, hash, rec) })
}
func (s *MonoFS) GetDeviceAuthByHash(ctx context.Context, hash string) (*api.DeviceAuth, error) {
	return monoRead(s, func(m *Memory) (*api.DeviceAuth, error) { return m.GetDeviceAuthByHash(ctx, hash) })
}
func (s *MonoFS) GetDeviceAuthByUserCode(ctx context.Context, userCode string) (*api.DeviceAuth, error) {
	return monoRead(s, func(m *Memory) (*api.DeviceAuth, error) { return m.GetDeviceAuthByUserCode(ctx, userCode) })
}
func (s *MonoFS) UpdateDeviceAuth(ctx context.Context, hash string, fn func(*api.DeviceAuth) error) (*api.DeviceAuth, error) {
	return monoWrite(s, func(m *Memory) (*api.DeviceAuth, error) { return m.UpdateDeviceAuth(ctx, hash, fn) })
}
