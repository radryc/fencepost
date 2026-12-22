package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"github.com/radryc/fencepost/pkg/api"
	"github.com/radryc/fencepost/pkg/ipam"
)

const sqliteSchema = `
CREATE TABLE IF NOT EXISTS tenants (
	id TEXT PRIMARY KEY,
	data TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS members (
	tenant_id TEXT NOT NULL,
	uid TEXT NOT NULL,
	data TEXT NOT NULL,
	PRIMARY KEY (tenant_id, uid)
);
CREATE TABLE IF NOT EXISTS networks (
	tenant_id TEXT NOT NULL,
	id TEXT NOT NULL,
	data TEXT NOT NULL,
	PRIMARY KEY (tenant_id, id)
);
CREATE TABLE IF NOT EXISTS nodes (
	tenant_id TEXT NOT NULL,
	id TEXT NOT NULL,
	network_id TEXT NOT NULL,
	data TEXT NOT NULL,
	PRIMARY KEY (tenant_id, id)
);
CREATE INDEX IF NOT EXISTS idx_nodes_tenant_network ON nodes (tenant_id, network_id);
CREATE TABLE IF NOT EXISTS presences (
	tenant_id TEXT NOT NULL,
	node_id TEXT NOT NULL,
	data TEXT NOT NULL,
	PRIMARY KEY (tenant_id, node_id)
);
CREATE TABLE IF NOT EXISTS invites (
	tenant_id TEXT NOT NULL,
	token_hash TEXT NOT NULL,
	id TEXT NOT NULL,
	data TEXT NOT NULL,
	PRIMARY KEY (tenant_id, token_hash)
);
CREATE INDEX IF NOT EXISTS idx_invites_tenant_id ON invites (tenant_id, id);
CREATE TABLE IF NOT EXISTS auth_keys (
	tenant_id TEXT NOT NULL,
	key_hash TEXT NOT NULL,
	id TEXT NOT NULL,
	data TEXT NOT NULL,
	PRIMARY KEY (tenant_id, key_hash)
);
CREATE INDEX IF NOT EXISTS idx_auth_keys_tenant_id ON auth_keys (tenant_id, id);
CREATE TABLE IF NOT EXISTS snapshots (
	tenant_id TEXT NOT NULL,
	network_id TEXT NOT NULL,
	data TEXT NOT NULL,
	PRIMARY KEY (tenant_id, network_id)
);
CREATE TABLE IF NOT EXISTS dns_records (
	tenant_id TEXT NOT NULL,
	network_id TEXT NOT NULL,
	id TEXT NOT NULL,
	data TEXT NOT NULL,
	PRIMARY KEY (tenant_id, network_id, id)
);
CREATE TABLE IF NOT EXISTS nonces (
	node_id TEXT NOT NULL,
	nonce TEXT NOT NULL,
	expires_unix_nano INTEGER NOT NULL,
	PRIMARY KEY (node_id, nonce)
);
CREATE INDEX IF NOT EXISTS idx_nonces_expiry ON nonces (expires_unix_nano);
CREATE TABLE IF NOT EXISTS device_auth (
	device_code_hash TEXT PRIMARY KEY,
	user_code TEXT NOT NULL,
	data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_device_auth_user_code ON device_auth (user_code);
`

// SQLite is a durable Store backed by a single SQLite database using pure-Go
// modernc.org/sqlite. Every mutating operation runs in an immediate
// transaction so quota enforcement, IPAM allocation, and key consumption are
// atomic across concurrent handlers and processes sharing the database file.
type SQLite struct {
	db *sql.DB
}

var _ Store = (*SQLite)(nil)

// OpenSQLite opens (creating if needed) the database at path. Use ":memory:"
// for an ephemeral database.
func OpenSQLite(path string) (*SQLite, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		path = ":memory:"
	}
	if path != ":memory:" {
		if dir := filepath.Dir(path); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return nil, fmt.Errorf("create sqlite directory: %w", err)
			}
		}
	}
	db, err := sql.Open("sqlite", sqliteDSN(path))
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	// A single connection serializes access in-process; SQLite's own write
	// transaction lock plus busy_timeout handles cross-process contention.
	db.SetMaxOpenConns(1)
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, fmt.Errorf("ping sqlite: %w", err)
	}
	if _, err := db.Exec(sqliteSchema); err != nil {
		db.Close()
		return nil, fmt.Errorf("initialize sqlite schema: %w", err)
	}
	return &SQLite{db: db}, nil
}

func sqliteDSN(path string) string {
	if path == ":memory:" {
		return "file::memory:?_pragma=busy_timeout(5000)&_txlock=immediate"
	}
	return "file:" + path + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(1)&_txlock=immediate"
}

// Close closes the underlying database handle.
func (s *SQLite) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *SQLite) withTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

func marshalRow(v any) (string, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func unmarshalRow(raw string, dst any) error {
	if err := json.Unmarshal([]byte(raw), dst); err != nil {
		return fmt.Errorf("decode store row: %w", err)
	}
	return nil
}

func loadTenantTx(tx *sql.Tx, id string) (*api.Tenant, error) {
	var raw string
	err := tx.QueryRow(`SELECT data FROM tenants WHERE id = ?`, id).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var t api.Tenant
	if err := unmarshalRow(raw, &t); err != nil {
		return nil, err
	}
	return &t, nil
}

func putTenantTx(tx *sql.Tx, t *api.Tenant) error {
	raw, err := marshalRow(t)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`INSERT INTO tenants (id, data) VALUES (?, ?)
		ON CONFLICT(id) DO UPDATE SET data = excluded.data`, t.ID, raw)
	return err
}

func loadNetworkTx(tx *sql.Tx, tenantID, networkID string) (*api.Network, error) {
	var raw string
	err := tx.QueryRow(`SELECT data FROM networks WHERE tenant_id = ? AND id = ?`, tenantID, networkID).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var n api.Network
	if err := unmarshalRow(raw, &n); err != nil {
		return nil, err
	}
	if n.MeshDNSIP == "" {
		n.MeshDNSIP = api.DefaultMeshDNSIP
	}
	return &n, nil
}

func putNetworkTx(tx *sql.Tx, n *api.Network) error {
	raw, err := marshalRow(n)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`INSERT INTO networks (tenant_id, id, data) VALUES (?, ?, ?)
		ON CONFLICT(tenant_id, id) DO UPDATE SET data = excluded.data`, n.TenantID, n.ID, raw)
	return err
}

func loadNodeTx(tx *sql.Tx, tenantID, nodeID string) (*api.Node, error) {
	var raw string
	err := tx.QueryRow(`SELECT data FROM nodes WHERE tenant_id = ? AND id = ?`, tenantID, nodeID).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var n api.Node
	if err := unmarshalRow(raw, &n); err != nil {
		return nil, err
	}
	return &n, nil
}

func putNodeTx(tx *sql.Tx, tenantID string, n *api.Node) error {
	raw, err := marshalRow(n)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`INSERT INTO nodes (tenant_id, id, network_id, data) VALUES (?, ?, ?, ?)
		ON CONFLICT(tenant_id, id) DO UPDATE SET network_id = excluded.network_id, data = excluded.data`,
		tenantID, n.ID, n.NetworkID, raw)
	return err
}

func deleteNodeAndPresenceTx(tx *sql.Tx, tenantID, nodeID string) error {
	if _, err := tx.Exec(`DELETE FROM nodes WHERE tenant_id = ? AND id = ?`, tenantID, nodeID); err != nil {
		return err
	}
	_, err := tx.Exec(`DELETE FROM presences WHERE tenant_id = ? AND node_id = ?`, tenantID, nodeID)
	return err
}

func listNodesTx(tx *sql.Tx, tenantID string) ([]*api.Node, error) {
	rows, err := tx.Query(`SELECT data FROM nodes WHERE tenant_id = ? ORDER BY id`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*api.Node
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var n api.Node
		if err := unmarshalRow(raw, &n); err != nil {
			return nil, err
		}
		out = append(out, &n)
	}
	return out, rows.Err()
}

func countNodesTx(tx *sql.Tx, tenantID string) (int, error) {
	var count int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM nodes WHERE tenant_id = ?`, tenantID).Scan(&count); err != nil {
		return 0, err
	}
	return count, nil
}

func loadPresenceTx(tx *sql.Tx, tenantID, nodeID string) (*api.Presence, error) {
	var raw string
	err := tx.QueryRow(`SELECT data FROM presences WHERE tenant_id = ? AND node_id = ?`, tenantID, nodeID).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var p api.Presence
	if err := unmarshalRow(raw, &p); err != nil {
		return nil, err
	}
	return &p, nil
}

func putPresenceTx(tx *sql.Tx, tenantID string, p *api.Presence) error {
	raw, err := marshalRow(p)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`INSERT INTO presences (tenant_id, node_id, data) VALUES (?, ?, ?)
		ON CONFLICT(tenant_id, node_id) DO UPDATE SET data = excluded.data`, tenantID, p.NodeID, raw)
	return err
}

func deletePresenceTx(tx *sql.Tx, tenantID, nodeID string) error {
	_, err := tx.Exec(`DELETE FROM presences WHERE tenant_id = ? AND node_id = ?`, tenantID, nodeID)
	return err
}

type sqliteInviteRecord struct {
	tenantID  string
	tokenHash string
	meta      *api.Invite
}

func loadInviteByHashTx(tx *sql.Tx, hash string) (*sqliteInviteRecord, error) {
	var tenantID, tokenHash, raw string
	err := tx.QueryRow(`SELECT tenant_id, token_hash, data FROM invites WHERE token_hash = ? ORDER BY tenant_id LIMIT 1`, hash).
		Scan(&tenantID, &tokenHash, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var inv api.Invite
	if err := unmarshalRow(raw, &inv); err != nil {
		return nil, err
	}
	return &sqliteInviteRecord{tenantID: tenantID, tokenHash: tokenHash, meta: &inv}, nil
}

func loadInviteByIDTx(tx *sql.Tx, tenantID, id string) (*sqliteInviteRecord, error) {
	var tokHash, raw string
	err := tx.QueryRow(`SELECT token_hash, data FROM invites WHERE tenant_id = ? AND (token_hash = ? OR id = ?) LIMIT 1`, tenantID, id, id).
		Scan(&tokHash, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var inv api.Invite
	if err := unmarshalRow(raw, &inv); err != nil {
		return nil, err
	}
	return &sqliteInviteRecord{tenantID: tenantID, tokenHash: tokHash, meta: &inv}, nil
}

func putInviteTx(tx *sql.Tx, rec *sqliteInviteRecord) error {
	raw, err := marshalRow(rec.meta)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`INSERT INTO invites (tenant_id, token_hash, id, data) VALUES (?, ?, ?, ?)
		ON CONFLICT(tenant_id, token_hash) DO UPDATE SET id = excluded.id, data = excluded.data`,
		rec.tenantID, rec.tokenHash, rec.meta.ID, raw)
	return err
}

type sqliteAuthKeyRecord struct {
	tenantID string
	keyHash  string
	meta     *api.AuthKey
}

func loadAuthKeyByHashTx(tx *sql.Tx, hash string) (*sqliteAuthKeyRecord, error) {
	var tenantID, keyHash, raw string
	err := tx.QueryRow(`SELECT tenant_id, key_hash, data FROM auth_keys WHERE key_hash = ? ORDER BY tenant_id LIMIT 1`, hash).
		Scan(&tenantID, &keyHash, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var k api.AuthKey
	if err := unmarshalRow(raw, &k); err != nil {
		return nil, err
	}
	return &sqliteAuthKeyRecord{tenantID: tenantID, keyHash: keyHash, meta: &k}, nil
}

func loadAuthKeyByIDTx(tx *sql.Tx, tenantID, id string) (*sqliteAuthKeyRecord, error) {
	var keyHash, raw string
	err := tx.QueryRow(`SELECT key_hash, data FROM auth_keys WHERE tenant_id = ? AND (key_hash = ? OR id = ?) LIMIT 1`, tenantID, id, id).
		Scan(&keyHash, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var k api.AuthKey
	if err := unmarshalRow(raw, &k); err != nil {
		return nil, err
	}
	return &sqliteAuthKeyRecord{tenantID: tenantID, keyHash: keyHash, meta: &k}, nil
}

func putAuthKeyTx(tx *sql.Tx, rec *sqliteAuthKeyRecord) error {
	raw, err := marshalRow(rec.meta)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`INSERT INTO auth_keys (tenant_id, key_hash, id, data) VALUES (?, ?, ?, ?)
		ON CONFLICT(tenant_id, key_hash) DO UPDATE SET id = excluded.id, data = excluded.data`,
		rec.tenantID, rec.keyHash, rec.meta.ID, raw)
	return err
}

// CreateTenant persists a tenant and its default network atomically.
func (s *SQLite) CreateTenant(ctx context.Context, t *api.Tenant, n *api.Network) error {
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
	if _, err := ipam.New(n.CIDR, n.MeshDNSIP); err != nil {
		return api.ErrBadRequest("invalid_cidr", "%s", err.Error())
	}
	return s.withTx(ctx, func(tx *sql.Tx) error {
		existing, err := loadTenantTx(tx, t.ID)
		if err != nil {
			return err
		}
		if existing != nil {
			return api.ErrConflict("tenant_exists", "tenant %q already exists", t.ID)
		}
		existingNet, err := loadNetworkTx(tx, t.ID, n.ID)
		if err != nil {
			return err
		}
		if existingNet != nil {
			return api.ErrConflict("network_exists", "network %q already exists", n.ID)
		}
		if t.DefaultNetworkID == "" {
			t.DefaultNetworkID = n.ID
		}
		if t.Status == "" {
			t.Status = api.StatusActive
		}
		if err := putTenantTx(tx, cloneTenant(t)); err != nil {
			return err
		}
		return putNetworkTx(tx, cloneNetwork(n))
	})
}

// GetTenant loads a tenant by ID.
func (s *SQLite) GetTenant(ctx context.Context, id string) (*api.Tenant, error) {
	var out *api.Tenant
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		t, err := loadTenantTx(tx, id)
		if err != nil {
			return err
		}
		if t == nil {
			return api.ErrNotFound("tenant")
		}
		out = cloneTenant(t)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ListTenants returns all tenants ordered by ID.
func (s *SQLite) ListTenants(ctx context.Context) ([]*api.Tenant, error) {
	out := []*api.Tenant{}
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.Query(`SELECT data FROM tenants ORDER BY id`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var raw string
			if err := rows.Scan(&raw); err != nil {
				return err
			}
			var t api.Tenant
			if err := unmarshalRow(raw, &t); err != nil {
				return err
			}
			out = append(out, &t)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// UpdateTenant applies fn to a copy of the tenant and persists it.
func (s *SQLite) UpdateTenant(ctx context.Context, id string, fn func(*api.Tenant) error) (*api.Tenant, error) {
	var out *api.Tenant
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		t, err := loadTenantTx(tx, id)
		if err != nil {
			return err
		}
		if t == nil {
			return api.ErrNotFound("tenant")
		}
		c := cloneTenant(t)
		if err := fn(c); err != nil {
			return err
		}
		c.ID = id
		c.UpdatedAt = time.Now().UTC()
		if err := putTenantTx(tx, c); err != nil {
			return err
		}
		out = cloneTenant(c)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// DeleteTenant removes a tenant and all associated records.
func (s *SQLite) DeleteTenant(ctx context.Context, id string) error {
	return s.withTx(ctx, func(tx *sql.Tx) error {
		t, err := loadTenantTx(tx, id)
		if err != nil {
			return err
		}
		if t == nil {
			return api.ErrNotFound("tenant")
		}
		for _, table := range []string{"networks", "nodes", "presences", "invites", "auth_keys", "snapshots", "dns_records", "members"} {
			if _, err := tx.Exec(`DELETE FROM `+table+` WHERE tenant_id = ?`, id); err != nil {
				return err
			}
		}
		_, err = tx.Exec(`DELETE FROM tenants WHERE id = ?`, id)
		return err
	})
}

// ListMembers lists tenant members ordered by UID.
func (s *SQLite) ListMembers(ctx context.Context, tenantID string) ([]api.Member, error) {
	out := []api.Member{}
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		t, err := loadTenantTx(tx, tenantID)
		if err != nil {
			return err
		}
		if t == nil {
			return api.ErrNotFound("tenant")
		}
		rows, err := tx.Query(`SELECT data FROM members WHERE tenant_id = ?`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var raw string
			if err := rows.Scan(&raw); err != nil {
				return err
			}
			var mem api.Member
			if err := unmarshalRow(raw, &mem); err != nil {
				return err
			}
			out = append(out, mem)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		sort.Slice(out, func(i, j int) bool { return out[i].UID < out[j].UID })
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// GetMember loads one tenant membership.
func (s *SQLite) GetMember(ctx context.Context, tenantID, uid string) (*api.Member, error) {
	var out *api.Member
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		t, err := loadTenantTx(tx, tenantID)
		if err != nil {
			return err
		}
		if t == nil {
			return api.ErrNotFound("tenant")
		}
		var raw string
		err = tx.QueryRow(`SELECT data FROM members WHERE tenant_id = ? AND uid = ?`, tenantID, uid).Scan(&raw)
		if errors.Is(err, sql.ErrNoRows) {
			return api.ErrNotFound("member")
		}
		if err != nil {
			return err
		}
		var mem api.Member
		if err := unmarshalRow(raw, &mem); err != nil {
			return err
		}
		out = &mem
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// PutMember upserts a tenant membership.
func (s *SQLite) PutMember(ctx context.Context, tenantID string, mem api.Member) (*api.Member, error) {
	if strings.TrimSpace(mem.UID) == "" {
		return nil, api.ErrBadRequest("invalid_request", "member uid is required")
	}
	var out *api.Member
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		t, err := loadTenantTx(tx, tenantID)
		if err != nil {
			return err
		}
		if t == nil {
			return api.ErrNotFound("tenant")
		}
		existingRaw := ""
		err = tx.QueryRow(`SELECT data FROM members WHERE tenant_id = ? AND uid = ?`, tenantID, mem.UID).Scan(&existingRaw)
		now := time.Now().UTC()
		if err == nil {
			var existing api.Member
			if uerr := unmarshalRow(existingRaw, &existing); uerr == nil && !existing.AddedAt.IsZero() {
				mem.AddedAt = existing.AddedAt
			}
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		mem.TenantID = tenantID
		if mem.AddedAt.IsZero() {
			mem.AddedAt = now
		}
		mem.UpdatedAt = now
		raw, err := marshalRow(mem)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO members (tenant_id, uid, data) VALUES (?, ?, ?)
			ON CONFLICT(tenant_id, uid) DO UPDATE SET data = excluded.data`, tenantID, mem.UID, raw); err != nil {
			return err
		}
		cp := mem
		out = &cp
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// DeleteMember removes a tenant membership.
func (s *SQLite) DeleteMember(ctx context.Context, tenantID, uid string) error {
	return s.withTx(ctx, func(tx *sql.Tx) error {
		t, err := loadTenantTx(tx, tenantID)
		if err != nil {
			return err
		}
		if t == nil {
			return api.ErrNotFound("tenant")
		}
		res, err := tx.Exec(`DELETE FROM members WHERE tenant_id = ? AND uid = ?`, tenantID, uid)
		if err != nil {
			return err
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if affected == 0 {
			return api.ErrNotFound("member")
		}
		return nil
	})
}

// GetNetwork loads a network belonging to a tenant.
func (s *SQLite) GetNetwork(ctx context.Context, tenantID, networkID string) (*api.Network, error) {
	var out *api.Network
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		t, err := loadTenantTx(tx, tenantID)
		if err != nil {
			return err
		}
		if t == nil {
			return api.ErrNotFound("tenant")
		}
		n, err := loadNetworkTx(tx, tenantID, networkID)
		if err != nil {
			return err
		}
		if n == nil {
			return api.ErrNotFound("network")
		}
		out = cloneNetwork(n)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// UpdateNetwork applies fn to a copy of the network and persists it.
func (s *SQLite) UpdateNetwork(ctx context.Context, tenantID, networkID string, fn func(*api.Network) error) (*api.Network, error) {
	var out *api.Network
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		t, err := loadTenantTx(tx, tenantID)
		if err != nil {
			return err
		}
		if t == nil {
			return api.ErrNotFound("tenant")
		}
		n, err := loadNetworkTx(tx, tenantID, networkID)
		if err != nil {
			return err
		}
		if n == nil {
			return api.ErrNotFound("network")
		}
		c := cloneNetwork(n)
		if err := fn(c); err != nil {
			return err
		}
		c.ID = networkID
		c.TenantID = tenantID
		c.UpdatedAt = time.Now().UTC()
		if err := putNetworkTx(tx, c); err != nil {
			return err
		}
		out = cloneNetwork(c)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// PutPolicy replaces the network policy and bumps policyVersion.
func (s *SQLite) PutPolicy(ctx context.Context, tenantID, networkID string, policy json.RawMessage) (*api.Network, error) {
	if policy == nil {
		policy = json.RawMessage(`{}`)
	}
	var out *api.Network
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		t, err := loadTenantTx(tx, tenantID)
		if err != nil {
			return err
		}
		if t == nil {
			return api.ErrNotFound("tenant")
		}
		n, err := loadNetworkTx(tx, tenantID, networkID)
		if err != nil {
			return err
		}
		if n == nil {
			return api.ErrNotFound("network")
		}
		n.PolicyJSON = append(json.RawMessage(nil), policy...)
		n.PolicyVersion++
		n.UpdatedAt = time.Now().UTC()
		if err := putNetworkTx(tx, n); err != nil {
			return err
		}
		out = cloneNetwork(n)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ListDNSRecords lists custom MeshDNS overrides for a network.
func (s *SQLite) ListDNSRecords(ctx context.Context, tenantID, networkID string) ([]api.DNSRecord, error) {
	out := []api.DNSRecord{}
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		t, err := loadTenantTx(tx, tenantID)
		if err != nil {
			return err
		}
		if t == nil {
			return api.ErrNotFound("tenant")
		}
		net, err := loadNetworkTx(tx, tenantID, networkID)
		if err != nil {
			return err
		}
		if net == nil {
			return api.ErrNotFound("network")
		}
		rows, err := tx.Query(`SELECT data FROM dns_records WHERE tenant_id = ? AND network_id = ?`, tenantID, networkID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var raw string
			if err := rows.Scan(&raw); err != nil {
				return err
			}
			var rec api.DNSRecord
			if err := unmarshalRow(raw, &rec); err != nil {
				return err
			}
			out = append(out, rec)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		sort.Slice(out, func(i, j int) bool {
			if out[i].Name != out[j].Name {
				return out[i].Name < out[j].Name
			}
			return out[i].ID < out[j].ID
		})
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// PutDNSRecord upserts a custom DNS override and bumps netmapVersion.
func (s *SQLite) PutDNSRecord(ctx context.Context, tenantID, networkID string, rec api.DNSRecord) (*api.DNSRecord, error) {
	if strings.TrimSpace(rec.ID) == "" || strings.TrimSpace(rec.Name) == "" {
		return nil, api.ErrBadRequest("invalid_request", "dns record id and name are required")
	}
	var out *api.DNSRecord
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		t, err := loadTenantTx(tx, tenantID)
		if err != nil {
			return err
		}
		if t == nil {
			return api.ErrNotFound("tenant")
		}
		net, err := loadNetworkTx(tx, tenantID, networkID)
		if err != nil {
			return err
		}
		if net == nil {
			return api.ErrNotFound("network")
		}
		raw, err := marshalRow(rec)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO dns_records (tenant_id, network_id, id, data) VALUES (?, ?, ?, ?)
			ON CONFLICT(tenant_id, network_id, id) DO UPDATE SET data = excluded.data`, tenantID, networkID, rec.ID, raw); err != nil {
			return err
		}
		net.NetmapVersion++
		net.UpdatedAt = time.Now().UTC()
		if err := putNetworkTx(tx, net); err != nil {
			return err
		}
		cp := rec
		out = &cp
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// DeleteDNSRecord removes a custom DNS override and bumps netmapVersion.
func (s *SQLite) DeleteDNSRecord(ctx context.Context, tenantID, networkID, recordID string) error {
	return s.withTx(ctx, func(tx *sql.Tx) error {
		t, err := loadTenantTx(tx, tenantID)
		if err != nil {
			return err
		}
		if t == nil {
			return api.ErrNotFound("tenant")
		}
		net, err := loadNetworkTx(tx, tenantID, networkID)
		if err != nil {
			return err
		}
		if net == nil {
			return api.ErrNotFound("network")
		}
		res, err := tx.Exec(`DELETE FROM dns_records WHERE tenant_id = ? AND network_id = ? AND id = ?`, tenantID, networkID, recordID)
		if err != nil {
			return err
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if affected == 0 {
			return api.ErrNotFound("dns record")
		}
		net.NetmapVersion++
		net.UpdatedAt = time.Now().UTC()
		return putNetworkTx(tx, net)
	})
}

// reapExpiredTx deletes up to reapBatchSize expired ephemeral nodes and bumps
// the affected network versions and tenant count. Callers must commit the
// transaction even if a subsequent quota check rejects enrollment so that
// reaping is durable.
func reapExpiredTx(tx *sql.Tx, tenantID string, now time.Time) (int, error) {
	nodes, err := listNodesTx(tx, tenantID)
	if err != nil {
		return 0, err
	}
	reaped := 0
	for _, n := range nodes {
		if reaped >= reapBatchSize {
			break
		}
		if !n.Ephemeral || n.LeaseExpiresAt == nil || n.LeaseExpiresAt.After(now) {
			continue
		}
		if err := deleteNodeAndPresenceTx(tx, tenantID, n.ID); err != nil {
			return 0, err
		}
		net, err := loadNetworkTx(tx, tenantID, n.NetworkID)
		if err != nil {
			return 0, err
		}
		if net != nil {
			net.NetmapVersion++
			net.UpdatedAt = now
			if err := putNetworkTx(tx, net); err != nil {
				return 0, err
			}
		}
		reaped++
	}
	if reaped > 0 {
		t, err := loadTenantTx(tx, tenantID)
		if err != nil {
			return 0, err
		}
		if t != nil {
			count, err := countNodesTx(tx, tenantID)
			if err != nil {
				return 0, err
			}
			t.ActiveEndpointCount = count
			t.UpdatedAt = now
			if err := putTenantTx(tx, t); err != nil {
				return 0, err
			}
		}
	}
	return reaped, nil
}

// RegisterNode enrolls or refreshes a node inside one immediate transaction,
// enforcing tenant quota and allocating the lowest free IPv4 address atomically.
func (s *SQLite) RegisterNode(ctx context.Context, req RegisterNodeRequest) (*RegisterNodeResult, error) {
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

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()

	var invRec *sqliteInviteRecord
	if req.InviteHash != "" {
		invRec, err = loadInviteByHashTx(tx, req.InviteHash)
		if err != nil {
			return nil, err
		}
		if invRec == nil {
			return nil, api.ErrForbidden("invalid_invite", "invite token is invalid or unknown")
		}
	}
	var keyRec *sqliteAuthKeyRecord
	if req.AuthKeyHash != "" {
		keyRec, err = loadAuthKeyByHashTx(tx, req.AuthKeyHash)
		if err != nil {
			return nil, err
		}
		if keyRec == nil {
			return nil, api.ErrForbidden("invalid_auth_key", "auth key is invalid or unknown")
		}
	}

	tenantID := req.TenantID
	if tenantID == "" {
		switch {
		case invRec != nil:
			tenantID = invRec.tenantID
		case keyRec != nil:
			tenantID = keyRec.tenantID
		}
	}
	if tenantID == "" {
		return nil, api.ErrForbidden("enrollment_required", "an invite token or auth key is required to enroll a new node")
	}
	t, err := loadTenantTx(tx, tenantID)
	if err != nil {
		return nil, err
	}
	if t == nil {
		return nil, api.ErrNotFound("tenant")
	}
	if invRec != nil && invRec.tenantID != tenantID {
		return nil, api.ErrForbidden("invalid_invite", "invite token does not belong to this tenant")
	}
	if keyRec != nil && keyRec.tenantID != tenantID {
		return nil, api.ErrForbidden("invalid_auth_key", "auth key does not belong to this tenant")
	}
	if req.Node.ID == "" {
		return nil, api.ErrBadRequest("invalid_request", "node id is required")
	}
	if req.Node.MachineKey == "" {
		return nil, api.ErrBadRequest("invalid_request", "machine key is required")
	}

	existing, err := loadNodeTx(tx, tenantID, req.Node.ID)
	if err != nil {
		return nil, err
	}
	if existing != nil {
		if existing.MachineKey != req.Node.MachineKey {
			return nil, api.ErrConflict("node_key_conflict", "node %q is already registered with a different machine key", existing.ID)
		}
		networkID := existing.NetworkID
		if req.NetworkID != "" && req.NetworkID != networkID {
			return nil, api.ErrConflict("node_network_conflict", "node %q belongs to a different network", existing.ID)
		}
		net, err := loadNetworkTx(tx, tenantID, networkID)
		if err != nil {
			return nil, err
		}
		if net == nil {
			return nil, api.ErrNotFound("network")
		}
		upd := cloneNode(existing)
		applyNodeRefresh(upd, req.Node)
		if req.Node.Hostname != "" {
			nodes, err := listNodesTx(tx, tenantID)
			if err != nil {
				return nil, err
			}
			upd.Hostname = uniqueHostnameIn(nodes, networkID, req.Node.Hostname, upd.ID)
		}
		upd.LastSeen = now
		upd.UpdatedAt = now
		if upd.Ephemeral || req.Node.Ephemeral {
			applyLease(upd, true, now)
		}
		if err := putNodeTx(tx, tenantID, upd); err != nil {
			return nil, err
		}
		net.NetmapVersion++
		net.UpdatedAt = now
		if err := putNetworkTx(tx, net); err != nil {
			return nil, err
		}
		t.UpdatedAt = now
		if err := putTenantTx(tx, t); err != nil {
			return nil, err
		}
		if err := tx.Commit(); err != nil {
			return nil, err
		}
		committed = true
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
	net, err := loadNetworkTx(tx, tenantID, networkID)
	if err != nil {
		return nil, err
	}
	if net == nil {
		return nil, api.ErrNotFound("network")
	}

	consumeInvite := invRec != nil
	consumeKey := keyRec != nil
	switch {
	case consumeInvite:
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
	case consumeKey:
		if keyRec.meta.Revoked {
			return nil, api.ErrForbidden("invalid_auth_key", "auth key has been revoked or already used")
		}
		if !keyRec.meta.ExpiresAt.After(now) {
			return nil, api.ErrForbidden("invalid_auth_key", "auth key has expired")
		}
		if keyRec.meta.NetworkID != "" && keyRec.meta.NetworkID != networkID {
			return nil, api.ErrForbidden("invalid_auth_key", "auth key targets a different network")
		}
	default:
		return nil, api.ErrForbidden("enrollment_required", "an invite token or auth key is required to enroll a new node")
	}

	reaped, err := reapExpiredTx(tx, tenantID, now)
	if err != nil {
		return nil, err
	}
	if reaped > 0 {
		// Reload tenant and network to pick up reaping's version/count changes.
		t, err = loadTenantTx(tx, tenantID)
		if err != nil {
			return nil, err
		}
		net, err = loadNetworkTx(tx, tenantID, networkID)
		if err != nil {
			return nil, err
		}
	}
	nodes, err := listNodesTx(tx, tenantID)
	if err != nil {
		return nil, err
	}
	used := len(nodes)
	prevCount := t.ActiveEndpointCount
	t.ActiveEndpointCount = used
	if limit := t.MaxEndpoints; limit >= 0 && used >= limit {
		// Persist bounded reaping even though enrollment is rejected.
		if reaped > 0 || prevCount != used {
			if reaped > 0 {
				t.UpdatedAt = now
			}
			if err := putTenantTx(tx, t); err != nil {
				return nil, err
			}
		}
		if err := tx.Commit(); err != nil {
			return nil, err
		}
		committed = true
		return nil, api.QuotaExceededError(t.ID, used, limit)
	}

	alloc, err := ipam.New(net.CIDR, net.MeshDNSIP)
	if err != nil {
		return nil, api.NewError(http.StatusInternalServerError, "internal_error", "network CIDR is invalid: %v", err)
	}
	usedIPs := make(map[string]bool, used)
	for _, other := range nodes {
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
	node.Hostname = uniqueHostnameIn(nodes, networkID, req.Node.Hostname, node.ID)
	node.Endpoints = cloneStrings(req.Node.Endpoints)
	node.LastSeen = now
	node.CreatedAt = now
	node.UpdatedAt = now
	if consumeKey {
		node.Tags = cloneStrings(keyRec.meta.Tags)
		if keyRec.meta.Ephemeral {
			node.Ephemeral = true
		}
		if keyRec.meta.ClusterName != "" && node.ClusterName == "" {
			node.ClusterName = keyRec.meta.ClusterName
		}
	}
	applyLease(node, node.Ephemeral, now)

	if consumeInvite {
		invRec.meta.Uses++
		if err := putInviteTx(tx, invRec); err != nil {
			return nil, err
		}
	}
	if consumeKey && !keyRec.meta.Reusable {
		keyRec.meta.Revoked = true
		if err := putAuthKeyTx(tx, keyRec); err != nil {
			return nil, err
		}
	}

	if err := putNodeTx(tx, tenantID, node); err != nil {
		return nil, err
	}
	pres := &api.Presence{
		NodeID:    node.ID,
		NetworkID: networkID,
		LastSeen:  now,
	}
	if err := putPresenceTx(tx, tenantID, pres); err != nil {
		return nil, err
	}
	net.NextIPv4Cursor = nextCursor
	net.NetmapVersion++
	net.UpdatedAt = now
	if err := putNetworkTx(tx, net); err != nil {
		return nil, err
	}
	count, err := countNodesTx(tx, tenantID)
	if err != nil {
		return nil, err
	}
	t.ActiveEndpointCount = count
	t.UpdatedAt = now
	if err := putTenantTx(tx, t); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	committed = true
	return &RegisterNodeResult{
		Node:    cloneNode(node),
		Tenant:  cloneTenant(t),
		Network: cloneNetwork(net),
		Created: true,
	}, nil
}

// GetNode loads a node by tenant and ID.
func (s *SQLite) GetNode(ctx context.Context, tenantID, nodeID string) (*api.Node, error) {
	var out *api.Node
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		n, err := loadNodeTx(tx, tenantID, nodeID)
		if err != nil {
			return err
		}
		if n == nil {
			return api.ErrNotFound("node")
		}
		out = cloneNode(n)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ListNodes lists tenant nodes, optionally filtered to one network.
func (s *SQLite) ListNodes(ctx context.Context, tenantID, networkID string) ([]*api.Node, error) {
	var out []*api.Node
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		t, err := loadTenantTx(tx, tenantID)
		if err != nil {
			return err
		}
		if t == nil {
			return api.ErrNotFound("tenant")
		}
		nodes, err := listNodesTx(tx, tenantID)
		if err != nil {
			return err
		}
		out = make([]*api.Node, 0, len(nodes))
		for _, n := range nodes {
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
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// DeleteNode revokes a node, decrements active usage, and bumps keyEpoch and
// netmapVersion on its network.
func (s *SQLite) DeleteNode(ctx context.Context, tenantID, nodeID string) (*api.Node, *api.Tenant, error) {
	var outNode *api.Node
	var outTenant *api.Tenant
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		t, err := loadTenantTx(tx, tenantID)
		if err != nil {
			return err
		}
		if t == nil {
			return api.ErrNotFound("tenant")
		}
		n, err := loadNodeTx(tx, tenantID, nodeID)
		if err != nil {
			return err
		}
		if n == nil {
			return api.ErrNotFound("node")
		}
		if err := deleteNodeAndPresenceTx(tx, tenantID, nodeID); err != nil {
			return err
		}
		count, err := countNodesTx(tx, tenantID)
		if err != nil {
			return err
		}
		now := time.Now().UTC()
		t.ActiveEndpointCount = count
		t.UpdatedAt = now
		if err := putTenantTx(tx, t); err != nil {
			return err
		}
		net, err := loadNetworkTx(tx, tenantID, n.NetworkID)
		if err != nil {
			return err
		}
		if net != nil {
			net.NetmapVersion++
			net.KeyEpoch++
			net.UpdatedAt = now
			if err := putNetworkTx(tx, net); err != nil {
				return err
			}
		}
		outNode = cloneNode(n)
		outTenant = cloneTenant(t)
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return outNode, outTenant, nil
}

// UpdateEndpoints stores a node's reported candidates and bumps netmapVersion.
func (s *SQLite) UpdateEndpoints(ctx context.Context, tenantID, nodeID string, endpoints []string, now time.Time) (*api.Node, *api.Network, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	var outNode *api.Node
	var outNet *api.Network
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		n, err := loadNodeTx(tx, tenantID, nodeID)
		if err != nil {
			return err
		}
		if n == nil {
			return api.ErrNotFound("node")
		}
		net, err := loadNetworkTx(tx, tenantID, n.NetworkID)
		if err != nil {
			return err
		}
		if net == nil {
			return api.ErrNotFound("network")
		}
		n.Endpoints = cloneStrings(endpoints)
		n.LastSeen = now
		n.UpdatedAt = now
		if err := putNodeTx(tx, tenantID, n); err != nil {
			return err
		}
		if pres, err := loadPresenceTx(tx, tenantID, nodeID); err != nil {
			return err
		} else if pres != nil {
			pres.LastSeen = now
			if err := putPresenceTx(tx, tenantID, pres); err != nil {
				return err
			}
		}
		net.NetmapVersion++
		net.UpdatedAt = now
		if err := putNetworkTx(tx, net); err != nil {
			return err
		}
		outNode = cloneNode(n)
		outNet = cloneNetwork(net)
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return outNode, outNet, nil
}

// Heartbeat updates presence and atomically pops pending punches without
// bumping netmapVersion.
func (s *SQLite) Heartbeat(ctx context.Context, tenantID, nodeID, clientVersion string, path *api.PathSummary, now time.Time) (*HeartbeatResult, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	var out *HeartbeatResult
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		n, err := loadNodeTx(tx, tenantID, nodeID)
		if err != nil {
			return err
		}
		if n == nil {
			return &api.Error{Status: http.StatusNotFound, Code: "node_not_found", Message: "node not found or revoked", Revoked: true}
		}
		net, err := loadNetworkTx(tx, tenantID, n.NetworkID)
		if err != nil {
			return err
		}
		if net == nil {
			return api.ErrNotFound("network")
		}
		pres, err := loadPresenceTx(tx, tenantID, nodeID)
		if err != nil {
			return err
		}
		if pres == nil {
			pres = &api.Presence{NodeID: nodeID, NetworkID: n.NetworkID}
		}
		pres.NetworkID = n.NetworkID
		pres.LastSeen = now
		if clientVersion != "" {
			pres.ClientVersion = clientVersion
		}
		if path != nil {
			cp := *path
			pres.PathSummary = &cp
		}

		delivered := make([]api.Punch, 0, len(pres.PendingPunches))
		for from, punch := range pres.PendingPunches {
			delete(pres.PendingPunches, from)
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
		if len(pres.PendingPunches) == 0 {
			pres.PendingPunches = nil
		}
		if err := putPresenceTx(tx, tenantID, pres); err != nil {
			return err
		}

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
		if err := putNodeTx(tx, tenantID, n); err != nil {
			return err
		}
		out = &HeartbeatResult{
			Node:           cloneNode(n),
			Network:        cloneNetwork(net),
			PendingPunches: delivered,
			ServerTime:     now,
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// AddPunch appends or replaces a bounded rendezvous signal on the target's
// presence.
func (s *SQLite) AddPunch(ctx context.Context, tenantID, targetNodeID string, p *api.Punch, now time.Time) (*api.Punch, error) {
	if p == nil {
		return nil, api.ErrBadRequest("invalid_request", "punch is required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	var out *api.Punch
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		target, err := loadNodeTx(tx, tenantID, targetNodeID)
		if err != nil {
			return err
		}
		if target == nil {
			return api.ErrNotFound("target node")
		}
		pres, err := loadPresenceTx(tx, tenantID, targetNodeID)
		if err != nil {
			return err
		}
		if pres == nil {
			pres = &api.Presence{NodeID: targetNodeID, NetworkID: target.NetworkID, LastSeen: now}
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
		if _, ok := pres.PendingPunches[stored.FromNodeID]; !ok && len(pres.PendingPunches) >= maxPendingPunches {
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
		if err := putPresenceTx(tx, tenantID, pres); err != nil {
			return err
		}
		cp := clonePunch(stored)
		out = &cp
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// CreateInvite persists invite metadata under its token hash.
func (s *SQLite) CreateInvite(ctx context.Context, tenantID string, inv *api.Invite, tokenHash string) error {
	if inv == nil || tokenHash == "" {
		return api.ErrBadRequest("invalid_request", "invite and token hash are required")
	}
	return s.withTx(ctx, func(tx *sql.Tx) error {
		t, err := loadTenantTx(tx, tenantID)
		if err != nil {
			return err
		}
		if t == nil {
			return api.ErrNotFound("tenant")
		}
		existing, err := loadInviteByHashTx(tx, tokenHash)
		if err != nil {
			return err
		}
		if existing != nil && existing.tenantID == tenantID {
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
		return putInviteTx(tx, &sqliteInviteRecord{tenantID: tenantID, tokenHash: tokenHash, meta: c})
	})
}

// GetInvite loads an invite by its ID or token hash.
func (s *SQLite) GetInvite(ctx context.Context, tenantID, id string) (*api.Invite, error) {
	var out *api.Invite
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		rec, err := loadInviteByIDTx(tx, tenantID, id)
		if err != nil {
			return err
		}
		if rec == nil {
			return api.ErrNotFound("invite")
		}
		out = cloneInvite(rec.meta)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ListInvites lists invites for a tenant, newest first.
func (s *SQLite) ListInvites(ctx context.Context, tenantID string) ([]*api.Invite, error) {
	out := []*api.Invite{}
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		t, err := loadTenantTx(tx, tenantID)
		if err != nil {
			return err
		}
		if t == nil {
			return api.ErrNotFound("tenant")
		}
		rows, err := tx.Query(`SELECT data FROM invites WHERE tenant_id = ?`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var raw string
			if err := rows.Scan(&raw); err != nil {
				return err
			}
			var inv api.Invite
			if err := unmarshalRow(raw, &inv); err != nil {
				return err
			}
			out = append(out, &inv)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		sort.Slice(out, func(i, j int) bool {
			if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
				return out[i].CreatedAt.After(out[j].CreatedAt)
			}
			return out[i].ID < out[j].ID
		})
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// RevokeInvite marks an invite revoked.
func (s *SQLite) RevokeInvite(ctx context.Context, tenantID, id string) error {
	return s.withTx(ctx, func(tx *sql.Tx) error {
		rec, err := loadInviteByIDTx(tx, tenantID, id)
		if err != nil {
			return err
		}
		if rec == nil {
			return api.ErrNotFound("invite")
		}
		rec.meta.Revoked = true
		return putInviteTx(tx, rec)
	})
}

// CreateAuthKey persists auth-key metadata under its SHA-256 hash.
func (s *SQLite) CreateAuthKey(ctx context.Context, tenantID string, k *api.AuthKey, keyHash string) error {
	if k == nil || keyHash == "" {
		return api.ErrBadRequest("invalid_request", "auth key and hash are required")
	}
	return s.withTx(ctx, func(tx *sql.Tx) error {
		t, err := loadTenantTx(tx, tenantID)
		if err != nil {
			return err
		}
		if t == nil {
			return api.ErrNotFound("tenant")
		}
		existing, err := loadAuthKeyByHashTx(tx, keyHash)
		if err != nil {
			return err
		}
		if existing != nil && existing.tenantID == tenantID {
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
		return putAuthKeyTx(tx, &sqliteAuthKeyRecord{tenantID: tenantID, keyHash: keyHash, meta: c})
	})
}

// ListAuthKeys lists pre-auth key metadata for a tenant, newest first.
func (s *SQLite) ListAuthKeys(ctx context.Context, tenantID string) ([]*api.AuthKey, error) {
	out := []*api.AuthKey{}
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		t, err := loadTenantTx(tx, tenantID)
		if err != nil {
			return err
		}
		if t == nil {
			return api.ErrNotFound("tenant")
		}
		rows, err := tx.Query(`SELECT data FROM auth_keys WHERE tenant_id = ?`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var raw string
			if err := rows.Scan(&raw); err != nil {
				return err
			}
			var k api.AuthKey
			if err := unmarshalRow(raw, &k); err != nil {
				return err
			}
			out = append(out, &k)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		sort.Slice(out, func(i, j int) bool {
			if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
				return out[i].CreatedAt.After(out[j].CreatedAt)
			}
			return out[i].ID < out[j].ID
		})
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// RevokeAuthKey marks a pre-auth key revoked.
func (s *SQLite) RevokeAuthKey(ctx context.Context, tenantID, id string) error {
	return s.withTx(ctx, func(tx *sql.Tx) error {
		rec, err := loadAuthKeyByIDTx(tx, tenantID, id)
		if err != nil {
			return err
		}
		if rec == nil {
			return api.ErrNotFound("auth key")
		}
		rec.meta.Revoked = true
		return putAuthKeyTx(tx, rec)
	})
}

// GetSnapshot returns the materialized snapshot or (nil, nil) when absent.
func (s *SQLite) GetSnapshot(ctx context.Context, tenantID, networkID string) (*api.Snapshot, error) {
	var out *api.Snapshot
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		var raw string
		err := tx.QueryRow(`SELECT data FROM snapshots WHERE tenant_id = ? AND network_id = ?`, tenantID, networkID).Scan(&raw)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		var snap api.Snapshot
		if err := unmarshalRow(raw, &snap); err != nil {
			return err
		}
		out = cloneSnapshot(&snap)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// PutSnapshot stores a materialized netmap snapshot.
func (s *SQLite) PutSnapshot(ctx context.Context, tenantID, networkID string, snap *api.Snapshot) error {
	if snap == nil {
		return api.ErrBadRequest("invalid_request", "snapshot is required")
	}
	return s.withTx(ctx, func(tx *sql.Tx) error {
		raw, err := marshalRow(snap)
		if err != nil {
			return err
		}
		_, err = tx.Exec(`INSERT INTO snapshots (tenant_id, network_id, data) VALUES (?, ?, ?)
			ON CONFLICT(tenant_id, network_id) DO UPDATE SET data = excluded.data`, tenantID, networkID, raw)
		return err
	})
}

// CreateDeviceAuth persists a pending device login record keyed by hash of
// the device code.
func (s *SQLite) CreateDeviceAuth(ctx context.Context, deviceCodeHash string, rec api.DeviceAuth) error {
	if strings.TrimSpace(deviceCodeHash) == "" {
		return api.ErrBadRequest("invalid_request", "device code hash is required")
	}
	return s.withTx(ctx, func(tx *sql.Tx) error {
		var existing string
		err := tx.QueryRow(`SELECT data FROM device_auth WHERE device_code_hash = ?`, deviceCodeHash).Scan(&existing)
		if err == nil {
			return api.ErrConflict("device_auth_exists", "device authorization already exists")
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		rec.DeviceCodeHash = deviceCodeHash
		raw, err := marshalRow(rec)
		if err != nil {
			return err
		}
		_, err = tx.Exec(`INSERT INTO device_auth (device_code_hash, user_code, data) VALUES (?, ?, ?)`,
			deviceCodeHash, strings.ToUpper(rec.UserCode), raw)
		return err
	})
}

// GetDeviceAuthByHash loads a device auth record by device code hash.
func (s *SQLite) GetDeviceAuthByHash(ctx context.Context, deviceCodeHash string) (*api.DeviceAuth, error) {
	var out *api.DeviceAuth
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		var raw string
		err := tx.QueryRow(`SELECT data FROM device_auth WHERE device_code_hash = ?`, deviceCodeHash).Scan(&raw)
		if errors.Is(err, sql.ErrNoRows) {
			return api.ErrNotFound("device authorization")
		}
		if err != nil {
			return err
		}
		var rec api.DeviceAuth
		if err := unmarshalRow(raw, &rec); err != nil {
			return err
		}
		rec.DeviceCodeHash = deviceCodeHash
		out = &rec
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// GetDeviceAuthByUserCode loads a device auth record by user code.
func (s *SQLite) GetDeviceAuthByUserCode(ctx context.Context, userCode string) (*api.DeviceAuth, error) {
	var out *api.DeviceAuth
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		var hash, raw string
		err := tx.QueryRow(`SELECT device_code_hash, data FROM device_auth WHERE UPPER(user_code) = UPPER(?)`, userCode).Scan(&hash, &raw)
		if errors.Is(err, sql.ErrNoRows) {
			return api.ErrNotFound("device authorization")
		}
		if err != nil {
			return err
		}
		var rec api.DeviceAuth
		if err := unmarshalRow(raw, &rec); err != nil {
			return err
		}
		rec.DeviceCodeHash = hash
		out = &rec
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// UpdateDeviceAuth atomically applies fn to a device auth record.
func (s *SQLite) UpdateDeviceAuth(ctx context.Context, deviceCodeHash string, fn func(*api.DeviceAuth) error) (*api.DeviceAuth, error) {
	var out *api.DeviceAuth
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		var raw string
		err := tx.QueryRow(`SELECT data FROM device_auth WHERE device_code_hash = ?`, deviceCodeHash).Scan(&raw)
		if errors.Is(err, sql.ErrNoRows) {
			return api.ErrNotFound("device authorization")
		}
		if err != nil {
			return err
		}
		var rec api.DeviceAuth
		if err := unmarshalRow(raw, &rec); err != nil {
			return err
		}
		rec.DeviceCodeHash = deviceCodeHash
		if err := fn(&rec); err != nil {
			return err
		}
		rec.DeviceCodeHash = deviceCodeHash
		newRaw, err := marshalRow(rec)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE device_auth SET user_code = ?, data = ? WHERE device_code_hash = ?`,
			strings.ToUpper(rec.UserCode), newRaw, deviceCodeHash); err != nil {
			return err
		}
		cp := rec
		out = &cp
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// UseNonce atomically records a request nonce, returning false if it is still
// live from an earlier request.
func (s *SQLite) UseNonce(ctx context.Context, nodeID, nonce string, expires time.Time) (bool, error) {
	fresh := false
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		now := time.Now().UnixNano()
		var exp int64
		err := tx.QueryRow(`SELECT expires_unix_nano FROM nonces WHERE node_id = ? AND nonce = ?`, nodeID, nonce).Scan(&exp)
		if err == nil {
			if exp > now {
				fresh = false
				return nil
			}
			if _, err := tx.Exec(`DELETE FROM nonces WHERE node_id = ? AND nonce = ?`, nodeID, nonce); err != nil {
				return err
			}
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		// Opportunistically clear expired nonces for this node.
		if _, err := tx.Exec(`DELETE FROM nonces WHERE node_id = ? AND expires_unix_nano <= ?`, nodeID, now); err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO nonces (node_id, nonce, expires_unix_nano) VALUES (?, ?, ?)`, nodeID, nonce, expires.UnixNano()); err != nil {
			return err
		}
		fresh = true
		return nil
	})
	if err != nil {
		return false, err
	}
	return fresh, nil
}
