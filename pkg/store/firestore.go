package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"

	"github.com/radryc/fencepost/pkg/api"
)

const (
	firestoreScope     = "https://www.googleapis.com/auth/datastore"
	firestoreStatePath = "fencepost/state"
	firestoreMaxTries  = 80
)

// FirestoreOptions configures the Firestore REST-backed store.
type FirestoreOptions struct {
	ProjectID    string
	BaseURL      string // API root override (default https://firestore.googleapis.com or emulator)
	EmulatorHost string // optional host:port; equivalent to FIRESTORE_EMULATOR_HOST
	TokenSource  oauth2.TokenSource
	HTTPClient   *http.Client
	Now          func() time.Time
}

// Firestore is a durable Store backed by a single optimistic-concurrency
// Firestore document (`fencepost/state`) holding the compact control-plane
// snapshot. Every mutation is read-modify-write with an updateTime
// precondition inside Firestore and retried on contention, making quota
// enforcement and IPAM allocation atomic across instances. Large deployments
// can use SQLite or extend this adapter to per-collection documents without
// changing the Store contract.
type Firestore struct {
	projectID string
	baseURL   string
	docName   string
	client    *http.Client
	tokens    oauth2.TokenSource
	now       func() time.Time
}

var _ Store = (*Firestore)(nil)

// NewFirestore opens the Firestore store for projectID using Application
// Default Credentials (or FIRESTORE_EMULATOR_HOST for local emulators).
func NewFirestore(projectID string) (*Firestore, error) {
	opts := FirestoreOptions{
		ProjectID:    projectID,
		EmulatorHost: strings.TrimSpace(os.Getenv("FIRESTORE_EMULATOR_HOST")),
	}
	if opts.EmulatorHost != "" {
		opts.BaseURL = "http://" + opts.EmulatorHost
	} else {
		ts, err := google.DefaultTokenSource(context.Background(), firestoreScope)
		if err != nil {
			return nil, fmt.Errorf("firestore: application default credentials: %w", err)
		}
		opts.TokenSource = ts
	}
	return OpenFirestore(opts)
}

// OpenFirestore opens a Firestore-backed store with explicit options. It is
// used by tests and custom credential/endpoint setups.
func OpenFirestore(opts FirestoreOptions) (*Firestore, error) {
	projectID := strings.TrimSpace(opts.ProjectID)
	if projectID == "" {
		return nil, errors.New("firestore: project ID is required")
	}
	base := strings.TrimRight(strings.TrimSpace(opts.BaseURL), "/")
	if base == "" {
		if host := strings.TrimSpace(opts.EmulatorHost); host != "" {
			base = "http://" + host
		} else {
			base = "https://firestore.googleapis.com"
		}
	}
	hc := opts.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 20 * time.Second}
	}
	now := opts.Now
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	return &Firestore{
		projectID: projectID,
		baseURL:   base,
		docName:   fmt.Sprintf("projects/%s/databases/(default)/documents/%s", projectID, firestoreStatePath),
		client:    hc,
		tokens:    opts.TokenSource,
		now:       now,
	}, nil
}

// Close is a no-op; requests are stateless.
func (s *Firestore) Close() error { return nil }

func (s *Firestore) documentURL() string {
	// Keep (default) unescaped as expected by the Firestore REST API.
	return fmt.Sprintf("%s/v1/projects/%s/databases/(default)/documents/%s",
		s.baseURL, url.PathEscape(s.projectID), firestoreStatePath)
}

func (s *Firestore) commitURL() string {
	return fmt.Sprintf("%s/v1/projects/%s/databases/(default)/documents:commit",
		s.baseURL, url.PathEscape(s.projectID))
}

func (s *Firestore) authorize(ctx context.Context, req *http.Request) error {
	if s.tokens == nil {
		return nil
	}
	tok, err := s.tokens.Token()
	if err != nil {
		return fmt.Errorf("firestore: obtain access token: %w", err)
	}
	tok.SetAuthHeader(req)
	return nil
}

type firestoreDocument struct {
	Name       string `json:"name"`
	UpdateTime string `json:"updateTime"`
	Fields     map[string]struct {
		StringValue string `json:"stringValue"`
	} `json:"fields"`
}

func (s *Firestore) loadRaw(ctx context.Context) (raw string, updateTime string, exists bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.documentURL(), nil)
	if err != nil {
		return "", "", false, err
	}
	req.Header.Set("Accept", "application/json")
	if err := s.authorize(ctx, req); err != nil {
		return "", "", false, err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return "", "", false, fmt.Errorf("firestore: read state: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return "", "", false, err
	}
	if resp.StatusCode == http.StatusNotFound {
		return "", "", false, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", "", false, fmt.Errorf("firestore: read state returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var doc firestoreDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		return "", "", false, fmt.Errorf("firestore: decode state document: %w", err)
	}
	field, ok := doc.Fields["json"]
	if !ok {
		return "", doc.UpdateTime, true, nil
	}
	return field.StringValue, doc.UpdateTime, true, nil
}

func (s *Firestore) commitRaw(ctx context.Context, raw, updateTime string, exists bool) (bool, error) {
	doc := map[string]any{
		"name":   s.docName,
		"fields": map[string]any{"json": map[string]any{"stringValue": raw}},
	}
	current := map[string]any{}
	if exists {
		if updateTime == "" {
			return false, errors.New("firestore: missing updateTime precondition")
		}
		current["updateTime"] = updateTime
	} else {
		current["exists"] = false
	}
	payload := map[string]any{
		"writes": []map[string]any{{
			"update":          doc,
			"updateMask":      map[string]any{"fieldPaths": []string{"json"}},
			"currentDocument": current,
		}},
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return false, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.commitURL(), bytes.NewReader(body))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if err := s.authorize(ctx, req); err != nil {
		return false, err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return false, fmt.Errorf("firestore: commit state: %w", err)
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return true, nil
	}
	msg := strings.ToUpper(string(respBody))
	if resp.StatusCode == http.StatusConflict || resp.StatusCode == http.StatusPreconditionFailed ||
		resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 ||
		strings.Contains(msg, "ABORTED") || strings.Contains(msg, "FAILED_PRECONDITION") ||
		strings.Contains(msg, "CONCURRENT") {
		return false, nil
	}
	return false, fmt.Errorf("firestore: commit state returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
}

func decodeFirestoreState(raw string) (*Memory, error) {
	if strings.TrimSpace(raw) == "" {
		return NewMemory(), nil
	}
	var snap monoSnapshot
	if err := json.Unmarshal([]byte(raw), &snap); err != nil {
		return nil, fmt.Errorf("firestore: decode control-plane snapshot: %w", err)
	}
	return memoryFromSnapshot(&snap), nil
}

func encodeFirestoreState(m *Memory) (string, error) {
	raw, err := json.Marshal(snapshotFromMemory(m))
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func firestoreRead[T any](s *Firestore, ctx context.Context, fn func(*Memory) (T, error)) (T, error) {
	var zero T
	raw, _, _, err := s.loadRaw(ctx)
	if err != nil {
		return zero, err
	}
	mem, err := decodeFirestoreState(raw)
	if err != nil {
		return zero, err
	}
	return fn(mem)
}

func firestoreWrite[T any](s *Firestore, ctx context.Context, fn func(*Memory) (T, error)) (T, error) {
	var zero T
	delay := time.Millisecond
	for attempt := 0; attempt < firestoreMaxTries; attempt++ {
		if err := ctx.Err(); err != nil {
			return zero, err
		}
		raw, updateTime, exists, err := s.loadRaw(ctx)
		if err != nil {
			return zero, err
		}
		mem, err := decodeFirestoreState(raw)
		if err != nil {
			return zero, err
		}
		val, err := fn(mem)
		if err != nil {
			return zero, err
		}
		next, err := encodeFirestoreState(mem)
		if err != nil {
			return zero, err
		}
		ok, err := s.commitRaw(ctx, next, updateTime, exists)
		if err != nil {
			return zero, err
		}
		if ok {
			return val, nil
		}
		// Jittered exponential backoff for optimistic-concurrency contention.
		sleep := delay + time.Duration(rand.Int63n(int64(delay)+1))
		if sleep > 200*time.Millisecond {
			sleep = 200 * time.Millisecond
		}
		select {
		case <-ctx.Done():
			return zero, ctx.Err()
		case <-time.After(sleep):
		}
		if delay < 100*time.Millisecond {
			delay *= 2
		}
	}
	return zero, api.NewError(http.StatusServiceUnavailable, "firestore_conflict", "firestore: state transaction conflicted after %d retries", firestoreMaxTries)
}

func (s *Firestore) writeErr(ctx context.Context, fn func(*Memory) error) error {
	_, err := firestoreWrite(s, ctx, func(m *Memory) (struct{}, error) {
		return struct{}{}, fn(m)
	})
	return err
}

// Store interface delegation.

func (s *Firestore) CreateTenant(ctx context.Context, t *api.Tenant, n *api.Network) error {
	return s.writeErr(ctx, func(m *Memory) error { return m.CreateTenant(ctx, t, n) })
}
func (s *Firestore) GetTenant(ctx context.Context, id string) (*api.Tenant, error) {
	return firestoreRead(s, ctx, func(m *Memory) (*api.Tenant, error) { return m.GetTenant(ctx, id) })
}
func (s *Firestore) ListTenants(ctx context.Context) ([]*api.Tenant, error) {
	return firestoreRead(s, ctx, func(m *Memory) ([]*api.Tenant, error) { return m.ListTenants(ctx) })
}
func (s *Firestore) UpdateTenant(ctx context.Context, id string, fn func(*api.Tenant) error) (*api.Tenant, error) {
	return firestoreWrite(s, ctx, func(m *Memory) (*api.Tenant, error) { return m.UpdateTenant(ctx, id, fn) })
}
func (s *Firestore) DeleteTenant(ctx context.Context, id string) error {
	return s.writeErr(ctx, func(m *Memory) error { return m.DeleteTenant(ctx, id) })
}

func (s *Firestore) ListMembers(ctx context.Context, tenantID string) ([]api.Member, error) {
	return firestoreRead(s, ctx, func(m *Memory) ([]api.Member, error) { return m.ListMembers(ctx, tenantID) })
}
func (s *Firestore) GetMember(ctx context.Context, tenantID, uid string) (*api.Member, error) {
	return firestoreRead(s, ctx, func(m *Memory) (*api.Member, error) { return m.GetMember(ctx, tenantID, uid) })
}
func (s *Firestore) PutMember(ctx context.Context, tenantID string, mem api.Member) (*api.Member, error) {
	return firestoreWrite(s, ctx, func(m *Memory) (*api.Member, error) { return m.PutMember(ctx, tenantID, mem) })
}
func (s *Firestore) DeleteMember(ctx context.Context, tenantID, uid string) error {
	return s.writeErr(ctx, func(m *Memory) error { return m.DeleteMember(ctx, tenantID, uid) })
}

func (s *Firestore) GetNetwork(ctx context.Context, tenantID, networkID string) (*api.Network, error) {
	return firestoreRead(s, ctx, func(m *Memory) (*api.Network, error) { return m.GetNetwork(ctx, tenantID, networkID) })
}
func (s *Firestore) UpdateNetwork(ctx context.Context, tenantID, networkID string, fn func(*api.Network) error) (*api.Network, error) {
	return firestoreWrite(s, ctx, func(m *Memory) (*api.Network, error) { return m.UpdateNetwork(ctx, tenantID, networkID, fn) })
}
func (s *Firestore) PutPolicy(ctx context.Context, tenantID, networkID string, policy json.RawMessage) (*api.Network, error) {
	return firestoreWrite(s, ctx, func(m *Memory) (*api.Network, error) { return m.PutPolicy(ctx, tenantID, networkID, policy) })
}
func (s *Firestore) ListDNSRecords(ctx context.Context, tenantID, networkID string) ([]api.DNSRecord, error) {
	return firestoreRead(s, ctx, func(m *Memory) ([]api.DNSRecord, error) { return m.ListDNSRecords(ctx, tenantID, networkID) })
}
func (s *Firestore) PutDNSRecord(ctx context.Context, tenantID, networkID string, rec api.DNSRecord) (*api.DNSRecord, error) {
	return firestoreWrite(s, ctx, func(m *Memory) (*api.DNSRecord, error) { return m.PutDNSRecord(ctx, tenantID, networkID, rec) })
}
func (s *Firestore) DeleteDNSRecord(ctx context.Context, tenantID, networkID, recordID string) error {
	return s.writeErr(ctx, func(m *Memory) error { return m.DeleteDNSRecord(ctx, tenantID, networkID, recordID) })
}

func (s *Firestore) RegisterNode(ctx context.Context, req RegisterNodeRequest) (*RegisterNodeResult, error) {
	return firestoreWrite(s, ctx, func(m *Memory) (*RegisterNodeResult, error) { return m.RegisterNode(ctx, req) })
}
func (s *Firestore) GetNode(ctx context.Context, tenantID, nodeID string) (*api.Node, error) {
	return firestoreRead(s, ctx, func(m *Memory) (*api.Node, error) { return m.GetNode(ctx, tenantID, nodeID) })
}
func (s *Firestore) ListNodes(ctx context.Context, tenantID, networkID string) ([]*api.Node, error) {
	return firestoreRead(s, ctx, func(m *Memory) ([]*api.Node, error) { return m.ListNodes(ctx, tenantID, networkID) })
}
func (s *Firestore) DeleteNode(ctx context.Context, tenantID, nodeID string) (*api.Node, *api.Tenant, error) {
	type out struct {
		node   *api.Node
		tenant *api.Tenant
	}
	v, err := firestoreWrite(s, ctx, func(m *Memory) (out, error) {
		node, tenant, err := m.DeleteNode(ctx, tenantID, nodeID)
		return out{node: node, tenant: tenant}, err
	})
	return v.node, v.tenant, err
}
func (s *Firestore) UpdateEndpoints(ctx context.Context, tenantID, nodeID string, endpoints []string, now time.Time) (*api.Node, *api.Network, error) {
	type out struct {
		node *api.Node
		net  *api.Network
	}
	v, err := firestoreWrite(s, ctx, func(m *Memory) (out, error) {
		node, net, err := m.UpdateEndpoints(ctx, tenantID, nodeID, endpoints, now)
		return out{node: node, net: net}, err
	})
	return v.node, v.net, err
}
func (s *Firestore) Heartbeat(ctx context.Context, tenantID, nodeID, clientVersion string, path *api.PathSummary, now time.Time) (*HeartbeatResult, error) {
	return firestoreWrite(s, ctx, func(m *Memory) (*HeartbeatResult, error) {
		return m.Heartbeat(ctx, tenantID, nodeID, clientVersion, path, now)
	})
}
func (s *Firestore) AddPunch(ctx context.Context, tenantID, targetNodeID string, p *api.Punch, now time.Time) (*api.Punch, error) {
	return firestoreWrite(s, ctx, func(m *Memory) (*api.Punch, error) { return m.AddPunch(ctx, tenantID, targetNodeID, p, now) })
}

func (s *Firestore) CreateInvite(ctx context.Context, tenantID string, inv *api.Invite, tokenHash string) error {
	return s.writeErr(ctx, func(m *Memory) error { return m.CreateInvite(ctx, tenantID, inv, tokenHash) })
}
func (s *Firestore) GetInvite(ctx context.Context, tenantID, id string) (*api.Invite, error) {
	return firestoreRead(s, ctx, func(m *Memory) (*api.Invite, error) { return m.GetInvite(ctx, tenantID, id) })
}
func (s *Firestore) ListInvites(ctx context.Context, tenantID string) ([]*api.Invite, error) {
	return firestoreRead(s, ctx, func(m *Memory) ([]*api.Invite, error) { return m.ListInvites(ctx, tenantID) })
}
func (s *Firestore) RevokeInvite(ctx context.Context, tenantID, id string) error {
	return s.writeErr(ctx, func(m *Memory) error { return m.RevokeInvite(ctx, tenantID, id) })
}
func (s *Firestore) CreateAuthKey(ctx context.Context, tenantID string, k *api.AuthKey, keyHash string) error {
	return s.writeErr(ctx, func(m *Memory) error { return m.CreateAuthKey(ctx, tenantID, k, keyHash) })
}
func (s *Firestore) ListAuthKeys(ctx context.Context, tenantID string) ([]*api.AuthKey, error) {
	return firestoreRead(s, ctx, func(m *Memory) ([]*api.AuthKey, error) { return m.ListAuthKeys(ctx, tenantID) })
}
func (s *Firestore) RevokeAuthKey(ctx context.Context, tenantID, id string) error {
	return s.writeErr(ctx, func(m *Memory) error { return m.RevokeAuthKey(ctx, tenantID, id) })
}
func (s *Firestore) GetSnapshot(ctx context.Context, tenantID, networkID string) (*api.Snapshot, error) {
	return firestoreRead(s, ctx, func(m *Memory) (*api.Snapshot, error) { return m.GetSnapshot(ctx, tenantID, networkID) })
}
func (s *Firestore) PutSnapshot(ctx context.Context, tenantID, networkID string, snap *api.Snapshot) error {
	return s.writeErr(ctx, func(m *Memory) error { return m.PutSnapshot(ctx, tenantID, networkID, snap) })
}
func (s *Firestore) UseNonce(ctx context.Context, nodeID, nonce string, expires time.Time) (bool, error) {
	return firestoreWrite(s, ctx, func(m *Memory) (bool, error) { return m.UseNonce(ctx, nodeID, nonce, expires) })
}
func (s *Firestore) CreateDeviceAuth(ctx context.Context, hash string, rec api.DeviceAuth) error {
	return s.writeErr(ctx, func(m *Memory) error { return m.CreateDeviceAuth(ctx, hash, rec) })
}
func (s *Firestore) GetDeviceAuthByHash(ctx context.Context, hash string) (*api.DeviceAuth, error) {
	return firestoreRead(s, ctx, func(m *Memory) (*api.DeviceAuth, error) { return m.GetDeviceAuthByHash(ctx, hash) })
}
func (s *Firestore) GetDeviceAuthByUserCode(ctx context.Context, userCode string) (*api.DeviceAuth, error) {
	return firestoreRead(s, ctx, func(m *Memory) (*api.DeviceAuth, error) { return m.GetDeviceAuthByUserCode(ctx, userCode) })
}
func (s *Firestore) UpdateDeviceAuth(ctx context.Context, hash string, fn func(*api.DeviceAuth) error) (*api.DeviceAuth, error) {
	return firestoreWrite(s, ctx, func(m *Memory) (*api.DeviceAuth, error) { return m.UpdateDeviceAuth(ctx, hash, fn) })
}
