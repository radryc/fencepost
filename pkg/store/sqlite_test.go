package store

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/radryc/fencepost/pkg/api"
)

func TestSQLitePersistsAcrossReopen(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "control.db")

	st, err := OpenSQLite(path)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	tenant := mustTenant(t, st, "acme", 2)
	now := time.Now().UTC()
	tokenHash := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	if err := st.CreateInvite(ctx, "acme", &api.Invite{
		TenantID: "acme", NetworkID: "default", Role: api.RoleMember, MaxUses: 2,
		ExpiresAt: now.Add(time.Hour), CreatedAt: now,
	}, tokenHash); err != nil {
		t.Fatalf("CreateInvite: %v", err)
	}

	res, err := st.RegisterNode(ctx, RegisterNodeRequest{
		TenantID:   "acme",
		Node:       &api.Node{ID: "node1", MachineKey: "machine-1", NodeKey: "nk", DiscoKey: "dk", Hostname: "laptop"},
		InviteHash: tokenHash,
		Now:        now,
	})
	if err != nil {
		t.Fatalf("RegisterNode: %v", err)
	}
	if res.Node.IPv4 != "100.120.0.1" || res.Tenant.MaxEndpoints != 2 {
		t.Fatalf("unexpected registration result: %+v", res)
	}
	if tenant.DefaultNetworkID != "default" {
		t.Fatalf("tenant default network = %q", tenant.DefaultNetworkID)
	}
	if _, err := st.Heartbeat(ctx, "acme", "node1", "v1", &api.PathSummary{Type: "lan", RTTMs: 2}, now.Add(time.Second)); err != nil {
		t.Fatalf("Heartbeat: %v", err)
	}
	if fresh, err := st.UseNonce(ctx, "node1", "nonce-aaaaaaaaaaaaaaaa", now.Add(5*time.Minute)); err != nil || !fresh {
		t.Fatalf("first UseNonce = %v, %v; want true, nil", fresh, err)
	}
	snap := &api.Snapshot{
		ETag: "1:0:0", NetmapVersion: 1,
		Network: api.NetworkInfo{ID: "default", CIDR: api.DefaultCIDR, Domain: api.DefaultDomain},
		Nodes:   []api.NodeView{{ID: "node1", Hostname: "laptop", IPv4: "100.120.0.1"}},
	}
	if err := st.PutSnapshot(ctx, "acme", "default", snap); err != nil {
		t.Fatalf("PutSnapshot: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	reopened, err := OpenSQLite(path)
	if err != nil {
		t.Fatalf("reopen OpenSQLite: %v", err)
	}
	defer reopened.Close()

	gotTenant, err := reopened.GetTenant(ctx, "acme")
	if err != nil {
		t.Fatalf("GetTenant after reopen: %v", err)
	}
	if gotTenant.ActiveEndpointCount != 1 || gotTenant.MaxEndpoints != 2 {
		t.Fatalf("tenant after reopen = %+v", gotTenant)
	}
	node, err := reopened.GetNode(ctx, "acme", "node1")
	if err != nil {
		t.Fatalf("GetNode after reopen: %v", err)
	}
	if node.IPv4 != "100.120.0.1" || node.LastSeen.IsZero() {
		t.Fatalf("node after reopen = %+v", node)
	}
	inv, err := reopened.GetInvite(ctx, "acme", tokenHash)
	if err != nil {
		t.Fatalf("GetInvite after reopen: %v", err)
	}
	if inv.Uses != 1 {
		t.Fatalf("invite uses after reopen = %d, want 1", inv.Uses)
	}
	if fresh, err := reopened.UseNonce(ctx, "node1", "nonce-aaaaaaaaaaaaaaaa", now.Add(5*time.Minute)); err != nil || fresh {
		t.Fatalf("replayed nonce after reopen = %v, %v; want false, nil", fresh, err)
	}
	gotSnap, err := reopened.GetSnapshot(ctx, "acme", "default")
	if err != nil {
		t.Fatalf("GetSnapshot after reopen: %v", err)
	}
	if gotSnap == nil || gotSnap.ETag != "1:0:0" || len(gotSnap.Nodes) != 1 {
		t.Fatalf("snapshot after reopen = %+v", gotSnap)
	}

	// Deleting a node persists the decremented count and version bumps.
	if _, _, err := reopened.DeleteNode(ctx, "acme", "node1"); err != nil {
		t.Fatalf("DeleteNode: %v", err)
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}
	final, err := OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	defer final.Close()
	gotTenant, err = final.GetTenant(ctx, "acme")
	if err != nil {
		t.Fatal(err)
	}
	if gotTenant.ActiveEndpointCount != 0 {
		t.Fatalf("active count after delete+reopen = %d, want 0", gotTenant.ActiveEndpointCount)
	}
	net, err := final.GetNetwork(ctx, "acme", "default")
	if err != nil {
		t.Fatal(err)
	}
	if net.KeyEpoch != 1 || net.NetmapVersion == 0 {
		t.Fatalf("network versions after delete = keyEpoch:%d netmapVersion:%d", net.KeyEpoch, net.NetmapVersion)
	}
}

func TestSQLiteReapingPersistsEvenWhenQuotaRejects(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "control.db")
	st, err := OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	mustTenant(t, st, "acme", 2)
	mustReusableKey(t, st, "acme", "hash-eph", true, nil)
	t0 := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)

	podReq := nodeReq("acme", "pod", "machine-pod", "hash-eph", t0)
	podReq.Node.Ephemeral = true
	podReq.Node.LeaseTTLSeconds = 60
	if _, err := st.RegisterNode(ctx, podReq); err != nil {
		t.Fatalf("register pod: %v", err)
	}
	keepReq := nodeReq("acme", "keep", "machine-keep", "hash-eph", t0)
	if _, err := st.RegisterNode(ctx, keepReq); err != nil {
		t.Fatalf("register keep: %v", err)
	}
	// Gracefully lower the cap below current usage (existing nodes stay up).
	if _, err := st.UpdateTenant(ctx, "acme", func(t *api.Tenant) error {
		t.MaxEndpoints = 1
		return nil
	}); err != nil {
		t.Fatalf("UpdateTenant: %v", err)
	}
	// At t0+2m the ephemeral pod is expired. Registration reaps it, but the
	// persistent node still fills the lowered cap, so enrollment is rejected.
	_, err = st.RegisterNode(ctx, nodeReq("acme", "new", "machine-new", "hash-eph", t0.Add(2*time.Minute)))
	var apiErr *api.Error
	if !errors.As(err, &apiErr) || apiErr.Code != "tenant_endpoint_quota_exceeded" {
		t.Fatalf("expected quota error after reaping, got %v", err)
	}
	if _, err := st.GetNode(ctx, "acme", "pod"); err == nil {
		t.Fatal("expired pod should have been reaped despite quota rejection")
	}
	if _, err := st.GetNode(ctx, "acme", "keep"); err != nil {
		t.Fatalf("persistent node missing: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if _, err := reopened.GetNode(ctx, "acme", "pod"); err == nil {
		t.Fatal("reaped pod resurrected after reopen")
	}
	tenant, err := reopened.GetTenant(ctx, "acme")
	if err != nil {
		t.Fatal(err)
	}
	if tenant.ActiveEndpointCount != 1 {
		t.Fatalf("activeEndpointCount after quota-rejected reap = %d, want 1", tenant.ActiveEndpointCount)
	}
	net, err := reopened.GetNetwork(ctx, "acme", "default")
	if err != nil {
		t.Fatal(err)
	}
	// register pod (v1), register keep (v2), reap pod (v3); rejected
	// enrollment must not bump beyond the reap.
	if net.NetmapVersion != 3 {
		t.Fatalf("netmapVersion = %d, want 3", net.NetmapVersion)
	}
}

func TestSQLiteAuthKeySingleUseAndValidationErrors(t *testing.T) {
	ctx := context.Background()
	st, err := OpenSQLite(filepath.Join(t.TempDir(), "control.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	mustTenant(t, st, "acme", 2)
	key := &api.AuthKey{
		TenantID:  "acme",
		NetworkID: "default",
		Reusable:  false,
		Tags:      []string{"tag:ci"},
		ExpiresAt: time.Now().UTC().Add(time.Hour),
		CreatedAt: time.Now().UTC(),
	}
	if err := st.CreateAuthKey(ctx, "acme", key, "hash-once"); err != nil {
		t.Fatalf("CreateAuthKey: %v", err)
	}
	now := time.Now().UTC()
	res, err := st.RegisterNode(ctx, nodeReq("acme", "n1", "machine-n1", "hash-once", now))
	if err != nil {
		t.Fatalf("register with single-use key: %v", err)
	}
	if len(res.Node.Tags) != 1 || res.Node.Tags[0] != "tag:ci" {
		t.Fatalf("inherited tags = %v", res.Node.Tags)
	}
	// The non-reusable key is revoked on first use.
	if _, err := st.RegisterNode(ctx, nodeReq("acme", "n2", "machine-n2", "hash-once", now)); err == nil {
		t.Fatal("reused single-use auth key was accepted")
	} else if e, ok := err.(*api.Error); !ok || e.Code != "invalid_auth_key" {
		t.Fatalf("unexpected error for reused key: %v", err)
	}
	keys, err := st.ListAuthKeys(ctx, "acme")
	if err != nil || len(keys) != 1 || !keys[0].Revoked {
		t.Fatalf("auth keys after single use = %+v, err=%v", keys, err)
	}
	if err := st.RevokeAuthKey(ctx, "acme", "hash-once"); err != nil {
		t.Fatalf("RevokeAuthKey idempotent: %v", err)
	}
	if err := st.RevokeInvite(ctx, "acme", "does-not-exist"); err == nil {
		t.Fatal("expected missing invite revoke error")
	}
	if _, err := st.GetTenant(ctx, "nope"); err == nil {
		t.Fatal("expected missing tenant error")
	} else if e, ok := err.(*api.Error); !ok || e.Code != "not_found" {
		t.Fatalf("unexpected missing tenant error: %v", err)
	}
}

func TestSQLiteSnapshotAndPolicyVersions(t *testing.T) {
	ctx := context.Background()
	st, err := OpenSQLite(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	mustTenant(t, st, "acme", 1)
	if snap, err := st.GetSnapshot(ctx, "acme", "default"); err != nil || snap != nil {
		t.Fatalf("empty snapshot = %+v, err=%v", snap, err)
	}
	net, err := st.PutPolicy(ctx, "acme", "default", json.RawMessage(`{"acls":[]}`))
	if err != nil {
		t.Fatalf("PutPolicy: %v", err)
	}
	if net.PolicyVersion != 1 || string(net.PolicyJSON) != `{"acls":[]}` {
		t.Fatalf("policy update = %+v", net)
	}
	updated, err := st.UpdateNetwork(ctx, "acme", "default", func(n *api.Network) error {
		n.Domain = "corp.internal"
		return nil
	})
	if err != nil {
		t.Fatalf("UpdateNetwork: %v", err)
	}
	if updated.Domain != "corp.internal" || updated.ID != "default" || updated.TenantID != "acme" {
		t.Fatalf("updated network = %+v", updated)
	}
	versionBefore := updated.NetmapVersion
	rec, err := st.PutDNSRecord(ctx, "acme", "default", api.DNSRecord{
		ID: "rec1", Name: "alias.fp.internal", TargetNodeID: "n1", TargetIPv4: "100.120.0.5",
	})
	if err != nil {
		t.Fatalf("PutDNSRecord: %v", err)
	}
	if rec.ID != "rec1" || rec.Name != "alias.fp.internal" {
		t.Fatalf("stored dns record = %+v", rec)
	}
	recs, err := st.ListDNSRecords(ctx, "acme", "default")
	if err != nil || len(recs) != 1 || recs[0].ID != "rec1" {
		t.Fatalf("ListDNSRecords = %+v, err=%v", recs, err)
	}
	netAfter, err := st.GetNetwork(ctx, "acme", "default")
	if err != nil {
		t.Fatal(err)
	}
	if netAfter.NetmapVersion != versionBefore+1 {
		t.Fatalf("netmapVersion after DNS record = %d, want %d", netAfter.NetmapVersion, versionBefore+1)
	}
	if err := st.DeleteDNSRecord(ctx, "acme", "default", "rec1"); err != nil {
		t.Fatalf("DeleteDNSRecord: %v", err)
	}
	if err := st.DeleteDNSRecord(ctx, "acme", "default", "rec1"); err == nil {
		t.Fatal("expected deleting missing DNS record to fail")
	} else if e, ok := err.(*api.Error); !ok || e.Code != "not_found" {
		t.Fatalf("unexpected missing DNS record error: %v", err)
	}
}
