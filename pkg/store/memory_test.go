package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/radryc/fencepost/pkg/api"
)

type storeFactory struct {
	name string
	open func(t *testing.T) Store
}

func storeFactories() []storeFactory {
	return []storeFactory{
		{name: "memory", open: func(t *testing.T) Store { return NewMemory() }},
		{name: "sqlite", open: func(t *testing.T) Store {
			st, err := OpenSQLite(filepath.Join(t.TempDir(), "control.db"))
			if err != nil {
				t.Fatalf("OpenSQLite: %v", err)
			}
			t.Cleanup(func() { _ = st.Close() })
			return st
		}},
		{name: "monofs", open: func(t *testing.T) Store {
			st, err := NewMonoFS(filepath.Join(t.TempDir(), "control.json"))
			if err != nil {
				t.Fatalf("NewMonoFS: %v", err)
			}
			t.Cleanup(func() { _ = st.Close() })
			return st
		}},
		{name: "firestore", open: func(t *testing.T) Store {
			_, ts := newFakeFirestore(t)
			st, err := OpenFirestore(FirestoreOptions{ProjectID: "test", BaseURL: ts.URL, HTTPClient: ts.Client()})
			if err != nil {
				t.Fatalf("OpenFirestore: %v", err)
			}
			t.Cleanup(func() { _ = st.Close() })
			return st
		}},
	}
}

func runStoreTests(t *testing.T, fn func(t *testing.T, st Store)) {
	for _, sf := range storeFactories() {
		t.Run(sf.name, func(t *testing.T) {
			fn(t, sf.open(t))
		})
	}
}

func mustTenant(t *testing.T, st Store, slug string, maxEndpoints int) *api.Tenant {
	t.Helper()
	now := time.Now().UTC()
	tenant := &api.Tenant{
		ID:               slug,
		Slug:             slug,
		Name:             slug,
		Status:           api.StatusActive,
		MaxEndpoints:     maxEndpoints,
		MaxNetworks:      1,
		DefaultNetworkID: "default",
		CreatedAt:        now,
		UpdatedAt:        now,
	}
	net := &api.Network{
		ID:                   "default",
		TenantID:             slug,
		Name:                 "default",
		CIDR:                 api.DefaultCIDR,
		Domain:               api.DefaultDomain,
		MagicDNSIP:           api.DefaultMagicDNSIP,
		MaxOfflineCacheHours: 24,
		PolicyJSON:           json.RawMessage(`{"acls":[]}`),
		CreatedAt:            now,
		UpdatedAt:            now,
	}
	if err := st.CreateTenant(context.Background(), tenant, net); err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	return tenant
}

func mustReusableKey(t *testing.T, st Store, tenantID, hash string, ephemeral bool, tags []string) {
	t.Helper()
	now := time.Now().UTC()
	key := &api.AuthKey{
		ID:        hash,
		TenantID:  tenantID,
		NetworkID: "default",
		Reusable:  true,
		Ephemeral: ephemeral,
		Tags:      tags,
		ExpiresAt: now.Add(time.Hour),
		CreatedAt: now,
	}
	if err := st.CreateAuthKey(context.Background(), tenantID, key, hash); err != nil {
		t.Fatalf("CreateAuthKey: %v", err)
	}
}

func TestDeviceAuthCRUD(t *testing.T) {
	runStoreTests(t, func(t *testing.T, st Store) {
		ctx := context.Background()
		now := time.Now().UTC()
		rec := api.DeviceAuth{
			UserCode: "ABCD-EFGH", MachineKey: "mk", Status: "pending",
			ExpiresAt: now.Add(10 * time.Minute), CreatedAt: now,
		}
		if err := st.CreateDeviceAuth(ctx, "hash1", rec); err != nil {
			t.Fatalf("CreateDeviceAuth: %v", err)
		}
		if err := st.CreateDeviceAuth(ctx, "hash1", rec); err == nil {
			t.Fatal("expected duplicate device auth conflict")
		}
		got, err := st.GetDeviceAuthByHash(ctx, "hash1")
		if err != nil || got.DeviceCodeHash != "hash1" || got.Status != "pending" {
			t.Fatalf("GetDeviceAuthByHash = %+v, %v", got, err)
		}
		if byCode, err := st.GetDeviceAuthByUserCode(ctx, "abcd-efgh"); err != nil || byCode.DeviceCodeHash != "hash1" {
			t.Fatalf("GetDeviceAuthByUserCode = %+v, %v", byCode, err)
		}
		updated, err := st.UpdateDeviceAuth(ctx, "hash1", func(d *api.DeviceAuth) error {
			d.Status = "approved"
			d.TenantID = "acme"
			d.GrantIssued = true
			return nil
		})
		if err != nil || updated.Status != "approved" || updated.TenantID != "acme" || !updated.GrantIssued {
			t.Fatalf("UpdateDeviceAuth = %+v, %v", updated, err)
		}
		if _, err := st.GetDeviceAuthByHash(ctx, "missing"); err == nil {
			t.Fatal("expected missing device auth error")
		}
		if _, err := st.GetDeviceAuthByUserCode(ctx, "ZZZZ-ZZZZ"); err == nil {
			t.Fatal("expected missing user code error")
		}
		if _, err := st.UpdateDeviceAuth(ctx, "missing", func(*api.DeviceAuth) error { return nil }); err == nil {
			t.Fatal("expected missing update error")
		}
	})
}

func TestMembersCRUD(t *testing.T) {
	runStoreTests(t, func(t *testing.T, st Store) {
		ctx := context.Background()
		mustTenant(t, st, "acme", 2)
		if members, err := st.ListMembers(ctx, "acme"); err != nil || len(members) != 0 {
			t.Fatalf("ListMembers empty = %v, %v", members, err)
		}
		if _, err := st.ListMembers(ctx, "missing"); err == nil {
			t.Fatal("expected missing tenant error")
		}
		added, err := st.PutMember(ctx, "acme", api.Member{UID: "u1", Email: "Alice@Example.com", Role: api.RoleTenantAdmin})
		if err != nil {
			t.Fatalf("PutMember: %v", err)
		}
		if added.TenantID != "acme" || added.AddedAt.IsZero() || added.Role != api.RoleTenantAdmin {
			t.Fatalf("added member = %+v", added)
		}
		updated, err := st.PutMember(ctx, "acme", api.Member{UID: "u1", Email: "alice@example.com", Role: api.RoleMember})
		if err != nil {
			t.Fatal(err)
		}
		if !updated.AddedAt.Equal(added.AddedAt) {
			t.Fatalf("AddedAt changed on update: %v -> %v", added.AddedAt, updated.AddedAt)
		}
		if updated.Role != api.RoleMember || updated.Email != "alice@example.com" {
			t.Fatalf("updated member = %+v", updated)
		}
		got, err := st.GetMember(ctx, "acme", "u1")
		if err != nil || got.Role != api.RoleMember {
			t.Fatalf("GetMember = %+v, %v", got, err)
		}
		if _, err := st.PutMember(ctx, "acme", api.Member{UID: "", Role: api.RoleMember}); err == nil {
			t.Fatal("expected empty UID rejection")
		}
		if err := st.DeleteMember(ctx, "acme", "u1"); err != nil {
			t.Fatal(err)
		}
		if err := st.DeleteMember(ctx, "acme", "u1"); err == nil {
			t.Fatal("expected missing member delete error")
		}
		if _, err := st.GetMember(ctx, "acme", "u1"); err == nil {
			t.Fatal("expected missing member error")
		}
	})
}

func nodeReq(tenantID, nodeID, machineKey, hash string, now time.Time) RegisterNodeRequest {
	return RegisterNodeRequest{
		TenantID:    tenantID,
		Node:        &api.Node{ID: nodeID, MachineKey: machineKey, NodeKey: "nk-" + nodeID, DiscoKey: "dk-" + nodeID, Hostname: nodeID},
		AuthKeyHash: hash,
		Now:         now,
	}
}

func TestRegisterQuotaAndReRegistration(t *testing.T) {
	runStoreTests(t, func(t *testing.T, st Store) {
		ctx := context.Background()
		mustTenant(t, st, "acme", 2)
		mustReusableKey(t, st, "acme", "hash-key", false, nil)
		now := time.Now().UTC()

		res1, err := st.RegisterNode(ctx, nodeReq("acme", "node1", "machine-1", "hash-key", now))
		if err != nil {
			t.Fatalf("register node1: %v", err)
		}
		if !res1.Created || res1.Node.IPv4 != "100.120.0.1" {
			t.Fatalf("node1 = created:%v ip:%s, want created true and 100.120.0.1", res1.Created, res1.Node.IPv4)
		}
		res2, err := st.RegisterNode(ctx, nodeReq("acme", "node2", "machine-2", "hash-key", now))
		if err != nil {
			t.Fatalf("register node2: %v", err)
		}
		if res2.Node.IPv4 != "100.120.0.2" {
			t.Fatalf("node2 ip = %s, want 100.120.0.2", res2.Node.IPv4)
		}
		if res2.Tenant.ActiveEndpointCount != 2 {
			t.Fatalf("activeEndpointCount = %d, want 2", res2.Tenant.ActiveEndpointCount)
		}

		// Third node must be rejected by the quota with structured fields.
		_, err = st.RegisterNode(ctx, nodeReq("acme", "node3", "machine-3", "hash-key", now))
		var apiErr *api.Error
		if !errors.As(err, &apiErr) {
			t.Fatalf("expected *api.Error, got %v", err)
		}
		if apiErr.Status != 403 || apiErr.Code != "tenant_endpoint_quota_exceeded" {
			t.Fatalf("error = %+v, want 403 tenant_endpoint_quota_exceeded", apiErr)
		}
		if apiErr.Used == nil || *apiErr.Used != 2 || apiErr.Limit == nil || *apiErr.Limit != 2 {
			t.Fatalf("quota error fields used=%v limit=%v, want 2/2", apiErr.Used, apiErr.Limit)
		}

		// Re-registering node1 with the same MachineKey and no credential reuses
		// its slot and preserves its IPv4.
		reReq := RegisterNodeRequest{
			TenantID: "acme",
			Node:     &api.Node{ID: "node1", MachineKey: "machine-1", NodeKey: "nk-new", DiscoKey: "dk-new", Tags: []string{"tag:evil"}, Endpoints: []string{"192.168.1.2:41820"}},
			Now:      now.Add(time.Minute),
		}
		res1b, err := st.RegisterNode(ctx, reReq)
		if err != nil {
			t.Fatalf("re-register node1: %v", err)
		}
		if res1b.Created {
			t.Fatal("re-registration should not report Created")
		}
		if res1b.Node.IPv4 != "100.120.0.1" {
			t.Fatalf("re-registered IPv4 = %s, want 100.120.0.1", res1b.Node.IPv4)
		}
		if res1b.Tenant.ActiveEndpointCount != 2 {
			t.Fatalf("activeEndpointCount after re-register = %d, want 2", res1b.Tenant.ActiveEndpointCount)
		}
		if res1b.Node.NodeKey != "nk-new" || len(res1b.Node.Endpoints) != 1 {
			t.Fatalf("re-registration did not refresh keys/endpoints: %+v", res1b.Node)
		}
		if len(res1b.Node.Tags) != 0 {
			t.Fatalf("re-registration allowed self-asserted tags: %v", res1b.Node.Tags)
		}

		// A different MachineKey cannot hijack the same node ID.
		badReq := nodeReq("acme", "node1", "machine-evil", "", now.Add(2*time.Minute))
		if _, err := st.RegisterNode(ctx, badReq); err == nil {
			t.Fatal("expected conflict for different MachineKey on same node ID")
		} else if e, ok := err.(*api.Error); !ok || e.Status != 409 || e.Code != "node_key_conflict" {
			t.Fatalf("unexpected error: %v", err)
		}

		// Revoking node2 frees its slot immediately.
		if _, tenant, err := st.DeleteNode(ctx, "acme", "node2"); err != nil {
			t.Fatalf("DeleteNode: %v", err)
		} else if tenant.ActiveEndpointCount != 1 {
			t.Fatalf("activeEndpointCount after revoke = %d, want 1", tenant.ActiveEndpointCount)
		}
		res3, err := st.RegisterNode(ctx, nodeReq("acme", "node3", "machine-3", "hash-key", now.Add(3*time.Minute)))
		if err != nil {
			t.Fatalf("register node3 after revoke: %v", err)
		}
		if res3.Node.IPv4 == "100.120.0.2" {
			t.Fatal("freed IPv4 should become available again")
		}
	})
}

func TestQuotaConcurrentRace(t *testing.T) {
	runStoreTests(t, func(t *testing.T, st Store) {
		ctx := context.Background()
		mustTenant(t, st, "race", 3)
		mustReusableKey(t, st, "race", "hash-race", false, nil)

		const workers = 24
		now := time.Now().UTC()
		var wg sync.WaitGroup
		var mu sync.Mutex
		success := 0
		quotaRejected := 0
		otherErr := 0
		ips := make(map[string]bool)
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				id := fmt.Sprintf("n%02d", i)
				res, err := st.RegisterNode(ctx, nodeReq("race", id, "machine-"+id, "hash-race", now))
				mu.Lock()
				defer mu.Unlock()
				if err != nil {
					var e *api.Error
					if errors.As(err, &e) && e.Code == "tenant_endpoint_quota_exceeded" {
						quotaRejected++
					} else {
						otherErr++
						t.Errorf("unexpected error: %v", err)
					}
					return
				}
				if res.Node.IPv4 == "" {
					t.Errorf("empty IP")
				}
				if ips[res.Node.IPv4] {
					t.Errorf("duplicate IPv4 %s", res.Node.IPv4)
				}
				ips[res.Node.IPv4] = true
				success++
			}(i)
		}
		wg.Wait()
		if success != 3 || quotaRejected != workers-3 || otherErr != 0 {
			t.Fatalf("success=%d quotaRejected=%d otherErr=%d, want 3/%d/0", success, quotaRejected, otherErr, workers-3)
		}
		tenant, err := st.GetTenant(ctx, "race")
		if err != nil {
			t.Fatal(err)
		}
		if tenant.ActiveEndpointCount != 3 {
			t.Fatalf("activeEndpointCount = %d, want 3", tenant.ActiveEndpointCount)
		}
		nodes, err := st.ListNodes(ctx, "race", "")
		if err != nil {
			t.Fatal(err)
		}
		if len(nodes) != 3 {
			t.Fatalf("node count = %d, want 3", len(nodes))
		}
	})
}

func TestEphemeralReapingAndZeroQuota(t *testing.T) {
	runStoreTests(t, func(t *testing.T, st Store) {
		ctx := context.Background()
		mustTenant(t, st, "eph", 1)
		mustReusableKey(t, st, "eph", "hash-eph", true, nil)

		t0 := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
		req := nodeReq("eph", "pod", "machine-pod", "hash-eph", t0)
		req.Node.Ephemeral = true
		req.Node.LeaseTTLSeconds = 60
		if _, err := st.RegisterNode(ctx, req); err != nil {
			t.Fatalf("register ephemeral node: %v", err)
		}

		// Before expiry the slot is still occupied.
		if _, err := st.RegisterNode(ctx, nodeReq("eph", "laptop", "machine-laptop", "hash-eph", t0.Add(30*time.Second))); err == nil {
			t.Fatal("expected quota rejection while ephemeral lease is active")
		}

		// After lease expiry the ephemeral node is reaped inside the registration
		// transaction and the persistent node gets the freed slot.
		req2 := nodeReq("eph", "laptop", "machine-laptop", "hash-eph", t0.Add(2*time.Minute))
		req2.Node.Ephemeral = false
		res, err := st.RegisterNode(ctx, req2)
		if err != nil {
			t.Fatalf("register after ephemeral expiry: %v", err)
		}
		if res.Tenant.ActiveEndpointCount != 1 {
			t.Fatalf("active count = %d, want 1", res.Tenant.ActiveEndpointCount)
		}
		if _, err := st.GetNode(ctx, "eph", "pod"); err == nil {
			t.Fatal("expired ephemeral node should have been reaped")
		}
		if _, err := st.GetNode(ctx, "eph", "laptop"); err != nil {
			t.Fatalf("laptop node missing: %v", err)
		}

		// maxEndpoints=0 blocks every new enrollment.
		mustTenant(t, st, "blocked", 0)
		mustReusableKey(t, st, "blocked", "hash-blocked", false, nil)
		_, err = st.RegisterNode(ctx, nodeReq("blocked", "n1", "machine-n1", "hash-blocked", t0))
		if e, ok := err.(*api.Error); !ok || e.Code != "tenant_endpoint_quota_exceeded" || e.Limit == nil || *e.Limit != 0 {
			t.Fatalf("expected zero-quota rejection with limit 0, got %v", err)
		}
	})
}

func TestSuspendedTenantAndPresenceIsolation(t *testing.T) {
	runStoreTests(t, func(t *testing.T, st Store) {
		ctx := context.Background()
		mustTenant(t, st, "susp", 1)
		mustReusableKey(t, st, "susp", "hash-susp", false, nil)
		now := time.Now().UTC()
		if _, err := st.RegisterNode(ctx, nodeReq("susp", "n1", "machine-n1", "hash-susp", now)); err != nil {
			t.Fatal(err)
		}
		if _, err := st.UpdateTenant(ctx, "susp", func(t *api.Tenant) error {
			t.Status = api.StatusSuspended
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		// Existing node can still refresh.
		if _, err := st.RegisterNode(ctx, RegisterNodeRequest{
			TenantID: "susp",
			Node:     &api.Node{ID: "n1", MachineKey: "machine-n1", NodeKey: "nk", DiscoKey: "dk"},
			Now:      now.Add(time.Minute),
		}); err != nil {
			t.Fatalf("existing node refresh under suspended tenant: %v", err)
		}
		// New enrollment rejected.
		if _, err := st.RegisterNode(ctx, nodeReq("susp", "n2", "machine-n2", "hash-susp", now.Add(time.Minute))); err == nil {
			t.Fatal("expected suspended rejection")
		} else if e, ok := err.(*api.Error); !ok || e.Code != "tenant_suspended" {
			t.Fatalf("unexpected error: %v", err)
		}
	})
}

func TestHeartbeatPopsPunchesAndKeepsNetmapVersion(t *testing.T) {
	runStoreTests(t, func(t *testing.T, st Store) {
		ctx := context.Background()
		mustTenant(t, st, "hb", 2)
		mustReusableKey(t, st, "hb", "hash-hb", false, nil)
		now := time.Now().UTC()
		if _, err := st.RegisterNode(ctx, nodeReq("hb", "a", "machine-a", "hash-hb", now)); err != nil {
			t.Fatal(err)
		}
		rb, err := st.RegisterNode(ctx, nodeReq("hb", "b", "machine-b", "hash-hb", now))
		if err != nil {
			t.Fatal(err)
		}
		versionBefore := rb.Network.NetmapVersion

		p := &api.Punch{FromNodeID: "a", PunchID: "p1", Endpoints: []string{"1.2.3.4:41820"}, ExpiresAt: now.Add(2 * time.Minute)}
		if _, err := st.AddPunch(ctx, "hb", "b", p, now); err != nil {
			t.Fatal(err)
		}
		hb, err := st.Heartbeat(ctx, "hb", "b", "0.1.0", &api.PathSummary{Type: "lan", RTTMs: 2}, now.Add(time.Second))
		if err != nil {
			t.Fatal(err)
		}
		if len(hb.PendingPunches) != 1 || hb.PendingPunches[0].PunchID != "p1" {
			t.Fatalf("first heartbeat punches = %+v, want p1", hb.PendingPunches)
		}
		if hb.Network.NetmapVersion != versionBefore {
			t.Fatalf("heartbeat bumped netmapVersion %d -> %d", versionBefore, hb.Network.NetmapVersion)
		}
		hb2, err := st.Heartbeat(ctx, "hb", "b", "0.1.0", nil, now.Add(3*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		if len(hb2.PendingPunches) != 0 {
			t.Fatalf("second heartbeat replayed punches: %+v", hb2.PendingPunches)
		}
		if hb.Node.LastSeen.Before(now) {
			t.Fatal("heartbeat did not advance lastSeen")
		}
	})
}

func TestPunchQueueBoundedAndAuthKeyTags(t *testing.T) {
	runStoreTests(t, func(t *testing.T, st Store) {
		ctx := context.Background()
		mustTenant(t, st, "punch", 1)
		mustReusableKey(t, st, "punch", "hash-key", false, []string{"tag:strata-cluster"})
		now := time.Now().UTC()
		req := nodeReq("punch", "target", "machine-target", "hash-key", now)
		res, err := st.RegisterNode(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Node.Tags) != 1 || res.Node.Tags[0] != "tag:strata-cluster" {
			t.Fatalf("tags = %v, want auth-key tag", res.Node.Tags)
		}
		for i := 0; i < 12; i++ {
			p := &api.Punch{
				FromNodeID: fmt.Sprintf("src-%d", i),
				PunchID:    fmt.Sprintf("p-%d", i),
				Endpoints:  []string{"1.2.3.4:41820"},
				ExpiresAt:  now.Add(time.Duration(i+1) * time.Minute),
			}
			if _, err := st.AddPunch(ctx, "punch", "target", p, now); err != nil {
				t.Fatal(err)
			}
		}
		hb, err := st.Heartbeat(ctx, "punch", "target", "", nil, now.Add(time.Second))
		if err != nil {
			t.Fatal(err)
		}
		if len(hb.PendingPunches) != maxPendingPunches {
			t.Fatalf("pending punches = %d, want max %d", len(hb.PendingPunches), maxPendingPunches)
		}
	})
}
