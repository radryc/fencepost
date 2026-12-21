package store

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/radryc/fencepost/pkg/api"
)

func TestMonoFSPersistsAcrossReopen(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "control.json")
	st, err := NewMonoFS(path)
	if err != nil {
		t.Fatalf("NewMonoFS: %v", err)
	}
	mustTenant(t, st, "acme", 2)
	mustReusableKey(t, st, "acme", "hash-key", false, []string{"tag:server"})
	if _, err := st.PutMember(ctx, "acme", api.Member{UID: "alice", Email: "alice@example.com", Role: api.RoleTenantAdmin}); err != nil {
		t.Fatalf("PutMember: %v", err)
	}
	now := time.Now().UTC()
	if err := st.CreateInvite(ctx, "acme", &api.Invite{
		Role: api.RoleMember, MaxUses: 2, ExpiresAt: now.Add(time.Hour), CreatedAt: now,
	}, "invite-hash"); err != nil {
		t.Fatalf("CreateInvite: %v", err)
	}
	node := nodeReq("acme", "node1", "machine-1", "hash-key", now)
	node.Node.Tags = []string{"tag:ignored"}
	res, err := st.RegisterNode(ctx, node)
	if err != nil {
		t.Fatalf("RegisterNode: %v", err)
	}
	if len(res.Node.Tags) != 1 || res.Node.Tags[0] != "tag:server" {
		t.Fatalf("node tags = %v, want auth key tag", res.Node.Tags)
	}
	if _, err := st.Heartbeat(ctx, "acme", "node1", "v1", &api.PathSummary{Type: "lan", RTTMs: 2}, now.Add(time.Second)); err != nil {
		t.Fatalf("Heartbeat: %v", err)
	}
	if fresh, err := st.UseNonce(ctx, "node1", "nonce-1234567890abcdef", now.Add(5*time.Minute)); err != nil || !fresh {
		t.Fatalf("UseNonce = %v, %v", fresh, err)
	}
	if err := st.CreateDeviceAuth(ctx, "devhash", api.DeviceAuth{
		UserCode: "ABCD-EFGH", MachineKey: "mk", Status: "pending",
		ExpiresAt: now.Add(10 * time.Minute), CreatedAt: now,
	}); err != nil {
		t.Fatalf("CreateDeviceAuth: %v", err)
	}
	if _, err := st.PutDNSRecord(ctx, "acme", "default", api.DNSRecord{ID: "r1", Name: "alias.fp.internal", TargetIPv4: "100.120.0.1"}); err != nil {
		t.Fatalf("PutDNSRecord: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("monofs file mode = %o, want 600", info.Mode().Perm())
	}

	reopened, err := NewMonoFS(path)
	if err != nil {
		t.Fatalf("reopen NewMonoFS: %v", err)
	}
	defer reopened.Close()
	tenant, err := reopened.GetTenant(ctx, "acme")
	if err != nil {
		t.Fatalf("GetTenant: %v", err)
	}
	if tenant.ActiveEndpointCount != 1 || tenant.MaxEndpoints != 2 {
		t.Fatalf("tenant = %+v", tenant)
	}
	gotNode, err := reopened.GetNode(ctx, "acme", "node1")
	if err != nil {
		t.Fatalf("GetNode: %v", err)
	}
	if gotNode.IPv4 != "100.120.0.1" || len(gotNode.Tags) != 1 || gotNode.Tags[0] != "tag:server" {
		t.Fatalf("node = %+v", gotNode)
	}
	member, err := reopened.GetMember(ctx, "acme", "alice")
	if err != nil || member.Role != api.RoleTenantAdmin {
		t.Fatalf("member = %+v, %v", member, err)
	}
	inv, err := reopened.GetInvite(ctx, "acme", "invite-hash")
	if err != nil || inv.MaxUses != 2 {
		t.Fatalf("invite = %+v, %v", inv, err)
	}
	if keys, err := reopened.ListAuthKeys(ctx, "acme"); err != nil || len(keys) != 1 {
		t.Fatalf("auth keys = %+v, %v", keys, err)
	}
	if recs, err := reopened.ListDNSRecords(ctx, "acme", "default"); err != nil || len(recs) != 1 {
		t.Fatalf("dns records = %+v, %v", recs, err)
	}
	if fresh, err := reopened.UseNonce(ctx, "node1", "nonce-1234567890abcdef", now.Add(5*time.Minute)); err != nil || fresh {
		t.Fatalf("replayed nonce after reopen = %v, %v; want false, nil", fresh, err)
	}
	if rec, err := reopened.GetDeviceAuthByUserCode(ctx, "abcd-efgh"); err != nil || rec.DeviceCodeHash != "devhash" {
		t.Fatalf("device auth after reopen = %+v, %v", rec, err)
	}
}

func TestMonoFSRejectsCorruptFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(path, []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewMonoFS(path); err == nil {
		t.Fatal("expected corrupt monofs file to fail")
	}
}
