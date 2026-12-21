package control_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/radryc/fencepost/pkg/api"
	"github.com/radryc/fencepost/pkg/client"
	"github.com/radryc/fencepost/pkg/control"
	"github.com/radryc/fencepost/pkg/keys"
	"github.com/radryc/fencepost/pkg/store"
	"github.com/radryc/fencepost/pkg/transparency"
)

func TestTransparencyLogRecordsRegisterAndRevoke(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	cfg := control.DefaultConfig()
	cfg.AdminToken = "transparency-admin"
	cfg.TransparencyKeyFile = filepath.Join(dir, "transparency.key")
	cfg.TransparencyLogFile = filepath.Join(dir, "transparency.jsonl")
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	srv := control.NewServer(cfg, store.NewMemory())
	ts := httptest.NewServer(srv)
	defer ts.Close()

	admin := client.NewAdmin(ts.URL, cfg.AdminToken)
	maxEndpoints := 2
	if _, err := admin.CreateTenant(ctx, api.CreateTenantRequest{Slug: "acme", MaxEndpoints: &maxEndpoints}); err != nil {
		t.Fatal(err)
	}
	inv, err := admin.CreateInvite(ctx, "acme", api.CreateInviteRequest{MaxUses: 2})
	if err != nil {
		t.Fatal(err)
	}
	id, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	nodeClient := client.New(ts.URL, id)
	if _, err := nodeClient.Register(ctx, &api.RegisterRequest{
		Hostname: "laptop", MachineKey: id.MachinePublic, NodeKey: id.NodePublic, DiscoKey: id.DiscoPublic,
		NodeID: id.NodeID, OS: api.OSLinux, InviteToken: inv.Token,
	}); err != nil {
		t.Fatal(err)
	}
	anon := client.New(ts.URL, nil)
	keyInfo, err := anon.TransparencyKey(ctx)
	if err != nil || keyInfo.PublicKey == "" || keyInfo.Algorithm != "Ed25519" {
		t.Fatalf("transparency key = %+v err=%v", keyInfo, err)
	}
	resp, err := anon.TransparencyLog(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	if resp.PublicKey != keyInfo.PublicKey || len(resp.Entries) != 1 {
		t.Fatalf("after register log = %+v", resp)
	}
	if resp.Entries[0].Action != transparency.ActionRegister || resp.Entries[0].NodeID != id.NodeID || resp.Entries[0].NodeKey != id.NodePublic {
		t.Fatalf("register entry = %+v", resp.Entries[0])
	}
	pub, err := transparency.DecodePublicKey(resp.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := transparency.Verify(resp.Entries, pub); err != nil {
		t.Fatal(err)
	}
	// Well-known discovery advertises the transparency endpoint/key.
	raw, err := http.Get(ts.URL + "/.well-known/fencepost")
	if err != nil {
		t.Fatal(err)
	}
	var wk api.WellKnown
	if err := json.NewDecoder(raw.Body).Decode(&wk); err != nil {
		t.Fatal(err)
	}
	raw.Body.Close()
	if wk.TransparencyKey != keyInfo.PublicKey || wk.TransparencyURL == "" {
		t.Fatalf("well-known transparency fields = %+v", wk)
	}

	if err := admin.DeleteNode(ctx, "acme", id.NodeID); err != nil {
		t.Fatal(err)
	}
	resp, err = anon.TransparencyLog(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Entries) != 2 || resp.Entries[1].Action != transparency.ActionRevoke || resp.Entries[1].PrevHash != resp.Entries[0].Hash {
		t.Fatalf("after revoke log = %+v", resp.Entries)
	}
	if err := transparency.Verify(resp.Entries, pub); err != nil {
		t.Fatalf("verify full chain: %v", err)
	}
	partial, err := anon.TransparencyLog(ctx, 1)
	if err != nil || len(partial.Entries) != 1 || partial.Entries[0].Index != 1 {
		t.Fatalf("since=1 log = %+v err=%v", partial, err)
	}
}
