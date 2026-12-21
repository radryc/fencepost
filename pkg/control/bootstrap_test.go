package control_test

import (
	"context"
	"net/http/httptest"
	"testing"

	"github.com/radryc/fencepost/pkg/api"
	"github.com/radryc/fencepost/pkg/client"
	"github.com/radryc/fencepost/pkg/control"
	"github.com/radryc/fencepost/pkg/store"
)

func TestBootstrapCreatesDefaultTenantConnectorKeyAndInvite(t *testing.T) {
	ctx := context.Background()
	cfg := control.DefaultConfig()
	cfg.AdminToken = "bootstrap-admin"
	cfg.BootstrapAuthKey = "fpsk_bootstrap_connector_key"
	cfg.BootstrapInviteToken = "bootstrap-invite-token"
	cfg.BootstrapClusterName = "strata-dev"
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	srv := control.NewServer(cfg, store.NewMemory())
	ts := httptest.NewServer(srv)
	defer ts.Close()

	admin := client.NewAdmin(ts.URL, cfg.AdminToken)
	tenants, err := admin.ListTenants(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, tenant := range tenants {
		if tenant.ID == "default" && tenant.MaxEndpoints == -1 {
			found = true
		}
	}
	if !found {
		t.Fatalf("bootstrap tenants = %+v", tenants)
	}
	keys, err := admin.ListAuthKeys(ctx, "default")
	if err != nil || len(keys) != 1 || !keys[0].Reusable || keys[0].ClusterName != "strata-dev" || len(keys[0].Tags) != 1 || keys[0].Tags[0] != "tag:strata-cluster" {
		t.Fatalf("bootstrap auth keys = %+v, %v", keys, err)
	}
	// Connector registration with the bootstrap auth key inherits the cluster tag/label.
	connID := newIdentity(t)
	connReq := regReq(connID, "connector", api.OSK8s, nil)
	connReq.AuthKey = cfg.BootstrapAuthKey
	if _, err := client.New(ts.URL, connID).Register(ctx, connReq); err != nil {
		t.Fatalf("register connector with bootstrap key: %v", err)
	}
	// Client enrollment with the bootstrap invite token works and joins default tenant.
	clientID := newIdentity(t)
	joinReq := regReq(clientID, "laptop", api.OSLinux, nil)
	joinReq.InviteToken = cfg.BootstrapInviteToken
	resp, err := client.New(ts.URL, clientID).Register(ctx, joinReq)
	if err != nil {
		t.Fatalf("register laptop with bootstrap invite: %v", err)
	}
	if resp.TenantID != "default" || resp.IPv4 == "" {
		t.Fatalf("join response = %+v", resp)
	}
}
