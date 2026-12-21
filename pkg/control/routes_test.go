package control_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/radryc/fencepost/pkg/api"
	"github.com/radryc/fencepost/pkg/client"
)

func TestAdvertiseRoutesAndExitNodeValidation(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	if status, raw := h.admin(http.MethodPost, "/v1/admin/tenants", h.token, map[string]any{"slug": "acme", "maxEndpoints": 5}); status != 201 {
		t.Fatalf("create tenant = %d %s", status, raw)
	}
	status, raw := h.admin(http.MethodPost, "/v1/tenants/acme/invites", h.token, map[string]any{"maxUses": 5})
	if status != 201 {
		t.Fatalf("create invite = %d %s", status, raw)
	}
	var inv api.InviteCreated
	if err := jsonUnmarshal(raw, &inv); err != nil {
		t.Fatal(err)
	}
	id := newIdentity(t)
	c := client.New(h.ts.URL, id)
	req := regReq(id, "router", api.OSLinux, nil)
	req.InviteToken = inv.Token
	req.AdvertiseRoutes = []string{"192.168.50.7/24", "10.10.0.0/16", "192.168.50.0/24"}
	req.ExitNode = true
	if _, err := c.Register(ctx, req); err != nil {
		t.Fatalf("register with routes: %v", err)
	}
	nm, _, err := c.GetMap(ctx, "acme", id.NodeID, "")
	if err != nil {
		t.Fatal(err)
	}
	if !nm.Self.ExitNode || len(nm.Self.AdvertiseRoutes) != 2 || nm.Self.AdvertiseRoutes[0] != "192.168.50.0/24" || nm.Self.AdvertiseRoutes[1] != "10.10.0.0/16" {
		t.Fatalf("self routes/exit = %+v", nm.Self)
	}
	// Default routes must be advertised via exitNode, not AdvertiseRoutes.
	badID := newIdentity(t)
	bad := regReq(badID, "bad-router", api.OSLinux, nil)
	bad.InviteToken = inv.Token
	bad.AdvertiseRoutes = []string{"0.0.0.0/0"}
	status, raw = h.postRaw("/v1/nodes/register", bad)
	if status != http.StatusBadRequest {
		t.Fatalf("default route status = %d %s", status, raw)
	}
	if e := decodeErr(t, status, raw); e.Code != "invalid_routes" {
		t.Fatalf("default route error = %+v", e)
	}
	bad.AdvertiseRoutes = []string{"not-a-cidr"}
	status, raw = h.postRaw("/v1/nodes/register", bad)
	if status != http.StatusBadRequest {
		t.Fatalf("invalid CIDR status = %d %s", status, raw)
	}
}

func jsonUnmarshal(raw []byte, dst any) error {
	return json.Unmarshal(raw, dst)
}
