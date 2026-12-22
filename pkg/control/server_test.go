package control_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/radryc/fencepost/pkg/api"
	"github.com/radryc/fencepost/pkg/auth"
	"github.com/radryc/fencepost/pkg/client"
	"github.com/radryc/fencepost/pkg/control"
	"github.com/radryc/fencepost/pkg/keys"
	"github.com/radryc/fencepost/pkg/store"
)

type harness struct {
	t     *testing.T
	ts    *httptest.Server
	token string
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	cfg := control.DefaultConfig()
	cfg.AdminToken = "test-admin-token"
	cfg.Domain = "vpn.example.test"
	cfg.HeartbeatInterval = 120 * time.Second
	if err := cfg.Validate(); err != nil {
		t.Fatalf("config validate: %v", err)
	}
	srv := control.NewServer(cfg, store.NewMemory())
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)
	return &harness{t: t, ts: ts, token: cfg.AdminToken}
}

func (h *harness) admin(method, path, token string, body any) (int, []byte) {
	h.t.Helper()
	var rd io.Reader
	if body != nil {
		raw, ok := body.([]byte)
		if !ok {
			var err error
			raw, err = json.Marshal(body)
			if err != nil {
				h.t.Fatalf("marshal admin body: %v", err)
			}
		}
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, h.ts.URL+path, rd)
	if err != nil {
		h.t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		h.t.Fatal(err)
	}
	return resp.StatusCode, raw
}

func (h *harness) postRaw(path string, body any) (int, []byte) {
	h.t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		h.t.Fatal(err)
	}
	resp, err := http.Post(h.ts.URL+path, "application/json", bytes.NewReader(raw))
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		h.t.Fatal(err)
	}
	return resp.StatusCode, out
}

func newIdentity(t *testing.T) *keys.Identity {
	t.Helper()
	id, err := keys.Generate()
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}
	return id
}

func regReq(id *keys.Identity, hostname, osName string, endpoints []string) *api.RegisterRequest {
	return &api.RegisterRequest{
		NodeID:        id.NodeID,
		Hostname:      hostname,
		MachineKey:    id.MachinePublic,
		NodeKey:       id.NodePublic,
		DiscoKey:      id.DiscoPublic,
		OS:            osName,
		ClientVersion: "test-0.1",
		Endpoints:     endpoints,
	}
}

func decodeErr(t *testing.T, status int, raw []byte) *api.Error {
	t.Helper()
	var e api.Error
	if err := json.Unmarshal(raw, &e); err != nil {
		t.Fatalf("decode error body (status %d, body %q): %v", status, string(raw), err)
	}
	e.Status = status
	return &e
}

func TestFullMeshLifecycle(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)

	// Health and discovery.
	resp, err := http.Get(h.ts.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	var health api.Health
	if err := json.NewDecoder(resp.Body).Decode(&health); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 || health.Status != "ok" {
		t.Fatalf("healthz = %d %+v", resp.StatusCode, health)
	}
	resp, err = http.Get(h.ts.URL + "/.well-known/fencepost")
	if err != nil {
		t.Fatal(err)
	}
	var wk api.WellKnown
	if err := json.NewDecoder(resp.Body).Decode(&wk); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 || wk.APIURL != h.ts.URL || wk.Version != 1 {
		t.Fatalf("well-known = %d %+v", resp.StatusCode, wk)
	}
	if len(wk.STUNServers) == 0 || len(wk.AuthModes) != 1 || wk.AuthModes[0] != "invite" || wk.HeartbeatIntervalSeconds != 120 {
		t.Fatalf("well-known missing defaults: %+v", wk)
	}

	// Admin auth required.
	if status, _ := h.admin(http.MethodPost, "/v1/admin/tenants", "", map[string]any{"slug": "acme"}); status != http.StatusUnauthorized {
		t.Fatalf("unauthenticated create tenant status = %d, want 401", status)
	}

	// Create tenant with quota 2.
	status, raw := h.admin(http.MethodPost, "/v1/admin/tenants", h.token, map[string]any{
		"slug": "acme", "name": "Acme Corp", "maxEndpoints": 2,
	})
	if status != http.StatusCreated {
		t.Fatalf("create tenant = %d %s", status, raw)
	}
	var created api.TenantWithNetwork
	if err := json.Unmarshal(raw, &created); err != nil {
		t.Fatal(err)
	}
	if created.Tenant.ID != "acme" || created.Tenant.MaxEndpoints != 2 || created.Network.CIDR != api.DefaultCIDR || created.Network.MeshDNSIP != api.DefaultMeshDNSIP {
		t.Fatalf("unexpected tenant/network: %+v %+v", created.Tenant, created.Network)
	}

	// Invite link.
	status, raw = h.admin(http.MethodPost, "/v1/tenants/acme/invites", h.token, map[string]any{"maxUses": 3})
	if status != http.StatusCreated {
		t.Fatalf("create invite = %d %s", status, raw)
	}
	var invite api.InviteCreated
	if err := json.Unmarshal(raw, &invite); err != nil {
		t.Fatal(err)
	}
	ref, err := client.ParseInvite(invite.InviteURL)
	if err != nil {
		t.Fatalf("parse invite url %q: %v", invite.InviteURL, err)
	}
	if ref.ControlURL != h.ts.URL || ref.Token != invite.Token || ref.TenantID != "acme" {
		t.Fatalf("parsed invite mismatch: %+v", ref)
	}

	// Enroll node A (invite) and node B (invite).
	idA := newIdentity(t)
	cA := client.New(h.ts.URL, idA)
	reqA := regReq(idA, "laptop", api.OSUbuntu, []string{"192.168.1.10:41820"})
	reqA.InviteToken = invite.Token
	respA, err := cA.Register(ctx, reqA)
	if err != nil {
		t.Fatalf("register A: %v", err)
	}
	if respA.IPv4 != "100.120.0.1" || respA.TenantID != "acme" || respA.NodeID != idA.NodeID || respA.Hostname != "laptop" {
		t.Fatalf("register A response: %+v", respA)
	}

	idB := newIdentity(t)
	cB := client.New(h.ts.URL, idB)
	reqB := regReq(idB, "laptop", api.OSWindows, []string{"192.168.1.20:41820"})
	reqB.InviteToken = invite.Token
	respB, err := cB.Register(ctx, reqB)
	if err != nil {
		t.Fatalf("register B: %v", err)
	}
	if respB.IPv4 != "100.120.0.2" || respB.Hostname != "laptop-2" {
		t.Fatalf("register B response: %+v", respB)
	}

	// Third device exceeds the tenant quota.
	idC := newIdentity(t)
	reqC := regReq(idC, "phone", api.OSLinux, nil)
	reqC.InviteToken = invite.Token
	status, raw = h.postRaw("/v1/nodes/register", reqC)
	if status != http.StatusForbidden {
		t.Fatalf("over-quota register status = %d %s", status, raw)
	}
	quotaErr := decodeErr(t, status, raw)
	if quotaErr.Code != "tenant_endpoint_quota_exceeded" || quotaErr.TenantID != "acme" || quotaErr.Used == nil || *quotaErr.Used != 2 || quotaErr.Limit == nil || *quotaErr.Limit != 2 || quotaErr.Message == "" {
		t.Fatalf("quota error = %+v", quotaErr)
	}

	// Re-registration of A reuses its slot and IPv4.
	reqA2 := regReq(idA, "laptop", api.OSUbuntu, nil)
	reqA2.TenantID = "acme"
	respA2, err := cA.Register(ctx, reqA2)
	if err != nil {
		t.Fatalf("re-register A: %v", err)
	}
	if respA2.IPv4 != "100.120.0.1" {
		t.Fatalf("re-registered A IP = %s, want .1", respA2.IPv4)
	}
	status, raw = h.admin(http.MethodGet, "/v1/tenants/acme/quota", h.token, nil)
	if status != 200 {
		t.Fatalf("quota status = %d %s", status, raw)
	}
	var quota api.Quota
	if err := json.Unmarshal(raw, &quota); err != nil {
		t.Fatal(err)
	}
	if quota.Used != 2 || quota.Limit != 2 || quota.Remaining != 0 {
		t.Fatalf("quota = %+v, want 2/2 remaining 0", quota)
	}

	// Signed netmap pull + conditional 304.
	nmA, etagA, err := cA.GetMap(ctx, "acme", idA.NodeID, "")
	if err != nil {
		t.Fatalf("map A: %v", err)
	}
	if nmA.Self.IPv4 != "100.120.0.1" || len(nmA.Peers) != 1 || nmA.Peers[0].ID != idB.NodeID {
		t.Fatalf("netmap A = self %+v peers %+v", nmA.Self, nmA.Peers)
	}
	if nmA.MeshDNSIP != api.DefaultMeshDNSIP || nmA.Network.Domain != api.DefaultDomain || nmA.HeartbeatIntervalSeconds != 120 {
		t.Fatalf("netmap A metadata: %+v", nmA)
	}
	if etagA == "" || nmA.ETag != etagA {
		t.Fatalf("etag mismatch: header %q body %q", etagA, nmA.ETag)
	}
	nmANotModified, etagA2, err := cA.GetMap(ctx, "acme", idA.NodeID, etagA)
	if err != nil {
		t.Fatalf("conditional map A: %v", err)
	}
	if nmANotModified != nil || etagA2 != etagA {
		t.Fatalf("expected 304, got netmap=%v etag=%q", nmANotModified != nil, etagA2)
	}

	// Heartbeat does not bump netmapVersion.
	hb, err := cA.Heartbeat(ctx, "acme", idA.NodeID, api.HeartbeatRequest{ClientVersion: "test-0.1", PathSummary: &api.PathSummary{Type: "lan", RTTMs: 3}})
	if err != nil {
		t.Fatalf("heartbeat A: %v", err)
	}
	if hb.NetmapVersion != nmA.NetmapVersion || hb.Revoked || len(hb.PendingPunches) != 0 {
		t.Fatalf("heartbeat response = %+v, netmapVersion was %d", hb, nmA.NetmapVersion)
	}
	nmStillCached, _, err := cA.GetMap(ctx, "acme", idA.NodeID, etagA)
	if err != nil || nmStillCached != nil {
		t.Fatalf("heartbeat invalidated cached netmap: err=%v got=%v", err, nmStillCached != nil)
	}

	// Endpoint update bumps netmapVersion and invalidates ETag.
	epResp, err := cA.UpdateEndpoints(ctx, "acme", idA.NodeID, []string{"192.168.1.11:41820", "203.0.113.5:41820"})
	if err != nil {
		t.Fatalf("update endpoints: %v", err)
	}
	if epResp.NetmapVersion <= nmA.NetmapVersion {
		t.Fatalf("endpoint update did not bump netmapVersion: %d -> %d", nmA.NetmapVersion, epResp.NetmapVersion)
	}
	nmA2, etagA3, err := cA.GetMap(ctx, "acme", idA.NodeID, etagA)
	if err != nil || nmA2 == nil {
		t.Fatalf("map after endpoints: nm=%v err=%v", nmA2 != nil, err)
	}
	if etagA3 == etagA || len(nmA2.Self.Endpoints) != 2 {
		t.Fatalf("updated map etag=%q endpoints=%v", etagA3, nmA2.Self.Endpoints)
	}
	nmB, _, err := cB.GetMap(ctx, "acme", idB.NodeID, "")
	if err != nil {
		t.Fatalf("map B: %v", err)
	}
	if len(nmB.Peers) != 1 || len(nmB.Peers[0].Endpoints) != 2 {
		t.Fatalf("B should see A's updated endpoints: %+v", nmB.Peers)
	}

	// Punch rendezvous: A -> B, delivered exactly once on B's next heartbeat.
	if _, err := cA.Punch(ctx, "acme", idB.NodeID, api.PunchRequest{
		PunchID: "p1", Endpoints: []string{"192.168.1.11:41820"},
	}); err != nil {
		t.Fatalf("punch A->B: %v", err)
	}
	hbB, err := cB.Heartbeat(ctx, "acme", idB.NodeID, api.HeartbeatRequest{})
	if err != nil {
		t.Fatalf("heartbeat B: %v", err)
	}
	if len(hbB.PendingPunches) != 1 {
		t.Fatalf("B pending punches = %d, want 1", len(hbB.PendingPunches))
	}
	p := hbB.PendingPunches[0]
	if p.FromNodeID != idA.NodeID || p.PunchID != "p1" || len(p.Endpoints) != 1 {
		t.Fatalf("punch = %+v", p)
	}
	hbB2, err := cB.Heartbeat(ctx, "acme", idB.NodeID, api.HeartbeatRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if len(hbB2.PendingPunches) != 0 {
		t.Fatalf("punch replayed on second heartbeat: %+v", hbB2.PendingPunches)
	}

	// Replayed signed request nonce is rejected.
	replayPath := "/v1/tenants/acme/nodes/" + idA.NodeID + "/map"
	realTS := time.Now().UTC().Format(time.RFC3339Nano)
	realNonce, err := auth.NewNonce()
	if err != nil {
		t.Fatal(err)
	}
	realSig := auth.Sign(idA.MachineKey(), http.MethodGet, replayPath, "", realTS, realNonce, nil)
	doReplay := func() (int, []byte) {
		req, err := http.NewRequest(http.MethodGet, h.ts.URL+replayPath, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set(auth.HeaderNodeID, idA.NodeID)
		req.Header.Set(auth.HeaderTimestamp, realTS)
		req.Header.Set(auth.HeaderNonce, realNonce)
		req.Header.Set(auth.HeaderSignature, realSig)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, body
	}
	if status, body := doReplay(); status != 200 {
		t.Fatalf("first replay request = %d %s", status, body)
	}
	if status, body := doReplay(); status != http.StatusUnauthorized {
		t.Fatalf("second replay request = %d %s, want 401", status, body)
	} else if e := decodeErr(t, status, body); e.Code != "replayed_nonce" {
		t.Fatalf("replay error = %+v", e)
	}

	// Policy edit bumps policyVersion and invalidates netmap ETag.
	status, raw = h.admin(http.MethodGet, "/v1/tenants/acme/networks/default/policy", h.token, nil)
	if status != 200 {
		t.Fatalf("get policy = %d %s", status, raw)
	}
	status, raw = h.admin(http.MethodPut, "/v1/tenants/acme/networks/default/policy", h.token, []byte(`{"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]}`))
	if status != 200 {
		t.Fatalf("put policy = %d %s", status, raw)
	}
	var pol api.PolicyResponse
	if err := json.Unmarshal(raw, &pol); err != nil {
		t.Fatal(err)
	}
	if pol.PolicyVersion != 1 {
		t.Fatalf("policyVersion = %d, want 1", pol.PolicyVersion)
	}
	nmA3, etagA4, err := cA.GetMap(ctx, "acme", idA.NodeID, etagA3)
	if err != nil || nmA3 == nil {
		t.Fatalf("map after policy: nm=%v err=%v", nmA3 != nil, err)
	}
	if etagA4 == etagA3 || nmA3.PolicyVersion != 1 {
		t.Fatalf("policy update did not refresh netmap: etag %q -> %q, policyVersion %d", etagA3, etagA4, nmA3.PolicyVersion)
	}
	if status, _ := h.admin(http.MethodPut, "/v1/tenants/acme/networks/default/policy", h.token, []byte(`{not-json`)); status != http.StatusBadRequest {
		t.Fatalf("invalid policy status = %d, want 400", status)
	}
	if status, raw := h.admin(http.MethodPut, "/v1/tenants/acme/networks/default/policy", h.token, []byte(`{"acls":[{"action":"bogus","src":["*"],"dst":["*:*"]}]}`)); status != http.StatusBadRequest || !strings.Contains(string(raw), "invalid_policy") {
		t.Fatalf("invalid schema policy = %d %s, want 400 invalid_policy", status, raw)
	}
	if status, raw := h.admin(http.MethodPut, "/v1/tenants/acme/networks/default/policy", h.token, []byte(`{"acls":[{"action":"accept","src":["group:missing"],"dst":["*:*"]}]}`)); status != http.StatusBadRequest {
		t.Fatalf("unknown group policy = %d %s, want 400", status, raw)
	}

	// Custom MeshDNS overrides: CRUD, validation, and netmap delivery.
	status, raw = h.admin(http.MethodPost, "/v1/tenants/acme/networks/default/dns-records", h.token, map[string]any{
		"name": "Guardian.FP.Internal.", "targetNodeId": idB.NodeID,
	})
	if status != http.StatusCreated {
		t.Fatalf("create dns record = %d %s", status, raw)
	}
	var dnsRec api.DNSRecord
	if err := json.Unmarshal(raw, &dnsRec); err != nil {
		t.Fatal(err)
	}
	if dnsRec.ID == "" || dnsRec.Name != "guardian.fp.internal" || dnsRec.TargetNodeID != idB.NodeID || dnsRec.TargetIPv4 != respB.IPv4 {
		t.Fatalf("dns record = %+v", dnsRec)
	}
	for _, badReq := range []map[string]any{
		{"name": "both.fp.internal", "targetNodeId": idB.NodeID, "targetIPv4": "100.120.0.9"},
		{"name": "neither.fp.internal"},
		{"name": "bad..name", "targetNodeId": idB.NodeID},
		{"name": "outside.fp.internal", "targetIPv4": "10.0.0.1"},
		{"name": "ghost.fp.internal", "targetNodeId": "does-not-exist"},
	} {
		if st, body := h.admin(http.MethodPost, "/v1/tenants/acme/networks/default/dns-records", h.token, badReq); st != http.StatusBadRequest {
			t.Fatalf("invalid dns record %v status = %d %s, want 400", badReq, st, body)
		}
	}
	status, raw = h.admin(http.MethodGet, "/v1/tenants/acme/networks/default/dns-records", h.token, nil)
	if status != 200 {
		t.Fatalf("list dns records = %d %s", status, raw)
	}
	var recList api.DNSRecordsResponse
	if err := json.Unmarshal(raw, &recList); err != nil {
		t.Fatal(err)
	}
	if len(recList.Records) != 1 || recList.Records[0].ID != dnsRec.ID {
		t.Fatalf("dns record list = %+v", recList)
	}
	status, raw = h.admin(http.MethodGet, "/v1/tenants/acme/networks/default/meshdns", h.token, nil)
	if status != 200 {
		t.Fatalf("get meshdns = %d %s", status, raw)
	}
	var meshDNS api.MeshDNSResponse
	if err := json.Unmarshal(raw, &meshDNS); err != nil {
		t.Fatal(err)
	}
	if meshDNS.NetworkID != "default" || len(meshDNS.Entries) == 0 {
		t.Fatalf("meshdns response = %+v", meshDNS)
	}
	foundCustom, foundNode := false, false
	for _, e := range meshDNS.Entries {
		if e.Name == "guardian.fp.internal" && e.Source == "custom" && e.TargetIPv4 == respB.IPv4 {
			foundCustom = true
		}
		if e.Source == "node" && e.TargetIPv4 == respA.IPv4 {
			foundNode = true
		}
	}
	if !foundCustom || !foundNode {
		t.Fatalf("meshdns entries missing custom=%v node=%v: %+v", foundCustom, foundNode, meshDNS.Entries)
	}
	foundStrataDomain := false
	for _, d := range meshDNS.ServedDomains {
		if d == "strata.local" {
			foundStrataDomain = true
		}
	}
	if !foundStrataDomain {
		t.Fatalf("meshdns servedDomains = %v, want strata.local", meshDNS.ServedDomains)
	}
	nmA3b, etagA4b, err := cA.GetMap(ctx, "acme", idA.NodeID, etagA4)
	if err != nil || nmA3b == nil {
		t.Fatalf("map after dns record: nm=%v err=%v", nmA3b != nil, err)
	}
	if etagA4b == etagA4 || len(nmA3b.DNSRecords) != 1 || nmA3b.DNSRecords[0].TargetIPv4 != respB.IPv4 {
		t.Fatalf("dns record did not reach netmap: etag %q -> %q records=%+v", etagA4, etagA4b, nmA3b.DNSRecords)
	}
	if status, raw := h.admin(http.MethodDelete, "/v1/tenants/acme/networks/default/dns-records/"+dnsRec.ID, h.token, nil); status != http.StatusNoContent {
		t.Fatalf("delete dns record = %d %s", status, raw)
	}
	if status, _ := h.admin(http.MethodDelete, "/v1/tenants/acme/networks/default/dns-records/"+dnsRec.ID, h.token, nil); status != http.StatusNotFound {
		t.Fatalf("deleting missing dns record status = %d, want 404", status)
	}
	nmA3c, etagA4, err := cA.GetMap(ctx, "acme", idA.NodeID, etagA4b)
	if err != nil || nmA3c == nil {
		t.Fatalf("map after dns record delete: nm=%v err=%v", nmA3c != nil, err)
	}
	if etagA4 == etagA4b || len(nmA3c.DNSRecords) != 0 {
		t.Fatalf("dns record delete did not refresh netmap: etag %q -> %q records=%+v", etagA4b, etagA4, nmA3c.DNSRecords)
	}

	// Control-plane punch ACL reachability check.
	status, raw = h.admin(http.MethodPut, "/v1/tenants/acme/networks/default/policy", h.token, []byte(`{"acls":[{"action":"accept","src":["10.0.0.0/8"],"dst":["*:*"]}]}`))
	if status != 200 {
		t.Fatalf("put deny policy = %d %s", status, raw)
	}
	if _, err := cA.Punch(ctx, "acme", idB.NodeID, api.PunchRequest{PunchID: "acl-denied", Endpoints: []string{"192.168.1.10:41820"}}); err == nil {
		t.Fatal("punch should be denied by ACL policy")
	} else {
		var apiErr *api.Error
		if !errors.As(err, &apiErr) || apiErr.Status != http.StatusForbidden || apiErr.Code != "acl_denied" {
			t.Fatalf("denied punch error = %v, want 403 acl_denied", err)
		}
	}
	status, raw = h.admin(http.MethodPut, "/v1/tenants/acme/networks/default/policy", h.token, []byte(`{"acls":[{"action":"accept","src":["100.120.0.1/32"],"dst":["100.120.0.2/32:443"]}]}`))
	if status != 200 {
		t.Fatalf("put allow policy = %d %s", status, raw)
	}
	if _, err := cA.Punch(ctx, "acme", idB.NodeID, api.PunchRequest{PunchID: "acl-allowed", Endpoints: []string{"192.168.1.10:41820"}}); err != nil {
		t.Fatalf("punch should be allowed by ACL policy: %v", err)
	}
	status, raw = h.admin(http.MethodPut, "/v1/tenants/acme/networks/default/policy", h.token, []byte(`{"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]}`))
	if status != 200 {
		t.Fatalf("restore permissive policy = %d %s", status, raw)
	}

	// Revoke B: A's map drops B and keyEpoch advances; B is told revoked.
	status, raw = h.admin(http.MethodDelete, "/v1/tenants/acme/nodes/"+idB.NodeID, h.token, nil)
	if status != http.StatusNoContent {
		t.Fatalf("delete B = %d %s", status, raw)
	}
	nmA4, _, err := cA.GetMap(ctx, "acme", idA.NodeID, etagA4)
	if err != nil || nmA4 == nil {
		t.Fatalf("map after revoke: nm=%v err=%v", nmA4 != nil, err)
	}
	if len(nmA4.Peers) != 0 || nmA4.KeyEpoch == 0 {
		t.Fatalf("revoked peer still present or keyEpoch not bumped: peers=%d keyEpoch=%d", len(nmA4.Peers), nmA4.KeyEpoch)
	}
	_, err = cB.Heartbeat(ctx, "acme", idB.NodeID, api.HeartbeatRequest{})
	var revokedErr *api.Error
	if !errors.As(err, &revokedErr) || !revokedErr.Revoked {
		t.Fatalf("revoked node heartbeat error = %v, want revoked flag", err)
	}

	// Quota slot freed.
	status, raw = h.admin(http.MethodGet, "/v1/tenants/acme/quota", h.token, nil)
	if status != 200 {
		t.Fatal(string(raw))
	}
	if err := json.Unmarshal(raw, &quota); err != nil {
		t.Fatal(err)
	}
	if quota.Used != 1 || quota.Remaining != 1 {
		t.Fatalf("quota after revoke = %+v, want used 1 remaining 1", quota)
	}

	// Suspended tenant blocks new enrollments, not refreshes.
	status, raw = h.admin(http.MethodPatch, "/v1/admin/tenants/acme", h.token, map[string]any{"status": "suspended"})
	if status != 200 {
		t.Fatalf("patch tenant = %d %s", status, raw)
	}
	status, raw = h.admin(http.MethodPost, "/v1/tenants/acme/invites", h.token, map[string]any{"maxUses": 1})
	if status != 201 {
		t.Fatalf("create invite while suspended = %d %s", status, raw)
	}
	var invite2 api.InviteCreated
	if err := json.Unmarshal(raw, &invite2); err != nil {
		t.Fatal(err)
	}
	reqC2 := regReq(idC, "phone", api.OSLinux, nil)
	reqC2.InviteToken = invite2.Token
	status, raw = h.postRaw("/v1/nodes/register", reqC2)
	if status != http.StatusForbidden {
		t.Fatalf("suspended enrollment status = %d %s", status, raw)
	}
	if e := decodeErr(t, status, raw); e.Code != "tenant_suspended" {
		t.Fatalf("suspended error = %+v", e)
	}
	if _, err := cA.Register(ctx, reqA2); err != nil {
		t.Fatalf("existing node refresh while suspended failed: %v", err)
	}

	// Tenant deletion strips everything.
	if status, raw := h.admin(http.MethodDelete, "/v1/admin/tenants/acme", h.token, nil); status != http.StatusNoContent {
		t.Fatalf("delete tenant = %d %s", status, raw)
	}
	if status, _ := h.admin(http.MethodGet, "/v1/tenants/acme/quota", h.token, nil); status != http.StatusNotFound {
		t.Fatalf("quota after tenant delete = %d, want 404", status)
	}
}

func TestDeviceAuthFlow(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	status, raw := h.admin(http.MethodPost, "/v1/admin/tenants", h.token, map[string]any{"slug": "acme", "maxEndpoints": 2})
	if status != http.StatusCreated {
		t.Fatalf("create tenant = %d %s", status, raw)
	}
	id := newIdentity(t)
	c := client.New(h.ts.URL, id)

	start, err := c.StartDeviceAuth(ctx, id.MachinePublic)
	if err != nil {
		t.Fatalf("StartDeviceAuth: %v", err)
	}
	if start.DeviceCode == "" || start.UserCode == "" || !strings.Contains(start.VerificationURL, "code="+start.UserCode) {
		t.Fatalf("start response = %+v", start)
	}
	if start.ExpiresInSeconds != 600 || start.IntervalSeconds == 0 {
		t.Fatalf("start timing = %+v", start)
	}

	// Pending poll requires valid MachineKey signature and returns pending.
	pending, err := c.PollDeviceAuth(ctx, start.DeviceCode)
	if err != nil {
		t.Fatalf("poll pending: %v", err)
	}
	if pending.Status != "pending" || pending.EnrollmentToken != "" {
		t.Fatalf("pending poll = %+v", pending)
	}

	// Invalid approval inputs.
	if status, _ := h.admin(http.MethodPost, "/v1/auth/device/approve", h.token, map[string]any{"userCode": "NOPE-NOPE", "tenantId": "acme"}); status != http.StatusNotFound {
		t.Fatalf("approve unknown code status = %d, want 404", status)
	}
	if status, _ := h.admin(http.MethodPost, "/v1/auth/device/approve", h.token, map[string]any{"userCode": start.UserCode, "tenantId": "missing"}); status != http.StatusNotFound {
		t.Fatalf("approve missing tenant status = %d, want 404", status)
	}
	if status, _ := h.admin(http.MethodPost, "/v1/auth/device/approve", "", map[string]any{"userCode": start.UserCode, "tenantId": "acme"}); status != http.StatusUnauthorized {
		t.Fatalf("unauthenticated approve status = %d, want 401", status)
	}

	status, raw = h.admin(http.MethodPost, "/v1/auth/device/approve", h.token, map[string]any{
		"userCode": strings.ToLower(start.UserCode), "tenantId": "acme",
	})
	if status != http.StatusOK {
		t.Fatalf("approve = %d %s", status, raw)
	}
	var approved api.DeviceAuth
	if err := json.Unmarshal(raw, &approved); err != nil {
		t.Fatal(err)
	}
	if approved.Status != "approved" || approved.TenantID != "acme" || approved.NetworkID != "default" {
		t.Fatalf("approved = %+v", approved)
	}

	poll, err := c.PollDeviceAuth(ctx, start.DeviceCode)
	if err != nil {
		t.Fatalf("poll approved: %v", err)
	}
	if poll.Status != "approved" || !strings.HasPrefix(poll.EnrollmentToken, "fpg_") || poll.TenantID != "acme" || poll.NetworkID != "default" {
		t.Fatalf("approved poll = %+v", poll)
	}
	// Grant is single-use.
	if _, err := c.PollDeviceAuth(ctx, start.DeviceCode); err == nil {
		t.Fatal("second poll after grant should fail")
	} else {
		var apiErr *api.Error
		if !errors.As(err, &apiErr) || apiErr.Status != http.StatusConflict || apiErr.Code != "device_grant_used" {
			t.Fatalf("second poll error = %v, want 409 device_grant_used", err)
		}
	}

	// Register using the enrollment grant.
	req := regReq(id, "browser-node", api.OSUbuntu, nil)
	req.EnrollmentGrant = poll.EnrollmentToken
	resp, err := c.Register(ctx, req)
	if err != nil {
		t.Fatalf("register with grant: %v", err)
	}
	if resp.TenantID != "acme" || resp.IPv4 != "100.120.0.1" || resp.Hostname != "browser-node" {
		t.Fatalf("registration = %+v", resp)
	}
	// Grant cannot be reused.
	other := newIdentity(t)
	req2 := regReq(other, "other", api.OSLinux, nil)
	req2.EnrollmentGrant = poll.EnrollmentToken
	if status, raw := h.postRaw("/v1/nodes/register", req2); status != http.StatusForbidden {
		t.Fatalf("reused enrollment grant status = %d %s", status, raw)
	}

	// Invalid start body / machine key.
	if status, raw := h.postRaw("/v1/auth/device/start", map[string]any{}); status != http.StatusBadRequest {
		t.Fatalf("empty device start = %d %s", status, raw)
	}
	if status, raw := h.postRaw("/v1/auth/device/start", map[string]any{"machineKey": "bad!"}); status != http.StatusBadRequest {
		t.Fatalf("bad machine key start = %d %s", status, raw)
	}
	// Poll with unknown device code.
	if _, err := c.PollDeviceAuth(ctx, "unknown-device-code"); err == nil {
		t.Fatal("poll unknown device code should fail")
	}
}

func TestMemberManagement(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	status, raw := h.admin(http.MethodPost, "/v1/admin/tenants", h.token, map[string]any{"slug": "team", "maxEndpoints": 2})
	if status != http.StatusCreated {
		t.Fatalf("create tenant = %d %s", status, raw)
	}
	status, raw = h.admin(http.MethodGet, "/v1/tenants/team/members", h.token, nil)
	if status != 200 || !strings.Contains(string(raw), `"members":[]`) {
		t.Fatalf("empty members = %d %s", status, raw)
	}
	status, raw = h.admin(http.MethodPost, "/v1/tenants/team/members", h.token, map[string]any{
		"uid": "alice", "email": "alice@example.com", "role": "tenant_admin",
	})
	if status != http.StatusCreated {
		t.Fatalf("add member = %d %s", status, raw)
	}
	var mem api.Member
	if err := json.Unmarshal(raw, &mem); err != nil {
		t.Fatal(err)
	}
	if mem.UID != "alice" || mem.TenantID != "team" || mem.Role != api.RoleTenantAdmin {
		t.Fatalf("member = %+v", mem)
	}
	// Upsert updates role with 200 and preserves AddedAt.
	status, raw = h.admin(http.MethodPost, "/v1/tenants/team/members", h.token, map[string]any{
		"uid": "alice", "email": "alice@example.com", "role": "member",
	})
	if status != http.StatusOK {
		t.Fatalf("update member = %d %s", status, raw)
	}
	var mem2 api.Member
	if err := json.Unmarshal(raw, &mem2); err != nil {
		t.Fatal(err)
	}
	if mem2.Role != api.RoleMember || !mem2.AddedAt.Equal(mem.AddedAt) {
		t.Fatalf("updated member = %+v", mem2)
	}
	status, raw = h.admin(http.MethodGet, "/v1/tenants/team/members/alice", h.token, nil)
	if status != 200 || !strings.Contains(string(raw), `"uid":"alice"`) {
		t.Fatalf("get member = %d %s", status, raw)
	}
	status, raw = h.admin(http.MethodPost, "/v1/tenants/team/members", h.token, map[string]any{
		"uid": "bob", "role": "platform_admin",
	})
	if status != http.StatusBadRequest {
		t.Fatalf("invalid role = %d %s", status, raw)
	}
	status, raw = h.admin(http.MethodPost, "/v1/tenants/missing/members", h.token, map[string]any{
		"uid": "bob", "role": "member",
	})
	if status != http.StatusNotFound {
		t.Fatalf("missing tenant member = %d %s", status, raw)
	}
	status, raw = h.admin(http.MethodDelete, "/v1/tenants/team/members/alice", h.token, nil)
	if status != http.StatusNoContent {
		t.Fatalf("delete member = %d %s", status, raw)
	}
	if status, _ := h.admin(http.MethodDelete, "/v1/tenants/team/members/alice", h.token, nil); status != http.StatusNotFound {
		t.Fatalf("delete missing member = %d, want 404", status)
	}
	// Tenant deletion removes members as well.
	if status, raw := h.admin(http.MethodPost, "/v1/tenants/team/members", h.token, map[string]any{"uid": "carol", "role": "member"}); status != http.StatusCreated {
		t.Fatalf("re-add member = %d %s", status, raw)
	}
	if status, raw := h.admin(http.MethodDelete, "/v1/admin/tenants/team", h.token, nil); status != http.StatusNoContent {
		t.Fatalf("delete tenant = %d %s", status, raw)
	}
	_ = ctx
}

func TestAuthKeyEnrollmentAndValidation(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	status, raw := h.admin(http.MethodPost, "/v1/admin/tenants", h.token, map[string]any{"slug": "team", "maxEndpoints": 1})
	if status != 201 {
		t.Fatalf("create tenant = %d %s", status, raw)
	}
	status, raw = h.admin(http.MethodPost, "/v1/tenants/team/auth-keys", h.token, map[string]any{
		"reusable": true, "ephemeral": true, "tags": []string{"tag:strata-cluster"}, "clusterName": "strata-dev",
	})
	if status != 201 {
		t.Fatalf("create auth key = %d %s", status, raw)
	}
	var created api.AuthKeyCreated
	if err := json.Unmarshal(raw, &created); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(created.Key, "fpsk_") {
		t.Fatalf("auth key = %q, want fpsk_ prefix", created.Key)
	}
	if created.Reusable != true || created.Ephemeral != true || len(created.Tags) != 1 || created.ClusterName != "strata-dev" {
		t.Fatalf("auth key metadata = %+v", created.AuthKey)
	}

	id := newIdentity(t)
	c := client.New(h.ts.URL, id)
	req := regReq(id, "fencepost-connector", api.OSK8s, nil)
	req.AuthKey = created.Key
	req.TenantID = "team"
	req.NetworkID = "default"
	req.Tags = []string{"tag:self-asserted"}
	respReg, err := c.Register(ctx, req)
	if err != nil {
		t.Fatalf("register with auth key: %v", err)
	}
	if respReg.IPv4 != "100.120.0.1" {
		t.Fatalf("IPv4 = %s", respReg.IPv4)
	}
	nm, _, err := c.GetMap(ctx, "team", id.NodeID, "")
	if err != nil {
		t.Fatalf("map: %v", err)
	}
	if len(nm.Self.Tags) != 1 || nm.Self.Tags[0] != "tag:strata-cluster" || nm.Self.ClusterName != "strata-dev" || !nm.Self.Ephemeral {
		t.Fatalf("self view did not inherit auth key metadata: %+v", nm.Self)
	}

	// Reusable key allows learning this is actually a refresh of the same node
	// and not a new endpoint against maxEndpoints=1.
	if _, err := c.Register(ctx, req); err != nil {
		t.Fatalf("refresh with reusable auth key: %v", err)
	}

	// Invalid key material is rejected before touching the store.
	badID := newIdentity(t)
	badReq := regReq(badID, "bad", api.OSLinux, nil)
	badReq.AuthKey = created.Key
	badReq.MachineKey = "not-base64!"
	status, raw = h.postRaw("/v1/nodes/register", badReq)
	if status != http.StatusBadRequest {
		t.Fatalf("invalid machine key status = %d %s", status, raw)
	}
	badReq = regReq(badID, "bad", api.OSLinux, nil)
	badReq.AuthKey = created.Key
	badReq.Endpoints = []string{"not-an-endpoint"}
	status, raw = h.postRaw("/v1/nodes/register", badReq)
	if status != http.StatusBadRequest {
		t.Fatalf("invalid endpoint status = %d %s", status, raw)
	}

	// Tags cannot be self-asserted by an invite enrollment.
	tagged := regReq(newIdentity(t), "tagged", api.OSLinux, nil)
	tagged.InviteToken = "any-invite-token"
	tagged.Tags = []string{"tag:strata-cluster"}
	status, raw = h.postRaw("/v1/nodes/register", tagged)
	if status != http.StatusForbidden {
		t.Fatalf("invite tag self-assertion status = %d %s", status, raw)
	}
	if e := decodeErr(t, status, raw); e.Code != "tag_ownership_required" {
		t.Fatalf("invite tag self-assertion error = %+v", e)
	}

	// Unknown invite token.
	unknown := regReq(newIdentity(t), "x", api.OSLinux, nil)
	unknown.InviteToken = "definitely-not-an-invite-token"
	status, raw = h.postRaw("/v1/nodes/register", unknown)
	if status != http.StatusForbidden {
		t.Fatalf("unknown invite status = %d %s", status, raw)
	}
}

func TestClientDeleteNodeSelfDeregister(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	status, raw := h.admin(http.MethodPost, "/v1/admin/tenants", h.token, map[string]any{"slug": "dereg", "maxEndpoints": 2})
	if status != http.StatusCreated {
		t.Fatalf("create tenant = %d %s", status, raw)
	}
	status, raw = h.admin(http.MethodPost, "/v1/tenants/dereg/invites", h.token, map[string]any{"maxUses": 2})
	if status != http.StatusCreated {
		t.Fatalf("create invite = %d %s", status, raw)
	}
	var inv api.InviteCreated
	if err := json.Unmarshal(raw, &inv); err != nil {
		t.Fatal(err)
	}
	id := newIdentity(t)
	c := client.New(h.ts.URL, id)
	req := regReq(id, "win-laptop", api.OSWindows, nil)
	req.InviteToken = inv.Token
	if _, err := c.Register(ctx, req); err != nil {
		t.Fatalf("register: %v", err)
	}
	if err := c.DeleteNode(ctx, "dereg", id.NodeID); err != nil {
		t.Fatalf("DeleteNode: %v", err)
	}
	// Second delete should fail with node_not_found (401/404).
	if err := c.DeleteNode(ctx, "dereg", id.NodeID); err == nil {
		t.Fatal("expected error deleting already-removed node")
	} else {
		var apiErr *api.Error
		if !errors.As(err, &apiErr) || (apiErr.Status != http.StatusNotFound && apiErr.Code != "node_not_found") {
			t.Fatalf("expected 404/node_not_found on second delete, got %v", err)
		}
	}
}
