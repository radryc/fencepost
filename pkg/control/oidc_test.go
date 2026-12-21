package control_test

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/radryc/fencepost/pkg/api"
	"github.com/radryc/fencepost/pkg/client"
	"github.com/radryc/fencepost/pkg/control"
	"github.com/radryc/fencepost/pkg/store"
)

type fakeOIDC struct {
	issuer string
	key    *rsa.PrivateKey
	kid    string
	server *httptest.Server
}

func startFakeOIDC(t *testing.T) *fakeOIDC {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeOIDC{key: key, kid: "test-key"}
	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                                f.issuer,
				"jwks_uri":                              f.issuer + "/keys",
				"authorization_endpoint":                f.issuer + "/auth",
				"token_endpoint":                        f.issuer + "/token",
				"response_types_supported":              []string{"id_token"},
				"subject_types_supported":               []string{"public"},
				"id_token_signing_alg_values_supported": []string{"RS256"},
			})
		case "/keys":
			n := base64.RawURLEncoding.EncodeToString(f.key.N.Bytes())
			e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(f.key.E)).Bytes())
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{{
					"kty": "RSA", "use": "sig", "alg": "RS256", "kid": f.kid, "n": n, "e": e,
				}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	f.issuer = f.server.URL
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeOIDC) token(t *testing.T, claims map[string]any) string {
	t.Helper()
	now := time.Now().UTC()
	payload := map[string]any{
		"iss": f.issuer,
		"aud": "fencepost",
		"iat": now.Unix(),
		"exp": now.Add(5 * time.Minute).Unix(),
	}
	for k, v := range claims {
		payload[k] = v
	}
	hb, _ := json.Marshal(map[string]any{"alg": "RS256", "typ": "JWT", "kid": f.kid})
	pb, _ := json.Marshal(payload)
	enc := base64.RawURLEncoding
	signingInput := enc.EncodeToString(hb) + "." + enc.EncodeToString(pb)
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, f.key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return signingInput + "." + enc.EncodeToString(sig)
}

func TestOIDCAuthAndTenantRoles(t *testing.T) {
	ctx := context.Background()
	oidc := startFakeOIDC(t)
	cfg := control.DefaultConfig()
	cfg.AuthMode = "oidc"
	cfg.OIDCIssuer = oidc.issuer
	cfg.OIDCAudience = "fencepost"
	cfg.PlatformAdmins = []string{"admin@example.com"}
	cfg.AdminToken = ""
	if err := cfg.Validate(); err != nil {
		t.Fatalf("config validate: %v", err)
	}
	maxEndpoints := 3
	srv := control.NewServer(cfg, store.NewMemory())
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)

	adminJWT := oidc.token(t, map[string]any{"sub": "admin-1", "email": "admin@example.com"})
	admin := client.NewAdmin(ts.URL, adminJWT)
	created, err := admin.CreateTenant(ctx, api.CreateTenantRequest{Slug: "acme", MaxEndpoints: &maxEndpoints})
	if err != nil {
		t.Fatalf("platform admin create tenant: %v", err)
	}
	if created.Tenant.ID != "acme" {
		t.Fatalf("created = %+v", created)
	}
	// Add alice as tenant_admin and bob as member.
	if _, err := admin.PutMember(ctx, "acme", api.UpsertMemberRequest{UID: "alice@example.com", Email: "alice@example.com", Role: api.RoleTenantAdmin}); err != nil {
		t.Fatalf("add tenant admin: %v", err)
	}
	if _, err := admin.PutMember(ctx, "acme", api.UpsertMemberRequest{UID: "bob@example.com", Email: "bob@example.com", Role: api.RoleMember}); err != nil {
		t.Fatalf("add member: %v", err)
	}

	alice := client.NewAdmin(ts.URL, oidc.token(t, map[string]any{"sub": "alice-sub", "email": "alice@example.com", "preferred_username": "alice"}))
	bob := client.NewAdmin(ts.URL, oidc.token(t, map[string]any{"sub": "bob-sub", "email": "bob@example.com"}))
	stranger := client.NewAdmin(ts.URL, oidc.token(t, map[string]any{"sub": "stranger", "email": "stranger@example.com"}))

	// tenant_admin can manage invites/auth keys/policy/DNS in their tenant.
	if _, err := alice.CreateInvite(ctx, "acme", api.CreateInviteRequest{MaxUses: 2}); err != nil {
		t.Fatalf("tenant admin create invite: %v", err)
	}
	if _, err := alice.CreateAuthKey(ctx, "acme", api.CreateAuthKeyRequest{Reusable: true}); err != nil {
		t.Fatalf("tenant admin create auth key: %v", err)
	}
	if _, err := bob.CreateInvite(ctx, "acme", api.CreateInviteRequest{MaxUses: 1}); err == nil {
		t.Fatal("member should not create invites")
	}
	if _, err := stranger.CreateInvite(ctx, "acme", api.CreateInviteRequest{MaxUses: 1}); err == nil {
		t.Fatal("non-member should not create invites")
	}
	// member can read quota/nodes but not create tenants (platform-only).
	quota, err := bob.Quota(ctx, "acme")
	if err != nil || quota.Limit != 3 {
		t.Fatalf("member quota = %+v, %v", quota, err)
	}
	if _, err := alice.CreateTenant(ctx, api.CreateTenantRequest{Slug: "other"}); err == nil {
		t.Fatal("tenant_admin should not create tenants")
	}

	// Device login approval by tenant member (alice).
	id := newIdentity(t)
	nodeClient := client.New(ts.URL, id)
	start, err := nodeClient.StartDeviceAuth(ctx, id.MachinePublic)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stranger.ApproveDeviceAuth(ctx, api.DeviceAuthApproveRequest{UserCode: start.UserCode, TenantID: "acme"}); err == nil {
		t.Fatal("stranger approval should be forbidden")
	}
	approved, err := alice.ApproveDeviceAuth(ctx, api.DeviceAuthApproveRequest{UserCode: start.UserCode, TenantID: "acme"})
	if err != nil {
		t.Fatalf("tenant admin approve device: %v", err)
	}
	if approved.ApprovedBy != "alice@example.com" {
		t.Fatalf("ApprovedBy = %q, want alice@example.com", approved.ApprovedBy)
	}

	// Bad tokens are rejected.
	bad := client.NewAdmin(ts.URL, "not-a-jwt")
	if _, err := bad.ListTenants(ctx); err == nil {
		t.Fatal("invalid JWT should be rejected")
	}
	tampered := adminJWT[:len(adminJWT)-2] + "xx"
	if _, err := client.NewAdmin(ts.URL, tampered).ListTenants(ctx); err == nil {
		t.Fatal("tampered JWT should be rejected")
	}
}
