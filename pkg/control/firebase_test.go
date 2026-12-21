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

type fakeFirebase struct {
	project string
	key     *rsa.PrivateKey
	kid     string
	server  *httptest.Server
}

func startFakeFirebase(t *testing.T, project string) *fakeFirebase {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeFirebase{project: project, key: key, kid: "fb-key"}
	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/keys" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		n := base64.RawURLEncoding.EncodeToString(f.key.N.Bytes())
		e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(f.key.E)).Bytes())
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": f.kid, "n": n, "e": e}},
		})
	}))
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeFirebase) token(t *testing.T, claims map[string]any) string {
	t.Helper()
	now := time.Now().UTC()
	payload := map[string]any{
		"iss": "https://securetoken.google.com/" + f.project,
		"aud": f.project,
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

func TestFirebaseAuthAndTenantRoles(t *testing.T) {
	ctx := context.Background()
	fb := startFakeFirebase(t, "demo-project")
	cfg := control.DefaultConfig()
	cfg.AuthMode = "firebase"
	cfg.GCPProject = "demo-project"
	cfg.FirebaseJWKSURL = fb.server.URL + "/keys"
	cfg.PlatformAdmins = []string{"admin@example.com"}
	cfg.AdminToken = ""
	if err := cfg.Validate(); err != nil {
		t.Fatalf("config validate: %v", err)
	}
	maxEndpoints := 3
	srv := control.NewServer(cfg, store.NewMemory())
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)

	adminJWT := fb.token(t, map[string]any{"sub": "uid-admin", "user_id": "uid-admin", "email": "admin@example.com"})
	admin := client.NewAdmin(ts.URL, adminJWT)
	if _, err := admin.CreateTenant(ctx, api.CreateTenantRequest{Slug: "acme", MaxEndpoints: &maxEndpoints}); err != nil {
		t.Fatalf("platform admin create tenant: %v", err)
	}
	aliceJWT := fb.token(t, map[string]any{"sub": "uid-alice", "user_id": "uid-alice", "email": "alice@example.com"})
	alice := client.NewAdmin(ts.URL, aliceJWT)
	if _, err := admin.PutMember(ctx, "acme", api.UpsertMemberRequest{UID: "alice@example.com", Email: "alice@example.com", Role: api.RoleTenantAdmin}); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.CreateInvite(ctx, "acme", api.CreateInviteRequest{MaxUses: 2}); err != nil {
		t.Fatalf("firebase tenant admin create invite: %v", err)
	}
	bob := client.NewAdmin(ts.URL, fb.token(t, map[string]any{"sub": "uid-bob", "user_id": "uid-bob", "email": "bob@example.com"}))
	if _, err := bob.CreateInvite(ctx, "acme", api.CreateInviteRequest{MaxUses: 1}); err == nil {
		t.Fatal("non-member firebase user should not create invites")
	}
	if _, err := client.NewAdmin(ts.URL, "not-a-jwt").ListTenants(ctx); err == nil {
		t.Fatal("invalid firebase token should be rejected")
	}
	// Wrong project/audience token rejected.
	other := startFakeFirebase(t, "other-project")
	// use same signing key shape but different issuer/aud
	wrong := other.token(t, map[string]any{"sub": "uid-x", "email": "x@example.com"})
	if _, err := client.NewAdmin(ts.URL, wrong).ListTenants(ctx); err == nil {
		t.Fatal("token from another firebase project should be rejected")
	}
}
