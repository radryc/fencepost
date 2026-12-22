package main

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func fakeIDToken(t *testing.T, claims map[string]any) string {
	t.Helper()
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	return header + "." + base64.RawURLEncoding.EncodeToString(payload) + ".sig"
}

func TestSafeNextPath(t *testing.T) {
	cases := map[string]string{
		"":                       "/",
		"/":                      "/",
		"/login?code=ABCD-EFGH":  "/login?code=ABCD-EFGH",
		"/tenants/x?tab=invites": "/tenants/x?tab=invites",
		"//evil.example":         "/",
		"https://evil.example":   "/",
		"/\\evil.example":        "/",
		"/ok\r\nX-Injected: 1":   "/",
	}
	for in, want := range cases {
		if got := safeNextPath(in); got != want {
			t.Errorf("safeNextPath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSplitScopes(t *testing.T) {
	if got := strings.Join(splitScopes(""), " "); got != "openid email profile" {
		t.Fatalf("default scopes = %q", got)
	}
	if got := strings.Join(splitScopes("openid, email  profile"), " "); got != "openid email profile" {
		t.Fatalf("parsed scopes = %q", got)
	}
}

func TestDecodeIDTokenClaims(t *testing.T) {
	raw := fakeIDToken(t, map[string]any{
		"sub":                "akadmin",
		"email":              "admin@example.com",
		"preferred_username": "akadmin",
		"name":               "Admin",
		"exp":                time.Now().Add(time.Hour).Unix(),
	})
	claims, ok := decodeIDTokenClaims(raw)
	if !ok {
		t.Fatal("expected valid claims")
	}
	if claims.Subject != "akadmin" || claims.Email != "admin@example.com" || claims.PreferredUsername != "akadmin" {
		t.Fatalf("unexpected claims: %+v", claims)
	}

	expired := fakeIDToken(t, map[string]any{"sub": "akadmin", "exp": time.Now().Add(-time.Minute).Unix()})
	if _, ok := decodeIDTokenClaims(expired); ok {
		t.Fatal("expected expired token to be rejected")
	}
	if _, ok := decodeIDTokenClaims("not-a-jwt"); ok {
		t.Fatal("expected malformed token to be rejected")
	}
}

func TestSessionToken(t *testing.T) {
	if got := sessionToken(httptest.NewRequest("GET", "/v1/admin/tenants", nil)); got != "" {
		t.Fatalf("missing cookie returned %q", got)
	}
	req := httptest.NewRequest("GET", "/v1/admin/tenants", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: fakeIDToken(t, map[string]any{"sub": "akadmin", "exp": time.Now().Add(time.Hour).Unix()})})
	if got := sessionToken(req); got == "" {
		t.Fatal("expected valid session token")
	}
	req = httptest.NewRequest("GET", "/v1/admin/tenants", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "garbage"})
	if got := sessionToken(req); got != "" {
		t.Fatalf("invalid cookie returned %q", got)
	}
}
