package auth

import (
	"crypto/ed25519"
	"crypto/rand"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestSignVerifyCanonical(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"hello":"world"}`)
	canonical := Canonical("post", "/v1/tenants/acme/nodes/n1/heartbeat", "", "2026-12-21T10:00:00Z", "nonce-1234567890", body)
	wantPrefix := "fencepost-req-v1\nPOST\n/v1/tenants/acme/nodes/n1/heartbeat\n\n2026-12-21T10:00:00Z\nnonce-1234567890\n"
	if !strings.HasPrefix(canonical, wantPrefix) {
		t.Fatalf("canonical form mismatch: %q", canonical)
	}
	if len(strings.Split(canonical, "\n")) != 7 {
		t.Fatalf("canonical form should have 7 lines: %q", canonical)
	}

	pubB64 := EncodePublicKey(pub)
	sig := Sign(priv, "POST", "/v1/tenants/acme/nodes/n1/heartbeat", "", "2026-12-21T10:00:00Z", "nonce-1234567890", body)
	if err := Verify(pubB64, "POST", "/v1/tenants/acme/nodes/n1/heartbeat", "", "2026-12-21T10:00:00Z", "nonce-1234567890", sig, body); err != nil {
		t.Fatalf("verify valid signature: %v", err)
	}
	if err := Verify(pubB64, "POST", "/v1/tenants/acme/nodes/n1/heartbeat", "", "2026-12-21T10:00:00Z", "nonce-1234567890", sig, []byte(`{"tampered":true}`)); err == nil {
		t.Fatal("expected tampered body to fail verification")
	}
	if err := Verify(pubB64, "GET", "/v1/tenants/acme/nodes/n1/heartbeat", "", "2026-12-21T10:00:00Z", "nonce-1234567890", sig, body); err == nil {
		t.Fatal("expected method mismatch to fail verification")
	}
}

func TestTimestampParsingAndSkew(t *testing.T) {
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	for _, ts := range []string{
		now.Format(time.RFC3339Nano),
		strconv.FormatInt(now.Unix(), 10),
		strconv.FormatInt(now.UnixMilli(), 10),
	} {
		if err := CheckTimestamp(ts, now); err != nil {
			t.Fatalf("timestamp %q should be accepted at now: %v", ts, err)
		}
	}
	if err := CheckTimestamp(now.Add(-TimeSkewForTest()).Format(time.RFC3339), now); err == nil {
		t.Fatal("expected old timestamp to be rejected")
	}
	if err := CheckTimestamp("not-a-time", now); err == nil {
		t.Fatal("expected invalid timestamp to be rejected")
	}
}

func TimeSkewForTest() time.Duration { return ClockSkew + time.Second }
