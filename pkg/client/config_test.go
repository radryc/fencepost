package client

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
)

func TestParseInviteForms(t *testing.T) {
	ref, err := ParseInvite("fencepost://join?control=https%3A%2F%2Fapi.example.test%2F&token=abc123&tenant=acme")
	if err != nil {
		t.Fatalf("fencepost link: %v", err)
	}
	if ref.ControlURL != "https://api.example.test" || ref.Token != "abc123" || ref.TenantID != "acme" {
		t.Fatalf("parsed fencepost link = %+v", ref)
	}

	ref, err = ParseInvite("https://vpn.example.test/invite?token=tok&tenant=team")
	if err != nil {
		t.Fatalf("https invite URL: %v", err)
	}
	if ref.ControlURL != "https://vpn.example.test" || ref.Token != "tok" || ref.TenantID != "team" {
		t.Fatalf("parsed https link = %+v", ref)
	}

	ref, err = ParseInvite("raw-invite-token_123")
	if err != nil {
		t.Fatalf("raw token: %v", err)
	}
	if ref.ControlURL != "" || ref.Token != "raw-invite-token_123" {
		t.Fatalf("parsed raw token = %+v", ref)
	}

	for _, bad := range []string{
		"",
		"fencepost://join?control=https%3A%2F%2Fapi.example.test", // missing token
		"fencepost://join?token=abc",                              // missing control
		"fencepost://join?control=ftp%3A%2F%2Fapi.example.test&token=abc",
		"ftp://vpn.example.test/?token=abc",
		"https://vpn.example.test/no-token-here",
		"short",
		"has spaces in it",
	} {
		if _, err := ParseInvite(bad); err == nil {
			t.Errorf("ParseInvite(%q) succeeded, want error", bad)
		}
	}
}

func TestConfigAndCacheRoundTrip(t *testing.T) {
	dir := t.TempDir()
	paths := Paths(dir)
	cfg := &Config{
		ControlURL:               "https://api.example.test",
		TenantID:                 "acme",
		NetworkID:                "default",
		NodeID:                   "0123456789abcdef",
		Hostname:                 "laptop",
		IPv4:                     "100.120.0.1",
		Enrolled:                 true,
		HeartbeatIntervalSeconds: 120,
		ActiveCluster:            "prod-eu",
		TransparencyKey:          "cHVibGlj",
		RelayURL:                 "wss://relay.example.test/v1/relay/ws",
		RelayPeer:                "connector-1",
		AllowRelayPeer:           true,
		AdvertiseRoutes:          []string{"10.50.0.0/24"},
		ExitNodeAdvertised:       true,
		ExitNode:                 "exit-1",
	}
	if err := SaveConfig(paths.ConfigPath, cfg); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}
	got, err := LoadConfig(paths.ConfigPath)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if !reflect.DeepEqual(got, cfg) {
		t.Fatalf("config round trip mismatch:\n got %+v\nwant %+v", got, cfg)
	}
	info, err := os.Stat(paths.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("config permissions = %o, want 600", perm)
		}
	}

	if _, err := LoadConfig(filepath.Join(dir, "missing.yaml")); !os.IsNotExist(err) {
		t.Fatalf("missing config error = %v, want IsNotExist", err)
	}
}

func TestDefaultStateDirEnvOverride(t *testing.T) {
	t.Setenv("FENCEPOST_STATE_DIR", "/tmp/custom-fp-state")
	if got := DefaultStateDir(); got != "/tmp/custom-fp-state" {
		t.Fatalf("DefaultStateDir = %q, want env override", got)
	}
	if got := ResolveStateDir("/tmp/flag-state"); got != "/tmp/flag-state" {
		t.Fatalf("ResolveStateDir = %q, want flag override", got)
	}
}
