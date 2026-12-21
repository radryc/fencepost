package control

import (
	"bytes"
	"errors"
	"flag"
	"testing"
	"time"
)

func envMap(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestDefaultConfigValid(t *testing.T) {
	cfg := DefaultConfig()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("DefaultConfig should validate: %v", err)
	}
	if cfg.AuthMode != "invite" || cfg.HeartbeatInterval != 120*time.Second || cfg.DefaultMaxEndpoints != 25 || cfg.Store != "memory" {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
}

func TestParseConfigEnvAndFlags(t *testing.T) {
	var errBuf bytes.Buffer
	env := envMap(map[string]string{
		"FENCEPOST_HEARTBEAT_INTERVAL":    "90",
		"FENCEPOST_DEFAULT_MAX_ENDPOINTS": "7",
		"FENCEPOST_STUN_SERVERS":          "stun.example.test:3478, stun2.example.test:3479",
		"FENCEPOST_ADMIN_TOKEN":           "env-token",
		"FENCEPOST_STORE":                 "sqlite",
		"FENCEPOST_SQLITE_PATH":           "/tmp/env.db",
	})
	cfg, err := ParseConfig([]string{"--admin-token", "flag-token", "--listen", "127.0.0.1:9999", "--sqlite-path", "/tmp/flag.db"}, env, &errBuf)
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	if cfg.Store != "sqlite" || cfg.SQLitePath != "/tmp/flag.db" {
		t.Fatalf("store config = %q path %q, want sqlite and flag override", cfg.Store, cfg.SQLitePath)
	}
	if cfg.HeartbeatInterval != 90*time.Second {
		t.Fatalf("heartbeat = %s, want 90s", cfg.HeartbeatInterval)
	}
	if cfg.DefaultMaxEndpoints != 7 {
		t.Fatalf("default max endpoints = %d, want 7", cfg.DefaultMaxEndpoints)
	}
	if len(cfg.STUNServers) != 2 || cfg.STUNServers[0] != "stun.example.test:3478" {
		t.Fatalf("STUN servers = %v", cfg.STUNServers)
	}
	if cfg.AdminToken != "flag-token" {
		t.Fatalf("admin token = %q, want flag to override env", cfg.AdminToken)
	}
	if cfg.ListenAddr != "127.0.0.1:9999" {
		t.Fatalf("listen = %q", cfg.ListenAddr)
	}
}

func TestParseConfigValidationAndHelp(t *testing.T) {
	var errBuf bytes.Buffer
	if _, err := ParseConfig([]string{"--auth-mode", "firebase"}, envMap(nil), &errBuf); err == nil {
		t.Fatal("expected firebase without --gcp-project to fail validation")
	}
	firebaseCfg, err := ParseConfig([]string{"--auth-mode", "firebase", "--gcp-project", "demo-project"}, envMap(nil), &errBuf)
	if err != nil || firebaseCfg.GCPProject != "demo-project" || firebaseCfg.FirebaseJWKSURL == "" {
		t.Fatalf("firebase config = %+v err=%v", firebaseCfg, err)
	}
	if _, err := ParseConfig([]string{"--auth-mode", "oidc"}, envMap(nil), &errBuf); err == nil {
		t.Fatal("expected oidc without issuer/audience to fail validation")
	}
	oidcCfg, err := ParseConfig([]string{
		"--auth-mode", "oidc", "--oidc-issuer", "https://issuer.example.test", "--oidc-audience", "fencepost",
		"--platform-admins", "admin@example.com, ops@example.com",
	}, envMap(nil), &errBuf)
	if err != nil {
		t.Fatalf("oidc config: %v", err)
	}
	if oidcCfg.AuthMode != "oidc" || oidcCfg.OIDCIssuer != "https://issuer.example.test" || len(oidcCfg.PlatformAdmins) != 2 {
		t.Fatalf("oidc config = %+v", oidcCfg)
	}
	if _, err := ParseConfig([]string{"--store", "firestore"}, envMap(nil), &errBuf); err == nil {
		t.Fatal("expected firestore without --gcp-project to fail validation")
	}
	firestoreCfg, err := ParseConfig([]string{"--store", "firestore", "--gcp-project", "demo-project"}, envMap(nil), &errBuf)
	if err != nil || firestoreCfg.Store != "firestore" || firestoreCfg.GCPProject != "demo-project" {
		t.Fatalf("firestore config = %+v err=%v", firestoreCfg, err)
	}
	if _, err := ParseConfig([]string{"--store", "sqlite", "--sqlite-path", ""}, envMap(nil), &errBuf); err == nil {
		t.Fatal("expected empty sqlite path to be rejected")
	}
	if _, err := ParseConfig([]string{"--store", "monofs", "--monofs-path", ""}, envMap(nil), &errBuf); err == nil {
		t.Fatal("expected empty monofs path to be rejected")
	}
	if cfg, err := ParseConfig([]string{"--store", "monofs"}, envMap(nil), &errBuf); err != nil || cfg.MonoFSPath == "" {
		t.Fatalf("monofs defaults rejected: cfg=%+v err=%v", cfg, err)
	}
	if cfg, err := ParseConfig([]string{"--store", "sqlite"}, envMap(nil), &errBuf); err != nil || cfg.SQLitePath == "" {
		t.Fatalf("sqlite defaults rejected: cfg=%+v err=%v", cfg, err)
	}
	if _, err := ParseConfig([]string{"--cidr", "100.121.0.0/16"}, envMap(nil), &errBuf); err == nil {
		t.Fatal("expected default magic DNS IP outside custom CIDR to be rejected")
	}
	if _, err := ParseConfig([]string{"--cidr", "100.121.0.0/16", "--magic-dns-ip", "100.121.0.53"}, envMap(nil), &errBuf); err != nil {
		t.Fatalf("matching cidr/magic pair rejected: %v", err)
	}
	if _, err := ParseConfig([]string{"--heartbeat-interval", "1s"}, envMap(nil), &errBuf); err == nil {
		t.Fatal("expected too-short heartbeat to be rejected")
	}
	if _, err := ParseConfig([]string{"--stun", ""}, envMap(nil), &errBuf); err == nil {
		t.Fatal("expected empty STUN list to be rejected")
	}
	if _, err := ParseConfig([]string{"--help"}, envMap(nil), &errBuf); !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("--help error = %v, want flag.ErrHelp", err)
	}
	if _, err := ParseConfig(nil, envMap(map[string]string{"FENCEPOST_DEFAULT_MAX_ENDPOINTS": "abc"}), &errBuf); err == nil {
		t.Fatal("expected invalid env int to fail")
	}
}
