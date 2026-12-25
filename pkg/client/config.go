// Package client contains the local Fencepost client state, invite parsing,
// and the control-plane API client.
package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/radryc/fencepost/pkg/api"
	"github.com/radryc/fencepost/pkg/keys"
	"gopkg.in/yaml.v3"
)

// Config is persisted at <state-dir>/config.yaml.
type Config struct {
	ControlURL               string    `yaml:"controlUrl,omitempty"`
	TenantID                 string    `yaml:"tenantId,omitempty"`
	NetworkID                string    `yaml:"networkId,omitempty"`
	NodeID                   string    `yaml:"nodeId,omitempty"`
	Hostname                 string    `yaml:"hostname,omitempty"`
	IPv4                     string    `yaml:"ipv4,omitempty"`
	Domain                   string    `yaml:"domain,omitempty"`
	MeshDNSIP                string    `yaml:"meshDnsIp,omitempty"`
	HeartbeatIntervalSeconds int       `yaml:"heartbeatIntervalSeconds,omitempty"`
	MaxOfflineCacheHours     int       `yaml:"maxOfflineCacheHours,omitempty"`
	LastETag                 string    `yaml:"lastEtag,omitempty"`
	LastSync                 time.Time `yaml:"lastSync,omitempty"`
	ActiveCluster            string    `yaml:"activeCluster,omitempty"`
	TransparencyKey          string    `yaml:"transparencyKey,omitempty"`
	RelayURL                 string    `yaml:"relayUrl,omitempty"`
	RelayPeer                string    `yaml:"relayPeer,omitempty"`
	AllowRelayPeer           bool      `yaml:"allowRelayPeer,omitempty"`
	AdvertiseRoutes          []string  `yaml:"advertiseRoutes,omitempty"`
	ExitNodeAdvertised       bool      `yaml:"exitNodeAdvertised,omitempty"`
	ExitNode                 string    `yaml:"exitNode,omitempty"`
	Enrolled                 bool      `yaml:"enrolled,omitempty"`
}

// StatePaths describes files inside a Fencepost state directory.
type StatePaths struct {
	Dir         string
	ConfigPath  string
	KeysPath    string
	CachePath   string
	PQStatePath string
}

// Paths returns the canonical file layout for dir.
func Paths(dir string) StatePaths {
	return StatePaths{
		Dir:         dir,
		ConfigPath:  filepath.Join(dir, "config.yaml"),
		KeysPath:    filepath.Join(dir, "keys.json"),
		CachePath:   filepath.Join(dir, "netmap.cache.json"),
		PQStatePath: filepath.Join(dir, "pq-psks.json"),
	}
}

// DefaultStateDir resolves the state directory. If FENCEPOST_STATE_DIR is set
// it wins. Root on Linux uses /var/lib/fencepost per the design; unprivileged
// standalone use falls back to the user config directory until fencepostd
// owns the privileged path.
func DefaultStateDir() string {
	if env := strings.TrimSpace(os.Getenv("FENCEPOST_STATE_DIR")); env != "" {
		return env
	}
	if runtime.GOOS == "windows" {
		if pd := os.Getenv("ProgramData"); pd != "" {
			return filepath.Join(pd, "Fencepost")
		}
	} else if os.Geteuid() == 0 {
		return "/var/lib/fencepost"
	}
	if dir, err := os.UserConfigDir(); err == nil && dir != "" {
		return filepath.Join(dir, "fencepost")
	}
	return filepath.Join(".", ".fencepost")
}

// ResolveStateDir merges an explicit flag value, environment, and default.
func ResolveStateDir(flagValue string) string {
	if v := strings.TrimSpace(flagValue); v != "" {
		return v
	}
	return DefaultStateDir()
}

// LoadConfig reads config.yaml. A missing file returns os.ErrNotExist.
func LoadConfig(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg Config
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return &cfg, nil
}

// SaveConfig writes config.yaml atomically with 0600 permissions.
func SaveConfig(path string, cfg *Config) error {
	raw, err := yaml.Marshal(cfg)
	if err != nil {
		return err
	}
	return keys.WriteFileAtomic(path, raw, 0o600)
}

// LoadCache reads the cached netmap. A missing file returns os.ErrNotExist.
func LoadCache(path string) (*api.Netmap, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var nm api.Netmap
	if err := json.Unmarshal(raw, &nm); err != nil {
		return nil, fmt.Errorf("parse netmap cache %s: %w", path, err)
	}
	if nm.MeshDNSIP == "" {
		nm.MeshDNSIP = api.DefaultMeshDNSIP
	}
	return &nm, nil
}

// SaveCache writes the cached netmap atomically with 0600 permissions.
func SaveCache(path string, nm *api.Netmap) error {
	raw, err := json.MarshalIndent(nm, "", "  ")
	if err != nil {
		return err
	}
	return keys.WriteFileAtomic(path, append(raw, '\n'), 0o600)
}

// InviteRef is a parsed invite link or raw invite token.
type InviteRef struct {
	ControlURL string
	Token      string
	TenantID   string
}

// ParseInvite accepts fencepost://join?... links, https invite URLs, or a raw
// invite token (which requires an already-configured control URL).
func ParseInvite(input string) (*InviteRef, error) {
	input = strings.TrimSpace(input)
	if input == "" {
		return nil, errors.New("invite is empty")
	}
	if strings.HasPrefix(input, "fencepost://") {
		u, err := url.Parse(input)
		if err != nil {
			return nil, fmt.Errorf("parse invite link: %w", err)
		}
		q := u.Query()
		ref := &InviteRef{
			ControlURL: normalizeControlURL(q.Get("control")),
			Token:      q.Get("token"),
			TenantID:   q.Get("tenant"),
		}
		if ref.Token == "" {
			return nil, errors.New("invite link is missing the token parameter")
		}
		if ref.ControlURL == "" {
			return nil, errors.New("invite link is missing the control parameter")
		}
		if err := validateControlURL(ref.ControlURL); err != nil {
			return nil, err
		}
		return ref, nil
	}
	if strings.HasPrefix(input, "http://") || strings.HasPrefix(input, "https://") {
		u, err := url.Parse(input)
		if err != nil {
			return nil, fmt.Errorf("parse invite URL: %w", err)
		}
		q := u.Query()
		token := q.Get("token")
		if token == "" {
			token = q.Get("invite")
		}
		if token == "" {
			return nil, errors.New("URL is not an invite link (missing token parameter)")
		}
		control := q.Get("control")
		if control == "" {
			control = u.Scheme + "://" + u.Host
		}
		ref := &InviteRef{
			ControlURL: normalizeControlURL(control),
			Token:      token,
			TenantID:   q.Get("tenant"),
		}
		if err := validateControlURL(ref.ControlURL); err != nil {
			return nil, err
		}
		return ref, nil
	}
	if strings.Contains(input, "://") {
		return nil, errors.New("unsupported invite link scheme (use fencepost:// or https://)")
	}
	if len(input) < 8 || len(input) > 512 || strings.ContainsAny(input, " \t\r\n") {
		return nil, errors.New("invite must be a fencepost:// link, an https invite URL, or an invite token")
	}
	return &InviteRef{Token: input}, nil
}

func normalizeControlURL(s string) string {
	return strings.TrimRight(strings.TrimSpace(s), "/")
}

func validateControlURL(s string) error {
	u, err := url.Parse(s)
	if err != nil {
		return fmt.Errorf("invalid control URL: %w", err)
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return errors.New("control URL must use https:// (or http:// for local development)")
	}
	if u.Host == "" {
		return errors.New("control URL is missing a host")
	}
	return nil
}
