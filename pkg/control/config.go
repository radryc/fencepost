package control

import (
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/radryc/fencepost/pkg/api"
	"github.com/radryc/fencepost/pkg/ipam"
)

// DefaultSTUNServers are the public 20-byte reflection endpoints used unless
// the operator overrides them with --stun / FENCEPOST_STUN_SERVERS.
var DefaultSTUNServers = []string{
	"stun.cloudflare.com:3478",
	"stun.l.google.com:19302",
}

// Config holds runtime-only control-plane configuration. Nothing here is
// compiled in as environment-specific state.
type Config struct {
	ListenAddr           string
	Domain               string
	APIURL               string
	ConsoleURL           string
	AuthMode             string
	AdminToken           string
	Store                string
	SQLitePath           string
	MonoFSPath           string
	OIDCIssuer           string
	OIDCAudience         string
	GCPProject           string
	FirebaseJWKSURL      string
	TransparencyKeyFile  string
	TransparencyLogFile  string
	BootstrapAuthKey     string
	BootstrapInviteToken string
	BootstrapClusterName string
	PlatformAdmins       []string
	DefaultMaxEndpoints  int
	DefaultCIDR          string
	DefaultMagicDNSIP    string
	HeartbeatInterval    time.Duration
	MaxOfflineCacheHours int
	STUNServers          []string
	MeshDomain           string
	InviteTTL            time.Duration
}

// DefaultConfig returns baseline defaults before flags/env are applied.
func DefaultConfig() Config {
	return Config{
		ListenAddr:           ":8080",
		AuthMode:             "invite",
		Store:                "memory",
		SQLitePath:           "/var/lib/fencepost/control.db",
		MonoFSPath:           "/var/lib/fencepost/control.monofs.json",
		DefaultMaxEndpoints:  25,
		DefaultCIDR:          api.DefaultCIDR,
		DefaultMagicDNSIP:    api.DefaultMagicDNSIP,
		HeartbeatInterval:    120 * time.Second,
		MaxOfflineCacheHours: 24,
		STUNServers:          append([]string(nil), DefaultSTUNServers...),
		InviteTTL:            24 * time.Hour,
		FirebaseJWKSURL:      defaultFirebaseJWKSURL,
	}
}

// ParseConfig parses CLI flags with FENCEPOST_* environment fallbacks. Flags
// explicitly supplied on the command line override environment values.
func ParseConfig(args []string, getenv func(string) string, errOut io.Writer) (Config, error) {
	cfg := DefaultConfig()
	if getenv == nil {
		getenv = func(string) string { return "" }
	}

	cfg.ListenAddr = envOr(getenv, "FENCEPOST_LISTEN", cfg.ListenAddr)
	cfg.Domain = getenv("FENCEPOST_DOMAIN")
	cfg.APIURL = getenv("FENCEPOST_API_URL")
	cfg.ConsoleURL = getenv("FENCEPOST_CONSOLE_URL")
	cfg.AuthMode = envOr(getenv, "FENCEPOST_AUTH_MODE", cfg.AuthMode)
	cfg.AdminToken = getenv("FENCEPOST_ADMIN_TOKEN")
	cfg.Store = envOr(getenv, "FENCEPOST_STORE", cfg.Store)
	cfg.SQLitePath = envOr(getenv, "FENCEPOST_SQLITE_PATH", cfg.SQLitePath)
	cfg.MonoFSPath = envOr(getenv, "FENCEPOST_MONOFS_PATH", cfg.MonoFSPath)
	cfg.OIDCIssuer = getenv("FENCEPOST_OIDC_ISSUER")
	cfg.OIDCAudience = getenv("FENCEPOST_OIDC_AUDIENCE")
	cfg.GCPProject = firstEnv(getenv, "FENCEPOST_GCP_PROJECT", "GOOGLE_CLOUD_PROJECT")
	cfg.FirebaseJWKSURL = envOr(getenv, "FENCEPOST_FIREBASE_JWKS_URL", cfg.FirebaseJWKSURL)
	cfg.TransparencyKeyFile = getenv("FENCEPOST_TRANSPARENCY_KEY_FILE")
	cfg.TransparencyLogFile = getenv("FENCEPOST_TRANSPARENCY_LOG_FILE")
	cfg.BootstrapAuthKey = getenv("FENCEPOST_BOOTSTRAP_AUTH_KEY")
	cfg.BootstrapInviteToken = getenv("FENCEPOST_BOOTSTRAP_INVITE_TOKEN")
	cfg.BootstrapClusterName = envOr(getenv, "FENCEPOST_BOOTSTRAP_CLUSTER_NAME", "strata-dev")
	if v := getenv("FENCEPOST_PLATFORM_ADMINS"); v != "" {
		cfg.PlatformAdmins = splitList(v)
	}
	cfg.DefaultCIDR = envOr(getenv, "FENCEPOST_CIDR", cfg.DefaultCIDR)
	cfg.DefaultMagicDNSIP = envOr(getenv, "FENCEPOST_MAGIC_DNS_IP", cfg.DefaultMagicDNSIP)
	cfg.MeshDomain = getenv("FENCEPOST_MESH_DOMAIN")

	var err error
	if v := getenv("FENCEPOST_DEFAULT_MAX_ENDPOINTS"); v != "" {
		if cfg.DefaultMaxEndpoints, err = strconv.Atoi(v); err != nil {
			return cfg, fmt.Errorf("FENCEPOST_DEFAULT_MAX_ENDPOINTS: %w", err)
		}
	}
	if v := getenv("FENCEPOST_HEARTBEAT_INTERVAL"); v != "" {
		if cfg.HeartbeatInterval, err = parseDurationOrSeconds(v); err != nil {
			return cfg, fmt.Errorf("FENCEPOST_HEARTBEAT_INTERVAL: %w", err)
		}
	}
	if v := getenv("FENCEPOST_MAX_OFFLINE_CACHE_HOURS"); v != "" {
		if cfg.MaxOfflineCacheHours, err = strconv.Atoi(v); err != nil {
			return cfg, fmt.Errorf("FENCEPOST_MAX_OFFLINE_CACHE_HOURS: %w", err)
		}
	}
	if v := getenv("FENCEPOST_STUN_SERVERS"); v != "" {
		cfg.STUNServers = splitList(v)
	}
	if v := getenv("FENCEPOST_INVITE_TTL"); v != "" {
		if cfg.InviteTTL, err = parseDurationOrSeconds(v); err != nil {
			return cfg, fmt.Errorf("FENCEPOST_INVITE_TTL: %w", err)
		}
	}

	fs := flag.NewFlagSet("fencepost-control", flag.ContinueOnError)
	if errOut != nil {
		fs.SetOutput(errOut)
	}
	stunFlag := strings.Join(cfg.STUNServers, ",")
	platformAdminsFlag := strings.Join(cfg.PlatformAdmins, ",")
	fs.StringVar(&cfg.ListenAddr, "listen", cfg.ListenAddr, "HTTPS/HTTP listen address (env FENCEPOST_LISTEN)")
	fs.StringVar(&cfg.Domain, "domain", cfg.Domain, "public console/control domain, e.g. vpn.example.com (env FENCEPOST_DOMAIN)")
	fs.StringVar(&cfg.APIURL, "api-url", cfg.APIURL, "public API base URL returned by /.well-known/fencepost (env FENCEPOST_API_URL)")
	fs.StringVar(&cfg.ConsoleURL, "console-url", cfg.ConsoleURL, "public web console URL returned by /.well-known/fencepost (env FENCEPOST_CONSOLE_URL)")
	fs.StringVar(&cfg.AuthMode, "auth-mode", cfg.AuthMode, "authentication mode: invite, oidc, or firebase (env FENCEPOST_AUTH_MODE)")
	fs.StringVar(&cfg.OIDCIssuer, "oidc-issuer", cfg.OIDCIssuer, "OIDC issuer URL when --auth-mode=oidc (env FENCEPOST_OIDC_ISSUER)")
	fs.StringVar(&cfg.OIDCAudience, "oidc-audience", cfg.OIDCAudience, "OIDC token audience when --auth-mode=oidc (env FENCEPOST_OIDC_AUDIENCE)")
	fs.StringVar(&cfg.GCPProject, "gcp-project", cfg.GCPProject, "GCP/Firebase project ID for --store=firestore or --auth-mode=firebase (env FENCEPOST_GCP_PROJECT)")
	fs.StringVar(&cfg.FirebaseJWKSURL, "firebase-jwks-url", cfg.FirebaseJWKSURL, "Firebase Auth JWT JWKS URL (default Google securetoken JWKS; env FENCEPOST_FIREBASE_JWKS_URL)")
	fs.StringVar(&cfg.TransparencyKeyFile, "transparency-key-file", cfg.TransparencyKeyFile, "optional Ed25519 key file enabling the signed key transparency log (env FENCEPOST_TRANSPARENCY_KEY_FILE)")
	fs.StringVar(&cfg.TransparencyLogFile, "transparency-log-file", cfg.TransparencyLogFile, "optional JSONL transparency log path (defaults to <key-file>.log; env FENCEPOST_TRANSPARENCY_LOG_FILE)")
	fs.StringVar(&cfg.BootstrapAuthKey, "bootstrap-auth-key", cfg.BootstrapAuthKey, "optional reusable cluster connector auth key to create for tenant default at startup (env FENCEPOST_BOOTSTRAP_AUTH_KEY)")
	fs.StringVar(&cfg.BootstrapInviteToken, "bootstrap-invite-token", cfg.BootstrapInviteToken, "optional long-lived invite token to create for tenant default at startup (env FENCEPOST_BOOTSTRAP_INVITE_TOKEN)")
	fs.StringVar(&cfg.BootstrapClusterName, "bootstrap-cluster-name", cfg.BootstrapClusterName, "Strata cluster name attached to the bootstrap connector auth key (env FENCEPOST_BOOTSTRAP_CLUSTER_NAME)")
	fs.StringVar(&platformAdminsFlag, "platform-admins", platformAdminsFlag, "comma-separated OIDC emails/subjects with platform admin role (env FENCEPOST_PLATFORM_ADMINS)")
	fs.StringVar(&cfg.AdminToken, "admin-token", cfg.AdminToken, "platform admin bearer token (env FENCEPOST_ADMIN_TOKEN)")
	fs.StringVar(&cfg.Store, "store", cfg.Store, "control-plane store: memory, sqlite, monofs, or firestore (env FENCEPOST_STORE)")
	fs.StringVar(&cfg.SQLitePath, "sqlite-path", cfg.SQLitePath, "SQLite database path when --store=sqlite (env FENCEPOST_SQLITE_PATH)")
	fs.StringVar(&cfg.MonoFSPath, "monofs-path", cfg.MonoFSPath, "MonoFS database file when --store=monofs (env FENCEPOST_MONOFS_PATH)")
	fs.IntVar(&cfg.DefaultMaxEndpoints, "default-max-endpoints", cfg.DefaultMaxEndpoints, "default tenant endpoint quota; -1 unlimited (env FENCEPOST_DEFAULT_MAX_ENDPOINTS)")
	fs.StringVar(&cfg.DefaultCIDR, "cidr", cfg.DefaultCIDR, "default mesh IPv4 CIDR for new tenants (env FENCEPOST_CIDR)")
	fs.StringVar(&cfg.DefaultMagicDNSIP, "magic-dns-ip", cfg.DefaultMagicDNSIP, "reserved embedded MagicDNS IP (env FENCEPOST_MAGIC_DNS_IP)")
	fs.Var(&durationValue{dst: &cfg.HeartbeatInterval}, "heartbeat-interval", "idle heartbeat interval, e.g. 120s (env FENCEPOST_HEARTBEAT_INTERVAL)")
	fs.IntVar(&cfg.MaxOfflineCacheHours, "max-offline-cache-hours", cfg.MaxOfflineCacheHours, "default offline netmap cache lifetime in hours (env FENCEPOST_MAX_OFFLINE_CACHE_HOURS)")
	fs.StringVar(&stunFlag, "stun", stunFlag, "comma-separated STUN servers returned by discovery (env FENCEPOST_STUN_SERVERS)")
	fs.StringVar(&cfg.MeshDomain, "mesh-domain", cfg.MeshDomain, "optional public mesh DNS suffix (env FENCEPOST_MESH_DOMAIN)")
	fs.Var(&durationValue{dst: &cfg.InviteTTL}, "invite-ttl", "default invite/auth-key lifetime (env FENCEPOST_INVITE_TTL)")
	if err := fs.Parse(args); err != nil {
		return cfg, err
	}
	cfg.STUNServers = splitList(stunFlag)
	cfg.PlatformAdmins = splitList(platformAdminsFlag)

	if err := cfg.Validate(); err != nil {
		return cfg, err
	}
	return cfg, nil
}

// Validate checks configuration invariants without contacting any backend.
func (c *Config) Validate() error {
	c.ListenAddr = strings.TrimSpace(c.ListenAddr)
	if c.ListenAddr == "" {
		return fmt.Errorf("--listen must not be empty")
	}
	c.APIURL = strings.TrimRight(strings.TrimSpace(c.APIURL), "/")
	c.ConsoleURL = strings.TrimRight(strings.TrimSpace(c.ConsoleURL), "/")
	c.Domain = strings.TrimSpace(c.Domain)
	c.MeshDomain = strings.TrimSpace(c.MeshDomain)
	if c.AuthMode == "" {
		c.AuthMode = "invite"
	}
	switch c.AuthMode {
	case "invite":
	case "firebase":
		c.GCPProject = strings.TrimSpace(c.GCPProject)
		if c.GCPProject == "" {
			return fmt.Errorf("--gcp-project is required when --auth-mode=firebase")
		}
		if strings.TrimSpace(c.FirebaseJWKSURL) == "" {
			c.FirebaseJWKSURL = defaultFirebaseJWKSURL
		}
	case "oidc":
		c.OIDCIssuer = strings.TrimRight(strings.TrimSpace(c.OIDCIssuer), "/")
		c.OIDCAudience = strings.TrimSpace(c.OIDCAudience)
		if c.OIDCIssuer == "" {
			return fmt.Errorf("--oidc-issuer is required when --auth-mode=oidc")
		}
		if c.OIDCAudience == "" {
			return fmt.Errorf("--oidc-audience is required when --auth-mode=oidc")
		}
	default:
		return fmt.Errorf("--auth-mode=%q is not supported (supported: invite, oidc, firebase)", c.AuthMode)
	}
	c.Store = strings.ToLower(strings.TrimSpace(c.Store))
	if c.Store == "" {
		c.Store = "memory"
	}
	switch c.Store {
	case "memory":
	case "sqlite":
		if strings.TrimSpace(c.SQLitePath) == "" {
			return fmt.Errorf("--sqlite-path must not be empty when --store=sqlite")
		}
	case "monofs":
		if strings.TrimSpace(c.MonoFSPath) == "" {
			return fmt.Errorf("--monofs-path must not be empty when --store=monofs")
		}
	case "firestore":
		c.GCPProject = strings.TrimSpace(c.GCPProject)
		if c.GCPProject == "" {
			return fmt.Errorf("--gcp-project is required when --store=firestore")
		}
	default:
		return fmt.Errorf("--store=%q is not supported (supported: memory, sqlite, monofs, firestore)", c.Store)
	}
	c.BootstrapAuthKey = strings.TrimSpace(c.BootstrapAuthKey)
	c.BootstrapInviteToken = strings.TrimSpace(c.BootstrapInviteToken)
	c.BootstrapClusterName = strings.TrimSpace(c.BootstrapClusterName)
	if len(c.BootstrapClusterName) > 64 {
		return fmt.Errorf("--bootstrap-cluster-name must be at most 64 characters")
	}
	c.TransparencyKeyFile = strings.TrimSpace(c.TransparencyKeyFile)
	c.TransparencyLogFile = strings.TrimSpace(c.TransparencyLogFile)
	if c.TransparencyLogFile != "" && c.TransparencyKeyFile == "" {
		return fmt.Errorf("--transparency-key-file is required when --transparency-log-file is set")
	}
	if c.TransparencyKeyFile != "" && c.TransparencyLogFile == "" {
		c.TransparencyLogFile = c.TransparencyKeyFile + ".log"
	}
	if c.DefaultMaxEndpoints < -1 {
		return fmt.Errorf("--default-max-endpoints must be >= -1")
	}
	if c.MaxOfflineCacheHours < 1 || c.MaxOfflineCacheHours > 168 {
		return fmt.Errorf("--max-offline-cache-hours must be between 1 and 168")
	}
	if c.HeartbeatInterval < 10*time.Second || c.HeartbeatInterval > 10*time.Minute {
		return fmt.Errorf("--heartbeat-interval must be between 10s and 10m")
	}
	if c.InviteTTL < 5*time.Minute || c.InviteTTL > 7*24*time.Hour {
		return fmt.Errorf("--invite-ttl must be between 5m and 168h")
	}
	if len(c.STUNServers) == 0 {
		return fmt.Errorf("at least one STUN server is required")
	}
	for _, s := range c.STUNServers {
		if _, _, err := net.SplitHostPort(s); err != nil {
			return fmt.Errorf("invalid STUN server %q: %w", s, err)
		}
	}
	alloc, err := ipam.New(c.DefaultCIDR, c.DefaultMagicDNSIP)
	if err != nil {
		return fmt.Errorf("--cidr/--magic-dns-ip: %w", err)
	}
	dnsIP, err := netip.ParseAddr(c.DefaultMagicDNSIP)
	if err != nil || !dnsIP.Is4() {
		return fmt.Errorf("--magic-dns-ip %q must be an IPv4 address", c.DefaultMagicDNSIP)
	}
	if !alloc.Contains(dnsIP) {
		return fmt.Errorf("--magic-dns-ip %s must lie inside --cidr %s", c.DefaultMagicDNSIP, c.DefaultCIDR)
	}
	return nil
}

const defaultFirebaseJWKSURL = "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com"

func firstEnv(getenv func(string) string, keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(getenv(k)); v != "" {
			return v
		}
	}
	return ""
}

func envOr(getenv func(string) string, key, def string) string {
	if v := getenv(key); v != "" {
		return v
	}
	return def
}

func splitList(v string) []string {
	parts := strings.Split(v, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func parseDurationOrSeconds(v string) (time.Duration, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0, fmt.Errorf("empty duration")
	}
	if n, err := strconv.Atoi(v); err == nil {
		return time.Duration(n) * time.Second, nil
	}
	return time.ParseDuration(v)
}

type durationValue struct {
	dst *time.Duration
}

func (d *durationValue) String() string {
	if d == nil || d.dst == nil {
		return ""
	}
	return d.dst.String()
}

func (d *durationValue) Set(v string) error {
	parsed, err := parseDurationOrSeconds(v)
	if err != nil {
		return err
	}
	*d.dst = parsed
	return nil
}
