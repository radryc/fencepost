package connector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	wgtun "golang.zx2c4.com/wireguard/tun"

	"github.com/radryc/fencepost/pkg/api"
	"github.com/radryc/fencepost/pkg/client"
	"github.com/radryc/fencepost/pkg/daemon"
	"github.com/radryc/fencepost/pkg/keys"
	"github.com/radryc/fencepost/pkg/lbedge"
	"github.com/radryc/fencepost/pkg/relay"
	"github.com/radryc/fencepost/pkg/strata"
	"github.com/radryc/fencepost/pkg/version"
	"github.com/radryc/fencepost/pkg/wgengine"
)

// TUNFactory creates the userspace TUN/netstack device and a VPN listener
// factory bound to the connector's assigned mesh IPv4. The factory is supplied
// by cmd/fencepost-connector so gvisor/netstack stays isolated from the
// Windows/macOS client builds.
type TUNFactory func(selfIP netip.Addr, mtu int) (wgtun.Device, lbedge.ListenFunc, error)

// Options configures a connector gateway.
type Options struct {
	StateDir           string
	StateStore         StateStore
	ControlURL         string
	AuthKey            string
	Hostname           string
	ClusterName        string
	DiscoListen        string
	STUNServers        []string
	AdvertiseEndpoints []string
	MTU                int
	HeartbeatInterval  time.Duration
	Logger             *slog.Logger
	Now                func() time.Time

	LBRegistryURL   string
	LBRegistryToken string
	LBAccount       string
	LBDialHost      string
	IngressHost     string
	StaticForwards  map[int]string
	ReservedPorts   map[int]bool
	LBPollInterval  time.Duration

	HealthListen string
	RelayListen  string // optional local TCP address serving /v1/relay/ws (for example :41823)
	NewTUN       TUNFactory
	NewGateway   func(GatewayOptions) (*Gateway, error)
}

// Connector runs the unprivileged Kubernetes gateway.
type Connector struct {
	opts  Options
	store StateStore
	paths client.StatePaths
	log   *slog.Logger
	now   func() time.Time
}

// New validates opts and creates a Connector. Call Run to enroll and serve.
func New(opts Options) (*Connector, error) {
	if strings.TrimSpace(opts.StateDir) == "" {
		opts.StateDir = client.ResolveStateDir("")
	}
	if opts.MTU <= 0 {
		opts.MTU = api.DefaultMTU
	}
	if strings.TrimSpace(opts.DiscoListen) == "" {
		opts.DiscoListen = ":41820"
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.Now == nil {
		opts.Now = func() time.Time { return time.Now().UTC() }
	}
	if opts.NewGateway == nil {
		opts.NewGateway = NewGateway
	}
	store := opts.StateStore
	if store == nil {
		store = FileStateStore{Path: filepath.Join(opts.StateDir, "connector-state.json")}
	}
	return &Connector{
		opts:  opts,
		store: store,
		paths: client.Paths(opts.StateDir),
		log:   opts.Logger,
		now:   opts.Now,
	}, nil
}

// Run loads or creates the connector identity, enrolls using the auth key when
// needed, starts the netstack/VPN data plane, and serves Strata forwarding
// until ctx is canceled.
func (c *Connector) Run(ctx context.Context) error {
	if c.opts.NewTUN == nil {
		return errors.New("connector: NewTUN factory is required")
	}
	id, cfg, err := c.loadOrEnroll(ctx)
	if err != nil {
		return err
	}
	selfIP, err := netip.ParseAddr(strings.TrimSpace(cfg.IPv4))
	if err != nil || !selfIP.Is4() {
		return fmt.Errorf("connector: invalid assigned IPv4 %q", cfg.IPv4)
	}
	tunDev, listenFn, err := c.opts.NewTUN(selfIP.Unmap(), c.opts.MTU)
	if err != nil {
		return fmt.Errorf("connector: create userspace netstack: %w", err)
	}
	tunDev = &onceCloseTUN{Device: tunDev}
	defer tunDev.Close()

	var registry *lbedge.RegistryClient
	lbURL := strings.TrimSpace(c.opts.LBRegistryURL)
	switch strings.ToLower(lbURL) {
	case "", "off", "disabled", "none":
		lbURL = ""
	default:
		registry = lbedge.NewRegistryClient(lbURL, c.opts.LBRegistryToken, nil)
	}
	reserved := c.opts.ReservedPorts
	if reserved == nil {
		reserved = map[int]bool{80: true, 443: true, 4317: true, 4318: true, 30089: true}
	}
	gw, err := c.opts.NewGateway(GatewayOptions{
		Listen:         listenFn,
		LBDialHost:     c.opts.LBDialHost,
		IngressHost:    c.opts.IngressHost,
		StaticForwards: c.opts.StaticForwards,
		Reserved:       reserved,
		LBRegistry:     registry,
		LBAccount:      c.opts.LBAccount,
		PollInterval:   c.opts.LBPollInterval,
		Logger:         c.log,
	})
	if err != nil {
		return err
	}
	if err := gw.Start(ctx); err != nil {
		return err
	}
	defer gw.Close()

	cluster := strings.TrimSpace(c.opts.ClusterName)
	if cluster == "" {
		cluster = "(auth-key default)"
	}
	healthSrv, healthLn, err := c.startHealth(ctx, gw, cfg, cluster)
	if err != nil {
		return err
	}
	if healthSrv != nil {
		defer func() {
			shCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = healthSrv.Shutdown(shCtx)
			if healthLn != nil {
				_ = healthLn.Close()
			}
		}()
	}

	d, err := daemon.New(daemon.Options{
		StateDir:           c.opts.StateDir,
		SocketPath:         "",
		DNSListen:          "",
		DiscoListen:        c.opts.DiscoListen,
		STUNServers:        c.opts.STUNServers,
		PortMapping:        false,
		AdvertiseEndpoints: c.opts.AdvertiseEndpoints,
		FastPollInterval:   2 * time.Second,
		TUNName:            "netstack",
		TUNMTU:             c.opts.MTU,
		HeartbeatInterval:  c.opts.HeartbeatInterval,
		Logger:             c.log,
		Now:                c.opts.Now,
		NewEngine: func(ec wgengine.EngineConfig) (*wgengine.Engine, error) {
			ec.Tun = tunDev
			return wgengine.NewEngine(ec)
		},
	})
	if err != nil {
		return err
	}
	relaySrv, relayLn, err := c.startRelay(ctx, d)
	if err != nil {
		return err
	}
	if relaySrv != nil {
		defer func() {
			shCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = relaySrv.Shutdown(shCtx)
			if relayLn != nil {
				_ = relayLn.Close()
			}
		}()
	}
	c.log.Info("fencepost-connector starting",
		"nodeId", id.NodeID, "ipv4", cfg.IPv4, "cluster", c.clusterNameForLog(cfg),
		"lbRegistry", lbURL, "lbAccount", c.opts.LBAccount, "relayListen", c.opts.RelayListen)
	return d.Run(ctx)
}

func (c *Connector) startRelay(ctx context.Context, d *daemon.Daemon) (*http.Server, net.Listener, error) {
	addr := strings.TrimSpace(c.opts.RelayListen)
	if addr == "" {
		return nil, nil, nil
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, nil, fmt.Errorf("connector: bind relay listener %s: %w", addr, err)
	}
	mux := http.NewServeMux()
	rs := relay.NewServer(relay.NewNetmapDirectory(d.CurrentNetmap))
	rs.Logger = c.log
	mux.Handle(relay.Path, rs.Handler())
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			c.log.Debug("connector relay server exited", "error", err)
		}
	}()
	return srv, ln, nil
}

func (c *Connector) clusterNameForLog(_ *client.Config) string {
	if c.opts.ClusterName != "" {
		return c.opts.ClusterName
	}
	return "(auth-key default)"
}

func (c *Connector) loadOrEnroll(ctx context.Context) (*keys.Identity, *client.Config, error) {
	raw, err := c.store.Load(ctx)
	if err != nil {
		return nil, nil, err
	}
	persisted, err := DecodeState(raw)
	if err != nil {
		return nil, nil, err
	}
	var id *keys.Identity
	var cfg client.Config
	if persisted != nil {
		if strings.TrimSpace(persisted.Keys.NodePrivate) != "" &&
			strings.TrimSpace(persisted.Keys.MachinePrivate) != "" &&
			strings.TrimSpace(persisted.Keys.DiscoPrivate) != "" {
			id, err = keys.FromMaterial(persisted.Keys)
			if err != nil {
				return nil, nil, fmt.Errorf("connector: persisted keys: %w", err)
			}
		}
		cfg = persisted.Config
	}
	if id == nil {
		id, err = keys.Generate()
		if err != nil {
			return nil, nil, fmt.Errorf("connector: generate identity: %w", err)
		}
	}
	if err := keys.Save(c.paths.KeysPath, id); err != nil {
		return nil, nil, fmt.Errorf("connector: write local keys: %w", err)
	}
	if cfg.NodeID != "" && cfg.NodeID != id.NodeID {
		cfg = client.Config{ControlURL: cfg.ControlURL}
	}
	requestedControl := strings.TrimRight(strings.TrimSpace(c.opts.ControlURL), "/")
	if requestedControl != "" && cfg.ControlURL != "" && requestedControl != strings.TrimRight(cfg.ControlURL, "/") {
		cfg = client.Config{}
	}
	if requestedControl != "" {
		cfg.ControlURL = requestedControl
	}
	cfg.ControlURL = strings.TrimRight(strings.TrimSpace(cfg.ControlURL), "/")
	enrolled := cfg.Enrolled && cfg.ControlURL != "" && cfg.TenantID != "" && cfg.NetworkID != "" && cfg.NodeID == id.NodeID && cfg.IPv4 != ""
	if !enrolled {
		if cfg.ControlURL == "" {
			return nil, nil, errors.New("connector: control URL required (--control-url or FENCEPOST_CONTROL_URL)")
		}
		if strings.TrimSpace(c.opts.AuthKey) == "" {
			return nil, nil, errors.New("connector: auth key required for enrollment (--auth-key-file, FENCEPOST_AUTH_KEY, or --auth-key)")
		}
		host := strings.TrimSpace(c.opts.Hostname)
		if host == "" {
			host = strings.TrimSpace(cfg.Hostname)
		}
		if host == "" {
			if cn := strings.TrimSpace(c.opts.ClusterName); cn != "" {
				host = "connector-" + cn
			} else {
				host = "fencepost-connector"
			}
		}
		req := &api.RegisterRequest{
			TenantID:      cfg.TenantID,
			NetworkID:     cfg.NetworkID,
			NodeID:        id.NodeID,
			Hostname:      host,
			MachineKey:    id.MachinePublic,
			NodeKey:       id.NodePublic,
			DiscoKey:      id.DiscoPublic,
			OS:            api.OSK8s,
			ClientVersion: version.Version,
			Tags:          []string{strata.ClusterTag},
			ClusterName:   strings.TrimSpace(c.opts.ClusterName),
			AuthKey:       strings.TrimSpace(c.opts.AuthKey),
		}
		regCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
		resp, err := client.New(cfg.ControlURL, id).Register(regCtx, req)
		cancel()
		if err != nil {
			return nil, nil, fmt.Errorf("connector: register node: %w", err)
		}
		cfg.Enrolled = true
		cfg.TenantID = resp.TenantID
		cfg.NetworkID = resp.NetworkID
		cfg.NodeID = resp.NodeID
		cfg.Hostname = resp.Hostname
		cfg.IPv4 = resp.IPv4
		cfg.Domain = resp.Domain
		cfg.HeartbeatIntervalSeconds = resp.HeartbeatIntervalSeconds
		cfg.MaxOfflineCacheHours = resp.MaxOfflineCacheHours
		cfg.LastETag = ""
		cfg.LastSync = time.Time{}
		if c.opts.ClusterName != "" {
			// Remember the requested cluster name in the hostname/config only;
			// the control plane stores the authoritative ClusterName on the node.
			c.log.Info("connector enrolled", "cluster", c.opts.ClusterName, "ipv4", cfg.IPv4)
		}
	}
	if err := client.SaveConfig(c.paths.ConfigPath, &cfg); err != nil {
		return nil, nil, fmt.Errorf("connector: write local config: %w", err)
	}
	newRaw, err := EncodeState(&PersistedState{Keys: id.Material, Config: cfg})
	if err != nil {
		return nil, nil, err
	}
	if len(raw) == 0 || !enrolled || string(raw) != string(newRaw) {
		if err := c.store.Save(ctx, newRaw); err != nil {
			return nil, nil, fmt.Errorf("connector: persist state: %w", err)
		}
	}
	// Prefer the current control URL from options for the daemon client.
	if requestedControl != "" {
		cfg.ControlURL = requestedControl
		if err := client.SaveConfig(c.paths.ConfigPath, &cfg); err != nil {
			return nil, nil, fmt.Errorf("connector: write local config: %w", err)
		}
	}
	return id, &cfg, nil
}

func (c *Connector) startHealth(ctx context.Context, gw *Gateway, cfg *client.Config, cluster string) (*http.Server, net.Listener, error) {
	addr := strings.TrimSpace(c.opts.HealthListen)
	if addr == "" {
		return nil, nil, nil
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, nil, fmt.Errorf("connector: bind health listener %s: %w", addr, err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":          "ok",
			"nodeId":          cfg.NodeID,
			"ipv4":            cfg.IPv4,
			"cluster":         cluster,
			"lbServices":      len(gw.Services()),
			"lbDynamicPorts":  gw.ActiveDynamicPorts(),
			"lbRegistryError": gw.LastRegistryError(),
		})
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			c.log.Debug("connector health server exited", "error", err)
		}
	}()
	return srv, ln, nil
}

type onceCloseTUN struct {
	wgtun.Device
	once sync.Once
}

func (t *onceCloseTUN) Close() error {
	var err error
	t.once.Do(func() {
		err = t.Device.Close()
	})
	return err
}

// LoadStateFromDir is a helper for tests/embedding that loads connector state
// from a state directory file.
func LoadStateFromDir(stateDir string) (*PersistedState, error) {
	dir := client.ResolveStateDir(stateDir)
	raw, err := os.ReadFile(filepath.Join(dir, "connector-state.json"))
	if err != nil {
		return nil, err
	}
	return DecodeState(raw)
}
