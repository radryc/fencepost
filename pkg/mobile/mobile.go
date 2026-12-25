package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/radryc/fencepost/pkg/api"
	"github.com/radryc/fencepost/pkg/client"
	"github.com/radryc/fencepost/pkg/daemon"
	tunpkg "github.com/radryc/fencepost/pkg/tun"
	"github.com/radryc/fencepost/pkg/version"
	"github.com/radryc/fencepost/pkg/wgengine"
)

// Callback receives asynchronous lifecycle updates from the embedded controller.
type Callback interface {
	OnStatusChanged(statusJSON string)
	OnLog(level, message string)
}

// TunnelConfig describes the Android VpnService.Builder parameters derived
// from the saved config and cached netmap.
type TunnelConfig struct {
	IPv4           string   `json:"ipv4"`
	PrefixLength   int      `json:"prefixLength"`
	MTU            int      `json:"mtu"`
	DNSServer      string   `json:"dnsServer"`
	SearchDomains  []string `json:"searchDomains"`
	Routes         []string `json:"routes"`
	ExitNodeActive bool     `json:"exitNodeActive"`
}

// Controller manages an embedded Fencepost daemon inside a mobile app process.
type Controller struct {
	stateDir string
	paths    client.StatePaths
	cb       Callback

	mu      sync.Mutex
	d       *daemon.Daemon
	cancel  context.CancelFunc
	done    chan struct{}
	lastRaw string
	running bool
}

// NewController constructs a mobile controller backed by stateDir.
func NewController(stateDir string, cb Callback) (*Controller, error) {
	stateDir = strings.TrimSpace(stateDir)
	if stateDir == "" {
		return nil, errors.New("mobile: stateDir is required")
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, fmt.Errorf("mobile: create stateDir: %w", err)
	}
	return &Controller{
		stateDir: stateDir,
		paths:    client.Paths(stateDir),
		cb:       cb,
	}, nil
}

// Version returns the Fencepost engine version string.
func (c *Controller) Version() string {
	return version.String()
}

// IsEnrolled reports whether the state directory holds an enrolled node config.
func (c *Controller) IsEnrolled() bool {
	cfg, err := client.LoadConfig(c.paths.ConfigPath)
	return err == nil && cfg != nil && cfg.Enrolled
}

// EnrollInvite validates inviteLink and enrolls this device with the control plane.
func (c *Controller) EnrollInvite(inviteLink, hostname string) (string, error) {
	inviteLink = strings.TrimSpace(inviteLink)
	if inviteLink == "" {
		return "", errors.New("invite link is required")
	}
	if _, err := client.ParseInvite(inviteLink); err != nil {
		return "", err
	}
	return c.enroll(api.IPCRequest{
		Command:  api.IPCCommandEnroll,
		Invite:   inviteLink,
		Hostname: strings.TrimSpace(hostname),
	})
}

// EnrollAuthKey enrolls this device using an explicit control URL and auth key.
func (c *Controller) EnrollAuthKey(controlURL, authKey, hostname string) (string, error) {
	controlURL = strings.TrimSpace(controlURL)
	authKey = strings.TrimSpace(authKey)
	if controlURL == "" || authKey == "" {
		return "", errors.New("control URL and auth key are required")
	}
	return c.enroll(api.IPCRequest{
		Command:    api.IPCCommandEnroll,
		ControlURL: controlURL,
		AuthKey:    authKey,
		Hostname:   strings.TrimSpace(hostname),
	})
}

func (c *Controller) enroll(req api.IPCRequest) (string, error) {
	c.mu.Lock()
	active := c.d
	c.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	if active != nil {
		st, err := active.Enroll(ctx, req)
		raw := marshalStatus(st)
		c.emitStatus(raw)
		if err != nil {
			return raw, err
		}
		return raw, nil
	}
	d, err := daemon.New(daemon.Options{
		StateDir:    c.stateDir,
		SocketPath:  "",
		DNSListen:   "",
		DiscoListen: "",
		TUNName:     "",
	})
	if err != nil {
		return "", err
	}
	st, err := d.Enroll(ctx, req)
	raw := marshalStatus(st)
	c.emitStatus(raw)
	if err != nil {
		return raw, err
	}
	return raw, nil
}

// TunnelConfigJSON returns the JSON-encoded VpnService.Builder settings
// derived from the persisted config and cached netmap.
func (c *Controller) TunnelConfigJSON() (string, error) {
	cfg, err := client.LoadConfig(c.paths.ConfigPath)
	if err != nil {
		return "", fmt.Errorf("not enrolled: %w", err)
	}
	if !cfg.Enrolled || strings.TrimSpace(cfg.IPv4) == "" {
		return "", errors.New("device is not enrolled or missing assigned IPv4")
	}
	nm, _ := client.LoadCache(c.paths.CachePath)
	tc := buildTunnelConfig(cfg, nm)
	raw, err := json.Marshal(tc)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func buildTunnelConfig(cfg *client.Config, nm *api.Netmap) TunnelConfig {
	cidrStr := api.DefaultCIDR
	domain := strings.TrimSpace(cfg.Domain)
	if domain == "" {
		domain = api.DefaultDomain
	}
	dnsIP := strings.TrimSpace(cfg.MeshDNSIP)
	if nm != nil {
		if strings.TrimSpace(nm.Network.CIDR) != "" {
			cidrStr = strings.TrimSpace(nm.Network.CIDR)
		}
		if strings.TrimSpace(nm.Network.Domain) != "" {
			domain = strings.TrimSpace(nm.Network.Domain)
		}
		if strings.TrimSpace(nm.MeshDNSIP) != "" {
			dnsIP = strings.TrimSpace(nm.MeshDNSIP)
		}
	}
	if dnsIP == "" {
		dnsIP = api.DefaultMeshDNSIP
	}
	routes := []string{cidrStr}
	seenRoute := map[string]bool{cidrStr: true}
	addRoute := func(r string) {
		r = strings.TrimSpace(r)
		if r == "" {
			return
		}
		if _, err := netip.ParsePrefix(r); err != nil {
			return
		}
		if !seenRoute[r] {
			seenRoute[r] = true
			routes = append(routes, r)
		}
	}

	exitActive := false
	if nm != nil {
		selectedExit := strings.TrimSpace(cfg.ExitNode)
		for _, p := range nm.Peers {
			for _, ar := range p.AdvertiseRoutes {
				addRoute(ar)
			}
			if selectedExit != "" && p.ExitNode && (p.ID == selectedExit || strings.EqualFold(p.Hostname, selectedExit) || p.IPv4 == selectedExit) {
				exitActive = true
			}
		}
	}
	if exitActive {
		addRoute("0.0.0.0/0")
	}

	searchDomains := []string{domain, "strata.local", "strata.internal"}
	seenDomain := map[string]bool{}
	dedupDomains := make([]string, 0, len(searchDomains)+1)
	addDomain := func(d string) {
		d = strings.Trim(strings.ToLower(strings.TrimSpace(d)), ".")
		if d == "" || seenDomain[d] {
			return
		}
		seenDomain[d] = true
		dedupDomains = append(dedupDomains, d)
	}
	for _, d := range searchDomains {
		addDomain(d)
	}
	if nm != nil && nm.Network.PublicMeshDomain != "" {
		addDomain(nm.Network.PublicMeshDomain)
	}

	return TunnelConfig{
		IPv4:           strings.TrimSpace(cfg.IPv4),
		PrefixLength:   32,
		MTU:            api.DefaultMTU,
		DNSServer:      dnsIP,
		SearchDomains:  dedupDomains,
		Routes:         routes,
		ExitNodeActive: exitActive,
	}
}

// Start launches the embedded daemon and binds WireGuard + MeshDNS onto tunFd
// (obtained from Android VpnService.Builder.establish().detachFd()).
func (c *Controller) Start(tunFd int, dnsUpstreamsCSV string) error {
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return errors.New("tunnel is already running")
	}
	c.mu.Unlock()

	if !c.IsEnrolled() {
		return errors.New("device is not enrolled yet")
	}
	baseTun, err := tunpkg.CreateFromFD(tunFd)
	if err != nil {
		return err
	}

	cfg, _ := client.LoadConfig(c.paths.ConfigPath)
	dnsAddr := netip.MustParseAddr(api.DefaultMeshDNSIP)
	if cfg != nil && cfg.MeshDNSIP != "" {
		if parsed, perr := netip.ParseAddr(strings.TrimSpace(cfg.MeshDNSIP)); perr == nil && parsed.Is4() {
			dnsAddr = parsed.Unmap()
		}
	}

	var wrappedTun *DNSInterceptDevice
	var created *daemon.Daemon
	d, err := daemon.New(daemon.Options{
		StateDir:    c.stateDir,
		SocketPath:  "",
		DNSListen:   "",
		DiscoListen: ":0",
		PortMapping: false,
		TUNName:     "tun0",
		TUNMTU:      api.DefaultMTU,
		NewEngine: func(ec wgengine.EngineConfig) (*wgengine.Engine, error) {
			if wrappedTun == nil {
				wrappedTun = NewDNSInterceptDevice(baseTun, created.Resolver(), dnsAddr)
			}
			ec.Tun = wrappedTun
			return wgengine.NewEngine(ec)
		},
	})
	if err != nil {
		_ = baseTun.Close()
		return err
	}
	created = d
	if ups := ParseDNSUpstreams(dnsUpstreamsCSV); len(ups) > 0 {
		d.SetDNSUpstreams(ups)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})

	c.mu.Lock()
	c.d = d
	c.cancel = cancel
	c.done = done
	c.running = true
	c.mu.Unlock()

	c.emitLog("info", "Starting Fencepost mobile tunnel")
	go func() {
		defer func() {
			c.mu.Lock()
			c.running = false
			c.d = nil
			c.cancel = nil
			c.done = nil
			c.mu.Unlock()
			if wrappedTun != nil {
				_ = wrappedTun.Close()
			} else {
				_ = baseTun.Close()
			}
			c.emitStatus(c.StatusJSON())
			close(done)
		}()
		if rerr := d.Run(ctx); rerr != nil {
			c.emitLog("error", "daemon stopped: "+rerr.Error())
		}
	}()

	go c.watchStatus(ctx, d)
	c.emitStatus(marshalStatus(d.Status()))
	return nil
}

func (c *Controller) watchStatus(ctx context.Context, d *daemon.Daemon) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.emitStatus(marshalStatus(d.Status()))
		}
	}
}

// Stop gracefully stops the embedded daemon and waits for cleanup.
func (c *Controller) Stop() error {
	c.mu.Lock()
	cancel := c.cancel
	done := c.done
	c.mu.Unlock()
	if cancel == nil {
		return nil
	}
	cancel()
	if done != nil {
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			return errors.New("timed out waiting for tunnel shutdown")
		}
	}
	c.emitLog("info", "Fencepost tunnel stopped")
	c.emitStatus(c.StatusJSON())
	return nil
}

// StatusJSON returns the current daemon status as JSON. When the tunnel is
// stopped, it synthesizes an offline status from the persisted config and cache.
func (c *Controller) StatusJSON() string {
	c.mu.Lock()
	active := c.d
	c.mu.Unlock()
	if active != nil {
		return marshalStatus(active.Status())
	}
	st := api.DaemonStatus{
		Version:   version.String(),
		DataPlane: daemon.DataPlaneInactive,
	}
	if cfg, err := client.LoadConfig(c.paths.ConfigPath); err == nil && cfg != nil && cfg.Enrolled {
		st.Enrolled = true
		st.ControlURL = cfg.ControlURL
		st.TenantID = cfg.TenantID
		st.NetworkID = cfg.NetworkID
		st.NodeID = cfg.NodeID
		st.Hostname = cfg.Hostname
		st.IPv4 = cfg.IPv4
		st.Domain = cfg.Domain
		st.MeshDNSIP = cfg.MeshDNSIP
		if st.MeshDNSIP == "" {
			st.MeshDNSIP = api.DefaultMeshDNSIP
		}
		st.ActiveCluster = cfg.ActiveCluster
		st.ExitNode = cfg.ExitNode
		if !cfg.LastSync.IsZero() {
			ls := cfg.LastSync
			st.LastSync = &ls
		}
		if nm, cerr := client.LoadCache(c.paths.CachePath); cerr == nil && nm != nil {
			st.Peers = len(nm.Peers)
			st.NetmapVersion = nm.NetmapVersion
			for _, p := range nm.Peers {
				st.PeerList = append(st.PeerList, api.DaemonPeer{
					ID:              p.ID,
					Hostname:        p.Hostname,
					IPv4:            p.IPv4,
					IPv6:            p.IPv6,
					OS:              p.OS,
					Tags:            p.Tags,
					ClusterName:     p.ClusterName,
					AdvertiseRoutes: p.AdvertiseRoutes,
					ExitNode:        p.ExitNode,
				})
			}
		}
	}
	return marshalStatus(st)
}

// SyncNow triggers a forced netmap refresh.
func (c *Controller) SyncNow() (string, error) {
	return c.runCommand(api.IPCRequest{Command: api.IPCCommandSync})
}

// Ping runs a Disco/mesh ping to the specified node ID, hostname, or IP.
func (c *Controller) Ping(target string) (string, error) {
	return c.runCommand(api.IPCRequest{Command: api.IPCCommandPing, Target: strings.TrimSpace(target)})
}

// UseStrataCluster selects the active Strata cluster alias target.
func (c *Controller) UseStrataCluster(cluster string) (string, error) {
	return c.runCommand(api.IPCRequest{Command: api.IPCCommandStrataUse, Target: strings.TrimSpace(cluster)})
}

// UseExitNode selects or clears ("none") the exit node.
func (c *Controller) UseExitNode(target string) (string, error) {
	target = strings.TrimSpace(target)
	c.mu.Lock()
	active := c.d
	c.mu.Unlock()
	if active != nil {
		return c.runCommand(api.IPCRequest{Command: api.IPCCommandExitNodeUse, Target: target})
	}
	cfg, err := client.LoadConfig(c.paths.ConfigPath)
	if err != nil {
		return "", err
	}
	if strings.EqualFold(target, "none") || target == "" {
		cfg.ExitNode = ""
	} else {
		cfg.ExitNode = target
	}
	if err := client.SaveConfig(c.paths.ConfigPath, cfg); err != nil {
		return "", err
	}
	c.emitStatus(c.StatusJSON())
	return "Exit node updated", nil
}

// UpdateNetwork refreshes upstream DNS servers and triggers endpoint re-discovery
// when roaming between Wi-Fi and cellular networks.
func (c *Controller) UpdateNetwork(dnsUpstreamsCSV string) {
	c.mu.Lock()
	active := c.d
	c.mu.Unlock()
	if active == nil {
		return
	}
	if ups := ParseDNSUpstreams(dnsUpstreamsCSV); len(ups) > 0 {
		active.SetDNSUpstreams(ups)
	}
	active.NotifyNetworkChange()
}

// ResetEnrollment stops any running tunnel and removes local config and netmap cache.
func (c *Controller) ResetEnrollment() error {
	if err := c.Stop(); err != nil {
		return err
	}
	_ = os.Remove(c.paths.ConfigPath)
	_ = os.Remove(c.paths.CachePath)
	_ = os.Remove(c.paths.KeysPath)
	c.emitStatus(c.StatusJSON())
	return nil
}

func (c *Controller) runCommand(req api.IPCRequest) (string, error) {
	c.mu.Lock()
	active := c.d
	c.mu.Unlock()
	if active == nil {
		return "", errors.New("VPN tunnel is not running")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	resp := active.Command(ctx, req)
	if resp.Status != nil {
		c.emitStatus(marshalStatus(*resp.Status))
	}
	if !resp.OK {
		return "", errors.New(resp.Error)
	}
	return resp.Message, nil
}

func (c *Controller) emitStatus(raw string) {
	c.mu.Lock()
	if raw == c.lastRaw {
		c.mu.Unlock()
		return
	}
	c.lastRaw = raw
	cb := c.cb
	c.mu.Unlock()
	if cb != nil {
		cb.OnStatusChanged(raw)
	}
}

func (c *Controller) emitLog(level, message string) {
	if c.cb != nil {
		c.cb.OnLog(level, message)
	}
}

func marshalStatus(st api.DaemonStatus) string {
	raw, err := json.Marshal(st)
	if err != nil {
		return "{}"
	}
	return string(raw)
}

// ParseDNSUpstreams converts a comma-separated list of IP addresses (or
// ip:port entries) into valid non-mesh DNS upstream AddrPorts.
func ParseDNSUpstreams(csv string) []netip.AddrPort {
	meshCIDR := netip.MustParsePrefix(api.DefaultCIDR)
	var out []netip.AddrPort
	seen := map[netip.AddrPort]bool{}
	for _, part := range strings.Split(csv, ",") {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		var ap netip.AddrPort
		if parsedAP, err := netip.ParseAddrPort(p); err == nil {
			ap = parsedAP
		} else if parsedAddr, err := netip.ParseAddr(p); err == nil {
			ap = netip.AddrPortFrom(parsedAddr, 53)
		} else {
			continue
		}
		addr := ap.Addr().Unmap()
		if addr.Is4() && meshCIDR.Contains(addr) {
			continue
		}
		if ap.Port() == 0 {
			continue
		}
		norm := netip.AddrPortFrom(addr, ap.Port())
		if !seen[norm] {
			seen[norm] = true
			out = append(out, norm)
		}
	}
	return out
}
