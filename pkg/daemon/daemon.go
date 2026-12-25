// Package daemon implements the fencepostd control-plane worker: it keeps a
// node enrolled, sends heartbeats, conditionally refreshes the cached netmap,
// serves MeshDNS from that cache, and exposes local IPC for the CLI.
package daemon

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/radryc/fencepost/pkg/api"
	"github.com/radryc/fencepost/pkg/client"
	"github.com/radryc/fencepost/pkg/disco"
	"github.com/radryc/fencepost/pkg/ipc"
	"github.com/radryc/fencepost/pkg/keys"
	"github.com/radryc/fencepost/pkg/meshdns"
	"github.com/radryc/fencepost/pkg/pqc"
	"github.com/radryc/fencepost/pkg/relay"
	"github.com/radryc/fencepost/pkg/strata"
	"github.com/radryc/fencepost/pkg/telemetry"
	tunpkg "github.com/radryc/fencepost/pkg/tun"
	"github.com/radryc/fencepost/pkg/version"
	"github.com/radryc/fencepost/pkg/wgengine"
)

// systemResolvConfPath is captured before any direct resolv.conf fallback is
// applied so MeshDNS can forward non-mesh queries to the original upstreams.
var systemResolvConfPath = "/etc/resolv.conf"

// DataPlaneInactive is reported when the WireGuard/TUN data plane is not
// currently running.
const DataPlaneInactive = "inactive (VPN tunnel is down; run `fencepost up` or enroll with `fencepost join`)"

// Options configures a Daemon instance.
type Options struct {
	StateDir             string
	SocketPath           string
	DNSListen            string // host:port; "" / "off" / "disabled" disables MeshDNS
	DiscoListen          string // UDP host:port for MeshSock/STUN/Disco; "" / "off" disables
	STUNServers          []string
	DiscoRefreshInterval time.Duration
	EndpointDebounce     time.Duration
	DiscoProbeTimeout    time.Duration
	PortMapping          bool
	AdvertiseEndpoints   []string // optional extra reachable UDP endpoints published to the control plane
	FastPollInterval     time.Duration
	PunchLeadTime        time.Duration
	TUNName              string // TUN/Wintun interface name; "" / "off" disables the data plane
	TUNMTU               int    // default api.DefaultMTU (1200)
	OTLPEndpoint         string // optional OTLP/HTTP metrics collector URL
	OTLPInterval         time.Duration
	OTLPExporter         *telemetry.Exporter                                   // optional test/embedding hook
	PQRotationInterval   time.Duration                                         // periodic preshared-key rotation; 0 uses 10m, <0 disables
	RelayURL             string                                                // optional ws(s):// relay fallback endpoint
	RelayPeer            string                                                // optional relay peer node ID/name/IP (resolved from netmap)
	RelayPort            int                                                   // relay peer TCP/WebSocket port; default 41823
	RelayListen          string                                                // optional TCP listen address for serving /v1/relay/ws from this node
	KernelWireGuard      bool                                                  // optional Linux kernel WireGuard fast path (disables MeshSock UDP data plane)
	KernelListenPort     int                                                   // kernel WireGuard UDP listen port; default 41820
	NewEngine            func(wgengine.EngineConfig) (*wgengine.Engine, error) // optional test/embedding hook
	HeartbeatInterval    time.Duration
	MapRefreshInterval   time.Duration
	PollInterval         time.Duration
	Logger               *slog.Logger
	Now                  func() time.Time
}

// Daemon owns the background sync loop, MeshDNS resolver, and IPC server.
type Daemon struct {
	opts     Options
	paths    client.StatePaths
	resolver *meshdns.Resolver
	log      *slog.Logger
	now      func() time.Time

	syncMu   sync.Mutex
	mu       sync.RWMutex
	status   api.DaemonStatus
	events   []api.DaemonEvent
	eventSeq uint64

	bgCtx                  context.Context
	suspended              bool
	netmap                 *api.Netmap
	cfgRelayURL            string
	cfgRelayPeer           string
	cfgExitNode            string
	fastPollUntil          time.Time
	lastPublishedEndpoints []string
	endpointUpdateCh       chan struct{}
	netmapRefreshCh        chan struct{}

	probeMu      sync.Mutex
	probingPeers map[string]bool

	meshMu     sync.Mutex
	mesh       *wgengine.MeshSock
	meshNodeID string

	pqMu     sync.Mutex
	pq       *pqc.Transport
	pqNodeID string

	pqPersistMu            sync.Mutex
	pqPersisted            map[string]persistedPQPeer
	pqPersistedLocalNodeID string

	dnsMu              sync.Mutex
	dnsStarted         bool
	dnsStarting        bool
	dnsBindErrReported bool
	dnsCancel          context.CancelFunc
	dnsWG              sync.WaitGroup

	engineMu        sync.Mutex
	engine          *wgengine.Engine
	engineNodeID    string
	engineAttempted bool
	engineInitErr   string
}

const maxRecentEvents = 64

// New creates a daemon, restoring the cached netmap and status from StateDir
// when present. It does not start any goroutines or listeners until Run.
func New(opts Options) (*Daemon, error) {
	if strings.TrimSpace(opts.StateDir) == "" {
		opts.StateDir = client.DefaultStateDir()
	}
	dnsListen := strings.TrimSpace(opts.DNSListen)
	switch strings.ToLower(dnsListen) {
	case "off", "disabled", "none":
		dnsListen = ""
	}
	opts.DNSListen = dnsListen
	discoListen := strings.TrimSpace(opts.DiscoListen)
	switch strings.ToLower(discoListen) {
	case "", "off", "disabled", "none":
		discoListen = ""
	}
	opts.DiscoListen = discoListen
	tunName := strings.TrimSpace(opts.TUNName)
	switch strings.ToLower(tunName) {
	case "", "off", "disabled", "none":
		tunName = ""
	}
	opts.TUNName = tunName
	if opts.TUNMTU <= 0 {
		opts.TUNMTU = api.DefaultMTU
	}
	if opts.OTLPInterval <= 0 {
		opts.OTLPInterval = 30 * time.Second
	}
	if opts.PQRotationInterval == 0 {
		opts.PQRotationInterval = 10 * time.Minute
	}
	if opts.KernelListenPort <= 0 {
		opts.KernelListenPort = api.DefaultListenPort
	}
	if opts.KernelWireGuard {
		// The kernel WireGuard module owns the UDP listen port and does not use
		// the userspace MeshSock bind; metadata/heartbeat/netmap sync still run.
		opts.DiscoListen = ""
		opts.PortMapping = false
	}
	if opts.NewEngine == nil {
		opts.NewEngine = wgengine.NewEngine
	}
	if opts.DiscoRefreshInterval <= 0 {
		opts.DiscoRefreshInterval = 5 * time.Minute
	}
	if opts.EndpointDebounce <= 0 {
		opts.EndpointDebounce = 5 * time.Second
	}
	if opts.DiscoProbeTimeout <= 0 {
		opts.DiscoProbeTimeout = 2 * time.Second
	}
	if opts.FastPollInterval <= 0 {
		opts.FastPollInterval = 2 * time.Second
	}
	if opts.PunchLeadTime <= 0 {
		opts.PunchLeadTime = time.Second
	}
	if opts.MapRefreshInterval <= 0 {
		opts.MapRefreshInterval = 5 * time.Minute
	}
	if opts.PollInterval <= 0 {
		opts.PollInterval = 2 * time.Second
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	now := opts.Now
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	d := &Daemon{
		opts:             opts,
		paths:            client.Paths(opts.StateDir),
		resolver:         meshdns.NewResolver(),
		log:              opts.Logger,
		now:              now,
		bgCtx:            context.Background(),
		endpointUpdateCh: make(chan struct{}, 1),
		netmapRefreshCh:  make(chan struct{}, 1),
		probingPeers:     make(map[string]bool),
		status: api.DaemonStatus{
			Version:   version.Version,
			DataPlane: DataPlaneInactive,
		},
	}
	d.loadUpstreamDNS()
	d.resolver.SetServedDomains(servedDomainsForNetmap(nil))
	d.loadInitialPQState()
	d.loadInitialState()
	return d, nil
}

func (d *Daemon) loadUpstreamDNS() {
	data, err := os.ReadFile(systemResolvConfPath)
	if err != nil {
		return
	}
	meshCIDR := netip.MustParsePrefix("100.120.0.0/13")
	upstreams := make([]netip.AddrPort, 0)
	for _, addr := range tunpkg.ParseNameservers(data) {
		if addr.Is4() && meshCIDR.Contains(addr.Unmap()) {
			continue // never forward back into the mesh/MeshDNS address
		}
		upstreams = append(upstreams, netip.AddrPortFrom(addr, 53))
	}
	d.resolver.SetUpstreams(upstreams)
}

func servedDomainsForNetmap(nm *api.Netmap) []string {
	domains := []string{"strata.local", "strata.internal"}
	if nm != nil {
		if nm.Network.Domain != "" {
			domains = append(domains, nm.Network.Domain)
		}
		if nm.Network.PublicMeshDomain != "" {
			domains = append(domains, nm.Network.PublicMeshDomain)
		}
	}
	return domains
}

func (d *Daemon) loadInitialState() {
	cfg, err := client.LoadConfig(d.paths.ConfigPath)
	if err != nil || cfg == nil || !cfg.Enrolled {
		return
	}
	d.applyConfig(cfg)
	if nm, err := client.LoadCache(d.paths.CachePath); err == nil && nm != nil {
		d.applyNetmap(nm)
	}
}

// UseStrataCluster selects the Strata cluster that receives *.strata.local
// MeshDNS answers, persists the preference, and updates the resolver live.
func (d *Daemon) UseStrataCluster(name string) (api.DaemonStatus, error) {
	name = strings.TrimSpace(name)
	nm := d.getNetmap()
	if nm == nil {
		return d.Status(), errors.New("no netmap cached yet; wait for a sync before selecting a Strata cluster")
	}
	clusters := strata.Clusters(nm)
	selected, ok := strata.FindCluster(clusters, name)
	if !ok {
		names := make([]string, 0, len(clusters))
		for _, c := range clusters {
			names = append(names, c.Name)
		}
		if len(names) == 0 {
			return d.Status(), errors.New("no Strata cluster connectors are present in the current netmap")
		}
		return d.Status(), fmt.Errorf("unknown Strata cluster %q (available: %s)", name, strings.Join(names, ", "))
	}
	d.syncMu.Lock()
	cfg, err := client.LoadConfig(d.paths.ConfigPath)
	if err != nil {
		d.syncMu.Unlock()
		if os.IsNotExist(err) {
			return d.Status(), errors.New("not enrolled yet")
		}
		return d.Status(), err
	}
	cfg.ActiveCluster = selected.Name
	if err := client.SaveConfig(d.paths.ConfigPath, cfg); err != nil {
		d.syncMu.Unlock()
		return d.Status(), fmt.Errorf("save active cluster: %w", err)
	}
	d.syncMu.Unlock()
	d.mu.Lock()
	d.status.ActiveCluster = selected.Name
	d.mu.Unlock()
	d.resolver.UpdateWithStrata(nm, selected.Name)
	return d.Status(), nil
}

func clusterIPv4(clusters []api.StrataCluster, name string) string {
	for _, c := range clusters {
		if c.Name == name {
			return c.IPv4
		}
	}
	return ""
}

// Resolver exposes the MeshDNS resolver for tests or embedding.
func (d *Daemon) Resolver() *meshdns.Resolver { return d.resolver }

// SetDNSUpstreams configures recursive upstream DNS servers on the embedded
// MeshDNS resolver.
func (d *Daemon) SetDNSUpstreams(upstreams []netip.AddrPort) {
	if d.resolver != nil {
		d.resolver.SetUpstreams(upstreams)
	}
}

// Command executes an IPC command directly in-process for embedded callers
// (for example the mobile bridge) without binding a local socket.
func (d *Daemon) Command(ctx context.Context, req api.IPCRequest) api.IPCResponse {
	return d.handleIPC(ctx, req)
}

// NotifyNetworkChange triggers an immediate endpoint discovery refresh and
// control-plane publish (used when mobile devices roam between Wi-Fi and
// cellular networks).
func (d *Daemon) NotifyNetworkChange() {
	select {
	case d.endpointUpdateCh <- struct{}{}:
	default:
	}
}

// Status returns a copy of the daemon's current status.
func (d *Daemon) Status() api.DaemonStatus {
	d.mu.RLock()
	st := d.status
	if d.status.PeerList != nil {
		st.PeerList = make([]api.DaemonPeer, len(d.status.PeerList))
		for i, p := range d.status.PeerList {
			cp := p
			cp.Tags = append([]string(nil), p.Tags...)
			cp.Endpoints = append([]string(nil), p.Endpoints...)
			cp.AdvertiseRoutes = append([]string(nil), p.AdvertiseRoutes...)
			st.PeerList[i] = cp
		}
	}
	if d.status.LastHeartbeat != nil {
		t := *d.status.LastHeartbeat
		st.LastHeartbeat = &t
	}
	if d.status.LastSync != nil {
		t := *d.status.LastSync
		st.LastSync = &t
	}
	if d.status.StrataClusters != nil {
		st.StrataClusters = append([]api.StrataCluster(nil), d.status.StrataClusters...)
	}
	if d.status.AdvertiseRoutes != nil {
		st.AdvertiseRoutes = append([]string(nil), d.status.AdvertiseRoutes...)
	}
	st.FastPolling = d.now().Before(d.fastPollUntil)
	d.mu.RUnlock()

	if mesh := d.meshPtr(); mesh != nil {
		st.MeshRunning = true
		st.DiscoListenAddr = mesh.LocalAddr().String()
		st.Endpoints = dedupeEndpoints(append(mesh.Endpoints(), d.opts.AdvertiseEndpoints...))
		if refl := mesh.ReflexiveEndpoint(); refl.IsValid() {
			st.ReflexiveEndpoint = refl.String()
		}
		st.NATMapping = string(mesh.MappingBehavior())
		paths := mesh.Paths()
		for i := range st.PeerList {
			if p, ok := paths[st.PeerList[i].ID]; ok {
				st.PeerList[i].Path = p.Type
				st.PeerList[i].PathEndpoint = p.Endpoint
				st.PeerList[i].RTTMs = p.RTTMs
				if !p.LastProbe.IsZero() {
					t := p.LastProbe
					st.PeerList[i].LastProbe = &t
				}
			}
		}
	}
	if eng := d.enginePtr(); eng != nil {
		st.DataPlaneActive = true
		st.TUNInterface = eng.InterfaceName()
		st.DataPlanePeers = eng.PeerCount()
		st.Routes = eng.Routes()
		st.ExcludedUplinks = eng.ExcludedUplinks()
		st.OSConfigError = eng.OSConfigError()
		st.DNSDomains = eng.SplitDNSDomains()
		st.DNSConfigError = eng.DNSConfigError()
		if st.OSConfigError == "" && len(st.Routes) > 0 {
			st.DataPlane = fmt.Sprintf("tun %s ready", st.TUNInterface)
		} else {
			st.DataPlane = fmt.Sprintf("tun %s (configuring)", st.TUNInterface)
		}
	}
	if pq := d.pqPtr(); pq != nil {
		epochs := pq.Epochs()
		for i := range st.PeerList {
			st.PeerList[i].PQEpoch = epochs[st.PeerList[i].ID]
		}
	}
	st.Ready, st.ReadyDetail = evaluateReadiness(&st, d.opts.TUNName != "", d.opts.DNSListen != "")
	return st
}

func evaluateReadiness(st *api.DaemonStatus, wantTUN, wantDNS bool) (bool, string) {
	if st == nil || !st.Enrolled {
		return false, "not enrolled"
	}
	if st.Revoked {
		return false, "node revoked"
	}
	if st.KeyRejected {
		return false, "key rejected"
	}
	if st.CacheExpired {
		return false, "offline cache expired"
	}
	if !st.Connected {
		return false, "connecting to control plane"
	}
	if wantTUN {
		if !st.DataPlaneActive {
			if st.DataPlaneLastError != "" {
				return false, st.DataPlaneLastError
			}
			return false, "configuring tunnel"
		}
		if st.OSConfigError != "" {
			return false, st.OSConfigError
		}
	}
	if wantDNS {
		if !st.DNSRunning {
			if st.DNSLastError != "" {
				return false, st.DNSLastError
			}
			return false, "starting MeshDNS"
		}
		if st.DNSConfigError != "" {
			return false, st.DNSConfigError
		}
	}
	if len(st.PeerList) > 0 {
		hasLivePath := func(path string) bool {
			return path == wgengine.PathLan || path == wgengine.PathWan || path == wgengine.PathRelay
		}
		if st.ActiveCluster != "" {
			connectorID := ""
			for _, c := range st.StrataClusters {
				if c.Name == st.ActiveCluster {
					connectorID = c.ConnectorID
					break
				}
			}
			if connectorID != "" {
				for _, p := range st.PeerList {
					if p.ID == connectorID {
						if !hasLivePath(p.Path) {
							return false, fmt.Sprintf("connecting to Strata cluster %s...", st.ActiveCluster)
						}
						return true, ""
					}
				}
			}
		}
		anyLive := false
		for _, p := range st.PeerList {
			if hasLivePath(p.Path) {
				anyLive = true
				break
			}
		}
		if !anyLive {
			return false, "establishing peer paths..."
		}
	}
	return true, ""
}

// Run starts the IPC server, MeshDNS listener (when configured), and the
// heartbeat/netmap loop. It blocks until ctx is canceled or a fatal listener
// error occurs, cleaning up the socket and background goroutines on return.
func (d *Daemon) Run(ctx context.Context) error {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	d.mu.Lock()
	d.bgCtx = runCtx
	d.mu.Unlock()
	defer d.closeMesh()
	defer d.closeDataPlane()
	defer d.stopDNS()

	var wg sync.WaitGroup
	errCh := make(chan error, 1)

	if d.opts.SocketPath != "" {
		ln, err := ipc.Listen(d.opts.SocketPath, 0o660)
		if err != nil {
			return err
		}
		if runtime.GOOS != "windows" && d.opts.SocketPath != ipc.DefaultNamedPipe {
			defer func() { _ = os.Remove(d.opts.SocketPath) }()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := ipc.Serve(runCtx, ln, d.handleIPC); err != nil {
				errCh <- err
			}
		}()
	}

	// The initial refresh may create the TUN and assign the reserved MeshDNS
	// IP, so start MeshDNS after it rather than before.
	initCtx, initCancel := context.WithTimeout(runCtx, 20*time.Second)
	if err := d.refresh(initCtx, true); err != nil {
		d.log.Warn("initial control-plane sync failed", "error", d.formatError(err))
		// The control plane frequently starts in parallel with clients after a
		// host/cluster restart. Retry on the fast interval instead of sleeping
		// for a full heartbeat window before the first successful sync.
		d.setFastPollUntil(d.now().Add(time.Minute))
	}
	initCancel()
	d.startDNS(runCtx)
	d.startRelayServer(runCtx, &wg)
	if d.opts.OTLPEndpoint != "" || d.opts.OTLPExporter != nil {
		wg.Add(1)
		go d.telemetryLoop(runCtx, &wg)
	}
	if d.opts.PQRotationInterval > 0 {
		wg.Add(1)
		go d.pqRotationLoop(runCtx, &wg)
	}

	for {
		timer := time.NewTimer(d.waitInterval())
		select {
		case <-ctx.Done():
			timer.Stop()
			cancel()
			d.stopDNS()
			wg.Wait()
			return nil
		case err := <-errCh:
			timer.Stop()
			cancel()
			d.stopDNS()
			wg.Wait()
			return err
		case <-d.endpointUpdateCh:
			timer.Stop()
			puCtx, puCancel := context.WithTimeout(runCtx, 20*time.Second)
			if err := d.publishCurrentEndpoints(puCtx); err != nil {
				d.log.Debug("endpoint publish failed", "error", d.formatError(err))
			} else {
				if err := d.refresh(puCtx, false); err != nil {
					d.log.Debug("post-endpoint refresh failed", "error", d.formatError(err))
				}
			}
			puCancel()
			d.startDNS(runCtx)
		case <-d.netmapRefreshCh:
			timer.Stop()
			nmCtx, nmCancel := context.WithTimeout(runCtx, 20*time.Second)
			if err := d.refresh(nmCtx, false); err != nil {
				d.log.Debug("unknown-peer netmap refresh failed", "error", d.formatError(err))
			}
			nmCancel()
			d.startDNS(runCtx)
		case <-timer.C:
			tickCtx, tickCancel := context.WithTimeout(runCtx, 20*time.Second)
			if err := d.refresh(tickCtx, false); err != nil {
				d.log.Debug("control-plane refresh failed", "error", d.formatError(err))
			}
			tickCancel()
			d.startDNS(runCtx)
		}
	}
}

func (d *Daemon) startRelayServer(ctx context.Context, wg *sync.WaitGroup) {
	addr := strings.TrimSpace(d.opts.RelayListen)
	if addr == "" {
		return
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		d.log.Warn("relay server disabled: could not bind TCP listener", "addr", addr, "error", err)
		d.recordEvent(d.now().UTC(), api.DaemonEventDoctorWarning, api.EventSeverityWarning,
			fmt.Sprintf("Relay server disabled: could not bind TCP listener %s: %v", addr, err), "doctor")
		return
	}
	mux := http.NewServeMux()
	rs := relay.NewServer(relay.NewNetmapDirectory(d.CurrentNetmap))
	rs.Logger = d.log
	mux.Handle(relay.Path, rs.Handler())
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	d.log.Info("relay fallback listener started", "addr", ln.Addr().String())
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-ctx.Done()
		shCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shCtx)
		_ = srv.Close()
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) && ctx.Err() == nil {
			d.log.Warn("relay server exited", "error", err)
		}
	}()
}

func (d *Daemon) telemetryLoop(ctx context.Context, wg *sync.WaitGroup) {
	defer wg.Done()
	exp := d.opts.OTLPExporter
	if exp == nil {
		exp = &telemetry.Exporter{Endpoint: d.opts.OTLPEndpoint, Version: version.Version}
	}
	interval := d.opts.OTLPInterval
	if interval <= 0 {
		interval = 30 * time.Second
	}
	export := func() {
		st := d.Status()
		cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		err := exp.Export(cctx, &st, d.now().UTC())
		cancel()
		if err != nil {
			d.log.Debug("telemetry export failed", "error", err)
		}
	}
	export()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			export()
		}
	}
}

func (d *Daemon) waitInterval() time.Duration {
	d.mu.RLock()
	enrolled := d.status.Enrolled
	connected := d.status.Connected
	revoked := d.status.Revoked
	suspended := d.suspended
	dnsRunning := d.status.DNSRunning
	hbSec := d.status.HeartbeatIntervalSeconds
	fast := d.now().Before(d.fastPollUntil)
	d.mu.RUnlock()
	if !enrolled || revoked || suspended {
		return d.opts.PollInterval
	}
	if fast {
		return d.opts.FastPollInterval
	}
	interval := d.opts.HeartbeatInterval
	if interval <= 0 {
		if hbSec <= 0 {
			hbSec = 120
		}
		interval = time.Duration(hbSec) * time.Second
	}
	// Self-heal incomplete local DNS/OS setup quickly instead of sleeping the
	// full heartbeat interval (e.g. after first Wintun bring-up).
	if connected {
		needsRetry := d.opts.DNSListen != "" && !dnsRunning
		if !needsRetry {
			if eng := d.enginePtr(); eng != nil {
				needsRetry = eng.OSConfigError() != "" || eng.DNSConfigError() != ""
			}
		}
		if needsRetry && 3*time.Second < interval {
			interval = 3 * time.Second
		}
	}
	if interval < 50*time.Millisecond {
		interval = 50 * time.Millisecond
	}
	return interval
}

func (d *Daemon) stopDNS() {
	d.dnsMu.Lock()
	cancel := d.dnsCancel
	d.dnsCancel = nil
	d.dnsStarted = false
	d.dnsBindErrReported = false
	d.dnsMu.Unlock()
	if cancel != nil {
		cancel()
	}
	d.dnsWG.Wait()
	d.mu.Lock()
	d.status.DNSRunning = false
	d.status.DNSListenAddr = ""
	d.status.DNSLastError = ""
	d.mu.Unlock()
}

func (d *Daemon) startDNS(ctx context.Context) {
	if d.opts.DNSListen == "" {
		return
	}
	d.mu.RLock()
	suspended := d.suspended
	d.mu.RUnlock()
	if suspended || ctx.Err() != nil {
		return
	}
	d.dnsMu.Lock()
	if d.dnsStarted || d.dnsStarting {
		d.dnsMu.Unlock()
		return
	}
	d.dnsStarting = true
	d.dnsMu.Unlock()
	defer func() {
		d.dnsMu.Lock()
		d.dnsStarting = false
		d.dnsMu.Unlock()
	}()

	maxAttempts := 1
	retryDelay := 100 * time.Millisecond
	if d.enginePtr() != nil {
		// On Windows, DAD/Wintun settling after netsh adds the MeshDNS IP can
		// briefly delay binding the listener on first install.
		maxAttempts = 50
		retryDelay = 150 * time.Millisecond
	}
	var pc net.PacketConn
	var err error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		d.mu.RLock()
		suspended = d.suspended
		d.mu.RUnlock()
		if suspended || ctx.Err() != nil {
			return
		}
		pc, err = net.ListenPacket("udp", d.opts.DNSListen)
		if err == nil {
			break
		}
		if attempt+1 < maxAttempts {
			timer := time.NewTimer(retryDelay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
		}
	}
	if err != nil {
		d.dnsMu.Lock()
		alreadyStarted := d.dnsStarted
		report := false
		if !alreadyStarted {
			report = !d.dnsBindErrReported
			d.dnsBindErrReported = true
		}
		d.dnsMu.Unlock()
		if alreadyStarted {
			return
		}
		d.setDNSStatus("", false, err.Error())
		if report {
			d.recordEvent(d.now().UTC(), api.DaemonEventDoctorWarning, api.EventSeverityWarning,
				fmt.Sprintf("MeshDNS disabled: could not bind UDP listener %s: %v", d.opts.DNSListen, err), "doctor")
			d.log.Warn("meshdns disabled: could not bind UDP listener", "addr", d.opts.DNSListen, "error", err)
		}
		return
	}

	d.mu.RLock()
	suspended = d.suspended
	d.mu.RUnlock()
	if suspended || ctx.Err() != nil {
		_ = pc.Close()
		return
	}

	d.dnsMu.Lock()
	if d.dnsStarted {
		d.dnsMu.Unlock()
		_ = pc.Close()
		return
	}
	dnsCtx, dnsCancel := context.WithCancel(ctx)
	d.dnsCancel = dnsCancel
	d.dnsStarted = true
	d.dnsBindErrReported = false
	d.dnsMu.Unlock()

	actualAddr := pc.LocalAddr().String()
	tcpLn, tcpErr := net.Listen("tcp", actualAddr)
	dnsErr := ""
	if tcpErr != nil {
		dnsErr = "tcp listener: " + tcpErr.Error()
		d.recordEvent(d.now().UTC(), api.DaemonEventDoctorWarning, api.EventSeverityWarning,
			fmt.Sprintf("MeshDNS TCP listener unavailable on %s; serving UDP only", actualAddr), "doctor")
		d.log.Warn("meshdns TCP listener unavailable; serving UDP only", "addr", actualAddr, "error", tcpErr)
	}
	d.setDNSStatus(actualAddr, true, dnsErr)

	d.dnsWG.Add(1)
	go func() {
		defer d.dnsWG.Done()
		if err := meshdns.ServeUDP(dnsCtx, pc, d.resolver); err != nil && dnsCtx.Err() == nil {
			d.setDNSStatus(actualAddr, false, err.Error())
			d.log.Warn("meshdns UDP server exited", "error", err)
			dnsCancel()
			_ = pc.Close()
			d.dnsMu.Lock()
			if d.dnsCancel != nil {
				d.dnsStarted = false
				d.dnsCancel = nil
			}
			d.dnsMu.Unlock()
		}
	}()
	if tcpLn != nil {
		d.dnsWG.Add(1)
		go func() {
			defer d.dnsWG.Done()
			if err := meshdns.ServeTCP(dnsCtx, tcpLn, d.resolver); err != nil && dnsCtx.Err() == nil {
				d.log.Warn("meshdns TCP server exited", "error", err)
			}
		}()
	}
}

func (d *Daemon) setDNSStatus(addr string, running bool, errMsg string) {
	d.mu.Lock()
	d.status.DNSListenAddr = addr
	d.status.DNSRunning = running
	if errMsg != "" {
		d.status.DNSLastError = errMsg
	} else if running {
		d.status.DNSLastError = ""
	}
	d.mu.Unlock()
}

// appendEventLocked records an event in the bounded ring buffer. Callers must
// hold d.mu.
func (d *Daemon) appendEventLocked(now time.Time, typ, severity, message, action string) {
	d.eventSeq++
	ev := api.DaemonEvent{
		Seq:      d.eventSeq,
		Time:     now,
		Type:     typ,
		Severity: severity,
		Message:  message,
		Action:   action,
	}
	d.events = append(d.events, ev)
	if len(d.events) > maxRecentEvents {
		d.events = append([]api.DaemonEvent(nil), d.events[len(d.events)-maxRecentEvents:]...)
	}
}

func (d *Daemon) recordEvent(now time.Time, typ, severity, message, action string) {
	d.mu.Lock()
	d.appendEventLocked(now, typ, severity, message, action)
	d.mu.Unlock()
}

func (d *Daemon) eventsSince(since uint64) ([]api.DaemonEvent, uint64) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := make([]api.DaemonEvent, 0)
	for _, ev := range d.events {
		if ev.Seq > since {
			out = append(out, ev)
		}
	}
	return out, d.eventSeq
}

// PingResult is the result of an IPC ping request.
type PingResult struct {
	PeerID    string
	State     wgengine.PathState
	Initiated bool
}

func (d *Daemon) meshPtr() *wgengine.MeshSock {
	d.meshMu.Lock()
	defer d.meshMu.Unlock()
	return d.mesh
}

func (d *Daemon) closeMesh() {
	d.meshMu.Lock()
	m := d.mesh
	d.mesh = nil
	d.meshNodeID = ""
	d.meshMu.Unlock()
	if m != nil {
		_ = m.Close()
	}
}

func (d *Daemon) enginePtr() *wgengine.Engine {
	d.engineMu.Lock()
	defer d.engineMu.Unlock()
	return d.engine
}

func (d *Daemon) closeDataPlane() {
	d.engineMu.Lock()
	e := d.engine
	d.engine = nil
	d.engineNodeID = ""
	d.engineAttempted = false
	d.engineInitErr = ""
	d.engineMu.Unlock()
	if e != nil {
		_ = e.Close()
	}
	d.mu.Lock()
	if d.status.DataPlane != DataPlaneInactive {
		d.status.DataPlane = DataPlaneInactive
	}
	d.status.DataPlaneLastError = ""
	d.mu.Unlock()
}

func (d *Daemon) ensureDataPlane(id *keys.Identity, mesh *wgengine.MeshSock) *wgengine.Engine {
	if d.opts.TUNName == "" || (mesh == nil && !d.opts.KernelWireGuard) {
		return nil
	}
	d.engineMu.Lock()
	if d.engine != nil && d.engineNodeID == id.NodeID {
		eng := d.engine
		d.engineMu.Unlock()
		return eng
	}
	if d.engine != nil {
		old := d.engine
		d.engine = nil
		d.engineAttempted = false
		d.engineInitErr = ""
		d.engineMu.Unlock()
		_ = old.Close()
		d.engineMu.Lock()
	}
	if d.engineAttempted && d.engineNodeID == id.NodeID && d.engineInitErr != "" {
		d.engineMu.Unlock()
		return nil
	}
	now := d.now().UTC()
	e, err := d.opts.NewEngine(wgengine.EngineConfig{
		NodeID:           id.NodeID,
		NodeKey:          id.NodeKey(),
		MeshSock:         mesh,
		InterfaceName:    d.opts.TUNName,
		MTU:              d.opts.TUNMTU,
		Logger:           d.log,
		KernelWireGuard:  d.opts.KernelWireGuard,
		KernelListenPort: d.opts.KernelListenPort,
		OnOSConfigured: func() {
			d.startDNS(d.backgroundContext())
		},
	})
	if err == nil {
		err = e.Start(d.backgroundContext())
	}
	if err != nil {
		if e != nil {
			_ = e.Close()
		}
		d.engineAttempted = true
		d.engineNodeID = id.NodeID
		d.engineInitErr = err.Error()
		d.engineMu.Unlock()
		d.mu.Lock()
		d.status.DataPlane = fmt.Sprintf("unavailable (%v)", err)
		d.status.DataPlaneLastError = err.Error()
		d.mu.Unlock()
		d.recordEvent(now, api.DaemonEventDoctorWarning, api.EventSeverityWarning,
			"Data plane unavailable: "+err.Error(), "doctor")
		return nil
	}
	d.engine = e
	d.engineNodeID = id.NodeID
	d.engineAttempted = true
	d.engineInitErr = ""
	d.engineMu.Unlock()
	d.mu.Lock()
	d.status.DataPlane = fmt.Sprintf("tun %s (configuring)", e.InterfaceName())
	d.status.DataPlaneLastError = ""
	d.mu.Unlock()
	if nm := d.getNetmap(); nm != nil {
		_ = e.SetExitNode(d.effectiveExitNode(nm))
		if err := e.UpdateNetmap(nm); err != nil {
			d.log.Debug("initial WireGuard peer configuration failed", "error", err)
		}
	}
	d.applyPQKeysToEngine(e)
	return e
}

func (d *Daemon) updateEngineNetmap(nm *api.Netmap) {
	eng := d.enginePtr()
	if eng == nil {
		return
	}
	if err := eng.SetExitNode(d.effectiveExitNode(nm)); err != nil {
		d.log.Debug("WireGuard exit-node update failed", "error", err)
	}
	if err := eng.UpdateNetmap(nm); err != nil {
		d.log.Debug("WireGuard netmap update failed", "error", err)
	}
	d.applyPQKeysToEngine(eng)
}

func (d *Daemon) updateEnginePeerEndpoint(peerID, endpoint string) {
	eng := d.enginePtr()
	if eng == nil || endpoint == "" {
		return
	}
	if err := eng.SetPeerEndpoint(peerID, endpoint); err != nil {
		d.log.Debug("WireGuard endpoint update failed", "peer", peerID, "error", err)
	}
}

func (d *Daemon) pqPtr() *pqc.Transport {
	d.pqMu.Lock()
	defer d.pqMu.Unlock()
	return d.pq
}

func (d *Daemon) closePQ() {
	d.pqMu.Lock()
	d.pq = nil
	d.pqNodeID = ""
	d.pqMu.Unlock()
}

func (d *Daemon) ensurePQ(id *keys.Identity) *pqc.Transport {
	d.pqMu.Lock()
	defer d.pqMu.Unlock()
	if d.pq != nil && d.pqNodeID == id.NodeID {
		return d.pq
	}
	d.preparePQStateForNode(id.NodeID)
	pub := id.NodeKey().PublicKey().Bytes()
	var local [32]byte
	copy(local[:], pub)
	t := pqc.NewTransport(local, d.sendPQChunk, d.onPQCommit)
	d.pq = t
	d.pqNodeID = id.NodeID
	return t
}

func (d *Daemon) sendPQChunk(peerID string, chunk pqc.Chunk) error {
	mesh := d.meshPtr()
	if mesh == nil {
		return errors.New("mesh socket unavailable")
	}
	msg := disco.Message{
		Type:         disco.TypePayload,
		PayloadKind:  string(chunk.Type),
		PayloadEpoch: chunk.Epoch,
		PayloadSeq:   chunk.Seq,
		PayloadTotal: chunk.Total,
		PayloadData:  append([]byte(nil), chunk.Data...),
	}
	return mesh.SendPeerMessage(peerID, msg)
}

func (d *Daemon) handlePQDiscoMessage(peerID string, msg disco.Message) {
	if msg.Type != disco.TypePayload {
		return
	}
	kind := pqc.MessageType(msg.PayloadKind)
	switch kind {
	case pqc.TypePropose, pqc.TypeAck, pqc.TypeCommit, pqc.TypeReset:
	default:
		return
	}
	pq := d.pqPtr()
	if pq == nil {
		return
	}
	if err := pq.HandleChunk(peerID, pqc.Chunk{
		Type: kind, Epoch: msg.PayloadEpoch, Seq: msg.PayloadSeq, Total: msg.PayloadTotal,
		Data: append([]byte(nil), msg.PayloadData...),
	}); err != nil {
		d.log.Debug("PQ handshake chunk failed", "peer", peerID, "error", err)
	}
}

func (d *Daemon) onPQCommit(peerID string, psk [32]byte, epoch uint64) {
	if epoch == 0 {
		d.log.Debug("PQ preshared key reset", "peer", peerID)
		d.persistPQReset(peerID)
		if eng := d.enginePtr(); eng != nil {
			if err := eng.ClearPeerPSK(peerID); err != nil {
				d.log.Debug("clear PQ preshared key failed", "peer", peerID, "error", err)
			}
		}
		return
	}
	d.log.Debug("PQ preshared key committed", "peer", peerID, "epoch", epoch)
	d.persistPQCommit(peerID, psk, epoch)
	if eng := d.enginePtr(); eng != nil {
		if err := eng.SetPeerPSK(peerID, psk); err != nil {
			d.log.Debug("apply PQ preshared key failed", "peer", peerID, "error", err)
		}
	}
}

func (d *Daemon) applyPQKeysToEngine(eng *wgengine.Engine) {
	pq := d.pqPtr()
	if pq == nil || eng == nil {
		return
	}
	for peerID, epoch := range pq.Epochs() {
		if psk, activeEpoch, ok := pq.ActivePSK(peerID); ok && epoch > 0 && activeEpoch > 0 {
			if err := eng.SetPeerPSK(peerID, psk); err != nil {
				d.log.Debug("apply PQ preshared key failed", "peer", peerID, "error", err)
			}
			continue
		}
		if _, had := eng.PeerPSK(peerID); had {
			if err := eng.ClearPeerPSK(peerID); err != nil {
				d.log.Debug("clear PQ preshared key failed", "peer", peerID, "error", err)
			}
		}
	}
}

func (d *Daemon) syncPQPeers(nm *api.Netmap) {
	pq := d.pqPtr()
	if pq == nil || nm == nil {
		return
	}
	desired := make(map[string]string, len(nm.Peers))
	for _, p := range nm.Peers {
		key, ok := decodeNodeKey(p.NodeKey)
		if !ok {
			continue
		}
		desired[p.ID] = p.NodeKey
		var psk [32]byte
		var epoch uint64
		if got, e, ok := pq.ActivePSKForKey(p.ID, key); ok && e > 0 {
			psk = got
			epoch = e
		} else if got, e, ok := d.persistedPSK(p.ID, p.NodeKey); ok {
			// A one-sided daemon restart keeps the committed PSK/epoch so the
			// peer that did not restart can still complete WireGuard
			// handshakes immediately instead of waiting for a PQ RESET cycle.
			psk = got
			epoch = e
		}
		if err := pq.RegisterPeer(p.ID, key, psk, epoch); err != nil {
			d.log.Debug("PQ peer registration failed", "peer", p.ID, "error", err)
		}
	}
	for id := range pq.Epochs() {
		if _, ok := desired[id]; !ok {
			pq.RemovePeer(id)
		}
	}
	d.prunePersistedPQ(desired)
	if eng := d.enginePtr(); eng != nil {
		d.applyPQKeysToEngine(eng)
	}
}

func (d *Daemon) ensurePQRotations() {
	pq := d.pqPtr()
	if pq == nil {
		return
	}
	nm := d.getNetmap()
	if nm == nil {
		return
	}
	for _, p := range nm.Peers {
		if !pq.IsInitiator(p.ID) {
			continue
		}
		if err := pq.EnsureRotation(p.ID); err != nil {
			if !strings.Contains(err.Error(), "no endpoints") {
				d.log.Debug("PQ rotation drive failed", "peer", p.ID, "error", err)
			}
		}
	}
}

func (d *Daemon) pqRotationLoop(ctx context.Context, wg *sync.WaitGroup) {
	defer wg.Done()
	interval := d.opts.PQRotationInterval
	if interval <= 0 {
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			pq := d.pqPtr()
			if pq == nil {
				continue
			}
			for peerID := range pq.Epochs() {
				if !pq.IsInitiator(peerID) {
					continue
				}
				if err := pq.Rotate(peerID); err != nil {
					d.log.Debug("PQ rotation failed", "peer", peerID, "error", err)
				}
			}
		}
	}
}

func decodeNodeKey(s string) ([32]byte, bool) {
	var out [32]byte
	s = strings.TrimSpace(s)
	if s == "" {
		return out, false
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding} {
		raw, err := enc.DecodeString(s)
		if err == nil && len(raw) == 32 {
			copy(out[:], raw)
			return out, true
		}
	}
	return out, false
}

// CurrentNetmap returns the daemon's current cached netmap snapshot (used by
// the authenticated relay directory and embedding callers).
func (d *Daemon) CurrentNetmap() *api.Netmap {
	return d.getNetmap()
}

func (d *Daemon) resolveRelayURL(nm *api.Netmap) string {
	d.mu.RLock()
	cfgURL, cfgPeer := d.cfgRelayURL, d.cfgRelayPeer
	d.mu.RUnlock()
	relayURL := strings.TrimSpace(d.opts.RelayURL)
	if relayURL == "" {
		relayURL = strings.TrimSpace(cfgURL)
	}
	if relayURL != "" {
		return relayURL
	}
	peerRef := strings.TrimSpace(d.opts.RelayPeer)
	if peerRef == "" {
		peerRef = strings.TrimSpace(cfgPeer)
	}
	if peerRef == "" || nm == nil {
		return ""
	}
	port := d.opts.RelayPort
	if port <= 0 {
		port = 41823
	}
	if peerRef == "self" || peerRef == nm.Self.ID || strings.EqualFold(peerRef, nm.Self.Hostname) {
		return ""
	}
	var ip string
	for _, p := range nm.Peers {
		if p.ID == peerRef || strings.EqualFold(p.Hostname, peerRef) || p.IPv4 == peerRef {
			ip = p.IPv4
			break
		}
	}
	if ip == "" {
		return ""
	}
	hostPort := net.JoinHostPort(ip, strconv.Itoa(port))
	return "ws://" + hostPort + relay.Path
}

// Enroll performs invite/auth-key registration using the daemon's privileged
// state directory (so unprivileged users can run `fencepost join` after the
// package/service is installed).
func (d *Daemon) Enroll(ctx context.Context, req api.IPCRequest) (api.DaemonStatus, error) {
	if err := d.enrollRegister(ctx, req); err != nil {
		return d.Status(), err
	}
	d.mu.Lock()
	d.suspended = false
	d.mu.Unlock()
	// Drop any previous identity's listeners/engine and refresh immediately so
	// the newly enrolled node comes up without restarting the service.
	d.stopDNS()
	d.closeDataPlane()
	d.closeMesh()
	d.closePQ()
	if err := d.refresh(ctx, true); err != nil {
		return d.Status(), err
	}
	d.startDNS(d.backgroundContext())
	return d.Status(), nil
}

func (d *Daemon) enrollRegister(ctx context.Context, req api.IPCRequest) error {
	d.syncMu.Lock()
	defer d.syncMu.Unlock()
	cfg, err := client.LoadConfig(d.paths.ConfigPath)
	if err != nil {
		if os.IsNotExist(err) {
			cfg = &client.Config{}
		} else {
			return err
		}
	}
	invite := strings.TrimSpace(req.Invite)
	authKey := strings.TrimSpace(req.AuthKey)
	if invite == "" && authKey == "" {
		return errors.New("enroll requires an invite link or auth key")
	}
	controlURL := strings.TrimRight(strings.TrimSpace(req.ControlURL), "/")
	var inviteToken, inviteTenant string
	if invite != "" {
		ref, err := client.ParseInvite(invite)
		if err != nil {
			return err
		}
		inviteToken = ref.Token
		inviteTenant = ref.TenantID
		if ref.ControlURL != "" {
			controlURL = strings.TrimRight(ref.ControlURL, "/")
		}
	}
	if controlURL == "" {
		controlURL = strings.TrimRight(strings.TrimSpace(cfg.ControlURL), "/")
	}
	if controlURL == "" {
		return errors.New("control URL is required (use a full fencepost:// invite link or --control-url)")
	}
	id, err := keys.LoadOrCreate(d.paths.KeysPath)
	if err != nil {
		return fmt.Errorf("load or create local keys: %w", err)
	}
	host := strings.TrimSpace(req.Hostname)
	if host == "" {
		host = strings.TrimSpace(cfg.Hostname)
	}
	if host == "" {
		if h, err := os.Hostname(); err == nil && strings.TrimSpace(h) != "" {
			host = strings.TrimSpace(h)
		} else {
			host = "fencepost"
		}
	}
	osName := api.OSLinux
	switch runtime.GOOS {
	case "windows":
		osName = api.OSWindows
	case "android":
		osName = api.OSAndroid
	}
	regReq := &api.RegisterRequest{
		TenantID:      inviteTenant,
		NodeID:        id.NodeID,
		Hostname:      host,
		MachineKey:    id.MachinePublic,
		NodeKey:       id.NodePublic,
		DiscoKey:      id.DiscoPublic,
		OS:            osName,
		ClientVersion: version.Version,
		InviteToken:   inviteToken,
		AuthKey:       authKey,
		Tags:          append([]string(nil), req.Tags...),
	}
	regCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
	resp, err := client.New(controlURL, id).Register(regCtx, regReq)
	cancel()
	if err != nil {
		return err
	}
	cfg.Enrolled = true
	cfg.ControlURL = controlURL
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
	return client.SaveConfig(d.paths.ConfigPath, cfg)
}

func resolveExitNode(nm *api.Netmap, selected string) string {
	selected = strings.TrimSpace(selected)
	if nm == nil || selected == "" {
		return ""
	}
	for _, p := range nm.Peers {
		if !p.ExitNode {
			continue
		}
		if p.ID == selected || strings.EqualFold(p.Hostname, selected) || p.IPv4 == selected {
			return p.ID
		}
	}
	return ""
}

func (d *Daemon) effectiveExitNode(nm *api.Netmap) string {
	d.mu.RLock()
	selected := d.cfgExitNode
	d.mu.RUnlock()
	return resolveExitNode(nm, selected)
}

// UseExitNode selects an advertising exit node ("none"/"off" clears it),
// persists the preference, and reconfigures WireGuard/OS routes immediately.
func (d *Daemon) UseExitNode(name string) (api.DaemonStatus, error) {
	name = strings.TrimSpace(name)
	nm := d.getNetmap()
	if nm == nil {
		return d.Status(), errors.New("no netmap cached yet; wait for a sync before selecting an exit node")
	}
	selected := ""
	switch strings.ToLower(name) {
	case "none", "off", "clear", "disabled":
	default:
		found := ""
		available := make([]string, 0)
		for _, p := range nm.Peers {
			if !p.ExitNode {
				continue
			}
			available = append(available, p.Hostname)
			if p.ID == name || strings.EqualFold(p.Hostname, name) || p.IPv4 == name {
				found = p.ID
			}
		}
		if found == "" {
			if len(available) == 0 {
				return d.Status(), errors.New("no peers advertise exit-node capability in the current netmap")
			}
			return d.Status(), fmt.Errorf("node %q does not advertise exit-node capability (available: %s)", name, strings.Join(available, ", "))
		}
		selected = found
	}
	d.syncMu.Lock()
	cfg, err := client.LoadConfig(d.paths.ConfigPath)
	if err != nil {
		d.syncMu.Unlock()
		if os.IsNotExist(err) {
			return d.Status(), errors.New("not enrolled yet")
		}
		return d.Status(), err
	}
	cfg.ExitNode = selected
	if err := client.SaveConfig(d.paths.ConfigPath, cfg); err != nil {
		d.syncMu.Unlock()
		return d.Status(), fmt.Errorf("save exit node: %w", err)
	}
	d.syncMu.Unlock()
	d.mu.Lock()
	d.cfgExitNode = selected
	d.status.ExitNode = selected
	d.mu.Unlock()
	d.updateEngineNetmap(nm)
	return d.Status(), nil
}

func (d *Daemon) backgroundContext() context.Context {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.bgCtx != nil {
		return d.bgCtx
	}
	return context.Background()
}

func (d *Daemon) getNetmap() *api.Netmap {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.netmap
}

func (d *Daemon) ensureMesh(id *keys.Identity) (*wgengine.MeshSock, error) {
	if d.opts.DiscoListen == "" {
		return nil, nil
	}
	d.meshMu.Lock()
	defer d.meshMu.Unlock()
	if d.mesh != nil && d.meshNodeID == id.NodeID {
		return d.mesh, nil
	}
	if d.mesh != nil {
		_ = d.mesh.Close()
		d.mesh = nil
		d.meshNodeID = ""
	}
	d.ensurePQ(id)
	m, err := wgengine.New(wgengine.Config{
		NodeID:           id.NodeID,
		DiscoKey:         id.DiscoKey(),
		ListenAddr:       d.opts.DiscoListen,
		STUNServers:      append([]string(nil), d.opts.STUNServers...),
		RefreshInterval:  d.opts.DiscoRefreshInterval,
		DebounceInterval: d.opts.EndpointDebounce,
		ProbeTimeout:     d.opts.DiscoProbeTimeout,
		PortMapping:      d.opts.PortMapping,
		Logger:           d.log,
		Now:              d.now,
		OnUpdate: func() {
			select {
			case d.endpointUpdateCh <- struct{}{}:
			default:
			}
		},
		OnUnknownPeer: func() {
			select {
			case d.netmapRefreshCh <- struct{}{}:
			default:
			}
		},
		OnPeerPath: func(peerID, endpoint string) {
			d.updateEnginePeerEndpoint(peerID, endpoint)
		},
		OnPeerMessage: func(peerID string, msg disco.Message) {
			go d.handlePQDiscoMessage(peerID, msg)
		},
		MachineKey: id.MachineKey(),
		RelayURL:   d.resolveRelayURL(d.getNetmap()),
	})
	if err != nil {
		return nil, err
	}
	if err := m.Start(d.backgroundContext()); err != nil {
		_ = m.Close()
		return nil, err
	}
	if err := m.SetRelayURL(d.resolveRelayURL(d.getNetmap())); err != nil {
		d.log.Debug("relay fallback configuration failed", "error", err)
	}
	m.UpdateNetmap(d.getNetmap())
	d.mesh = m
	d.meshNodeID = id.NodeID
	d.mu.Lock()
	d.lastPublishedEndpoints = nil
	d.mu.Unlock()
	return m, nil
}

func (d *Daemon) publishEndpoints(ctx context.Context, cl *client.Client, cfg *client.Config, mesh *wgengine.MeshSock) error {
	if mesh == nil {
		return nil
	}
	eps := dedupeEndpoints(append(mesh.Endpoints(), d.opts.AdvertiseEndpoints...))
	if len(eps) == 0 {
		return nil
	}
	d.mu.RLock()
	last := append([]string(nil), d.lastPublishedEndpoints...)
	d.mu.RUnlock()
	if equalStringSlices(last, eps) {
		return nil
	}
	if _, err := cl.UpdateEndpoints(ctx, cfg.TenantID, cfg.NodeID, eps); err != nil {
		return err
	}
	d.mu.Lock()
	d.lastPublishedEndpoints = append([]string(nil), eps...)
	d.mu.Unlock()
	d.schedulePeerReprobes(mesh)
	d.ensurePQRotations()
	return nil
}

const stalePathReprobeAge = 2 * time.Minute

// probeStalePeers checks peers whose direct path has not received an
// authenticated packet recently and triggers a single background Disco probe to
// detect silently expired NAT/WinNAT mappings.
func (d *Daemon) probeStalePeers(mesh *wgengine.MeshSock, nm *api.Netmap, now time.Time) {
	if nm == nil || len(nm.Peers) == 0 || mesh == nil {
		return
	}
	paths := mesh.Paths()
	bg := d.backgroundContext()
	needsMissing := false
	for _, peer := range nm.Peers {
		if _, ok := mesh.Peer(peer.ID); !ok {
			continue
		}
		path, ok := paths[peer.ID]
		if !ok || path.Type == "" || path.Type == wgengine.PathNone {
			needsMissing = true
			continue
		}
		if path.Type == wgengine.PathRelay {
			continue
		}
		if !path.LastRecv.IsZero() && now.Sub(path.LastRecv) < stalePathReprobeAge {
			continue
		}
		d.probeMu.Lock()
		if d.probingPeers == nil {
			d.probingPeers = make(map[string]bool)
		}
		if d.probingPeers[peer.ID] {
			d.probeMu.Unlock()
			continue
		}
		d.probingPeers[peer.ID] = true
		d.probeMu.Unlock()

		go func(peerID string) {
			defer func() {
				d.probeMu.Lock()
				delete(d.probingPeers, peerID)
				d.probeMu.Unlock()
			}()
			if bg.Err() != nil {
				return
			}
			d.mu.RLock()
			suspended := d.suspended
			d.mu.RUnlock()
			if suspended || d.meshPtr() != mesh {
				return
			}
			cctx, cancel := context.WithTimeout(bg, maxDaemonDuration(2*time.Second, 2*d.opts.DiscoProbeTimeout))
			state, err := mesh.ProbePeer(cctx, peerID, nil, d.opts.DiscoProbeTimeout)
			cancel()
			if err != nil {
				d.log.Debug("stale-path peer probe failed", "peer", peerID, "error", err)
				return
			}
			d.updateEnginePeerEndpoint(peerID, state.Endpoint)
		}(peer.ID)
	}
	if needsMissing {
		d.scheduleMissingPathProbes(mesh, nm)
	}
}

// scheduleMissingPathProbes asynchronously probes peers that have no path yet
// (for example immediately after enrollment or a service restart). Each peer
// gets at most one retry goroutine that probes immediately, initiates a
// best-effort control-plane punch if the first probe misses, and retries with
// backoff up to 120s so newly enrolled nodes converge quickly.
func (d *Daemon) scheduleMissingPathProbes(mesh *wgengine.MeshSock, nm *api.Netmap) {
	if nm == nil || len(nm.Peers) == 0 || mesh == nil {
		return
	}
	paths := mesh.Paths()
	bg := d.backgroundContext()
	for _, peer := range nm.Peers {
		if _, ok := mesh.Peer(peer.ID); !ok {
			continue
		}
		if path, ok := paths[peer.ID]; ok && path.Type != "" && path.Type != wgengine.PathNone {
			continue
		}
		d.probeMu.Lock()
		if d.probingPeers == nil {
			d.probingPeers = make(map[string]bool)
		}
		if d.probingPeers[peer.ID] {
			d.probeMu.Unlock()
			continue
		}
		d.probingPeers[peer.ID] = true
		d.probeMu.Unlock()

		go func(peerID string) {
			defer func() {
				d.probeMu.Lock()
				delete(d.probingPeers, peerID)
				d.probeMu.Unlock()
			}()
			started := time.Now()
			deadline := started.Add(120 * time.Second)
			punched := false
			for {
				if bg.Err() != nil {
					return
				}
				d.mu.RLock()
				suspended := d.suspended
				d.mu.RUnlock()
				if suspended || d.meshPtr() != mesh {
					return
				}
				if _, ok := mesh.Peer(peerID); !ok {
					return
				}
				if p, ok := mesh.Paths()[peerID]; ok && p.Type != "" && p.Type != wgengine.PathNone {
					return
				}
				cctx, cancel := context.WithTimeout(bg, maxDaemonDuration(2*time.Second, 2*d.opts.DiscoProbeTimeout))
				state, err := mesh.ProbePeer(cctx, peerID, nil, d.opts.DiscoProbeTimeout)
				cancel()
				if err == nil && state != nil {
					d.updateEnginePeerEndpoint(peerID, state.Endpoint)
					return
				}
				d.log.Debug("startup peer probe failed", "peer", peerID, "error", err)
				if !punched {
					punched = true
					d.initiatePunchBestEffort(bg, peerID)
				}
				if time.Now().After(deadline) {
					return
				}
				delay := 2 * time.Second
				if time.Since(started) > 30*time.Second {
					delay = 5 * time.Second
				}
				timer := time.NewTimer(delay)
				select {
				case <-timer.C:
				case <-bg.Done():
					timer.Stop()
					return
				}
			}
		}(peer.ID)
	}
}

func (d *Daemon) initiatePunchBestEffort(ctx context.Context, peerID string) {
	mesh := d.meshPtr()
	if mesh == nil {
		return
	}
	cfg, err := client.LoadConfig(d.paths.ConfigPath)
	if err != nil || cfg == nil || !cfg.Enrolled || cfg.ControlURL == "" || cfg.TenantID == "" {
		return
	}
	id, err := keys.Load(d.paths.KeysPath)
	if err != nil {
		return
	}
	eps := mesh.Endpoints()
	if len(eps) == 0 {
		return
	}
	pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cl := client.New(cfg.ControlURL, id)
	if _, err := cl.Punch(pctx, cfg.TenantID, peerID, api.PunchRequest{
		Endpoints: eps,
		TTLSec:    120,
	}); err != nil {
		d.log.Debug("best-effort startup punch failed", "peer", peerID, "error", d.formatError(err))
		return
	}
	d.setFastPollUntil(d.now().Add(60 * time.Second))
}

// schedulePeerReprobes asynchronously re-probes known peers after our
// advertised endpoints change (for example when the host roams between
// networks) so WireGuard and path state converge immediately.
func (d *Daemon) schedulePeerReprobes(mesh *wgengine.MeshSock) {
	nm := d.getNetmap()
	if nm == nil || len(nm.Peers) == 0 || mesh == nil {
		return
	}
	bg := d.backgroundContext()
	for _, peer := range nm.Peers {
		if _, ok := mesh.Peer(peer.ID); !ok {
			continue
		}
		go func(peerID string) {
			cctx, cancel := context.WithTimeout(bg, maxDaemonDuration(2*time.Second, 2*d.opts.DiscoProbeTimeout))
			defer cancel()
			state, err := mesh.ProbePeer(cctx, peerID, nil, d.opts.DiscoProbeTimeout)
			if err != nil {
				d.log.Debug("post-roam peer probe failed", "peer", peerID, "error", err)
				return
			}
			d.updateEnginePeerEndpoint(peerID, state.Endpoint)
		}(peer.ID)
	}
}

func (d *Daemon) publishCurrentEndpoints(ctx context.Context) error {
	d.syncMu.Lock()
	defer d.syncMu.Unlock()
	mesh := d.meshPtr()
	if mesh == nil {
		return nil
	}
	cfg, err := client.LoadConfig(d.paths.ConfigPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if cfg == nil || !cfg.Enrolled || cfg.ControlURL == "" || cfg.TenantID == "" || cfg.NodeID == "" {
		return nil
	}
	id, err := keys.Load(d.paths.KeysPath)
	if err != nil {
		return err
	}
	cl := client.New(cfg.ControlURL, id)
	return d.publishEndpoints(ctx, cl, cfg, mesh)
}

// Ping directly probes a peer over Disco. When no direct path responds it
// initiates the two-phase control-plane punch rendezvous and returns
// Initiated=true; the daemon then fast-polls heartbeats until the ack arrives.
func (d *Daemon) Ping(ctx context.Context, target string) (*PingResult, error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return nil, errors.New("target node is required")
	}
	cfg, err := client.LoadConfig(d.paths.ConfigPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, errors.New("not enrolled yet: run `fencepost join <invite-link>` first")
		}
		return nil, err
	}
	if cfg == nil || !cfg.Enrolled || cfg.ControlURL == "" || cfg.TenantID == "" {
		return nil, errors.New("not enrolled yet: run `fencepost join <invite-link>` first")
	}
	id, err := keys.Load(d.paths.KeysPath)
	if err != nil {
		return nil, fmt.Errorf("load local keys: %w", err)
	}
	mesh := d.meshPtr()
	if mesh == nil {
		return nil, errors.New("local mesh socket is disabled; start fencepostd with --disco-listen")
	}
	if _, ok := mesh.Peer(target); !ok {
		return nil, fmt.Errorf("peer %q is not in the current netmap", target)
	}
	if state, err := mesh.ProbePeer(ctx, target, nil, d.opts.DiscoProbeTimeout); err == nil {
		d.updateEnginePeerEndpoint(target, state.Endpoint)
		d.clearFastPoll()
		return &PingResult{PeerID: target, State: *state}, nil
	}
	cl := client.New(cfg.ControlURL, id)
	if _, err := cl.Punch(ctx, cfg.TenantID, target, api.PunchRequest{
		Endpoints: mesh.Endpoints(),
		TTLSec:    120,
	}); err != nil {
		return nil, err
	}
	d.setFastPollUntil(d.now().Add(60 * time.Second))
	return &PingResult{PeerID: target, Initiated: true}, nil
}

func (d *Daemon) handlePendingPunches(ctx context.Context, cl *client.Client, cfg *client.Config, hb *api.HeartbeatResponse, mesh *wgengine.MeshSock) {
	now := d.now().UTC()
	serverRef := hb.ServerTime.UTC()
	for _, p := range hb.PendingPunches {
		if p.FromNodeID == "" || p.PunchID == "" {
			continue
		}
		if !p.ExpiresAt.IsZero() && !p.ExpiresAt.After(now) {
			continue
		}
		if _, ok := mesh.Peer(p.FromNodeID); !ok {
			continue
		}
		if p.InReplyTo == "" {
			// Phase 1: we are the target. Re-probe STUN, reply with fresh
			// endpoints + synchronized startAt, and probe the initiator.
			freshCtx, cancel := context.WithTimeout(ctx, maxDaemonDuration(5*time.Second, 2*d.opts.DiscoProbeTimeout))
			endpoints, _, err := mesh.RefreshEndpoints(freshCtx)
			cancel()
			if err != nil {
				d.log.Debug("fresh endpoint discovery failed during punch", "error", err)
			}
			if len(endpoints) == 0 {
				endpoints = mesh.Endpoints()
			}
			startAt := now.Add(d.opts.PunchLeadTime)
			if !serverRef.IsZero() {
				startAt = serverRef.Add(d.opts.PunchLeadTime)
			}
			if _, err := cl.Punch(ctx, cfg.TenantID, p.FromNodeID, api.PunchRequest{
				InReplyTo: p.PunchID,
				Endpoints: endpoints,
				StartAt:   &startAt,
				TTLSec:    120,
			}); err != nil {
				d.log.Debug("punch reply failed", "from", p.FromNodeID, "error", d.formatError(err))
			}
			d.setFastPollUntil(now.Add(60 * time.Second))
			d.scheduleProbe(mesh, p.FromNodeID, p.Endpoints, startAt, serverRef, now)
		} else {
			// Phase 2: we are the initiator and received the target's punchAck.
			startAt := now
			if p.StartAt != nil {
				startAt = p.StartAt.UTC()
			}
			d.setFastPollUntil(now.Add(60 * time.Second))
			d.scheduleProbe(mesh, p.FromNodeID, p.Endpoints, startAt, serverRef, now)
		}
	}
}

func (d *Daemon) scheduleProbe(mesh *wgengine.MeshSock, peerID string, endpoints []string, startAt, serverRef, receivedAt time.Time) {
	delay := time.Duration(0)
	if !serverRef.IsZero() {
		delay = startAt.Sub(serverRef) - time.Since(receivedAt)
	} else if until := time.Until(startAt); until > 0 {
		delay = until
	}
	if delay < 0 {
		delay = 0
	}
	if delay > 5*time.Second {
		delay = 5 * time.Second
	}
	go func() {
		bg := d.backgroundContext()
		if delay > 0 {
			timer := time.NewTimer(delay)
			select {
			case <-timer.C:
			case <-bg.Done():
				timer.Stop()
				return
			}
		}
		if bg.Err() != nil {
			return
		}
		probeCtx, cancel := context.WithTimeout(bg, maxDaemonDuration(2*time.Second, d.opts.DiscoProbeTimeout))
		defer cancel()
		state, err := mesh.ProbePeer(probeCtx, peerID, endpoints, d.opts.DiscoProbeTimeout)
		if err != nil {
			d.log.Debug("disco probe after punch failed", "peer", peerID, "error", err)
			return
		}
		d.updateEnginePeerEndpoint(peerID, state.Endpoint)
		d.clearFastPoll()
	}()
}

func (d *Daemon) setFastPollUntil(t time.Time) {
	d.mu.Lock()
	if t.After(d.fastPollUntil) {
		d.fastPollUntil = t
	}
	d.mu.Unlock()
}

func (d *Daemon) clearFastPoll() {
	d.mu.Lock()
	d.fastPollUntil = time.Time{}
	d.mu.Unlock()
}

func dedupeEndpoints(in []string) []string {
	out := make([]string, 0, len(in))
	seen := make(map[string]bool, len(in))
	for _, ep := range in {
		ep = strings.TrimSpace(ep)
		if ep == "" || seen[ep] {
			continue
		}
		seen[ep] = true
		out = append(out, ep)
	}
	return out
}

func equalStringSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func maxDaemonDuration(a, b time.Duration) time.Duration {
	if a > b {
		return a
	}
	return b
}

func (d *Daemon) handleIPC(ctx context.Context, req api.IPCRequest) api.IPCResponse {
	switch req.Command {
	case api.IPCCommandPing:
		target := strings.TrimSpace(req.Target)
		if target == "" {
			st := d.Status()
			return api.IPCResponse{OK: false, Error: "ping requires a target node id", Status: &st}
		}
		res, err := d.Ping(ctx, target)
		st := d.Status()
		if err != nil {
			return api.IPCResponse{OK: false, Error: d.formatError(err), Status: &st}
		}
		if res.Initiated {
			return api.IPCResponse{OK: true, Message: fmt.Sprintf("punch initiated to %s; waiting for direct path", target), Status: &st}
		}
		return api.IPCResponse{OK: true, Message: fmt.Sprintf("pong from %s: %s via %s (%dms)", target, res.State.Endpoint, res.State.Type, res.State.RTTMs), Status: &st}
	case api.IPCCommandEvents:
		events, cursor := d.eventsSince(req.Since)
		return api.IPCResponse{OK: true, Events: events, EventCursor: cursor}
	case api.IPCCommandStatus, "version":
		st := d.Status()
		return api.IPCResponse{OK: true, Status: &st}
	case api.IPCCommandSync:
		cur := d.Status()
		if !cur.Enrolled {
			return api.IPCResponse{OK: false, Error: "not enrolled yet: run `fencepost join <invite-link>` or `fencepost up --auth-key-file <path>` first", Status: &cur}
		}
		d.mu.RLock()
		suspended := d.suspended
		d.mu.RUnlock()
		if suspended {
			return api.IPCResponse{OK: false, Error: "VPN is down; run `fencepost up` to reconnect", Status: &cur}
		}
		err := d.refresh(ctx, true)
		if err == nil {
			d.startDNS(d.backgroundContext())
		}
		st := d.Status()
		if err != nil {
			return api.IPCResponse{OK: false, Error: d.formatError(err), Status: &st}
		}
		return api.IPCResponse{OK: true, Message: "netmap refreshed", Status: &st}
	case api.IPCCommandUp:
		cur := d.Status()
		if !cur.Enrolled {
			return api.IPCResponse{OK: false, Error: "not enrolled yet: run `fencepost join <invite-link>` or `fencepost up --auth-key-file <path>` first", Status: &cur}
		}
		d.mu.Lock()
		d.suspended = false
		d.mu.Unlock()
		err := d.refresh(ctx, true)
		if err == nil {
			d.startDNS(d.backgroundContext())
		}
		st := d.Status()
		if err != nil {
			return api.IPCResponse{OK: false, Error: d.formatError(err), Status: &st}
		}
		if !st.Enrolled {
			return api.IPCResponse{OK: false, Error: "not enrolled yet: run `fencepost join <invite-link>` first", Status: &st}
		}
		return api.IPCResponse{OK: true, Message: "mesh metadata refreshed; " + st.DataPlane, Status: &st}
	case api.IPCCommandEnroll:
		st, err := d.Enroll(ctx, req)
		if err != nil {
			return api.IPCResponse{OK: false, Error: d.formatError(err), Status: &st}
		}
		return api.IPCResponse{OK: true, Message: fmt.Sprintf("Enrolled %s in tenant %s", st.Hostname, st.TenantID), Status: &st}
	case api.IPCCommandExitNodeUse:
		target := strings.TrimSpace(req.Target)
		if target == "" {
			st := d.Status()
			return api.IPCResponse{OK: false, Error: "exit-node requires a node id/name or 'none'", Status: &st}
		}
		st, err := d.UseExitNode(target)
		if err != nil {
			return api.IPCResponse{OK: false, Error: d.formatError(err), Status: &st}
		}
		if st.ExitNode == "" {
			return api.IPCResponse{OK: true, Message: "Exit node cleared; default route restored", Status: &st}
		}
		return api.IPCResponse{OK: true, Message: fmt.Sprintf("Exit node set to %s", st.ExitNode), Status: &st}
	case api.IPCCommandStrataUse:
		target := strings.TrimSpace(req.Target)
		if target == "" {
			st := d.Status()
			return api.IPCResponse{OK: false, Error: "strata use requires a cluster name", Status: &st}
		}
		st, err := d.UseStrataCluster(target)
		if err != nil {
			return api.IPCResponse{OK: false, Error: d.formatError(err), Status: &st}
		}
		return api.IPCResponse{OK: true, Message: fmt.Sprintf("Strata cluster set to %s (%s)", st.ActiveCluster, clusterIPv4(st.StrataClusters, st.ActiveCluster)), Status: &st}
	case api.IPCCommandDown:
		d.disconnect(d.now().UTC())
		st := d.Status()
		return api.IPCResponse{OK: true, Message: "VPN disconnected; tunnel and mesh socket stopped", Status: &st}
	default:
		return api.IPCResponse{OK: false, Error: fmt.Sprintf("unknown ipc command %q", req.Command)}
	}
}

func (d *Daemon) formatError(err error) string {
	if err == nil {
		return ""
	}
	var apiErr *api.Error
	if errors.As(err, &apiErr) && apiErr.Message != "" {
		return apiErr.Message
	}
	return err.Error()
}

// disconnect stops the WireGuard data plane and MeshSock discovery while
// keeping the daemon process and IPC endpoint running in a suspended state.
func (d *Daemon) disconnect(now time.Time) {
	d.mu.Lock()
	wasConnected := d.status.Connected
	wasSuspended := d.suspended
	d.suspended = true
	d.fastPollUntil = time.Time{}
	d.lastPublishedEndpoints = nil
	d.status.Connected = false
	d.status.PendingPunches = 0
	if wasConnected && !wasSuspended {
		d.appendEventLocked(now, api.DaemonEventDisconnected, api.EventSeverityInfo, "VPN disconnected", "status")
	}
	d.mu.Unlock()
	d.stopDNS()
	d.closeDataPlane()
	d.closeMesh()
}

// refresh performs one heartbeat and, when needed or forced, a netmap pull.
func (d *Daemon) refresh(ctx context.Context, forceMap bool) error {
	d.syncMu.Lock()
	defer d.syncMu.Unlock()

	cfg, err := client.LoadConfig(d.paths.ConfigPath)
	if err != nil {
		if os.IsNotExist(err) {
			d.setUnenrolled()
			return nil
		}
		d.setLastError("read config: " + err.Error())
		return err
	}
	if cfg == nil || !cfg.Enrolled || cfg.ControlURL == "" || cfg.TenantID == "" || cfg.NodeID == "" {
		d.setUnenrolled()
		return nil
	}
	d.mu.RLock()
	suspended := d.suspended
	d.mu.RUnlock()
	if suspended {
		d.applyConfig(cfg)
		return nil
	}
	d.applyConfig(cfg)
	d.updateCacheExpiry(d.now().UTC())

	id, err := keys.Load(d.paths.KeysPath)
	if err != nil {
		d.setLastError("load local keys: " + err.Error())
		return err
	}
	cl := client.New(cfg.ControlURL, id)
	mesh, meshErr := d.ensureMesh(id)
	if meshErr != nil {
		d.log.Debug("mesh socket unavailable", "error", meshErr)
	} else if mesh != nil {
		if err := d.publishEndpoints(ctx, cl, cfg, mesh); err != nil {
			d.log.Debug("publish endpoints failed", "error", d.formatError(err))
		}
		d.ensureDataPlane(id, mesh)
		d.syncPQPeers(d.getNetmap())
	} else if d.opts.KernelWireGuard {
		d.ensureDataPlane(id, nil)
	}

	d.mu.RLock()
	lastSync := time.Time{}
	if d.status.LastSync != nil {
		lastSync = *d.status.LastSync
	}
	prevNetmapVersion := d.status.NetmapVersion
	prevPolicyVersion := d.status.PolicyVersion
	prevKeyEpoch := d.status.KeyEpoch
	d.mu.RUnlock()

	hbCtx, hbCancel := context.WithTimeout(ctx, 15*time.Second)
	hb, err := cl.Heartbeat(hbCtx, cfg.TenantID, cfg.NodeID, api.HeartbeatRequest{ClientVersion: version.Version})
	hbCancel()
	now := d.now().UTC()
	if err != nil {
		d.markHeartbeatError(err, now)
		return err
	}
	d.markHeartbeatSuccess(hb, now)

	if hb.HeartbeatIntervalSeconds > 0 {
		cfg.HeartbeatIntervalSeconds = hb.HeartbeatIntervalSeconds
	}
	versionsChanged := hb.NetmapVersion != prevNetmapVersion ||
		hb.PolicyVersion != prevPolicyVersion ||
		hb.KeyEpoch != prevKeyEpoch
	needMap := forceMap || lastSync.IsZero() || versionsChanged ||
		now.Sub(lastSync) >= d.opts.MapRefreshInterval
	if needMap {
		if err := d.syncMap(ctx, cl, cfg, now); err != nil {
			d.log.Debug("netmap sync failed", "error", d.formatError(err))
			return err
		}
		d.updateCacheExpiry(d.now().UTC())
	}
	if mesh != nil {
		d.probeStalePeers(mesh, d.getNetmap(), now)
		if len(hb.PendingPunches) > 0 {
			d.handlePendingPunches(ctx, cl, cfg, hb, mesh)
		}
	}
	d.ensurePQRotations()
	return nil
}

func (d *Daemon) syncMap(ctx context.Context, cl *client.Client, cfg *client.Config, now time.Time) error {
	mapCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	nm, newETag, err := cl.GetMap(mapCtx, cfg.TenantID, cfg.NodeID, cfg.LastETag)
	cancel()
	if err != nil {
		if !d.markControlSecurityError(err, now) {
			d.setLastError("netmap sync: " + d.formatError(err))
		}
		return err
	}
	if nm == nil {
		if newETag != "" {
			cfg.LastETag = newETag
		}
		cfg.LastSync = now
		if err := client.SaveConfig(d.paths.ConfigPath, cfg); err != nil {
			d.setLastError("save config: " + err.Error())
			return err
		}
		d.mu.Lock()
		if newETag != "" {
			d.status.ETag = newETag
		}
		d.status.LastSync = timePtr(now)
		d.status.LastError = ""
		d.status.Connected = true
		d.status.CacheExpired = false
		d.mu.Unlock()
		return nil
	}
	if err := client.SaveCache(d.paths.CachePath, nm); err != nil {
		d.setLastError("save netmap cache: " + err.Error())
		return err
	}
	if newETag != "" {
		cfg.LastETag = newETag
	} else if nm.ETag != "" {
		cfg.LastETag = nm.ETag
	}
	cfg.LastSync = now
	if nm.MeshDNSIP != "" {
		cfg.MeshDNSIP = nm.MeshDNSIP
	}
	if nm.Self.IPv4 != "" {
		cfg.IPv4 = nm.Self.IPv4
	}
	if nm.Self.Hostname != "" {
		cfg.Hostname = nm.Self.Hostname
	}
	if nm.Network.Domain != "" {
		cfg.Domain = nm.Network.Domain
	}
	if nm.HeartbeatIntervalSeconds > 0 {
		cfg.HeartbeatIntervalSeconds = nm.HeartbeatIntervalSeconds
	}
	if nm.MaxOfflineCacheHours > 0 {
		cfg.MaxOfflineCacheHours = nm.MaxOfflineCacheHours
	}
	if err := client.SaveConfig(d.paths.ConfigPath, cfg); err != nil {
		d.setLastError("save config: " + err.Error())
		return err
	}
	d.applyConfig(cfg)
	d.applyNetmap(nm)
	d.mu.Lock()
	d.status.LastSync = timePtr(now)
	d.status.LastError = ""
	d.status.Connected = true
	d.status.Revoked = false
	d.status.KeyRejected = false
	d.status.CacheExpired = false
	d.mu.Unlock()
	return nil
}

func (d *Daemon) applyConfig(cfg *client.Config) {
	d.mu.Lock()
	defer d.mu.Unlock()
	st := &d.status
	st.Enrolled = true
	st.ControlURL = cfg.ControlURL
	st.TenantID = cfg.TenantID
	st.NetworkID = cfg.NetworkID
	st.NodeID = cfg.NodeID
	st.Hostname = cfg.Hostname
	st.IPv4 = cfg.IPv4
	st.Domain = cfg.Domain
	meshDNSIP := cfg.MeshDNSIP
	if meshDNSIP == "" {
		meshDNSIP = api.DefaultMeshDNSIP
	}
	st.MeshDNSIP = meshDNSIP
	st.ETag = cfg.LastETag
	if cfg.ActiveCluster != "" {
		st.ActiveCluster = cfg.ActiveCluster
	}
	d.cfgRelayURL = cfg.RelayURL
	d.cfgRelayPeer = cfg.RelayPeer
	d.cfgExitNode = cfg.ExitNode
	st.HeartbeatIntervalSeconds = cfg.HeartbeatIntervalSeconds
	st.MaxOfflineCacheHours = cfg.MaxOfflineCacheHours
	if !cfg.LastSync.IsZero() {
		st.LastSync = timePtr(cfg.LastSync)
	}
}

func (d *Daemon) applyNetmap(nm *api.Netmap) {
	peers := make([]api.DaemonPeer, 0, len(nm.Peers))
	for _, p := range nm.Peers {
		peers = append(peers, api.DaemonPeer{
			ID:              p.ID,
			Hostname:        p.Hostname,
			IPv4:            p.IPv4,
			IPv6:            p.IPv6,
			OS:              p.OS,
			Tags:            append([]string(nil), p.Tags...),
			Endpoints:       append([]string(nil), p.Endpoints...),
			ClusterName:     p.ClusterName,
			AdvertiseRoutes: append([]string(nil), p.AdvertiseRoutes...),
			ExitNode:        p.ExitNode,
		})
	}
	clusters := strata.Clusters(nm)
	d.mu.RLock()
	selectedCluster := d.status.ActiveCluster
	selectedExit := d.cfgExitNode
	d.mu.RUnlock()
	activeCluster := strata.ResolveActive(nm, selectedCluster)
	activeExit := resolveExitNode(nm, selectedExit)
	clusterInfo := make([]api.StrataCluster, 0, len(clusters))
	for _, c := range clusters {
		clusterInfo = append(clusterInfo, api.StrataCluster{
			Name:              c.Name,
			IPv4:              c.IPv4,
			ConnectorID:       c.ConnectorID,
			ConnectorHostname: c.ConnectorHostname,
			Connectors:        c.Connectors,
		})
	}
	d.mu.Lock()
	st := &d.status
	d.netmap = nm
	st.ActiveCluster = activeCluster
	st.StrataClusters = clusterInfo
	st.ExitNode = activeExit
	st.AdvertiseRoutes = append([]string(nil), nm.Self.AdvertiseRoutes...)
	st.ExitNodeAdvertised = nm.Self.ExitNode
	if nm.ETag != "" {
		st.ETag = nm.ETag
	}
	st.NetmapVersion = nm.NetmapVersion
	st.PolicyVersion = nm.PolicyVersion
	st.KeyEpoch = nm.KeyEpoch
	st.Peers = len(nm.Peers)
	st.PeerList = peers
	if nm.Self.IPv4 != "" {
		st.IPv4 = nm.Self.IPv4
	}
	if nm.Self.Hostname != "" {
		st.Hostname = nm.Self.Hostname
	}
	if nm.Network.Domain != "" {
		st.Domain = nm.Network.Domain
	}
	if nm.MeshDNSIP != "" {
		st.MeshDNSIP = nm.MeshDNSIP
	}
	if nm.HeartbeatIntervalSeconds > 0 {
		st.HeartbeatIntervalSeconds = nm.HeartbeatIntervalSeconds
	}
	d.mu.Unlock()
	if mesh := d.meshPtr(); mesh != nil {
		if err := mesh.SetRelayURL(d.resolveRelayURL(nm)); err != nil {
			d.log.Debug("relay fallback configuration failed", "error", err)
		}
		mesh.UpdateNetmap(nm)
		d.scheduleMissingPathProbes(mesh, nm)
	}
	d.resolver.SetServedDomains(servedDomainsForNetmap(nm))
	d.resolver.UpdateWithStrata(nm, activeCluster)
	d.updateEngineNetmap(nm)
	d.syncPQPeers(nm)
	d.ensurePQRotations()
}

func (d *Daemon) markHeartbeatSuccess(hb *api.HeartbeatResponse, now time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	st := &d.status
	wasConnected := st.Connected
	wasRevoked := st.Revoked
	wasKeyRejected := st.KeyRejected
	st.Connected = true
	st.Revoked = false
	st.KeyRejected = false
	st.LastError = ""
	st.LastHeartbeat = timePtr(now)
	st.PendingPunches = len(hb.PendingPunches)
	st.NetmapVersion = hb.NetmapVersion
	st.PolicyVersion = hb.PolicyVersion
	st.KeyEpoch = hb.KeyEpoch
	if hb.HeartbeatIntervalSeconds > 0 {
		st.HeartbeatIntervalSeconds = hb.HeartbeatIntervalSeconds
	}
	if !wasConnected || wasRevoked || wasKeyRejected {
		d.appendEventLocked(now, api.DaemonEventConnected, api.EventSeverityInfo,
			fmt.Sprintf("VPN connected: %s (%s) in tenant %s", st.Hostname, st.IPv4, st.TenantID), "status")
	}
}

func classifyControlError(err error) (revoked, keyRejected bool) {
	var apiErr *api.Error
	if !errors.As(err, &apiErr) {
		return false, false
	}
	if apiErr.Revoked || apiErr.Code == "node_not_found" || apiErr.Code == "revoked" {
		return true, false
	}
	if apiErr.Status == http.StatusUnauthorized {
		return false, true
	}
	return false, false
}

// markControlSecurityError handles node revocation and key-rejection errors,
// publishing security events and clearing cached state for revoked nodes.
func (d *Daemon) markControlSecurityError(err error, now time.Time) bool {
	revoked, keyRejected := classifyControlError(err)
	if !revoked && !keyRejected {
		return false
	}
	d.mu.Lock()
	st := &d.status
	wasRevoked := st.Revoked
	wasKeyRejected := st.KeyRejected
	st.Connected = false
	if revoked {
		st.Revoked = true
		st.KeyRejected = false
		st.LastError = "node revoked: " + d.formatError(err)
		if !wasRevoked {
			d.appendEventLocked(now, api.DaemonEventNodeRevoked, api.EventSeverityError,
				"Node was revoked by the control plane; re-enroll to reconnect.", "status")
		}
	} else {
		st.KeyRejected = true
		st.LastError = "key rejected: " + d.formatError(err)
		if !wasKeyRejected {
			d.appendEventLocked(now, api.DaemonEventKeyRejected, api.EventSeverityError,
				"Control plane rejected this node's key; run `fencepost doctor`.", "doctor")
		}
	}
	d.mu.Unlock()
	if revoked {
		d.resolver.Update(nil)
		_ = os.Remove(d.paths.CachePath)
		d.mu.Lock()
		d.status.CacheExpired = false
		d.mu.Unlock()
	}
	return true
}

func (d *Daemon) markHeartbeatError(err error, now time.Time) {
	if d.markControlSecurityError(err, now) {
		return
	}
	d.mu.Lock()
	wasConnected := d.status.Connected
	d.status.Connected = false
	d.status.LastError = "heartbeat: " + d.formatError(err)
	if wasConnected {
		d.appendEventLocked(now, api.DaemonEventDisconnected, api.EventSeverityWarning,
			"Disconnected from control plane: "+d.formatError(err), "status")
	}
	d.mu.Unlock()
}

func (d *Daemon) setLastError(msg string) {
	d.mu.Lock()
	d.status.LastError = msg
	d.mu.Unlock()
}

// updateCacheExpiry compares the cached netmap age against the network's
// maxOfflineCacheHours and publishes a single cache_expired warning when it
// crosses the threshold.
func (d *Daemon) updateCacheExpiry(now time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	st := &d.status
	if !st.Enrolled || st.LastSync == nil || st.MaxOfflineCacheHours <= 0 {
		if st.CacheExpired {
			st.CacheExpired = false
		}
		return
	}
	limit := time.Duration(st.MaxOfflineCacheHours) * time.Hour
	expired := now.Sub(*st.LastSync) > limit
	if expired && !st.CacheExpired {
		st.CacheExpired = true
		d.appendEventLocked(now, api.DaemonEventCacheExpired, api.EventSeverityWarning,
			fmt.Sprintf("Offline netmap cache expired (older than %dh); reconnect and run `fencepost sync`", st.MaxOfflineCacheHours), "sync")
	} else if !expired && st.CacheExpired {
		st.CacheExpired = false
	}
}

func (d *Daemon) setUnenrolled() {
	d.resolver.Update(nil)
	d.resolver.SetServedDomains(nil)
	d.mu.Lock()
	d.status.Enrolled = false
	d.status.Connected = false
	d.status.Revoked = false
	d.status.KeyRejected = false
	d.status.CacheExpired = false
	d.status.MaxOfflineCacheHours = 0
	d.suspended = false
	d.status.ControlURL = ""
	d.status.TenantID = ""
	d.status.NetworkID = ""
	d.status.NodeID = ""
	d.status.Hostname = ""
	d.status.IPv4 = ""
	d.status.Domain = ""
	d.status.MeshDNSIP = ""
	d.status.ETag = ""
	d.status.NetmapVersion = 0
	d.status.PolicyVersion = 0
	d.status.KeyEpoch = 0
	d.status.Peers = 0
	d.status.PeerList = nil
	d.status.LastHeartbeat = nil
	d.status.LastSync = nil
	d.status.LastError = ""
	d.status.PendingPunches = 0
	d.status.HeartbeatIntervalSeconds = 0
	d.status.ActiveCluster = ""
	d.status.StrataClusters = nil
	d.cfgRelayURL = ""
	d.cfgRelayPeer = ""
	d.cfgExitNode = ""
	d.status.ExitNode = ""
	d.status.AdvertiseRoutes = nil
	d.status.ExitNodeAdvertised = false
	d.fastPollUntil = time.Time{}
	d.lastPublishedEndpoints = nil
	d.netmap = nil
	d.mu.Unlock()
	d.stopDNS()
	d.closeDataPlane()
	d.closeMesh()
	d.closePQ()
}

func timePtr(t time.Time) *time.Time {
	cp := t
	return &cp
}
