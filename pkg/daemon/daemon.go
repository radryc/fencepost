// Package daemon implements the fencepostd control-plane worker: it keeps a
// node enrolled, sends heartbeats, conditionally refreshes the cached netmap,
// serves MagicDNS from that cache, and exposes local IPC for the CLI.
package daemon

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/radryc/fencepost/pkg/api"
	"github.com/radryc/fencepost/pkg/client"
	"github.com/radryc/fencepost/pkg/ipc"
	"github.com/radryc/fencepost/pkg/keys"
	"github.com/radryc/fencepost/pkg/magicdns"
	"github.com/radryc/fencepost/pkg/version"
)

// DataPlaneInactive is reported until the TUN/WireGuard data plane lands.
const DataPlaneInactive = "inactive (TUN/WireGuard data plane is not implemented in this build)"

// Options configures a Daemon instance.
type Options struct {
	StateDir           string
	SocketPath         string
	DNSListen          string // host:port; "" / "off" / "disabled" disables MagicDNS
	HeartbeatInterval  time.Duration
	MapRefreshInterval time.Duration
	PollInterval       time.Duration
	Logger             *slog.Logger
	Now                func() time.Time
}

// Daemon owns the background sync loop, MagicDNS resolver, and IPC server.
type Daemon struct {
	opts     Options
	paths    client.StatePaths
	resolver *magicdns.Resolver
	log      *slog.Logger
	now      func() time.Time

	syncMu sync.Mutex
	mu     sync.RWMutex
	status api.DaemonStatus
}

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
		opts:     opts,
		paths:    client.Paths(opts.StateDir),
		resolver: magicdns.NewResolver(),
		log:      opts.Logger,
		now:      now,
		status: api.DaemonStatus{
			Version:   version.Version,
			DataPlane: DataPlaneInactive,
		},
	}
	d.loadInitialState()
	return d, nil
}

func (d *Daemon) loadInitialState() {
	cfg, err := client.LoadConfig(d.paths.ConfigPath)
	if err != nil || cfg == nil || !cfg.Enrolled {
		return
	}
	d.applyConfig(cfg)
	if nm, err := client.LoadCache(d.paths.CachePath); err == nil && nm != nil {
		d.resolver.Update(nm)
		d.applyNetmap(nm)
	}
}

// Resolver exposes the MagicDNS resolver for tests or embedding.
func (d *Daemon) Resolver() *magicdns.Resolver { return d.resolver }

// Status returns a copy of the daemon's current status.
func (d *Daemon) Status() api.DaemonStatus {
	d.mu.RLock()
	defer d.mu.RUnlock()
	st := d.status
	if d.status.PeerList != nil {
		st.PeerList = make([]api.DaemonPeer, len(d.status.PeerList))
		for i, p := range d.status.PeerList {
			cp := p
			cp.Tags = append([]string(nil), p.Tags...)
			cp.Endpoints = append([]string(nil), p.Endpoints...)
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
	return st
}

// Run starts the IPC server, MagicDNS listener (when configured), and the
// heartbeat/netmap loop. It blocks until ctx is canceled or a fatal listener
// error occurs, cleaning up the socket and background goroutines on return.
func (d *Daemon) Run(ctx context.Context) error {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var wg sync.WaitGroup
	errCh := make(chan error, 1)

	if d.opts.SocketPath != "" {
		ln, err := ipc.ListenUnix(d.opts.SocketPath, 0o660)
		if err != nil {
			return err
		}
		defer func() { _ = os.Remove(d.opts.SocketPath) }()
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := ipc.Serve(runCtx, ln, d.handleIPC); err != nil {
				errCh <- err
			}
		}()
	}

	d.startDNS(runCtx, &wg)

	initCtx, initCancel := context.WithTimeout(runCtx, 20*time.Second)
	if err := d.refresh(initCtx, true); err != nil {
		d.log.Warn("initial control-plane sync failed", "error", d.formatError(err))
	}
	initCancel()

	for {
		timer := time.NewTimer(d.waitInterval())
		select {
		case <-ctx.Done():
			timer.Stop()
			cancel()
			wg.Wait()
			return nil
		case err := <-errCh:
			timer.Stop()
			cancel()
			wg.Wait()
			return err
		case <-timer.C:
			tickCtx, tickCancel := context.WithTimeout(runCtx, 20*time.Second)
			if err := d.refresh(tickCtx, false); err != nil {
				d.log.Debug("control-plane refresh failed", "error", d.formatError(err))
			}
			tickCancel()
		}
	}
}

func (d *Daemon) waitInterval() time.Duration {
	d.mu.RLock()
	enrolled := d.status.Enrolled
	revoked := d.status.Revoked
	hbSec := d.status.HeartbeatIntervalSeconds
	d.mu.RUnlock()
	if !enrolled || revoked {
		return d.opts.PollInterval
	}
	interval := d.opts.HeartbeatInterval
	if interval <= 0 {
		if hbSec <= 0 {
			hbSec = 120
		}
		interval = time.Duration(hbSec) * time.Second
	}
	if interval < 50*time.Millisecond {
		interval = 50 * time.Millisecond
	}
	return interval
}

func (d *Daemon) startDNS(ctx context.Context, wg *sync.WaitGroup) {
	if d.opts.DNSListen == "" {
		return
	}
	pc, err := net.ListenPacket("udp", d.opts.DNSListen)
	if err != nil {
		d.setDNSStatus("", false, err.Error())
		d.log.Warn("magicdns disabled: could not bind UDP listener", "addr", d.opts.DNSListen, "error", err)
		return
	}
	actualAddr := pc.LocalAddr().String()
	tcpLn, tcpErr := net.Listen("tcp", actualAddr)
	dnsErr := ""
	if tcpErr != nil {
		dnsErr = "tcp listener: " + tcpErr.Error()
		d.log.Warn("magicdns TCP listener unavailable; serving UDP only", "addr", actualAddr, "error", tcpErr)
	}
	d.setDNSStatus(actualAddr, true, dnsErr)

	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := magicdns.ServeUDP(ctx, pc, d.resolver); err != nil && ctx.Err() == nil {
			d.setDNSStatus(actualAddr, false, err.Error())
			d.log.Warn("magicdns UDP server exited", "error", err)
		}
	}()
	if tcpLn != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := magicdns.ServeTCP(ctx, tcpLn, d.resolver); err != nil && ctx.Err() == nil {
				d.log.Warn("magicdns TCP server exited", "error", err)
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

func (d *Daemon) handleIPC(ctx context.Context, req api.IPCRequest) api.IPCResponse {
	switch req.Command {
	case api.IPCCommandStatus, "version":
		st := d.Status()
		return api.IPCResponse{OK: true, Status: &st}
	case api.IPCCommandSync, api.IPCCommandUp:
		if cur := d.Status(); !cur.Enrolled {
			return api.IPCResponse{OK: false, Error: "not enrolled yet: run `fencepost join <invite-link>` or `fencepost up --auth-key-file <path>` first", Status: &cur}
		}
		err := d.refresh(ctx, true)
		st := d.Status()
		if err != nil {
			return api.IPCResponse{OK: false, Error: d.formatError(err), Status: &st}
		}
		msg := "netmap refreshed"
		if req.Command == api.IPCCommandUp {
			msg = "mesh metadata refreshed; " + DataPlaneInactive
		}
		return api.IPCResponse{OK: true, Message: msg, Status: &st}
	case api.IPCCommandDown:
		st := d.Status()
		return api.IPCResponse{OK: false, Error: "data plane is not implemented in this build; nothing to disconnect", Status: &st}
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
		d.setLastError("read config: "+err.Error(), false)
		return err
	}
	if cfg == nil || !cfg.Enrolled || cfg.ControlURL == "" || cfg.TenantID == "" || cfg.NodeID == "" {
		d.setUnenrolled()
		return nil
	}
	d.applyConfig(cfg)

	id, err := keys.Load(d.paths.KeysPath)
	if err != nil {
		d.setLastError("load local keys: "+err.Error(), false)
		return err
	}
	cl := client.New(cfg.ControlURL, id)

	hbCtx, hbCancel := context.WithTimeout(ctx, 15*time.Second)
	hb, err := cl.Heartbeat(hbCtx, cfg.TenantID, cfg.NodeID, api.HeartbeatRequest{ClientVersion: version.Version})
	hbCancel()
	now := d.now().UTC()
	if err != nil {
		d.markHeartbeatError(err)
		return err
	}
	d.markHeartbeatSuccess(hb, now)

	if hb.HeartbeatIntervalSeconds > 0 {
		cfg.HeartbeatIntervalSeconds = hb.HeartbeatIntervalSeconds
	}
	d.mu.RLock()
	lastSync := time.Time{}
	if d.status.LastSync != nil {
		lastSync = *d.status.LastSync
	}
	versionsChanged := hb.NetmapVersion != d.status.NetmapVersion ||
		hb.PolicyVersion != d.status.PolicyVersion ||
		hb.KeyEpoch != d.status.KeyEpoch
	d.mu.RUnlock()
	needMap := forceMap || lastSync.IsZero() || versionsChanged ||
		now.Sub(lastSync) >= d.opts.MapRefreshInterval
	if !needMap {
		return nil
	}
	if err := d.syncMap(ctx, cl, cfg, now); err != nil {
		d.log.Debug("netmap sync failed", "error", d.formatError(err))
		return err
	}
	return nil
}

func (d *Daemon) syncMap(ctx context.Context, cl *client.Client, cfg *client.Config, now time.Time) error {
	mapCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	nm, newETag, err := cl.GetMap(mapCtx, cfg.TenantID, cfg.NodeID, cfg.LastETag)
	cancel()
	if err != nil {
		revoked := false
		var apiErr *api.Error
		if errors.As(err, &apiErr) && (apiErr.Revoked || apiErr.Code == "node_not_found") {
			revoked = true
		}
		d.setLastError("netmap sync: "+d.formatError(err), revoked)
		if revoked {
			d.resolver.Update(nil)
			_ = os.Remove(d.paths.CachePath)
			d.mu.Lock()
			d.status.Connected = false
			d.status.Revoked = true
			d.mu.Unlock()
		}
		return err
	}
	if nm == nil {
		if newETag != "" {
			cfg.LastETag = newETag
		}
		cfg.LastSync = now
		if err := client.SaveConfig(d.paths.ConfigPath, cfg); err != nil {
			d.setLastError("save config: "+err.Error(), false)
			return err
		}
		d.mu.Lock()
		if newETag != "" {
			d.status.ETag = newETag
		}
		d.status.LastSync = timePtr(now)
		d.status.LastError = ""
		d.status.Connected = true
		d.mu.Unlock()
		return nil
	}
	if err := client.SaveCache(d.paths.CachePath, nm); err != nil {
		d.setLastError("save netmap cache: "+err.Error(), false)
		return err
	}
	if newETag != "" {
		cfg.LastETag = newETag
	} else if nm.ETag != "" {
		cfg.LastETag = nm.ETag
	}
	cfg.LastSync = now
	if nm.MagicDNSIP != "" {
		cfg.MagicDNSIP = nm.MagicDNSIP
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
		d.setLastError("save config: "+err.Error(), false)
		return err
	}
	d.resolver.Update(nm)
	d.applyConfig(cfg)
	d.applyNetmap(nm)
	d.mu.Lock()
	d.status.LastSync = timePtr(now)
	d.status.LastError = ""
	d.status.Connected = true
	d.status.Revoked = false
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
	st.MagicDNSIP = cfg.MagicDNSIP
	st.ETag = cfg.LastETag
	st.HeartbeatIntervalSeconds = cfg.HeartbeatIntervalSeconds
	if !cfg.LastSync.IsZero() {
		st.LastSync = timePtr(cfg.LastSync)
	}
}

func (d *Daemon) applyNetmap(nm *api.Netmap) {
	peers := make([]api.DaemonPeer, 0, len(nm.Peers))
	for _, p := range nm.Peers {
		peers = append(peers, api.DaemonPeer{
			ID:        p.ID,
			Hostname:  p.Hostname,
			IPv4:      p.IPv4,
			IPv6:      p.IPv6,
			OS:        p.OS,
			Tags:      append([]string(nil), p.Tags...),
			Endpoints: append([]string(nil), p.Endpoints...),
		})
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	st := &d.status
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
	if nm.MagicDNSIP != "" {
		st.MagicDNSIP = nm.MagicDNSIP
	}
	if nm.HeartbeatIntervalSeconds > 0 {
		st.HeartbeatIntervalSeconds = nm.HeartbeatIntervalSeconds
	}
}

func (d *Daemon) markHeartbeatSuccess(hb *api.HeartbeatResponse, now time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	st := &d.status
	st.Connected = true
	st.Revoked = false
	st.LastError = ""
	st.LastHeartbeat = timePtr(now)
	st.PendingPunches = len(hb.PendingPunches)
	st.NetmapVersion = hb.NetmapVersion
	st.PolicyVersion = hb.PolicyVersion
	st.KeyEpoch = hb.KeyEpoch
	if hb.HeartbeatIntervalSeconds > 0 {
		st.HeartbeatIntervalSeconds = hb.HeartbeatIntervalSeconds
	}
}

func (d *Daemon) markHeartbeatError(err error) {
	revoked := false
	var apiErr *api.Error
	if errors.As(err, &apiErr) && (apiErr.Revoked || apiErr.Code == "node_not_found") {
		revoked = true
	}
	msg := "heartbeat: " + d.formatError(err)
	if revoked {
		msg = "node revoked: " + d.formatError(err)
	}
	d.setLastError(msg, revoked)
	d.mu.Lock()
	d.status.Connected = false
	if revoked {
		d.status.Revoked = true
	}
	d.mu.Unlock()
	if revoked {
		d.resolver.Update(nil)
		_ = os.Remove(d.paths.CachePath)
	}
}

func (d *Daemon) setLastError(msg string, revoked bool) {
	d.mu.Lock()
	d.status.LastError = msg
	if revoked {
		d.status.Revoked = true
	}
	d.mu.Unlock()
}

func (d *Daemon) setUnenrolled() {
	d.resolver.Update(nil)
	d.mu.Lock()
	d.status.Enrolled = false
	d.status.Connected = false
	d.status.Revoked = false
	d.status.ControlURL = ""
	d.status.TenantID = ""
	d.status.NetworkID = ""
	d.status.NodeID = ""
	d.status.Hostname = ""
	d.status.IPv4 = ""
	d.status.Domain = ""
	d.status.MagicDNSIP = ""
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
	d.mu.Unlock()
}

func timePtr(t time.Time) *time.Time {
	cp := t
	return &cp
}
