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
	"net/http"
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

	syncMu   sync.Mutex
	mu       sync.RWMutex
	status   api.DaemonStatus
	events   []api.DaemonEvent
	eventSeq uint64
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
		d.recordEvent(d.now().UTC(), api.DaemonEventDoctorWarning, api.EventSeverityWarning,
			fmt.Sprintf("MagicDNS disabled: could not bind UDP listener %s: %v", d.opts.DNSListen, err), "doctor")
		d.log.Warn("magicdns disabled: could not bind UDP listener", "addr", d.opts.DNSListen, "error", err)
		return
	}
	actualAddr := pc.LocalAddr().String()
	tcpLn, tcpErr := net.Listen("tcp", actualAddr)
	dnsErr := ""
	if tcpErr != nil {
		dnsErr = "tcp listener: " + tcpErr.Error()
		d.recordEvent(d.now().UTC(), api.DaemonEventDoctorWarning, api.EventSeverityWarning,
			fmt.Sprintf("MagicDNS TCP listener unavailable on %s; serving UDP only", actualAddr), "doctor")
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

func (d *Daemon) handleIPC(ctx context.Context, req api.IPCRequest) api.IPCResponse {
	switch req.Command {
	case api.IPCCommandEvents:
		events, cursor := d.eventsSince(req.Since)
		return api.IPCResponse{OK: true, Events: events, EventCursor: cursor}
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
		d.setLastError("read config: " + err.Error())
		return err
	}
	if cfg == nil || !cfg.Enrolled || cfg.ControlURL == "" || cfg.TenantID == "" || cfg.NodeID == "" {
		d.setUnenrolled()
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
	d.updateCacheExpiry(d.now().UTC())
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
		d.setLastError("save config: " + err.Error())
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
	st.MagicDNSIP = cfg.MagicDNSIP
	st.ETag = cfg.LastETag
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
	d.mu.Lock()
	d.status.Enrolled = false
	d.status.Connected = false
	d.status.Revoked = false
	d.status.KeyRejected = false
	d.status.CacheExpired = false
	d.status.MaxOfflineCacheHours = 0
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
