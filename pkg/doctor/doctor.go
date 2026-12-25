// Package doctor runs local Fencepost health, enrollment, data-plane, DNS,
// and peer reachability diagnostics shared by the CLI and desktop tray app.
package doctor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/radryc/fencepost/pkg/api"
	"github.com/radryc/fencepost/pkg/client"
	"github.com/radryc/fencepost/pkg/ipc"
	"github.com/radryc/fencepost/pkg/keys"
)

const (
	// StatusPass indicates a healthy diagnostic check.
	StatusPass = "PASS"
	// StatusWarn indicates a non-fatal or partial diagnostic issue.
	StatusWarn = "WARN"
	// StatusFail indicates a failed diagnostic check.
	StatusFail = "FAIL"

	defaultPingTimeout = 5 * time.Second
	maxConcurrentPings = 4
)

// Check is a single diagnostic finding with an optional remediation hint.
type Check struct {
	Status string
	Name   string
	Detail string
	Fix    string
}

// PeerProbe records the reachability status of one peer node.
type PeerProbe struct {
	PeerID    string
	Hostname  string
	IPv4      string
	Path      string
	Endpoint  string
	RTTMs     int
	Reachable bool
	Initiated bool
	Detail    string
	Error     string
}

// Options configures a diagnostic run.
type Options struct {
	StateDir     string
	IPCSocket    string
	ProbePeers   bool
	PingTimeout  time.Duration
	HealthClient *http.Client
	DaemonStatus *api.DaemonStatus
	LookupHost   func(ctx context.Context, host string) ([]string, error)
	DialContext  func(ctx context.Context, network, addr string) (net.Conn, error)
}

// Report contains the complete results of a doctor run.
type Report struct {
	RanAt          time.Time
	DaemonStatus   *api.DaemonStatus
	Checks         []Check
	PeerProbes     []PeerProbe
	Passes         int
	Warns          int
	Fails          int
	ReachablePeers int
	TotalPeers     int
}

// Hints returns OS-appropriate remediation hints for state permissions,
// data plane, and split-DNS checks.
func Hints() (statePermHint, dataPlaneHint, dnsHint string) {
	if runtime.GOOS == "windows" {
		return "run as Administrator or let FencepostService manage C:\\ProgramData\\Fencepost",
			"run FencepostService as Administrator with wintun.dll installed alongside fencepostd.exe",
			"ensure FencepostService has Administrator rights to manage Windows NRPT split-DNS rules"
	}
	return "fix directory ownership/permissions (the daemon uses /var/lib/fencepost owned by root)",
		"run fencepostd as root/with CAP_NET_ADMIN and verify uplink/netlink configuration",
		"ensure systemd-resolved or resolvconf is available and fencepostd has permission to update it"
}

// IsDaemonManagedAccessErr reports whether err indicates a permission error
// accessing daemon-managed state files.
func IsDaemonManagedAccessErr(err error) bool {
	return err != nil && (errors.Is(err, os.ErrPermission) || os.IsPermission(err))
}

// IsLivePath reports whether a daemon peer path represents an active route.
func IsLivePath(path string) bool {
	switch strings.ToLower(strings.TrimSpace(path)) {
	case "lan", "wan", "relay":
		return true
	default:
		return false
	}
}

// FormatAge renders a duration as a compact relative age string.
func FormatAge(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	if d < time.Minute {
		return fmt.Sprintf("%ds ago", int(d/time.Second))
	}
	if d < time.Hour {
		return fmt.Sprintf("%dm ago", int(d/time.Minute))
	}
	if d < 24*time.Hour {
		return fmt.Sprintf("%dh ago", int(d/time.Hour))
	}
	return fmt.Sprintf("%dd ago", int(d/(24*time.Hour)))
}

// Run executes all Fencepost diagnostic checks and optionally probes every
// peer node over daemon IPC to verify live connectivity.
func Run(ctx context.Context, opts Options) *Report {
	if ctx == nil {
		ctx = context.Background()
	}
	sock := strings.TrimSpace(opts.IPCSocket)
	if sock == "" {
		sock = ipc.DefaultSocketPath()
	}
	daemonStatus := opts.DaemonStatus
	if daemonStatus == nil {
		stCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		resp, err := ipc.Call(stCtx, "unix", sock, api.IPCRequest{Command: api.IPCCommandStatus})
		cancel()
		if err == nil && resp != nil && resp.OK && resp.Status != nil {
			daemonStatus = resp.Status
		}
	}

	report := &Report{
		RanAt:        time.Now(),
		DaemonStatus: daemonStatus,
	}

	// Probe peer connectivity and Strata gateway first so they lead the report.
	var peerProbes []PeerProbe
	if daemonStatus != nil && daemonStatus.Enrolled && daemonStatus.Connected && len(daemonStatus.PeerList) > 0 {
		if opts.ProbePeers {
			peerProbes, daemonStatus = probeAllPeers(ctx, sock, daemonStatus, opts.PingTimeout)
			report.DaemonStatus = daemonStatus
		} else {
			peerProbes = probesFromStatus(daemonStatus)
		}
	} else if daemonStatus != nil && len(daemonStatus.PeerList) > 0 {
		peerProbes = probesFromStatus(daemonStatus)
	}

	var strataCheck *Check
	if opts.ProbePeers && daemonStatus != nil && daemonStatus.Enrolled && daemonStatus.Connected {
		if sc, updatedProbes := checkStrataGateway(ctx, daemonStatus, peerProbes, opts.LookupHost, opts.DialContext); sc != nil {
			strataCheck = sc
			peerProbes = updatedProbes
		}
	}
	report.PeerProbes = peerProbes

	var checks []Check
	add := func(status, name, detail, fix string) {
		checks = append(checks, Check{Status: status, Name: name, Detail: detail, Fix: fix})
	}

	// 0. Node connectivity (answers "can I connect to other nodes?" immediately).
	connCheck := evaluateNodeConnectivity(daemonStatus, peerProbes)
	add(connCheck.Status, connCheck.Name, connCheck.Detail, connCheck.Fix)
	if strataCheck != nil {
		add(strataCheck.Status, strataCheck.Name, strataCheck.Detail, strataCheck.Fix)
	}

	paths := client.Paths(client.ResolveStateDir(opts.StateDir))
	statePermHint, dataPlaneHint, dnsHint := Hints()

	// 1. State directory.
	dirOK := false
	daemonManaged := false
	if info, err := os.Stat(paths.Dir); err != nil {
		if IsDaemonManagedAccessErr(err) && daemonStatus != nil {
			daemonManaged = true
			add(StatusPass, "State directory", fmt.Sprintf("%s is managed by running fencepostd", paths.Dir), "")
		} else {
			add(StatusFail, "State directory", fmt.Sprintf("%s does not exist or is not readable", paths.Dir), "run `fencepost join <invite-link>` or `fencepost up` to initialize it")
		}
	} else if !info.IsDir() {
		add(StatusFail, "State directory", fmt.Sprintf("%s is not a directory", paths.Dir), "set --state-dir to a writable directory")
	} else if f, err := os.CreateTemp(paths.Dir, ".doctor-*"); err != nil {
		if IsDaemonManagedAccessErr(err) && daemonStatus != nil {
			daemonManaged = true
			add(StatusPass, "State directory", fmt.Sprintf("%s is managed by running fencepostd", paths.Dir), "")
		} else {
			add(StatusFail, "State directory", fmt.Sprintf("%s is not writable: %v", paths.Dir, err), statePermHint)
		}
	} else {
		name := f.Name()
		_ = f.Close()
		_ = os.Remove(name)
		dirOK = true
		add(StatusPass, "State directory", fmt.Sprintf("%s is writable", paths.Dir), "")
	}

	// 2. Local keys.
	var id *keys.Identity
	if dirOK {
		loaded, err := keys.Load(paths.KeysPath)
		if err != nil {
			if IsDaemonManagedAccessErr(err) && daemonStatus != nil && daemonStatus.Enrolled {
				daemonManaged = true
				add(StatusPass, "Machine keys", fmt.Sprintf("managed by running fencepostd (node %s)", daemonStatus.NodeID), "")
			} else if os.IsNotExist(err) {
				add(StatusFail, "Machine keys", "keys.json not found", "run `fencepost join <invite-link>` to generate keys and enroll")
			} else {
				add(StatusFail, "Machine keys", fmt.Sprintf("keys.json is unreadable: %v", err), "re-enroll with `fencepost join <invite-link>`")
			}
		} else {
			id = loaded
			add(StatusPass, "Machine keys", fmt.Sprintf("MachineKey, NodeKey, and DiscoKey present (node %s)", loaded.NodeID), "")
		}
	} else if daemonManaged && daemonStatus != nil && daemonStatus.Enrolled {
		add(StatusPass, "Machine keys", fmt.Sprintf("managed by running fencepostd (node %s)", daemonStatus.NodeID), "")
	} else {
		add(StatusWarn, "Machine keys", "skipped until the state directory is usable", "")
	}

	// 3. Enrollment config.
	cfg, cfgErr := loadConfigOrEmpty(paths.ConfigPath)
	enrolled := false
	controlURL := ""
	useDaemonAuth := false
	if cfgErr != nil {
		if (daemonManaged || IsDaemonManagedAccessErr(cfgErr)) && daemonStatus != nil && daemonStatus.Enrolled && daemonStatus.ControlURL != "" {
			enrolled = true
			useDaemonAuth = true
			controlURL = daemonStatus.ControlURL
			add(StatusPass, "Configuration", fmt.Sprintf("enrolled as %s in tenant %s at %s (via fencepostd)", daemonStatus.Hostname, daemonStatus.TenantID, daemonStatus.ControlURL), "")
		} else {
			add(StatusFail, "Configuration", fmt.Sprintf("config.yaml is unreadable: %v", cfgErr), "re-enroll with `fencepost join <invite-link>`")
		}
	} else if !cfg.Enrolled || cfg.ControlURL == "" || cfg.TenantID == "" || cfg.NodeID == "" {
		if daemonManaged && daemonStatus != nil && daemonStatus.Enrolled && daemonStatus.ControlURL != "" {
			enrolled = true
			useDaemonAuth = true
			controlURL = daemonStatus.ControlURL
			add(StatusPass, "Configuration", fmt.Sprintf("enrolled as %s in tenant %s at %s (via fencepostd)", daemonStatus.Hostname, daemonStatus.TenantID, daemonStatus.ControlURL), "")
		} else {
			add(StatusFail, "Configuration", "this device is not enrolled", "run `fencepost join <invite-link>` or `fencepost up --auth-key-file <path>`")
		}
	} else {
		enrolled = true
		controlURL = cfg.ControlURL
		add(StatusPass, "Configuration", fmt.Sprintf("enrolled as %s in tenant %s at %s", cfg.Hostname, cfg.TenantID, cfg.ControlURL), "")
	}

	// 4. Control-plane reachability and node authentication.
	healthOK := false
	if enrolled {
		hCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		err := checkHealth(hCtx, opts.HealthClient, controlURL)
		cancel()
		if err != nil {
			add(StatusFail, "Control plane", fmt.Sprintf("cannot reach %s/healthz: %v", controlURL, formatAPIError(err)), "check internet connectivity, DNS, proxy/firewall, and the configured control URL")
		} else {
			healthOK = true
			add(StatusPass, "Control plane", fmt.Sprintf("%s/healthz responded OK", controlURL), "")
		}
	} else {
		add(StatusWarn, "Control plane", "skipped until this device is enrolled", "")
	}

	if enrolled && healthOK && id != nil {
		mCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		cl := client.New(cfg.ControlURL, id)
		nm, etag, err := cl.GetMap(mCtx, cfg.TenantID, cfg.NodeID, cfg.LastETag)
		cancel()
		if err != nil {
			var apiErr *api.Error
			if errors.As(err, &apiErr) && (apiErr.Revoked || apiErr.Status == http.StatusUnauthorized || apiErr.Code == "node_not_found") {
				add(StatusFail, "Node authentication", "the control plane rejected this node's key (revoked or unknown device)", "run `fencepost join <invite-link>` again or ask your tenant admin to re-enroll this device")
			} else {
				add(StatusFail, "Node authentication", fmt.Sprintf("signed netmap request failed: %s", formatAPIError(err)), "check network connectivity, system clock accuracy, and the control URL")
			}
		} else if nm == nil {
			add(StatusPass, "Node authentication", fmt.Sprintf("MachineKey signature accepted; cached netmap still current (etag %s)", etag), "")
		} else {
			add(StatusPass, "Node authentication", fmt.Sprintf("MachineKey signature accepted; %d peer(s) visible", len(nm.Peers)), "")
		}
	} else if enrolled && (useDaemonAuth || daemonManaged) && daemonStatus != nil {
		if daemonStatus.Revoked || daemonStatus.KeyRejected {
			add(StatusFail, "Node authentication", "the control plane rejected this node's key (revoked or unknown device)", "run `fencepost join <invite-link>` again or ask your tenant admin to re-enroll this device")
		} else if daemonStatus.Connected {
			add(StatusPass, "Node authentication", fmt.Sprintf("authenticated via fencepostd; %d peer(s) visible", daemonStatus.Peers), "")
		} else {
			add(StatusWarn, "Node authentication", "fencepostd is not currently connected to verify authentication", "check connectivity to the control plane and run `fencepost up`")
		}
	}

	// 5. Offline cache freshness.
	if cached, err := client.LoadCache(paths.CachePath); err != nil {
		if (daemonManaged || IsDaemonManagedAccessErr(err)) && daemonStatus != nil && daemonStatus.Enrolled {
			if daemonStatus.CacheExpired {
				add(StatusWarn, "Offline netmap cache", fmt.Sprintf("%d peer(s) cached via fencepostd (expired)", daemonStatus.Peers), "connect to the internet and run `fencepost sync` to refresh the netmap")
			} else {
				add(StatusPass, "Offline netmap cache", fmt.Sprintf("%d peer(s) cached via fencepostd", daemonStatus.Peers), "")
			}
		} else if os.IsNotExist(err) {
			if daemonManaged && daemonStatus != nil && daemonStatus.Enrolled {
				add(StatusPass, "Offline netmap cache", fmt.Sprintf("%d peer(s) cached via fencepostd", daemonStatus.Peers), "")
			} else {
				add(StatusWarn, "Offline netmap cache", "no cached netmap yet", "run `fencepost sync` while connected to the control plane")
			}
		} else {
			add(StatusWarn, "Offline netmap cache", fmt.Sprintf("cache file is unreadable: %v", err), "run `fencepost sync` to rewrite it")
		}
	} else {
		maxH := cfg.MaxOfflineCacheHours
		if maxH <= 0 {
			maxH = cached.MaxOfflineCacheHours
		}
		if maxH <= 0 {
			maxH = 24
		}
		age := time.Since(cfg.LastSync)
		if cfg.LastSync.IsZero() {
			if info, statErr := os.Stat(paths.CachePath); statErr == nil {
				age = time.Since(info.ModTime())
			}
		}
		if age > time.Duration(maxH)*time.Hour {
			add(StatusWarn, "Offline netmap cache", fmt.Sprintf("%d peer(s) cached %s (older than the %dh offline window)", len(cached.Peers), FormatAge(age), maxH), "connect to the internet and run `fencepost sync` to refresh the netmap")
		} else {
			add(StatusPass, "Offline netmap cache", fmt.Sprintf("%d peer(s) cached %s (offline valid for %dh)", len(cached.Peers), FormatAge(age), maxH), "")
		}
	}

	// 6. Daemon, data plane, and MeshDNS.
	if daemonStatus == nil {
		add(StatusWarn, "Daemon", "fencepostd is not running (local state only)", "start fencepostd (or the packaged fencepost service) to connect the VPN and serve MeshDNS")
		add(StatusWarn, "Data plane", "inactive because fencepostd is not running", dataPlaneHint)
		add(StatusWarn, "MeshDNS", "inactive because fencepostd is not running", "start fencepostd with --dns-listen 100.120.0.53:53")
	} else {
		switch {
		case daemonStatus.Revoked || daemonStatus.KeyRejected:
			detail := "node is revoked or its key was rejected"
			if daemonStatus.LastError != "" {
				detail += ": " + daemonStatus.LastError
			}
			add(StatusFail, "Daemon", detail, "run `fencepost join <invite-link>` to re-enroll this device")
		case daemonStatus.Connected:
			hb := "not yet"
			if daemonStatus.LastHeartbeat != nil {
				hb = FormatAge(time.Since(*daemonStatus.LastHeartbeat))
			}
			add(StatusPass, "Daemon", fmt.Sprintf("fencepostd running and connected (last heartbeat %s)", hb), "")
		default:
			detail := "fencepostd running but disconnected"
			if daemonStatus.LastError != "" {
				detail += ": " + daemonStatus.LastError
			}
			add(StatusWarn, "Daemon", detail, "check connectivity to the control plane and run `fencepost up`")
		}

		if daemonStatus.OSConfigError != "" {
			add(StatusFail, "Routes", daemonStatus.OSConfigError, dataPlaneHint)
		}
		if daemonStatus.DataPlaneActive {
			detail := fmt.Sprintf("TUN %s up, %d WireGuard peer(s)", daemonStatus.TUNInterface, daemonStatus.DataPlanePeers)
			if len(daemonStatus.Routes) > 0 {
				detail += ", routes " + strings.Join(daemonStatus.Routes, ",")
			}
			if len(daemonStatus.ExcludedUplinks) > 0 {
				detail += "; overlap-safe split routes for " + strings.Join(daemonStatus.ExcludedUplinks, ",")
			}
			add(StatusPass, "Data plane", detail, "")
		} else if daemonStatus.DataPlaneLastError != "" {
			add(StatusFail, "Data plane", "unavailable: "+daemonStatus.DataPlaneLastError, dataPlaneHint)
		} else {
			add(StatusWarn, "Data plane", "disabled or not started: "+daemonStatus.DataPlane, "ensure fencepostd is enrolled and starts with --tun fp0 (not --tun off)")
		}
		if daemonStatus.DNSConfigError != "" {
			add(StatusFail, "Split DNS", daemonStatus.DNSConfigError, dnsHint)
		} else if len(daemonStatus.DNSDomains) > 0 {
			add(StatusPass, "Split DNS", fmt.Sprintf("%s via %s", strings.Join(daemonStatus.DNSDomains, ", "), daemonStatus.MeshDNSIP), "")
		}
		if daemonStatus.DNSRunning {
			add(StatusPass, "MeshDNS", fmt.Sprintf("listening on %s", daemonStatus.DNSListenAddr), "")
		} else if daemonStatus.DNSLastError != "" {
			add(StatusWarn, "MeshDNS", "disabled: "+daemonStatus.DNSLastError, "ensure fencepostd can bind the MeshDNS address/port or adjust --dns-listen")
		} else {
			add(StatusWarn, "MeshDNS", "disabled", "start fencepostd with --dns-listen 100.120.0.53:53")
		}
	}

	report.Checks = checks
	for _, c := range checks {
		switch c.Status {
		case StatusPass:
			report.Passes++
		case StatusWarn:
			report.Warns++
		case StatusFail:
			report.Fails++
		}
	}
	report.TotalPeers = len(peerProbes)
	for _, p := range peerProbes {
		if p.Reachable {
			report.ReachablePeers++
		}
	}
	return report
}

func probesFromStatus(st *api.DaemonStatus) []PeerProbe {
	if st == nil || len(st.PeerList) == 0 {
		return nil
	}
	out := make([]PeerProbe, len(st.PeerList))
	for i, p := range st.PeerList {
		path := strings.TrimSpace(p.Path)
		if path == "" {
			path = "none"
		}
		reachable := IsLivePath(path)
		detail := "no active path yet"
		if reachable {
			detail = fmt.Sprintf("path=%s", path)
			if p.RTTMs > 0 {
				detail += fmt.Sprintf(" (%dms)", p.RTTMs)
			}
			if p.PathEndpoint != "" {
				detail += " via " + p.PathEndpoint
			}
		}
		out[i] = PeerProbe{
			PeerID:    p.ID,
			Hostname:  p.Hostname,
			IPv4:      p.IPv4,
			Path:      path,
			Endpoint:  p.PathEndpoint,
			RTTMs:     p.RTTMs,
			Reachable: reachable,
			Detail:    detail,
		}
	}
	return out
}

func probeAllPeers(ctx context.Context, sock string, st *api.DaemonStatus, timeout time.Duration) ([]PeerProbe, *api.DaemonStatus) {
	if st == nil || len(st.PeerList) == 0 {
		return nil, st
	}
	if timeout <= 0 {
		timeout = defaultPingTimeout
	}
	probes := make([]PeerProbe, len(st.PeerList))
	sem := make(chan struct{}, maxConcurrentPings)
	var wg sync.WaitGroup
	var latestMu sync.Mutex
	latestStatus := st

	for i, peer := range st.PeerList {
		i, peer := i, peer
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				probes[i] = PeerProbe{
					PeerID:   peer.ID,
					Hostname: peer.Hostname,
					IPv4:     peer.IPv4,
					Path:     nonEmpty(peer.Path, "none"),
					Endpoint: peer.PathEndpoint,
					Error:    ctx.Err().Error(),
					Detail:   ctx.Err().Error(),
				}
				return
			}

			pingCtx, cancel := context.WithTimeout(ctx, timeout)
			resp, err := ipc.Call(pingCtx, "unix", sock, api.IPCRequest{
				Command: api.IPCCommandPing,
				Target:  peer.ID,
			})
			cancel()

			pr := PeerProbe{
				PeerID:   peer.ID,
				Hostname: peer.Hostname,
				IPv4:     peer.IPv4,
				Path:     nonEmpty(peer.Path, "none"),
				Endpoint: peer.PathEndpoint,
				RTTMs:    peer.RTTMs,
			}
			if err != nil {
				pr.Error = err.Error()
				pr.Detail = err.Error()
				probes[i] = pr
				return
			}
			if resp == nil {
				pr.Error = "empty IPC response"
				pr.Detail = pr.Error
				probes[i] = pr
				return
			}
			if resp.Status != nil {
				latestMu.Lock()
				latestStatus = resp.Status
				latestMu.Unlock()
			}
			if !resp.OK {
				msg := strings.TrimSpace(resp.Error)
				if msg == "" {
					msg = "ping failed"
				}
				pr.Error = msg
				pr.Detail = msg
				probes[i] = pr
				return
			}
			msg := strings.TrimSpace(resp.Message)
			if strings.HasPrefix(strings.ToLower(msg), "punch initiated") {
				pr.Initiated = true
				pr.Path = "punching"
				pr.Detail = msg
				probes[i] = pr
				return
			}
			pr.Reachable = true
			pr.Detail = msg
			if resp.Status != nil {
				for _, sp := range resp.Status.PeerList {
					if sp.ID == peer.ID {
						if sp.Path != "" {
							pr.Path = sp.Path
						}
						if sp.PathEndpoint != "" {
							pr.Endpoint = sp.PathEndpoint
						}
						if sp.RTTMs > 0 {
							pr.RTTMs = sp.RTTMs
						}
						break
					}
				}
			}
			if !IsLivePath(pr.Path) {
				pr.Path = "wan"
			}
			probes[i] = pr
		}()
	}
	wg.Wait()
	return probes, latestStatus
}

func activeStrataCluster(st *api.DaemonStatus) (name, ip, connectorID string) {
	if st == nil || len(st.StrataClusters) == 0 {
		return "", "", ""
	}
	if active := strings.TrimSpace(st.ActiveCluster); active != "" {
		for _, c := range st.StrataClusters {
			if c.Name == active && strings.TrimSpace(c.IPv4) != "" {
				return c.Name, strings.TrimSpace(c.IPv4), strings.TrimSpace(c.ConnectorID)
			}
		}
	}
	for _, c := range st.StrataClusters {
		if strings.TrimSpace(c.IPv4) != "" {
			return c.Name, strings.TrimSpace(c.IPv4), strings.TrimSpace(c.ConnectorID)
		}
	}
	return "", "", ""
}

func checkStrataGateway(
	ctx context.Context,
	st *api.DaemonStatus,
	probes []PeerProbe,
	lookupFn func(context.Context, string) ([]string, error),
	dialFn func(context.Context, string, string) (net.Conn, error),
) (*Check, []PeerProbe) {
	_, clusterIP, connectorID := activeStrataCluster(st)
	if clusterIP == "" {
		return nil, probes
	}
	if lookupFn == nil {
		lookupFn = net.DefaultResolver.LookupHost
	}
	if dialFn == nil {
		d := &net.Dialer{Timeout: 3 * time.Second}
		dialFn = d.DialContext
	}

	const testHost = "fencepost.strata.local"
	dnsCtx, dnsCancel := context.WithTimeout(ctx, 2*time.Second)
	addrs, err := lookupFn(dnsCtx, testHost)
	dnsCancel()
	if err != nil {
		return &Check{
			Status: StatusFail,
			Name:   "Strata gateway",
			Detail: fmt.Sprintf("DNS lookup for %s failed: %v (expected %s)", testHost, err, clusterIP),
			Fix:    "verify Windows NRPT split-DNS points .strata.local to MeshDNS 100.120.0.53 and run `ipconfig /flushdns`",
		}, probes
	}
	matched := false
	for _, a := range addrs {
		if strings.TrimSpace(a) == clusterIP {
			matched = true
			break
		}
	}
	if !matched {
		return &Check{
			Status: StatusFail,
			Name:   "Strata gateway",
			Detail: fmt.Sprintf("DNS for %s returned %s, expected %s", testHost, strings.Join(addrs, ", "), clusterIP),
			Fix:    "verify Windows NRPT split-DNS points .strata.local to MeshDNS 100.120.0.53 and run `ipconfig /flushdns`",
		}, probes
	}

	addr := net.JoinHostPort(clusterIP, "80")
	dialCtx, dialCancel := context.WithTimeout(ctx, 3*time.Second)
	start := time.Now()
	conn, dialErr := dialFn(dialCtx, "tcp", addr)
	rttMs := int(time.Since(start).Round(time.Millisecond) / time.Millisecond)
	dialCancel()
	if dialErr != nil {
		discoOK := false
		for i := range probes {
			if (connectorID != "" && probes[i].PeerID == connectorID) || probes[i].IPv4 == clusterIP {
				if probes[i].Reachable {
					discoOK = true
					probes[i].Reachable = false
					probes[i].Error = "Disco OK, but VPN tunnel TCP :80 failed: " + dialErr.Error()
					probes[i].Detail = probes[i].Error
				}
				break
			}
		}
		detail := fmt.Sprintf("*.strata.local resolves to %s, but VPN tunnel %s failed: %v", clusterIP, addr, dialErr)
		if discoOK {
			detail = fmt.Sprintf("*.strata.local resolves to %s and Disco UDP succeeded, but VPN tunnel TCP %s failed: %v", clusterIP, addr, dialErr)
		}
		return &Check{
			Status: StatusFail,
			Name:   "Strata gateway",
			Detail: detail,
			Fix:    "WireGuard tunnel or PQ session may be out of sync — click Disconnect then Connect (or restart FencepostService)",
		}, probes
	}
	if conn != nil {
		_ = conn.Close()
	}
	return &Check{
		Status: StatusPass,
		Name:   "Strata gateway",
		Detail: fmt.Sprintf("*.strata.local resolves to %s and VPN tunnel %s is reachable (%dms)", clusterIP, addr, rttMs),
	}, probes
}

func evaluateNodeConnectivity(st *api.DaemonStatus, probes []PeerProbe) Check {
	if st == nil {
		return Check{
			Status: StatusWarn,
			Name:   "Node connectivity",
			Detail: "cannot test peer reachability while fencepostd is not running",
			Fix:    "start FencepostService (or fencepostd) to connect and test other nodes",
		}
	}
	if !st.Enrolled {
		return Check{
			Status: StatusWarn,
			Name:   "Node connectivity",
			Detail: "skipped until this device is enrolled",
			Fix:    "run `fencepost join <invite-link>` or enroll this device",
		}
	}
	if !st.Connected {
		return Check{
			Status: StatusFail,
			Name:   "Node connectivity",
			Detail: "disconnected from mesh — cannot reach other nodes",
			Fix:    "click Connect in the tray menu or run `fencepost up`",
		}
	}
	if len(probes) == 0 {
		return Check{
			Status: StatusWarn,
			Name:   "Node connectivity",
			Detail: "no other nodes enrolled in this network yet",
			Fix:    "enroll another device in the same tenant network to test connectivity",
		}
	}
	reachable, direct, relay, punching := 0, 0, 0, 0
	for _, p := range probes {
		if p.Reachable {
			reachable++
			if strings.EqualFold(p.Path, "relay") {
				relay++
			} else {
				direct++
			}
		} else if p.Initiated || strings.EqualFold(p.Path, "punching") {
			punching++
		}
	}
	total := len(probes)
	switch {
	case reachable == total:
		return Check{
			Status: StatusPass,
			Name:   "Node connectivity",
			Detail: fmt.Sprintf("all %d peer(s) reachable (%d direct, %d relay)", total, direct, relay),
		}
	case reachable > 0:
		unreachable := total - reachable
		return Check{
			Status: StatusWarn,
			Name:   "Node connectivity",
			Detail: fmt.Sprintf("%d of %d peer(s) reachable (%d unreachable)", reachable, total, unreachable),
			Fix:    "verify unreachable nodes are online, check UDP port 41820 / firewall rules, or retry ping",
		}
	case punching > 0:
		return Check{
			Status: StatusWarn,
			Name:   "Node connectivity",
			Detail: fmt.Sprintf("0 of %d peer(s) reachable yet (%d NAT punch in progress)", total, punching),
			Fix:    "wait a few seconds and re-run Doctor; if still unreachable, check firewalls and UDP 41820",
		}
	default:
		return Check{
			Status: StatusFail,
			Name:   "Node connectivity",
			Detail: fmt.Sprintf("0 of %d peer(s) reachable — cannot connect to other nodes", total),
			Fix:    "confirm peer nodes are online, allow inbound UDP 41820 in firewall, and verify relay connectivity",
		}
	}
}

// FormatReportText renders a diagnostic report as readable plain text for
// clipboard copy or terminal display.
func FormatReportText(r *Report) string {
	if r == nil {
		return "No doctor report available."
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Fencepost Doctor Report (%s)\n", r.RanAt.Format("2006-01-02 15:04:05"))
	fmt.Fprintf(&b, "Summary: %d passed, %d warnings, %d failed\n", r.Passes, r.Warns, r.Fails)
	if r.TotalPeers > 0 {
		fmt.Fprintf(&b, "Nodes reachable: %d/%d\n", r.ReachablePeers, r.TotalPeers)
	}
	b.WriteString("\nChecks:\n")
	for _, c := range r.Checks {
		fmt.Fprintf(&b, "[%s] %-22s %s\n", c.Status, c.Name, c.Detail)
		if c.Status != StatusPass && c.Fix != "" {
			fmt.Fprintf(&b, "       fix: %s\n", c.Fix)
		}
	}
	if len(r.PeerProbes) > 0 {
		b.WriteString("\nNode Reachability Probes:\n")
		for _, p := range r.PeerProbes {
			state := "UNREACHABLE"
			if p.Reachable {
				state = "REACHABLE"
			} else if p.Initiated {
				state = "PUNCHING"
			}
			line := fmt.Sprintf("  - %-20s %-15s %-11s", p.Hostname, p.IPv4, state)
			if p.RTTMs > 0 {
				line += fmt.Sprintf(" rtt=%dms", p.RTTMs)
			}
			if p.Path != "" {
				line += " path=" + p.Path
			}
			if p.Detail != "" {
				line += " — " + p.Detail
			}
			b.WriteString(line + "\n")
		}
	}
	return b.String()
}

func loadConfigOrEmpty(path string) (*client.Config, error) {
	cfg, err := client.LoadConfig(path)
	if err != nil {
		if os.IsNotExist(err) {
			return &client.Config{}, nil
		}
		return nil, err
	}
	return cfg, nil
}

func checkHealth(ctx context.Context, hc *http.Client, base string) error {
	url := strings.TrimRight(base, "/") + "/healthz"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	if hc == nil {
		hc = &http.Client{Timeout: 10 * time.Second}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

func formatAPIError(err error) string {
	var apiErr *api.Error
	if errors.As(err, &apiErr) && apiErr.Message != "" {
		return apiErr.Message
	}
	return err.Error()
}

func nonEmpty(v, fallback string) string {
	if strings.TrimSpace(v) != "" {
		return v
	}
	return fallback
}
