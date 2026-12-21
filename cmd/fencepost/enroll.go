package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/radryc/fencepost/pkg/api"
	"github.com/radryc/fencepost/pkg/client"
	"github.com/radryc/fencepost/pkg/keys"
	"github.com/radryc/fencepost/pkg/version"
)

const dataPlaneStatus = "inactive (fencepostd is not running; start fencepostd with a TUN device to connect)"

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

func normalizeDirectControlURL(input string) (string, error) {
	input = strings.TrimSpace(input)
	if input == "" {
		return "", errors.New("control URL is empty")
	}
	if !strings.Contains(input, "://") {
		input = "https://" + input
	}
	u, err := url.Parse(input)
	if err != nil {
		return "", fmt.Errorf("invalid control URL: %w", err)
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return "", errors.New("control URL must use https:// (or http:// for local development)")
	}
	if u.Host == "" {
		return "", errors.New("control URL is missing a host")
	}
	u.RawQuery = ""
	u.Fragment = ""
	return strings.TrimRight(u.String(), "/"), nil
}

func detectOSName() string {
	if runtime.GOOS == "windows" {
		return api.OSWindows
	}
	if raw, err := os.ReadFile("/etc/os-release"); err == nil {
		s := strings.ToLower(string(raw))
		if strings.Contains(s, "id=ubuntu") || strings.Contains(s, "id_like=ubuntu") || strings.Contains(s, "id_like=debian") {
			return api.OSUbuntu
		}
		if strings.Contains(s, "id=fedora") || strings.Contains(s, `id_like="fedora"`) || strings.Contains(s, "id_like=fedora") {
			return api.OSFedora
		}
	}
	return api.OSLinux
}

func defaultHostname(cfg *client.Config) string {
	if cfg.Hostname != "" {
		return cfg.Hostname
	}
	if h, err := os.Hostname(); err == nil && strings.TrimSpace(h) != "" {
		return h
	}
	return "fencepost"
}

func resolveAuthKey(flagVal, fileVal, envVal string) (string, error) {
	if fileVal != "" {
		raw, err := os.ReadFile(fileVal)
		if err != nil {
			return "", fmt.Errorf("read auth key file: %w", err)
		}
		key := strings.TrimSpace(string(raw))
		if key == "" {
			return "", fmt.Errorf("auth key file %s is empty", fileVal)
		}
		return key, nil
	}
	if envVal != "" {
		return strings.TrimSpace(envVal), nil
	}
	return strings.TrimSpace(flagVal), nil
}

func parseTagList(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if t := strings.TrimSpace(part); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func applyRegisterResponse(cfg *client.Config, resp *api.RegisterResponse) {
	cfg.Enrolled = true
	cfg.TenantID = resp.TenantID
	cfg.NetworkID = resp.NetworkID
	cfg.NodeID = resp.NodeID
	cfg.Hostname = resp.Hostname
	cfg.IPv4 = resp.IPv4
	cfg.Domain = resp.Domain
	cfg.HeartbeatIntervalSeconds = resp.HeartbeatIntervalSeconds
	cfg.MaxOfflineCacheHours = resp.MaxOfflineCacheHours
}

// pullNetmap fetches the netmap conditionally and persists the cache plus
// sync metadata. A nil netmap with nil error means HTTP 304 (cache valid).
func pullNetmap(ctx context.Context, cfg *client.Config, cl *client.Client, paths client.StatePaths, conditional bool) (*api.Netmap, error) {
	etag := ""
	if conditional {
		etag = cfg.LastETag
	}
	nm, newETag, err := cl.GetMap(ctx, cfg.TenantID, cfg.NodeID, etag)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	if nm == nil {
		if newETag != "" {
			cfg.LastETag = newETag
		}
		cfg.LastSync = now
		if err := client.SaveConfig(paths.ConfigPath, cfg); err != nil {
			return nil, err
		}
		return nil, nil
	}
	if err := client.SaveCache(paths.CachePath, nm); err != nil {
		return nil, err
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
	if err := client.SaveConfig(paths.ConfigPath, cfg); err != nil {
		return nil, err
	}
	return nm, nil
}

func printSummary(verb string, cfg *client.Config, peers int, netmapSynced bool) {
	fmt.Printf("%s %s in tenant %s\n", verb, cfg.Hostname, cfg.TenantID)
	fmt.Printf("  Control:    %s\n", cfg.ControlURL)
	fmt.Printf("  IPv4:       %s\n", cfg.IPv4)
	fmt.Printf("  Node ID:    %s\n", cfg.NodeID)
	if netmapSynced {
		fmt.Printf("  Netmap:     %d peer(s) cached (etag %s)\n", peers, cfg.LastETag)
	} else {
		fmt.Printf("  Netmap:     not cached yet — run `fencepost sync`\n")
	}
	fmt.Printf("  Data plane: %s\n", dataPlaneStatus)
}

func cmdJoin(args []string) error {
	fs := newFlagSet("join")
	stateDir := fs.String("state-dir", "", "state directory")
	hostname := fs.String("hostname", "", "override MeshDNS hostname")
	allowRelayPeer := fs.Bool("allow-relay-peer", false, "advertise this node as an optional authenticated relay peer")
	relayPeer := fs.String("relay-peer", "", "optional relay peer node ID/name/IP to use for fallback")
	relayURL := fs.String("relay-url", "", "optional ws(s):// authenticated relay fallback endpoint")
	advertiseRoutes := fs.String("advertise-routes", "", "comma-separated CIDR subnet routes advertised by this node")
	advertiseExit := fs.Bool("advertise-exit-node", false, "advertise this node as an opt-in exit node for default-route traffic")
	ipcSocket := fs.String("ipc-socket", "", "fencepostd IPC socket path")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: fencepost join <fencepost://invite-link> [--hostname <name>] [--state-dir <dir>]")
	}
	ref, err := client.ParseInvite(pos[0])
	if err != nil {
		return err
	}
	// Prefer daemon-side enrollment when fencepostd is running: the service
	// owns the privileged state directory (and on Windows the LocalSystem
	// state), so unprivileged users can join with one command.
	if !*allowRelayPeer && strings.TrimSpace(*relayPeer) == "" && strings.TrimSpace(*relayURL) == "" &&
		strings.TrimSpace(*advertiseRoutes) == "" && !*advertiseExit {
		if resp, ok := daemonCall(ipcSocketFor(*ipcSocket), api.IPCRequest{
			Command: api.IPCCommandEnroll, Invite: pos[0], Hostname: strings.TrimSpace(*hostname),
		}, 60*time.Second); ok && resp != nil {
			if !resp.OK {
				return errors.New(resp.Error)
			}
			if resp.Status != nil {
				printDaemonStatus(resp.Status, false)
				return nil
			}
			fmt.Println(resp.Message)
			return nil
		}
	}
	paths := client.Paths(client.ResolveStateDir(*stateDir))
	cfg, err := loadConfigOrEmpty(paths.ConfigPath)
	if err != nil {
		return err
	}
	controlURL := ref.ControlURL
	if controlURL == "" {
		controlURL = strings.TrimRight(cfg.ControlURL, "/")
	}
	if controlURL == "" {
		return errors.New("this is a raw invite token, but no control server is configured yet; paste the full fencepost:// invite link")
	}

	id, err := keys.LoadOrCreate(paths.KeysPath)
	if err != nil {
		return fmt.Errorf("load or create local keys: %w", err)
	}
	host := strings.TrimSpace(*hostname)
	if host == "" {
		host = defaultHostname(cfg)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	req := &api.RegisterRequest{
		TenantID:        ref.TenantID,
		NodeID:          id.NodeID,
		Hostname:        host,
		MachineKey:      id.MachinePublic,
		NodeKey:         id.NodePublic,
		DiscoKey:        id.DiscoPublic,
		OS:              detectOSName(),
		ClientVersion:   version.Version,
		InviteToken:     ref.Token,
		RelayPeer:       *allowRelayPeer,
		AdvertiseRoutes: parseTagList(*advertiseRoutes),
		ExitNode:        *advertiseExit,
	}
	cl := client.New(controlURL, id)
	resp, err := cl.Register(ctx, req)
	if err != nil {
		return err
	}
	applyRegisterResponse(cfg, resp)
	cfg.ControlURL = strings.TrimRight(controlURL, "/")
	cfg.AllowRelayPeer = *allowRelayPeer
	cfg.AdvertiseRoutes = parseTagList(*advertiseRoutes)
	cfg.ExitNodeAdvertised = *advertiseExit
	if v := strings.TrimSpace(*relayPeer); v != "" {
		cfg.RelayPeer = v
	}
	if v := strings.TrimSpace(*relayURL); v != "" {
		cfg.RelayURL = v
	}
	// Joining is an explicit enrollment; always fetch a fresh netmap.
	cfg.LastETag = ""
	cfg.LastSync = time.Time{}
	if err := client.SaveConfig(paths.ConfigPath, cfg); err != nil {
		return err
	}
	nm, mapErr := pullNetmap(ctx, cfg, cl, paths, false)
	if mapErr != nil {
		fmt.Fprintf(os.Stderr, "warning: enrolled, but netmap pull failed: %s\n", formatError(mapErr))
	}
	printSummary("Enrolled", cfg, peerCount(nm), mapErr == nil)
	if resp, ok := daemonCall(*ipcSocket, api.IPCRequest{Command: api.IPCCommandUp}, 10*time.Second); ok && resp != nil && resp.OK {
		fmt.Println("  Daemon:     refreshed via fencepostd")
	}
	return nil
}

func peerCount(nm *api.Netmap) int {
	if nm == nil {
		return 0
	}
	return len(nm.Peers)
}

func cmdUp(args []string) error {
	fs := newFlagSet("up")
	stateDir := fs.String("state-dir", "", "state directory")
	controlURLFlag := fs.String("control-url", "", "control plane API base URL")
	hostnameFlag := fs.String("hostname", "", "override MeshDNS hostname")
	tagsFlag := fs.String("advertise-tags", "", "comma-separated ACL tags to request")
	authKeyFlag := fs.String("auth-key", "", "non-interactive enrollment key")
	authKeyFile := fs.String("auth-key-file", "", "file containing an enrollment key")
	allowRelayPeer := fs.Bool("allow-relay-peer", false, "advertise this node as an optional authenticated relay peer")
	relayPeerFlag := fs.String("relay-peer", "", "optional relay peer node ID/name/IP to use for fallback")
	relayURLFlag := fs.String("relay-url", "", "optional ws(s):// authenticated relay fallback endpoint")
	advertiseRoutesFlag := fs.String("advertise-routes", "", "comma-separated CIDR subnet routes advertised by this node")
	advertiseExitFlag := fs.Bool("advertise-exit-node", false, "advertise this node as an opt-in exit node for default-route traffic")
	ipcSocket := fs.String("ipc-socket", "", "fencepostd IPC socket path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected argument %q; see `fencepost up --help`-style usage in `fencepost help`", fs.Arg(0))
	}
	sock := ipcSocketFor(*ipcSocket)
	noRegFlags := !flagWasSet(fs, "control-url") &&
		!flagWasSet(fs, "auth-key") &&
		!flagWasSet(fs, "auth-key-file") &&
		strings.TrimSpace(*hostnameFlag) == "" &&
		strings.TrimSpace(*tagsFlag) == "" &&
		!flagWasSet(fs, "allow-relay-peer") &&
		!flagWasSet(fs, "relay-peer") &&
		!flagWasSet(fs, "relay-url") &&
		!flagWasSet(fs, "advertise-routes") &&
		!flagWasSet(fs, "advertise-exit-node")
	// Prefer daemon-side lifecycle before touching local state: on Windows (and
	// root-owned Linux services) the privileged state directory may be
	// unreadable to an unprivileged CLI user.
	if noRegFlags {
		if st := tryDaemonStatus(sock); st != nil && st.Enrolled {
			if resp, ok := daemonCall(sock, api.IPCRequest{Command: api.IPCCommandUp}, 20*time.Second); ok && resp != nil {
				if !resp.OK {
					return errors.New(resp.Error)
				}
				if resp.Status != nil {
					printDaemonStatus(resp.Status, false)
					return nil
				}
				fmt.Println(resp.Message)
				return nil
			}
		}
	}
	paths := client.Paths(client.ResolveStateDir(*stateDir))
	cfg, err := loadConfigOrEmpty(paths.ConfigPath)
	if err != nil {
		return err
	}

	// When already enrolled and no registration-affecting flags are supplied,
	// prefer the daemon lifecycle (reconnects a suspended fencepostd and
	// refreshes endpoints/heartbeat immediately).
	if cfg.Enrolled && noRegFlags {
		if resp, ok := daemonCall(sock, api.IPCRequest{Command: api.IPCCommandUp}, 20*time.Second); ok && resp != nil {
			if !resp.OK {
				return errors.New(resp.Error)
			}
			if resp.Status != nil {
				printDaemonStatus(resp.Status, false)
				return nil
			}
			fmt.Println(resp.Message)
			return nil
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	controlURL := strings.TrimSpace(*controlURLFlag)
	if controlURL != "" {
		controlURL, err = normalizeDirectControlURL(controlURL)
		if err != nil {
			return err
		}
	}
	if controlURL == "" && cfg.ControlURL != "" {
		controlURL = strings.TrimRight(cfg.ControlURL, "/")
	}
	if controlURL == "" {
		fmt.Fprint(os.Stdout, "Fencepost server domain (or control API URL): ")
		line, readErr := bufio.NewReader(os.Stdin).ReadString('\n')
		line = strings.TrimSpace(line)
		if line == "" {
			if readErr != nil && !errors.Is(readErr, io.EOF) {
				return readErr
			}
			return errors.New("no server domain provided; pass --control-url or run `fencepost join <invite-link>`")
		}
		wk, apiBase, err := client.Discover(ctx, line, nil)
		if err != nil {
			return fmt.Errorf("could not discover server %q: %w", line, err)
		}
		controlURL = apiBase
		fmt.Printf("Discovered control API: %s\n", apiBase)
		if wk.ConsoleURL != "" {
			fmt.Printf("  Console: %s\n", wk.ConsoleURL)
		}
		if wk.Domain != "" && cfg.Domain == "" {
			cfg.Domain = wk.Domain
		}
		if wk.MeshDNSIP != "" && cfg.MeshDNSIP == "" {
			cfg.MeshDNSIP = wk.MeshDNSIP
		}
		if wk.HeartbeatIntervalSeconds > 0 && cfg.HeartbeatIntervalSeconds == 0 {
			cfg.HeartbeatIntervalSeconds = wk.HeartbeatIntervalSeconds
		}
	}

	if cfg.Enrolled && cfg.ControlURL != "" && strings.TrimRight(cfg.ControlURL, "/") != controlURL {
		fmt.Fprintf(os.Stderr, "note: switching control server from %s to %s; local enrollment state was reset\n", cfg.ControlURL, controlURL)
		cfg.Enrolled = false
		cfg.TenantID = ""
		cfg.NetworkID = ""
		cfg.NodeID = ""
		cfg.IPv4 = ""
		cfg.MeshDNSIP = ""
		cfg.LastETag = ""
		cfg.LastSync = time.Time{}
	}
	wasEnrolled := cfg.Enrolled

	var id *keys.Identity
	if wasEnrolled {
		id, err = keys.Load(paths.KeysPath)
		if err != nil {
			if os.IsNotExist(err) {
				return errors.New("local machine keys are missing; re-enroll with `fencepost join <invite-link>`")
			}
			return fmt.Errorf("load local keys: %w", err)
		}
	} else {
		id, err = keys.LoadOrCreate(paths.KeysPath)
		if err != nil {
			return fmt.Errorf("load or create local keys: %w", err)
		}
	}

	authKey, err := resolveAuthKey(*authKeyFlag, *authKeyFile, os.Getenv("FENCEPOST_AUTH_KEY"))
	if err != nil {
		return err
	}
	if !wasEnrolled && authKey == "" {
		return errors.New("not enrolled yet: run `fencepost join <invite-link>` or pass --auth-key-file (or set FENCEPOST_AUTH_KEY)")
	}

	host := strings.TrimSpace(*hostnameFlag)
	if host == "" {
		host = defaultHostname(cfg)
	}
	req := &api.RegisterRequest{
		TenantID:      cfg.TenantID,
		NodeID:        id.NodeID,
		Hostname:      host,
		MachineKey:    id.MachinePublic,
		NodeKey:       id.NodePublic,
		DiscoKey:      id.DiscoPublic,
		OS:            detectOSName(),
		ClientVersion: version.Version,
		Tags:          parseTagList(*tagsFlag),
	}
	if !wasEnrolled && authKey != "" {
		req.AuthKey = authKey
	}
	allowRelay := *allowRelayPeer || cfg.AllowRelayPeer
	req.RelayPeer = allowRelay
	advertiseRoutes := cfg.AdvertiseRoutes
	if flagWasSet(fs, "advertise-routes") {
		advertiseRoutes = parseTagList(*advertiseRoutesFlag)
	}
	req.AdvertiseRoutes = advertiseRoutes
	advertiseExit := *advertiseExitFlag || cfg.ExitNodeAdvertised
	req.ExitNode = advertiseExit

	cl := client.New(controlURL, id)
	resp, err := cl.Register(ctx, req)
	if err != nil {
		return err
	}
	applyRegisterResponse(cfg, resp)
	cfg.ControlURL = controlURL
	cfg.AllowRelayPeer = allowRelay
	cfg.AdvertiseRoutes = advertiseRoutes
	cfg.ExitNodeAdvertised = advertiseExit
	if flagWasSet(fs, "relay-peer") {
		cfg.RelayPeer = strings.TrimSpace(*relayPeerFlag)
	}
	if flagWasSet(fs, "relay-url") {
		cfg.RelayURL = strings.TrimSpace(*relayURLFlag)
	}
	if err := client.SaveConfig(paths.ConfigPath, cfg); err != nil {
		return err
	}
	nm, mapErr := pullNetmap(ctx, cfg, cl, paths, true)
	if mapErr != nil {
		fmt.Fprintf(os.Stderr, "warning: registered, but netmap pull failed: %s\n", formatError(mapErr))
	}
	peers := peerCount(nm)
	synced := mapErr == nil
	if synced && nm == nil {
		// 304: read peer count from the still-valid cache.
		if cached, err := client.LoadCache(paths.CachePath); err == nil {
			peers = len(cached.Peers)
		}
	}
	verb := "Refreshed"
	if !wasEnrolled {
		verb = "Enrolled"
	}
	printSummary(verb, cfg, peers, synced)
	if resp, ok := daemonCall(sock, api.IPCRequest{Command: api.IPCCommandUp}, 10*time.Second); ok && resp != nil && resp.OK {
		fmt.Println("  Daemon:     refreshed via fencepostd")
	}
	return nil
}

func cmdSync(args []string) error {
	fs := newFlagSet("sync")
	stateDir := fs.String("state-dir", "", "state directory")
	ipcSocket := fs.String("ipc-socket", "", "fencepostd IPC socket path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("usage: fencepost sync [--state-dir <dir>] [--ipc-socket <path>]")
	}
	if resp, ok := daemonCall(*ipcSocket, api.IPCRequest{Command: api.IPCCommandSync}, 25*time.Second); ok && resp != nil {
		if !resp.OK {
			return errors.New(resp.Error)
		}
		if resp.Status != nil {
			fmt.Printf("Netmap refreshed via fencepostd (etag %s, %d peer(s)).\n", resp.Status.ETag, resp.Status.Peers)
			return nil
		}
		fmt.Println(resp.Message)
		return nil
	}
	paths := client.Paths(client.ResolveStateDir(*stateDir))
	cfg, err := client.LoadConfig(paths.ConfigPath)
	if err != nil {
		if os.IsNotExist(err) {
			return errors.New("not enrolled yet: run `fencepost join <invite-link>` first")
		}
		return err
	}
	if !cfg.Enrolled || cfg.TenantID == "" || cfg.NodeID == "" {
		return errors.New("not enrolled yet: run `fencepost join <invite-link>` first")
	}
	id, err := keys.Load(paths.KeysPath)
	if err != nil {
		return fmt.Errorf("load local keys: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cl := client.New(cfg.ControlURL, id)
	nm, err := pullNetmap(ctx, cfg, cl, paths, true)
	if err != nil {
		return err
	}
	if nm == nil {
		peers := 0
		if cached, cacheErr := client.LoadCache(paths.CachePath); cacheErr == nil {
			peers = len(cached.Peers)
		}
		fmt.Printf("Netmap is up to date (etag %s, %d peer(s)).\n", cfg.LastETag, peers)
		return nil
	}
	fmt.Printf("Netmap updated: %s (%d peer(s), self %s).\n", cfg.LastETag, len(nm.Peers), nm.Self.IPv4)
	return nil
}

type statusReport struct {
	Enrolled      bool       `json:"enrolled"`
	ControlURL    string     `json:"controlUrl,omitempty"`
	TenantID      string     `json:"tenantId,omitempty"`
	NetworkID     string     `json:"networkId,omitempty"`
	NodeID        string     `json:"nodeId,omitempty"`
	Hostname      string     `json:"hostname,omitempty"`
	IPv4          string     `json:"ipv4,omitempty"`
	Domain        string     `json:"domain,omitempty"`
	MeshDNSIP    string     `json:"meshDnsIp,omitempty"`
	Peers         int        `json:"peers"`
	NetmapCached  bool       `json:"netmapCached"`
	CacheAgeSecs  int64      `json:"cacheAgeSeconds,omitempty"`
	CacheExpired  bool       `json:"cacheExpired,omitempty"`
	LastSync      *time.Time `json:"lastSync,omitempty"`
	DataPlane     string     `json:"dataPlane"`
	LastETag      string     `json:"lastEtag,omitempty"`
	HeartbeatSecs int        `json:"heartbeatIntervalSeconds,omitempty"`
}

func cmdStatus(args []string) error {
	fs := newFlagSet("status")
	stateDir := fs.String("state-dir", "", "state directory")
	asJSON := fs.Bool("json", false, "print JSON")
	ipcSocket := fs.String("ipc-socket", "", "fencepostd IPC socket path")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return errors.New("usage: fencepost status [--json] [--state-dir <dir>] [--ipc-socket <path>]")
	}
	if st := tryDaemonStatus(*ipcSocket); st != nil {
		printDaemonStatus(st, *asJSON)
		return nil
	}
	paths := client.Paths(client.ResolveStateDir(*stateDir))
	cfg, err := loadConfigOrEmpty(paths.ConfigPath)
	if err != nil {
		return err
	}
	report := statusReport{Enrolled: cfg.Enrolled, DataPlane: dataPlaneStatus}
	if cfg.Enrolled {
		report.ControlURL = cfg.ControlURL
		report.TenantID = cfg.TenantID
		report.NetworkID = cfg.NetworkID
		report.NodeID = cfg.NodeID
		report.Hostname = cfg.Hostname
		report.IPv4 = cfg.IPv4
		report.Domain = cfg.Domain
		report.MeshDNSIP = cfg.MeshDNSIP
		report.LastETag = cfg.LastETag
		report.HeartbeatSecs = cfg.HeartbeatIntervalSeconds
		if !cfg.LastSync.IsZero() {
			t := cfg.LastSync
			report.LastSync = &t
		}
		if cached, cacheErr := client.LoadCache(paths.CachePath); cacheErr == nil {
			report.NetmapCached = true
			report.Peers = len(cached.Peers)
			if report.IPv4 == "" {
				report.IPv4 = cached.Self.IPv4
			}
			if report.Domain == "" {
				report.Domain = cached.Network.Domain
			}
			if report.MeshDNSIP == "" {
				report.MeshDNSIP = cached.MeshDNSIP
			}
		}
		if !cfg.LastSync.IsZero() {
			age := time.Since(cfg.LastSync)
			if age < 0 {
				age = 0
			}
			report.CacheAgeSecs = int64(age / time.Second)
			maxH := cfg.MaxOfflineCacheHours
			if maxH <= 0 {
				maxH = 24
			}
			report.CacheExpired = age > time.Duration(maxH)*time.Hour
		}
	}
	if *asJSON {
		raw, _ := json.MarshalIndent(report, "", "  ")
		fmt.Println(string(raw))
		return nil
	}
	if !report.Enrolled {
		fmt.Println("Status: not enrolled")
		fmt.Println("Run `fencepost join <invite-link>` or `fencepost up --auth-key-file <path>`.")
		return nil
	}
	fmt.Println("Status: enrolled")
	fmt.Printf("  Control server: %s\n", report.ControlURL)
	fmt.Printf("  Tenant:         %s (network %s)\n", report.TenantID, report.NetworkID)
	fmt.Printf("  Node:           %s (%s)\n", report.Hostname, report.NodeID)
	fmt.Printf("  IPv4:           %s\n", report.IPv4)
	dns := report.MeshDNSIP
	if dns == "" {
		dns = "(unknown until sync)"
	}
	fmt.Printf("  MeshDNS:       %s, domain %s\n", dns, report.Domain)
	if !report.NetmapCached {
		fmt.Println("  Netmap:         not cached — run `fencepost sync`")
	} else {
		age := "unknown age"
		if !cfg.LastSync.IsZero() {
			age = formatAge(time.Since(cfg.LastSync))
		}
		state := "valid"
		if report.CacheExpired {
			state = "expired — run `fencepost sync` when online"
		}
		fmt.Printf("  Peers:          %d (%s, cache %s)\n", report.Peers, age, state)
	}
	fmt.Printf("  Data plane:     %s\n", report.DataPlane)
	return nil
}

func formatAge(d time.Duration) string {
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

type doctorCheck struct {
	Status string
	Name   string
	Detail string
	Fix    string
}

func doctorHints() (statePermHint, dataPlaneHint, dnsHint string) {
	if runtime.GOOS == "windows" {
		return "run as Administrator or let FencepostService manage C:\\ProgramData\\Fencepost",
			"run FencepostService as Administrator with wintun.dll installed alongside fencepostd.exe",
			"ensure FencepostService has Administrator rights to manage Windows NRPT split-DNS rules"
	}
	return "fix directory ownership/permissions (the daemon uses /var/lib/fencepost owned by root)",
		"run fencepostd as root/with CAP_NET_ADMIN and verify uplink/netlink configuration",
		"ensure systemd-resolved or resolvconf is available and fencepostd has permission to update it"
}

func isDaemonManagedAccessErr(err error) bool {
	return err != nil && (errors.Is(err, os.ErrPermission) || os.IsPermission(err))
}

func cmdDoctor(args []string) error {
	fs := newFlagSet("doctor")
	stateDir := fs.String("state-dir", "", "state directory")
	ipcSocket := fs.String("ipc-socket", "", "fencepostd IPC socket path")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return errors.New("usage: fencepost doctor [--state-dir <dir>] [--ipc-socket <path>]")
	}
	daemonStatus := tryDaemonStatus(*ipcSocket)
	paths := client.Paths(client.ResolveStateDir(*stateDir))
	statePermHint, dataPlaneHint, dnsHint := doctorHints()
	var checks []doctorCheck
	add := func(status, name, detail, fix string) {
		checks = append(checks, doctorCheck{Status: status, Name: name, Detail: detail, Fix: fix})
	}

	// 1. State directory.
	dirOK := false
	daemonManaged := false
	if info, err := os.Stat(paths.Dir); err != nil {
		if isDaemonManagedAccessErr(err) && daemonStatus != nil {
			daemonManaged = true
			add("PASS", "State directory", fmt.Sprintf("%s is managed by running fencepostd", paths.Dir), "")
		} else {
			add("FAIL", "State directory", fmt.Sprintf("%s does not exist or is not readable", paths.Dir), "run `fencepost join <invite-link>` or `fencepost up` to initialize it")
		}
	} else if !info.IsDir() {
		add("FAIL", "State directory", fmt.Sprintf("%s is not a directory", paths.Dir), "set --state-dir to a writable directory")
	} else if f, err := os.CreateTemp(paths.Dir, ".doctor-*"); err != nil {
		if isDaemonManagedAccessErr(err) && daemonStatus != nil {
			daemonManaged = true
			add("PASS", "State directory", fmt.Sprintf("%s is managed by running fencepostd", paths.Dir), "")
		} else {
			add("FAIL", "State directory", fmt.Sprintf("%s is not writable: %v", paths.Dir, err), statePermHint)
		}
	} else {
		name := f.Name()
		f.Close()
		os.Remove(name)
		dirOK = true
		add("PASS", "State directory", fmt.Sprintf("%s is writable", paths.Dir), "")
	}

	// 2. Local keys.
	var id *keys.Identity
	if dirOK {
		loaded, err := keys.Load(paths.KeysPath)
		if err != nil {
			if isDaemonManagedAccessErr(err) && daemonStatus != nil && daemonStatus.Enrolled {
				daemonManaged = true
				add("PASS", "Machine keys", fmt.Sprintf("managed by running fencepostd (node %s)", daemonStatus.NodeID), "")
			} else if os.IsNotExist(err) {
				add("FAIL", "Machine keys", "keys.json not found", "run `fencepost join <invite-link>` to generate keys and enroll")
			} else {
				add("FAIL", "Machine keys", fmt.Sprintf("keys.json is unreadable: %v", err), "re-enroll with `fencepost join <invite-link>`")
			}
		} else {
			id = loaded
			add("PASS", "Machine keys", fmt.Sprintf("MachineKey, NodeKey, and DiscoKey present (node %s)", loaded.NodeID), "")
		}
	} else if daemonManaged && daemonStatus != nil && daemonStatus.Enrolled {
		add("PASS", "Machine keys", fmt.Sprintf("managed by running fencepostd (node %s)", daemonStatus.NodeID), "")
	} else {
		add("WARN", "Machine keys", "skipped until the state directory is usable", "")
	}

	// 3. Enrollment config.
	cfg, cfgErr := loadConfigOrEmpty(paths.ConfigPath)
	enrolled := false
	controlURL := ""
	useDaemonAuth := false
	if cfgErr != nil {
		if (daemonManaged || isDaemonManagedAccessErr(cfgErr)) && daemonStatus != nil && daemonStatus.Enrolled && daemonStatus.ControlURL != "" {
			enrolled = true
			useDaemonAuth = true
			controlURL = daemonStatus.ControlURL
			add("PASS", "Configuration", fmt.Sprintf("enrolled as %s in tenant %s at %s (via fencepostd)", daemonStatus.Hostname, daemonStatus.TenantID, daemonStatus.ControlURL), "")
		} else {
			add("FAIL", "Configuration", fmt.Sprintf("config.yaml is unreadable: %v", cfgErr), "re-enroll with `fencepost join <invite-link>`")
		}
	} else if !cfg.Enrolled || cfg.ControlURL == "" || cfg.TenantID == "" || cfg.NodeID == "" {
		if daemonManaged && daemonStatus != nil && daemonStatus.Enrolled && daemonStatus.ControlURL != "" {
			enrolled = true
			useDaemonAuth = true
			controlURL = daemonStatus.ControlURL
			add("PASS", "Configuration", fmt.Sprintf("enrolled as %s in tenant %s at %s (via fencepostd)", daemonStatus.Hostname, daemonStatus.TenantID, daemonStatus.ControlURL), "")
		} else {
			add("FAIL", "Configuration", "this device is not enrolled", "run `fencepost join <invite-link>` or `fencepost up --auth-key-file <path>`")
		}
	} else {
		enrolled = true
		controlURL = cfg.ControlURL
		add("PASS", "Configuration", fmt.Sprintf("enrolled as %s in tenant %s at %s", cfg.Hostname, cfg.TenantID, cfg.ControlURL), "")
	}

	// 4. Control-plane reachability and node authentication.
	healthOK := false
	if enrolled {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		err := checkHealth(ctx, controlURL)
		cancel()
		if err != nil {
			add("FAIL", "Control plane", fmt.Sprintf("cannot reach %s/healthz: %v", controlURL, formatError(err)), "check internet connectivity, DNS, proxy/firewall, and the configured control URL")
		} else {
			healthOK = true
			add("PASS", "Control plane", fmt.Sprintf("%s/healthz responded OK", controlURL), "")
		}
	} else {
		add("WARN", "Control plane", "skipped until this device is enrolled", "")
	}

	if enrolled && healthOK && id != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		cl := client.New(cfg.ControlURL, id)
		nm, etag, err := cl.GetMap(ctx, cfg.TenantID, cfg.NodeID, cfg.LastETag)
		cancel()
		if err != nil {
			var apiErr *api.Error
			if errors.As(err, &apiErr) && (apiErr.Revoked || apiErr.Status == http.StatusUnauthorized || apiErr.Code == "node_not_found") {
				add("FAIL", "Node authentication", "the control plane rejected this node's key (revoked or unknown device)", "run `fencepost join <invite-link>` again or ask your tenant admin to re-enroll this device")
			} else {
				add("FAIL", "Node authentication", fmt.Sprintf("signed netmap request failed: %s", formatError(err)), "check network connectivity, system clock accuracy, and the control URL")
			}
		} else if nm == nil {
			add("PASS", "Node authentication", fmt.Sprintf("MachineKey signature accepted; cached netmap still current (etag %s)", etag), "")
		} else {
			add("PASS", "Node authentication", fmt.Sprintf("MachineKey signature accepted; %d peer(s) visible", len(nm.Peers)), "")
		}
	} else if enrolled && (useDaemonAuth || daemonManaged) && daemonStatus != nil {
		if daemonStatus.Revoked || daemonStatus.KeyRejected {
			add("FAIL", "Node authentication", "the control plane rejected this node's key (revoked or unknown device)", "run `fencepost join <invite-link>` again or ask your tenant admin to re-enroll this device")
		} else if daemonStatus.Connected {
			add("PASS", "Node authentication", fmt.Sprintf("authenticated via fencepostd; %d peer(s) visible", daemonStatus.Peers), "")
		} else {
			add("WARN", "Node authentication", "fencepostd is not currently connected to verify authentication", "check connectivity to the control plane and run `fencepost up`")
		}
	}

	// 5. Offline cache freshness.
	if cached, err := client.LoadCache(paths.CachePath); err != nil {
		if (daemonManaged || isDaemonManagedAccessErr(err)) && daemonStatus != nil && daemonStatus.Enrolled {
			if daemonStatus.CacheExpired {
				add("WARN", "Offline netmap cache", fmt.Sprintf("%d peer(s) cached via fencepostd (expired)", daemonStatus.Peers), "connect to the internet and run `fencepost sync` to refresh the netmap")
			} else {
				add("PASS", "Offline netmap cache", fmt.Sprintf("%d peer(s) cached via fencepostd", daemonStatus.Peers), "")
			}
		} else if os.IsNotExist(err) {
			if daemonManaged && daemonStatus != nil && daemonStatus.Enrolled {
				add("PASS", "Offline netmap cache", fmt.Sprintf("%d peer(s) cached via fencepostd", daemonStatus.Peers), "")
			} else {
				add("WARN", "Offline netmap cache", "no cached netmap yet", "run `fencepost sync` while connected to the control plane")
			}
		} else {
			add("WARN", "Offline netmap cache", fmt.Sprintf("cache file is unreadable: %v", err), "run `fencepost sync` to rewrite it")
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
			add("WARN", "Offline netmap cache", fmt.Sprintf("%d peer(s) cached %s (older than the %dh offline window)", len(cached.Peers), formatAge(age), maxH), "connect to the internet and run `fencepost sync` to refresh the netmap")
		} else {
			add("PASS", "Offline netmap cache", fmt.Sprintf("%d peer(s) cached %s (offline valid for %dh)", len(cached.Peers), formatAge(age), maxH), "")
		}
	}

	// 6. Daemon, data plane, and MeshDNS.
	if daemonStatus == nil {
		add("WARN", "Daemon", "fencepostd is not running (local state only)", "start fencepostd (or the packaged fencepost service) to connect the VPN and serve MeshDNS")
		add("WARN", "Data plane", "inactive because fencepostd is not running", dataPlaneHint)
		add("WARN", "MeshDNS", "inactive because fencepostd is not running", "start fencepostd with --dns-listen 100.120.0.53:53")
	} else {
		switch {
		case daemonStatus.Revoked || daemonStatus.KeyRejected:
			detail := "node is revoked or its key was rejected"
			if daemonStatus.LastError != "" {
				detail += ": " + daemonStatus.LastError
			}
			add("FAIL", "Daemon", detail, "run `fencepost join <invite-link>` to re-enroll this device")
		case daemonStatus.Connected:
			hb := "not yet"
			if daemonStatus.LastHeartbeat != nil {
				hb = formatAge(time.Since(*daemonStatus.LastHeartbeat))
			}
			add("PASS", "Daemon", fmt.Sprintf("fencepostd running and connected (last heartbeat %s)", hb), "")
		default:
			detail := "fencepostd running but disconnected"
			if daemonStatus.LastError != "" {
				detail += ": " + daemonStatus.LastError
			}
			add("WARN", "Daemon", detail, "check connectivity to the control plane and run `fencepost up`")
		}

		if daemonStatus.OSConfigError != "" {
			add("FAIL", "Routes", daemonStatus.OSConfigError, dataPlaneHint)
		}
		if daemonStatus.DataPlaneActive {
			detail := fmt.Sprintf("TUN %s up, %d WireGuard peer(s)", daemonStatus.TUNInterface, daemonStatus.DataPlanePeers)
			if len(daemonStatus.Routes) > 0 {
				detail += ", routes " + strings.Join(daemonStatus.Routes, ",")
			}
			if len(daemonStatus.ExcludedUplinks) > 0 {
				detail += "; overlap-safe split routes for " + strings.Join(daemonStatus.ExcludedUplinks, ",")
			}
			add("PASS", "Data plane", detail, "")
		} else if daemonStatus.DataPlaneLastError != "" {
			add("FAIL", "Data plane", "unavailable: "+daemonStatus.DataPlaneLastError, dataPlaneHint)
		} else {
			add("WARN", "Data plane", "disabled or not started: "+daemonStatus.DataPlane, "ensure fencepostd is enrolled and starts with --tun fp0 (not --tun off)")
		}
		if daemonStatus.DNSConfigError != "" {
			add("FAIL", "Split DNS", daemonStatus.DNSConfigError, dnsHint)
		} else if len(daemonStatus.DNSDomains) > 0 {
			add("PASS", "Split DNS", fmt.Sprintf("%s via %s", strings.Join(daemonStatus.DNSDomains, ", "), daemonStatus.MeshDNSIP), "")
		}
		if daemonStatus.DNSRunning {
			add("PASS", "MeshDNS", fmt.Sprintf("listening on %s", daemonStatus.DNSListenAddr), "")
		} else if daemonStatus.DNSLastError != "" {
			add("WARN", "MeshDNS", "disabled: "+daemonStatus.DNSLastError, "ensure fencepostd can bind the MeshDNS address/port or adjust --dns-listen")
		} else {
			add("WARN", "MeshDNS", "disabled", "start fencepostd with --dns-listen 100.120.0.53:53")
		}
	}

	fails, warns := 0, 0
	for _, c := range checks {
		fmt.Printf("[%s] %-22s %s\n", c.Status, c.Name, c.Detail)
		if c.Status != "PASS" && c.Fix != "" {
			fmt.Printf("       fix: %s\n", c.Fix)
		}
		switch c.Status {
		case "FAIL":
			fails++
		case "WARN":
			warns++
		}
	}
	fmt.Println()
	if fails > 0 {
		fmt.Printf("%d check(s) failed, %d warning(s).\n", fails, warns)
		return silentExit(1)
	}
	if warns > 0 {
		fmt.Printf("Core checks passed; %d warning(s) above.\n", warns)
	} else {
		fmt.Println("All checks passed.")
	}
	return nil
}

func checkHealth(ctx context.Context, base string) error {
	url := strings.TrimRight(base, "/") + "/healthz"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

func cmdLogout(args []string) error {
	fs := newFlagSet("logout")
	stateDir := fs.String("state-dir", "", "state directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("usage: fencepost logout [--state-dir <dir>]")
	}
	paths := client.Paths(client.ResolveStateDir(*stateDir))
	cfg, err := loadConfigOrEmpty(paths.ConfigPath)
	if err != nil {
		return err
	}
	if !cfg.Enrolled {
		// Best-effort cleanup of stray key/cache files.
		_ = os.Remove(paths.KeysPath)
		_ = os.Remove(paths.CachePath)
		fmt.Println("This device is not enrolled.")
		return nil
	}
	id, keyErr := keys.Load(paths.KeysPath)
	if keyErr == nil && cfg.TenantID != "" && cfg.NodeID != "" && cfg.ControlURL != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		cl := client.New(cfg.ControlURL, id)
		err := cl.DeleteNode(ctx, cfg.TenantID, cfg.NodeID)
		cancel()
		if err != nil {
			var apiErr *api.Error
			alreadyGone := errors.As(err, &apiErr) && (apiErr.Revoked || apiErr.Status == http.StatusUnauthorized || apiErr.Status == http.StatusNotFound)
			if !alreadyGone {
				return fmt.Errorf("could not revoke node on the control plane: %s (local keys were kept so you can retry)", formatError(err))
			}
		}
	} else if keyErr != nil && !os.IsNotExist(keyErr) {
		return fmt.Errorf("load local keys: %w", keyErr)
	}
	if err := os.Remove(paths.KeysPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove local keys: %w", err)
	}
	if err := os.Remove(paths.CachePath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove netmap cache: %w", err)
	}
	controlURL := cfg.ControlURL
	*cfg = client.Config{ControlURL: controlURL}
	if err := client.SaveConfig(paths.ConfigPath, cfg); err != nil {
		return err
	}
	fmt.Println("Logged out: node revoked and local machine key removed.")
	return nil
}

func cmdDown(args []string) error {
	fs := newFlagSet("down")
	_ = fs.String("state-dir", "", "state directory")
	ipcSocket := fs.String("ipc-socket", "", "fencepostd IPC socket path")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return errors.New("usage: fencepost down [--state-dir <dir>] [--ipc-socket <path>]")
	}
	if resp, ok := daemonCall(*ipcSocket, api.IPCRequest{Command: api.IPCCommandDown}, 10*time.Second); ok && resp != nil {
		if !resp.OK {
			return errors.New(resp.Error)
		}
		fmt.Println(resp.Message)
		return nil
	}
	fmt.Println("fencepostd is not running; no active VPN tunnel to disconnect.")
	return nil
}
