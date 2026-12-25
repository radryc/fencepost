// Command fencepostd is the privileged background daemon for Fencepost. In
// this build it owns local IPC, control-plane heartbeat/netmap maintenance,
// and the embedded MeshDNS responder; the TUN/WireGuard data plane is the
// next milestone.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/radryc/fencepost/pkg/api"
	"github.com/radryc/fencepost/pkg/client"
	"github.com/radryc/fencepost/pkg/daemon"
	"github.com/radryc/fencepost/pkg/ipc"
	"github.com/radryc/fencepost/pkg/version"
)

func envOr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func parseDurationOrSeconds(v string) (time.Duration, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0, errors.New("empty duration")
	}
	if n, err := strconv.Atoi(v); err == nil {
		return time.Duration(n) * time.Second, nil
	}
	return time.ParseDuration(v)
}

func envIntOr(key string, def int) int {
	if v := envOr(key, ""); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func envBoolOr(key string, def bool) bool {
	if v := envOr(key, ""); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			return b
		}
	}
	return def
}

func splitList(v string) []string {
	parts := strings.Split(v, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	defaultMTU := api.DefaultMTU
	if v := envOr("FENCEPOST_MTU", ""); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			fmt.Fprintln(os.Stderr, "fencepostd: invalid FENCEPOST_MTU:", v)
			os.Exit(2)
		}
		defaultMTU = n
	}

	fs := flag.NewFlagSet("fencepostd", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	stateDir := fs.String("state-dir", "", "state directory (env FENCEPOST_STATE_DIR; default /var/lib/fencepost as root)")
	ipcSocket := fs.String("ipc-socket", ipc.DefaultSocketPath(), "local IPC socket path (env FENCEPOST_IPC_SOCKET)")
	dnsListen := fs.String("dns-listen", envOr("FENCEPOST_DNS_LISTEN", "100.120.0.53:53"), "MeshDNS listen address, or 'off' to disable (env FENCEPOST_DNS_LISTEN)")
	discoListen := fs.String("disco-listen", envOr("FENCEPOST_DISCO_LISTEN", ":41820"), "UDP address for MeshSock/STUN/Disco, or 'off' to disable (env FENCEPOST_DISCO_LISTEN)")
	stunList := fs.String("stun", envOr("FENCEPOST_STUN_SERVERS", "stun.cloudflare.com:3478,stun.l.google.com:19302"), "comma-separated STUN servers for reflexive discovery (env FENCEPOST_STUN_SERVERS)")
	tunName := fs.String("tun", envOr("FENCEPOST_TUN", "fp0"), "TUN interface name, or 'off' to disable the WireGuard data plane (env FENCEPOST_TUN)")
	mtu := fs.Int("mtu", defaultMTU, "tunnel MTU (env FENCEPOST_MTU)")
	portMapDefault := true
	if v := envOr("FENCEPOST_PORT_MAPPING", ""); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			fmt.Fprintln(os.Stderr, "fencepostd: invalid FENCEPOST_PORT_MAPPING:", v)
			os.Exit(2)
		}
		portMapDefault = b
	}
	portMapping := fs.Bool("port-mapping", portMapDefault, "attempt automatic NAT-PMP/UPnP UDP port mapping (env FENCEPOST_PORT_MAPPING)")
	otlpEndpoint := fs.String("otlp-endpoint", envOr("FENCEPOST_OTLP_ENDPOINT", ""), "optional OTLP/HTTP metrics collector URL (env FENCEPOST_OTLP_ENDPOINT)")
	otlpIntervalStr := fs.String("otlp-interval", envOr("FENCEPOST_OTLP_INTERVAL", "30s"), "OTLP metrics export interval (env FENCEPOST_OTLP_INTERVAL)")
	pqRotationStr := fs.String("pq-rotation-interval", envOr("FENCEPOST_PQ_ROTATION_INTERVAL", "10m"), "periodic PQ preshared-key rotation interval, or 'off' (env FENCEPOST_PQ_ROTATION_INTERVAL)")
	relayURL := fs.String("relay-url", envOr("FENCEPOST_RELAY_URL", ""), "optional ws(s):// authenticated relay fallback endpoint (env FENCEPOST_RELAY_URL)")
	relayPeer := fs.String("relay-peer", envOr("FENCEPOST_RELAY_PEER", ""), "optional relay peer node ID/name/IP resolved from the netmap (env FENCEPOST_RELAY_PEER)")
	relayPort := fs.Int("relay-port", envIntOr("FENCEPOST_RELAY_PORT", 41823), "TCP/WebSocket port for --relay-peer relay listeners (env FENCEPOST_RELAY_PORT)")
	relayListen := fs.String("relay-listen", envOr("FENCEPOST_RELAY_LISTEN", ""), "optional TCP listen address for serving /v1/relay/ws from this node (env FENCEPOST_RELAY_LISTEN)")
	allowRelayPeer := fs.Bool("allow-relay-peer", envBoolOr("FENCEPOST_ALLOW_RELAY_PEER", false), "serve the authenticated relay endpoint on :41823 (or --relay-listen) for other authorized peers (env FENCEPOST_ALLOW_RELAY_PEER)")
	kernelWG := fs.Bool("kernel-wireguard", envBoolOr("FENCEPOST_KERNEL_WIREGUARD", false), "use the Linux kernel WireGuard fast path via ip/wg instead of userspace wireguard-go (experimental; disables MeshSock UDP discovery/punching) (env FENCEPOST_KERNEL_WIREGUARD)")
	kernelPort := fs.Int("kernel-listen-port", envIntOr("FENCEPOST_KERNEL_LISTEN_PORT", 41820), "kernel WireGuard UDP listen port for --kernel-wireguard (env FENCEPOST_KERNEL_LISTEN_PORT)")
	heartbeatStr := fs.String("heartbeat-interval", envOr("FENCEPOST_HEARTBEAT_INTERVAL", ""), "override control-plane heartbeat interval, e.g. 120s (env FENCEPOST_HEARTBEAT_INTERVAL)")
	showVersion := fs.Bool("version", false, "print version and exit")
	if err := fs.Parse(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		os.Exit(2)
	}
	if *showVersion {
		fmt.Println(version.String())
		return
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(os.Stderr, "fencepostd: unexpected argument %q\n", fs.Arg(0))
		os.Exit(2)
	}
	if *mtu <= 0 {
		fmt.Fprintln(os.Stderr, "fencepostd: --mtu must be positive")
		os.Exit(2)
	}
	if *relayPort < 1 || *relayPort > 65535 {
		fmt.Fprintln(os.Stderr, "fencepostd: --relay-port must be between 1 and 65535")
		os.Exit(2)
	}
	if *kernelPort < 1 || *kernelPort > 65535 {
		fmt.Fprintln(os.Stderr, "fencepostd: --kernel-listen-port must be between 1 and 65535")
		os.Exit(2)
	}
	resolvedRelayListen := strings.TrimSpace(*relayListen)
	if resolvedRelayListen == "" && *allowRelayPeer {
		resolvedRelayListen = ":41823"
	}
	var heartbeatOverride time.Duration
	if *heartbeatStr != "" {
		d, err := parseDurationOrSeconds(*heartbeatStr)
		if err != nil {
			fmt.Fprintln(os.Stderr, "fencepostd: invalid --heartbeat-interval:", err)
			os.Exit(2)
		}
		if d < 100*time.Millisecond {
			fmt.Fprintln(os.Stderr, "fencepostd: --heartbeat-interval must be at least 100ms")
			os.Exit(2)
		}
		heartbeatOverride = d
	}
	otlpInterval, err := parseDurationOrSeconds(*otlpIntervalStr)
	if err != nil || otlpInterval <= 0 {
		fmt.Fprintln(os.Stderr, "fencepostd: invalid --otlp-interval:", *otlpIntervalStr)
		os.Exit(2)
	}
	pqRotation := 10 * time.Minute
	switch strings.ToLower(strings.TrimSpace(*pqRotationStr)) {
	case "off", "disabled", "none", "0":
		pqRotation = -1
	default:
		pqRotation, err = parseDurationOrSeconds(*pqRotationStr)
		if err != nil || pqRotation <= 0 {
			fmt.Fprintln(os.Stderr, "fencepostd: invalid --pq-rotation-interval:", *pqRotationStr)
			os.Exit(2)
		}
	}

	resolvedStateDir := client.ResolveStateDir(*stateDir)
	opts := daemon.Options{
		StateDir:           resolvedStateDir,
		SocketPath:         strings.TrimSpace(*ipcSocket),
		DNSListen:          strings.TrimSpace(*dnsListen),
		DiscoListen:        strings.TrimSpace(*discoListen),
		STUNServers:        splitList(*stunList),
		TUNName:            strings.TrimSpace(*tunName),
		TUNMTU:             *mtu,
		PortMapping:        *portMapping,
		OTLPEndpoint:       strings.TrimSpace(*otlpEndpoint),
		OTLPInterval:       otlpInterval,
		PQRotationInterval: pqRotation,
		RelayURL:           strings.TrimSpace(*relayURL),
		RelayPeer:          strings.TrimSpace(*relayPeer),
		RelayPort:          *relayPort,
		RelayListen:        resolvedRelayListen,
		KernelWireGuard:    *kernelWG,
		KernelListenPort:   *kernelPort,
		HeartbeatInterval:  heartbeatOverride,
		Logger:             logger,
	}
	d, err := daemon.New(opts)
	if err != nil {
		fmt.Fprintln(os.Stderr, "fencepostd:", err)
		os.Exit(1)
	}

	logger.Info("fencepostd starting",
		"version", version.Version,
		"stateDir", resolvedStateDir,
		"ipcSocket", opts.SocketPath,
		"dnsListen", opts.DNSListen,
		"discoListen", opts.DiscoListen,
		"stunServers", len(opts.STUNServers),
		"tun", opts.TUNName,
		"mtu", opts.TUNMTU,
		"portMapping", opts.PortMapping,
		"otlpEndpoint", opts.OTLPEndpoint,
		"pqRotationInterval", opts.PQRotationInterval.String(),
		"relayURL", opts.RelayURL,
		"relayPeer", opts.RelayPeer,
		"relayListen", opts.RelayListen,
		"dataPlane", daemon.DataPlaneInactive,
	)

	if handled, err := runServiceIfNeeded(logger, d); handled {
		if err != nil {
			logger.Error("fencepostd service exited with error", "error", err)
			os.Exit(1)
		}
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := d.Run(ctx); err != nil {
		logger.Error("fencepostd exited with error", "error", err)
		os.Exit(1)
	}
	logger.Info("fencepostd stopped")
}
