// Command fencepost-connector is the unprivileged Kubernetes gateway for
// Strata. It runs as a normal Pod (no hostNetwork, no CAP_NET_ADMIN, no
// /dev/net/tun) using gvisor/netstack, enrolls with a pre-auth key, serves
// Strata HTTP Host/SNI routing, synchronizes lb-edge allocated ports, and
// exposes optional static L4 forwards.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	wgtun "golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"github.com/radryc/fencepost/pkg/api"
	"github.com/radryc/fencepost/pkg/client"
	"github.com/radryc/fencepost/pkg/connector"
	"github.com/radryc/fencepost/pkg/lbedge"
	"github.com/radryc/fencepost/pkg/version"
)

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error {
	for _, part := range strings.Split(v, ",") {
		if part = strings.TrimSpace(part); part != "" {
			*s = append(*s, part)
		}
	}
	return nil
}

func envOr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func envAny(keys []string, def string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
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

func parseStaticForwards(entries []string) (map[int]string, error) {
	out := make(map[int]string)
	for _, entry := range entries {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		left, right, ok := strings.Cut(entry, "=")
		if !ok {
			return nil, fmt.Errorf("invalid --static-forward %q (want port=host[:port])", entry)
		}
		port, err := strconv.Atoi(strings.TrimSpace(left))
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("invalid --static-forward port in %q", entry)
		}
		target := strings.TrimSpace(right)
		if target == "" {
			return nil, fmt.Errorf("invalid --static-forward target in %q", entry)
		}
		out[port] = target
	}
	return out, nil
}

func defaultStaticForwards(lbEnabled bool) map[int]string {
	out := map[int]string{
		4317:  "doctor-ingest.strata.svc.cluster.local:4317",
		4318:  "doctor-ingest.strata.svc.cluster.local:4318",
		30089: "atlasd.strata.svc.cluster.local:30089",
	}
	if !lbEnabled {
		out[8080] = "monofs-router.strata.svc.cluster.local:8080"
		out[9090] = "monofs-router.strata.svc.cluster.local:9090"
		out[8090] = "guardiand.strata.svc.cluster.local:8090"
		out[18080] = "doctor-query.strata.svc.cluster.local:18080"
	}
	return out
}

func newNetstack(selfIP netip.Addr, mtu int) (wgtun.Device, lbedge.ListenFunc, error) {
	if !selfIP.Is4() {
		return nil, nil, fmt.Errorf("connector: netstack requires an IPv4 mesh address, got %s", selfIP)
	}
	dev, ns, err := netstack.CreateNetTUN([]netip.Addr{selfIP}, nil, mtu)
	if err != nil {
		return nil, nil, err
	}
	listen := func(port int) (net.Listener, error) {
		if port < 1 || port > 65535 {
			return nil, fmt.Errorf("invalid TCP port %d", port)
		}
		return ns.ListenTCPAddrPort(netip.AddrPortFrom(selfIP, uint16(port)))
	}
	return dev, listen, nil
}

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	fs := flag.NewFlagSet("fencepost-connector", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	stateDir := fs.String("state-dir", envOr("FENCEPOST_STATE_DIR", ""), "state directory for local keys/config and PVC-backed connector state (env FENCEPOST_STATE_DIR)")
	stateSecret := fs.String("state-secret", envOr("FENCEPOST_STATE_SECRET", ""), "optional Kubernetes Secret name for durable state instead of a local file (env FENCEPOST_STATE_SECRET)")
	stateSecretKey := fs.String("state-secret-key", envOr("FENCEPOST_STATE_SECRET_KEY", connector.DefaultSecretDataKey), "state key inside the Kubernetes Secret")
	controlURL := fs.String("control-url", envAny([]string{"FENCEPOST_CONTROL_URL", "CONTROL_URL"}, ""), "control plane API base URL (env FENCEPOST_CONTROL_URL)")
	authKey := fs.String("auth-key", envOr("FENCEPOST_AUTH_KEY", ""), "pre-auth key for connector enrollment (prefer --auth-key-file or FENCEPOST_AUTH_KEY)")
	authKeyFile := fs.String("auth-key-file", envOr("FENCEPOST_AUTH_KEY_FILE", ""), "file containing the pre-auth key")
	clusterName := fs.String("cluster-name", envOr("FENCEPOST_CLUSTER_NAME", ""), "Strata cluster name, e.g. strata-dev or prod-eu (env FENCEPOST_CLUSTER_NAME)")
	hostname := fs.String("hostname", envOr("FENCEPOST_HOSTNAME", ""), "MeshDNS hostname for this connector node (env FENCEPOST_HOSTNAME)")
	discoListen := fs.String("disco-listen", envOr("FENCEPOST_DISCO_LISTEN", ":41820"), "UDP listen address for MeshSock/STUN/Disco (env FENCEPOST_DISCO_LISTEN)")
	advertise := fs.String("advertise-endpoints", envOr("FENCEPOST_ADVERTISE_ENDPOINTS", ""), "extra reachable UDP host:port endpoints to publish, comma-separated (for example NodePort/kind extraPortMappings) (env FENCEPOST_ADVERTISE_ENDPOINTS)")
	stunList := fs.String("stun", envOr("FENCEPOST_STUN_SERVERS", "stun.cloudflare.com:3478,stun.l.google.com:19302"), "comma-separated STUN servers (env FENCEPOST_STUN_SERVERS)")
	mtu := fs.Int("mtu", api.DefaultMTU, "tunnel MTU (env FENCEPOST_MTU)")
	heartbeatStr := fs.String("heartbeat-interval", envOr("FENCEPOST_HEARTBEAT_INTERVAL", ""), "override control-plane heartbeat interval (env FENCEPOST_HEARTBEAT_INTERVAL)")
	healthListen := fs.String("health-listen", envOr("FENCEPOST_HEALTH_LISTEN", ":41822"), "local health probe HTTP listen address, or 'off' (env FENCEPOST_HEALTH_LISTEN)")
	relayListen := fs.String("relay-listen", envOr("FENCEPOST_RELAY_LISTEN", ":41823"), "local TCP listen address serving /v1/relay/ws for public ingress/Tunnel fallback, or 'off' (env FENCEPOST_RELAY_LISTEN)")

	lbRegistry := fs.String("lb-registry", envOr("FENCEPOST_LB_REGISTRY", "http://lb-edge.strata.svc.cluster.local:18081/services"), "lb-edge registry URL or 'off' (env FENCEPOST_LB_REGISTRY)")
	lbToken := fs.String("lb-token", envAny([]string{"FENCEPOST_LB_TOKEN", "LB_REGISTRY_TOKEN"}, ""), "optional bearer token for lb-edge registry (env FENCEPOST_LB_TOKEN / LB_REGISTRY_TOKEN)")
	lbAccount := fs.String("lb-account", envOr("FENCEPOST_LB_ACCOUNT", ""), "optional tenant/account filter for lb-edge services (env FENCEPOST_LB_ACCOUNT)")
	lbDial := fs.String("lb-dial", envOr("FENCEPOST_LB_DIAL", "lb-edge-headless.strata.svc.cluster.local"), "host to dial for lb-edge proxy listeners (headless Service pod IP or 127.0.0.1 in sidecar mode) (env FENCEPOST_LB_DIAL)")
	ingress := fs.String("ingress", envOr("FENCEPOST_INGRESS", "ingress-nginx-controller.ingress-nginx.svc.cluster.local"), "Strata Ingress controller host for non-lb HTTP/SNI traffic (env FENCEPOST_INGRESS)")
	lbPollStr := fs.String("lb-poll-interval", envOr("FENCEPOST_LB_POLL_INTERVAL", "2s"), "lb-edge registry poll interval (env FENCEPOST_LB_POLL_INTERVAL)")
	var staticFlags stringList
	fs.Var(&staticFlags, "static-forward", "static L4 forward in port=host[:port] form (repeatable; overrides built-in defaults)")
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
		fmt.Fprintf(os.Stderr, "fencepost-connector: unexpected argument %q\n", fs.Arg(0))
		os.Exit(2)
	}
	if *mtu <= 0 {
		fmt.Fprintln(os.Stderr, "fencepost-connector: --mtu must be positive")
		os.Exit(2)
	}
	var heartbeat time.Duration
	if *heartbeatStr != "" {
		d, err := parseDurationOrSeconds(*heartbeatStr)
		if err != nil || d < 100*time.Millisecond {
			fmt.Fprintln(os.Stderr, "fencepost-connector: invalid --heartbeat-interval:", *heartbeatStr)
			os.Exit(2)
		}
		heartbeat = d
	}
	lbPoll, err := parseDurationOrSeconds(*lbPollStr)
	if err != nil || lbPoll <= 0 {
		fmt.Fprintln(os.Stderr, "fencepost-connector: invalid --lb-poll-interval:", *lbPollStr)
		os.Exit(2)
	}
	resolvedAuthKey := strings.TrimSpace(*authKey)
	if f := strings.TrimSpace(*authKeyFile); f != "" {
		raw, err := os.ReadFile(f)
		if err != nil {
			fmt.Fprintln(os.Stderr, "fencepost-connector: read auth key file:", err)
			os.Exit(2)
		}
		resolvedAuthKey = strings.TrimSpace(string(raw))
	}
	lbURL := strings.TrimSpace(*lbRegistry)
	lbEnabled := true
	switch strings.ToLower(lbURL) {
	case "", "off", "disabled", "none":
		lbEnabled = false
	}
	var forwards map[int]string
	if len(staticFlags) > 0 {
		forwards, err = parseStaticForwards(staticFlags)
		if err != nil {
			fmt.Fprintln(os.Stderr, "fencepost-connector:", err)
			os.Exit(2)
		}
	} else {
		forwards = defaultStaticForwards(lbEnabled)
	}
	healthAddr := strings.TrimSpace(*healthListen)
	switch strings.ToLower(healthAddr) {
	case "off", "disabled", "none":
		healthAddr = ""
	}
	relayAddr := strings.TrimSpace(*relayListen)
	switch strings.ToLower(relayAddr) {
	case "off", "disabled", "none":
		relayAddr = ""
	}
	stateDirResolved := client.ResolveStateDir(*stateDir)

	var store connector.StateStore
	if strings.TrimSpace(*stateSecret) != "" {
		ks, err := connector.NewInClusterSecretStore(*stateSecret, *stateSecretKey)
		if err != nil {
			fmt.Fprintln(os.Stderr, "fencepost-connector:", err)
			os.Exit(1)
		}
		store = ks
	}

	c, err := connector.New(connector.Options{
		StateDir:           stateDirResolved,
		StateStore:         store,
		ControlURL:         strings.TrimSpace(*controlURL),
		AuthKey:            resolvedAuthKey,
		Hostname:           strings.TrimSpace(*hostname),
		ClusterName:        strings.TrimSpace(*clusterName),
		DiscoListen:        strings.TrimSpace(*discoListen),
		STUNServers:        splitList(*stunList),
		AdvertiseEndpoints: splitList(*advertise),
		MTU:                *mtu,
		HeartbeatInterval:  heartbeat,
		Logger:             logger,
		LBRegistryURL:      lbURL,
		LBRegistryToken:    strings.TrimSpace(*lbToken),
		LBAccount:          strings.TrimSpace(*lbAccount),
		LBDialHost:         strings.TrimSpace(*lbDial),
		IngressHost:        strings.TrimSpace(*ingress),
		StaticForwards:     forwards,
		LBPollInterval:     lbPoll,
		HealthListen:       healthAddr,
		RelayListen:        relayAddr,
		NewTUN:             newNetstack,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "fencepost-connector:", err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := c.Run(ctx); err != nil {
		logger.Error("fencepost-connector exited with error", "error", err)
		os.Exit(1)
	}
	logger.Info("fencepost-connector stopped")
}
