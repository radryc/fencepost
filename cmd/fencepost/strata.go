package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/radryc/fencepost/pkg/api"
	"github.com/radryc/fencepost/pkg/client"
	"github.com/radryc/fencepost/pkg/connector"
	"github.com/radryc/fencepost/pkg/lbedge"
	"github.com/radryc/fencepost/pkg/strata"
)

type commaListFlag []string

func (c *commaListFlag) String() string { return strings.Join(*c, ",") }
func (c *commaListFlag) Set(v string) error {
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			*c = append(*c, p)
		}
	}
	return nil
}

type strataSnapshot struct {
	Active   string
	Clusters []api.StrataCluster
}

func strataFromStatus(st *api.DaemonStatus) strataSnapshot {
	if st == nil {
		return strataSnapshot{}
	}
	return strataSnapshot{Active: st.ActiveCluster, Clusters: append([]api.StrataCluster(nil), st.StrataClusters...)}
}

func strataFromCache(stateDir string) (strataSnapshot, *client.Config, error) {
	paths := client.Paths(client.ResolveStateDir(stateDir))
	cfg, err := client.LoadConfig(paths.ConfigPath)
	if err != nil {
		if os.IsNotExist(err) {
			return strataSnapshot{}, nil, errors.New("not enrolled yet: run `fencepost join <invite-link>` first")
		}
		return strataSnapshot{}, nil, err
	}
	nm, err := client.LoadCache(paths.CachePath)
	if err != nil {
		if os.IsNotExist(err) {
			return strataSnapshot{Active: cfg.ActiveCluster}, cfg, nil
		}
		return strataSnapshot{}, cfg, err
	}
	clusters := strata.Clusters(nm)
	active := strata.ResolveActive(nm, cfg.ActiveCluster)
	out := strataSnapshot{Active: active}
	for _, c := range clusters {
		out.Clusters = append(out.Clusters, api.StrataCluster{
			Name:              c.Name,
			IPv4:              c.IPv4,
			ConnectorID:       c.ConnectorID,
			ConnectorHostname: c.ConnectorHostname,
			Connectors:        c.Connectors,
		})
	}
	return out, cfg, nil
}

func currentStrataSnapshot(ipcSocket, stateDir string) (strataSnapshot, error) {
	if st := tryDaemonStatus(ipcSocket); st != nil && st.Enrolled {
		return strataFromStatus(st), nil
	}
	snap, _, err := strataFromCache(stateDir)
	return snap, err
}

func findStrataCluster(clusters []api.StrataCluster, name string) (api.StrataCluster, bool) {
	name = strings.TrimSpace(name)
	for _, c := range clusters {
		if c.Name == name {
			return c, true
		}
	}
	for _, c := range clusters {
		if strings.EqualFold(c.Name, name) {
			return c, true
		}
	}
	return api.StrataCluster{}, false
}

func cmdStrata(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: fencepost strata <list|use <name>> [--state-dir <dir>] [--ipc-socket <path>]")
	}
	switch args[0] {
	case "list", "ls":
		return cmdStrataList(args[1:])
	case "use", "switch":
		return cmdStrataUse(args[1:])
	default:
		return fmt.Errorf("unknown strata subcommand %q", args[0])
	}
}

func cmdStrataList(args []string) error {
	fs := newFlagSet("strata list")
	stateDir := fs.String("state-dir", "", "state directory (used when fencepostd is not running)")
	ipcSocket := fs.String("ipc-socket", "", "fencepostd IPC socket path")
	asJSON := fs.Bool("json", false, "print JSON")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return errors.New("usage: fencepost strata list [--json] [--state-dir <dir>] [--ipc-socket <path>]")
	}
	snap, err := currentStrataSnapshot(*ipcSocket, *stateDir)
	if err != nil {
		return err
	}
	if *asJSON {
		raw, _ := json.MarshalIndent(map[string]any{
			"activeCluster": snap.Active,
			"clusters":      snap.Clusters,
		}, "", "  ")
		fmt.Println(string(raw))
		return nil
	}
	if len(snap.Clusters) == 0 {
		fmt.Println("No Strata cluster connectors found in the current netmap.")
		return nil
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tCONNECTOR\tIPV4\tCONNECTORS\tACTIVE")
	for _, c := range snap.Clusters {
		active := ""
		if strings.EqualFold(c.Name, snap.Active) {
			active = "*"
		}
		host := c.ConnectorHostname
		if host == "" {
			host = c.ConnectorID
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%s\n", c.Name, host, c.IPv4, c.Connectors, active)
	}
	return tw.Flush()
}

func cmdStrataUse(args []string) error {
	fs := newFlagSet("strata use")
	stateDir := fs.String("state-dir", "", "state directory when fencepostd is not running")
	ipcSocket := fs.String("ipc-socket", "", "fencepostd IPC socket path")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: fencepost strata use <cluster> [--ipc-socket <path>]")
	}
	name := strings.TrimSpace(pos[0])
	if sock := ipcSocketFor(*ipcSocket); sock != "" {
		if resp, ok := daemonCall(sock, api.IPCRequest{Command: api.IPCCommandStrataUse, Target: name}, 10*time.Second); ok && resp != nil {
			if !resp.OK {
				return errors.New(resp.Error)
			}
			if resp.Status != nil {
				ip := ""
				if c, ok := findStrataCluster(resp.Status.StrataClusters, resp.Status.ActiveCluster); ok {
					ip = c.IPv4
				}
				fmt.Printf("Strata cluster set to %s (%s)\n", resp.Status.ActiveCluster, ip)
				return nil
			}
			fmt.Println(resp.Message)
			return nil
		}
	}
	// Daemon is not running: persist the preference in config.yaml so the
	// next daemon start applies it to MagicDNS.
	paths := client.Paths(client.ResolveStateDir(*stateDir))
	cfg, err := client.LoadConfig(paths.ConfigPath)
	if err != nil {
		if os.IsNotExist(err) {
			return errors.New("not enrolled yet: run `fencepost join <invite-link>` first")
		}
		return err
	}
	nm, err := client.LoadCache(paths.CachePath)
	if err != nil {
		if os.IsNotExist(err) {
			return errors.New("no cached netmap yet; start fencepostd and wait for a sync before selecting a Strata cluster")
		}
		return err
	}
	clusters := strata.Clusters(nm)
	selected, ok := strata.FindCluster(clusters, name)
	if !ok {
		names := make([]string, 0, len(clusters))
		for _, c := range clusters {
			names = append(names, c.Name)
		}
		if len(names) == 0 {
			return errors.New("no Strata cluster connectors are present in the cached netmap")
		}
		return fmt.Errorf("unknown Strata cluster %q (available: %s)", name, strings.Join(names, ", "))
	}
	cfg.ActiveCluster = selected.Name
	if err := client.SaveConfig(paths.ConfigPath, cfg); err != nil {
		return fmt.Errorf("save active cluster: %w", err)
	}
	fmt.Printf("Strata cluster set to %s (%s); restart fencepostd to apply\n", selected.Name, selected.IPv4)
	return nil
}

type lbTarget struct {
	Cluster     string
	ConnectorIP string
	ServicesURL string
}

func resolveLBTarget(clusterFlag, connectorFlag, statusURLFlag, ipcSocket, stateDir string) (lbTarget, error) {
	if rawURL := strings.TrimSpace(statusURLFlag); rawURL != "" {
		if !strings.Contains(rawURL, "://") {
			rawURL = "http://" + rawURL
		}
		u, err := url.Parse(rawURL)
		if err != nil {
			return lbTarget{}, err
		}
		if u.Path == "" || u.Path == "/" {
			u.Path = connector.StatusPath
		}
		host := u.Hostname()
		return lbTarget{ConnectorIP: host, ServicesURL: u.String()}, nil
	}
	if connectorHost := strings.TrimSpace(connectorFlag); connectorHost != "" {
		target := connectorHost
		if !strings.Contains(target, ":") {
			target = lbedge.Address(target, 80)
		}
		return lbTarget{
			ConnectorIP: targetHost(connectorHost),
			ServicesURL: "http://" + target + connector.StatusPath,
		}, nil
	}
	snap, err := currentStrataSnapshot(ipcSocket, stateDir)
	if err != nil {
		return lbTarget{}, err
	}
	if len(snap.Clusters) == 0 {
		return lbTarget{}, errors.New("no Strata cluster connectors found; start fencepostd and connect to a cluster first")
	}
	name := strings.TrimSpace(clusterFlag)
	if name == "" {
		name = snap.Active
	}
	if name == "" {
		return lbTarget{}, errors.New("no active Strata cluster; pass --cluster <name> or run `fencepost strata use <name>`")
	}
	c, ok := findStrataCluster(snap.Clusters, name)
	if !ok {
		names := make([]string, 0, len(snap.Clusters))
		for _, item := range snap.Clusters {
			names = append(names, item.Name)
		}
		return lbTarget{}, fmt.Errorf("unknown Strata cluster %q (available: %s)", name, strings.Join(names, ", "))
	}
	if strings.TrimSpace(c.IPv4) == "" {
		return lbTarget{}, fmt.Errorf("Strata cluster %q connector has no VPN IPv4", c.Name)
	}
	return lbTarget{
		Cluster:     c.Name,
		ConnectorIP: c.IPv4,
		ServicesURL: "http://" + lbedge.Address(c.IPv4, 80) + connector.StatusPath,
	}, nil
}

func targetHost(connector string) string {
	if h, _, err := net.SplitHostPort(connector); err == nil {
		return h
	}
	return connector
}

func fetchLBSnapshot(ctx context.Context, target lbTarget) (*lbedge.Snapshot, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.ServicesURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	hc := &http.Client{Timeout: 10 * time.Second}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("contact Strata connector %s: %w (is the VPN up and does the cluster have a fencepost-connector?)", target.ServicesURL, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(raw))
		if len(msg) > 200 {
			msg = msg[:200] + "..."
		}
		return nil, fmt.Errorf("connector returned HTTP %d: %s", resp.StatusCode, msg)
	}
	var snap lbedge.Snapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return nil, fmt.Errorf("decode lb-edge snapshot: %w", err)
	}
	return &snap, nil
}

func cmdLB(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: fencepost lb <list|forward> [flags]")
	}
	switch args[0] {
	case "list", "ls":
		return cmdLBList(args[1:])
	case "forward":
		return cmdLBForward(args[1:])
	default:
		return fmt.Errorf("unknown lb subcommand %q", args[0])
	}
}

func cmdLBList(args []string) error {
	fs := newFlagSet("lb list")
	stateDir := fs.String("state-dir", "", "state directory (used when fencepostd is not running)")
	ipcSocket := fs.String("ipc-socket", "", "fencepostd IPC socket path")
	cluster := fs.String("cluster", "", "Strata cluster name (defaults to active cluster)")
	connectorAddr := fs.String("connector", "", "connector IPv4/host override")
	statusURL := fs.String("status-url", "", "direct connector status URL override (testing/advanced)")
	asJSON := fs.Bool("json", false, "print JSON")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return errors.New("usage: fencepost lb list [--cluster <name>] [--json] [--ipc-socket <path>]")
	}
	target, err := resolveLBTarget(*cluster, *connectorAddr, *statusURL, *ipcSocket, *stateDir)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	snap, err := fetchLBSnapshot(ctx, target)
	if err != nil {
		return err
	}
	services := append([]lbedge.Service(nil), snap.Services...)
	sort.Slice(services, func(i, j int) bool {
		if services[i].ExternalPort != services[j].ExternalPort {
			return services[i].ExternalPort < services[j].ExternalPort
		}
		return services[i].ServiceName < services[j].ServiceName
	})
	if *asJSON {
		raw, _ := json.MarshalIndent(map[string]any{
			"cluster":   target.Cluster,
			"connector": target.ConnectorIP,
			"services":  services,
		}, "", "  ")
		fmt.Println(string(raw))
		return nil
	}
	if len(services) == 0 {
		label := target.Cluster
		if label == "" {
			label = target.ConnectorIP
		}
		fmt.Printf("No lb-edge services allocated on %s.\n", label)
		return nil
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "SERVICE\tPORT\tPROTOCOL\tENDPOINT\tACCOUNT\tTLS\tBACKENDS")
	for _, svc := range services {
		tls := ""
		if svc.TLS {
			tls = "yes"
		}
		fmt.Fprintf(tw, "%s\t%d\t%s\t%s\t%s\t%s\t%s\n",
			svc.ServiceName,
			svc.ExternalPort,
			svc.Protocol,
			lbedge.Address(target.ConnectorIP, svc.ExternalPort),
			svc.Account,
			tls,
			strings.Join(svc.Backends, ","),
		)
	}
	return tw.Flush()
}

func cmdLBForward(args []string) error {
	fs := newFlagSet("lb forward")
	stateDir := fs.String("state-dir", "", "state directory (used when fencepostd is not running)")
	ipcSocket := fs.String("ipc-socket", "", "fencepostd IPC socket path")
	cluster := fs.String("cluster", "", "Strata cluster name (defaults to active cluster)")
	connectorAddr := fs.String("connector", "", "connector IPv4/host override")
	statusURL := fs.String("status-url", "", "direct connector status URL override (testing/advanced)")
	listenHost := fs.String("listen", "127.0.0.1", "local address to bind forwarded ports on")
	var portFlags commaListFlag
	fs.Var(&portFlags, "port", "lb-edge external port(s) to mirror on loopback (repeatable or comma-separated; default all)")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return errors.New("usage: fencepost lb forward [--port N[,N...]] [--listen 127.0.0.1] [--cluster <name>]")
	}
	target, err := resolveLBTarget(*cluster, *connectorAddr, *statusURL, *ipcSocket, *stateDir)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	snap, err := fetchLBSnapshot(ctx, target)
	cancel()
	if err != nil {
		return err
	}
	requested := make(map[int]bool)
	requestedList := make([]int, 0, len(portFlags))
	for _, raw := range portFlags {
		n, err := strconv.Atoi(strings.TrimSpace(raw))
		if err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("invalid --port %q", raw)
		}
		if !requested[n] {
			requested[n] = true
			requestedList = append(requestedList, n)
		}
	}
	selected := make([]lbedge.Service, 0, len(snap.Services))
	found := make(map[int]bool)
	for _, svc := range snap.Services {
		if len(requested) > 0 && !requested[svc.ExternalPort] {
			continue
		}
		if !svc.Valid() {
			continue
		}
		selected = append(selected, svc)
		found[svc.ExternalPort] = true
	}
	if len(requested) > 0 {
		missing := make([]int, 0)
		for _, p := range requestedList {
			if !found[p] {
				missing = append(missing, p)
			}
		}
		if len(missing) > 0 {
			return fmt.Errorf("lb-edge has no allocated service on port(s): %s", joinInts(missing))
		}
	}
	if len(selected) == 0 {
		return errors.New("no lb-edge services available to forward")
	}
	sort.Slice(selected, func(i, j int) bool { return selected[i].ExternalPort < selected[j].ExternalPort })
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	rec := lbedge.NewLocalForwarder(strings.TrimSpace(*listenHost), target.ConnectorIP, logger)
	defer rec.Close()
	rec.Update(selected)
	bound := rec.ActivePorts()
	if len(bound) == 0 {
		return errors.New("could not bind any local forwarding ports")
	}
	for _, svc := range selected {
		if !containsInt(bound, svc.ExternalPort) {
			continue
		}
		fmt.Printf("Forwarding %s -> %s (%s)\n",
			lbedge.Address(strings.TrimSpace(*listenHost), svc.ExternalPort),
			lbedge.Address(target.ConnectorIP, svc.ExternalPort),
			svc.ServiceName)
	}
	sigCtx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	<-sigCtx.Done()
	return nil
}

func joinInts(nums []int) string {
	parts := make([]string, len(nums))
	for i, n := range nums {
		parts[i] = strconv.Itoa(n)
	}
	return strings.Join(parts, ", ")
}

func containsInt(list []int, want int) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}
