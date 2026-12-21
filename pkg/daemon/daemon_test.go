package daemon

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/radryc/fencepost/pkg/api"
	"github.com/radryc/fencepost/pkg/client"
	"github.com/radryc/fencepost/pkg/control"
	"github.com/radryc/fencepost/pkg/ipc"
	"github.com/radryc/fencepost/pkg/keys"
	"github.com/radryc/fencepost/pkg/store"
)

func intPtr(v int) *int { return &v }

func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
}

func startControl(t *testing.T, maxEndpoints int) (string, *client.AdminClient, string) {
	t.Helper()
	cfg := control.DefaultConfig()
	cfg.AdminToken = "daemon-test-admin"
	srv := control.NewServer(cfg, store.NewMemory())
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)
	admin := client.NewAdmin(ts.URL, cfg.AdminToken)
	ctx := context.Background()
	if _, err := admin.CreateTenant(ctx, api.CreateTenantRequest{
		Slug: "acme", Name: "Acme", MaxEndpoints: intPtr(maxEndpoints),
	}); err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	inv, err := admin.CreateInvite(ctx, "acme", api.CreateInviteRequest{MaxUses: 10})
	if err != nil {
		t.Fatalf("create invite: %v", err)
	}
	return ts.URL, admin, inv.Token
}

type enrolledNode struct {
	id  *keys.Identity
	cfg *client.Config
	res *api.RegisterResponse
}

func enrollNode(t *testing.T, controlURL, token, stateDir, hostname string) enrolledNode {
	t.Helper()
	ctx := context.Background()
	id, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	paths := client.Paths(stateDir)
	if err := keys.Save(paths.KeysPath, id); err != nil {
		t.Fatal(err)
	}
	cl := client.New(controlURL, id)
	res, err := cl.Register(ctx, &api.RegisterRequest{
		Hostname:      hostname,
		MachineKey:    id.MachinePublic,
		NodeKey:       id.NodePublic,
		DiscoKey:      id.DiscoPublic,
		NodeID:        id.NodeID,
		OS:            api.OSLinux,
		ClientVersion: "daemon-test",
		InviteToken:   token,
	})
	if err != nil {
		t.Fatalf("register %s: %v", hostname, err)
	}
	cfg := &client.Config{
		ControlURL:               controlURL,
		TenantID:                 res.TenantID,
		NetworkID:                res.NetworkID,
		NodeID:                   res.NodeID,
		Hostname:                 res.Hostname,
		IPv4:                     res.IPv4,
		Domain:                   res.Domain,
		Enrolled:                 true,
		HeartbeatIntervalSeconds: res.HeartbeatIntervalSeconds,
		MaxOfflineCacheHours:     res.MaxOfflineCacheHours,
	}
	if err := client.SaveConfig(paths.ConfigPath, cfg); err != nil {
		t.Fatal(err)
	}
	return enrolledNode{id: id, cfg: cfg, res: res}
}

func registerExtraNode(t *testing.T, controlURL, token, hostname string) *api.RegisterResponse {
	t.Helper()
	res, err := client.New(controlURL, nil).Register(context.Background(), func() *api.RegisterRequest {
		id, err := keys.Generate()
		if err != nil {
			t.Fatal(err)
		}
		return &api.RegisterRequest{
			Hostname:      hostname,
			MachineKey:    id.MachinePublic,
			NodeKey:       id.NodePublic,
			DiscoKey:      id.DiscoPublic,
			NodeID:        id.NodeID,
			OS:            api.OSLinux,
			ClientVersion: "daemon-test",
			InviteToken:   token,
		}
	}())
	if err != nil {
		t.Fatalf("register %s: %v", hostname, err)
	}
	return res
}

func waitFor(t *testing.T, what string, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func ipcCall(t *testing.T, sock, command string) *api.IPCResponse {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	resp, err := ipc.Call(ctx, "unix", sock, api.IPCRequest{Command: command})
	if err != nil {
		t.Fatalf("ipc %s: %v", command, err)
	}
	return resp
}

func tryIPCStatus(sock string) *api.IPCResponse {
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	resp, err := ipc.Call(ctx, "unix", sock, api.IPCRequest{Command: api.IPCCommandStatus})
	if err != nil {
		return nil
	}
	return resp
}

func queryDNS(t *testing.T, addr, name string) (dnsmessage.RCode, []string) {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x4242, RecursionDesired: true})
	if err := b.StartQuestions(); err != nil {
		t.Fatal(err)
	}
	if err := b.Question(dnsmessage.Question{
		Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET,
	}); err != nil {
		t.Fatal(err)
	}
	query, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialTimeout("udp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial dns %s: %v", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write(query); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read dns response: %v", err)
	}
	var p dnsmessage.Parser
	hdr, err := p.Start(buf[:n])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.AllQuestions(); err != nil {
		t.Fatal(err)
	}
	answers, err := p.AllAnswers()
	if err != nil {
		t.Fatal(err)
	}
	var ips []string
	for _, ans := range answers {
		if a, ok := ans.Body.(*dnsmessage.AResource); ok {
			ips = append(ips, net.IPv4(a.A[0], a.A[1], a.A[2], a.A[3]).String())
		}
	}
	return hdr.RCode, ips
}

func TestDaemonSyncDNSAndRevocation(t *testing.T) {
	ctx := context.Background()
	controlURL, admin, token := startControl(t, 5)
	stateDir := t.TempDir()
	nodeA := enrollNode(t, controlURL, token, stateDir, "alpha")
	nodeB := enrollNode(t, controlURL, token, t.TempDir(), "beta")
	if nodeA.res.IPv4 != "100.120.0.1" || nodeB.res.IPv4 != "100.120.0.2" {
		t.Fatalf("unexpected IPs A=%s B=%s", nodeA.res.IPv4, nodeB.res.IPv4)
	}

	sock := filepath.Join(t.TempDir(), "fencepostd.sock")
	d, err := New(Options{
		StateDir:           stateDir,
		SocketPath:         sock,
		DNSListen:          "127.0.0.1:0",
		HeartbeatInterval:  60 * time.Millisecond,
		MapRefreshInterval: 60 * time.Millisecond,
		PollInterval:       60 * time.Millisecond,
		Logger:             quietLogger(),
	})
	if err != nil {
		t.Fatalf("daemon.New: %v", err)
	}
	runCtx, cancel := context.WithCancel(ctx)
	var runErr error
	runDone := make(chan struct{})
	go func() {
		runErr = d.Run(runCtx)
		close(runDone)
	}()
	stopDaemon := func() error {
		cancel()
		select {
		case <-runDone:
			return runErr
		case <-time.After(3 * time.Second):
			return errors.New("daemon did not stop")
		}
	}
	defer func() { _ = stopDaemon() }()

	waitFor(t, "daemon enrolled and synced", func() bool {
		resp := tryIPCStatus(sock)
		if resp == nil || !resp.OK || resp.Status == nil {
			return false
		}
		st := resp.Status
		return st.Enrolled && st.Connected && st.LastSync != nil && st.LastHeartbeat != nil &&
			st.Peers == 1 && st.NetmapVersion > 0 && st.DNSRunning && st.DNSListenAddr != ""
	})
	st := ipcCall(t, sock, api.IPCCommandStatus).Status
	if st.TenantID != "acme" || st.NodeID != nodeA.res.NodeID || st.IPv4 != "100.120.0.1" || st.Hostname != "alpha" {
		t.Fatalf("daemon status identity = %+v", st)
	}
	if len(st.PeerList) != 1 || st.PeerList[0].Hostname != "beta" || st.PeerList[0].IPv4 != "100.120.0.2" {
		t.Fatalf("peer list = %+v", st.PeerList)
	}
	rcode, ips := queryDNS(t, st.DNSListenAddr, "beta.fp.internal.")
	if rcode != dnsmessage.RCodeSuccess || len(ips) != 1 || ips[0] != "100.120.0.2" {
		t.Fatalf("DNS beta answer: rcode=%v ips=%v", rcode, ips)
	}

	// A new node appears; an explicit IPC sync picks it up immediately and
	// MagicDNS resolves it from the refreshed netmap.
	gamma := registerExtraNode(t, controlURL, token, "gamma")
	if gamma.IPv4 != "100.120.0.3" {
		t.Fatalf("gamma IP = %s", gamma.IPv4)
	}
	syncResp := ipcCall(t, sock, api.IPCCommandSync)
	if !syncResp.OK || syncResp.Status == nil || syncResp.Status.Peers != 2 {
		t.Fatalf("ipc sync = %+v", syncResp)
	}
	rcode, ips = queryDNS(t, syncResp.Status.DNSListenAddr, "gamma.fp.internal.")
	if rcode != dnsmessage.RCodeSuccess || len(ips) != 1 || ips[0] != "100.120.0.3" {
		t.Fatalf("DNS gamma answer: rcode=%v ips=%v", rcode, ips)
	}

	// The cached netmap is persisted for offline daemon restarts.
	if cached, err := client.LoadCache(client.Paths(stateDir).CachePath); err != nil || cached == nil || len(cached.Peers) != 2 {
		t.Fatalf("cached netmap = %+v, err=%v", cached, err)
	}

	upResp := ipcCall(t, sock, api.IPCCommandUp)
	if !upResp.OK || !strings.Contains(upResp.Message, "inactive") {
		t.Fatalf("ipc up = %+v", upResp)
	}
	downResp := ipcCall(t, sock, api.IPCCommandDown)
	if downResp.OK || downResp.Error == "" {
		t.Fatalf("ipc down = %+v", downResp)
	}

	// Revoking the node is surfaced by the daemon and clears MagicDNS.
	if err := admin.DeleteNode(ctx, "acme", nodeA.id.NodeID); err != nil {
		t.Fatalf("revoke node: %v", err)
	}
	revokedResp := ipcCall(t, sock, api.IPCCommandSync)
	if revokedResp.OK || revokedResp.Status == nil || !revokedResp.Status.Revoked || revokedResp.Status.Connected {
		t.Fatalf("revoked status = %+v", revokedResp)
	}
	rcode, ips = queryDNS(t, revokedResp.Status.DNSListenAddr, "beta.fp.internal.")
	if rcode != dnsmessage.RCodeNameError || len(ips) != 0 {
		t.Fatalf("DNS after revoke: rcode=%v ips=%v", rcode, ips)
	}

	if err := stopDaemon(); err != nil {
		t.Fatalf("daemon Run returned: %v", err)
	}
	if _, err := net.Dial("unix", sock); err == nil {
		t.Fatal("IPC socket still present after daemon stop")
	}
}

func TestDaemonUnenrolledAndLateEnrollment(t *testing.T) {
	stateDir := t.TempDir()
	sock := filepath.Join(t.TempDir(), "fencepostd.sock")
	d, err := New(Options{
		StateDir:     stateDir,
		SocketPath:   sock,
		PollInterval: 40 * time.Millisecond,
		Logger:       quietLogger(),
	})
	if err != nil {
		t.Fatal(err)
	}
	runCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runDone := make(chan error, 1)
	go func() { runDone <- d.Run(runCtx) }()

	waitFor(t, "unenrolled daemon ipc", func() bool {
		resp := tryIPCStatus(sock)
		return resp != nil && resp.OK && resp.Status != nil && !resp.Status.Enrolled
	})
	st := ipcCall(t, sock, api.IPCCommandStatus).Status
	if st.DNSRunning || !strings.Contains(st.DataPlane, "inactive") {
		t.Fatalf("unenrolled status = %+v", st)
	}
	if resp := ipcCall(t, sock, "nope"); resp.OK || !strings.Contains(resp.Error, "unknown") {
		t.Fatalf("unknown command response = %+v", resp)
	}

	// Enroll the node while the daemon is already running; the poll loop picks
	// up the new config without a restart.
	controlURL, _, token := startControl(t, 2)
	enrolled := enrollNode(t, controlURL, token, stateDir, "late")
	waitFor(t, "daemon late enrollment", func() bool {
		resp := tryIPCStatus(sock)
		return resp != nil && resp.OK && resp.Status != nil && resp.Status.Enrolled && resp.Status.Connected &&
			resp.Status.NodeID == enrolled.res.NodeID && resp.Status.Peers == 0
	})

	cancel()
	select {
	case err := <-runDone:
		if err != nil {
			t.Fatalf("Run returned: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("daemon did not stop")
	}
}

func TestDaemonCacheRestoreAtStartup(t *testing.T) {
	// Pre-populate a valid config, keys, and netmap cache, but point at an
	// unreachable control URL so the daemon serves cached MagicDNS offline.
	stateDir := t.TempDir()
	paths := client.Paths(stateDir)
	id, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if err := keys.Save(paths.KeysPath, id); err != nil {
		t.Fatal(err)
	}
	if err := client.SaveConfig(paths.ConfigPath, &client.Config{
		ControlURL: "http://127.0.0.1:1", TenantID: "acme", NetworkID: "default",
		NodeID: id.NodeID, Hostname: "alpha", IPv4: "100.120.0.1",
		Domain: api.DefaultDomain, MagicDNSIP: api.DefaultMagicDNSIP, Enrolled: true,
	}); err != nil {
		t.Fatal(err)
	}
	nm := &api.Netmap{
		ETag: "7:0:0", NetmapVersion: 7,
		Network:    api.NetworkInfo{ID: "default", Name: "default", CIDR: api.DefaultCIDR, Domain: api.DefaultDomain},
		Self:       api.NodeView{ID: id.NodeID, Hostname: "alpha", IPv4: "100.120.0.1"},
		Peers:      []api.NodeView{{ID: "n2", Hostname: "beta", IPv4: "100.120.0.2"}},
		MagicDNSIP: api.DefaultMagicDNSIP, HeartbeatIntervalSeconds: 120,
	}
	if err := client.SaveCache(paths.CachePath, nm); err != nil {
		t.Fatal(err)
	}
	d, err := New(Options{StateDir: stateDir, DNSListen: "127.0.0.1:0", Logger: quietLogger()})
	if err != nil {
		t.Fatal(err)
	}
	st := d.Status()
	if !st.Enrolled || st.Peers != 1 || st.ETag != "7:0:0" || st.NetmapVersion != 7 {
		t.Fatalf("restored status = %+v", st)
	}
	// The resolver was populated before any network call.
	resp := d.Resolver().Handle(mustQuery(t, "beta.fp.internal."))
	if resp == nil {
		t.Fatal("resolver returned nil for cached peer")
	}
	var p dnsmessage.Parser
	if _, err := p.Start(resp); err != nil {
		t.Fatal(err)
	}
	if _, err := p.AllQuestions(); err != nil {
		t.Fatal(err)
	}
	answers, err := p.AllAnswers()
	if err != nil || len(answers) != 1 {
		t.Fatalf("cached DNS answers = %+v, err=%v", answers, err)
	}

	// refresh against the unreachable control plane keeps the cache served.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := d.refresh(ctx, false); err == nil {
		t.Fatal("expected refresh against unreachable control URL to fail")
	}
	st = d.Status()
	if !st.Enrolled || st.Connected || st.LastError == "" || st.Peers != 1 {
		t.Fatalf("status after failed refresh = %+v", st)
	}
}

func mustQuery(t *testing.T, name string) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 1})
	if err := b.StartQuestions(); err != nil {
		t.Fatal(err)
	}
	if err := b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}); err != nil {
		t.Fatal(err)
	}
	raw, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestNewDefaultsAndInvalidState(t *testing.T) {
	// New should succeed with an empty state dir and produce baseline status.
	d, err := New(Options{StateDir: t.TempDir(), DNSListen: "off", Logger: quietLogger()})
	if err != nil {
		t.Fatal(err)
	}
	st := d.Status()
	if st.Version == "" || st.Enrolled || st.DNSRunning || st.DataPlane != DataPlaneInactive {
		t.Fatalf("baseline status = %+v", st)
	}
	// A corrupt config makes refresh fail but keeps the daemon alive.
	stateDir := t.TempDir()
	paths := client.Paths(stateDir)
	if err := os.WriteFile(paths.ConfigPath, []byte("{not-yaml: ["), 0o600); err != nil {
		t.Fatal(err)
	}
	d2, err := New(Options{StateDir: stateDir, Logger: quietLogger()})
	if err != nil {
		t.Fatal(err)
	}
	err = d2.refresh(context.Background(), false)
	if err == nil {
		t.Fatal("expected corrupt config refresh error")
	}
	if st := d2.Status(); st.LastError == "" {
		t.Fatalf("corrupt config did not set LastError: %+v", st)
	}
	var apiErr *api.Error
	if errors.As(err, &apiErr) {
		t.Fatalf("unexpected api error for corrupt config: %v", err)
	}
}
