package daemon

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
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

func testIPCSocket(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		var b [8]byte
		_, _ = rand.Read(b[:])
		return `\\.\pipe\fencepost-test-` + hex.EncodeToString(b[:])
	}
	return filepath.Join(t.TempDir(), "fencepostd.sock")
}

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

func ipcCallReq(t *testing.T, sock string, req api.IPCRequest) *api.IPCResponse {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	resp, err := ipc.Call(ctx, "unix", sock, req)
	if err != nil {
		t.Fatalf("ipc %s: %v", req.Command, err)
	}
	return resp
}

func ipcCall(t *testing.T, sock, command string) *api.IPCResponse {
	t.Helper()
	return ipcCallReq(t, sock, api.IPCRequest{Command: command})
}

func eventTypes(events []api.DaemonEvent) []string {
	out := make([]string, len(events))
	for i, ev := range events {
		out[i] = ev.Type
	}
	return out
}

func hasEvent(events []api.DaemonEvent, typ string) bool {
	for _, ev := range events {
		if ev.Type == typ {
			return true
		}
	}
	return false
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

	sock := testIPCSocket(t)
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

	// Initial connection publishes a connected event for optional UI helpers.
	evResp := ipcCallReq(t, sock, api.IPCRequest{Command: api.IPCCommandEvents})
	if !evResp.OK || evResp.EventCursor == 0 || len(evResp.Events) == 0 {
		t.Fatalf("initial events = %+v", evResp)
	}
	if !hasEvent(evResp.Events, api.DaemonEventConnected) {
		t.Fatalf("initial events missing connected: %v", eventTypes(evResp.Events))
	}
	if evResp.Events[0].Severity == "" || evResp.Events[0].Action != "status" {
		t.Fatalf("connected event fields = %+v", evResp.Events[0])
	}
	cursor := evResp.EventCursor
	// Polling with the cursor returns no duplicates.
	evAgain := ipcCallReq(t, sock, api.IPCRequest{Command: api.IPCCommandEvents, Since: cursor})
	if !evAgain.OK || len(evAgain.Events) != 0 || evAgain.EventCursor != cursor {
		t.Fatalf("events since cursor = %+v", evAgain)
	}

	// A new node appears; an explicit IPC sync picks it up immediately and
	// MeshDNS resolves it from the refreshed netmap.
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
	if !downResp.OK || downResp.Status == nil || downResp.Status.Connected || downResp.Status.MeshRunning || downResp.Status.DataPlaneActive || downResp.Status.DNSRunning {
		t.Fatalf("ipc down = %+v status=%+v", downResp, downResp.Status)
	}
	// Sync while suspended is rejected rather than silently reconnecting.
	if syncDown := ipcCall(t, sock, api.IPCCommandSync); syncDown.OK || !strings.Contains(syncDown.Error, "VPN is down") {
		t.Fatalf("sync while down = %+v", syncDown)
	}
	// Up reconnects the daemon and restores control-plane/MeshDNS state.
	upAgain := ipcCall(t, sock, api.IPCCommandUp)
	if !upAgain.OK || upAgain.Status == nil || !upAgain.Status.Connected || !upAgain.Status.DNSRunning {
		t.Fatalf("ipc up after down = %+v status=%+v", upAgain, upAgain.Status)
	}
	waitFor(t, "DNS restored after reconnect", func() bool {
		rcode, ips := queryDNS(t, upAgain.Status.DNSListenAddr, "beta.fp.internal.")
		return rcode == dnsmessage.RCodeSuccess && len(ips) == 1 && ips[0] == "100.120.0.2"
	})

	// Revoking the node is surfaced by the daemon and clears MeshDNS.
	if err := admin.DeleteNode(ctx, "acme", nodeA.id.NodeID); err != nil {
		t.Fatalf("revoke node: %v", err)
	}
	revokedResp := ipcCall(t, sock, api.IPCCommandSync)
	if revokedResp.OK || revokedResp.Status == nil || !revokedResp.Status.Revoked || revokedResp.Status.Connected {
		t.Fatalf("revoked status = %+v", revokedResp)
	}
	revEvents := ipcCallReq(t, sock, api.IPCRequest{Command: api.IPCCommandEvents, Since: cursor})
	if !revEvents.OK || !hasEvent(revEvents.Events, api.DaemonEventNodeRevoked) {
		t.Fatalf("revocation events = %+v (%v)", revEvents, eventTypes(revEvents.Events))
	}
	for _, ev := range revEvents.Events {
		if ev.Type == api.DaemonEventNodeRevoked && (ev.Severity != api.EventSeverityError || ev.Action != "status") {
			t.Fatalf("revoked event fields = %+v", ev)
		}
	}
	rcode, ips = queryDNS(t, revokedResp.Status.DNSListenAddr, "beta.fp.internal.")
	if rcode != dnsmessage.RCodeNameError || len(ips) != 0 {
		t.Fatalf("DNS after revoke: rcode=%v ips=%v", rcode, ips)
	}

	// Repeated syncs after revocation do not spam duplicate security events.
	revCursor := revEvents.EventCursor
	_ = ipcCall(t, sock, api.IPCCommandSync)
	dup := ipcCallReq(t, sock, api.IPCRequest{Command: api.IPCCommandEvents, Since: revCursor})
	if len(dup.Events) != 0 {
		t.Fatalf("duplicate revocation events = %v", eventTypes(dup.Events))
	}

	if err := stopDaemon(); err != nil {
		t.Fatalf("daemon Run returned: %v", err)
	}
	if tryIPCStatus(sock) != nil {
		t.Fatal("IPC socket still present after daemon stop")
	}
}

func TestDaemonUnenrolledAndLateEnrollment(t *testing.T) {
	stateDir := t.TempDir()
	sock := testIPCSocket(t)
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
	// unreachable control URL so the daemon serves cached MeshDNS offline.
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
		Domain: api.DefaultDomain, MeshDNSIP: api.DefaultMeshDNSIP, Enrolled: true,
	}); err != nil {
		t.Fatal(err)
	}
	nm := &api.Netmap{
		ETag: "7:0:0", NetmapVersion: 7,
		Network:   api.NetworkInfo{ID: "default", Name: "default", CIDR: api.DefaultCIDR, Domain: api.DefaultDomain},
		Self:      api.NodeView{ID: id.NodeID, Hostname: "alpha", IPv4: "100.120.0.1"},
		Peers:     []api.NodeView{{ID: "n2", Hostname: "beta", IPv4: "100.120.0.2"}},
		MeshDNSIP: api.DefaultMeshDNSIP, HeartbeatIntervalSeconds: 120,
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

func TestDaemonSecurityAndCacheEvents(t *testing.T) {
	d, err := New(Options{StateDir: t.TempDir(), Logger: quietLogger()})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	d.mu.Lock()
	d.status.Enrolled = true
	d.status.TenantID = "acme"
	d.status.Hostname = "alpha"
	d.status.IPv4 = "100.120.0.1"
	d.status.Connected = true
	d.mu.Unlock()

	keyErr := &api.Error{Status: 401, Code: "invalid_signature", Message: "signature verification failed"}
	if !d.markControlSecurityError(keyErr, now) {
		t.Fatal("expected key error to be classified as a security event")
	}
	d.markControlSecurityError(keyErr, now.Add(time.Second)) // duplicate must not add another event
	events, cursor := d.eventsSince(0)
	if len(events) != 1 || events[0].Type != api.DaemonEventKeyRejected || events[0].Severity != api.EventSeverityError || events[0].Action != "doctor" {
		t.Fatalf("key rejected events = %+v", events)
	}
	if st := d.Status(); !st.KeyRejected || st.Connected || st.Revoked {
		t.Fatalf("status after key rejection = %+v", st)
	}

	revErr := &api.Error{Status: 401, Code: "node_not_found", Message: "node is not registered", Revoked: true}
	if !d.markControlSecurityError(revErr, now.Add(2*time.Second)) {
		t.Fatal("expected revoked error to be classified as a security event")
	}
	d.markControlSecurityError(revErr, now.Add(3*time.Second))
	events, _ = d.eventsSince(cursor)
	if len(events) != 1 || events[0].Type != api.DaemonEventNodeRevoked || events[0].Severity != api.EventSeverityError || events[0].Action != "status" {
		t.Fatalf("revoked events = %+v", events)
	}
	if st := d.Status(); !st.Revoked || st.KeyRejected || st.Connected {
		t.Fatalf("status after revocation = %+v", st)
	}

	// A successful heartbeat after security recovery emits a new connected event.
	_, cursor = d.eventsSince(0)
	d.markHeartbeatSuccess(&api.HeartbeatResponse{NetmapVersion: 1, HeartbeatIntervalSeconds: 120}, now.Add(4*time.Second))
	events, _ = d.eventsSince(cursor)
	if len(events) != 1 || events[0].Type != api.DaemonEventConnected {
		t.Fatalf("recovery events = %+v", events)
	}
	if st := d.Status(); !st.Connected || st.Revoked || st.KeyRejected {
		t.Fatalf("status after recovery = %+v", st)
	}

	// A later network failure emits a single disconnected event.
	netErr := errors.New("dial tcp: no route to host")
	_, cursor = d.eventsSince(0)
	d.markHeartbeatError(netErr, now.Add(5*time.Second))
	d.markHeartbeatError(netErr, now.Add(6*time.Second))
	events, _ = d.eventsSince(cursor)
	if len(events) != 1 || events[0].Type != api.DaemonEventDisconnected || events[0].Severity != api.EventSeverityWarning {
		t.Fatalf("disconnect events = %+v", events)
	}
}

func TestDaemonCacheExpiredEvent(t *testing.T) {
	dir := t.TempDir()
	paths := client.Paths(dir)
	old := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	cfg := &client.Config{
		ControlURL: "http://127.0.0.1:1", TenantID: "acme", NetworkID: "default",
		NodeID: "n1", Hostname: "alpha", IPv4: "100.120.0.1", Enrolled: true,
		MaxOfflineCacheHours: 1, LastSync: old,
	}
	if err := client.SaveConfig(paths.ConfigPath, cfg); err != nil {
		t.Fatal(err)
	}
	d, err := New(Options{StateDir: dir, Logger: quietLogger()})
	if err != nil {
		t.Fatal(err)
	}
	d.updateCacheExpiry(old.Add(2 * time.Hour))
	if st := d.Status(); !st.CacheExpired || st.MaxOfflineCacheHours != 1 {
		t.Fatalf("status after cache expiry = %+v", st)
	}
	events, _ := d.eventsSince(0)
	if len(events) != 1 || events[0].Type != api.DaemonEventCacheExpired || events[0].Severity != api.EventSeverityWarning || events[0].Action != "sync" {
		t.Fatalf("cache expiry events = %+v", events)
	}
	// Repeated checks while still expired do not spam events.
	d.updateCacheExpiry(old.Add(3 * time.Hour))
	if events, _ := d.eventsSince(0); len(events) != 1 {
		t.Fatalf("duplicate cache expiry events = %+v", events)
	}
	// A fresh timestamp clears the expired flag without an extra event.
	d.mu.Lock()
	d.status.LastSync = timePtr(old.Add(3 * time.Hour))
	d.mu.Unlock()
	d.updateCacheExpiry(old.Add(3*time.Hour + time.Minute))
	if st := d.Status(); st.CacheExpired {
		t.Fatalf("cacheExpired not cleared: %+v", st)
	}
}

func TestDaemonDNSBindFailurePublishesDoctorWarning(t *testing.T) {
	occupied, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	d, err := New(Options{
		StateDir:     t.TempDir(),
		DNSListen:    occupied.LocalAddr().String(),
		PollInterval: 30 * time.Millisecond,
		Logger:       quietLogger(),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- d.Run(ctx) }()
	waitFor(t, "dns bind warning event", func() bool {
		events, _ := d.eventsSince(0)
		return hasEvent(events, api.DaemonEventDoctorWarning)
	})
	if st := d.Status(); st.DNSRunning {
		t.Fatalf("DNS reported running despite bind failure: %+v", st)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run returned: %v", err)
	}
}

func TestEventRingBoundedAndCursor(t *testing.T) {
	d, err := New(Options{StateDir: t.TempDir(), Logger: quietLogger()})
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	total := maxRecentEvents + 5
	for i := 0; i < total; i++ {
		d.recordEvent(base.Add(time.Duration(i)*time.Second), api.DaemonEventDisconnected, api.EventSeverityWarning, "x", "status")
	}
	events, cursor := d.eventsSince(0)
	if cursor != uint64(total) || len(events) != maxRecentEvents || events[0].Seq != 6 || events[len(events)-1].Seq != uint64(total) {
		t.Fatalf("ring/cursor = cursor %d len %d first %d last %d", cursor, len(events), events[0].Seq, events[len(events)-1].Seq)
	}
	tail, cursor2 := d.eventsSince(cursor - 1)
	if cursor2 != cursor || len(tail) != 1 || tail[0].Seq != cursor {
		t.Fatalf("tail events = %+v cursor=%d", tail, cursor2)
	}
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

func TestDaemonConcurrentStartDNSNoStatusClobber(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := pc.LocalAddr().String()
	_ = pc.Close()

	d, err := New(Options{
		StateDir:  t.TempDir(),
		DNSListen: addr,
		Logger:    quietLogger(),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer d.stopDNS()

	const callers = 10
	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(callers)
	for i := 0; i < callers; i++ {
		go func() {
			defer wg.Done()
			<-start
			d.startDNS(ctx)
		}()
	}
	close(start)
	wg.Wait()

	st := d.Status()
	if !st.DNSRunning || st.DNSListenAddr != addr || st.DNSLastError != "" {
		t.Fatalf("unexpected DNS status after concurrent startDNS: running=%v addr=%q want=%q err=%q",
			st.DNSRunning, st.DNSListenAddr, addr, st.DNSLastError)
	}
	d.stopDNS()
	st = d.Status()
	if st.DNSRunning || st.DNSListenAddr != "" || st.DNSLastError != "" {
		t.Fatalf("unexpected DNS status after stopDNS: %+v", st)
	}
}

func TestEvaluateReadiness(t *testing.T) {
	// Enrolled + Connected but DNS missing.
	st := api.DaemonStatus{Enrolled: true, Connected: true, DataPlaneActive: true}
	if ready, detail := evaluateReadiness(&st, true, true); ready || detail != "starting MeshDNS" {
		t.Fatalf("missing DNS = (%v, %q), want (false, starting MeshDNS)", ready, detail)
	}

	// DNS running, TUN missing.
	st = api.DaemonStatus{Enrolled: true, Connected: true, DNSRunning: true}
	if ready, detail := evaluateReadiness(&st, true, true); ready || detail != "configuring tunnel" {
		t.Fatalf("missing TUN = (%v, %q), want (false, configuring tunnel)", ready, detail)
	}

	// Active Strata connector with no path yet.
	st = api.DaemonStatus{
		Enrolled:        true,
		Connected:       true,
		DataPlaneActive: true,
		DNSRunning:      true,
		ActiveCluster:   "strata-dev",
		StrataClusters:  []api.StrataCluster{{Name: "strata-dev", ConnectorID: "conn-1"}},
		PeerList:        []api.DaemonPeer{{ID: "conn-1", Hostname: "connector", Path: "none"}},
	}
	if ready, detail := evaluateReadiness(&st, true, true); ready || !strings.Contains(detail, "strata-dev") {
		t.Fatalf("connector path=none = (%v, %q), want false mentioning strata-dev", ready, detail)
	}

	// Connector path established -> ready!
	st.PeerList[0].Path = "wan"
	if ready, detail := evaluateReadiness(&st, true, true); !ready || detail != "" {
		t.Fatalf("connector path=wan = (%v, %q), want (true, \"\")", ready, detail)
	}

	// No active cluster, peer path=none -> not ready.
	st.ActiveCluster = ""
	st.PeerList[0].Path = ""
	if ready, detail := evaluateReadiness(&st, true, true); ready || detail != "establishing peer paths..." {
		t.Fatalf("peer path empty = (%v, %q), want (false, establishing peer paths...)", ready, detail)
	}

	// Peer path=relay -> ready!
	st.PeerList[0].Path = "relay"
	if ready, detail := evaluateReadiness(&st, true, true); !ready || detail != "" {
		t.Fatalf("peer path=relay = (%v, %q), want (true, \"\")", ready, detail)
	}
}

func TestWaitIntervalFastSelfHealWhenDNSNotRunning(t *testing.T) {
	d, err := New(Options{
		StateDir:          t.TempDir(),
		DNSListen:         "127.0.0.1:0",
		HeartbeatInterval: 120 * time.Second,
		Logger:            quietLogger(),
	})
	if err != nil {
		t.Fatal(err)
	}
	d.mu.Lock()
	d.status.Enrolled = true
	d.status.Connected = true
	d.status.DNSRunning = false
	d.mu.Unlock()
	if got := d.waitInterval(); got != 3*time.Second {
		t.Fatalf("waitInterval with DNS not running = %v, want 3s", got)
	}
	d.mu.Lock()
	d.status.DNSRunning = true
	d.mu.Unlock()
	if got := d.waitInterval(); got != 120*time.Second {
		t.Fatalf("waitInterval with DNS running = %v, want 120s", got)
	}
}

func TestDaemonHeartbeatVersionBumpTriggersImmediateMapSync(t *testing.T) {
	ctx := context.Background()
	controlURL, _, token := startControl(t, 5)
	stateDir := t.TempDir()
	enrollNode(t, controlURL, token, stateDir, "alpha")

	d, err := New(Options{
		StateDir:           stateDir,
		DNSListen:          "off",
		TUNName:            "off",
		HeartbeatInterval:  2 * time.Minute,
		MapRefreshInterval: 5 * time.Minute,
		Logger:             quietLogger(),
	})
	if err != nil {
		t.Fatalf("daemon.New: %v", err)
	}
	if err := d.refresh(ctx, true); err != nil {
		t.Fatalf("initial refresh: %v", err)
	}
	initial := d.Status()
	if initial.Peers != 0 || initial.NetmapVersion == 0 {
		t.Fatalf("initial status unexpected: peers=%d version=%d etag=%s", initial.Peers, initial.NetmapVersion, initial.ETag)
	}

	// Register a second node on the control plane to bump NetmapVersion while
	// MapRefreshInterval (5m) has barely elapsed.
	registerExtraNode(t, controlURL, token, "beta")

	// With forceMap=false, refresh MUST detect NetmapVersion change before
	// markHeartbeatSuccess overwrites it and immediately pull the new netmap.
	if err := d.refresh(ctx, false); err != nil {
		t.Fatalf("second refresh: %v", err)
	}
	after := d.Status()
	if after.Peers != 1 {
		t.Fatalf("after version bump: peers=%d (etag=%s, ver=%d->%d), want 1",
			after.Peers, after.ETag, initial.NetmapVersion, after.NetmapVersion)
	}
	if after.NetmapVersion <= initial.NetmapVersion {
		t.Fatalf("NetmapVersion did not advance: %d -> %d", initial.NetmapVersion, after.NetmapVersion)
	}
	if after.ETag == initial.ETag {
		t.Fatalf("ETag remained stale at %s after version bump", after.ETag)
	}
}
