package daemon

import (
	"context"
	"net"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/radryc/fencepost/pkg/api"
	"github.com/radryc/fencepost/pkg/client"
	"github.com/radryc/fencepost/pkg/keys"
)

func dnsQueryA(t *testing.T, resolver interface{ Handle([]byte) []byte }, name string) string {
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
	raw, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	resp := resolver.Handle(raw)
	if resp == nil {
		t.Fatalf("%s: nil response", name)
	}
	var p dnsmessage.Parser
	if _, err := p.Start(resp); err != nil {
		t.Fatal(err)
	}
	if _, err := p.AllQuestions(); err != nil {
		t.Fatal(err)
	}
	answers, err := p.AllAnswers()
	if err != nil {
		t.Fatal(err)
	}
	for _, ans := range answers {
		if a, ok := ans.Body.(*dnsmessage.AResource); ok {
			return net.IPv4(a.A[0], a.A[1], a.A[2], a.A[3]).String()
		}
	}
	return ""
}

func registerConnectorNode(t *testing.T, admin *client.AdminClient, controlURL, cluster string) *api.RegisterResponse {
	t.Helper()
	ctx := context.Background()
	key, err := admin.CreateAuthKey(ctx, "acme", api.CreateAuthKeyRequest{
		Reusable: true, Tags: []string{"tag:strata-cluster"}, ClusterName: cluster, TTLSeconds: 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	id, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	res, err := client.New(controlURL, id).Register(ctx, &api.RegisterRequest{
		NodeID:        id.NodeID,
		Hostname:      "connector-" + cluster,
		MachineKey:    id.MachinePublic,
		NodeKey:       id.NodePublic,
		DiscoKey:      id.DiscoPublic,
		OS:            api.OSK8s,
		ClusterName:   cluster,
		Tags:          []string{"tag:strata-cluster"},
		AuthKey:       key.Key,
		ClientVersion: "strata-test",
	})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestDaemonStrataClustersAndMagicDNSSelection(t *testing.T) {
	controlURL, admin, token := startControl(t, 5)
	dir := t.TempDir()
	enrollNode(t, controlURL, token, dir, "laptop")
	dev := registerConnectorNode(t, admin, controlURL, "strata-dev")
	prod := registerConnectorNode(t, admin, controlURL, "prod-eu")

	opts := meshOptions(dir)
	opts.SocketPath = filepath.Join(t.TempDir(), "fencepostd.sock")
	opts.Logger = quietLogger()
	opts.PQRotationInterval = -1
	d, err := New(opts)
	if err != nil {
		t.Fatalf("daemon.New: %v", err)
	}
	runCtx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		_ = d.Run(runCtx)
		close(done)
	}()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
	}()
	sock := opts.SocketPath

	waitFor(t, "two Strata clusters discovered", func() bool {
		resp := tryIPCStatus(sock)
		return resp != nil && resp.OK && resp.Status != nil && len(resp.Status.StrataClusters) == 2 && resp.Status.ActiveCluster != ""
	})
	st := tryIPCStatus(sock).Status
	if st.StrataClusters[0].Name != "prod-eu" || st.StrataClusters[0].IPv4 != prod.IPv4 {
		t.Fatalf("clusters = %+v", st.StrataClusters)
	}
	// No policy default: first sorted cluster (prod-eu) is active.
	if st.ActiveCluster != "prod-eu" {
		t.Fatalf("default active cluster = %q", st.ActiveCluster)
	}

	resp := ipcCallReq(t, sock, api.IPCRequest{Command: api.IPCCommandStrataUse, Target: "strata-dev"})
	if !resp.OK || resp.Status == nil || resp.Status.ActiveCluster != "strata-dev" {
		t.Fatalf("strata use response = %+v", resp)
	}
	// Use the live resolver through a fresh IPC status and query MagicDNS.
	waitFor(t, "active cluster persisted to config", func() bool {
		cfg, err := client.LoadConfig(client.Paths(dir).ConfigPath)
		return err == nil && cfg.ActiveCluster == "strata-dev"
	})
	// The daemon's resolver should now map *.strata.local to strata-dev and
	// per-cluster *.strata.internal names to each connector.
	if got := dnsQueryA(t, d.Resolver(), "guardian.strata.local."); got != dev.IPv4 {
		t.Fatalf("guardian.strata.local = %q, want %q", got, dev.IPv4)
	}
	if got := dnsQueryA(t, d.Resolver(), "8080.lb.strata.local."); got != dev.IPv4 {
		t.Fatalf("8080.lb.strata.local = %q, want %q", got, dev.IPv4)
	}
	if got := dnsQueryA(t, d.Resolver(), "monofs-router.prod-eu.strata.internal."); got != prod.IPv4 {
		t.Fatalf("prod cluster service = %q, want %q", got, prod.IPv4)
	}
	// Unknown cluster rejected and selection unchanged.
	resp = ipcCallReq(t, sock, api.IPCRequest{Command: api.IPCCommandStrataUse, Target: "missing"})
	if resp.OK {
		t.Fatalf("strata use missing succeeded: %+v", resp)
	}
	resp = ipcCallReq(t, sock, api.IPCRequest{Command: api.IPCCommandStatus})
	if resp.Status == nil || resp.Status.ActiveCluster != "strata-dev" {
		t.Fatalf("active cluster changed on error: %+v", resp.Status)
	}
}

func TestDaemonPublishesAdvertiseEndpoints(t *testing.T) {
	controlURL, _, token := startControl(t, 3)
	dir := t.TempDir()
	enrollNode(t, controlURL, token, dir, "connector-endpoints")
	opts := meshOptions(dir)
	opts.PQRotationInterval = -1
	opts.AdvertiseEndpoints = []string{"203.0.113.10:41820"}
	sock, stop := startTestDaemon(t, opts)
	defer stop()
	waitFor(t, "advertised endpoint published", func() bool {
		resp := tryIPCStatus(sock)
		if resp == nil || resp.Status == nil {
			return false
		}
		for _, ep := range resp.Status.Endpoints {
			if ep == "203.0.113.10:41820" {
				return true
			}
		}
		return false
	})
}
