package connector

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	wgtun "golang.zx2c4.com/wireguard/tun"

	"github.com/radryc/fencepost/pkg/api"
	"github.com/radryc/fencepost/pkg/client"
	"github.com/radryc/fencepost/pkg/control"
	"github.com/radryc/fencepost/pkg/lbedge"
	"github.com/radryc/fencepost/pkg/store"
)

func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
}

type listenerTable struct {
	mu  sync.Mutex
	lns map[int]net.Listener
}

func newListenerTable() *listenerTable {
	return &listenerTable{lns: make(map[int]net.Listener)}
}

func (t *listenerTable) Listen(port int) (net.Listener, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	t.mu.Lock()
	if old := t.lns[port]; old != nil && port != 0 {
		// Keep the first listener for fixed ports; dynamic tests may reuse a
		// port key from a previous update, which is replaced after reconcile.
	}
	t.lns[port] = ln
	t.mu.Unlock()
	return ln, nil
}

func (t *listenerTable) Addr(port int) string {
	t.mu.Lock()
	defer t.mu.Unlock()
	ln := t.lns[port]
	if ln == nil {
		return ""
	}
	return ln.Addr().String()
}

func TestGatewayHostRoutingStatusAndIngress(t *testing.T) {
	lbBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "lb host=%s path=%s", r.Host, r.URL.Path)
	}))
	defer lbBackend.Close()
	lbHost, lbPortStr, _ := net.SplitHostPort(strings.TrimPrefix(lbBackend.URL, "http://"))
	lbPort := mustAtoi(t, lbPortStr)

	ingress := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "ingress host=%s", r.Host)
	}))
	defer ingress.Close()
	ingressHost := strings.TrimPrefix(ingress.URL, "http://")

	table := newListenerTable()
	gw, err := NewGateway(GatewayOptions{
		Listen:      table.Listen,
		LBDialHost:  lbHost,
		IngressHost: ingressHost,
		Reserved:    map[int]bool{80: true, 443: true},
		Logger:      quietLogger(),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := gw.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer gw.Close()
	gw.UpdateServices([]lbedge.Service{{
		ServiceName: "web", ExternalPort: lbPort, Protocol: "tcp", Account: "acme", TLS: false,
	}})
	httpAddr := table.Addr(80)
	if httpAddr == "" {
		t.Fatal("port 80 listener not registered")
	}

	// Status endpoint over the VPN HTTP listener.
	resp, err := http.Get("http://" + httpAddr + StatusPath)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(raw), `"serviceName":"web"`) {
		t.Fatalf("status response = %d %s", resp.StatusCode, raw)
	}

	// Host header for an lb-edge service routes into the lb-edge proxy target
	// while preserving the original Host header.
	req, _ := http.NewRequest(http.MethodGet, "http://"+httpAddr+"/hello", nil)
	req.Host = "web.lb.strata.local"
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if got := string(raw); got != "lb host=web.lb.strata.local path=/hello" {
		t.Fatalf("lb response = %q", got)
	}

	// Other Strata hosts fall through to the Ingress controller.
	req, _ = http.NewRequest(http.MethodGet, "http://"+httpAddr+"/", nil)
	req.Host = "guardian.strata.local"
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if got := string(raw); got != "ingress host=guardian.strata.local" {
		t.Fatalf("ingress response = %q", got)
	}
	// Dynamic lb-edge listener is active on its external port.
	if ports := gw.ActiveDynamicPorts(); len(ports) != 1 || ports[0] != lbPort {
		t.Fatalf("dynamic ports = %v, want [%d]", ports, lbPort)
	}
}

func TestGatewaySNIPassthroughForTLSService(t *testing.T) {
	tlsBackend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "secure host=%s", r.Host)
	}))
	tlsBackend.StartTLS()
	defer tlsBackend.Close()
	host, portStr, _ := net.SplitHostPort(strings.TrimPrefix(tlsBackend.URL, "https://"))
	port := mustAtoi(t, portStr)

	table := newListenerTable()
	gw, err := NewGateway(GatewayOptions{
		Listen:     table.Listen,
		LBDialHost: host,
		// Unreachable ingress fallback is fine; this test expects lb routing.
		IngressHost: "127.0.0.1:1",
		Reserved:    map[int]bool{80: true, 443: true},
		Logger:      quietLogger(),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := gw.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer gw.Close()
	gw.UpdateServices([]lbedge.Service{{
		ServiceName: "secure", ExternalPort: port, Protocol: "tcp", TLS: true, Account: "acme",
	}})
	addr := table.Addr(443)
	if addr == "" {
		t.Fatal("port 443 listener not registered")
	}
	conn, err := tls.Dial("tcp", addr, &tls.Config{
		ServerName:         "secure.lb.strata.local",
		InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatalf("TLS dial through SNI gateway: %v", err)
	}
	defer conn.Close()
	_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: secure.lb.strata.local\r\nConnection: close\r\n\r\n")
	raw, _ := io.ReadAll(conn)
	if !strings.Contains(string(raw), "secure host=secure.lb.strata.local") {
		t.Fatalf("TLS backend response = %q", raw)
	}
}

func TestGatewayPollsRegistryAndFiltersAccount(t *testing.T) {
	table := newListenerTable()
	registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/services" {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, `{"services":[
			{"service_name":"api","external_port":10001,"protocol":"tcp","account":"acme"},
			{"service_name":"other","external_port":10002,"protocol":"tcp","account":"beta"}
		]}`)
	}))
	defer registry.Close()
	gw, err := NewGateway(GatewayOptions{
		Listen:       table.Listen,
		LBDialHost:   "127.0.0.1",
		IngressHost:  "127.0.0.1:1",
		Reserved:     map[int]bool{80: true, 443: true},
		LBRegistry:   lbedge.NewRegistryClient(registry.URL, "", nil),
		LBAccount:    "acme",
		PollInterval: 20 * time.Millisecond,
		Logger:       quietLogger(),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := gw.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer gw.Close()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		services := gw.Services()
		if len(services) == 1 && services[0].ServiceName == "api" {
			if ports := gw.ActiveDynamicPorts(); len(ports) != 1 || ports[0] != 10001 {
				t.Fatalf("dynamic ports = %v", ports)
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("registry services not reconciled: %+v (err=%q)", gw.Services(), gw.LastRegistryError())
}

func TestFileAndK8sSecretStateStores(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	fileStore := FileStateStore{Path: dir + "/state.json"}
	if raw, err := fileStore.Load(ctx); err != nil || raw != nil {
		t.Fatalf("missing file load = %q, %v", raw, err)
	}
	payload := []byte(`{"keys":{"machinePrivate":"a"}}`)
	if err := fileStore.Save(ctx, payload); err != nil {
		t.Fatal(err)
	}
	if raw, err := fileStore.Load(ctx); err != nil || string(raw) != string(payload) {
		t.Fatalf("file load = %q, %v", raw, err)
	}

	var mu sync.Mutex
	stored := map[string]string{}
	methods := []string{}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer pod-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		methods = append(methods, r.Method+" "+r.URL.Path)
		secretURL := "/api/v1/namespaces/strata/secrets/fencepost-state"
		switch {
		case r.Method == http.MethodGet && r.URL.Path == secretURL:
			raw, ok := stored["doc"]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]string{"state.json": raw}})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/namespaces/strata/secrets":
			var body struct {
				Data map[string]string `json:"data"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			stored["doc"] = body.Data["state.json"]
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{}`)
		case r.Method == http.MethodPut && r.URL.Path == secretURL:
			var body struct {
				Data map[string]string `json:"data"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			stored["doc"] = body.Data["state.json"]
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()
	ks := &K8sSecretStore{BaseURL: ts.URL, Namespace: "strata", Name: "fencepost-state", Token: "pod-token"}
	if raw, err := ks.Load(ctx); err != nil || raw != nil {
		t.Fatalf("missing secret load = %q, %v", raw, err)
	}
	first := []byte("state-v1")
	if err := ks.Save(ctx, first); err != nil {
		t.Fatalf("create secret: %v", err)
	}
	if raw, err := ks.Load(ctx); err != nil || string(raw) != string(first) {
		t.Fatalf("load created secret = %q, %v", raw, err)
	}
	second := []byte("state-v2")
	if err := ks.Save(ctx, second); err != nil {
		t.Fatalf("update secret: %v", err)
	}
	if raw, err := ks.Load(ctx); err != nil || string(raw) != string(second) {
		t.Fatalf("load updated secret = %q, %v", raw, err)
	}
	mu.Lock()
	defer mu.Unlock()
	joined := strings.Join(methods, " | ")
	if !strings.Contains(joined, "POST /api/v1/namespaces/strata/secrets") || !strings.Contains(joined, "PUT /api/v1/namespaces/strata/secrets/fencepost-state") {
		t.Fatalf("secret API methods = %s", joined)
	}
}

type e2eFakeTUN struct {
	name   string
	mtu    int
	events chan wgtun.Event
	closed chan struct{}
	once   sync.Once
}

func newE2EFakeTUN(name string, mtu int) *e2eFakeTUN {
	return &e2eFakeTUN{name: name, mtu: mtu, events: make(chan wgtun.Event, 1), closed: make(chan struct{})}
}
func (f *e2eFakeTUN) File() *os.File { return nil }
func (f *e2eFakeTUN) Read(_ [][]byte, _ []int, _ int) (int, error) {
	<-f.closed
	return 0, net.ErrClosed
}
func (f *e2eFakeTUN) Write(_ [][]byte, _ int) (int, error) { return 0, nil }
func (f *e2eFakeTUN) MTU() (int, error)                    { return f.mtu, nil }
func (f *e2eFakeTUN) Name() (string, error)                { return f.name, nil }
func (f *e2eFakeTUN) Events() <-chan wgtun.Event           { return f.events }
func (f *e2eFakeTUN) BatchSize() int                       { return 1 }
func (f *e2eFakeTUN) Close() error {
	f.once.Do(func() {
		close(f.closed)
		close(f.events)
	})
	return nil
}

func TestConnectorEnrollsPersistsAndServesStatus(t *testing.T) {
	cfg := control.DefaultConfig()
	cfg.AdminToken = "connector-test-admin"
	srv := control.NewServer(cfg, store.NewMemory())
	ts := httptest.NewServer(srv)
	defer ts.Close()
	admin := client.NewAdmin(ts.URL, cfg.AdminToken)
	ctx := context.Background()
	if _, err := admin.CreateTenant(ctx, api.CreateTenantRequest{Slug: "acme", Name: "Acme", MaxEndpoints: intPtr(5)}); err != nil {
		t.Fatal(err)
	}
	key, err := admin.CreateAuthKey(ctx, "acme", api.CreateAuthKeyRequest{
		Reusable: true, Tags: []string{"tag:strata-cluster"}, ClusterName: "strata-dev", TTLSeconds: 3600,
	})
	if err != nil {
		t.Fatal(err)
	}

	stateDir := t.TempDir()
	table := newListenerTable()
	c, err := New(Options{
		StateDir:          stateDir,
		ControlURL:        ts.URL,
		AuthKey:           key.Key,
		ClusterName:       "strata-dev",
		Hostname:          "connector-under-test",
		DiscoListen:       "127.0.0.1:0",
		LBRegistryURL:     "off",
		StaticForwards:    map[int]string{},
		Logger:            quietLogger(),
		HeartbeatInterval: 200 * time.Millisecond,
		NewTUN: func(selfIP netipAddr, mtu int) (wgtun.Device, lbedge.ListenFunc, error) {
			return newE2EFakeTUN("netstack", mtu), table.Listen, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	runCtx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- c.Run(runCtx) }()

	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		st, err := LoadStateFromDir(stateDir)
		if err == nil && st != nil && st.Config.Enrolled && st.Config.IPv4 != "" && table.Addr(80) != "" {
			// Enrolled with the cluster tag and label on the control plane.
			nodes, err := admin.ListNodes(ctx, "acme", "")
			if err != nil || len(nodes) != 1 {
				time.Sleep(25 * time.Millisecond)
				continue
			}
			if nodes[0].OS != api.OSK8s || nodes[0].ClusterName != "strata-dev" || len(nodes[0].Tags) != 1 || nodes[0].Tags[0] != "tag:strata-cluster" {
				t.Fatalf("registered node = %+v", nodes[0])
			}
			resp, err := http.Get("http://" + table.Addr(80) + StatusPath)
			if err == nil {
				raw, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				if resp.StatusCode != 200 || strings.TrimSpace(string(raw)) != `{"services":[]}` {
					t.Fatalf("connector status endpoint = %d %q", resp.StatusCode, raw)
				}
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if time.Now().After(deadline) {
		cancel()
		<-done
		t.Fatal("connector did not enroll/serve in time")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("connector Run returned error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("connector did not stop after cancel")
	}

	// Restarting from persisted state must reuse the same identity and not
	// consume a new endpoint/quota slot.
	first, err := LoadStateFromDir(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	c2, err := New(Options{
		StateDir:       stateDir,
		ControlURL:     ts.URL,
		DiscoListen:    "127.0.0.1:0",
		LBRegistryURL:  "off",
		StaticForwards: map[int]string{},
		Logger:         quietLogger(),
		NewTUN: func(selfIP netipAddr, mtu int) (wgtun.Device, lbedge.ListenFunc, error) {
			return newE2EFakeTUN("netstack", mtu), newListenerTable().Listen, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	err = c2.Run(ctx2)
	cancel2()
	if err != nil && !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, context.Canceled) {
		t.Fatalf("restart new identity error: %v", err)
	}
	second, err := LoadStateFromDir(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if second.Config.NodeID != first.Config.NodeID {
		t.Fatalf("restart changed node ID: %s -> %s", first.Config.NodeID, second.Config.NodeID)
	}
	nodes, err := admin.ListNodes(ctx, "acme", "")
	if err != nil || len(nodes) != 1 {
		t.Fatalf("nodes after restart = %+v, %v", nodes, err)
	}
}

type netipAddr = netip.Addr

func intPtr(v int) *int { return &v }

func mustAtoi(t *testing.T, s string) int {
	t.Helper()
	var n int
	if _, err := fmt.Sscanf(s, "%d", &n); err != nil {
		t.Fatalf("atoi %q: %v", s, err)
	}
	return n
}
