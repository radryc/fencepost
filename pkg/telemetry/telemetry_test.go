package telemetry

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/radryc/fencepost/pkg/api"
)

func TestExportOTLPMetrics(t *testing.T) {
	var gotPath, gotContentType string
	var gotBody []byte
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotContentType = r.Header.Get("Content-Type")
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer ts.Close()

	hb := time.Now().Add(-30 * time.Second)
	sync := time.Now().Add(-60 * time.Second)
	st := &api.DaemonStatus{
		Version: "test-version", Enrolled: true, Connected: true, NodeID: "node1", TenantID: "acme",
		Peers: 2, MeshRunning: true, DataPlaneActive: true, DataPlanePeers: 2, PendingPunches: 1,
		HeartbeatIntervalSeconds: 120, DNSRunning: true, LastHeartbeat: &hb, LastSync: &sync,
		PeerList: []api.DaemonPeer{
			{ID: "p1", Hostname: "alpha", IPv4: "100.120.0.1", Path: "lan", RTTMs: 4},
			{ID: "p2", Hostname: "beta", IPv4: "100.120.0.2", Path: "wan", RTTMs: 25},
		},
	}
	exp := &Exporter{Endpoint: ts.URL, Version: "test-version"}
	if err := exp.Export(context.Background(), st, time.Now().UTC()); err != nil {
		t.Fatalf("Export: %v", err)
	}
	if gotPath != "/v1/metrics" {
		t.Fatalf("request path = %q, want /v1/metrics", gotPath)
	}
	if gotContentType != "application/json" {
		t.Fatalf("content-type = %q", gotContentType)
	}
	var payload map[string]any
	if err := json.Unmarshal(gotBody, &payload); err != nil {
		t.Fatalf("payload JSON: %v", err)
	}
	raw := string(gotBody)
	for _, want := range []string{
		`"fencepost.connected"`, `"fencepost.peers"`, `"fencepost.peer.rtt_ms"`,
		`"fencepost.peer.direct_path"`, `"fencepost.node.id"`, `"fencepost.path.type"`,
		`"alpha"`, `"beta"`, `"lan"`, `"wan"`, `"fencepost.heartbeat.age_seconds"`,
	} {
		if !strings.Contains(raw, want) {
			t.Fatalf("OTLP body missing %s:\n%s", want, raw)
		}
	}
}

func TestExportSendFailureAndCustomPath(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/custom/metrics" {
			http.NotFound(w, r)
			return
		}
		http.Error(w, "collector overloaded", http.StatusServiceUnavailable)
	}))
	defer ts.Close()
	st := &api.DaemonStatus{Version: "v"}
	exp := &Exporter{Endpoint: ts.URL + "/custom/metrics"}
	if err := exp.Export(context.Background(), st, time.Now()); err == nil {
		t.Fatal("expected HTTP 503 error")
	}
	if err := (&Exporter{Endpoint: ""}).Export(context.Background(), st, time.Now()); err != nil {
		t.Fatalf("empty endpoint should no-op: %v", err)
	}
	if exp.endpointURL() != ts.URL+"/custom/metrics" {
		t.Fatalf("endpointURL = %q", exp.endpointURL())
	}
}
