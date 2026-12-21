package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/radryc/fencepost/pkg/api"
	"github.com/radryc/fencepost/pkg/connector"
)

func TestResolveLBTargetAndFetchSnapshot(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != connector.StatusPath {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"services": []map[string]any{{
				"service_name": "web", "external_port": 18080, "protocol": "tcp",
				"account": "acme", "tls": true, "backends": []string{"10.0.0.5:8080"},
			}},
		})
	}))
	defer ts.Close()

	target, err := resolveLBTarget("", "", ts.URL, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if target.ServicesURL != ts.URL+connector.StatusPath {
		t.Fatalf("ServicesURL = %q", target.ServicesURL)
	}
	snap, err := fetchLBSnapshot(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Services) != 1 || snap.Services[0].ServiceName != "web" || !snap.Services[0].TLS || snap.Services[0].ExternalPort != 18080 {
		t.Fatalf("snapshot = %+v", snap.Services)
	}

	// Connector host override builds the VPN status URL.
	target, err = resolveLBTarget("", "100.120.0.20", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if target.ConnectorIP != "100.120.0.20" || target.ServicesURL != "http://100.120.0.20:80"+connector.StatusPath {
		t.Fatalf("connector override target = %+v", target)
	}
}

func TestStrataStatusHelpers(t *testing.T) {
	st := &api.DaemonStatus{
		Enrolled:      true,
		ActiveCluster: "prod-eu",
		StrataClusters: []api.StrataCluster{
			{Name: "prod-eu", IPv4: "100.120.0.30"},
			{Name: "strata-dev", IPv4: "100.120.0.20"},
		},
	}
	snap := strataFromStatus(st)
	if snap.Active != "prod-eu" || len(snap.Clusters) != 2 {
		t.Fatalf("snapshot = %+v", snap)
	}
	if c, ok := findStrataCluster(snap.Clusters, "STRATA-DEV"); !ok || c.IPv4 != "100.120.0.20" {
		t.Fatalf("find cluster = %+v/%v", c, ok)
	}
	if _, ok := findStrataCluster(snap.Clusters, "missing"); ok {
		t.Fatal("unexpected cluster match")
	}
}
