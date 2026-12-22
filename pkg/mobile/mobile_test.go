package mobile

import (
	"encoding/json"
	"testing"

	"github.com/radryc/fencepost/pkg/api"
	"github.com/radryc/fencepost/pkg/client"
)

type captureCallback struct {
	statuses []string
	logs     []string
}

func (c *captureCallback) OnStatusChanged(s string) { c.statuses = append(c.statuses, s) }
func (c *captureCallback) OnLog(l, m string)        { c.logs = append(c.logs, l+":"+m) }

func TestParseDNSUpstreams(t *testing.T) {
	ups := ParseDNSUpstreams("8.8.8.8, 100.120.0.53, 1.1.1.1:5353, bad, 8.8.8.8")
	if len(ups) != 2 {
		t.Fatalf("got %v, want 2 entries", ups)
	}
	if ups[0].String() != "8.8.8.8:53" || ups[1].String() != "1.1.1.1:5353" {
		t.Fatalf("unexpected upstreams: %v", ups)
	}
}

func TestControllerConfigAndReset(t *testing.T) {
	dir := t.TempDir()
	cb := &captureCallback{}
	ctrl, err := NewController(dir, cb)
	if err != nil {
		t.Fatal(err)
	}
	if ctrl.IsEnrolled() {
		t.Fatal("expected unenrolled initially")
	}

	var st api.DaemonStatus
	if err := json.Unmarshal([]byte(ctrl.StatusJSON()), &st); err != nil {
		t.Fatal(err)
	}
	if st.Enrolled {
		t.Fatal("status should report not enrolled")
	}

	paths := client.Paths(dir)
	cfg := &client.Config{
		Enrolled:   true,
		ControlURL: "https://vpn.example.com",
		TenantID:   "acme",
		NetworkID:  "default",
		NodeID:     "phone-1",
		Hostname:   "pixel",
		IPv4:       "100.120.0.42",
		Domain:     "fp.internal",
		MeshDNSIP:  "100.120.0.53",
		ExitNode:   "exit-1",
	}
	if err := client.SaveConfig(paths.ConfigPath, cfg); err != nil {
		t.Fatal(err)
	}
	nm := &api.Netmap{
		Network:   api.NetworkInfo{CIDR: "100.120.0.0/13", Domain: "fp.internal"},
		MeshDNSIP: "100.120.0.53",
		Peers: []api.NodeView{
			{ID: "gw-1", Hostname: "connector", IPv4: "100.120.0.1", AdvertiseRoutes: []string{"10.20.0.0/16"}},
			{ID: "exit-1", Hostname: "home-exit", IPv4: "100.120.0.2", ExitNode: true},
		},
	}
	if err := client.SaveCache(paths.CachePath, nm); err != nil {
		t.Fatal(err)
	}

	if !ctrl.IsEnrolled() {
		t.Fatal("expected enrolled after saving config")
	}
	rawTC, err := ctrl.TunnelConfigJSON()
	if err != nil {
		t.Fatalf("TunnelConfigJSON: %v", err)
	}
	var tc TunnelConfig
	if err := json.Unmarshal([]byte(rawTC), &tc); err != nil {
		t.Fatal(err)
	}
	if tc.IPv4 != "100.120.0.42" || !tc.ExitNodeActive || len(tc.Routes) != 3 {
		t.Fatalf("unexpected tunnel config: %+v", tc)
	}

	// Clearing exit node persists cleanly while stopped.
	if _, err := ctrl.UseExitNode("none"); err != nil {
		t.Fatalf("UseExitNode(none): %v", err)
	}
	rawTC2, err := ctrl.TunnelConfigJSON()
	if err != nil {
		t.Fatal(err)
	}
	var tc2 TunnelConfig
	if err := json.Unmarshal([]byte(rawTC2), &tc2); err != nil {
		t.Fatal(err)
	}
	if tc2.ExitNodeActive || len(tc2.Routes) != 2 {
		t.Fatalf("expected exit node cleared: %+v", tc2)
	}

	// Reset enrollment removes persisted state.
	if err := ctrl.ResetEnrollment(); err != nil {
		t.Fatalf("ResetEnrollment: %v", err)
	}
	if ctrl.IsEnrolled() {
		t.Fatal("expected unenrolled after reset")
	}
}
