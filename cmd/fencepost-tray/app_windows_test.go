//go:build windows

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/radryc/fencepost/pkg/api"
	"github.com/radryc/fencepost/pkg/doctor"
	"github.com/radryc/fencepost/pkg/tray"
)

func rectsOverlap(a, b uiRect) bool {
	return a.x < b.right() && a.right() > b.x && a.y < b.bottom() && a.bottom() > b.y
}

func rectInside(inner uiRect, w, h int32) bool {
	return inner.w > 0 && inner.h > 0 && inner.x >= 0 && inner.y >= 0 && inner.right() <= w && inner.bottom() <= h
}

func TestAppLayoutInvariants(t *testing.T) {
	for _, dpi := range []int32{96, 120, 144, 192} {
		l := computeAppLayout(dpi)
		regions := map[string]uiRect{
			"logo":           l.logo,
			"statusPill":     l.statusPill,
			"connBtn":        l.connBtn,
			"svcBtn":         l.svcBtn,
			"tabStatus":      l.tabStatus,
			"tabDoctor":      l.tabDoctor,
			"testAllBtn":     l.testAllBtn,
			"syncBtn":        l.syncBtn,
			"copyStatusBtn":  l.copyStatusBtn,
			"runDoctorBtn":   l.runDoctorBtn,
			"copyDoctorBtn":  l.copyDoctorBtn,
			"heroCard":       l.heroCard,
			"heroCTA":        l.heroCTA,
			"metric0":        l.metricCards[0],
			"metric1":        l.metricCards[1],
			"metric2":        l.metricCards[2],
			"metric3":        l.metricCards[3],
			"nodesCard":      l.nodesCard,
			"nodesViewport":  l.nodesViewport,
			"doctorCard":     l.doctorCard,
			"doctorViewport": l.doctorViewport,
		}
		for name, r := range regions {
			if !rectInside(r, l.w, l.h) {
				t.Fatalf("dpi=%d region %s %+v out of bounds (%dx%d)", dpi, name, r, l.w, l.h)
			}
		}

		// Header controls do not overlap.
		if rectsOverlap(l.statusPill, l.connBtn) {
			t.Fatalf("dpi=%d statusPill overlaps connBtn", dpi)
		}
		if rectsOverlap(l.connBtn, l.svcBtn) {
			t.Fatalf("dpi=%d connBtn overlaps svcBtn", dpi)
		}
		if rectsOverlap(l.statusPill, l.svcBtn) {
			t.Fatalf("dpi=%d statusPill overlaps svcBtn", dpi)
		}
		// Status tab bar buttons do not overlap.
		statusBar := []uiRect{l.tabStatus, l.tabDoctor, l.testAllBtn, l.syncBtn, l.copyStatusBtn}
		for i := 0; i < len(statusBar); i++ {
			for j := i + 1; j < len(statusBar); j++ {
				if rectsOverlap(statusBar[i], statusBar[j]) {
					t.Fatalf("dpi=%d status tab bar %d %+v overlaps %d %+v", dpi, i, statusBar[i], j, statusBar[j])
				}
			}
		}
		// Doctor tab bar buttons do not overlap.
		docBar := []uiRect{l.tabStatus, l.tabDoctor, l.runDoctorBtn, l.copyDoctorBtn}
		for i := 0; i < len(docBar); i++ {
			for j := i + 1; j < len(docBar); j++ {
				if rectsOverlap(docBar[i], docBar[j]) {
					t.Fatalf("dpi=%d doctor tab bar %d %+v overlaps %d %+v", dpi, i, docBar[i], j, docBar[j])
				}
			}
		}
		// Metric cards do not overlap each other or hero/nodes cards.
		for i := 0; i < 4; i++ {
			if rectsOverlap(l.heroCard, l.metricCards[i]) {
				t.Fatalf("dpi=%d heroCard overlaps metric %d", dpi, i)
			}
			if rectsOverlap(l.metricCards[i], l.nodesCard) {
				t.Fatalf("dpi=%d metric %d overlaps nodesCard", dpi, i)
			}
			for j := i + 1; j < 4; j++ {
				if rectsOverlap(l.metricCards[i], l.metricCards[j]) {
					t.Fatalf("dpi=%d metric %d overlaps %d", dpi, i, j)
				}
			}
		}
		if rectsOverlap(l.heroCard, l.doctorCard) {
			t.Fatalf("dpi=%d heroCard overlaps doctorCard", dpi)
		}
	}
}

func TestPeerConnectivitySummaryAndScroll(t *testing.T) {
	// Offline.
	s := computeConnectivitySummary(nil, nil)
	if !strings.Contains(s.headline, "offline") || s.ctaAction != appHitServiceToggle || s.ctaLabel != "Start Service" {
		t.Fatalf("offline summary = %+v", s)
	}
	// Disconnected.
	s = computeConnectivitySummary(&api.DaemonStatus{Enrolled: true, Connected: false}, nil)
	if !strings.Contains(s.headline, "Disconnected") {
		t.Fatalf("disconnected summary = %+v", s)
	}
	// 0 peers.
	s = computeConnectivitySummary(&api.DaemonStatus{Enrolled: true, Connected: true}, nil)
	if !strings.Contains(s.headline, "no other nodes") {
		t.Fatalf("zero peers summary = %+v", s)
	}
	// All reachable.
	s = computeConnectivitySummary(&api.DaemonStatus{
		Enrolled:  true,
		Connected: true,
		PeerList: []api.DaemonPeer{
			{ID: "p1", Path: "lan"},
			{ID: "p2", Path: "relay"},
		},
	}, nil)
	if s.reachable != 2 || s.total != 2 || !strings.Contains(s.headline, "All 2 nodes reachable") {
		t.Fatalf("all reachable summary = %+v", s)
	}
	// Partial with ping override.
	s = computeConnectivitySummary(&api.DaemonStatus{
		Enrolled:  true,
		Connected: true,
		PeerList: []api.DaemonPeer{
			{ID: "p1", Path: "wan"},
			{ID: "p2", Path: "none"},
		},
	}, map[string]peerPingState{
		"p2": {HasResult: true, Reachable: false, Error: "timeout"},
	})
	if s.reachable != 1 || s.total != 2 || !strings.Contains(s.headline, "1 of 2 nodes") {
		t.Fatalf("partial summary = %+v", s)
	}
	// None reachable.
	s = computeConnectivitySummary(&api.DaemonStatus{
		Enrolled:  true,
		Connected: true,
		PeerList:  []api.DaemonPeer{{ID: "p1", Path: "none"}},
	}, nil)
	if s.reachable != 0 || !strings.Contains(s.headline, "Cannot reach") {
		t.Fatalf("none reachable summary = %+v", s)
	}

	// Scroll clamping.
	if got := clampScroll(-50, 500, 200); got != 0 {
		t.Fatalf("clampScroll(-50) = %d, want 0", got)
	}
	if got := clampScroll(400, 500, 200); got != 300 {
		t.Fatalf("clampScroll(400) = %d, want 300", got)
	}
	if got := clampScroll(50, 100, 200); got != 0 {
		t.Fatalf("clampScroll short content = %d, want 0", got)
	}
}

func TestRenderTrayAppPreview(t *testing.T) {
	dir := os.Getenv("FENCEPOST_RENDER_PREVIEW_DIR")
	if dir == "" {
		t.Skip("FENCEPOST_RENDER_PREVIEW_DIR not set")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}

	const previewDPI = 144
	now := time.Now()
	hb := now.Add(-12 * time.Second)

	render := func(name string, configure func(a *trayAppWindow)) {
		t.Helper()
		app := &trayAppWindow{
			dpi:   previewDPI,
			pings: make(map[string]peerPingState),
		}
		configure(app)
		app.createGDIResources()
		defer app.destroyGDIResources()
		app.paintFrame(app.canvas)
		outPath := filepath.Join(dir, name)
		if err := app.canvas.savePNG(outPath); err != nil {
			t.Fatalf("savePNG(%s): %v", outPath, err)
		}
		t.Logf("rendered %s (%dx%d)", outPath, app.canvas.w, app.canvas.h)
	}

	sampleStatus := &api.DaemonStatus{
		Version:         "0.1.0-dev",
		Enrolled:        true,
		Connected:       true,
		ControlURL:      "https://api.fencepost.example",
		TenantID:        "radryc",
		NetworkID:       "default",
		NodeID:          "node-win",
		Hostname:        "desktop-win",
		IPv4:            "100.120.0.4",
		MeshDNSIP:       "100.120.0.53",
		Domain:          "fp.internal",
		DNSRunning:      true,
		DNSListenAddr:   "100.120.0.53:53",
		DNSDomains:      []string{"fp.internal", "~strata.local"},
		DataPlaneActive: true,
		TUNInterface:    "fp0",
		DataPlanePeers:  4,
		NATMapping:      "endpoint-independent",
		ActiveCluster:   "strata-prod",
		LastHeartbeat:   &hb,
		Peers:           4,
		PeerList: []api.DaemonPeer{
			{ID: "p1", Hostname: "nas-home", IPv4: "100.120.0.2", Path: "lan", PathEndpoint: "192.168.1.40:41820", RTTMs: 3, PQEpoch: 2},
			{ID: "p2", Hostname: "strata-prod-connector-0", IPv4: "100.120.0.10", Path: "wan", PathEndpoint: "203.0.113.15:41820", RTTMs: 24, ClusterName: "strata-prod", PQEpoch: 5},
			{ID: "p3", Hostname: "exit-fra-1", IPv4: "100.120.0.19", Path: "relay", PathEndpoint: "relay.fencepost.example:443", RTTMs: 68, ExitNode: true},
			{ID: "p4", Hostname: "laptop-travel", IPv4: "100.120.0.22", Path: "none"},
		},
	}

	render("tray_status_connected.png", func(a *trayAppWindow) {
		a.tab = tabStatus
		a.snapshot = tray.SummarizeStatus(sampleStatus, nil)
		a.pings["p4"] = peerPingState{
			HasResult: true,
			Reachable: false,
			Error:     "timeout waiting for pong",
			TestedAt:  now,
		}
	})

	render("tray_status_offline.png", func(a *trayAppWindow) {
		a.tab = tabStatus
		a.snapshot = tray.SummarizeStatus(nil, os.ErrNotExist)
	})

	render("tray_doctor_results.png", func(a *trayAppWindow) {
		a.tab = tabDoctor
		a.snapshot = tray.SummarizeStatus(sampleStatus, nil)
		a.doctorReport = &doctor.Report{
			RanAt:          now,
			DaemonStatus:   sampleStatus,
			Passes:         7,
			Warns:          2,
			Fails:          1,
			ReachablePeers: 3,
			TotalPeers:     4,
			Checks: []doctor.Check{
				{Status: doctor.StatusWarn, Name: "Node connectivity", Detail: "3 of 4 peer(s) reachable (1 unreachable)", Fix: "verify unreachable nodes are online, check UDP port 41820 / firewall rules, or retry ping"},
				{Status: doctor.StatusPass, Name: "Strata gateway", Detail: "*.strata.local resolves to 100.120.0.10 and VPN tunnel 100.120.0.10:80 is reachable (24ms)"},
				{Status: doctor.StatusPass, Name: "State directory", Detail: "C:\\ProgramData\\Fencepost is managed by running fencepostd"},
				{Status: doctor.StatusPass, Name: "Control plane", Detail: "https://api.fencepost.example/healthz responded OK"},
				{Status: doctor.StatusFail, Name: "Routes", Detail: "could not add split route for 10.42.0.0/16: access denied", Fix: "run FencepostService as Administrator with wintun.dll installed alongside fencepostd.exe"},
				{Status: doctor.StatusWarn, Name: "Offline netmap cache", Detail: "4 peer(s) cached via fencepostd (older than 24h window)", Fix: "connect to the internet and run `fencepost sync` to refresh the netmap"},
			},
			PeerProbes: []doctor.PeerProbe{
				{PeerID: "p1", Hostname: "nas-home", IPv4: "100.120.0.2", Path: "lan", RTTMs: 3, Reachable: true, Detail: "pong from p1: 192.168.1.40:41820 via lan (3ms)"},
				{PeerID: "p2", Hostname: "strata-prod-connector-0", IPv4: "100.120.0.10", Path: "wan", RTTMs: 24, Reachable: true, Detail: "pong from p2: 203.0.113.15:41820 via wan (24ms)"},
				{PeerID: "p3", Hostname: "exit-fra-1", IPv4: "100.120.0.19", Path: "relay", RTTMs: 68, Reachable: true, Detail: "pong from p3: relay.fencepost.example:443 via relay (68ms)"},
				{PeerID: "p4", Hostname: "laptop-travel", IPv4: "100.120.0.22", Path: "none", Reachable: false, Error: "timeout waiting for pong"},
			},
		}
	})
}
