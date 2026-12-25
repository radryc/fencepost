package tray

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/radryc/fencepost/pkg/api"
	"github.com/radryc/fencepost/pkg/ipc"
)

type fakeSource struct {
	pages [][]api.DaemonEvent
	last  uint64
}

func (f *fakeSource) Events(_ context.Context, since uint64) ([]api.DaemonEvent, uint64, error) {
	f.last = since
	var out []api.DaemonEvent
	var cursor uint64 = since
	for _, page := range f.pages {
		for _, ev := range page {
			if ev.Seq > since && ev.Seq > cursor-1 {
				out = append(out, ev)
				if ev.Seq > cursor {
					cursor = ev.Seq
				}
			}
		}
	}
	return out, cursor, nil
}

func TestMonitorNotifiesOnlyNewEvents(t *testing.T) {
	events := []api.DaemonEvent{
		{Seq: 1, Type: api.DaemonEventConnected, Message: "connected", Action: "status"},
		{Seq: 2, Type: api.DaemonEventNodeRevoked, Message: "revoked", Action: "status"},
		{Seq: 3, Type: api.DaemonEventCacheExpired, Message: "cache expired", Action: "sync"},
	}
	// Source returns events greater than requested cursor.
	src := &sliceSource{events: events}
	var got []string
	m := &Monitor{
		Source: src,
		Cursor: 1,
		Notifier: NotifierFunc(func(_ context.Context, title, body, action string) error {
			got = append(got, title+"|"+action+"|"+body)
			return nil
		}),
	}
	n, err := m.Poll(context.Background())
	if err != nil || n != 2 || len(got) != 2 {
		t.Fatalf("first Poll = %d, %v, %v", n, err, got)
	}
	if m.Cursor != 3 || src.last != 1 {
		t.Fatalf("cursor=%d source.last=%d, want 3/1", m.Cursor, src.last)
	}
	if !strings.Contains(got[0], "node revoked") || !strings.Contains(got[0], "fencepost status") {
		t.Fatalf("revoked notification = %q", got[0])
	}
	if !strings.Contains(got[1], "cache expired") || !strings.Contains(got[1], "fencepost sync") {
		t.Fatalf("cache notification = %q", got[1])
	}
	// Second poll with no new events delivers nothing.
	n, err = m.Poll(context.Background())
	if err != nil || n != 0 {
		t.Fatalf("second Poll = %d, %v", n, err)
	}
	if src.last != 3 {
		t.Fatalf("source last cursor = %d, want 3", src.last)
	}
}

type sliceSource struct {
	events []api.DaemonEvent
	last   uint64
}

func (s *sliceSource) Events(_ context.Context, since uint64) ([]api.DaemonEvent, uint64, error) {
	s.last = since
	var out []api.DaemonEvent
	cursor := since
	for _, ev := range s.events {
		if ev.Seq > since {
			out = append(out, ev)
			if ev.Seq > cursor {
				cursor = ev.Seq
			}
		}
	}
	return out, cursor, nil
}

func TestFormatEventAndAction(t *testing.T) {
	title, body := FormatEvent(api.DaemonEvent{
		Type: api.DaemonEventDoctorWarning, Message: "tun unavailable", Action: "doctor",
	})
	if title != "Fencepost doctor warning" || !strings.Contains(body, "Run: fencepost doctor") {
		t.Fatalf("format = %q / %q", title, body)
	}
	if ActionCommand("") != "fencepost status" || ActionCommand("sync") != "fencepost sync" {
		t.Fatal("ActionCommand mismatch")
	}
	// Console fallback notifier succeeds even on headless hosts.
	n := NotifierFunc(func(_ context.Context, _, _, _ string) error { return nil })
	if err := n.Notify(context.Background(), "t", "b", "status"); err != nil {
		t.Fatal(err)
	}
}

func TestMonitorSeedCursorSkipsHistoricalEvents(t *testing.T) {
	events := []api.DaemonEvent{
		{Seq: 1, Type: api.DaemonEventConnected, Message: "old", Action: "status"},
		{Seq: 2, Type: api.DaemonEventDisconnected, Message: "old2", Action: "status"},
	}
	src := &sliceSource{events: events}
	notified := 0
	m := &Monitor{
		Source: src,
		Notifier: NotifierFunc(func(_ context.Context, _, _, _ string) error {
			notified++
			return nil
		}),
	}
	if err := m.SeedCursor(context.Background()); err != nil {
		t.Fatalf("SeedCursor: %v", err)
	}
	if notified != 0 || m.Cursor != 2 {
		t.Fatalf("after SeedCursor: notified=%d cursor=%d, want 0/2", notified, m.Cursor)
	}
	// New event after seeding is delivered.
	src.events = append(src.events, api.DaemonEvent{Seq: 3, Type: api.DaemonEventConnected, Message: "new", Action: "status"})
	n, err := m.Poll(context.Background())
	if err != nil || n != 1 || notified != 1 || m.Cursor != 3 {
		t.Fatalf("after Poll: n=%d err=%v notified=%d cursor=%d", n, err, notified, m.Cursor)
	}
}

func TestSummarizeStatus(t *testing.T) {
	// Offline.
	snap := SummarizeStatus(nil, errors.New("pipe missing"))
	if snap.State != StateOffline || !strings.Contains(snap.Tooltip, "offline") {
		t.Fatalf("offline = %+v", snap)
	}

	// Not enrolled.
	snap = SummarizeStatus(&api.DaemonStatus{Enrolled: false}, nil)
	if snap.State != StateNotEnrolled || !strings.Contains(snap.Tooltip, "Not enrolled") {
		t.Fatalf("not enrolled = %+v", snap)
	}

	// Error states.
	for name, st := range map[string]*api.DaemonStatus{
		"revoked":      {Enrolled: true, Revoked: true},
		"key_rejected": {Enrolled: true, KeyRejected: true},
		"cache_exp":    {Enrolled: true, CacheExpired: true},
	} {
		snap = SummarizeStatus(st, nil)
		if snap.State != StateError {
			t.Fatalf("%s state = %v, want StateError", name, snap.State)
		}
	}

	// Connected with cluster and TUN details (1 peer singular).
	snap = SummarizeStatus(&api.DaemonStatus{
		Enrolled:        true,
		Connected:       true,
		IPv4:            "100.120.0.2",
		Peers:           1,
		ActiveCluster:   "strata-dev",
		DataPlaneActive: true,
		TUNInterface:    "fp0",
	}, nil)
	if snap.State != StateConnected {
		t.Fatalf("connected state = %v", snap.State)
	}
	if snap.Tooltip != "Fencepost: Connected (100.120.0.2) — 1 peer" {
		t.Fatalf("connected tooltip = %q", snap.Tooltip)
	}
	if snap.Detail != "1 peer | Cluster: strata-dev | TUN fp0" {
		t.Fatalf("connected detail = %q", snap.Detail)
	}

	// Connected tooltip truncation at 127 runes.
	snap = SummarizeStatus(&api.DaemonStatus{
		Enrolled:  true,
		Connected: true,
		IPv4:      strings.Repeat("1", 140),
		Peers:     3,
	}, nil)
	if len([]rune(snap.Tooltip)) > 127 {
		t.Fatalf("tooltip rune length = %d, want <= 127", len([]rune(snap.Tooltip)))
	}
	if !strings.HasSuffix(snap.Tooltip, "...") {
		t.Fatalf("expected truncated tooltip suffix, got %q", snap.Tooltip)
	}

	// Disconnected with and without LastError.
	snap = SummarizeStatus(&api.DaemonStatus{Enrolled: true, Connected: false, IPv4: "100.120.0.2"}, nil)
	if snap.State != StateDisconnected || snap.Detail != "Tunnel stopped" {
		t.Fatalf("disconnected default = %+v", snap)
	}
	snap = SummarizeStatus(&api.DaemonStatus{Enrolled: true, Connected: false, LastError: "dial timeout"}, nil)
	if snap.State != StateDisconnected || snap.Detail != "dial timeout" {
		t.Fatalf("disconnected error = %+v", snap)
	}

	// Connecting when ReadyDetail is set.
	snap = SummarizeStatus(&api.DaemonStatus{Enrolled: true, Connected: true, ReadyDetail: "starting MeshDNS"}, nil)
	if snap.State != StateConnecting || !strings.Contains(snap.Tooltip, "Connecting") || snap.Detail != "starting MeshDNS" {
		t.Fatalf("connecting ReadyDetail = %+v", snap)
	}

	// Connecting when active Strata connector has no live path yet.
	snap = SummarizeStatus(&api.DaemonStatus{
		Enrolled:       true,
		Connected:      true,
		ActiveCluster:  "strata-dev",
		StrataClusters: []api.StrataCluster{{Name: "strata-dev", ConnectorID: "conn-1"}},
		PeerList:       []api.DaemonPeer{{ID: "conn-1", Path: "none"}},
	}, nil)
	if snap.State != StateConnecting || !strings.Contains(snap.Detail, "strata-dev") {
		t.Fatalf("connecting connector path=none = %+v", snap)
	}

	// Connected once active connector has a live path.
	snap = SummarizeStatus(&api.DaemonStatus{
		Enrolled:       true,
		Connected:      true,
		ActiveCluster:  "strata-dev",
		StrataClusters: []api.StrataCluster{{Name: "strata-dev", ConnectorID: "conn-1"}},
		PeerList:       []api.DaemonPeer{{ID: "conn-1", Path: "wan"}},
	}, nil)
	if snap.State != StateConnected {
		t.Fatalf("connected connector path=wan = %+v", snap)
	}

	// Mixed online/offline peers reports exact online fraction.
	snap = SummarizeStatus(&api.DaemonStatus{
		Enrolled:  true,
		Connected: true,
		Peers:     2,
		PeerList: []api.DaemonPeer{
			{ID: "conn-1", Path: "wan"},
			{ID: "ghost-1", Path: "none"},
		},
	}, nil)
	if snap.State != StateConnected || !strings.Contains(snap.Tooltip, "1/2 peers online") || !strings.Contains(snap.Detail, "1/2 peers online") {
		t.Fatalf("mixed peer count = %+v", snap)
	}
}

func TestIPCClientPing(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "fencepostd.sock")
	if runtime.GOOS == "windows" {
		var b [8]byte
		_, _ = rand.Read(b[:])
		sock = `\\.\pipe\fencepost-tray-ping-` + hex.EncodeToString(b[:])
	}
	ln, err := ipc.Listen(sock, 0o660)
	if err != nil {
		t.Fatalf("ipc.Listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		_ = ipc.Serve(ctx, ln, func(_ context.Context, req api.IPCRequest) api.IPCResponse {
			if req.Command != api.IPCCommandPing {
				return api.IPCResponse{OK: false, Error: "unexpected command"}
			}
			if req.Target == "fail-node" {
				return api.IPCResponse{OK: false, Error: "timeout waiting for pong"}
			}
			return api.IPCResponse{OK: true, Message: "pong from " + req.Target}
		})
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})

	cl := IPCClient{Socket: sock}
	resp, err := cl.Ping(context.Background(), "alpha")
	if err != nil || resp == nil || !strings.Contains(resp.Message, "pong from alpha") {
		t.Fatalf("Ping(alpha) = %+v, %v", resp, err)
	}
	resp, err = cl.Ping(context.Background(), "fail-node")
	if err == nil || !strings.Contains(err.Error(), "timeout") {
		t.Fatalf("Ping(fail-node) = %+v, %v, want timeout error", resp, err)
	}
}
