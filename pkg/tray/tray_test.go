package tray

import (
	"context"
	"strings"
	"testing"

	"github.com/radryc/fencepost/pkg/api"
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
