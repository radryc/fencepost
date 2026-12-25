// Package tray implements the optional per-user notification helper that
// consumes fencepostd IPC events and displays desktop/taskbar notifications.
package tray

import (
	"context"
	"fmt"
	"os/exec"
	"runtime"
	"strings"
	"sync"

	"github.com/radryc/fencepost/pkg/api"
	"github.com/radryc/fencepost/pkg/ipc"
)

// EventSource fetches daemon events after a cursor.
type EventSource interface {
	Events(ctx context.Context, since uint64) ([]api.DaemonEvent, uint64, error)
}

// IPCClient adapts the local daemon IPC endpoint to EventSource.
type IPCClient struct {
	Socket string
}

// Events polls the daemon events command.
func (c IPCClient) Events(ctx context.Context, since uint64) ([]api.DaemonEvent, uint64, error) {
	resp, err := ipc.Call(ctx, "unix", c.Socket, api.IPCRequest{Command: api.IPCCommandEvents, Since: since})
	if err != nil {
		return nil, since, err
	}
	if resp == nil || !resp.OK {
		msg := "daemon events call failed"
		if resp != nil && resp.Error != "" {
			msg = resp.Error
		}
		return nil, since, fmt.Errorf("%s", msg)
	}
	return resp.Events, resp.EventCursor, nil
}

// Status fetches the current daemon status snapshot over local IPC.
func (c IPCClient) Status(ctx context.Context) (*api.DaemonStatus, error) {
	resp, err := ipc.Call(ctx, "unix", c.Socket, api.IPCRequest{Command: api.IPCCommandStatus})
	if err != nil {
		return nil, err
	}
	if resp == nil || !resp.OK || resp.Status == nil {
		msg := "daemon status call failed"
		if resp != nil && resp.Error != "" {
			msg = resp.Error
		}
		return nil, fmt.Errorf("%s", msg)
	}
	return resp.Status, nil
}

// Command sends a control command (for example "up", "down", or "sync") to
// fencepostd over local IPC.
func (c IPCClient) Command(ctx context.Context, command string) (*api.IPCResponse, error) {
	resp, err := ipc.Call(ctx, "unix", c.Socket, api.IPCRequest{Command: command})
	if err != nil {
		return nil, err
	}
	if resp == nil {
		return nil, fmt.Errorf("daemon %s call returned empty response", command)
	}
	if !resp.OK {
		msg := fmt.Sprintf("daemon %s call failed", command)
		if resp.Error != "" {
			msg = resp.Error
		}
		return resp, fmt.Errorf("%s", msg)
	}
	return resp, nil
}

// Ping sends a Disco ping / reachability probe for target via fencepostd IPC.
func (c IPCClient) Ping(ctx context.Context, target string) (*api.IPCResponse, error) {
	resp, err := ipc.Call(ctx, "unix", c.Socket, api.IPCRequest{Command: api.IPCCommandPing, Target: target})
	if err != nil {
		return nil, err
	}
	if resp == nil {
		return nil, fmt.Errorf("daemon ping call returned empty response")
	}
	if !resp.OK {
		msg := "daemon ping failed"
		if resp.Error != "" {
			msg = resp.Error
		}
		return resp, fmt.Errorf("%s", msg)
	}
	return resp, nil
}

// IndicatorState categorizes the daemon state for taskbar/tray icons.
type IndicatorState int

const (
	StateOffline IndicatorState = iota
	StateNotEnrolled
	StateDisconnected
	StateConnecting
	StateConnected
	StateError
)

// Snapshot is the formatted state shown by a tray indicator tooltip and menu.
type Snapshot struct {
	State   IndicatorState
	Tooltip string
	Summary string
	Detail  string
	Status  *api.DaemonStatus
}

const maxTooltipRunes = 127

// SummarizeStatus converts a daemon status response (or IPC error) into a
// concise tray indicator snapshot suitable for tooltips and context menus.
func SummarizeStatus(st *api.DaemonStatus, err error) Snapshot {
	if err != nil || st == nil {
		return Snapshot{
			State:   StateOffline,
			Tooltip: truncateRunes("Fencepost: Daemon offline", maxTooltipRunes),
			Summary: "Fencepost — Daemon offline",
			Detail:  "Service stopped or unreachable",
		}
	}
	if !st.Enrolled {
		return Snapshot{
			State:   StateNotEnrolled,
			Tooltip: truncateRunes("Fencepost: Not enrolled", maxTooltipRunes),
			Summary: "Fencepost — Not enrolled",
			Detail:  "Run: fencepost join <invite-link>",
			Status:  st,
		}
	}
	if st.Revoked {
		return Snapshot{
			State:   StateError,
			Tooltip: truncateRunes("Fencepost: Node revoked", maxTooltipRunes),
			Summary: "Fencepost — Node revoked",
			Detail:  "Re-enroll to reconnect",
			Status:  st,
		}
	}
	if st.KeyRejected {
		return Snapshot{
			State:   StateError,
			Tooltip: truncateRunes("Fencepost: Key rejected", maxTooltipRunes),
			Summary: "Fencepost — Key rejected",
			Detail:  "Run: fencepost doctor",
			Status:  st,
		}
	}
	if st.CacheExpired {
		return Snapshot{
			State:   StateError,
			Tooltip: truncateRunes("Fencepost: Offline cache expired", maxTooltipRunes),
			Summary: "Fencepost — Cache expired",
			Detail:  "Reconnect and run: fencepost sync",
			Status:  st,
		}
	}
	if st.Connected {
		if detail := statusNotReadyDetail(st); detail != "" {
			return Snapshot{
				State:   StateConnecting,
				Tooltip: truncateRunes("Fencepost: Connecting — "+detail, maxTooltipRunes),
				Summary: "Fencepost — Connecting",
				Detail:  truncateRunes(detail, 80),
				Status:  st,
			}
		}
		peerLabel := formatConnectedPeers(st)
		tooltip := "Fencepost: Connected"
		summary := "Fencepost — Connected"
		if st.IPv4 != "" {
			tooltip += " (" + st.IPv4 + ")"
			summary += " (" + st.IPv4 + ")"
		}
		tooltip += " — " + peerLabel
		parts := []string{peerLabel}
		if st.ActiveCluster != "" {
			parts = append(parts, "Cluster: "+st.ActiveCluster)
		}
		if st.DataPlaneActive && st.TUNInterface != "" {
			parts = append(parts, "TUN "+st.TUNInterface)
		}
		return Snapshot{
			State:   StateConnected,
			Tooltip: truncateRunes(tooltip, maxTooltipRunes),
			Summary: summary,
			Detail:  strings.Join(parts, " | "),
			Status:  st,
		}
	}
	tooltip := "Fencepost: Disconnected"
	if st.IPv4 != "" {
		tooltip += " (" + st.IPv4 + ")"
	}
	detail := strings.TrimSpace(st.LastError)
	if detail == "" {
		detail = "Tunnel stopped"
	} else {
		detail = truncateRunes(detail, 80)
	}
	return Snapshot{
		State:   StateDisconnected,
		Tooltip: truncateRunes(tooltip, maxTooltipRunes),
		Summary: "Fencepost — Disconnected",
		Detail:  detail,
		Status:  st,
	}
}

func statusNotReadyDetail(st *api.DaemonStatus) string {
	if st == nil {
		return "Daemon offline"
	}
	if d := strings.TrimSpace(st.ReadyDetail); d != "" {
		return d
	}
	if st.OSConfigError != "" {
		return st.OSConfigError
	}
	if st.DNSConfigError != "" {
		return st.DNSConfigError
	}
	if len(st.PeerList) > 0 {
		hasLivePath := func(path string) bool {
			return path == "lan" || path == "wan" || path == "relay"
		}
		if st.ActiveCluster != "" {
			connectorID := ""
			for _, c := range st.StrataClusters {
				if c.Name == st.ActiveCluster {
					connectorID = c.ConnectorID
					break
				}
			}
			if connectorID != "" {
				for _, p := range st.PeerList {
					if p.ID == connectorID {
						if !hasLivePath(p.Path) {
							return fmt.Sprintf("connecting to Strata cluster %s...", st.ActiveCluster)
						}
						return ""
					}
				}
			}
		}
		for _, p := range st.PeerList {
			if hasLivePath(p.Path) {
				return ""
			}
		}
		return "establishing peer paths..."
	}
	return ""
}

func formatConnectedPeers(st *api.DaemonStatus) string {
	if st == nil {
		return formatPeerCount(0)
	}
	if len(st.PeerList) > 0 {
		live := 0
		for _, p := range st.PeerList {
			if p.Path == "lan" || p.Path == "wan" || p.Path == "relay" {
				live++
			}
		}
		total := st.Peers
		if len(st.PeerList) > total {
			total = len(st.PeerList)
		}
		if live < total {
			return fmt.Sprintf("%d/%d peers online", live, total)
		}
	}
	return formatPeerCount(st.Peers)
}

func formatPeerCount(n int) string {
	if n == 1 {
		return "1 peer"
	}
	return fmt.Sprintf("%d peers", n)
}

func truncateRunes(s string, max int) string {
	if max <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	if max <= 3 {
		return string(r[:max])
	}
	return string(r[:max-3]) + "..."
}

// Notifier displays one notification. action is the suggested CLI fix/status
// action (for example "status", "doctor", or "sync").
type Notifier interface {
	Notify(ctx context.Context, title, body, action string) error
}

// NotifierFunc adapts a function to Notifier.
type NotifierFunc func(ctx context.Context, title, body, action string) error

// Notify implements Notifier.
func (f NotifierFunc) Notify(ctx context.Context, title, body, action string) error {
	return f(ctx, title, body, action)
}

// Monitor tracks an event cursor and notifies for each new daemon event.
type Monitor struct {
	Source   EventSource
	Notifier Notifier
	Cursor   uint64
	Mu       sync.Mutex
}

// SeedCursor advances the monitor cursor to the daemon's latest event sequence
// without delivering historical notifications.
func (m *Monitor) SeedCursor(ctx context.Context) error {
	events, cursor, err := m.Source.Events(ctx, 0)
	if err != nil {
		return err
	}
	m.Mu.Lock()
	if cursor > m.Cursor {
		m.Cursor = cursor
	}
	for _, ev := range events {
		if ev.Seq > m.Cursor {
			m.Cursor = ev.Seq
		}
	}
	m.Mu.Unlock()
	return nil
}

// Poll fetches new events and sends notifications. It returns the number of
// events delivered.
func (m *Monitor) Poll(ctx context.Context) (int, error) {
	m.Mu.Lock()
	since := m.Cursor
	m.Mu.Unlock()
	events, cursor, err := m.Source.Events(ctx, since)
	if err != nil {
		return 0, err
	}
	delivered := 0
	for _, ev := range events {
		if ev.Seq <= since {
			continue
		}
		title, body := FormatEvent(ev)
		if m.Notifier != nil {
			if err := m.Notifier.Notify(ctx, title, body, ev.Action); err != nil {
				return delivered, err
			}
		}
		delivered++
		m.Mu.Lock()
		if ev.Seq > m.Cursor {
			m.Cursor = ev.Seq
		}
		m.Mu.Unlock()
	}
	m.Mu.Lock()
	if cursor > m.Cursor {
		m.Cursor = cursor
	}
	m.Mu.Unlock()
	return delivered, nil
}

// FormatEvent builds a concise notification title/body with an actionable
// command hint for click/fix flows.
func FormatEvent(ev api.DaemonEvent) (title, body string) {
	switch ev.Type {
	case api.DaemonEventConnected:
		title = "Fencepost connected"
	case api.DaemonEventDisconnected:
		title = "Fencepost disconnected"
	case api.DaemonEventNodeRevoked:
		title = "Fencepost node revoked"
	case api.DaemonEventKeyRejected:
		title = "Fencepost key rejected"
	case api.DaemonEventCacheExpired:
		title = "Fencepost offline cache expired"
	case api.DaemonEventUpdateRequired:
		title = "Fencepost update required"
	case api.DaemonEventDoctorWarning:
		title = "Fencepost doctor warning"
	default:
		title = "Fencepost event"
	}
	body = ev.Message
	if ev.Action != "" {
		body = strings.TrimSpace(body + fmt.Sprintf("\nRun: fencepost %s", ev.Action))
	}
	return title, body
}

// ActionCommand returns the CLI command suggested for a notification action.
func ActionCommand(action string) string {
	action = strings.TrimSpace(action)
	if action == "" {
		return "fencepost status"
	}
	return "fencepost " + action
}

// SystemNotifier returns the platform desktop notifier, or a console fallback
// when no GUI notification mechanism is available (headless/server installs).
func SystemNotifier() Notifier {
	switch runtime.GOOS {
	case "linux":
		if path, err := exec.LookPath("notify-send"); err == nil {
			return NotifierFunc(func(ctx context.Context, title, body, action string) error {
				return exec.CommandContext(ctx, path, title, body).Run()
			})
		}
	case "darwin":
		if path, err := exec.LookPath("osascript"); err == nil {
			return NotifierFunc(func(ctx context.Context, title, body, action string) error {
				script := fmt.Sprintf("display notification %s with title %s", psQuote(body), psQuote(title))
				return exec.CommandContext(ctx, path, "-e", script).Run()
			})
		}
	case "windows":
		if path, err := exec.LookPath("powershell.exe"); err == nil {
			return NotifierFunc(func(ctx context.Context, title, body, action string) error {
				script := fmt.Sprintf(`Add-Type -AssemblyName System.Windows.Forms
$n = New-Object System.Windows.Forms.NotifyIcon
$n.Icon = [System.Drawing.SystemIcons]::Information
$n.Visible = $true
$n.ShowBalloonTip(5000, '%s', '%s', [System.Windows.Forms.ToolTipIcon]::Info)
Start-Sleep -Seconds 1
$n.Dispose()`, psQuote(title), psQuote(body))
				return exec.CommandContext(ctx, path, "-NoProfile", "-NonInteractive", "-Command", script).Run()
			})
		}
	}
	return NotifierFunc(func(_ context.Context, title, body, _ string) error {
		fmt.Printf("[%s] %s — %s\n", runtime.GOOS, title, body)
		return nil
	})
}

func psQuote(s string) string {
	s = strings.ReplaceAll(s, "\\", "\\\\")
	s = strings.ReplaceAll(s, "'", "''")
	return s
}
