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
