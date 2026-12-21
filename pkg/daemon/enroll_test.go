package daemon

import (
	"fmt"
	"testing"
	"time"

	"github.com/radryc/fencepost/pkg/api"
	"github.com/radryc/fencepost/pkg/client"
)

func TestDaemonIPCEnroll(t *testing.T) {
	controlURL, _, token := startControl(t, 3)
	dir := t.TempDir()
	opts := meshOptions(dir)
	opts.DNSListen = "127.0.0.1:0"
	opts.PQRotationInterval = -1
	sock, stop := startTestDaemon(t, opts)
	defer stop()
	invite := fmt.Sprintf("fencepost://join?control=%s&token=%s&tenant=acme", urlQueryEscape(controlURL), urlQueryEscape(token))
	// Wait for the IPC socket to answer before enrolling.
	waitFor(t, "daemon IPC ready", func() bool {
		return tryIPCStatus(sock) != nil
	})
	resp := ipcCallReq(t, sock, api.IPCRequest{
		Command: api.IPCCommandEnroll, Invite: invite, Hostname: "daemon-joined",
	})
	if !resp.OK || resp.Status == nil {
		t.Fatalf("daemon enroll response = %+v", resp)
	}
	if !resp.Status.Enrolled || resp.Status.TenantID != "acme" || resp.Status.Hostname != "daemon-joined" {
		t.Fatalf("status after enroll = %+v", resp.Status)
	}
	if !resp.Status.DNSRunning {
		t.Fatalf("expected MeshDNS running immediately after enroll, got %+v", resp.Status)
	}
	waitFor(t, "enrolled daemon connected", func() bool {
		st := tryIPCStatus(sock)
		return st != nil && st.Status != nil && st.Status.Connected && st.Status.IPv4 != ""
	})
	cfg, err := client.LoadConfig(client.Paths(dir).ConfigPath)
	if err != nil || !cfg.Enrolled || cfg.Hostname != "daemon-joined" {
		t.Fatalf("persisted config = %+v err=%v", cfg, err)
	}
	_ = time.Second
}

func urlQueryEscape(s string) string {
	// Small local helper to avoid importing net/url only for two values.
	out := ""
	for _, r := range s {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' || r == '~':
			out += string(r)
		default:
			out += fmt.Sprintf("%%%02X", r)
		}
	}
	return out
}
