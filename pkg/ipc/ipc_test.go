//go:build !windows

package ipc

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/radryc/fencepost/pkg/api"
)

func TestServeAndCallStatus(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "sub", "fencepostd.sock")
	ln, err := ListenUnix(sock, 0o660)
	if err != nil {
		t.Fatalf("ListenUnix: %v", err)
	}
	info, err := os.Stat(sock)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o660 {
		t.Fatalf("socket perm = %o, want 660", perm)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- Serve(ctx, ln, func(_ context.Context, req api.IPCRequest) api.IPCResponse {
			switch req.Command {
			case api.IPCCommandStatus:
				return api.IPCResponse{OK: true, Status: &api.DaemonStatus{Enrolled: true, Peers: 2}}
			case "boom":
				panic("test panic")
			default:
				return api.IPCResponse{OK: false, Error: "unknown command"}
			}
		})
	}()
	defer func() {
		cancel()
		if err := <-serveDone; err != nil {
			t.Fatalf("Serve returned: %v", err)
		}
	}()

	// Wait for the listener to be ready.
	for i := 0; i < 50; i++ {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	callCtx, callCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer callCancel()
	resp, err := Call(callCtx, "unix", sock, api.IPCRequest{Command: api.IPCCommandStatus})
	if err != nil {
		t.Fatalf("Call status: %v", err)
	}
	if !resp.OK || resp.Status == nil || !resp.Status.Enrolled || resp.Status.Peers != 2 {
		t.Fatalf("status response = %+v", resp)
	}
	resp, err = Call(callCtx, "unix", sock, api.IPCRequest{Command: "boom"})
	if err != nil {
		t.Fatalf("Call panic: %v", err)
	}
	if resp.OK || !strings.Contains(resp.Error, "internal daemon error") {
		t.Fatalf("panic response = %+v", resp)
	}

	// Malformed request gets a structured error response.
	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = conn.Write([]byte("not-json\n"))
	var raw api.IPCResponse
	if err := json.NewDecoder(conn).Decode(&raw); err != nil {
		t.Fatalf("decode malformed request response: %v", err)
	}
	conn.Close()
	if raw.OK || !strings.Contains(raw.Error, "invalid_request") {
		t.Fatalf("malformed request response = %+v", raw)
	}
}

func TestListenUnixReplacesStaleSocketButNotRegularFile(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "stale.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	// Leave the socket file behind, simulating a crashed daemon.
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = ln.Close()
	if _, err := os.Stat(sock); err != nil {
		t.Fatalf("stale socket should exist: %v", err)
	}
	replacement, err := ListenUnix(sock, 0)
	if err != nil {
		t.Fatalf("ListenUnix over stale socket: %v", err)
	}
	_ = replacement.Close()

	regular := filepath.Join(dir, "regular.sock")
	if err := os.WriteFile(regular, []byte("do not delete"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ListenUnix(regular, 0); err == nil {
		t.Fatal("ListenUnix should refuse to replace a regular file")
	}
	raw, err := os.ReadFile(regular)
	if err != nil || string(raw) != "do not delete" {
		t.Fatalf("regular file was modified: %q err=%v", raw, err)
	}
}

func TestCallMissingDaemon(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := Call(ctx, "unix", filepath.Join(t.TempDir(), "missing.sock"), api.IPCRequest{Command: "status"}); err == nil {
		t.Fatal("expected error dialing missing socket")
	}
}
