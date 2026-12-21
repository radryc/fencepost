//go:build windows

package ipc

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Microsoft/go-winio"
	"github.com/radryc/fencepost/pkg/api"
)

func testPipePath(t *testing.T) string {
	t.Helper()
	var b [8]byte
	_, _ = rand.Read(b[:])
	return `\\.\pipe\fencepost-test-` + hex.EncodeToString(b[:])
}

func TestServeAndCallNamedPipe(t *testing.T) {
	pipe := testPipePath(t)
	ln, err := Listen(pipe, 0)
	if err != nil {
		t.Fatalf("Listen(%s): %v", pipe, err)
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

	callCtx, callCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer callCancel()
	resp, err := Call(callCtx, "", pipe, api.IPCRequest{Command: api.IPCCommandStatus})
	if err != nil {
		t.Fatalf("Call status: %v", err)
	}
	if !resp.OK || resp.Status == nil || !resp.Status.Enrolled || resp.Status.Peers != 2 {
		t.Fatalf("status response = %+v", resp)
	}
	resp, err = Call(callCtx, "", pipe, api.IPCRequest{Command: "boom"})
	if err != nil {
		t.Fatalf("Call panic: %v", err)
	}
	if resp.OK || !strings.Contains(resp.Error, "internal daemon error") {
		t.Fatalf("panic response = %+v", resp)
	}

	// Malformed request gets a structured error response.
	conn, err := winio.DialPipeContext(callCtx, pipe)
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

func TestCallMissingPipe(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := Call(ctx, "", testPipePath(t), api.IPCRequest{Command: "status"}); err == nil {
		t.Fatal("expected error dialing missing pipe")
	}
}
