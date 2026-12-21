// Package ipc provides the local Unix-domain-socket request/response channel
// between the fencepost CLI and the fencepostd daemon.
package ipc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/radryc/fencepost/pkg/api"
)

const (
	// DefaultUnixSocket is the Linux production socket path.
	DefaultUnixSocket = "/run/fencepost/fencepostd.sock"

	maxRequestBytes  = 64 << 10
	maxResponseBytes = 1 << 20
	connTimeout      = 10 * time.Second
)

func DefaultSocketPath() string {
	if v := strings.TrimSpace(os.Getenv("FENCEPOST_IPC_SOCKET")); v != "" {
		return v
	}
	return DefaultUnixSocket
}

// Handler answers a single IPC request.
type Handler func(ctx context.Context, req api.IPCRequest) api.IPCResponse

// ListenUnix creates a listening Unix socket at path with permission perm
// (default 0660). A stale socket left by a previous daemon is removed, but
// existing non-socket files are never deleted.
func ListenUnix(path string, perm os.FileMode) (net.Listener, error) {
	if path == "" {
		return nil, errors.New("ipc socket path is empty")
	}
	if perm == 0 {
		perm = 0o660
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, fmt.Errorf("create ipc directory: %w", err)
		}
	}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("refusing to remove non-socket path %s", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, fmt.Errorf("remove stale ipc socket: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, fmt.Errorf("listen on %s: %w", path, err)
	}
	if err := os.Chmod(path, perm); err != nil {
		_ = ln.Close()
		_ = os.Remove(path)
		return nil, fmt.Errorf("chmod ipc socket: %w", err)
	}
	return ln, nil
}

// Serve accepts IPC connections from ln until ctx is canceled or ln is
// closed. Each connection carries one JSON request and receives one JSON
// response.
func Serve(ctx context.Context, ln net.Listener, handler Handler) error {
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = ln.Close()
		case <-done:
		}
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go serveConn(ctx, conn, handler)
	}
}

func serveConn(parent context.Context, conn net.Conn, handler Handler) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(connTimeout))

	var req api.IPCRequest
	dec := json.NewDecoder(io.LimitReader(conn, maxRequestBytes))
	if err := dec.Decode(&req); err != nil {
		_ = json.NewEncoder(conn).Encode(api.IPCResponse{OK: false, Error: "invalid_request: " + err.Error()})
		return
	}
	if req.Command == "" {
		_ = json.NewEncoder(conn).Encode(api.IPCResponse{OK: false, Error: "command is required"})
		return
	}
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
	defer cancel()

	var resp api.IPCResponse
	func() {
		defer func() {
			if rec := recover(); rec != nil {
				resp = api.IPCResponse{OK: false, Error: fmt.Sprintf("internal daemon error: %v", rec)}
			}
		}()
		resp = handler(ctx, req)
	}()
	_ = json.NewEncoder(conn).Encode(resp)
}

// Call sends one IPCRequest to the daemon listening on network/address and
// returns its response.
func Call(ctx context.Context, network, address string, req api.IPCRequest) (*api.IPCResponse, error) {
	if network == "" {
		network = "unix"
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	deadline := time.Now().Add(connTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return nil, err
	}
	var resp api.IPCResponse
	dec := json.NewDecoder(io.LimitReader(conn, maxResponseBytes))
	if err := dec.Decode(&resp); err != nil {
		return nil, err
	}
	return &resp, nil
}
