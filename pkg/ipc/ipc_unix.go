//go:build !windows

package ipc

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"
)

const defaultEndpoint = DefaultUnixSocket

func listenPlatform(path string, perm os.FileMode) (net.Listener, error) {
	return ListenUnix(path, perm)
}

func dialPlatform(ctx context.Context, network, address string) (net.Conn, error) {
	if network == "" {
		network = "unix"
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	return dialer.DialContext(ctx, network, address)
}

// ListenUnix creates a listening Unix socket at path with permission perm
// (default 0660). A stale socket left by a previous daemon is removed, but
// existing non-socket files are never deleted.
func ListenUnix(path string, perm os.FileMode) (net.Listener, error) {
	if path == "" {
		return nil, fmt.Errorf("ipc socket path is empty")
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
