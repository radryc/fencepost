//go:build windows

package ipc

import (
	"context"
	"fmt"
	"net"
	"os"

	"github.com/Microsoft/go-winio"
)

const defaultEndpoint = DefaultNamedPipe

func listenPlatform(path string, _ os.FileMode) (net.Listener, error) {
	if path == "" {
		return nil, fmt.Errorf("ipc named pipe path is empty")
	}
	// Allow SYSTEM, Administrators, and the pipe owner full access, and
	// Interactive/Authenticated local users read/write IPC access. The
	// service/CLI privilege boundary lives in fencepostd command handlers.
	cfg := &winio.PipeConfig{
		SecurityDescriptor: "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)(A;;GRGW;;;IU)(A;;GRGW;;;AU)",
	}
	ln, err := winio.ListenPipe(path, cfg)
	if err != nil {
		return nil, fmt.Errorf("listen on named pipe %s: %w", path, err)
	}
	return ln, nil
}

func dialPlatform(ctx context.Context, _, address string) (net.Conn, error) {
	conn, err := winio.DialPipeContext(ctx, address)
	if err != nil {
		return nil, err
	}
	return conn, nil
}
