//go:build !windows

package main

import (
	"context"
	"errors"
	"time"

	"github.com/radryc/fencepost/pkg/tray"
)

func runServiceAction(action string) error {
	return errors.New("service control is only supported on Windows")
}

func runTray(ctx context.Context, sock string, interval time.Duration) error {
	mon := &tray.Monitor{
		Source:   tray.IPCClient{Socket: sock},
		Notifier: tray.SystemNotifier(),
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if _, err := mon.Poll(ctx); err != nil {
				// Daemon may not be running yet; keep polling quietly.
				continue
			}
		}
	}
}
