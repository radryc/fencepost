//go:build !windows

package main

import (
	"log/slog"

	"github.com/radryc/fencepost/pkg/daemon"
)

func runServiceIfNeeded(_ *slog.Logger, _ *daemon.Daemon) (bool, error) {
	return false, nil
}
