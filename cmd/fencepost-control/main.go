// Command fencepost-control is the stateless Fencepost control plane.
//
// It owns device enrollment, tenant endpoint quotas, IPAM, materialized
// netmap snapshots (ETag/304), presence heartbeats, and mock-free rendezvous
// signaling. It never sees VPN payload or WireGuard private keys.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/radryc/fencepost/pkg/control"
	"github.com/radryc/fencepost/pkg/store"
	"github.com/radryc/fencepost/pkg/version"
)

func main() {
	cfg, err := control.ParseConfig(os.Args[1:], os.Getenv, os.Stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		fmt.Fprintln(os.Stderr, "fencepost-control:", err)
		os.Exit(2)
	}

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	st := store.NewMemory()
	srv := control.NewServer(cfg, st)
	srv.SetLogger(logger)

	httpSrv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srv,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	if cfg.AdminToken == "" {
		logger.Warn("admin API disabled: set --admin-token or FENCEPOST_ADMIN_TOKEN to manage tenants")
	}
	logger.Info("fencepost-control starting",
		"version", version.Version,
		"listen", cfg.ListenAddr,
		"authMode", cfg.AuthMode,
		"store", "memory",
		"cidr", cfg.DefaultCIDR,
		"heartbeat", cfg.HeartbeatInterval.String(),
	)
	logger.Warn("using in-memory store: tenants, keys, and snapshots reset on restart (durable sqlite/firestore backends are pending)")

	errCh := make(chan error, 1)
	go func() {
		errCh <- httpSrv.ListenAndServe()
	}()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	select {
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("server exited", "error", err)
			os.Exit(1)
		}
	case <-ctx.Done():
		logger.Info("shutting down")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := httpSrv.Shutdown(shutdownCtx); err != nil {
			logger.Error("graceful shutdown failed", "error", err)
			os.Exit(1)
		}
	}
}
