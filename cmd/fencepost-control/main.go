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
	var (
		st     store.Store
		closer func() error
	)
	switch cfg.Store {
	case "sqlite":
		sq, err := store.OpenSQLite(cfg.SQLitePath)
		if err != nil {
			fmt.Fprintln(os.Stderr, "fencepost-control: open sqlite store:", err)
			os.Exit(1)
		}
		st = sq
		closer = sq.Close
		defer closer()
	case "monofs":
		mf, err := store.NewMonoFS(cfg.MonoFSPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, "fencepost-control: open monofs store:", err)
			os.Exit(1)
		}
		st = mf
		closer = mf.Close
		defer closer()
	case "firestore":
		fsStore, err := store.NewFirestore(cfg.GCPProject)
		if err != nil {
			fmt.Fprintln(os.Stderr, "fencepost-control: open firestore store:", err)
			os.Exit(1)
		}
		st = fsStore
		closer = fsStore.Close
		defer closer()
	case "memory":
		st = store.NewMemory()
	default:
		fmt.Fprintf(os.Stderr, "fencepost-control: unsupported store %q\n", cfg.Store)
		os.Exit(2)
	}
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
	storeLabel := cfg.Store
	switch cfg.Store {
	case "sqlite":
		storeLabel = "sqlite:" + cfg.SQLitePath
	case "monofs":
		storeLabel = "monofs:" + cfg.MonoFSPath
	case "firestore":
		storeLabel = "firestore:" + cfg.GCPProject
	}
	logger.Info("fencepost-control starting",
		"version", version.Version,
		"listen", cfg.ListenAddr,
		"authMode", cfg.AuthMode,
		"store", storeLabel,
		"cidr", cfg.DefaultCIDR,
		"heartbeat", cfg.HeartbeatInterval.String(),
	)
	if cfg.Store == "memory" {
		logger.Warn("using in-memory store: tenants, keys, and snapshots reset on restart (use --store=sqlite for durable state)")
	}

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
