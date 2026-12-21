// Command fencepost-tray is the optional per-user notification helper. It
// polls fencepostd IPC events and displays desktop/taskbar notifications; it
// is not required on headless or server installs.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/radryc/fencepost/pkg/ipc"
	"github.com/radryc/fencepost/pkg/tray"
	"github.com/radryc/fencepost/pkg/version"
)

func main() {
	fs := flag.NewFlagSet("fencepost-tray", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	socket := fs.String("ipc-socket", ipc.DefaultSocketPath(), "fencepostd IPC socket path (env FENCEPOST_IPC_SOCKET)")
	interval := fs.Duration("interval", time.Second, "event poll interval")
	showVersion := fs.Bool("version", false, "print version and exit")
	if err := fs.Parse(os.Args[1:]); err != nil {
		if err == flag.ErrHelp {
			os.Exit(0)
		}
		os.Exit(2)
	}
	if *showVersion {
		fmt.Println(version.String())
		return
	}
	if *interval < 100*time.Millisecond {
		*interval = 100 * time.Millisecond
	}
	sock := *socket
	if env := os.Getenv("FENCEPOST_IPC_SOCKET"); env != "" && sock == ipc.DefaultSocketPath() {
		sock = env
	}
	mon := &tray.Monitor{
		Source:   tray.IPCClient{Socket: sock},
		Notifier: tray.SystemNotifier(),
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	ticker := time.NewTicker(*interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := mon.Poll(ctx); err != nil {
				// Daemon may not be running yet; keep polling quietly.
				continue
			}
		}
	}
}
