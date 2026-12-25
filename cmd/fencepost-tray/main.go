// Command fencepost-tray is the optional per-user notification helper. On
// Windows it shows a persistent taskbar notification-area indicator with
// connection status, native notifications, and quick actions; on other OSes it
// polls fencepostd IPC events and displays desktop notifications.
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
	"github.com/radryc/fencepost/pkg/version"
)

func main() {
	fs := flag.NewFlagSet("fencepost-tray", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	socket := fs.String("ipc-socket", ipc.DefaultSocketPath(), "fencepostd IPC socket path (env FENCEPOST_IPC_SOCKET)")
	interval := fs.Duration("interval", time.Second, "event poll interval")
	serviceAction := fs.String("service", "", "control Windows service: start, stop, or restart")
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
	if *serviceAction != "" {
		if err := runServiceAction(*serviceAction); err != nil {
			fmt.Fprintln(os.Stderr, "fencepost-tray:", err)
			os.Exit(1)
		}
		return
	}
	if *interval < 100*time.Millisecond {
		*interval = 100 * time.Millisecond
	}
	sock := *socket
	if env := os.Getenv("FENCEPOST_IPC_SOCKET"); env != "" && sock == ipc.DefaultSocketPath() {
		sock = env
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := runTray(ctx, sock, *interval); err != nil {
		fmt.Fprintln(os.Stderr, "fencepost-tray:", err)
		os.Exit(1)
	}
}
