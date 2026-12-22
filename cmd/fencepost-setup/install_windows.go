//go:build windows

package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/radryc/fencepost/pkg/api"
	"github.com/radryc/fencepost/pkg/ipc"
)

type installNotReadyError struct {
	Detail string
}

func (e *installNotReadyError) Error() string {
	if strings.TrimSpace(e.Detail) != "" {
		return "installed, but VPN is not ready yet: " + e.Detail
	}
	return "installed, but VPN is not ready yet"
}

type installOptions struct {
	ZipPath        string
	WintunPath     string
	BaseURL        string
	Version        string
	Invite         string
	NoTray         bool
	NonInteractive bool
	OnProgress     func(step, pct int, label string)
}

func reportProgress(cb func(int, int, string), step, pct int, label string) {
	if cb != nil {
		cb(step, pct, label)
	}
}

// installFencepost installs or updates Fencepost and optionally enrolls using
// the supplied invite link. All progress is written to out so both the CLI and
// the Windows GUI share the same implementation.
func installFencepost(opts installOptions, out io.Writer) error {
	installDir := defaultInstallDir
	exeDir := executableDir()
	reportProgress(opts.OnProgress, 0, 10, "Locating installer payload...")
	payloadDir, tmpZip, err := locatePayloadTo(exeDir, opts.ZipPath, opts.Version, opts.BaseURL, out)
	if err != nil {
		return err
	}
	if tmpZip != "" {
		defer os.RemoveAll(tmpZip)
	}
	reportProgress(opts.OnProgress, 0, 22, "Preparing Wintun network driver...")
	wintunDll, wintunCleanup, err := locateWintunInTo(exeDir, payloadDir, installDir, opts.WintunPath, archName(), envOr("FENCEPOST_WINTUN_URL", defaultWintunURL), out)
	if err != nil {
		return err
	}
	if wintunCleanup != "" {
		defer os.Remove(wintunCleanup)
	}

	if err := os.MkdirAll(installDir, 0o755); err != nil {
		return fmt.Errorf("create %s: %w", installDir, err)
	}
	reportProgress(opts.OnProgress, 1, 35, "Stopping existing service and tray...")
	// Stop an existing service and tray indicator before replacing binaries.
	if err := stopServiceAndWait(serviceName, 15*time.Second); err != nil {
		fmt.Fprintln(out, "warning: stopping existing service:", err)
	}
	stopTrayApp(5 * time.Second)

	reportProgress(opts.OnProgress, 1, 50, "Installing Fencepost binaries and Wintun...")
	setupInstalled := false
	for _, name := range []string{"fencepost.exe", "fencepostd.exe", "fencepost-control.exe", "fencepost-tray.exe", "fencepost-connector.exe", "fencepost-setup.exe"} {
		src := filepath.Join(payloadDir, name)
		if _, err := os.Stat(src); err != nil {
			if name == "fencepost.exe" || name == "fencepostd.exe" {
				return fmt.Errorf("required file missing from installer payload: %s", src)
			}
			continue
		}
		if err := copyFile(src, filepath.Join(installDir, name)); err != nil {
			return fmt.Errorf("install %s: %w", name, err)
		}
		if name == "fencepost-setup.exe" {
			setupInstalled = true
		}
		fmt.Fprintln(out, "  installed", filepath.Join(installDir, name))
	}
	if !setupInstalled {
		if selfExe, err := os.Executable(); err == nil {
			dst := filepath.Join(installDir, "fencepost-setup.exe")
			if err := copyFile(selfExe, dst); err != nil {
				fmt.Fprintln(out, "warning: could not copy fencepost-setup.exe:", err)
			} else {
				fmt.Fprintln(out, "  installed", dst)
			}
		}
	}
	if err := copyFile(wintunDll, filepath.Join(installDir, "wintun.dll")); err != nil {
		return fmt.Errorf("install wintun.dll: %w", err)
	}
	fmt.Fprintln(out, "  installed", filepath.Join(installDir, "wintun.dll"))

	reportProgress(opts.OnProgress, 2, 66, "Configuring PATH and Windows service...")
	if err := addMachinePath(installDir); err != nil {
		fmt.Fprintln(out, "warning: could not update machine PATH:", err)
	} else {
		fmt.Fprintln(out, "  added to machine PATH:", installDir)
	}

	daemonExe := filepath.Join(installDir, "fencepostd.exe")
	if err := installService(daemonExe); err != nil {
		return fmt.Errorf("install Windows service: %w", err)
	}
	fmt.Fprintln(out, "  installed and started service", serviceName)
	if err := waitForPipe(ipc.DefaultNamedPipe, 10*time.Second); err != nil {
		fmt.Fprintln(out, "warning: daemon IPC pipe did not become ready:", err)
	}

	reportProgress(opts.OnProgress, 2, 78, "Configuring firewall and app registration...")
	_ = runQuiet("netsh.exe", "advfirewall", "firewall", "delete", "rule", "name=Fencepost UDP 41820")
	if _, err := runQuietOut("netsh.exe", "advfirewall", "firewall", "add", "rule",
		"name=Fencepost UDP 41820", "dir=in", "action=allow", "protocol=UDP", "localport=41820"); err != nil {
		fmt.Fprintln(out, "warning: could not add Windows Firewall UDP 41820 rule:", err)
	} else {
		fmt.Fprintln(out, "  allowed inbound UDP 41820 in Windows Firewall")
	}

	if err := registerUninstallEntry(installDir, opts.Version); err != nil {
		fmt.Fprintln(out, "warning: could not register Add/Remove Programs entry:", err)
	} else {
		fmt.Fprintln(out, "  registered in Windows Settings > Apps (Uninstall: fencepost-setup.exe -uninstall)")
	}

	reportProgress(opts.OnProgress, 3, 86, "Setting up taskbar tray indicator...")
	if !opts.NoTray {
		trayExe := filepath.Join(installDir, "fencepost-tray.exe")
		if fileExists(trayExe) {
			if err := registerTrayAutoStart(trayExe); err != nil {
				fmt.Fprintln(out, "warning: could not register taskbar tray indicator auto-start:", err)
			} else {
				fmt.Fprintln(out, "  registered taskbar tray indicator auto-start:", trayRunValueName)
			}
			started, err := startTrayApp(trayExe)
			if err != nil {
				fmt.Fprintln(out, "warning: could not start taskbar tray indicator:", err)
			} else if started {
				fmt.Fprintln(out, "  started taskbar tray indicator:", trayExe)
			} else {
				fmt.Fprintln(out, "  deferred taskbar tray indicator launch (no interactive desktop shell)")
			}
		} else {
			fmt.Fprintln(out, "warning: fencepost-tray.exe not found in installer payload; taskbar indicator skipped")
		}
	}

	alreadyEnrolled := isAlreadyEnrolled()
	invite := strings.TrimSpace(opts.Invite)
	if invite == "" && !opts.NonInteractive {
		if alreadyEnrolled {
			fmt.Fprintln(out, "\nExisting Fencepost enrollment detected (identity will be preserved).")
			fmt.Fprint(out, "Paste a new Fencepost/Strata invite link (leave blank to keep current enrollment): ")
		} else {
			fmt.Fprint(out, "\nPaste your Fencepost/Strata invite link (leave blank to skip enrollment): ")
		}
		invite = strings.TrimSpace(readLine())
	}
	enrolledNow := alreadyEnrolled
	if invite != "" {
		reportProgress(opts.OnProgress, 3, 90, "Enrolling this device...")
		fencepostExe := filepath.Join(installDir, "fencepost.exe")
		fmt.Fprintln(out, "\n==> Enrolling this device")
		if err := runCommandTo(out, fencepostExe, "join", invite); err != nil {
			return fmt.Errorf("enrollment failed: %w", err)
		}
		enrolledNow = true
	} else if alreadyEnrolled {
		fmt.Fprintln(out, "\nPreserved existing enrollment.")
	} else {
		fmt.Fprintln(out, "\nSkipped enrollment. Later run in a new PowerShell: fencepost join \"<invite-link>\"")
	}

	if enrolledNow {
		reportProgress(opts.OnProgress, 3, 94, "Waiting for tunnel, DNS, and peer paths...")
		fmt.Fprintln(out, "\n==> Waiting for VPN tunnel, MeshDNS, and peer connectivity")
		waitCtx, waitCancel := context.WithTimeout(context.Background(), 35*time.Second)
		st, ready := waitForDaemonReady(waitCtx, out, opts.OnProgress)
		waitCancel()
		fencepostExe := filepath.Join(installDir, "fencepost.exe")
		if fileExists(fencepostExe) {
			_ = runCommandTo(out, fencepostExe, "status")
		}
		if ready {
			_ = runQuiet("ipconfig.exe", "/flushdns")
			reportProgress(opts.OnProgress, 4, 100, "Installation complete — VPN ready")
			fmt.Fprintln(out, "\nDone. VPN is connected and ready. Open a new PowerShell and try: fencepost status | fencepost doctor")
			return nil
		}
		detail := "waiting for daemon readiness"
		if st != nil && strings.TrimSpace(st.ReadyDetail) != "" {
			detail = strings.TrimSpace(st.ReadyDetail)
		}
		fmt.Fprintf(out, "\nFencepost is installed, but NOT ready yet (%s).\n", detail)
		fmt.Fprintln(out, "It will keep connecting in the background; check: fencepost status | fencepost doctor")
		return &installNotReadyError{Detail: detail}
	}

	reportProgress(opts.OnProgress, 4, 100, "Installed — not enrolled yet")
	fmt.Fprintln(out, "\nInstalled (not enrolled yet). Open a new PowerShell and run: fencepost join \"<invite-link>\"")
	return nil
}

func activeStrataConnectorID(st *api.DaemonStatus) string {
	if st == nil || st.ActiveCluster == "" {
		return ""
	}
	for _, c := range st.StrataClusters {
		if c.Name == st.ActiveCluster {
			return c.ConnectorID
		}
	}
	return ""
}

func hasLivePeerPath(st *api.DaemonStatus, peerID string) bool {
	if st == nil || peerID == "" {
		return false
	}
	for _, p := range st.PeerList {
		if p.ID == peerID {
			return p.Path == "lan" || p.Path == "wan" || p.Path == "relay"
		}
	}
	return false
}

func waitForDaemonReady(ctx context.Context, out io.Writer, onProgress func(step, pct int, label string)) (*api.DaemonStatus, bool) {
	started := time.Now()
	pinged := false
	var last *api.DaemonStatus
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()

	pct := 94
	for {
		reqCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		resp, err := ipc.Call(reqCtx, "unix", ipc.DefaultNamedPipe, api.IPCRequest{Command: api.IPCCommandStatus})
		cancel()
		if err == nil && resp != nil && resp.OK && resp.Status != nil {
			last = resp.Status
			if last.Ready {
				fmt.Fprintln(out, "  VPN tunnel, MeshDNS, and peer paths are ready.")
				return last, true
			}
			elapsed := time.Since(started)
			if pct < 98 {
				pct = 94 + int(elapsed/(8*time.Second))
				if pct > 98 {
					pct = 98
				}
			}
			label := "Waiting for VPN readiness..."
			if strings.TrimSpace(last.ReadyDetail) != "" {
				label = strings.TrimSpace(last.ReadyDetail)
			}
			reportProgress(onProgress, 3, pct, label)

			if !pinged && elapsed >= 2*time.Second {
				if cid := activeStrataConnectorID(last); cid != "" && !hasLivePeerPath(last, cid) {
					pinged = true
					pCtx, pCancel := context.WithTimeout(ctx, 3*time.Second)
					_, _ = ipc.Call(pCtx, "unix", ipc.DefaultNamedPipe, api.IPCRequest{Command: api.IPCCommandPing, Target: cid})
					pCancel()
				}
			}
		}
		select {
		case <-ctx.Done():
			return last, false
		case <-ticker.C:
		}
	}
}

func runCommandTo(out io.Writer, name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	cmd.Stdout = out
	cmd.Stderr = out
	return cmd.Run()
}
