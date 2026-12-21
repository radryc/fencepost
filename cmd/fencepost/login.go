package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/radryc/fencepost/pkg/api"
	"github.com/radryc/fencepost/pkg/client"
	"github.com/radryc/fencepost/pkg/keys"
	"github.com/radryc/fencepost/pkg/version"
)

func cmdLogin(args []string) error {
	fs := newFlagSet("login")
	stateDir := fs.String("state-dir", "", "state directory")
	controlURLFlag := fs.String("control-url", "", "control plane API base URL")
	hostnameFlag := fs.String("hostname", "", "override MagicDNS hostname")
	ipcSocket := fs.String("ipc-socket", "", "fencepostd IPC socket path")
	timeout := fs.Duration("timeout", 5*time.Minute, "maximum time to wait for browser approval")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return errors.New("usage: fencepost login [--control-url <url>] [--hostname <name>] [--state-dir <dir>]")
	}
	paths := client.Paths(client.ResolveStateDir(*stateDir))
	cfg, err := loadConfigOrEmpty(paths.ConfigPath)
	if err != nil {
		return err
	}
	if cfg.Enrolled {
		return errors.New("this device is already enrolled; run `fencepost logout` before logging in again")
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	controlURL := strings.TrimSpace(*controlURLFlag)
	if controlURL != "" {
		controlURL, err = normalizeDirectControlURL(controlURL)
		if err != nil {
			return err
		}
	}
	if controlURL == "" {
		controlURL = strings.TrimRight(cfg.ControlURL, "/")
	}
	if controlURL == "" {
		fmt.Fprint(os.Stdout, "Fencepost server domain (or control API URL): ")
		line, readErr := bufio.NewReader(os.Stdin).ReadString('\n')
		line = strings.TrimSpace(line)
		if line == "" {
			if readErr != nil {
				return readErr
			}
			return errors.New("no server domain provided")
		}
		wk, apiBase, err := client.Discover(ctx, line, nil)
		if err != nil {
			return fmt.Errorf("could not discover server %q: %w", line, err)
		}
		controlURL = apiBase
		if wk.Domain != "" && cfg.Domain == "" {
			cfg.Domain = wk.Domain
		}
		if wk.MagicDNSIP != "" && cfg.MagicDNSIP == "" {
			cfg.MagicDNSIP = wk.MagicDNSIP
		}
	}

	id, err := keys.LoadOrCreate(paths.KeysPath)
	if err != nil {
		return fmt.Errorf("load or create local keys: %w", err)
	}
	cl := client.New(controlURL, id)
	start, err := cl.StartDeviceAuth(ctx, id.MachinePublic)
	if err != nil {
		return err
	}
	fmt.Printf("Open this URL in a browser (or in the Web Console):\n  %s\n", start.VerificationURL)
	fmt.Printf("Approval code: %s\n", start.UserCode)
	fmt.Println("Waiting for approval...")
	interval := time.Duration(start.IntervalSeconds) * time.Second
	if interval < time.Second {
		interval = 2 * time.Second
	}
	var poll *api.DeviceAuthPollResponse
	for {
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return errors.New("timed out waiting for device approval")
		case <-timer.C:
		}
		resp, err := cl.PollDeviceAuth(ctx, start.DeviceCode)
		if err != nil {
			var apiErr *api.Error
			if errors.As(err, &apiErr) && apiErr.Code == "device_grant_used" {
				return err
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			// Transient network errors: keep polling until timeout.
			fmt.Fprintf(os.Stderr, "warning: device poll failed: %s\n", formatError(err))
			continue
		}
		switch resp.Status {
		case "pending":
			continue
		case "expired":
			return errors.New("device code expired; run `fencepost login` again")
		case "approved":
			poll = resp
		default:
			return fmt.Errorf("unexpected device login status %q", resp.Status)
		}
		break
	}

	host := strings.TrimSpace(*hostnameFlag)
	if host == "" {
		host = defaultHostname(cfg)
	}
	req := &api.RegisterRequest{
		TenantID:        poll.TenantID,
		NetworkID:       poll.NetworkID,
		NodeID:          id.NodeID,
		Hostname:        host,
		MachineKey:      id.MachinePublic,
		NodeKey:         id.NodePublic,
		DiscoKey:        id.DiscoPublic,
		OS:              detectOSName(),
		ClientVersion:   version.Version,
		EnrollmentGrant: poll.EnrollmentToken,
	}
	reg, err := cl.Register(ctx, req)
	if err != nil {
		return err
	}
	applyRegisterResponse(cfg, reg)
	cfg.ControlURL = controlURL
	cfg.LastETag = ""
	cfg.LastSync = time.Time{}
	if err := client.SaveConfig(paths.ConfigPath, cfg); err != nil {
		return err
	}
	nm, mapErr := pullNetmap(ctx, cfg, cl, paths, false)
	if mapErr != nil {
		fmt.Fprintf(os.Stderr, "warning: enrolled, but netmap pull failed: %s\n", formatError(mapErr))
	}
	printSummary("Enrolled", cfg, peerCount(nm), mapErr == nil)
	if resp, ok := daemonCall(*ipcSocket, api.IPCRequest{Command: api.IPCCommandUp}, 10*time.Second); ok && resp != nil && resp.OK {
		fmt.Println("  Daemon:     refreshed via fencepostd")
	}
	return nil
}

func cmdDevice(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: fencepost device approve <user-code> --tenant <slug> [--network <id>]")
	}
	switch args[0] {
	case "approve":
		fs := newFlagSet("device approve")
		controlURL, adminToken, stateDir := adminCommonFlags(fs)
		tenant := fs.String("tenant", "", "tenant slug to enroll the approved device into")
		network := fs.String("network", "", "network id (defaults to tenant default network)")
		pos, err := parseInterspersed(fs, args[1:])
		if err != nil {
			return err
		}
		if len(pos) != 1 || strings.TrimSpace(*tenant) == "" {
			return errors.New("usage: fencepost device approve <user-code> --tenant <slug> [--network <id>]")
		}
		admin, err := resolveAdmin(*controlURL, *stateDir, *adminToken)
		if err != nil {
			return err
		}
		ctx, cancel := adminContext()
		defer cancel()
		approved, err := admin.ApproveDeviceAuth(ctx, api.DeviceAuthApproveRequest{
			UserCode: pos[0], TenantID: strings.TrimSpace(*tenant), NetworkID: strings.TrimSpace(*network),
		})
		if err != nil {
			return err
		}
		fmt.Printf("Approved device login %s for user code %s in tenant %s (network %s)\n",
			approved.Status, approved.UserCode, approved.TenantID, approved.NetworkID)
		return nil
	default:
		return fmt.Errorf("unknown device subcommand %q", args[0])
	}
}
