package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/radryc/fencepost/pkg/api"
	"github.com/radryc/fencepost/pkg/client"
)

func cmdExitNode(args []string) error {
	fs := newFlagSet("exit-node")
	stateDir := fs.String("state-dir", "", "state directory when fencepostd is not running")
	ipcSocket := fs.String("ipc-socket", "", "fencepostd IPC socket path")
	asJSON := fs.Bool("json", false, "print JSON")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 1 {
		return errors.New("usage: fencepost exit-node [<node|none>] [--state-dir <dir>] [--ipc-socket <path>]")
	}
	if len(pos) == 1 {
		name := strings.TrimSpace(pos[0])
		if sock := ipcSocketFor(*ipcSocket); sock != "" {
			if resp, ok := daemonCall(sock, api.IPCRequest{Command: api.IPCCommandExitNodeUse, Target: name}, 15*time.Second); ok && resp != nil {
				if !resp.OK {
					return errors.New(resp.Error)
				}
				if *asJSON && resp.Status != nil {
					raw, _ := json.MarshalIndent(resp.Status, "", "  ")
					fmt.Println(string(raw))
					return nil
				}
				fmt.Println(resp.Message)
				return nil
			}
		}
		// Daemon not running: validate against the cached netmap and persist.
		paths := client.Paths(client.ResolveStateDir(*stateDir))
		cfg, err := client.LoadConfig(paths.ConfigPath)
		if err != nil {
			if os.IsNotExist(err) {
				return errors.New("not enrolled yet: run `fencepost join <invite-link>` first")
			}
			return err
		}
		nm, err := client.LoadCache(paths.CachePath)
		if err != nil {
			if os.IsNotExist(err) {
				return errors.New("no cached netmap yet; start fencepostd and wait for a sync before selecting an exit node")
			}
			return err
		}
		selected := ""
		switch strings.ToLower(name) {
		case "none", "off", "clear", "disabled":
		default:
			found := false
			for _, p := range nm.Peers {
				if !p.ExitNode {
					continue
				}
				if p.ID == name || strings.EqualFold(p.Hostname, name) || p.IPv4 == name {
					selected = p.ID
					found = true
					break
				}
			}
			if !found {
				return fmt.Errorf("node %q does not advertise exit-node capability in the cached netmap", name)
			}
		}
		cfg.ExitNode = selected
		if err := client.SaveConfig(paths.ConfigPath, cfg); err != nil {
			return err
		}
		if selected == "" {
			fmt.Println("Exit node cleared; restart fencepostd to restore the default route")
		} else {
			fmt.Printf("Exit node set to %s; restart fencepostd to apply\n", selected)
		}
		return nil
	}
	// Display current state and available exit nodes.
	if st := tryDaemonStatus(*ipcSocket); st != nil {
		if *asJSON {
			raw, _ := json.MarshalIndent(map[string]any{
				"exitNode": st.ExitNode,
				"peers":    st.PeerList,
			}, "", "  ")
			fmt.Println(string(raw))
			return nil
		}
		if st.ExitNode == "" {
			fmt.Println("Exit node: none")
		} else {
			fmt.Printf("Exit node: %s\n", st.ExitNode)
		}
		for _, p := range st.PeerList {
			if p.ExitNode {
				fmt.Printf("  available: %-20s %-15s %s\n", p.Hostname, p.IPv4, p.ID)
			}
		}
		return nil
	}
	paths := client.Paths(client.ResolveStateDir(*stateDir))
	cfg, err := client.LoadConfig(paths.ConfigPath)
	if err != nil {
		if os.IsNotExist(err) {
			return errors.New("not enrolled yet: run `fencepost join <invite-link>` first")
		}
		return err
	}
	if cfg.ExitNode == "" {
		fmt.Println("Exit node: none")
	} else {
		fmt.Printf("Exit node: %s\n", cfg.ExitNode)
	}
	if nm, err := client.LoadCache(paths.CachePath); err == nil {
		for _, p := range nm.Peers {
			if p.ExitNode {
				fmt.Printf("  available: %-20s %-15s %s\n", p.Hostname, p.IPv4, p.ID)
			}
		}
	}
	return nil
}
