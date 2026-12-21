// Command fencepost is the unprivileged user CLI for Fencepost.
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/radryc/fencepost/pkg/api"
	"github.com/radryc/fencepost/pkg/version"
)

const usageText = `fencepost — plug-and-play P2P mesh VPN & MagicDNS

Usage:
  fencepost join <invite-link>       Enroll this device from a fencepost:// invite
  fencepost login                    Enroll via browser-assisted device login (approve in console/CLI)
  fencepost up [flags]               Connect / refresh enrollment (prompts for server domain on first run)
  fencepost status [--json]          Show daemon status, peers, paths, endpoints, and data-plane state
  fencepost sync                     Refresh the cached netmap now (via fencepostd when running)
  fencepost ping <node|ip>           Send an authenticated Disco ping and initiate punch on failure
  fencepost doctor                   Plain-English health check with fix hints
  fencepost logout                   Revoke this node and delete local keys
  fencepost down                     Disconnect the VPN tunnel / stop mesh socket via fencepostd
  fencepost strata list              List reachable Strata cluster connectors
  fencepost strata use <name>        Point *.strata.local MagicDNS at the chosen cluster
  fencepost lb list                  Show live lb-edge allocated ports and VPN endpoints
  fencepost lb forward [--port N]    Mirror lb-edge allocated ports on local 127.0.0.1
  fencepost exit-node [<node|none>]  Select/clear an opt-in exit node for default-route traffic
  fencepost transparency log         Verify and display the signed node-key transparency log
  fencepost version                  Show version and platform

Operator commands (platform admin token via --admin-token or FENCEPOST_ADMIN_TOKEN):
  fencepost tenant create <slug> --max-endpoints <N> [--name <name>]
  fencepost tenant list
  fencepost tenant set-quota <slug> --max-endpoints <N>
  fencepost tenant suspend <slug>
  fencepost tenant activate <slug>
  fencepost invite create <tenant> [--max-uses <N>] [--role member|tenant_admin] [--ttl 24h]
  fencepost invite list <tenant>
  fencepost invite revoke <tenant> <invite-id>
  fencepost auth-key create <tenant> [--tags tag:a] [--cluster-name name] [--single-use]
  fencepost auth-key list <tenant>
  fencepost auth-key revoke <tenant> <key-id>
  fencepost device approve <user-code> --tenant <slug> [--network default]

fencepost up flags:
  --control-url https://api.vpn.example.com   API base URL (no compiled default)
  --auth-key-file <path>                      Non-interactive enrollment key file
  --auth-key <key>                            Non-interactive enrollment key (or FENCEPOST_AUTH_KEY)
  --hostname <name>                           Override MagicDNS hostname
  --advertise-tags tag:a,tag:b                Request ACL tags (validated by auth key/policy)
  --state-dir <dir>                           Override state directory (default /var/lib/fencepost as root)

Everyday commands accept --state-dir and --ipc-socket (or FENCEPOST_IPC_SOCKET) and talk to
fencepostd when it is running, falling back to local state where possible.
`

type silentExit int

func (s silentExit) Error() string { return fmt.Sprintf("exit %d", int(s)) }

func main() {
	if err := run(os.Args[1:]); err != nil {
		var se silentExit
		if errors.As(err, &se) {
			os.Exit(int(se))
		}
		fmt.Fprintf(os.Stderr, "fencepost: %s\n", formatError(err))
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		fmt.Print(usageText)
		return nil
	}
	switch args[0] {
	case "help", "-h", "--help":
		fmt.Print(usageText)
		return nil
	case "version", "--version", "-v":
		fmt.Println(version.String())
		return nil
	case "join":
		return cmdJoin(args[1:])
	case "login":
		return cmdLogin(args[1:])
	case "device":
		return cmdDevice(args[1:])
	case "up":
		return cmdUp(args[1:])
	case "down":
		return cmdDown(args[1:])
	case "status":
		return cmdStatus(args[1:])
	case "sync":
		return cmdSync(args[1:])
	case "ping":
		return cmdPing(args[1:])
	case "doctor":
		return cmdDoctor(args[1:])
	case "logout":
		return cmdLogout(args[1:])
	case "tenant":
		return cmdTenant(args[1:])
	case "invite":
		return cmdInvite(args[1:])
	case "auth-key", "authkey":
		return cmdAuthKey(args[1:])
	case "strata":
		return cmdStrata(args[1:])
	case "lb":
		return cmdLB(args[1:])
	case "exit-node", "exitnode":
		return cmdExitNode(args[1:])
	case "transparency":
		return cmdTransparency(args[1:])
	default:
		return fmt.Errorf("unknown command %q\n\n%s", args[0], usageText)
	}
}

func formatError(err error) string {
	var apiErr *api.Error
	if errors.As(err, &apiErr) && apiErr.Message != "" {
		return apiErr.Message
	}
	return err.Error()
}

func newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	return fs
}

func flagWasSet(fs *flag.FlagSet, name string) bool {
	found := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			found = true
		}
	})
	return found
}
