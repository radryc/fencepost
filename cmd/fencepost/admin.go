package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/radryc/fencepost/pkg/api"
	"github.com/radryc/fencepost/pkg/client"
)

// parseInterspersed lets flags appear before, between, or after positional
// arguments (e.g. `tenant create acme --max-endpoints 5`) by collecting all
// flag tokens first and handing the positional arguments to the FlagSet last.
func parseInterspersed(fs *flag.FlagSet, args []string) ([]string, error) {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if len(a) > 1 && a[0] == '-' {
			name := strings.TrimLeft(a, "-")
			if idx := strings.IndexByte(name, '='); idx >= 0 {
				name = name[:idx]
			}
			f := fs.Lookup(name)
			if f == nil {
				return nil, fmt.Errorf("flag provided but not defined: -%s", name)
			}
			flags = append(flags, a)
			isBool := false
			if bf, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && bf.IsBoolFlag() {
				isBool = true
			}
			if !isBool && !strings.Contains(a, "=") {
				if i+1 >= len(args) {
					return nil, fmt.Errorf("flag needs an argument: %s", a)
				}
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		pos = append(pos, a)
	}
	if err := fs.Parse(append(flags, pos...)); err != nil {
		return nil, err
	}
	return fs.Args(), nil
}

func resolveAdmin(controlURLFlag, stateDirFlag, tokenFlag string) (*client.AdminClient, error) {
	token := strings.TrimSpace(tokenFlag)
	if token == "" {
		token = strings.TrimSpace(os.Getenv("FENCEPOST_ADMIN_TOKEN"))
	}
	if token == "" {
		return nil, errors.New("admin token required: pass --admin-token or set FENCEPOST_ADMIN_TOKEN (the value configured on fencepost-control)")
	}
	controlURL := strings.TrimSpace(controlURLFlag)
	if controlURL == "" {
		controlURL = strings.TrimSpace(os.Getenv("FENCEPOST_CONTROL_URL"))
	}
	if controlURL == "" {
		paths := client.Paths(client.ResolveStateDir(stateDirFlag))
		if cfg, err := loadConfigOrEmpty(paths.ConfigPath); err == nil {
			controlURL = cfg.ControlURL
		}
	}
	if controlURL == "" {
		return nil, errors.New("control URL required: pass --control-url, set FENCEPOST_CONTROL_URL, or enroll this device first")
	}
	normalized, err := normalizeDirectControlURL(controlURL)
	if err != nil {
		return nil, err
	}
	return client.NewAdmin(normalized, token), nil
}

func adminContext() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 30*time.Second)
}

func cmdTenant(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: fencepost tenant <create|list|set-quota|suspend|activate|delete> ...")
	}
	switch args[0] {
	case "create":
		return cmdTenantCreate(args[1:])
	case "list", "ls":
		return cmdTenantList(args[1:])
	case "set-quota":
		return cmdTenantSetQuota(args[1:])
	case "suspend":
		return cmdTenantSetStatus(args[1:], api.StatusSuspended)
	case "activate":
		return cmdTenantSetStatus(args[1:], api.StatusActive)
	case "delete":
		return cmdTenantDelete(args[1:])
	default:
		return fmt.Errorf("unknown tenant subcommand %q", args[0])
	}
}

func adminCommonFlags(fs *flag.FlagSet) (controlURL, adminToken, stateDir *string) {
	controlURL = fs.String("control-url", "", "control plane API base URL")
	adminToken = fs.String("admin-token", "", "platform admin bearer token (or FENCEPOST_ADMIN_TOKEN)")
	stateDir = fs.String("state-dir", "", "state directory used to locate config.yaml")
	return
}

func cmdTenantCreate(args []string) error {
	fs := newFlagSet("tenant create")
	controlURL, adminToken, stateDir := adminCommonFlags(fs)
	maxEndpoints := fs.Int("max-endpoints", 0, "endpoint cap: 0 blocks all, -1 unlimited")
	maxNetworks := fs.Int("max-networks", 0, "maximum networks for the tenant")
	name := fs.String("name", "", "display name")
	networkName := fs.String("network-name", "", "name for the default network")
	cidr := fs.String("cidr", "", "IPv4 address pool (default 100.120.0.0/13)")
	domain := fs.String("domain", "", "MagicDNS search domain (default fp.internal)")
	publicMeshDomain := fs.String("public-mesh-domain", "", "optional public mesh domain")
	maxOffline := fs.Int("max-offline-cache-hours", 0, "offline netmap cache validity in hours (1-168)")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: fencepost tenant create <slug> [--max-endpoints <N>] [--name <name>] [--cidr <cidr>] [--control-url <url>]")
	}
	admin, err := resolveAdmin(*controlURL, *stateDir, *adminToken)
	if err != nil {
		return err
	}
	req := api.CreateTenantRequest{
		Slug:                 pos[0],
		Name:                 *name,
		MaxNetworks:          *maxNetworks,
		NetworkName:          *networkName,
		CIDR:                 *cidr,
		Domain:               *domain,
		PublicMeshDomain:     *publicMeshDomain,
		MaxOfflineCacheHours: *maxOffline,
	}
	if flagWasSet(fs, "max-endpoints") {
		v := *maxEndpoints
		req.MaxEndpoints = &v
	}
	ctx, cancel := adminContext()
	defer cancel()
	created, err := admin.CreateTenant(ctx, req)
	if err != nil {
		return err
	}
	t, n := created.Tenant, created.Network
	limit := "unlimited"
	if t.MaxEndpoints >= 0 {
		limit = fmt.Sprintf("%d", t.MaxEndpoints)
	}
	fmt.Printf("Created tenant %s (%s)\n", t.ID, t.Name)
	fmt.Printf("  Status:      %s\n", t.Status)
	fmt.Printf("  Endpoint cap: %s\n", limit)
	fmt.Printf("  Network:     %s (id %s, cidr %s, domain %s)\n", n.Name, n.ID, n.CIDR, n.Domain)
	fmt.Printf("  MagicDNS IP: %s\n", n.MagicDNSIP)
	return nil
}

func cmdTenantList(args []string) error {
	fs := newFlagSet("tenant list")
	controlURL, adminToken, stateDir := adminCommonFlags(fs)
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return errors.New("usage: fencepost tenant list [--control-url <url>]")
	}
	admin, err := resolveAdmin(*controlURL, *stateDir, *adminToken)
	if err != nil {
		return err
	}
	ctx, cancel := adminContext()
	defer cancel()
	tenants, err := admin.ListTenants(ctx)
	if err != nil {
		return err
	}
	if len(tenants) == 0 {
		fmt.Println("No tenants yet. Create one with `fencepost tenant create <slug> --max-endpoints <N>`.")
		return nil
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "SLUG\tNAME\tSTATUS\tUSED/LIMIT\tNETWORKS")
	for _, t := range tenants {
		limit := "unlimited"
		if t.MaxEndpoints >= 0 {
			limit = fmt.Sprintf("%d", t.MaxEndpoints)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d/%s\t%d/%d\n", t.ID, t.Name, t.Status, t.ActiveEndpointCount, limit, networkCount(admin, t), t.MaxNetworks)
	}
	return tw.Flush()
}

// networkCount returns 1 (the default network) since tenant listing does not
// enumerate networks separately in this API build.
func networkCount(_ *client.AdminClient, t *api.Tenant) int {
	if t.DefaultNetworkID == "" {
		return 0
	}
	return 1
}

func cmdTenantSetQuota(args []string) error {
	fs := newFlagSet("tenant set-quota")
	controlURL, adminToken, stateDir := adminCommonFlags(fs)
	maxEndpoints := fs.Int("max-endpoints", 0, "endpoint cap: 0 blocks all, -1 unlimited")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || !flagWasSet(fs, "max-endpoints") {
		return errors.New("usage: fencepost tenant set-quota <slug> --max-endpoints <N>")
	}
	admin, err := resolveAdmin(*controlURL, *stateDir, *adminToken)
	if err != nil {
		return err
	}
	ctx, cancel := adminContext()
	defer cancel()
	v := *maxEndpoints
	t, err := admin.UpdateTenant(ctx, pos[0], api.UpdateTenantRequest{MaxEndpoints: &v})
	if err != nil {
		return err
	}
	limit := "unlimited"
	if t.MaxEndpoints >= 0 {
		limit = fmt.Sprintf("%d", t.MaxEndpoints)
	}
	fmt.Printf("Tenant %s endpoint cap is now %s (%d active)\n", t.ID, limit, t.ActiveEndpointCount)
	return nil
}

func cmdTenantSetStatus(args []string, status string) error {
	fs := newFlagSet("tenant " + status)
	controlURL, adminToken, stateDir := adminCommonFlags(fs)
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return fmt.Errorf("usage: fencepost tenant %s <slug>", map[string]string{api.StatusSuspended: "suspend", api.StatusActive: "activate"}[status])
	}
	admin, err := resolveAdmin(*controlURL, *stateDir, *adminToken)
	if err != nil {
		return err
	}
	ctx, cancel := adminContext()
	defer cancel()
	t, err := admin.UpdateTenant(ctx, pos[0], api.UpdateTenantRequest{Status: &status})
	if err != nil {
		return err
	}
	fmt.Printf("Tenant %s status is now %s\n", t.ID, t.Status)
	return nil
}

func cmdTenantDelete(args []string) error {
	fs := newFlagSet("tenant delete")
	controlURL, adminToken, stateDir := adminCommonFlags(fs)
	yes := fs.Bool("yes", false, "confirm deletion without prompting")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: fencepost tenant delete <slug> --yes")
	}
	if !*yes {
		return fmt.Errorf("deleting tenant %q revokes all of its nodes and keys; re-run with --yes to confirm", pos[0])
	}
	admin, err := resolveAdmin(*controlURL, *stateDir, *adminToken)
	if err != nil {
		return err
	}
	ctx, cancel := adminContext()
	defer cancel()
	if err := admin.DeleteTenant(ctx, pos[0]); err != nil {
		return err
	}
	fmt.Printf("Deleted tenant %s\n", pos[0])
	return nil
}

func cmdInvite(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: fencepost invite <create|list|revoke> ...")
	}
	switch args[0] {
	case "create":
		return cmdInviteCreate(args[1:])
	case "list", "ls":
		return cmdInviteList(args[1:])
	case "revoke":
		return cmdInviteRevoke(args[1:])
	default:
		return fmt.Errorf("unknown invite subcommand %q", args[0])
	}
}

func cmdInviteCreate(args []string) error {
	fs := newFlagSet("invite create")
	controlURL, adminToken, stateDir := adminCommonFlags(fs)
	maxUses := fs.Int("max-uses", 0, "maximum enrollments from this invite (default 1)")
	role := fs.String("role", "", "member or tenant_admin")
	ttl := fs.Duration("ttl", 0, "invite lifetime (5m to 168h)")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: fencepost invite create <tenant> [--max-uses <N>] [--role member|tenant_admin] [--ttl 24h]")
	}
	req := api.CreateInviteRequest{Role: *role, MaxUses: *maxUses}
	if flagWasSet(fs, "ttl") {
		if *ttl <= 0 || *ttl%time.Second != 0 {
			return errors.New("--ttl must be a positive whole number of seconds (for example 24h)")
		}
		secs := int(*ttl / time.Second)
		if secs < 300 || secs > 7*24*3600 {
			return errors.New("--ttl must be between 5m and 168h")
		}
		req.TTLSeconds = secs
	}
	admin, err := resolveAdmin(*controlURL, *stateDir, *adminToken)
	if err != nil {
		return err
	}
	ctx, cancel := adminContext()
	defer cancel()
	created, err := admin.CreateInvite(ctx, pos[0], req)
	if err != nil {
		return err
	}
	fmt.Printf("Invite created for tenant %s (role %s, uses up to %d, expires %s)\n", created.TenantID, created.Role, created.MaxUses, created.ExpiresAt.Format(time.RFC3339))
	fmt.Printf("  Invite link: %s\n", created.InviteURL)
	fmt.Printf("  Token:       %s\n", created.Token)
	fmt.Println("Share the invite link with the user; they run: fencepost join '<invite-link>'")
	return nil
}

func cmdInviteList(args []string) error {
	fs := newFlagSet("invite list")
	controlURL, adminToken, stateDir := adminCommonFlags(fs)
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: fencepost invite list <tenant>")
	}
	admin, err := resolveAdmin(*controlURL, *stateDir, *adminToken)
	if err != nil {
		return err
	}
	ctx, cancel := adminContext()
	defer cancel()
	invites, err := admin.ListInvites(ctx, pos[0])
	if err != nil {
		return err
	}
	if len(invites) == 0 {
		fmt.Printf("No invites for tenant %s.\n", pos[0])
		return nil
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tROLE\tUSES\tEXPIRES\tSTATE")
	now := time.Now()
	for _, inv := range invites {
		state := "active"
		if inv.Revoked {
			state = "revoked"
		} else if !inv.ExpiresAt.After(now) {
			state = "expired"
		} else if inv.Uses >= inv.MaxUses {
			state = "used"
		}
		fmt.Fprintf(tw, "%s\t%s\t%d/%d\t%s\t%s\n", inv.ID, inv.Role, inv.Uses, inv.MaxUses, inv.ExpiresAt.Format(time.RFC3339), state)
	}
	return tw.Flush()
}

func cmdInviteRevoke(args []string) error {
	fs := newFlagSet("invite revoke")
	controlURL, adminToken, stateDir := adminCommonFlags(fs)
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 2 {
		return errors.New("usage: fencepost invite revoke <tenant> <invite-id>")
	}
	admin, err := resolveAdmin(*controlURL, *stateDir, *adminToken)
	if err != nil {
		return err
	}
	ctx, cancel := adminContext()
	defer cancel()
	if err := admin.RevokeInvite(ctx, pos[0], pos[1]); err != nil {
		return err
	}
	fmt.Printf("Revoked invite %s in tenant %s\n", pos[1], pos[0])
	return nil
}

func cmdAuthKey(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: fencepost auth-key <create|list|revoke> ...")
	}
	switch args[0] {
	case "create":
		return cmdAuthKeyCreate(args[1:])
	case "list", "ls":
		return cmdAuthKeyList(args[1:])
	case "revoke":
		return cmdAuthKeyRevoke(args[1:])
	default:
		return fmt.Errorf("unknown auth-key subcommand %q", args[0])
	}
}

func cmdAuthKeyCreate(args []string) error {
	fs := newFlagSet("auth-key create")
	controlURL, adminToken, stateDir := adminCommonFlags(fs)
	tags := fs.String("tags", "", "comma-separated ACL tags (e.g. tag:strata-cluster)")
	clusterName := fs.String("cluster-name", "", "optional Strata cluster name label")
	reusable := fs.Bool("reusable", true, "allow the key to enroll/refresh multiple times")
	ephemeral := fs.Bool("ephemeral", false, "register nodes as ephemeral with automatic lease expiry")
	ttl := fs.Duration("ttl", 0, "key lifetime (default control InviteTTL)")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	var tenantArg string
	if len(pos) == 1 {
		tenantArg = strings.TrimSpace(pos[0])
	} else {
		return errors.New("usage: fencepost auth-key create <tenant> [--tags tag:a,tag:b] [--cluster-name name] [--single-use] [--ephemeral]")
	}
	admin, err := resolveAdmin(*controlURL, *stateDir, *adminToken)
	if err != nil {
		return err
	}
	req := api.CreateAuthKeyRequest{
		Reusable:    *reusable,
		Ephemeral:   *ephemeral,
		Tags:        parseTagList(*tags),
		ClusterName: strings.TrimSpace(*clusterName),
	}
	if *ttl > 0 {
		req.TTLSeconds = int(ttl.Seconds())
	}
	ctx, cancel := adminContext()
	defer cancel()
	created, err := admin.CreateAuthKey(ctx, tenantArg, req)
	if err != nil {
		return err
	}
	fmt.Printf("Created auth key %s for tenant %s\n", created.ID, created.TenantID)
	fmt.Printf("Key (shown once): %s\n", created.Key)
	if created.ClusterName != "" {
		fmt.Printf("Cluster: %s\n", created.ClusterName)
	}
	if len(created.Tags) > 0 {
		fmt.Printf("Tags: %s\n", strings.Join(created.Tags, ", "))
	}
	return nil
}

func cmdAuthKeyList(args []string) error {
	fs := newFlagSet("auth-key list")
	controlURL, adminToken, stateDir := adminCommonFlags(fs)
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: fencepost auth-key list <tenant>")
	}
	admin, err := resolveAdmin(*controlURL, *stateDir, *adminToken)
	if err != nil {
		return err
	}
	ctx, cancel := adminContext()
	defer cancel()
	keys, err := admin.ListAuthKeys(ctx, strings.TrimSpace(pos[0]))
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tREUSABLE\tEPHEMERAL\tTAGS\tCLUSTER\tEXPIRES\tREVOKED")
	for _, k := range keys {
		fmt.Fprintf(tw, "%s\t%t\t%t\t%s\t%s\t%s\t%t\n", k.ID, k.Reusable, k.Ephemeral, strings.Join(k.Tags, ","), k.ClusterName, k.ExpiresAt.Format(time.RFC3339), k.Revoked)
	}
	return tw.Flush()
}

func cmdAuthKeyRevoke(args []string) error {
	fs := newFlagSet("auth-key revoke")
	controlURL, adminToken, stateDir := adminCommonFlags(fs)
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 2 {
		return errors.New("usage: fencepost auth-key revoke <tenant> <key-id>")
	}
	admin, err := resolveAdmin(*controlURL, *stateDir, *adminToken)
	if err != nil {
		return err
	}
	ctx, cancel := adminContext()
	defer cancel()
	if err := admin.RevokeAuthKey(ctx, strings.TrimSpace(pos[0]), strings.TrimSpace(pos[1])); err != nil {
		return err
	}
	fmt.Printf("Revoked auth key %s in tenant %s\n", pos[1], pos[0])
	return nil
}
