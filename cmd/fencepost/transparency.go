package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/radryc/fencepost/pkg/client"
	"github.com/radryc/fencepost/pkg/transparency"
)

func resolvePublicControlURL(flagVal, stateDir string) (string, error) {
	controlURL := strings.TrimSpace(flagVal)
	if controlURL == "" {
		controlURL = strings.TrimSpace(os.Getenv("FENCEPOST_CONTROL_URL"))
	}
	if controlURL == "" {
		paths := client.Paths(client.ResolveStateDir(stateDir))
		if cfg, err := client.LoadConfig(paths.ConfigPath); err == nil && cfg != nil {
			controlURL = strings.TrimSpace(cfg.ControlURL)
		}
	}
	if controlURL == "" {
		return "", errors.New("control URL required: pass --control-url, set FENCEPOST_CONTROL_URL, or enroll this device first")
	}
	return normalizeDirectControlURL(controlURL)
}

func cmdTransparency(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: fencepost transparency log|verify [--control-url <url>] [--since N] [--verify-key <key>] [--pin]")
	}
	switch args[0] {
	case "log", "list", "ls", "verify":
		return cmdTransparencyLog(args[1:])
	default:
		return fmt.Errorf("unknown transparency subcommand %q", args[0])
	}
}

func cmdTransparencyLog(args []string) error {
	fs := newFlagSet("transparency log")
	controlURLFlag := fs.String("control-url", "", "control plane API base URL")
	stateDir := fs.String("state-dir", "", "state directory (used to locate config/control URL and pinned key)")
	since := fs.Uint64("since", 0, "first log index to fetch")
	verifyKey := fs.String("verify-key", "", "expected log public key (base64/hex or path to a key file)")
	pin := fs.Bool("pin", false, "pin the observed transparency public key in config.yaml (first use / key rotation)")
	tenant := fs.String("tenant", "", "only display entries for this tenant (verification always covers the full fetched log)")
	asJSON := fs.Bool("json", false, "print JSON")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 1 {
		return errors.New("usage: fencepost transparency log [--since N] [--verify-key <key>] [--pin] [--json]")
	}
	controlURL, err := resolvePublicControlURL(*controlURLFlag, *stateDir)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cl := client.New(controlURL, nil)
	resp, err := cl.TransparencyLog(ctx, *since)
	if err != nil {
		return err
	}
	pub, err := transparency.DecodePublicKey(resp.PublicKey)
	if err != nil {
		return fmt.Errorf("invalid transparency public key from server: %w", err)
	}
	// Determine the expected pinned key: explicit --verify-key wins, then
	// config.yaml's pinned transparencyKey.
	expected := strings.TrimSpace(*verifyKey)
	paths := client.Paths(client.ResolveStateDir(*stateDir))
	if expected == "" {
		if cfg, err := client.LoadConfig(paths.ConfigPath); err == nil && cfg != nil {
			expected = strings.TrimSpace(cfg.TransparencyKey)
		}
	}
	if expected != "" {
		if raw, err := os.ReadFile(expected); err == nil {
			expected = strings.TrimSpace(string(raw))
		}
		expPub, err := transparency.DecodePublicKey(expected)
		if err != nil {
			return fmt.Errorf("invalid expected transparency key: %w", err)
		}
		if !bytes.Equal(expPub, pub) {
			return fmt.Errorf("transparency key mismatch: server key %s (%s) does not match pinned/expected key", resp.PublicKey, keyFingerprint(pub))
		}
	}
	if len(resp.Entries) > 0 || *since == 0 {
		if err := transparency.Verify(resp.Entries, pub); err != nil {
			return fmt.Errorf("transparency log verification failed: %w", err)
		}
	}
	if *pin {
		cfg, err := client.LoadConfig(paths.ConfigPath)
		if err != nil {
			if os.IsNotExist(err) {
				return errors.New("cannot pin transparency key: config.yaml does not exist (enroll first or use --verify-key)")
			}
			return err
		}
		cfg.TransparencyKey = resp.PublicKey
		if err := client.SaveConfig(paths.ConfigPath, cfg); err != nil {
			return fmt.Errorf("pin transparency key: %w", err)
		}
	}
	displayEntries := resp.Entries
	if t := strings.ToLower(strings.TrimSpace(*tenant)); t != "" {
		filtered := make([]transparency.Entry, 0, len(resp.Entries))
		for _, e := range resp.Entries {
			if strings.ToLower(e.TenantID) == t {
				filtered = append(filtered, e)
			}
		}
		displayEntries = filtered
	}
	if *asJSON {
		raw, _ := json.MarshalIndent(map[string]any{
			"verified":  true,
			"publicKey": resp.PublicKey,
			"keyId":     resp.KeyID,
			"head":      resp.Head,
			"entries":   displayEntries,
		}, "", "  ")
		fmt.Println(string(raw))
		return nil
	}
	fmt.Printf("Transparency log verified: %d entr%s (head %s, key %s)\n",
		len(displayEntries), plural(len(displayEntries), "y", "ies"), shortHash(resp.Head), resp.KeyID)
	if len(displayEntries) == 0 {
		return nil
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "INDEX\tTIME\tACTION\tTENANT\tNODE\tNODEKEY\tHASH")
	for _, e := range displayEntries {
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\t%s\n",
			e.Index, e.Time.UTC().Format(time.RFC3339), e.Action, e.TenantID, e.NodeID, shortHash(e.NodeKey), shortHash(e.Hash))
	}
	return tw.Flush()
}

func keyFingerprint(pub []byte) string {
	// Short deterministic fingerprint for error messages.
	enc := base64.StdEncoding.EncodeToString(pub)
	if len(enc) > 12 {
		enc = enc[:12] + "…"
	}
	return enc
}

func shortHash(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 16 {
		return s[:16] + "…"
	}
	return s
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
