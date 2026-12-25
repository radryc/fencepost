// Package kernelwg provides an optional Linux kernel WireGuard fast-path
// adapter. It configures a kernel wireguard netdev through the standard ip and
// wg command-line tools (wireguard-tools), driven by a small injectable Runner
// so the command planning and reconciliation logic is testable without root or
// kernel modules.
package kernelwg

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/radryc/fencepost/pkg/api"
)

// Runner executes a command and returns an error on non-zero exit.
type Runner interface {
	Run(ctx context.Context, name string, args []string, stdin []byte) error
}

// ExecRunner runs commands via os/exec.
type ExecRunner struct{}

// Run executes name with args.
func (ExecRunner) Run(ctx context.Context, name string, args []string, stdin []byte) error {
	cmd := exec.CommandContext(ctx, name, args...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// PeerConfig is one kernel WireGuard peer.
type PeerConfig struct {
	NodeID     string
	PublicKey  string // base64 Curve25519 public key
	Endpoint   string // optional host:port
	AllowedIPs []string
	PSK        [32]byte
	HasPSK     bool
}

// Manager reconciles a kernel WireGuard interface.
type Manager struct {
	InterfaceName string
	PrivateKey    *ecdh.PrivateKey
	ListenPort    int
	MTU           int
	Runner        Runner

	mu      sync.Mutex
	started bool
	closed  bool
	peers   map[string]PeerConfig // nodeID -> config
	temps   []string
}

// NewManager validates config and creates a kernel WG manager.
func NewManager(iface string, priv *ecdh.PrivateKey, listenPort, mtu int, runner Runner) (*Manager, error) {
	if strings.TrimSpace(iface) == "" {
		return nil, errors.New("kernelwg: interface name is required")
	}
	if priv == nil {
		return nil, errors.New("kernelwg: NodeKey private key is required")
	}
	if listenPort <= 0 || listenPort > 65535 {
		listenPort = 41820
	}
	if mtu <= 0 {
		mtu = api.DefaultMTU
	}
	if runner == nil {
		runner = ExecRunner{}
	}
	return &Manager{
		InterfaceName: iface,
		PrivateKey:    priv,
		ListenPort:    listenPort,
		MTU:           mtu,
		Runner:        runner,
		peers:         make(map[string]PeerConfig),
	}, nil
}

// Start creates the WireGuard link and installs the interface private key and
// listen port.
func (m *Manager) Start(ctx context.Context) error {
	if runtime.GOOS != "linux" {
		return errors.New("kernelwg: Linux kernel WireGuard fast path is only supported on Linux")
	}
	m.mu.Lock()
	if m.started {
		m.mu.Unlock()
		return errors.New("kernelwg: manager already started")
	}
	m.mu.Unlock()
	if err := m.Runner.Run(ctx, "ip", []string{"link", "add", "dev", m.InterfaceName, "type", "wireguard"}, nil); err != nil {
		return fmt.Errorf("kernelwg: create wireguard interface %s: %w", m.InterfaceName, err)
	}
	keyPath, err := writeTempKey(clampPrivateKey(m.PrivateKey.Bytes()))
	if err != nil {
		_ = m.Runner.Run(ctx, "ip", []string{"link", "del", "dev", m.InterfaceName}, nil)
		return err
	}
	m.temps = append(m.temps, keyPath)
	if err := m.Runner.Run(ctx, "wg", []string{"set", m.InterfaceName, "listen-port", fmt.Sprintf("%d", m.ListenPort), "private-key", keyPath}, nil); err != nil {
		m.cleanupTempKeys()
		_ = m.Runner.Run(ctx, "ip", []string{"link", "del", "dev", m.InterfaceName}, nil)
		return fmt.Errorf("kernelwg: configure interface %s: %w", m.InterfaceName, err)
	}
	m.mu.Lock()
	m.started = true
	m.mu.Unlock()
	return nil
}

func clampPrivateKey(b []byte) []byte {
	out := append([]byte(nil), b...)
	if len(out) >= 32 {
		out[0] &= 248
		out[31] &= 127
		out[31] |= 64
	}
	return out
}

func writeTempKey(raw []byte) (string, error) {
	f, err := os.CreateTemp("", "fencepost-wgkey-*")
	if err != nil {
		return "", err
	}
	name := f.Name()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(name)
		return "", err
	}
	encoded := base64.StdEncoding.EncodeToString(raw) + "\n"
	if _, err := f.WriteString(encoded); err != nil {
		_ = f.Close()
		_ = os.Remove(name)
		return "", err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(name)
		return "", err
	}
	return name, nil
}

func (m *Manager) cleanupTempKeys() {
	for _, p := range m.temps {
		_ = os.Remove(p)
	}
	m.temps = nil
}

// SyncPeers reconciles kernel WireGuard peers and their allowed IPs/endpoints/
// preshared keys with configs. Removed peers are deleted.
func (m *Manager) SyncPeers(ctx context.Context, configs []PeerConfig) error {
	m.mu.Lock()
	if !m.started || m.closed {
		m.mu.Unlock()
		return errors.New("kernelwg: manager is not started")
	}
	prev := make(map[string]PeerConfig, len(m.peers))
	for k, v := range m.peers {
		prev[k] = v
	}
	m.mu.Unlock()
	next := make(map[string]PeerConfig, len(configs))
	for _, pc := range configs {
		if strings.TrimSpace(pc.PublicKey) == "" || len(pc.AllowedIPs) == 0 {
			continue
		}
		next[pc.NodeID] = pc
	}
	// Remove peers that disappeared.
	var removed []string
	for nodeID, old := range prev {
		if _, ok := next[nodeID]; !ok {
			removed = append(removed, old.PublicKey)
		}
	}
	sort.Strings(removed)
	for _, pub := range removed {
		if err := m.Runner.Run(ctx, "wg", []string{"set", m.InterfaceName, "peer", pub, "remove"}, nil); err != nil {
			return fmt.Errorf("kernelwg: remove peer %s: %w", pub, err)
		}
	}
	ids := make([]string, 0, len(next))
	for id := range next {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		pc := next[id]
		args := []string{"set", m.InterfaceName, "peer", pc.PublicKey, "allowed-ips", strings.Join(pc.AllowedIPs, ",")}
		if pc.Endpoint != "" {
			args = append(args, "endpoint", pc.Endpoint)
		}
		if pc.HasPSK {
			keyPath, err := writeTempKey(pc.PSK[:])
			if err != nil {
				return err
			}
			if err := m.Runner.Run(ctx, "wg", append(args, "preshared-key", keyPath), nil); err != nil {
				_ = os.Remove(keyPath)
				return fmt.Errorf("kernelwg: configure peer %s: %w", id, err)
			}
			_ = os.Remove(keyPath)
		} else {
			if err := m.Runner.Run(ctx, "wg", args, nil); err != nil {
				return fmt.Errorf("kernelwg: configure peer %s: %w", id, err)
			}
		}
	}
	m.mu.Lock()
	m.peers = next
	m.mu.Unlock()
	return nil
}

// SetEndpoint updates one peer's endpoint in the kernel.
func (m *Manager) SetEndpoint(ctx context.Context, publicKey, endpoint string) error {
	if strings.TrimSpace(publicKey) == "" || strings.TrimSpace(endpoint) == "" {
		return nil
	}
	m.mu.Lock()
	started := m.started && !m.closed
	m.mu.Unlock()
	if !started {
		return nil
	}
	return m.Runner.Run(ctx, "wg", []string{"set", m.InterfaceName, "peer", publicKey, "endpoint", endpoint}, nil)
}

// SetPSK updates one peer's preshared key in the kernel.
func (m *Manager) SetPSK(ctx context.Context, publicKey string, psk [32]byte) error {
	if strings.TrimSpace(publicKey) == "" {
		return nil
	}
	m.mu.Lock()
	started := m.started && !m.closed
	m.mu.Unlock()
	if !started {
		return nil
	}
	keyPath, err := writeTempKey(psk[:])
	if err != nil {
		return err
	}
	defer os.Remove(keyPath)
	return m.Runner.Run(ctx, "wg", []string{"set", m.InterfaceName, "peer", publicKey, "preshared-key", keyPath}, nil)
}

// Close deletes the kernel WireGuard interface and temp key files.
func (m *Manager) Close() error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	started := m.started
	m.started = false
	m.cleanupTempKeys()
	m.mu.Unlock()
	if !started {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return m.Runner.Run(ctx, "ip", []string{"link", "del", "dev", m.InterfaceName}, nil)
}

// PublicKeyBase64 returns the base64-encoded public key for a private key.
func PublicKeyBase64(priv *ecdh.PrivateKey) string {
	pub := priv.PublicKey().Bytes()
	return base64.StdEncoding.EncodeToString(pub)
}

// HexToBase64 converts a hex-encoded Curve25519 public key (as stored in the
// engine's UAPI map) to the standard base64 form expected by wg.
func HexToBase64(hexKey string) (string, error) {
	raw, err := hex.DecodeString(strings.TrimSpace(hexKey))
	if err != nil || len(raw) != 32 {
		return "", fmt.Errorf("kernelwg: invalid hex public key")
	}
	return base64.StdEncoding.EncodeToString(raw), nil
}
