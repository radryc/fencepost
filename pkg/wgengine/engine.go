package wgengine

import (
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sort"
	"strings"
	"sync"

	"golang.zx2c4.com/wireguard/device"
	wgtun "golang.zx2c4.com/wireguard/tun"

	"github.com/radryc/fencepost/pkg/api"
	fpfilter "github.com/radryc/fencepost/pkg/filter"
	"github.com/radryc/fencepost/pkg/kernelwg"
	"github.com/radryc/fencepost/pkg/policy"
	tunpkg "github.com/radryc/fencepost/pkg/tun"
)

// EngineConfig configures a WireGuard Engine.
type EngineConfig struct {
	NodeID         string
	NodeKey        *ecdh.PrivateKey // WireGuard NodeKey private key
	MeshSock       *MeshSock
	InterfaceName  string       // default "fp0"
	MTU            int          // default api.DefaultMTU (1200)
	Tun            wgtun.Device // optional injected TUN (tests/embedding); created when nil
	Logger         *slog.Logger
	OnOSConfigured func() // called after OS interface/routes succeed, before split-DNS applies

	// Optional Linux kernel WireGuard fast path. When enabled, MeshSock and
	// Tun are not used for payload transport; kernelwg configures a kernel
	// wireguard netdev via ip/wg instead.
	KernelWireGuard  bool
	KernelListenPort int
	KernelRunner     kernelwg.Runner
}

// Engine owns a wireguard-go device bound to MeshSock's UDP socket and a
// platform TUN interface. Peer configuration is reconciled from the netmap.
type Engine struct {
	cfg    EngineConfig
	logger *slog.Logger

	mu           sync.Mutex
	started      bool
	closed       bool
	managedTun   bool // true when Engine created the TUN and should configure OS networking
	dev          *device.Device
	tunDev       wgtun.Device
	filter       *fpfilter.Device
	iface         string
	peers         map[string]string // nodeID -> peer NodeKey as UAPI hex
	peerEndpoints map[string]string // nodeID -> last configured endpoint
	peerPSKs      map[string][32]byte
	planKey      string
	routePlan    tunpkg.RoutePlan
	osConfigErr  string
	dnsPlan      tunpkg.DNSPlan
	dnsPlanKey   string
	dnsHandle    *tunpkg.DNSHandle
	dnsConfigErr string
	exitNode     string
	lastNetmap   *api.Netmap
	kernel       *kernelwg.Manager
}

// NewEngine validates cfg and constructs an Engine. Call Start to create the
// TUN (unless injected), bring up WireGuard, and bind MeshSock.
func NewEngine(cfg EngineConfig) (*Engine, error) {
	if strings.TrimSpace(cfg.NodeID) == "" {
		return nil, errors.New("wgengine: NodeID is required")
	}
	if cfg.NodeKey == nil {
		return nil, errors.New("wgengine: NodeKey is required")
	}
	if cfg.MeshSock == nil && !cfg.KernelWireGuard {
		return nil, errors.New("wgengine: MeshSock is required")
	}
	if cfg.InterfaceName == "" {
		cfg.InterfaceName = "fp0"
	}
	if cfg.MTU <= 0 {
		cfg.MTU = api.DefaultMTU
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	return &Engine{
		cfg:           cfg,
		logger:        cfg.Logger,
		peers:         make(map[string]string),
		peerEndpoints: make(map[string]string),
		peerPSKs:      make(map[string][32]byte),
	}, nil
}

// Start creates/brings up the TUN device and WireGuard engine. The MeshSock
// passed in the config must already be started.
func (e *Engine) Start(ctx context.Context) error {
	e.mu.Lock()
	if e.started {
		e.mu.Unlock()
		return errors.New("wgengine: engine already started")
	}
	if e.closed {
		e.mu.Unlock()
		return errors.New("wgengine: engine is closed")
	}
	e.mu.Unlock()

	if e.cfg.KernelWireGuard {
		mgr, err := kernelwg.NewManager(e.cfg.InterfaceName, e.cfg.NodeKey, e.cfg.KernelListenPort, e.cfg.MTU, e.cfg.KernelRunner)
		if err != nil {
			return err
		}
		if err := mgr.Start(ctx); err != nil {
			return err
		}
		e.mu.Lock()
		e.kernel = mgr
		e.iface = e.cfg.InterfaceName
		e.managedTun = true
		e.peers = make(map[string]string)
		e.peerEndpoints = make(map[string]string)
		e.peerPSKs = make(map[string][32]byte)
		e.started = true
		e.mu.Unlock()
		return nil
	}

	tunDev := e.cfg.Tun
	managedTun := tunDev == nil
	if tunDev == nil {
		var err error
		tunDev, err = tunpkg.Create(e.cfg.InterfaceName, e.cfg.MTU)
		if err != nil {
			return err
		}
	}
	filterDev := fpfilter.Wrap(tunDev)
	dev := device.NewDevice(filterDev, e.cfg.MeshSock.Bind(), newDeviceLogger(e.logger))
	var sk device.NoisePrivateKey
	copy(sk[:], e.cfg.NodeKey.Bytes())
	clampNoisePrivateKey(&sk)
	if err := dev.SetPrivateKey(sk); err != nil {
		dev.Close()
		return fmt.Errorf("wgengine: set WireGuard private key: %w", err)
	}
	if err := ctx.Err(); err != nil {
		dev.Close()
		return err
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return fmt.Errorf("wgengine: bring up WireGuard device: %w", err)
	}
	iface := e.cfg.InterfaceName
	if name, err := tunDev.Name(); err == nil && name != "" {
		iface = name
	}
	e.mu.Lock()
	e.dev = dev
	e.tunDev = tunDev
	e.filter = filterDev
	e.iface = iface
	e.managedTun = managedTun
	e.peers = make(map[string]string)
	e.peerEndpoints = make(map[string]string)
	e.peerPSKs = make(map[string][32]byte)
	e.started = true
	e.mu.Unlock()
	return nil
}

func clampNoisePrivateKey(sk *device.NoisePrivateKey) {
	sk[0] &= 248
	sk[31] &= 127
	sk[31] |= 64
}

// InterfaceName returns the actual TUN/Wintun interface name.
func (e *Engine) InterfaceName() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.iface
}

// Close brings the WireGuard device down and closes the TUN interface.
func (e *Engine) Close() error {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return nil
	}
	e.closed = true
	dev := e.dev
	kernel := e.kernel
	e.kernel = nil
	e.dev = nil
	e.filter = nil
	e.started = false
	e.peers = make(map[string]string)
	e.peerEndpoints = make(map[string]string)
	e.peerPSKs = make(map[string][32]byte)
	e.planKey = ""
	e.routePlan = tunpkg.RoutePlan{}
	e.osConfigErr = ""
	e.exitNode = ""
	e.lastNetmap = nil
	dnsHandle := e.dnsHandle
	e.dnsHandle = nil
	e.dnsPlan = tunpkg.DNSPlan{}
	e.dnsPlanKey = ""
	e.dnsConfigErr = ""
	e.mu.Unlock()
	if dnsHandle != nil {
		_ = dnsHandle.Revert()
	}
	if dev != nil {
		dev.Close()
	}
	if kernel != nil {
		_ = kernel.Close()
	}
	return nil
}

// UpdateNetmap reconciles WireGuard peers and allowed IPs with nm. Each peer
// gets its IPv4 /32 (and optional IPv6 /128) allowed IP plus the best known
// direct endpoint (measured MeshSock path first, then advertised candidates).
func (e *Engine) UpdateNetmap(nm *api.Netmap) error {
	e.mu.Lock()
	dev := e.dev
	kernel := e.kernel
	started := e.started
	existingPeers := make(map[string]string, len(e.peers))
	for k, v := range e.peers {
		existingPeers[k] = v
	}
	existingEndpoints := make(map[string]string, len(e.peerEndpoints))
	for k, v := range e.peerEndpoints {
		existingEndpoints[k] = v
	}
	existingPSKs := make(map[string][32]byte, len(e.peerPSKs))
	for k, v := range e.peerPSKs {
		existingPSKs[k] = v
	}
	exitNode := e.exitNode
	e.mu.Unlock()
	if !started || (dev == nil && kernel == nil) {
		return errors.New("wgengine: engine is not started")
	}
	if nm == nil {
		nm = &api.Netmap{}
	}
	paths := map[string]PathState{}
	relayEnabled := false
	if e.cfg.MeshSock != nil {
		paths = e.cfg.MeshSock.Paths()
		relayEnabled = e.cfg.MeshSock.RelayEnabled()
	}
	type desiredPeer struct {
		node     api.NodeView
		pubHex   string
		ip       netip.Addr
		endpoint string
		allowed  []string
	}
	desired := make([]desiredPeer, 0, len(nm.Peers))
	desiredPubs := make(map[string]bool, len(nm.Peers))
	newPeers := make(map[string]string, len(nm.Peers))
	newEndpoints := make(map[string]string, len(nm.Peers))
	newPSKs := make(map[string][32]byte)
	var kernelPeers []kernelwg.PeerConfig
	for _, p := range nm.Peers {
		if p.NodeKey == "" || p.IPv4 == "" {
			continue
		}
		pubHex, err := nodeKeyHex(p.NodeKey)
		if err != nil {
			e.logger.Debug("skipping peer with invalid NodeKey", "peer", p.ID, "error", err)
			continue
		}
		ip, err := netip.ParseAddr(p.IPv4)
		if err != nil || !ip.Is4() {
			continue
		}
		newPeers[p.ID] = pubHex
		desiredPubs[pubHex] = true
		endpoint := choosePeerEndpoint(p, paths[p.ID], relayEnabled)
		if endpoint != "" {
			newEndpoints[p.ID] = endpoint
		}
		allowed := make([]string, 0, 4+len(p.AdvertiseRoutes))
		allowed = append(allowed, ip.String()+"/32")
		if p.IPv6 != "" {
			if ip6, err := netip.ParseAddr(p.IPv6); err == nil && ip6.Is6() {
				allowed = append(allowed, ip6.String()+"/128")
			}
		}
		for _, rawRoute := range p.AdvertiseRoutes {
			pfx, err := netip.ParsePrefix(strings.TrimSpace(rawRoute))
			if err != nil || pfx.Bits() == 0 {
				continue
			}
			allowed = append(allowed, pfx.Masked().String())
		}
		if p.ExitNode && p.ID == exitNode {
			allowed = append(allowed, "0.0.0.0/0", "::/0")
		}
		desired = append(desired, desiredPeer{
			node:     p,
			pubHex:   pubHex,
			ip:       ip,
			endpoint: endpoint,
			allowed:  allowed,
		})
	}
	var b strings.Builder
	for _, oldPub := range existingPeers {
		if !desiredPubs[oldPub] {
			b.WriteString("public_key=" + oldPub + "\n")
			b.WriteString("remove=true\n")
		}
	}
	for _, dp := range desired {
		p := dp.node
		pubHex := dp.pubHex
		b.WriteString("public_key=" + pubHex + "\n")
		if psk, ok := existingPSKs[p.ID]; ok {
			b.WriteString("preshared_key=" + hex.EncodeToString(psk[:]) + "\n")
			newPSKs[p.ID] = psk
		}
		existed := existingPeers[p.ID] == pubHex
		if dp.endpoint != "" {
			// Avoid overwriting wireguard-go's live roamed endpoint on
			// unrelated netmap refreshes.
			if !existed || existingEndpoints[p.ID] != dp.endpoint {
				b.WriteString("endpoint=" + dp.endpoint + "\n")
			}
			b.WriteString("persistent_keepalive_interval=25\n")
		}
		b.WriteString("replace_allowed_ips=true\n")
		for _, aip := range dp.allowed {
			b.WriteString("allowed_ip=" + aip + "\n")
		}
		if kernel != nil {
			pubKeyB64, err := kernelwg.HexToBase64(pubHex)
			if err != nil {
				continue
			}
			psk, hasPSK := existingPSKs[p.ID]
			kernelPeers = append(kernelPeers, kernelwg.PeerConfig{
				NodeID: p.ID, PublicKey: pubKeyB64, Endpoint: dp.endpoint,
				AllowedIPs: dp.allowed, PSK: psk, HasPSK: hasPSK,
			})
		}
	}
	if kernel != nil {
		if err := kernel.SyncPeers(context.Background(), kernelPeers); err != nil {
			return fmt.Errorf("wgengine: configure kernel WireGuard peers: %w", err)
		}
	} else if b.Len() > 0 {
		b.WriteString("\n")
		if err := dev.IpcSet(b.String()); err != nil {
			return fmt.Errorf("wgengine: configure peers: %w", err)
		}
	}
	e.mu.Lock()
	e.peers = newPeers
	e.peerEndpoints = newEndpoints
	e.peerPSKs = newPSKs
	e.lastNetmap = nm
	e.mu.Unlock()
	filterErr := e.updateFilter(nm)
	e.reconcileOS(nm)
	if e.OSConfigError() == "" && e.cfg.OnOSConfigured != nil {
		e.cfg.OnOSConfigured()
	}
	e.reconcileDNS(nm)
	return filterErr
}

func (e *Engine) updateFilter(nm *api.Netmap) error {
	e.mu.Lock()
	f := e.filter
	e.mu.Unlock()
	if f == nil {
		return nil
	}
	compiled, err := policy.Compile(nm.Policy, nm.Self, nm.Peers)
	if err != nil {
		f.SetDenyAll()
		e.logger.Warn("invalid ACL policy; receiver filter is failing closed", "error", err)
		return fmt.Errorf("wgengine: compile ACL policy: %w", err)
	}
	f.SetPolicy(compiled)
	return nil
}

// reconcileOS computes and applies TUN addresses and mesh routes. Only
// engines that created their own TUN (not test-injected devices) perform OS
// configuration.
func (e *Engine) reconcileOS(nm *api.Netmap) {
	e.mu.Lock()
	managed := e.managedTun
	iface := e.iface
	mtu := e.cfg.MTU
	e.mu.Unlock()
	if !managed || iface == "" || nm == nil || nm.Self.IPv4 == "" || nm.Network.CIDR == "" {
		return
	}
	ip, err := netip.ParseAddr(nm.Self.IPv4)
	if err != nil {
		e.setOSConfigErr(fmt.Errorf("invalid self IPv4 %q: %w", nm.Self.IPv4, err))
		return
	}
	cidr, err := netip.ParsePrefix(nm.Network.CIDR)
	if err != nil {
		e.setOSConfigErr(fmt.Errorf("invalid mesh CIDR %q: %w", nm.Network.CIDR, err))
		return
	}
	var ipv6 netip.Addr
	if nm.Self.IPv6 != "" {
		if a, err := netip.ParseAddr(nm.Self.IPv6); err == nil && a.Is6() {
			ipv6 = a
		}
	}
	var meshIP netip.Addr
	if nm.MeshDNSIP != "" {
		a, err := netip.ParseAddr(nm.MeshDNSIP)
		if err != nil || !a.Is4() {
			e.setOSConfigErr(fmt.Errorf("invalid MeshDNS IP %q", nm.MeshDNSIP))
			return
		}
		meshIP = a.Unmap()
	}
	peerIPs := make([]netip.Addr, 0, len(nm.Peers))
	extraRoutes := make([]netip.Prefix, 0)
	exitActive := false
	e.mu.Lock()
	selectedExit := e.exitNode
	e.mu.Unlock()
	for _, p := range nm.Peers {
		if a, err := netip.ParseAddr(p.IPv4); err == nil && a.Is4() {
			peerIPs = append(peerIPs, a)
		}
		for _, rawRoute := range p.AdvertiseRoutes {
			if pfx, err := netip.ParsePrefix(strings.TrimSpace(rawRoute)); err == nil && pfx.Bits() > 0 {
				extraRoutes = append(extraRoutes, pfx.Masked())
			}
		}
		if p.ExitNode && p.ID == selectedExit {
			exitActive = true
		}
	}
	uplinks, err := tunpkg.UplinkPrefixes()
	if err != nil {
		e.setOSConfigErr(fmt.Errorf("enumerate uplink prefixes: %w", err))
		return
	}
	plan, err := tunpkg.PlanNetwork(tunpkg.NetworkConfig{
		InterfaceName:  iface,
		IPv4:           ip,
		IPv6:           ipv6,
		MeshDNSIP:      meshIP,
		MeshCIDR:       cidr,
		PeerIPs:        peerIPs,
		ExtraRoutes:    extraRoutes,
		ExitNode:       exitActive,
		UplinkPrefixes: uplinks,
		MTU:            mtu,
	})
	if err != nil {
		e.setOSConfigErr(err)
		return
	}
	key := plan.Key()
	e.mu.Lock()
	if e.planKey == key && e.osConfigErr == "" {
		e.mu.Unlock()
		return
	}
	e.mu.Unlock()
	if err := tunpkg.ApplyNetwork(plan); err != nil {
		e.setOSConfigErr(err)
		e.logger.Debug("OS interface/route configuration failed", "error", err)
		return
	}
	e.mu.Lock()
	e.routePlan = plan
	e.planKey = key
	e.osConfigErr = ""
	e.mu.Unlock()
}

func (e *Engine) setOSConfigErr(err error) {
	e.mu.Lock()
	if err != nil {
		e.osConfigErr = err.Error()
	}
	e.mu.Unlock()
}

// Routes returns the currently applied interface route prefixes.
func (e *Engine) Routes() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]string, len(e.routePlan.Routes))
	for i, p := range e.routePlan.Routes {
		out[i] = p.String()
	}
	return out
}

// ExcludedUplinks returns overlapping physical prefixes that forced split
// per-peer routing.
func (e *Engine) ExcludedUplinks() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]string, len(e.routePlan.ExcludedUplinks))
	for i, p := range e.routePlan.ExcludedUplinks {
		out[i] = p.String()
	}
	return out
}

// OSConfigError returns the last interface/route configuration error, if any.
func (e *Engine) OSConfigError() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.osConfigErr
}

// reconcileDNS applies or reverts split-DNS configuration for the mesh
// interface. Only engines that own their TUN device perform OS resolver
// configuration.
func (e *Engine) reconcileDNS(nm *api.Netmap) {
	e.mu.Lock()
	managed := e.managedTun
	iface := e.iface
	e.mu.Unlock()
	if !managed || iface == "" || nm == nil || nm.MeshDNSIP == "" {
		return
	}
	ip, err := netip.ParseAddr(nm.MeshDNSIP)
	if err != nil || (!ip.Is4() && !ip.Is6()) {
		e.setDNSConfigErr(fmt.Errorf("invalid MeshDNS IP %q", nm.MeshDNSIP))
		return
	}
	plan, err := tunpkg.PlanDNS(tunpkg.DNSConfig{
		InterfaceName:    iface,
		DNSAddresses:     []netip.Addr{ip},
		NetworkDomain:    nm.Network.Domain,
		PublicMeshDomain: nm.Network.PublicMeshDomain,
	})
	if err != nil {
		e.setDNSConfigErr(err)
		return
	}
	key := plan.Key()
	e.mu.Lock()
	if e.dnsPlanKey == key && e.dnsConfigErr == "" {
		e.mu.Unlock()
		return
	}
	old := e.dnsHandle
	e.dnsHandle = nil
	e.mu.Unlock()
	if old != nil {
		_ = old.Revert()
	}
	handle, err := tunpkg.ApplyDNS(plan)
	if err != nil {
		e.setDNSConfigErr(err)
		e.logger.Debug("split-DNS configuration failed", "error", err)
		return
	}
	e.mu.Lock()
	e.dnsPlan = plan
	e.dnsPlanKey = key
	e.dnsHandle = handle
	e.dnsConfigErr = ""
	e.mu.Unlock()
}

func (e *Engine) setDNSConfigErr(err error) {
	e.mu.Lock()
	if err != nil {
		e.dnsConfigErr = err.Error()
	}
	e.mu.Unlock()
}

// SplitDNSDomains returns the applied split-DNS domain rules. Routing-only
// domains are prefixed with "~".
func (e *Engine) SplitDNSDomains() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]string, len(e.dnsPlan.Domains))
	for i, d := range e.dnsPlan.Domains {
		if d.RoutingOnly {
			out[i] = "~" + d.Domain
		} else {
			out[i] = d.Domain
		}
	}
	return out
}

// DNSConfigError returns the last split-DNS configuration error, if any.
func (e *Engine) DNSConfigError() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.dnsConfigErr
}

// SetExitNode selects the peer NodeID whose advertised exit-node default
// routes should carry Internet-bound traffic, or "" to clear.
func (e *Engine) SetExitNode(nodeID string) error {
	e.mu.Lock()
	changed := e.exitNode != nodeID
	e.exitNode = nodeID
	started := e.started
	nm := e.lastNetmap
	e.mu.Unlock()
	if !changed || !started || nm == nil {
		return nil
	}
	return e.UpdateNetmap(nm)
}

// SetPeerEndpoint updates one peer's WireGuard endpoint, for example after a
// Disco probe or punch establishes a direct path.
func (e *Engine) SetPeerEndpoint(nodeID, endpoint string) error {
	if strings.TrimSpace(endpoint) == "" {
		return nil
	}
	if len(parseCandidateEndpoints([]string{endpoint})) == 0 {
		return fmt.Errorf("wgengine: invalid endpoint %q", endpoint)
	}
	e.mu.Lock()
	dev := e.dev
	kernel := e.kernel
	pubHex, ok := e.peers[nodeID]
	started := e.started
	e.mu.Unlock()
	if !started || !ok || (dev == nil && kernel == nil) {
		return nil
	}
	if kernel != nil {
		pubKeyB64, err := kernelwg.HexToBase64(pubHex)
		if err != nil {
			return err
		}
		if err := kernel.SetEndpoint(context.Background(), pubKeyB64, endpoint); err != nil {
			return fmt.Errorf("wgengine: update kernel endpoint for %s: %w", nodeID, err)
		}
		e.mu.Lock()
		if cur, exists := e.peers[nodeID]; exists && cur == pubHex {
			e.peerEndpoints[nodeID] = endpoint
		}
		e.mu.Unlock()
		return nil
	}
	cfg := "public_key=" + pubHex + "\nendpoint=" + endpoint + "\npersistent_keepalive_interval=25\n\n"
	if err := dev.IpcSet(cfg); err != nil {
		return fmt.Errorf("wgengine: update endpoint for %s: %w", nodeID, err)
	}
	e.mu.Lock()
	if cur, exists := e.peers[nodeID]; exists && cur == pubHex {
		e.peerEndpoints[nodeID] = endpoint
	}
	e.mu.Unlock()
	return nil
}

// SetPeerPSK installs a rotated 32-byte preshared key for one peer. The PSK is
// retained across later netmap refreshes until replaced or the peer is
// removed.
func (e *Engine) SetPeerPSK(nodeID string, psk [32]byte) error {
	e.mu.Lock()
	dev := e.dev
	kernel := e.kernel
	pubHex, ok := e.peers[nodeID]
	started := e.started
	e.mu.Unlock()
	if !started || !ok || (dev == nil && kernel == nil) {
		return nil
	}
	if kernel != nil {
		pubKeyB64, err := kernelwg.HexToBase64(pubHex)
		if err != nil {
			return err
		}
		if err := kernel.SetPSK(context.Background(), pubKeyB64, psk); err != nil {
			return fmt.Errorf("wgengine: update kernel preshared key for %s: %w", nodeID, err)
		}
		e.mu.Lock()
		if cur, exists := e.peers[nodeID]; exists && cur == pubHex {
			e.peerPSKs[nodeID] = psk
		}
		e.mu.Unlock()
		return nil
	}
	if err := dev.IpcSet(peerPSKConfig(pubHex, psk)); err != nil {
		return fmt.Errorf("wgengine: update preshared key for %s: %w", nodeID, err)
	}
	e.mu.Lock()
	if cur, exists := e.peers[nodeID]; exists && cur == pubHex {
		e.peerPSKs[nodeID] = psk
	}
	e.mu.Unlock()
	return nil
}

// ClearPeerPSK removes a peer's preshared key, returning WireGuard to the
// zero-PSK state. It is used when a PQ epoch reset invalidates the old key.
func (e *Engine) ClearPeerPSK(nodeID string) error {
	e.mu.Lock()
	dev := e.dev
	kernel := e.kernel
	pubHex, ok := e.peers[nodeID]
	started := e.started
	e.mu.Unlock()
	if !started || !ok || (dev == nil && kernel == nil) {
		return nil
	}
	if kernel != nil {
		pubKeyB64, err := kernelwg.HexToBase64(pubHex)
		if err != nil {
			return err
		}
		if err := kernel.SetPSK(context.Background(), pubKeyB64, [32]byte{}); err != nil {
			return fmt.Errorf("wgengine: clear kernel preshared key for %s: %w", nodeID, err)
		}
		e.mu.Lock()
		if cur, exists := e.peers[nodeID]; exists && cur == pubHex {
			delete(e.peerPSKs, nodeID)
		}
		e.mu.Unlock()
		return nil
	}
	if err := dev.IpcSet(peerPSKConfig(pubHex, [32]byte{})); err != nil {
		return fmt.Errorf("wgengine: clear preshared key for %s: %w", nodeID, err)
	}
	e.mu.Lock()
	if cur, exists := e.peers[nodeID]; exists && cur == pubHex {
		delete(e.peerPSKs, nodeID)
	}
	e.mu.Unlock()
	return nil
}

func peerPSKConfig(pubHex string, psk [32]byte) string {
	return "public_key=" + pubHex + "\npreshared_key=" + hex.EncodeToString(psk[:]) + "\n\n"
}

// PeerPSK returns the installed preshared key for a peer, if any.
func (e *Engine) PeerPSK(nodeID string) ([32]byte, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	psk, ok := e.peerPSKs[nodeID]
	return psk, ok
}

// KernelMode reports whether this engine is using the Linux kernel WireGuard
// fast path.
func (e *Engine) KernelMode() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.kernel != nil
}

// PeerCount returns the number of configured WireGuard peers.
func (e *Engine) PeerCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.peers)
}

func choosePeerEndpoint(p api.NodeView, path PathState, relayEnabled bool) string {
	direct := path.Type == PathLan || path.Type == PathWan
	if direct && path.Endpoint != "" {
		if cands := parseCandidateEndpoints([]string{path.Endpoint}); len(cands) > 0 {
			return cands[0].String()
		}
	}
	// With a relay fallback configured, use it for immediate first-packet
	// delivery until a direct path probe has measured LAN/WAN connectivity.
	// MeshSock continues direct P2P probes in the background and the daemon
	// switches the WireGuard endpoint back once a direct path succeeds.
	if relayEnabled && !direct {
		return "relay:" + p.ID
	}
	if path.Endpoint != "" && path.Type != PathRelay {
		if cands := parseCandidateEndpoints([]string{path.Endpoint}); len(cands) > 0 {
			return cands[0].String()
		}
	}
	cands := parseCandidateEndpoints(p.Endpoints)
	if len(cands) == 0 {
		return ""
	}
	localNets := localPrivatePrefixes()
	sort.SliceStable(cands, func(i, j int) bool {
		return endpointPriorityWithLocal(cands[i], localNets) < endpointPriorityWithLocal(cands[j], localNets)
	})
	return cands[0].String()
}

func nodeKeyHex(encoded string) (string, error) {
	encoded = strings.TrimSpace(encoded)
	if encoded == "" {
		return "", errors.New("empty NodeKey")
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding} {
		raw, err := enc.DecodeString(encoded)
		if err == nil && len(raw) == 32 {
			return hex.EncodeToString(raw), nil
		}
	}
	return "", fmt.Errorf("NodeKey %q is not a base64-encoded 32-byte key", encoded)
}

func newDeviceLogger(l *slog.Logger) *device.Logger {
	return &device.Logger{
		Verbosef: func(format string, args ...any) {
			l.Debug(strings.TrimSpace(fmt.Sprintf(format, args...)), "component", "wireguard")
		},
		Errorf: func(format string, args ...any) {
			l.Warn(strings.TrimSpace(fmt.Sprintf(format, args...)), "component", "wireguard")
		},
	}
}
