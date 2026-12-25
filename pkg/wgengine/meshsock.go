// Package wgengine implements Fencepost's userspace network engine. This file
// provides the initial MeshSock layer: a single UDP socket that performs
// STUN reflexive discovery, publishes LAN + reflexive endpoints, answers
// authenticated Disco Ping/Pong probes, and tracks per-peer direct paths.
package wgengine

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/radryc/fencepost/pkg/api"
	"github.com/radryc/fencepost/pkg/disco"
	"github.com/radryc/fencepost/pkg/nat"
	"github.com/radryc/fencepost/pkg/relay"
	"golang.zx2c4.com/wireguard/conn"
)

// BindSize is the batch size used by the MeshSock WireGuard bind.
const BindSize = 1

var overlayCGNAT = netip.MustParsePrefix("100.64.0.0/10")

// Path type values reported in PathState and daemon status.
const (
	PathLan   = "lan"
	PathWan   = "wan"
	PathRelay = "relay"
	PathNone  = "none"
)

// Config configures a MeshSock.
type Config struct {
	NodeID             string
	DiscoKey           *ecdh.PrivateKey
	ListenAddr         string // UDP listen address, e.g. ":41820" or "127.0.0.1:0"
	STUNServers        []string
	RefreshInterval    time.Duration
	LocalCheckInterval time.Duration
	DebounceInterval   time.Duration
	ProbeTimeout       time.Duration
	PortMapping        bool
	PortMapLifetime    time.Duration
	PortMapClientIP    netip.Addr // optional override for the UPnP internal client IP
	AutoMapper         *nat.AutoMapper
	Logger             *slog.Logger
	Now                func() time.Time
	OnUpdate           func() // called after the published endpoint list changes
	OnUnknownPeer      func() // called (debounced) when an unknown peer sends a Disco ping
	OnPeerPath         func(peerID, endpoint string)
	OnPeerMessage      func(peerID string, msg disco.Message)
	RelayURL           string             // optional ws(s):// relay fallback endpoint
	MachineKey         ed25519.PrivateKey // authenticates relay WebSocket handshakes
}

// PeerInfo is the netmap-derived data needed to probe a peer.
type PeerInfo struct {
	ID          string
	Hostname    string
	IPv4        string
	DiscoPub    [32]byte
	HasDiscoKey bool
	NodeKey     [32]byte
	HasNodeKey  bool
	Endpoints   []string
}

// PathState is the latest direct-path measurement for a peer.
type PathState struct {
	Type      string    `json:"type"`
	RTTMs     int       `json:"rttMs,omitempty"`
	Endpoint  string    `json:"endpoint,omitempty"`
	LastProbe time.Time `json:"lastProbe,omitempty"`
	LastRecv  time.Time `json:"lastRecv,omitempty"`
}

type stunResult struct {
	addr netip.AddrPort
	err  error
}

type pendingProbe struct {
	ch      chan probeReply
	peerID  string
	peerPub [32]byte
	started time.Time
}

type probeReply struct {
	from  netip.AddrPort
	reply disco.Message
	rtt   time.Duration
}

// MeshSock owns the single UDP socket used for Disco and STUN.
type MeshSock struct {
	cfg      Config
	endpoint *disco.Endpoint
	log      *slog.Logger

	conn           net.PacketConn
	localAddr      netip.AddrPort
	listenSpecific bool

	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu                 sync.RWMutex
	started            bool
	peers              map[string]PeerInfo
	discoToPeer        map[[32]byte]string
	nodeKeyToPeer      map[[32]byte]string
	paths              map[string]PathState
	endpoints          []string
	reflexive          netip.AddrPort
	mapping            nat.MappingBehavior
	lastNotified       []string
	lastNotify         time.Time
	lastUnknownRefresh time.Time
	pendingSTUN        map[[12]byte]chan stunResult
	pendingProbes      map[string]pendingProbe
	mapped             netip.AddrPort

	bindCh     chan wgPacket
	bindClosed chan struct{}
	bindOpen   bool

	relayMu     sync.Mutex
	relayClient *relay.Client
	relayURL    string
	relayCancel context.CancelFunc
	relayWG     sync.WaitGroup
	runCtx      context.Context
}

type wgPacket struct {
	data []byte
	from netip.AddrPort
	ep   *meshEndpoint
}

type meshEndpoint struct {
	dst    netip.AddrPort
	relay  bool
	peerID string
}

var _ conn.Endpoint = (*meshEndpoint)(nil)

func (e *meshEndpoint) ClearSrc()           {}
func (e *meshEndpoint) SrcToString() string { return "" }
func (e *meshEndpoint) DstToString() string {
	if e.relay {
		return "relay:" + e.peerID
	}
	return e.dst.String()
}
func (e *meshEndpoint) DstToBytes() []byte {
	if e.relay {
		return []byte("relay:" + e.peerID)
	}
	b, _ := e.dst.MarshalBinary()
	return b
}
func (e *meshEndpoint) DstIP() netip.Addr {
	if e.relay {
		return netip.Addr{}
	}
	return e.dst.Addr()
}
func (e *meshEndpoint) SrcIP() netip.Addr { return netip.Addr{} }

// New validates cfg and constructs a MeshSock. Call Start to bind the UDP
// socket and begin discovery.
func New(cfg Config) (*MeshSock, error) {
	if strings.TrimSpace(cfg.NodeID) == "" {
		return nil, errors.New("wgengine: NodeID is required")
	}
	if cfg.DiscoKey == nil {
		return nil, errors.New("wgengine: DiscoKey is required")
	}
	ep, err := disco.NewEndpoint(cfg.NodeID, cfg.DiscoKey)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(cfg.ListenAddr) == "" {
		cfg.ListenAddr = ":0"
	}
	if cfg.RefreshInterval <= 0 {
		cfg.RefreshInterval = 5 * time.Minute
	}
	if cfg.LocalCheckInterval <= 0 {
		cfg.LocalCheckInterval = 15 * time.Second
	}
	if cfg.DebounceInterval < 0 {
		cfg.DebounceInterval = 0
	}
	if cfg.ProbeTimeout <= 0 {
		cfg.ProbeTimeout = 2 * time.Second
	}
	if cfg.PortMapLifetime <= 0 {
		cfg.PortMapLifetime = time.Hour
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Now == nil {
		cfg.Now = func() time.Time { return time.Now().UTC() }
	}
	return &MeshSock{
		cfg:           cfg,
		endpoint:      ep,
		log:           cfg.Logger,
		peers:         make(map[string]PeerInfo),
		discoToPeer:   make(map[[32]byte]string),
		nodeKeyToPeer: make(map[[32]byte]string),
		paths:         make(map[string]PathState),
		pendingSTUN:   make(map[[12]byte]chan stunResult),
		pendingProbes: make(map[string]pendingProbe),
	}, nil
}

// Start binds the UDP socket, runs initial endpoint discovery, and starts the
// packet reader and periodic endpoint refresh loop.
func (m *MeshSock) Start(ctx context.Context) error {
	m.mu.Lock()
	if m.started {
		m.mu.Unlock()
		return errors.New("wgengine: MeshSock already started")
	}
	conn, err := listenUDP(m.cfg.ListenAddr)
	if err != nil {
		m.mu.Unlock()
		return err
	}
	m.conn = conn
	m.localAddr = addrPortFromNet(conn.LocalAddr())
	m.listenSpecific = isSpecificHost(m.cfg.ListenAddr)
	runCtx, cancel := context.WithCancel(ctx)
	m.cancel = cancel
	m.runCtx = runCtx
	m.bindResetLocked()
	m.started = true
	m.wg.Add(1)
	go m.readLoop(runCtx)
	m.mu.Unlock()
	if strings.TrimSpace(m.cfg.RelayURL) != "" {
		if err := m.SetRelayURL(m.cfg.RelayURL); err != nil {
			m.log.Debug("relay fallback unavailable", "error", err)
		}
	}

	// Initial discovery runs synchronously so endpoints are available before
	// the first control-plane endpoint publish.
	discCtx, discCancel := context.WithTimeout(runCtx, maxDuration(2*m.cfg.ProbeTimeout, 2*time.Second))
	_, _, _ = m.discoverAndApply(discCtx, true, false)
	discCancel()
	if runCtx.Err() != nil {
		m.Close()
		return runCtx.Err()
	}
	m.wg.Add(1)
	go m.refreshLoop(runCtx)
	if m.cfg.PortMapping {
		m.wg.Add(1)
		go m.portMappingLoop(runCtx)
	}
	return nil
}

func (m *MeshSock) portMappingClientIP() netip.Addr {
	m.mu.RLock()
	override := m.cfg.PortMapClientIP
	local := m.localAddr
	specific := m.listenSpecific
	m.mu.RUnlock()
	if override.IsValid() {
		return override.Unmap()
	}
	if specific {
		ip := local.Addr().Unmap()
		if ip.IsLoopback() || !ip.Is4() {
			return netip.Addr{}
		}
		return ip
	}
	for _, ep := range m.localEndpoints() {
		ap, err := netip.ParseAddrPort(ep)
		if err != nil || ap.Addr().IsLoopback() || !ap.Addr().Is4() {
			continue
		}
		return ap.Addr().Unmap()
	}
	return netip.Addr{}
}

func (m *MeshSock) portMappingLoop(ctx context.Context) {
	defer m.wg.Done()
	lifetime := m.cfg.PortMapLifetime
	if lifetime <= 0 {
		lifetime = time.Hour
	}
	var active *nat.ActiveMapping
	defer func() {
		if active != nil {
			rctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = active.Close(rctx)
			cancel()
		}
	}()
	for {
		if ctx.Err() != nil {
			return
		}
		clientIP := m.portMappingClientIP()
		if !clientIP.IsValid() {
			m.log.Debug("automatic port mapping skipped: no suitable non-loopback IPv4 client address")
			return
		}
		mapper := m.cfg.AutoMapper
		if mapper == nil {
			mapper = &nat.AutoMapper{Timeout: 2 * time.Second}
		}
		attemptCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
		am, err := mapper.OpenMapping(attemptCtx, clientIP, m.LocalAddr().Port(), lifetime)
		cancel()
		wait := 5 * time.Minute
		if err == nil && am != nil {
			// A renewal of the same internal port replaces the previous
			// mapping without unmapping it (which would delete the new one).
			active = am
			if ep, ok := am.ExternalEndpoint(); ok {
				m.setMappedEndpoint(ctx, ep)
			}
			wait = am.Mapping.Lifetime / 2
			if wait < time.Minute {
				wait = time.Minute
			}
		} else {
			m.log.Debug("automatic port mapping attempt failed", "error", err)
			if wait > lifetime/2 {
				wait = lifetime / 2
			}
			if wait < time.Minute {
				wait = time.Minute
			}
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func (m *MeshSock) setMappedEndpoint(ctx context.Context, ep netip.AddrPort) {
	m.mu.Lock()
	if m.mapped == ep {
		m.mu.Unlock()
		return
	}
	m.mapped = ep
	m.mu.Unlock()
	discCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	_, _, _ = m.discoverAndApply(discCtx, true, true)
	cancel()
}

// Close stops readers/loops and closes the UDP socket. It is safe to call
// multiple times.
func (m *MeshSock) Close() error {
	m.mu.Lock()
	if !m.started {
		m.mu.Unlock()
		return nil
	}
	m.started = false
	m.bindResetLocked()
	cancel := m.cancel
	conn := m.conn
	m.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	m.stopRelay()
	if conn != nil {
		_ = conn.Close()
	}
	m.wg.Wait()
	return nil
}

func (m *MeshSock) stopRelay() {
	m.relayMu.Lock()
	cancel := m.relayCancel
	client := m.relayClient
	m.relayCancel = nil
	m.relayClient = nil
	m.relayURL = ""
	m.relayMu.Unlock()
	if cancel != nil {
		cancel()
	}
	if client != nil {
		_ = client.Close()
	}
	m.relayWG.Wait()
}

// RelayEnabled reports whether a relay fallback endpoint is configured.
func (m *MeshSock) RelayEnabled() bool {
	m.relayMu.Lock()
	defer m.relayMu.Unlock()
	return m.relayURL != ""
}

// SetRelayURL enables, replaces, or disables the WebSocket relay fallback.
func (m *MeshSock) SetRelayURL(raw string) error {
	raw = strings.TrimSpace(raw)
	m.relayMu.Lock()
	if raw == m.relayURL && m.relayClient != nil {
		m.relayMu.Unlock()
		return nil
	}
	oldCancel := m.relayCancel
	oldClient := m.relayClient
	m.relayCancel = nil
	m.relayClient = nil
	m.relayURL = ""
	if raw == "" {
		m.relayMu.Unlock()
		if oldCancel != nil {
			oldCancel()
		}
		if oldClient != nil {
			_ = oldClient.Close()
		}
		m.relayWG.Wait()
		return nil
	}
	if len(m.cfg.MachineKey) != ed25519.PrivateKeySize {
		m.relayMu.Unlock()
		return errors.New("wgengine: relay requires MachineKey")
	}
	client, err := relay.NewClient(raw, m.cfg.NodeID, m.cfg.MachineKey, m.log)
	if err != nil {
		m.relayMu.Unlock()
		return err
	}
	m.mu.RLock()
	parent := m.runCtx
	m.mu.RUnlock()
	if parent == nil {
		parent = context.Background()
	}
	runCtx, cancel := context.WithCancel(parent)
	if err := client.Start(runCtx); err != nil {
		cancel()
		m.relayMu.Unlock()
		return err
	}
	m.relayClient = client
	m.relayURL = client.URL
	m.relayCancel = cancel
	m.relayWG.Add(1)
	go func() {
		defer m.relayWG.Done()
		for {
			select {
			case frame := <-client.Recv():
				m.handleRelayFrame(frame)
			case <-runCtx.Done():
				return
			}
		}
	}()
	m.relayMu.Unlock()
	if oldCancel != nil {
		oldCancel()
	}
	if oldClient != nil {
		_ = oldClient.Close()
	}
	return nil
}

func (m *MeshSock) relayClientPtr() *relay.Client {
	m.relayMu.Lock()
	defer m.relayMu.Unlock()
	return m.relayClient
}

func (m *MeshSock) handleRelayFrame(frame relay.Frame) {
	m.mu.Lock()
	peerID, ok := m.nodeKeyToPeer[frame.SrcKey]
	var ch chan wgPacket
	if ok {
		path := m.paths[peerID]
		path.LastRecv = m.cfg.Now()
		if path.Type == "" || path.Type == PathNone {
			path.Type = PathRelay
			path.Endpoint = "relay"
		}
		m.paths[peerID] = path
		ch = m.bindCh
	}
	m.mu.Unlock()
	if !ok || ch == nil {
		return
	}
	packet := wgPacket{data: frame.Payload, ep: &meshEndpoint{relay: true, peerID: peerID}}
	select {
	case ch <- packet:
	default:
	}
}

func (m *MeshSock) noteRelayPath(peerID string) {
	m.mu.Lock()
	if m.peers[peerID].ID != "" {
		path := m.paths[peerID]
		path.LastRecv = m.cfg.Now()
		if path.Type == "" || path.Type == PathNone {
			path.Type = PathRelay
			path.Endpoint = "relay"
		}
		m.paths[peerID] = path
	}
	m.mu.Unlock()
}

// BindResetLocked closes the current WireGuard receive channel, unblocking any
// active ReceiveFunc with net.ErrClosed. Callers must hold m.mu.
func (m *MeshSock) bindResetLocked() {
	if m.bindOpen {
		close(m.bindClosed)
	}
	m.bindOpen = false
	m.bindCh = nil
	m.bindClosed = nil
}

// Bind returns a wireguard-go conn.Bind adapter backed by this MeshSock's UDP
// socket. Bind lifecycle (Open/Close) is independent from MeshSock.Start/Close
// so WireGuard rebinds (for example on listen_port updates) do not disrupt
// STUN/Disco discovery.
func (m *MeshSock) Bind() conn.Bind { return &meshBind{m: m} }

type meshBind struct {
	m *MeshSock
}

var _ conn.Bind = (*meshBind)(nil)

func (b *meshBind) Open(_ uint16) ([]conn.ReceiveFunc, uint16, error) {
	m := b.m
	m.mu.Lock()
	if !m.started {
		m.mu.Unlock()
		return nil, 0, errors.New("wgengine: MeshSock is not started")
	}
	m.bindResetLocked()
	ch := make(chan wgPacket, 256)
	closed := make(chan struct{})
	m.bindCh = ch
	m.bindClosed = closed
	m.bindOpen = true
	actualPort := m.localAddr.Port()
	m.mu.Unlock()

	recv := func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		if len(packets) == 0 || len(sizes) == 0 || len(eps) == 0 {
			return 0, errors.New("wgengine: empty receive batch")
		}
		for {
			select {
			case pkt := <-ch:
				if len(pkt.data) > len(packets[0]) {
					continue // oversized for caller buffer; drop
				}
				n := copy(packets[0], pkt.data)
				sizes[0] = n
				if pkt.ep != nil {
					eps[0] = pkt.ep
				} else {
					eps[0] = &meshEndpoint{dst: pkt.from}
				}
				return 1, nil
			case <-closed:
				return 0, net.ErrClosed
			}
		}
	}
	return []conn.ReceiveFunc{recv}, actualPort, nil
}

func (b *meshBind) Close() error {
	m := b.m
	m.mu.Lock()
	m.bindResetLocked()
	m.mu.Unlock()
	return nil
}

func (b *meshBind) SetMark(_ uint32) error { return nil }

func (b *meshBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	me, ok := ep.(*meshEndpoint)
	if !ok || me == nil {
		return errors.New("wgengine: unexpected endpoint type")
	}
	m := b.m
	if me.relay {
		if me.peerID == "" {
			return errors.New("wgengine: relay endpoint missing peer id")
		}
		m.mu.RLock()
		peer, ok := m.peers[me.peerID]
		m.mu.RUnlock()
		if !ok || !peer.HasNodeKey {
			return fmt.Errorf("wgengine: unknown relay peer %q", me.peerID)
		}
		client := m.relayClientPtr()
		if client == nil {
			return relay.ErrNotConnected
		}
		for _, buf := range bufs {
			if len(buf) == 0 {
				continue
			}
			if err := client.Send(peer.NodeKey, buf); err != nil {
				return err
			}
		}
		m.noteRelayPath(me.peerID)
		return nil
	}
	m.mu.RLock()
	pc := m.conn
	m.mu.RUnlock()
	if pc == nil {
		return net.ErrClosed
	}
	dst := net.UDPAddrFromAddrPort(me.dst)
	for _, buf := range bufs {
		if len(buf) == 0 {
			continue
		}
		if _, err := pc.WriteTo(buf, dst); err != nil {
			return err
		}
	}
	return nil
}

func (b *meshBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	if strings.HasPrefix(s, "relay:") {
		peerID := strings.TrimSpace(strings.TrimPrefix(s, "relay:"))
		if peerID == "" {
			return nil, fmt.Errorf("wgengine: invalid relay endpoint %q", s)
		}
		return &meshEndpoint{relay: true, peerID: peerID}, nil
	}
	cands := parseCandidateEndpoints([]string{s})
	if len(cands) == 0 {
		return nil, fmt.Errorf("wgengine: invalid endpoint %q", s)
	}
	return &meshEndpoint{dst: cands[0]}, nil
}

func (b *meshBind) BatchSize() int { return BindSize }

// LocalAddr returns the bound UDP address.
func (m *MeshSock) LocalAddr() netip.AddrPort {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.localAddr
}

// Endpoints returns a copy of the currently advertised LAN + reflexive
// endpoints.
func (m *MeshSock) Endpoints() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return append([]string(nil), m.endpoints...)
}

// ReflexiveEndpoint returns the most recent STUN-mapped endpoint, if any.
func (m *MeshSock) ReflexiveEndpoint() netip.AddrPort {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.reflexive
}

// MappingBehavior returns the last STUN mapping classification.
func (m *MeshSock) MappingBehavior() nat.MappingBehavior {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.mapping == "" {
		return nat.MappingUnknown
	}
	return m.mapping
}

// Paths returns a copy of all known peer path measurements.
func (m *MeshSock) Paths() map[string]PathState {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make(map[string]PathState, len(m.paths))
	for id, p := range m.paths {
		out[id] = p
	}
	return out
}

// Peer returns netmap information for nodeID.
func (m *MeshSock) Peer(nodeID string) (PeerInfo, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	p, ok := m.peers[nodeID]
	if !ok {
		return PeerInfo{}, false
	}
	p.Endpoints = append([]string(nil), p.Endpoints...)
	return p, true
}

// UpdateNetmap replaces the peer discovery table from a netmap, removing
// stale paths and peers that are no longer present.
func (m *MeshSock) UpdateNetmap(nm *api.Netmap) {
	if nm == nil {
		m.mu.Lock()
		m.peers = make(map[string]PeerInfo)
		m.discoToPeer = make(map[[32]byte]string)
		m.nodeKeyToPeer = make(map[[32]byte]string)
		m.paths = make(map[string]PathState)
		m.mu.Unlock()
		return
	}
	peers := make(map[string]PeerInfo, len(nm.Peers))
	discoToPeer := make(map[[32]byte]string, len(nm.Peers))
	nodeKeyToPeer := make(map[[32]byte]string, len(nm.Peers))
	for _, v := range nm.Peers {
		info := PeerInfo{
			ID:        v.ID,
			Hostname:  v.Hostname,
			IPv4:      v.IPv4,
			Endpoints: append([]string(nil), v.Endpoints...),
		}
		if pub, ok := decodeDiscoKey(v.DiscoKey); ok {
			info.DiscoPub = pub
			info.HasDiscoKey = true
			discoToPeer[pub] = v.ID
		}
		if key, ok := decodeNodeKeyBytes(v.NodeKey); ok {
			info.NodeKey = key
			info.HasNodeKey = true
			nodeKeyToPeer[key] = v.ID
		}
		peers[v.ID] = info
	}
	m.mu.Lock()
	newPaths := make(map[string]PathState, len(m.paths))
	for id, path := range m.paths {
		newPeer, ok := peers[id]
		if !ok {
			continue
		}
		oldPeer, ok := m.peers[id]
		if !ok || oldPeer.DiscoPub != newPeer.DiscoPub || oldPeer.HasDiscoKey != newPeer.HasDiscoKey ||
			oldPeer.NodeKey != newPeer.NodeKey || oldPeer.HasNodeKey != newPeer.HasNodeKey {
			continue // key rotation or first sighting invalidates stale path
		}
		newPaths[id] = path
	}
	m.peers = peers
	m.discoToPeer = discoToPeer
	m.nodeKeyToPeer = nodeKeyToPeer
	m.paths = newPaths
	m.mu.Unlock()
}

// RefreshEndpoints re-runs LAN enumeration and STUN discovery, immediately
// notifying endpoint subscribers when the candidate list changes.
func (m *MeshSock) RefreshEndpoints(ctx context.Context) ([]string, netip.AddrPort, error) {
	return m.discoverAndApply(ctx, true, false)
}

func (m *MeshSock) refreshLoop(ctx context.Context) {
	defer m.wg.Done()
	checkEvery := m.cfg.LocalCheckInterval
	if checkEvery > m.cfg.RefreshInterval {
		checkEvery = m.cfg.RefreshInterval
	}
	if checkEvery <= 0 {
		checkEvery = 15 * time.Second
	}
	ticker := time.NewTicker(checkEvery)
	defer ticker.Stop()
	lastFull := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			full := time.Since(lastFull) >= m.cfg.RefreshInterval
			discCtx, cancel := context.WithTimeout(ctx, maxDuration(2*m.cfg.ProbeTimeout, 2*time.Second))
			// On local-only checks, reuse the last STUN result and only
			// re-enumerate local interfaces to detect roaming faster.
			_, _, _ = m.discoverAndApply(discCtx, false, !full)
			cancel()
			if full {
				lastFull = time.Now()
			}
		}
	}
}

func (m *MeshSock) discoverAndApply(ctx context.Context, forceNotify, skipSTUN bool) ([]string, netip.AddrPort, error) {
	local := m.localEndpoints()
	m.mu.RLock()
	mapped := m.mapped
	m.mu.RUnlock()
	var reflexive netip.AddrPort
	mapping := nat.MappingUnknown
	if len(m.cfg.STUNServers) > 0 && !skipSTUN {
		type stunOutcome struct {
			addr netip.AddrPort
			err  error
		}
		results := make([]stunOutcome, len(m.cfg.STUNServers))
		var wg sync.WaitGroup
		for i, server := range m.cfg.STUNServers {
			wg.Add(1)
			go func(i int, server string) {
				defer wg.Done()
				addr, err := m.stunProbe(ctx, server)
				results[i] = stunOutcome{addr: addr, err: err}
			}(i, server)
		}
		wg.Wait()
		var mapped []netip.AddrPort
		for _, res := range results {
			if res.err == nil && res.addr.IsValid() {
				mapped = append(mapped, res.addr)
			}
		}
		if len(mapped) > 0 {
			reflexive = mapped[0]
			if len(mapped) >= 2 {
				same := true
				for _, a := range mapped[1:] {
					if a != mapped[0] {
						same = false
						break
					}
				}
				if same {
					mapping = nat.MappingConsistent
				} else {
					mapping = nat.MappingSymmetric
				}
			}
		}
	}

	seen := make(map[string]struct{}, len(local)+1)
	endpoints := make([]string, 0, len(local)+1)
	for _, ep := range local {
		if _, ok := seen[ep]; ok {
			continue
		}
		seen[ep] = struct{}{}
		endpoints = append(endpoints, ep)
	}
	if !reflexive.IsValid() {
		m.mu.RLock()
		reflexive = m.reflexive
		if m.mapping != "" && mapping == nat.MappingUnknown {
			mapping = m.mapping
		}
		m.mu.RUnlock()
	}
	if reflexive.IsValid() {
		ep := reflexive.String()
		if _, ok := seen[ep]; !ok {
			seen[ep] = struct{}{}
			endpoints = append(endpoints, ep)
		}
	}
	if mapped.IsValid() {
		ep := mapped.String()
		if _, ok := seen[ep]; !ok {
			seen[ep] = struct{}{}
			endpoints = append(endpoints, ep)
		}
	}

	now := m.cfg.Now()
	m.mu.Lock()
	changed := !equalStrings(m.lastNotified, endpoints)
	debounceOK := m.lastNotify.IsZero() || now.Sub(m.lastNotify) >= m.cfg.DebounceInterval
	notify := forceNotify || (changed && debounceOK)
	m.endpoints = endpoints
	if reflexive.IsValid() {
		m.reflexive = reflexive
	}
	m.mapping = mapping
	if notify {
		m.lastNotified = append([]string(nil), endpoints...)
		m.lastNotify = now
	}
	cb := m.cfg.OnUpdate
	m.mu.Unlock()
	if notify && cb != nil {
		cb()
	}
	return append([]string(nil), endpoints...), reflexive, nil
}

func (m *MeshSock) stunProbe(ctx context.Context, server string) (netip.AddrPort, error) {
	raddr, err := net.ResolveUDPAddr("udp", server)
	if err != nil {
		return netip.AddrPort{}, err
	}
	tx, err := nat.NewTransactionID()
	if err != nil {
		return netip.AddrPort{}, err
	}
	ch := make(chan stunResult, 1)
	m.mu.Lock()
	m.pendingSTUN[tx] = ch
	conn := m.conn
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		delete(m.pendingSTUN, tx)
		m.mu.Unlock()
	}()
	if conn == nil {
		return netip.AddrPort{}, errors.New("wgengine: socket not started")
	}
	if _, err := conn.WriteTo(nat.BindingRequest(tx), raddr); err != nil {
		return netip.AddrPort{}, err
	}
	timer := time.NewTimer(m.cfg.ProbeTimeout)
	defer timer.Stop()
	select {
	case res := <-ch:
		return res.addr, res.err
	case <-ctx.Done():
		return netip.AddrPort{}, ctx.Err()
	case <-timer.C:
		return netip.AddrPort{}, fmt.Errorf("stun timeout probing %s", server)
	}
}

func (m *MeshSock) handleSTUN(packet []byte) bool {
	if !nat.LooksLikeBindingResponse(packet) {
		return false
	}
	var tx [12]byte
	copy(tx[:], packet[8:20])
	m.mu.RLock()
	ch := m.pendingSTUN[tx]
	m.mu.RUnlock()
	if ch == nil {
		return true
	}
	addr, err := nat.ParseBindingResponse(packet, tx)
	select {
	case ch <- stunResult{addr: addr, err: err}:
	default:
	}
	return true
}

func (m *MeshSock) readLoop(ctx context.Context) {
	defer m.wg.Done()
	buf := make([]byte, 4096)
	for {
		n, from, err := m.conn.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			m.log.Debug("meshsock read loop stopped", "error", err)
			return
		}
		if n <= 0 || n > 4096 {
			continue
		}
		packet := append([]byte(nil), buf[:n]...)
		if m.handleSTUN(packet) {
			continue
		}
		if m.handleDisco(packet, from) {
			continue
		}
		m.handleWireGuard(packet, from)
	}
}

func (m *MeshSock) handleWireGuard(packet []byte, from net.Addr) {
	fromAP, ok := addrPortFromNetAddr(from)
	if !ok || len(packet) == 0 {
		return
	}
	m.mu.RLock()
	ch := m.bindCh
	m.mu.RUnlock()
	if ch == nil {
		return
	}
	select {
	case ch <- wgPacket{data: packet, from: fromAP}:
	default:
		// Drop when WireGuard's consumer is not keeping up, matching UDP
		// socket-buffer drop behavior.
	}
}

func (m *MeshSock) handleDisco(packet []byte, from net.Addr) bool {
	msg, senderPub, err := m.endpoint.Open(packet)
	if err != nil {
		return false
	}
	fromAP, ok := addrPortFromNetAddr(from)
	if !ok {
		return true
	}
	now := m.cfg.Now()
	switch msg.Type {
	case disco.TypePong:
		m.mu.Lock()
		req, ok := m.pendingProbes[msg.InReplyTo]
		if ok && req.peerPub == senderPub && req.peerID == msg.NodeID {
			delete(m.pendingProbes, msg.InReplyTo)
			select {
			case req.ch <- probeReply{from: fromAP, reply: msg, rtt: time.Since(req.started)}:
			default:
			}
		}
		m.mu.Unlock()
	case disco.TypePing:
		m.mu.Lock()
		peerID, known := m.discoToPeer[senderPub]
		pathChanged := false
		if known {
			pathChanged = m.recordDirectPathLocked(peerID, fromAP, now)
		}
		onPeerPath := m.cfg.OnPeerPath
		m.mu.Unlock()
		if pathChanged && onPeerPath != nil {
			go onPeerPath(peerID, fromAP.String())
		}
		if !known {
			m.notifyUnknownPeer()
			return true
		}
		reply := disco.Message{
			Type:       disco.TypePong,
			NodeID:     m.cfg.NodeID,
			TxID:       msg.TxID,
			InReplyTo:  msg.TxID,
			SentUnixMs: now.UnixMilli(),
		}
		out, err := m.endpoint.Seal(senderPub, reply)
		if err != nil {
			return true
		}
		if conn := m.conn; conn != nil {
			_, _ = conn.WriteTo(out, net.UDPAddrFromAddrPort(fromAP))
		}
	case disco.TypePayload:
		m.mu.Lock()
		peerID, known := m.discoToPeer[senderPub]
		pathChanged := false
		if known {
			pathChanged = m.recordDirectPathLocked(peerID, fromAP, now)
		}
		onPeerPath := m.cfg.OnPeerPath
		cb := m.cfg.OnPeerMessage
		m.mu.Unlock()
		if pathChanged && onPeerPath != nil {
			go onPeerPath(peerID, fromAP.String())
		}
		if known && cb != nil {
			cb(peerID, msg)
		}
	}
	return true
}

// recordDirectPathLocked records an authenticated direct UDP source address as
// the peer's current path and reports whether the endpoint changed. The observed
// source is authoritative for replies: advertised endpoints may be unreachable
// from the peer's current network (for example Windows WSL vEthernet vs.
// LAN/NAT endpoints), and a stale path endpoint would otherwise prevent Disco
// control messages such as PQ RESET from reaching the peer after a one-sided
// restart.
func (m *MeshSock) recordDirectPathLocked(peerID string, fromAP netip.AddrPort, now time.Time) bool {
	if peerID == "" || !fromAP.IsValid() || fromAP.Port() == 0 {
		return false
	}
	path := m.paths[peerID]
	ep := fromAP.String()
	changed := path.Endpoint != ep
	path.LastRecv = now
	path.Endpoint = ep
	path.Type = classifyEndpoint(fromAP.Addr())
	m.paths[peerID] = path
	return changed
}

// SendPeerMessage sends an authenticated payload message to a known peer over
// the currently known candidate endpoints.
func (m *MeshSock) SendPeerMessage(peerID string, msg disco.Message) error {
	m.mu.RLock()
	peer, ok := m.peers[peerID]
	existing := m.paths[peerID]
	conn := m.conn
	m.mu.RUnlock()
	if !ok {
		return fmt.Errorf("wgengine: unknown peer %q", peerID)
	}
	if !peer.HasDiscoKey {
		return fmt.Errorf("wgengine: peer %q has no usable DiscoKey", peerID)
	}
	if msg.Type == "" {
		msg.Type = disco.TypePayload
	}
	if msg.NodeID == "" {
		msg.NodeID = m.cfg.NodeID
	}
	if msg.TxID == "" {
		var raw [8]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return err
		}
		msg.TxID = hex.EncodeToString(raw[:])
	}
	msg.SentUnixMs = m.cfg.Now().UnixMilli()
	packet, err := m.endpoint.Seal(peer.DiscoPub, msg)
	if err != nil {
		return err
	}
	var raws []string
	if existing.Endpoint != "" {
		raws = append(raws, existing.Endpoint)
	}
	raws = append(raws, peer.Endpoints...)
	candidates := parseCandidateEndpoints(raws)
	if len(candidates) == 0 {
		return fmt.Errorf("wgengine: no endpoints known for peer %q", peerID)
	}
	if conn == nil {
		return net.ErrClosed
	}
	var lastErr error
	sent := 0
	for _, dst := range candidates {
		if _, err := conn.WriteTo(packet, net.UDPAddrFromAddrPort(dst)); err != nil {
			lastErr = err
			continue
		}
		sent++
	}
	if sent == 0 {
		if lastErr == nil {
			lastErr = errors.New("no endpoint accepted packet")
		}
		return fmt.Errorf("wgengine: send payload to %s: %w", peerID, lastErr)
	}
	return nil
}

// ProbePeer sends authenticated Disco Pings to all known endpoints for nodeID
// (plus extraEndpoints) and returns the first successful direct path.
func (m *MeshSock) ProbePeer(ctx context.Context, nodeID string, extraEndpoints []string, timeout time.Duration) (*PathState, error) {
	m.mu.RLock()
	peer, ok := m.peers[nodeID]
	existing := m.paths[nodeID]
	m.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("wgengine: unknown peer %q", nodeID)
	}
	if !peer.HasDiscoKey {
		return nil, fmt.Errorf("wgengine: peer %q has no usable DiscoKey", nodeID)
	}
	raw := make([]string, 0, len(peer.Endpoints)+len(extraEndpoints)+1)
	raw = append(raw, peer.Endpoints...)
	raw = append(raw, extraEndpoints...)
	if existing.Endpoint != "" {
		raw = append(raw, existing.Endpoint)
	}
	candidates := parseCandidateEndpoints(raw)
	if len(candidates) == 0 {
		return nil, fmt.Errorf("wgengine: no usable endpoints for peer %q", nodeID)
	}
	// Prefer LAN/loopback endpoints first.
	sort.SliceStable(candidates, func(i, j int) bool {
		return endpointPriority(candidates[i]) < endpointPriority(candidates[j])
	})
	if timeout <= 0 {
		timeout = m.cfg.ProbeTimeout
	}
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	type result struct {
		rep probeReply
		err error
	}
	results := make(chan result, len(candidates))
	for _, dst := range candidates {
		go func(dst netip.AddrPort) {
			rep, err := m.probeEndpoint(probeCtx, nodeID, peer.DiscoPub, dst)
			results <- result{rep: rep, err: err}
		}(dst)
	}
	var first *probeReply
	var lastErr error
	for i := 0; i < len(candidates); i++ {
		select {
		case res := <-results:
			if res.err == nil {
				rep := res.rep
				first = &rep
				i = len(candidates) // force exit after cancel
			} else {
				lastErr = res.err
			}
		case <-probeCtx.Done():
			lastErr = probeCtx.Err()
			i = len(candidates)
		}
		if first != nil {
			break
		}
	}
	cancel()
	if first == nil {
		if lastErr == nil {
			lastErr = errors.New("no response")
		}
		return nil, fmt.Errorf("wgengine: probe %s failed: %w", nodeID, lastErr)
	}
	now := m.cfg.Now()
	state := PathState{
		Type:      classifyEndpoint(first.from.Addr()),
		RTTMs:     int(first.rtt.Round(time.Millisecond) / time.Millisecond),
		Endpoint:  first.from.String(),
		LastProbe: now,
		LastRecv:  now,
	}
	m.mu.Lock()
	if cur, ok := m.peers[nodeID]; ok && cur.DiscoPub == peer.DiscoPub {
		m.paths[nodeID] = state
	}
	m.mu.Unlock()
	return &state, nil
}

func (m *MeshSock) probeEndpoint(ctx context.Context, peerID string, peerPub [32]byte, dst netip.AddrPort) (probeReply, error) {
	var txRaw [16]byte
	if _, err := rand.Read(txRaw[:]); err != nil {
		return probeReply{}, err
	}
	txID := hex.EncodeToString(txRaw[:])
	msg := disco.Message{
		Type:       disco.TypePing,
		NodeID:     m.cfg.NodeID,
		TxID:       txID,
		SentUnixMs: m.cfg.Now().UnixMilli(),
	}
	packet, err := m.endpoint.Seal(peerPub, msg)
	if err != nil {
		return probeReply{}, err
	}
	ch := make(chan probeReply, 1)
	req := pendingProbe{ch: ch, peerID: peerID, peerPub: peerPub, started: time.Now()}
	m.mu.Lock()
	m.pendingProbes[txID] = req
	conn := m.conn
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		delete(m.pendingProbes, txID)
		m.mu.Unlock()
	}()
	if conn == nil {
		return probeReply{}, errors.New("wgengine: socket not started")
	}
	if _, err := conn.WriteTo(packet, net.UDPAddrFromAddrPort(dst)); err != nil {
		return probeReply{}, err
	}
	select {
	case rep := <-ch:
		return rep, nil
	case <-ctx.Done():
		return probeReply{}, ctx.Err()
	}
}

func (m *MeshSock) localEndpoints() []string {
	m.mu.RLock()
	local := m.localAddr
	specific := m.listenSpecific
	m.mu.RUnlock()
	port := local.Port()
	if port == 0 {
		return nil
	}
	set := make(map[string]struct{})
	if specific {
		set[netip.AddrPortFrom(local.Addr().Unmap(), port).String()] = struct{}{}
	} else {
		ifaces, err := net.Interfaces()
		if err == nil {
			for _, iface := range ifaces {
				if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
					continue
				}
				if skipInterface(iface.Name) {
					continue
				}
				addrs, err := iface.Addrs()
				if err != nil {
					continue
				}
				for _, a := range addrs {
					ipNet, ok := a.(*net.IPNet)
					if !ok {
						continue
					}
					ip, ok := netip.AddrFromSlice(ipNet.IP)
					if !ok {
						continue
					}
					ip = ip.Unmap()
					if !ip.Is4() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
						continue
					}
					// Do not advertise addresses from shared CGNAT/overlay
					// ranges on unrelated virtual adapters.
					if overlayCGNAT.Contains(ip) {
						continue
					}
					set[netip.AddrPortFrom(ip, port).String()] = struct{}{}
				}
			}
		}
	}
	out := make([]string, 0, len(set))
	for ep := range set {
		out = append(out, ep)
	}
	sort.Strings(out)
	return out
}

func listenUDP(addr string) (net.PacketConn, error) {
	pc, err := net.ListenPacket("udp", addr)
	if err == nil {
		return pc, nil
	}
	host, port, splitErr := net.SplitHostPort(addr)
	if splitErr != nil || port == "0" {
		return nil, err
	}
	fallback, ferr := net.ListenPacket("udp", net.JoinHostPort(host, "0"))
	if ferr != nil {
		return nil, err
	}
	return fallback, nil
}

func isSpecificHost(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	host = strings.Trim(host, "[]")
	return host != "" && host != "0.0.0.0" && host != "::"
}

func skipInterface(name string) bool {
	n := strings.ToLower(name)
	// Windows Hyper-V/WSL switches are named "vEthernet (...)" and must not be
	// caught by the Linux container "veth*" prefix check.
	if strings.HasPrefix(n, "vethernet") {
		return false
	}
	for _, prefix := range []string{"fp", "fencepost", "tun", "wg", "docker", "veth", "br-", "virbr", "podman", "cni", "flannel", "calico", "lo"} {
		if strings.HasPrefix(n, prefix) {
			return true
		}
	}
	return false
}

func decodeDiscoKey(s string) ([32]byte, bool) {
	var out [32]byte
	s = strings.TrimSpace(s)
	if s == "" {
		return out, false
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding} {
		raw, err := enc.DecodeString(s)
		if err == nil && len(raw) == 32 {
			copy(out[:], raw)
			return out, true
		}
	}
	return out, false
}

func decodeNodeKeyBytes(encoded string) ([32]byte, bool) {
	var out [32]byte
	encoded = strings.TrimSpace(encoded)
	if encoded == "" {
		return out, false
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding} {
		raw, err := enc.DecodeString(encoded)
		if err == nil && len(raw) == 32 {
			copy(out[:], raw)
			return out, true
		}
	}
	return out, false
}

func parseCandidateEndpoints(raw []string) []netip.AddrPort {
	seen := make(map[netip.AddrPort]struct{}, len(raw))
	out := make([]netip.AddrPort, 0, len(raw))
	for _, s := range raw {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		ap, err := netip.ParseAddrPort(s)
		if err != nil {
			// Tolerate host:port where host is an IPv4 and port numeric.
			host, port, splitErr := net.SplitHostPort(s)
			if splitErr != nil {
				continue
			}
			ip, ipErr := netip.ParseAddr(strings.Trim(host, "[]"))
			var p uint16
			_, scanErr := fmt.Sscanf(port, "%d", &p)
			if ipErr != nil || scanErr != nil {
				continue
			}
			ap = netip.AddrPortFrom(ip, p)
		}
		if !ap.IsValid() || ap.Port() == 0 {
			continue
		}
		if _, ok := seen[ap]; ok {
			continue
		}
		seen[ap] = struct{}{}
		out = append(out, ap)
	}
	return out
}

func (m *MeshSock) notifyUnknownPeer() {
	now := m.cfg.Now()
	m.mu.Lock()
	cb := m.cfg.OnUnknownPeer
	if cb == nil || (!m.lastUnknownRefresh.IsZero() && now.Sub(m.lastUnknownRefresh) < 3*time.Second) {
		m.mu.Unlock()
		return
	}
	m.lastUnknownRefresh = now
	m.mu.Unlock()
	go cb()
}

func localPrivatePrefixes() []netip.Prefix {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []netip.Prefix
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 || skipInterface(iface.Name) {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			v4 := ipNet.IP.To4()
			if v4 == nil {
				continue
			}
			ones, bits := ipNet.Mask.Size()
			if bits != 32 {
				continue
			}
			addr, ok := netip.AddrFromSlice(v4)
			if !ok || addr.IsLoopback() || overlayCGNAT.Contains(addr) {
				continue
			}
			out = append(out, netip.PrefixFrom(addr.Unmap(), ones).Masked())
		}
	}
	return out
}

func endpointPriorityWithLocal(ap netip.AddrPort, localNets []netip.Prefix) int {
	ip := ap.Addr().Unmap()
	if ip.IsLoopback() {
		return 0
	}
	if ip.IsPrivate() || ip.IsLinkLocalUnicast() {
		for _, pfx := range localNets {
			if pfx.Contains(ip) {
				return 1
			}
		}
		// Foreign private/link-local IP (e.g. remote K8s pod or Docker CIDR):
		// rank below reachable public WAN endpoints.
		return 3
	}
	return 2
}

func endpointPriority(ap netip.AddrPort) int {
	return endpointPriorityWithLocal(ap, localPrivatePrefixes())
}

func classifyEndpoint(ip netip.Addr) string {
	ip = ip.Unmap()
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
		return PathLan
	}
	return PathWan
}

func addrPortFromNet(addr net.Addr) netip.AddrPort {
	ap, _ := addrPortFromNetAddr(addr)
	return ap
}

func addrPortFromNetAddr(addr net.Addr) (netip.AddrPort, bool) {
	if addr == nil {
		return netip.AddrPort{}, false
	}
	if ua, ok := addr.(*net.UDPAddr); ok {
		ip, ok := netip.AddrFromSlice(ua.IP)
		if !ok || ua.Port < 0 || ua.Port > 65535 {
			return netip.AddrPort{}, false
		}
		return netip.AddrPortFrom(ip.Unmap(), uint16(ua.Port)), true
	}
	host, portStr, err := net.SplitHostPort(addr.String())
	if err != nil {
		return netip.AddrPort{}, false
	}
	ip, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return netip.AddrPort{}, false
	}
	var p uint16
	if _, err := fmt.Sscanf(portStr, "%d", &p); err != nil {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ip, p), true
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func maxDuration(a, b time.Duration) time.Duration {
	if a > b {
		return a
	}
	return b
}
