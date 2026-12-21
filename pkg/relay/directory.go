package relay

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"

	"github.com/radryc/fencepost/pkg/api"
	"github.com/radryc/fencepost/pkg/policy"
)

// Peer is an authenticated relay participant.
type Peer struct {
	NodeID       string
	MachineKey   string
	NodeKey      string
	NodeKeyBytes [32]byte
	IPv4         string
}

// Authorizer verifies connecting nodes and authorizes source->destination
// forwarding using tenant membership and ACL policy.
type Authorizer interface {
	Authenticate(nodeID, machineKey string) (Peer, error)
	AuthorizeForward(src Peer, dstKey [32]byte) (Peer, error)
}

// StaticDirectory is a fixed test/embedding Authorizer.
type StaticDirectory struct {
	mu    sync.RWMutex
	peers map[string]Peer
	byKey map[[32]byte]Peer
	allow func(src, dst Peer) bool
}

// NewStaticDirectory creates a directory from peers with an optional allow
// callback (nil allows every source->destination pair).
func NewStaticDirectory(peers []Peer, allow func(src, dst Peer) bool) *StaticDirectory {
	d := &StaticDirectory{peers: make(map[string]Peer), byKey: make(map[[32]byte]Peer), allow: allow}
	for _, p := range peers {
		d.peers[p.NodeID] = p
		if p.NodeKeyBytes != [32]byte{} {
			d.byKey[p.NodeKeyBytes] = p
		}
	}
	return d
}

// Authenticate implements Authorizer.
func (d *StaticDirectory) Authenticate(nodeID, machineKey string) (Peer, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	p, ok := d.peers[nodeID]
	if !ok || p.MachineKey != machineKey {
		return Peer{}, errors.New("relay: unknown node identity")
	}
	if p.NodeKeyBytes == [32]byte{} {
		return Peer{}, errors.New("relay: peer has no NodeKey")
	}
	return p, nil
}

// AuthorizeForward implements Authorizer.
func (d *StaticDirectory) AuthorizeForward(src Peer, dstKey [32]byte) (Peer, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	dst, ok := d.byKey[dstKey]
	if !ok {
		return Peer{}, errors.New("relay: unknown destination NodeKey")
	}
	if dst.NodeID == src.NodeID {
		return Peer{}, errors.New("relay: cannot forward to self")
	}
	if d.allow != nil && !d.allow(src, dst) {
		return Peer{}, errors.New("relay: forwarding denied by policy")
	}
	return dst, nil
}

// NetmapProvider returns the relay node's current cached netmap.
type NetmapProvider func() *api.Netmap

// NetmapDirectory authorizes relay peers from the connector/daemon's current
// netmap and its network ACL policy.
type NetmapDirectory struct {
	provider NetmapProvider
}

// NewNetmapDirectory creates an Authorizer backed by provider.
func NewNetmapDirectory(provider NetmapProvider) *NetmapDirectory {
	return &NetmapDirectory{provider: provider}
}

func (d *NetmapDirectory) nodes() (api.NodeView, []api.NodeView) {
	if d == nil || d.provider == nil {
		return api.NodeView{}, nil
	}
	nm := d.provider()
	if nm == nil {
		return api.NodeView{}, nil
	}
	out := make([]api.NodeView, 0, len(nm.Peers)+1)
	out = append(out, nm.Self)
	out = append(out, nm.Peers...)
	return nm.Self, out
}

func nodeKeyBytes(encoded string) ([32]byte, bool) {
	var out [32]byte
	encoded = strings.TrimSpace(encoded)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding} {
		raw, err := enc.DecodeString(encoded)
		if err == nil && len(raw) == 32 {
			copy(out[:], raw)
			return out, true
		}
	}
	return out, false
}

func peerFromView(v api.NodeView) (Peer, error) {
	key, ok := nodeKeyBytes(v.NodeKey)
	if !ok {
		return Peer{}, errors.New("relay: peer has invalid NodeKey")
	}
	if strings.TrimSpace(v.MachineKey) == "" {
		return Peer{}, errors.New("relay: peer has no MachineKey")
	}
	return Peer{
		NodeID:       v.ID,
		MachineKey:   v.MachineKey,
		NodeKey:      v.NodeKey,
		NodeKeyBytes: key,
		IPv4:         v.IPv4,
	}, nil
}

// Authenticate implements Authorizer using the netmap node inventory.
func (d *NetmapDirectory) Authenticate(nodeID, machineKey string) (Peer, error) {
	_, nodes := d.nodes()
	for _, n := range nodes {
		if n.ID == nodeID && n.MachineKey == machineKey {
			return peerFromView(n)
		}
	}
	return Peer{}, errors.New("relay: node is not present in the current netmap")
}

// AuthorizeForward implements Authorizer: destination must exist in the same
// netmap and the network ACL policy compiled for the source node must permit
// reaching the destination's mesh address.
func (d *NetmapDirectory) AuthorizeForward(src Peer, dstKey [32]byte) (Peer, error) {
	if d == nil || d.provider == nil {
		return Peer{}, errors.New("relay: netmap directory unavailable")
	}
	nm := d.provider()
	if nm == nil {
		return Peer{}, errors.New("relay: netmap unavailable")
	}
	all := make([]api.NodeView, 0, len(nm.Peers)+1)
	all = append(all, nm.Self)
	all = append(all, nm.Peers...)
	var srcView *api.NodeView
	var dstView *api.NodeView
	for i := range all {
		key, ok := nodeKeyBytes(all[i].NodeKey)
		if !ok {
			continue
		}
		if key == dstKey {
			dstView = &all[i]
		}
		if all[i].ID == src.NodeID {
			srcView = &all[i]
		}
	}
	if dstView == nil {
		return Peer{}, errors.New("relay: destination is not present in the current netmap")
	}
	if srcView == nil {
		return Peer{}, errors.New("relay: source is not present in the current netmap")
	}
	if dstView.ID == srcView.ID {
		return Peer{}, errors.New("relay: cannot forward to self")
	}
	dst, err := peerFromView(*dstView)
	if err != nil {
		return Peer{}, err
	}
	// Compile the policy as if the source node were the local node so ACL
	// selectors (owner/tags/self) match the source's perspective.
	peers := make([]api.NodeView, 0, len(all)-1)
	for i := range all {
		if all[i].ID != srcView.ID {
			peers = append(peers, all[i])
		}
	}
	compiled, err := policy.Compile(nm.Policy, *srcView, peers)
	if err != nil {
		return Peer{}, fmt.Errorf("relay: compile ACL policy: %w", err)
	}
	dstIP, err := netip.ParseAddr(strings.TrimSpace(dstView.IPv4))
	if err != nil || !dstIP.Is4() {
		return Peer{}, errors.New("relay: destination has no valid IPv4 address")
	}
	if !compiled.AllowsAnyOutboundTo(dstIP.Unmap()) {
		return Peer{}, errors.New("relay: ACL policy denies forwarding to destination")
	}
	return dst, nil
}
