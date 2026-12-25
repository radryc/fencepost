package daemon

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"

	"github.com/radryc/fencepost/pkg/keys"
)

const pqStateVersion = 1

// persistedPQPeer stores the last committed PQ preshared key for one peer so a
// single-sided daemon restart does not silently lose the key while the remote
// peer keeps using it. Only the active committed PSK/epoch is persisted; the
// in-flight ML-KEM handshake state remains ephemeral.
type persistedPQPeer struct {
	NodeKey string `json:"nodeKey"`
	Epoch   uint64 `json:"epoch"`
	PSK     string `json:"psk"` // base64-encoded 32-byte key
}

type persistedPQState struct {
	Version     int                        `json:"version"`
	LocalNodeID string                     `json:"localNodeId,omitempty"`
	Peers       map[string]persistedPQPeer `json:"peers"`
}

func loadPersistedPQState(path string) (*persistedPQState, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return &persistedPQState{Version: pqStateVersion, Peers: map[string]persistedPQPeer{}}, nil
		}
		return nil, err
	}
	var st persistedPQState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("parse PQ state %s: %w", path, err)
	}
	if st.Peers == nil {
		st.Peers = map[string]persistedPQPeer{}
	}
	return &st, nil
}

// loadInitialPQState restores only the durable active PSK/epoch table. Any
// corrupt or unknown-version file is ignored with a warning rather than
// blocking daemon startup; the normal PQ RESET exchange can recover peers.
func (d *Daemon) loadInitialPQState() {
	st, err := loadPersistedPQState(d.paths.PQStatePath)
	if err != nil {
		d.log.Warn("ignoring unreadable PQ PSK state", "path", d.paths.PQStatePath, "error", err)
		d.pqPersisted = map[string]persistedPQPeer{}
		return
	}
	if st.Version != 0 && st.Version != pqStateVersion {
		d.log.Warn("ignoring unsupported PQ PSK state version", "version", st.Version)
		d.pqPersisted = map[string]persistedPQPeer{}
		return
	}
	d.pqPersisted = st.Peers
	d.pqPersistedLocalNodeID = st.LocalNodeID
}

func (d *Daemon) preparePQStateForNode(nodeID string) {
	if nodeID == "" {
		return
	}
	d.pqPersistMu.Lock()
	defer d.pqPersistMu.Unlock()
	if d.pqPersisted == nil {
		d.pqPersisted = map[string]persistedPQPeer{}
	}
	if d.pqPersistedLocalNodeID == "" {
		d.pqPersistedLocalNodeID = nodeID
		return
	}
	if d.pqPersistedLocalNodeID == nodeID {
		return
	}
	// The local identity changed (re-enrollment): old peer PSKs were derived
	// with the previous local NodeKey and can never match again.
	d.pqPersisted = map[string]persistedPQPeer{}
	d.pqPersistedLocalNodeID = nodeID
	if err := d.savePersistedPQLocked(); err != nil {
		d.log.Warn("clear stale PQ PSK state failed", "error", err)
	}
}

func (d *Daemon) savePersistedPQLocked() error {
	st := persistedPQState{
		Version:     pqStateVersion,
		LocalNodeID: d.pqPersistedLocalNodeID,
		Peers:       d.pqPersisted,
	}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return keys.WriteFileAtomic(d.paths.PQStatePath, append(raw, '\n'), 0o600)
}

func (d *Daemon) persistedPSK(peerID, peerNodeKey string) ([32]byte, uint64, bool) {
	d.pqPersistMu.Lock()
	defer d.pqPersistMu.Unlock()
	entry, ok := d.pqPersisted[peerID]
	if !ok || entry.Epoch == 0 || entry.NodeKey == "" || entry.NodeKey != peerNodeKey {
		return [32]byte{}, 0, false
	}
	raw, err := base64.StdEncoding.DecodeString(entry.PSK)
	if err != nil || len(raw) != 32 {
		return [32]byte{}, 0, false
	}
	var psk [32]byte
	copy(psk[:], raw)
	return psk, entry.Epoch, true
}

func (d *Daemon) peerNodeKey(peerID string) string {
	nm := d.getNetmap()
	if nm == nil {
		return ""
	}
	for _, p := range nm.Peers {
		if p.ID == peerID {
			return p.NodeKey
		}
	}
	return ""
}

func (d *Daemon) persistPQCommit(peerID string, psk [32]byte, epoch uint64) {
	if peerID == "" || epoch == 0 {
		return
	}
	nodeKey := d.peerNodeKey(peerID)
	if nodeKey == "" {
		return
	}
	d.pqPersistMu.Lock()
	if d.pqPersisted == nil {
		d.pqPersisted = map[string]persistedPQPeer{}
	}
	d.pqPersisted[peerID] = persistedPQPeer{
		NodeKey: nodeKey,
		Epoch:   epoch,
		PSK:     base64.StdEncoding.EncodeToString(psk[:]),
	}
	err := d.savePersistedPQLocked()
	d.pqPersistMu.Unlock()
	if err != nil {
		d.log.Warn("persist PQ PSK state failed", "peer", peerID, "error", err)
	}
}

func (d *Daemon) persistPQReset(peerID string) {
	d.pqPersistMu.Lock()
	_, exists := d.pqPersisted[peerID]
	if exists {
		delete(d.pqPersisted, peerID)
	}
	var err error
	if exists {
		err = d.savePersistedPQLocked()
	}
	d.pqPersistMu.Unlock()
	if err != nil {
		d.log.Warn("persist PQ PSK reset failed", "peer", peerID, "error", err)
	}
}

// prunePersistedPQ removes entries for peers that are no longer in the netmap
// or whose NodeKey changed, keeping the durable PSK table bounded.
func (d *Daemon) prunePersistedPQ(peers map[string]string) {
	d.pqPersistMu.Lock()
	changed := false
	for id, entry := range d.pqPersisted {
		key, ok := peers[id]
		if !ok || key == "" || entry.NodeKey != key {
			delete(d.pqPersisted, id)
			changed = true
		}
	}
	var err error
	if changed {
		err = d.savePersistedPQLocked()
	}
	d.pqPersistMu.Unlock()
	if err != nil {
		d.log.Warn("prune PQ PSK state failed", "error", err)
	}
}
