package daemon

import (
	"testing"

	"github.com/radryc/fencepost/pkg/api"
	"github.com/radryc/fencepost/pkg/disco"
	"github.com/radryc/fencepost/pkg/keys"
	"github.com/radryc/fencepost/pkg/pqc"
)

func TestDaemonPersistsPQCommitAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	id, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	peer, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	nm := &api.Netmap{Peers: []api.NodeView{{
		ID:       peer.NodeID,
		Hostname: "peer",
		IPv4:     "100.120.0.2",
		NodeKey:  peer.NodePublic,
		DiscoKey: peer.DiscoPublic,
	}}}
	newDaemon := func() *Daemon {
		d, err := New(Options{StateDir: dir, Logger: quietLogger(), DNSListen: "off", TUNName: "off"})
		if err != nil {
			t.Fatalf("daemon.New: %v", err)
		}
		d.mu.Lock()
		d.netmap = nm
		d.mu.Unlock()
		d.ensurePQ(id)
		return d
	}

	d1 := newDaemon()
	d1.syncPQPeers(nm)
	var psk [32]byte
	for i := range psk {
		psk[i] = byte(i + 1)
	}
	d1.onPQCommit(peer.NodeID, psk, 7)
	if _, err := loadPersistedPQState(d1.paths.PQStatePath); err != nil {
		t.Fatalf("load persisted PQ state: %v", err)
	}

	// Simulate a process restart: in-memory PQ sessions are empty, but the
	// committed PSK/epoch must be restored before the next handshake.
	d2 := newDaemon()
	d2.syncPQPeers(nm)
	got, epoch, ok := d2.pq.ActivePSK(peer.NodeID)
	if !ok || epoch != 7 || got != psk {
		t.Fatalf("restored PSK epoch=%d ok=%v match=%v, want epoch 7 match", epoch, ok, got == psk)
	}

	// A peer re-enrolled with a different NodeKey invalidates the old PSK.
	other, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	nm2 := &api.Netmap{Peers: []api.NodeView{{
		ID:       peer.NodeID,
		Hostname: "peer",
		IPv4:     "100.120.0.2",
		NodeKey:  other.NodePublic,
		DiscoKey: other.DiscoPublic,
	}}}
	d2.mu.Lock()
	d2.netmap = nm2
	d2.mu.Unlock()
	d2.syncPQPeers(nm2)
	if _, epoch, _ := d2.pq.ActivePSK(peer.NodeID); epoch != 0 {
		t.Fatalf("epoch after peer key change = %d, want 0", epoch)
	}
	st, err := loadPersistedPQState(d2.paths.PQStatePath)
	if err != nil {
		t.Fatalf("load persisted PQ state after prune: %v", err)
	}
	if len(st.Peers) != 0 {
		t.Fatalf("persisted peers after key change = %v, want empty", st.Peers)
	}

	// Reset clears durable state too.
	d1.onPQCommit(peer.NodeID, [32]byte{}, 0)
	st, err = loadPersistedPQState(d1.paths.PQStatePath)
	if err != nil {
		t.Fatalf("load persisted PQ state after reset: %v", err)
	}
	if len(st.Peers) != 0 {
		t.Fatalf("persisted peers after reset = %v, want empty", st.Peers)
	}
}

func TestDaemonHandlesPQResetMessage(t *testing.T) {
	id, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	peer, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	var localKey, peerKey [32]byte
	for {
		id, _ = keys.Generate()
		peer, _ = keys.Generate()
		var ok1, ok2 bool
		localKey, ok1 = decodeNodeKey(id.NodePublic)
		peerKey, ok2 = decodeNodeKey(peer.NodePublic)
		if ok1 && ok2 && string(localKey[:]) < string(peerKey[:]) {
			break
		}
	}
	dir := t.TempDir()
	d, err := New(Options{StateDir: dir, Logger: quietLogger(), DNSListen: "off", TUNName: "off"})
	if err != nil {
		t.Fatal(err)
	}
	nm := &api.Netmap{Peers: []api.NodeView{{
		ID: peer.NodeID, Hostname: "peer", IPv4: "100.120.0.2",
		NodeKey: peer.NodePublic, DiscoKey: peer.DiscoPublic,
	}}}
	d.mu.Lock()
	d.netmap = nm
	d.mu.Unlock()
	d.ensurePQ(id)
	var psk9 [32]byte
	for i := range psk9 {
		psk9[i] = byte(i + 1)
	}
	if err := d.pq.RegisterPeer(peer.NodeID, peerKey, psk9, 9); err != nil {
		t.Fatal(err)
	}
	if _, epoch, _ := d.pq.ActivePSK(peer.NodeID); epoch != 9 {
		t.Fatalf("precondition epoch = %d, want 9", epoch)
	}
	chunks, err := pqc.SplitMessage(pqc.Message{Type: pqc.TypeReset}, pqc.DefaultChunkSize)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range chunks {
		d.handlePQDiscoMessage(peer.NodeID, disco.Message{
			Type: disco.TypePayload, PayloadKind: string(c.Type), PayloadEpoch: c.Epoch,
			PayloadSeq: c.Seq, PayloadTotal: c.Total, PayloadData: c.Data,
		})
	}
	if _, epoch, _ := d.pq.ActivePSK(peer.NodeID); epoch != 0 {
		t.Fatalf("epoch after RESET = %d, want 0 (RESET was ignored)", epoch)
	}
}
