package pqc

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"time"
)

// DefaultChunkSize keeps each chunked payload comfortably inside a single
// encrypted UDP datagram on typical 1280-byte mesh paths.
const DefaultChunkSize = 512

const maxChunks = 64

// Chunk is one transport fragment of a PQ handshake Message.
type Chunk struct {
	Type  MessageType `json:"type"`
	Epoch uint64      `json:"epoch"`
	Seq   int         `json:"seq"`
	Total int         `json:"total"`
	Data  []byte      `json:"data"`
}

// SplitMessage serializes msg and splits it into chunks of at most chunkSize
// bytes.
func SplitMessage(msg Message, chunkSize int) ([]Chunk, error) {
	if msg.Type != TypePropose && msg.Type != TypeAck && msg.Type != TypeCommit && msg.Type != TypeReset {
		return nil, fmt.Errorf("pqc: cannot split message type %q", msg.Type)
	}
	if chunkSize <= 0 {
		chunkSize = DefaultChunkSize
	}
	if chunkSize < 64 {
		chunkSize = 64
	}
	if chunkSize > 900 {
		chunkSize = 900
	}
	raw, err := json.Marshal(msg)
	if err != nil {
		return nil, err
	}
	total := (len(raw) + chunkSize - 1) / chunkSize
	if total < 1 {
		total = 1
	}
	if total > maxChunks {
		return nil, fmt.Errorf("pqc: message requires %d chunks (max %d)", total, maxChunks)
	}
	chunks := make([]Chunk, 0, total)
	for seq := 0; seq < total; seq++ {
		start := seq * chunkSize
		end := start + chunkSize
		if end > len(raw) {
			end = len(raw)
		}
		chunks = append(chunks, Chunk{
			Type:  msg.Type,
			Epoch: msg.Epoch,
			Seq:   seq,
			Total: total,
			Data:  append([]byte(nil), raw[start:end]...),
		})
	}
	return chunks, nil
}

type assembly struct {
	total   int
	parts   [][]byte
	seen    map[int]bool
	updated time.Time
}

// Reassembler collects chunks per peer/type/epoch with bounded memory and a
// short expiry.
type Reassembler struct {
	mu      sync.Mutex
	pending map[string]*assembly
	max     int
	ttl     time.Duration
	now     func() time.Time
}

// NewReassembler creates a reassembler with maxPending streams and ttl expiry.
func NewReassembler(maxPending int, ttl time.Duration) *Reassembler {
	if maxPending <= 0 {
		maxPending = 128
	}
	if ttl <= 0 {
		ttl = 2 * time.Minute
	}
	return &Reassembler{
		pending: make(map[string]*assembly),
		max:     maxPending,
		ttl:     ttl,
		now:     func() time.Time { return time.Now() },
	}
}

// Add inserts a chunk and returns the assembled message when all chunks have
// arrived. Duplicate chunks are ignored; conflicting totals are rejected.
func (r *Reassembler) Add(peerID string, c Chunk) (*Message, error) {
	if peerID == "" {
		return nil, errors.New("pqc: peerID is required")
	}
	if c.Type != TypePropose && c.Type != TypeAck && c.Type != TypeCommit && c.Type != TypeReset {
		return nil, fmt.Errorf("pqc: invalid chunk type %q", c.Type)
	}
	if c.Total < 1 || c.Total > maxChunks || c.Seq < 0 || c.Seq >= c.Total {
		return nil, errors.New("pqc: invalid chunk sequence")
	}
	if len(c.Data) == 0 || len(c.Data) > 1024 {
		return nil, errors.New("pqc: invalid chunk data size")
	}
	key := peerID + "|" + string(c.Type) + "|" + strconv.FormatUint(c.Epoch, 10)
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	for k, a := range r.pending {
		if now.Sub(a.updated) > r.ttl {
			delete(r.pending, k)
		}
	}
	a := r.pending[key]
	if a == nil {
		if len(r.pending) >= r.max {
			return nil, errors.New("pqc: too many pending reassembly streams")
		}
		a = &assembly{total: c.Total, parts: make([][]byte, c.Total), seen: make(map[int]bool, c.Total)}
		r.pending[key] = a
	}
	if a.total != c.Total {
		return nil, fmt.Errorf("pqc: chunk total mismatch (%d != %d)", c.Total, a.total)
	}
	a.updated = now
	if a.seen[c.Seq] {
		return nil, nil
	}
	a.parts[c.Seq] = append([]byte(nil), c.Data...)
	a.seen[c.Seq] = true
	if len(a.seen) < a.total {
		return nil, nil
	}
	raw := make([]byte, 0)
	for _, part := range a.parts {
		raw = append(raw, part...)
	}
	delete(r.pending, key)
	var msg Message
	if err := json.Unmarshal(raw, &msg); err != nil {
		return nil, fmt.Errorf("pqc: decode reassembled message: %w", err)
	}
	if msg.Type != c.Type || msg.Epoch != c.Epoch {
		return nil, errors.New("pqc: reassembled message metadata mismatch")
	}
	return &msg, nil
}

// ResetPeer drops any partial reassembly streams for peerID.
func (r *Reassembler) ResetPeer(peerID string) {
	prefix := peerID + "|"
	r.mu.Lock()
	defer r.mu.Unlock()
	for k := range r.pending {
		if len(k) >= len(prefix) && k[:len(prefix)] == prefix {
			delete(r.pending, k)
		}
	}
}

// Transport couples Session state with chunking/reassembly and application
// callbacks. It is transport-agnostic: send delivers one chunk to a peer and
// onCommit is invoked when the local active PSK advances.
type Transport struct {
	mu          sync.Mutex
	localKey    [32]byte
	chunkSize   int
	send        func(peerID string, chunk Chunk) error
	onCommit    func(peerID string, psk [32]byte, epoch uint64)
	sessions    map[string]*Session
	peerKeys    map[string][32]byte
	started     map[string]bool
	outbound    map[string][]Chunk
	reassembler *Reassembler
}

// NewTransport creates a transport for the local NodeKey public bytes.
func NewTransport(localKey [32]byte, send func(peerID string, chunk Chunk) error, onCommit func(peerID string, psk [32]byte, epoch uint64)) *Transport {
	return &Transport{
		localKey:    localKey,
		chunkSize:   DefaultChunkSize,
		send:        send,
		onCommit:    onCommit,
		sessions:    make(map[string]*Session),
		peerKeys:    make(map[string][32]byte),
		started:     make(map[string]bool),
		outbound:    make(map[string][]Chunk),
		reassembler: NewReassembler(128, 2*time.Minute),
	}
}

// SetChunkSize overrides the chunk payload size (tests/tuning).
func (t *Transport) SetChunkSize(n int) {
	if n >= 64 && n <= 900 {
		t.mu.Lock()
		t.chunkSize = n
		t.mu.Unlock()
	}
}

// RegisterPeer adds a peer session if not already present with the same key.
// Existing sessions (including active epoch/PSK) are preserved across netmap
// refreshes.
func (t *Transport) RegisterPeer(peerID string, peerKey [32]byte, currentPSK [32]byte, epoch uint64) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if existing, ok := t.peerKeys[peerID]; ok {
		if existing == peerKey && t.sessions[peerID] != nil {
			return nil
		}
		// A changed peer NodeKey invalidates the previous key ratchet.
		currentPSK = [32]byte{}
		epoch = 0
	}
	sess, err := NewSession(t.localKey, peerKey, currentPSK, epoch)
	if err != nil {
		return err
	}
	t.sessions[peerID] = sess
	t.peerKeys[peerID] = peerKey
	delete(t.started, peerID)
	delete(t.outbound, peerID)
	t.reassembler.ResetPeer(peerID)
	return nil
}

// RemovePeer drops session and reassembly state for a peer.
func (t *Transport) RemovePeer(peerID string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.sessions, peerID)
	delete(t.peerKeys, peerID)
	delete(t.started, peerID)
	delete(t.outbound, peerID)
	t.reassembler.ResetPeer(peerID)
}

// IsInitiator reports whether this side drives PQ rotations for peerID.
func (t *Transport) IsInitiator(peerID string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	s := t.sessions[peerID]
	return s != nil && s.IsInitiator()
}

// ActivePSK returns the committed PSK and epoch for peerID.
func (t *Transport) ActivePSK(peerID string) ([32]byte, uint64, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	s := t.sessions[peerID]
	if s == nil {
		return [32]byte{}, 0, false
	}
	return s.ActivePSK(), s.ActiveEpoch(), true
}

// ActivePSKForKey returns the committed PSK and epoch only when peerID is
// currently registered with peerKey.
func (t *Transport) ActivePSKForKey(peerID string, peerKey [32]byte) ([32]byte, uint64, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.peerKeys[peerID] != peerKey {
		return [32]byte{}, 0, false
	}
	s := t.sessions[peerID]
	if s == nil {
		return [32]byte{}, 0, false
	}
	return s.ActivePSK(), s.ActiveEpoch(), true
}

// Epochs returns the active PQ PSK epoch for each registered peer that has a
// session.
func (t *Transport) Epochs() map[string]uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make(map[string]uint64, len(t.sessions))
	for id, s := range t.sessions {
		out[id] = s.ActiveEpoch()
	}
	return out
}

// EnsureRotation starts the initial rotation as initiator if not started, or
// retransmits the most recent outbound chunks (useful after endpoint changes).
func (t *Transport) EnsureRotation(peerID string) error {
	t.mu.Lock()
	s := t.sessions[peerID]
	if s == nil {
		t.mu.Unlock()
		return fmt.Errorf("pqc: unknown peer %q", peerID)
	}
	if !s.IsInitiator() {
		t.mu.Unlock()
		return nil
	}
	if t.started[peerID] {
		chunks := append([]Chunk(nil), t.outbound[peerID]...)
		t.mu.Unlock()
		if len(chunks) == 0 {
			return nil
		}
		return t.sendChunks(peerID, chunks)
	}
	msg, err := s.Begin()
	if err != nil {
		t.mu.Unlock()
		return err
	}
	chunks, err := SplitMessage(*msg, t.chunkSize)
	if err != nil {
		t.mu.Unlock()
		return err
	}
	t.started[peerID] = true
	t.outbound[peerID] = chunks
	t.mu.Unlock()
	return t.sendChunks(peerID, chunks)
}

// Rotate forces a new epoch rotation as initiator.
func (t *Transport) Rotate(peerID string) error {
	t.mu.Lock()
	s := t.sessions[peerID]
	if s == nil {
		t.mu.Unlock()
		return fmt.Errorf("pqc: unknown peer %q", peerID)
	}
	if !s.IsInitiator() {
		t.mu.Unlock()
		return errors.New("pqc: only the initiator may force a rotation")
	}
	msg, err := s.Begin()
	if err != nil {
		t.mu.Unlock()
		return err
	}
	chunks, err := SplitMessage(*msg, t.chunkSize)
	if err != nil {
		t.mu.Unlock()
		return err
	}
	t.started[peerID] = true
	t.outbound[peerID] = chunks
	t.mu.Unlock()
	return t.sendChunks(peerID, chunks)
}

// HandleChunk feeds one received chunk into reassembly and the session state
// machine. Any resulting response chunks are sent before returning.
func (t *Transport) HandleChunk(peerID string, c Chunk) error {
	msg, err := t.reassembler.Add(peerID, c)
	if err != nil || msg == nil {
		return err
	}
	t.mu.Lock()
	s := t.sessions[peerID]
	if s == nil {
		t.mu.Unlock()
		return fmt.Errorf("pqc: message from unknown peer %q", peerID)
	}
	prevEpoch := s.ActiveEpoch()
	next, err := s.Handle(*msg)
	if err != nil {
		if !errors.Is(err, ErrEpochDesync) {
			t.mu.Unlock()
			return err
		}
		// Epoch desync usually means one side restarted and lost its
		// in-memory PQ PSK. Reset local state and rekey from epoch 1: the
		// initiator starts a fresh proposal, and the responder asks the
		// initiator to reset via a RESET message.
		s.Reset()
		if s.IsInitiator() {
			next, err = s.Begin()
			if err != nil {
				t.mu.Unlock()
				return err
			}
			t.started[peerID] = true
		} else {
			next = &Message{Type: TypeReset}
		}
	}
	var chunks []Chunk
	if next != nil {
		chunks, err = SplitMessage(*next, t.chunkSize)
		if err != nil {
			t.mu.Unlock()
			return err
		}
		t.outbound[peerID] = chunks
	}
	newEpoch := s.ActiveEpoch()
	psk := s.ActivePSK()
	commit := newEpoch != prevEpoch
	cb := t.onCommit
	t.mu.Unlock()
	if len(chunks) > 0 {
		if err := t.sendChunks(peerID, chunks); err != nil {
			return err
		}
	}
	if commit && cb != nil {
		cb(peerID, psk, newEpoch)
	}
	return nil
}

func (t *Transport) sendChunks(peerID string, chunks []Chunk) error {
	if t.send == nil {
		return nil
	}
	for _, c := range chunks {
		if err := t.send(peerID, c); err != nil {
			return err
		}
	}
	return nil
}
