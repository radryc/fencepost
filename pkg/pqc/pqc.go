// Package pqc implements the ephemeral ML-KEM-768 two-phase PSK exchange
// used to ratchet WireGuard preshared keys between Fencepost peers.
package pqc

import (
	"bytes"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/sha3"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
)

const (
	// DerivationInfo is the HKDF info label for the ratcheted PSK.
	DerivationInfo = "fencepost-pq-psk-v2"
	// SharedKeySize is the size of the derived WireGuard preshared key.
	SharedKeySize = 32
)

// MessageType identifies one step of the two-phase PSK commit.
type MessageType string

const (
	TypePropose MessageType = "propose"
	TypeAck     MessageType = "ack"
	TypeCommit  MessageType = "commit"
)

// Message is one PQ handshake wire message. Confirmation is a key
// confirmation hash of the candidate PSK so both sides detect tampering or
// mismatched derivations before installing the new key.
type Message struct {
	Type             MessageType `json:"type"`
	Epoch            uint64      `json:"epoch"`
	EncapsulationKey []byte      `json:"encapsulationKey,omitempty"`
	Ciphertext       []byte      `json:"ciphertext,omitempty"`
	Confirmation     []byte      `json:"confirmation,omitempty"`
}

// ShouldInitiate reports whether local should drive the next rotation. The
// lexicographically smaller NodeKey initiates, avoiding concurrent exchanges.
func ShouldInitiate(localNodeKey, peerNodeKey [32]byte) bool {
	return bytes.Compare(localNodeKey[:], peerNodeKey[:]) < 0
}

type pendingState struct {
	epoch       uint64
	basePSK     [32]byte
	candidate   [32]byte
	decaps      *mlkem.DecapsulationKey768 // initiator side
	propose     *Message
	ack         *Message
	commit      *Message
	committedAt uint64
}

// Session tracks the current and pending PQ PSK state for one peer.
type Session struct {
	mu          sync.Mutex
	localPub    [32]byte
	peerPub     [32]byte
	initiator   bool
	activePSK   [32]byte
	activeEpoch uint64
	pending     *pendingState
	lastCommit  uint64
}

// NewSession creates a session for localPub and peerPub with the current
// preshared key (zero initially) and epoch. The initiator role is derived
// deterministically from the lexicographic order of the NodeKey bytes.
func NewSession(localPub, peerPub [32]byte, currentPSK [32]byte, epoch uint64) (*Session, error) {
	if localPub == peerPub {
		return nil, errors.New("pqc: local and peer NodeKey must differ")
	}
	return &Session{
		localPub:    localPub,
		peerPub:     peerPub,
		initiator:   ShouldInitiate(localPub, peerPub),
		activePSK:   currentPSK,
		activeEpoch: epoch,
	}, nil
}

// IsInitiator reports whether this side drives rotations for the pair.
func (s *Session) IsInitiator() bool { return s.initiator }

// ActivePSK returns the currently committed preshared key.
func (s *Session) ActivePSK() [32]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.activePSK
}

// ActiveEpoch returns the epoch of the currently committed preshared key.
func (s *Session) ActiveEpoch() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.activeEpoch
}

// Begin starts the next rotation as initiator. It returns the PROPOSE message
// containing a fresh ephemeral ML-KEM-768 encapsulation key.
func (s *Session) Begin() (*Message, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.initiator {
		return nil, errors.New("pqc: only the initiating side may begin a rotation")
	}
	epoch := s.activeEpoch + 1
	if s.pending != nil && s.pending.epoch >= epoch {
		epoch = s.pending.epoch + 1
	}
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, fmt.Errorf("pqc: generate ephemeral ML-KEM-768 key: %w", err)
	}
	pub := dk.EncapsulationKey().Bytes()
	msg := &Message{Type: TypePropose, Epoch: epoch, EncapsulationKey: append([]byte(nil), pub...)}
	s.pending = &pendingState{
		epoch:   epoch,
		basePSK: s.activePSK,
		decaps:  dk,
		propose: cloneMessage(msg),
	}
	return msg, nil
}

// CommitMessage returns the COMMIT message for the current rotation if this
// side has processed the ACK and may need to retransmit it until the peer
// confirms by advancing its active epoch.
func (s *Session) CommitMessage() *Message {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pending != nil && s.pending.commit != nil {
		return cloneMessage(s.pending.commit)
	}
	return nil
}

// Handle advances the two-phase exchange. It returns the next message to send,
// if any. Invalid or out-of-order messages return an error and leave the
// committed key unchanged (safe fallback to the previous PSK).
func (s *Session) Handle(msg Message) (*Message, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch msg.Type {
	case TypePropose:
		return s.handlePropose(msg)
	case TypeAck:
		return s.handleAck(msg)
	case TypeCommit:
		return s.handleCommit(msg)
	default:
		return nil, fmt.Errorf("pqc: unknown message type %q", msg.Type)
	}
}

func (s *Session) handlePropose(msg Message) (*Message, error) {
	if s.initiator {
		return nil, errors.New("pqc: initiator cannot handle propose")
	}
	if len(msg.EncapsulationKey) != mlkem.EncapsulationKeySize768 {
		return nil, fmt.Errorf("pqc: invalid ML-KEM-768 encapsulation key length %d", len(msg.EncapsulationKey))
	}
	if s.pending != nil && msg.Epoch == s.pending.epoch && s.pending.ack != nil {
		return cloneMessage(s.pending.ack), nil // retransmission
	}
	if msg.Epoch != s.activeEpoch+1 {
		return nil, fmt.Errorf("pqc: propose epoch %d does not follow active epoch %d", msg.Epoch, s.activeEpoch)
	}
	ek, err := mlkem.NewEncapsulationKey768(msg.EncapsulationKey)
	if err != nil {
		return nil, fmt.Errorf("pqc: parse encapsulation key: %w", err)
	}
	shared, ct := ek.Encapsulate()
	candidate, err := derivePSK(s.localPub, s.peerPub, msg.EncapsulationKey, ct, msg.Epoch, s.activePSK, shared)
	if err != nil {
		return nil, err
	}
	confirm := confirmationHash(candidate, msg.Epoch)
	ack := &Message{
		Type:         TypeAck,
		Epoch:        msg.Epoch,
		Ciphertext:   append([]byte(nil), ct...),
		Confirmation: confirm[:],
	}
	s.pending = &pendingState{
		epoch:     msg.Epoch,
		basePSK:   s.activePSK,
		candidate: candidate,
		propose:   cloneMessage(&msg),
		ack:       cloneMessage(ack),
	}
	return ack, nil
}

func (s *Session) handleAck(msg Message) (*Message, error) {
	if !s.initiator {
		return nil, errors.New("pqc: responder cannot handle ack")
	}
	if len(msg.Ciphertext) != mlkem.CiphertextSize768 {
		return nil, fmt.Errorf("pqc: invalid ML-KEM-768 ciphertext length %d", len(msg.Ciphertext))
	}
	if len(msg.Confirmation) != 32 {
		return nil, errors.New("pqc: ack confirmation must be 32 bytes")
	}
	if s.pending == nil || s.pending.epoch != msg.Epoch || s.pending.decaps == nil {
		if s.lastCommit == msg.Epoch && s.pending != nil && s.pending.commit != nil {
			return cloneMessage(s.pending.commit), nil
		}
		return nil, fmt.Errorf("pqc: ack epoch %d does not match pending propose", msg.Epoch)
	}
	p := s.pending
	shared, err := p.decaps.Decapsulate(msg.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("pqc: decapsulate ML-KEM-768 ciphertext: %w", err)
	}
	candidate, err := derivePSK(s.localPub, s.peerPub, p.propose.EncapsulationKey, msg.Ciphertext, msg.Epoch, p.basePSK, shared)
	if err != nil {
		return nil, err
	}
	confirm := confirmationHash(candidate, msg.Epoch)
	if subtle.ConstantTimeCompare(confirm[:], msg.Confirmation) != 1 {
		return nil, errors.New("pqc: key confirmation mismatch on ack; keeping previous PSK")
	}
	p.candidate = candidate
	p.ack = cloneMessage(&msg)
	commitConfirm := confirmationHash(candidate, msg.Epoch)
	commit := &Message{
		Type:         TypeCommit,
		Epoch:        msg.Epoch,
		Confirmation: commitConfirm[:],
	}
	p.commit = cloneMessage(commit)
	p.decaps = nil
	s.activePSK = candidate
	s.activeEpoch = msg.Epoch
	s.lastCommit = msg.Epoch
	// Keep pending around briefly for duplicate ack retransmissions, now
	// marked as committed.
	p.committedAt = msg.Epoch
	return commit, nil
}

func (s *Session) handleCommit(msg Message) (*Message, error) {
	if s.initiator {
		return nil, errors.New("pqc: initiator cannot handle commit")
	}
	if len(msg.Confirmation) != 32 {
		return nil, errors.New("pqc: commit confirmation must be 32 bytes")
	}
	if msg.Epoch == s.lastCommit && s.activeEpoch == msg.Epoch {
		return nil, nil // duplicate commit is idempotent
	}
	if s.pending == nil || s.pending.epoch != msg.Epoch || s.pending.ack == nil {
		return nil, fmt.Errorf("pqc: commit epoch %d has no pending propose", msg.Epoch)
	}
	candidate := s.pending.candidate
	confirm := confirmationHash(candidate, msg.Epoch)
	if subtle.ConstantTimeCompare(confirm[:], msg.Confirmation) != 1 {
		return nil, errors.New("pqc: commit confirmation mismatch; keeping previous PSK")
	}
	s.activePSK = candidate
	s.activeEpoch = msg.Epoch
	s.lastCommit = msg.Epoch
	s.pending = nil
	return nil, nil
}

// derivePSK implements the Fencepost PSK derivation:
// HKDF-SHA3-256(ikm = mlkemSS || prevPSK,
//
//	salt = SHA3-256(sorted(NodeKeyA || NodeKeyB) || ephPK || ct || epoch),
//	info = "fencepost-pq-psk-v2", length = 32).
func derivePSK(aPub, bPub [32]byte, ephPK, ciphertext []byte, epoch uint64, prevPSK [32]byte, shared []byte) ([32]byte, error) {
	var out [32]byte
	if len(shared) != mlkem.SharedKeySize {
		return out, fmt.Errorf("pqc: unexpected ML-KEM shared key length %d", len(shared))
	}
	first, second := aPub, bPub
	if bytes.Compare(first[:], second[:]) > 0 {
		first, second = second, first
	}
	h := sha3.New256()
	_, _ = h.Write(first[:])
	_, _ = h.Write(second[:])
	_, _ = h.Write(ephPK)
	_, _ = h.Write(ciphertext)
	var epochBuf [8]byte
	binary.BigEndian.PutUint64(epochBuf[:], epoch)
	_, _ = h.Write(epochBuf[:])
	var salt [32]byte
	copy(salt[:], h.Sum(nil))

	ikm := make([]byte, 0, len(shared)+len(prevPSK))
	ikm = append(ikm, shared...)
	ikm = append(ikm, prevPSK[:]...)
	key, err := hkdf.Key(sha3.New256, ikm, salt[:], DerivationInfo, SharedKeySize)
	if err != nil {
		return out, fmt.Errorf("pqc: derive PSK: %w", err)
	}
	copy(out[:], key)
	return out, nil
}

func confirmationHash(psk [32]byte, epoch uint64) [32]byte {
	h := sha3.New256()
	_, _ = h.Write(psk[:])
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], epoch)
	_, _ = h.Write(buf[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func cloneMessage(m *Message) *Message {
	if m == nil {
		return nil
	}
	cp := *m
	cp.EncapsulationKey = append([]byte(nil), m.EncapsulationKey...)
	cp.Ciphertext = append([]byte(nil), m.Ciphertext...)
	cp.Confirmation = append([]byte(nil), m.Confirmation...)
	return &cp
}
