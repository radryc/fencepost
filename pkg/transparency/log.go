// Package transparency implements Fencepost's optional append-only signed key
// transparency log. Every node key registration and revocation is recorded as
// a hash-chained, Ed25519-signed entry so operators and clients can verify
// node-key history out-of-band (similar in spirit to network-lock key pinning).
package transparency

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/radryc/fencepost/pkg/keys"
)

// GenesisHash is the PrevHash value of the first log entry.
const GenesisHash = "genesis"

// Action values recorded in the log.
const (
	ActionRegister = "register"
	ActionUpdate   = "update"
	ActionRevoke   = "revoke"
)

// Entry is one signed, hash-chained node-key event.
type Entry struct {
	Index      uint64    `json:"index"`
	Time       time.Time `json:"time"`
	Action     string    `json:"action"`
	TenantID   string    `json:"tenantId"`
	NetworkID  string    `json:"networkId,omitempty"`
	NodeID     string    `json:"nodeId"`
	MachineKey string    `json:"machineKey,omitempty"`
	NodeKey    string    `json:"nodeKey,omitempty"`
	PrevHash   string    `json:"prevHash"`
	Hash       string    `json:"hash"`
	Signature  string    `json:"signature"`
}

// KeyResponse is returned by GET /v1/transparency/key.
type KeyResponse struct {
	PublicKey string `json:"publicKey"`
	KeyID     string `json:"keyId"`
	Algorithm string `json:"algorithm"`
}

// LogResponse is returned by GET /v1/transparency/log.
type LogResponse struct {
	PublicKey string  `json:"publicKey"`
	KeyID     string  `json:"keyId"`
	Head      string  `json:"head"`
	Entries   []Entry `json:"entries"`
}

// Log is a file-backed append-only signed transparency log.
type Log struct {
	mu      sync.Mutex
	key     ed25519.PrivateKey
	pub     ed25519.PublicKey
	path    string
	entries []Entry
	now     func() time.Time
}

// NewLog opens or creates a log signing key at keyPath and loads/creates the
// JSONL log at logPath.
func NewLog(keyPath, logPath string) (*Log, error) {
	keyPath = strings.TrimSpace(keyPath)
	if keyPath == "" {
		return nil, errors.New("transparency: key path is required")
	}
	if strings.TrimSpace(logPath) == "" {
		logPath = keyPath + ".log"
	}
	priv, err := loadOrCreateKey(keyPath)
	if err != nil {
		return nil, err
	}
	l := &Log{
		key:  priv,
		pub:  priv.Public().(ed25519.PublicKey),
		path: logPath,
		now:  func() time.Time { return time.Now().UTC() },
	}
	if raw, err := os.ReadFile(logPath); err == nil {
		for i, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			var e Entry
			if err := json.Unmarshal([]byte(line), &e); err != nil {
				return nil, fmt.Errorf("transparency: parse entry %d: %w", i, err)
			}
			l.entries = append(l.entries, e)
		}
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("transparency: read log %s: %w", logPath, err)
	}
	return l, nil
}

func loadOrCreateKey(path string) (ed25519.PrivateKey, error) {
	if raw, err := os.ReadFile(path); err == nil {
		key, err := DecodePrivateKey(string(raw))
		if err != nil {
			return nil, fmt.Errorf("transparency: parse key %s: %w", path, err)
		}
		return key, nil
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("transparency: read key %s: %w", path, err)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	encoded := base64.StdEncoding.EncodeToString(priv) + "\n"
	if err := keys.WriteFileAtomic(path, []byte(encoded), 0o600); err != nil {
		return nil, fmt.Errorf("transparency: write key %s: %w", path, err)
	}
	return priv, nil
}

// DecodePrivateKey parses a base64/hex Ed25519 private key (32-byte seed or
// 64-byte private key).
func DecodePrivateKey(s string) (ed25519.PrivateKey, error) {
	raw, err := decodeKeyBytes(strings.TrimSpace(s))
	if err != nil {
		return nil, err
	}
	switch len(raw) {
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(raw), nil
	case ed25519.PrivateKeySize:
		return ed25519.PrivateKey(raw), nil
	default:
		return nil, fmt.Errorf("expected 32 or 64 key bytes, got %d", len(raw))
	}
}

// DecodePublicKey parses a base64/hex Ed25519 public key.
func DecodePublicKey(s string) (ed25519.PublicKey, error) {
	raw, err := decodeKeyBytes(strings.TrimSpace(s))
	if err != nil {
		return nil, err
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("expected 32 public key bytes, got %d", len(raw))
	}
	return ed25519.PublicKey(raw), nil
}

func decodeKeyBytes(s string) ([]byte, error) {
	s = strings.TrimPrefix(s, "0x")
	if s == "" {
		return nil, errors.New("empty key")
	}
	if raw, err := hex.DecodeString(s); err == nil && (len(raw) == ed25519.PublicKeySize || len(raw) == ed25519.SeedSize || len(raw) == ed25519.PrivateKeySize) {
		return raw, nil
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if raw, err := enc.DecodeString(s); err == nil {
			return raw, nil
		}
	}
	return nil, errors.New("key is not valid base64 or hex")
}

// PublicKey returns the base64-encoded log public key.
func (l *Log) PublicKey() string { return base64.StdEncoding.EncodeToString(l.pub) }

// KeyID returns a short fingerprint of the log public key.
func (l *Log) KeyID() string {
	sum := sha256.Sum256(l.pub)
	return hex.EncodeToString(sum[:8])
}

// KeyInfo returns the public key metadata response.
func (l *Log) KeyInfo() KeyResponse {
	return KeyResponse{PublicKey: l.PublicKey(), KeyID: l.KeyID(), Algorithm: "Ed25519"}
}

// Head returns the latest entry hash or GenesisHash when empty.
func (l *Log) Head() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.entries) == 0 {
		return GenesisHash
	}
	return l.entries[len(l.entries)-1].Hash
}

// Append signs and persists a new entry, filling Index, Time, PrevHash, Hash,
// and Signature from the entry fields supplied by the caller.
func (l *Log) Append(e Entry) (Entry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if strings.TrimSpace(e.Action) == "" || strings.TrimSpace(e.NodeID) == "" || strings.TrimSpace(e.TenantID) == "" {
		return Entry{}, errors.New("transparency: action, tenantId, and nodeId are required")
	}
	e.Index = uint64(len(l.entries))
	e.Time = l.now().UTC()
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	if len(l.entries) == 0 {
		e.PrevHash = GenesisHash
	} else {
		e.PrevHash = l.entries[len(l.entries)-1].Hash
	}
	e.Hash = computeHash(e)
	e.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(l.key, []byte(e.Hash)))
	l.entries = append(l.entries, e)
	if err := l.saveLocked(); err != nil {
		l.entries = l.entries[:len(l.entries)-1]
		return Entry{}, err
	}
	return e, nil
}

func (l *Log) saveLocked() error {
	var b strings.Builder
	for _, e := range l.entries {
		raw, err := json.Marshal(e)
		if err != nil {
			return err
		}
		b.Write(raw)
		b.WriteByte('\n')
	}
	return keys.WriteFileAtomic(l.path, []byte(b.String()), 0o600)
}

// Entries returns a copy of entries with Index >= since.
func (l *Log) Entries(since uint64) []Entry {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]Entry, 0, len(l.entries))
	for _, e := range l.entries {
		if e.Index >= since {
			out = append(out, e)
		}
	}
	return out
}

// Response returns the public key and entries since index since.
func (l *Log) Response(since uint64) LogResponse {
	return LogResponse{
		PublicKey: l.PublicKey(),
		KeyID:     l.KeyID(),
		Head:      l.Head(),
		Entries:   l.Entries(since),
	}
}

func computeHash(e Entry) string {
	payload := struct {
		Index      uint64    `json:"index"`
		Time       time.Time `json:"time"`
		Action     string    `json:"action"`
		TenantID   string    `json:"tenantId"`
		NetworkID  string    `json:"networkId,omitempty"`
		NodeID     string    `json:"nodeId"`
		MachineKey string    `json:"machineKey,omitempty"`
		NodeKey    string    `json:"nodeKey,omitempty"`
		PrevHash   string    `json:"prevHash"`
	}{
		Index: e.Index, Time: e.Time, Action: e.Action, TenantID: e.TenantID,
		NetworkID: e.NetworkID, NodeID: e.NodeID, MachineKey: e.MachineKey,
		NodeKey: e.NodeKey, PrevHash: e.PrevHash,
	}
	raw, _ := json.Marshal(payload)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// Verify checks that entries form a valid hash chain with valid Ed25519
// signatures under publicKey. If entries start at index 0, PrevHash must be
// GenesisHash. If entries start later, only intra-range chain continuity is
// checked; callers pinning a key should fetch from since=0 for full history.
func Verify(entries []Entry, publicKey ed25519.PublicKey) error {
	if len(publicKey) != ed25519.PublicKeySize {
		return errors.New("transparency: invalid public key length")
	}
	for i := range entries {
		e := entries[i]
		if i > 0 {
			if e.Index != entries[i-1].Index+1 {
				return fmt.Errorf("transparency: entry index gap at %d (after %d)", e.Index, entries[i-1].Index)
			}
			if e.PrevHash != entries[i-1].Hash {
				return fmt.Errorf("transparency: entry %d prevHash does not match previous hash", e.Index)
			}
		} else if e.Index == 0 && e.PrevHash != GenesisHash {
			return fmt.Errorf("transparency: entry 0 prevHash = %q, want %q", e.PrevHash, GenesisHash)
		}
		want := computeHash(e)
		if e.Hash != want {
			return fmt.Errorf("transparency: entry %d hash mismatch", e.Index)
		}
		sig, err := base64.StdEncoding.DecodeString(e.Signature)
		if err != nil {
			return fmt.Errorf("transparency: entry %d invalid signature encoding: %w", e.Index, err)
		}
		if !ed25519.Verify(publicKey, []byte(e.Hash), sig) {
			return fmt.Errorf("transparency: entry %d signature verification failed", e.Index)
		}
	}
	return nil
}

// EnsureDir creates the parent directory for a transparency files path.
func EnsureDir(path string) error {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		return os.MkdirAll(dir, 0o700)
	}
	return nil
}
