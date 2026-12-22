// Package keys manages a node's three local keypairs (MachineKey, NodeKey,
// DiscoKey) and the derived stable node ID.
package keys

import (
	"crypto/ecdh"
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
)

// Material is the persisted private-key material. No private key ever leaves
// the device.
type Material struct {
	MachinePrivate string `json:"machinePrivate"`
	NodePrivate    string `json:"nodePrivate"`
	DiscoPrivate   string `json:"discoPrivate"`
}

// Identity is a node's loaded key material plus derived public keys.
type Identity struct {
	Material
	MachinePublic string `json:"machinePublic"`
	NodePublic    string `json:"nodePublic"`
	DiscoPublic   string `json:"discoPublic"`
	NodeID        string `json:"nodeId"`
	machine       ed25519.PrivateKey
	node          *ecdh.PrivateKey
	disco         *ecdh.PrivateKey
}

// Generate creates a fresh identity.
func Generate() (*Identity, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate machine key: %w", err)
	}
	nodeKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate node key: %w", err)
	}
	discoKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate disco key: %w", err)
	}
	m := Material{
		MachinePrivate: base64.StdEncoding.EncodeToString(priv.Seed()),
		NodePrivate:    base64.StdEncoding.EncodeToString(nodeKey.Bytes()),
		DiscoPrivate:   base64.StdEncoding.EncodeToString(discoKey.Bytes()),
	}
	return FromMaterial(m)
}

// FromMaterial reconstructs an identity from persisted private keys.
func FromMaterial(m Material) (*Identity, error) {
	mSeed, err := base64.StdEncoding.DecodeString(m.MachinePrivate)
	if err != nil || len(mSeed) != ed25519.SeedSize {
		return nil, errors.New("invalid machine private key")
	}
	priv := ed25519.NewKeyFromSeed(mSeed)
	pub := priv.Public().(ed25519.PublicKey)

	nodeRaw, err := base64.StdEncoding.DecodeString(m.NodePrivate)
	if err != nil || len(nodeRaw) != 32 {
		return nil, errors.New("invalid node private key")
	}
	nodeKey, err := ecdh.X25519().NewPrivateKey(nodeRaw)
	if err != nil {
		return nil, fmt.Errorf("load node key: %w", err)
	}

	discoRaw, err := base64.StdEncoding.DecodeString(m.DiscoPrivate)
	if err != nil || len(discoRaw) != 32 {
		return nil, errors.New("invalid disco private key")
	}
	discoKey, err := ecdh.X25519().NewPrivateKey(discoRaw)
	if err != nil {
		return nil, fmt.Errorf("load disco key: %w", err)
	}

	machinePub := pub
	nodePub := nodeKey.PublicKey().Bytes()
	discoPub := discoKey.PublicKey().Bytes()
	return &Identity{
		Material:      m,
		MachinePublic: base64.StdEncoding.EncodeToString(machinePub),
		NodePublic:    base64.StdEncoding.EncodeToString(nodePub),
		DiscoPublic:   base64.StdEncoding.EncodeToString(discoPub),
		NodeID:        DeriveNodeID(machinePub),
		machine:       priv,
		node:          nodeKey,
		disco:         discoKey,
	}, nil
}

// DeriveNodeID returns a stable 16-hex-character node identifier derived from
// the machine public key.
func DeriveNodeID(machinePub []byte) string {
	sum := sha256.Sum256(append([]byte("fencepost-node-id-v1\n"), machinePub...))
	return hex.EncodeToString(sum[:8])
}

// MachineKey returns the Ed25519 private key used for request signing.
func (i *Identity) MachineKey() ed25519.PrivateKey { return i.machine }

// NodeKey returns the X25519 private key used for WireGuard.
func (i *Identity) NodeKey() *ecdh.PrivateKey { return i.node }

// DiscoKey returns the X25519 private key used for Disco probes.
func (i *Identity) DiscoKey() *ecdh.PrivateKey { return i.disco }

// Load reads key material from path. It returns an error satisfying
// os.IsNotExist when the file is missing.
func Load(path string) (*Identity, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var m Material
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("parse keys %s: %w", path, err)
	}
	return FromMaterial(m)
}

// Save writes the private key material atomically with 0600 permissions.
func Save(path string, id *Identity) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(id.Material, "", "  ")
	if err != nil {
		return err
	}
	return WriteFileAtomic(path, append(raw, '\n'), 0o600)
}

// LoadOrCreate loads an identity from path, generating and saving one when
// the file does not exist.
func LoadOrCreate(path string) (*Identity, error) {
	id, err := Load(path)
	if err == nil {
		return id, nil
	}
	if !os.IsNotExist(err) {
		return nil, err
	}
	id, err = Generate()
	if err != nil {
		return nil, err
	}
	if err := Save(path, id); err != nil {
		return nil, err
	}
	return id, nil
}

// WriteFileAtomic writes data to a temporary sibling file and renames it into
// place so readers never observe partial state.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}
