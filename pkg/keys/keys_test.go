package keys

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestGenerateSaveLoadRoundTrip(t *testing.T) {
	id, err := Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if len(id.NodeID) != 16 {
		t.Fatalf("NodeID length = %d, want 16 (%q)", len(id.NodeID), id.NodeID)
	}
	if id.MachinePublic == "" || id.NodePublic == "" || id.DiscoPublic == "" {
		t.Fatalf("missing public keys: %+v", id)
	}
	if got := DeriveNodeID(id.MachineKey().Public().(ed25519.PublicKey)); got != id.NodeID {
		t.Fatalf("NodeID = %q, want %q", id.NodeID, got)
	}

	path := filepath.Join(t.TempDir(), "nested", "keys.json")
	if err := Save(path, id); err != nil {
		t.Fatalf("Save: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("keys file permissions = %o, want 600", perm)
		}
	}

	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.NodeID != id.NodeID || loaded.MachinePublic != id.MachinePublic ||
		loaded.NodePublic != id.NodePublic || loaded.DiscoPublic != id.DiscoPublic {
		t.Fatalf("loaded identity mismatch:\n got %+v\nwant %+v", loaded, id)
	}
	if string(loaded.Material.MachinePrivate) != string(id.Material.MachinePrivate) {
		t.Fatal("private material not preserved")
	}

	// LoadOrCreate must reuse an existing file.
	again, err := LoadOrCreate(path)
	if err != nil {
		t.Fatalf("LoadOrCreate existing: %v", err)
	}
	if again.NodeID != id.NodeID {
		t.Fatalf("LoadOrCreate changed identity: %q -> %q", id.NodeID, again.NodeID)
	}
}

func TestDeriveNodeIDIsStable(t *testing.T) {
	pub := make([]byte, ed25519.PublicKeySize)
	for i := range pub {
		pub[i] = byte(i + 1)
	}
	wantSum := sha256.Sum256(append([]byte("fencepost-node-id-v1\n"), pub...))
	want := hex.EncodeToString(wantSum[:8])
	if got := DeriveNodeID(pub); got != want {
		t.Fatalf("DeriveNodeID = %q, want %q", got, want)
	}
}

func TestLoadOrCreateGeneratesOnlyOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keys.json")
	first, err := LoadOrCreate(path)
	if err != nil {
		t.Fatalf("LoadOrCreate first: %v", err)
	}
	second, err := LoadOrCreate(path)
	if err != nil {
		t.Fatalf("LoadOrCreate second: %v", err)
	}
	if first.NodeID != second.NodeID {
		t.Fatalf("second call generated a new identity: %q vs %q", first.NodeID, second.NodeID)
	}
}

func TestLoadRejectsCorruptMaterial(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte(`{"machinePrivate":"not-base64","nodePrivate":"","discoPrivate":""}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(bad); err == nil {
		t.Fatal("expected corrupt key file to fail")
	}
}
