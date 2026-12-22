package transparency

import (
	"crypto/ed25519"
	"encoding/base64"
	"path/filepath"
	"testing"
	"time"
)

func TestLogAppendReloadAndVerify(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "transparency.key")
	logPath := filepath.Join(dir, "transparency.jsonl")
	l, err := NewLog(keyPath, logPath)
	if err != nil {
		t.Fatal(err)
	}
	first, err := l.Append(Entry{
		Action: ActionRegister, TenantID: "acme", NetworkID: "default", NodeID: "node-1",
		MachineKey: "machine-1", NodeKey: "node-key-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if first.Index != 0 || first.PrevHash != GenesisHash || first.Hash == "" || first.Signature == "" {
		t.Fatalf("first entry = %+v", first)
	}
	second, err := l.Append(Entry{
		Action: ActionRevoke, TenantID: "acme", NetworkID: "default", NodeID: "node-1",
		MachineKey: "machine-1", NodeKey: "node-key-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if second.Index != 1 || second.PrevHash != first.Hash {
		t.Fatalf("second entry = %+v", second)
	}
	pub, err := DecodePublicKey(l.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(l.Entries(0), pub); err != nil {
		t.Fatalf("verify live log: %v", err)
	}
	// Reopen from disk and verify persistence + signatures.
	l2, err := NewLog(keyPath, logPath)
	if err != nil {
		t.Fatal(err)
	}
	if l2.PublicKey() != l.PublicKey() || l2.Head() != second.Hash {
		t.Fatalf("reopened key/head mismatch")
	}
	entries := l2.Entries(0)
	if len(entries) != 2 || entries[1].Action != ActionRevoke {
		t.Fatalf("reloaded entries = %+v", entries)
	}
	if err := Verify(entries, pub); err != nil {
		t.Fatalf("verify reloaded log: %v", err)
	}
	if got := l2.Response(1).Entries; len(got) != 1 || got[0].Index != 1 {
		t.Fatalf("response since 1 = %+v", got)
	}

	// Tamper detection: hash, signature, and chain break.
	tampered := append([]Entry(nil), entries...)
	tampered[0].NodeKey = "evil-key"
	if err := Verify(tampered, pub); err == nil {
		t.Fatal("tampered hash should fail verification")
	}
	tampered = append([]Entry(nil), entries...)
	tampered[1].Signature = base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	if err := Verify(tampered, pub); err == nil {
		t.Fatal("invalid signature should fail verification")
	}
	tampered = append([]Entry(nil), entries...)
	tampered[1].PrevHash = "broken"
	if err := Verify(tampered, pub); err == nil {
		t.Fatal("broken chain should fail verification")
	}
	_, wrongPriv, _ := ed25519.GenerateKey(nil)
	if err := Verify(entries, wrongPriv.Public().(ed25519.PublicKey)); err == nil {
		t.Fatal("wrong public key should fail verification")
	}
	_ = time.Now()
}
