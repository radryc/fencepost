package kernelwg

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"sync"
	"testing"
)

type fakeRunner struct {
	mu   sync.Mutex
	cmds []string
	fail map[string]error
}

func (f *fakeRunner) Run(_ context.Context, name string, args []string, stdin []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	line := name + " " + strings.Join(args, " ")
	f.cmds = append(f.cmds, line)
	for substr, err := range f.fail {
		if strings.Contains(line, substr) {
			return err
		}
	}
	return nil
}

func (f *fakeRunner) Lines() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.cmds...)
}

func TestManagerLifecycleAndPeerReconciliation(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	runner := &fakeRunner{fail: map[string]error{}}
	mgr, err := NewManager("fp0", priv, 41820, 1280, runner)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := mgr.Start(ctx); err != nil {
		t.Fatal(err)
	}
	var psk [32]byte
	psk[0] = 0x42
	peers := []PeerConfig{
		{NodeID: "a", PublicKey: "pub-a", Endpoint: "192.0.2.1:41820", AllowedIPs: []string{"100.120.0.2/32"}, PSK: psk, HasPSK: true},
		{NodeID: "b", PublicKey: "pub-b", AllowedIPs: []string{"100.120.0.3/32", "10.50.0.0/24"}},
	}
	if err := mgr.SyncPeers(ctx, peers); err != nil {
		t.Fatal(err)
	}
	lines := runner.Lines()
	joined := strings.Join(lines, "\n")
	for _, want := range []string{
		"ip link add dev fp0 type wireguard",
		"wg set fp0 listen-port 41820 private-key",
		"wg set fp0 peer pub-a allowed-ips 100.120.0.2/32 endpoint 192.0.2.1:41820 preshared-key",
		"wg set fp0 peer pub-b allowed-ips 100.120.0.3/32,10.50.0.0/24",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("commands missing %q:\n%s", want, joined)
		}
	}
	if err := mgr.SetEndpoint(ctx, "pub-a", "192.0.2.2:41820"); err != nil {
		t.Fatal(err)
	}
	if err := mgr.SetPSK(ctx, "pub-b", psk); err != nil {
		t.Fatal(err)
	}
	// Remove peer b and update a.
	if err := mgr.SyncPeers(ctx, peers[:1]); err != nil {
		t.Fatal(err)
	}
	joined = strings.Join(runner.Lines(), "\n")
	if !strings.Contains(joined, "wg set fp0 peer pub-b remove") {
		t.Fatalf("expected peer removal:\n%s", joined)
	}
	if err := mgr.Close(); err != nil {
		t.Fatal(err)
	}
	lines = runner.Lines()
	last := lines[len(lines)-1]
	if last != "ip link del dev fp0" {
		t.Fatalf("last command = %q, want link delete", last)
	}
	// Idempotent close.
	if err := mgr.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestManagerStartErrorCleanup(t *testing.T) {
	priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	boom := errors.New("permission denied")
	runner := &fakeRunner{fail: map[string]error{"link add": boom}}
	mgr, _ := NewManager("fp0", priv, 0, 0, runner)
	if err := mgr.Start(context.Background()); err == nil || !errors.Is(err, boom) {
		t.Fatalf("start error = %v, want wrapped permission denied", err)
	}
	if _, err := NewManager("", priv, 0, 0, runner); err == nil {
		t.Fatal("empty interface should fail validation")
	}
	if _, err := NewManager("fp0", nil, 0, 0, runner); err == nil {
		t.Fatal("nil key should fail validation")
	}
	if pub := PublicKeyBase64(priv); pub == "" {
		t.Fatal("empty public key")
	}
	if decoded, err := base64.StdEncoding.DecodeString(PublicKeyBase64(priv)); err != nil || len(decoded) != 32 {
		t.Fatalf("public key encoding invalid: %q %v", PublicKeyBase64(priv), err)
	}
}

func TestHexToBase64(t *testing.T) {
	got, err := HexToBase64("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	if err != nil || got == "" {
		t.Fatalf("HexToBase64 = %q, %v", got, err)
	}
	if _, err := HexToBase64("not-hex"); err == nil {
		t.Fatal("invalid hex should fail")
	}
}
