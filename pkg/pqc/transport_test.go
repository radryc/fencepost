package pqc

import (
	"bytes"
	"sync"
	"testing"
	"time"
)

func TestChunkReassembler(t *testing.T) {
	msg := Message{
		Type:             TypePropose,
		Epoch:            7,
		EncapsulationKey: bytes.Repeat([]byte{0x11}, 1184),
	}
	chunks, err := SplitMessage(msg, 256)
	if err != nil {
		t.Fatal(err)
	}
	if len(chunks) < 3 {
		t.Fatalf("expected multiple chunks, got %d", len(chunks))
	}
	r := NewReassembler(8, time.Minute)
	// Deliver out of order with a duplicate.
	var got *Message
	for _, idx := range []int{len(chunks) - 1, 1, 0, 1} {
		if idx >= len(chunks) {
			continue
		}
		m, err := r.Add("peer1", chunks[idx])
		if err != nil {
			t.Fatalf("Add chunk %d: %v", idx, err)
		}
		if m != nil {
			got = m
		}
	}
	for idx := 2; idx < len(chunks)-1; idx++ {
		m, err := r.Add("peer1", chunks[idx])
		if err != nil {
			t.Fatal(err)
		}
		if m != nil {
			got = m
		}
	}
	if got == nil || got.Type != TypePropose || got.Epoch != 7 || !bytes.Equal(got.EncapsulationKey, msg.EncapsulationKey) {
		t.Fatalf("reassembled = %+v", got)
	}
	// Conflicting total rejected.
	bad := chunks[0]
	bad.Total = len(chunks) + 1
	if _, err := r.Add("peer2", bad); err != nil {
		t.Fatal(err)
	}
	bad.Total = len(chunks)
	if _, err := r.Add("peer2", bad); err == nil {
		t.Fatal("expected total mismatch error")
	}
}

func TestTransportChunkedRotation(t *testing.T) {
	keyA, keyB := testKeys()
	var zero [32]byte
	type commit struct {
		peer  string
		psk   [32]byte
		epoch uint64
	}
	var mu sync.Mutex
	var commits []commit
	record := func(peer string) func(string, [32]byte, uint64) {
		return func(p string, psk [32]byte, epoch uint64) {
			mu.Lock()
			commits = append(commits, commit{peer: peer, psk: psk, epoch: epoch})
			mu.Unlock()
		}
	}
	var ta, tb *Transport
	ta = NewTransport(keyA, func(_ string, c Chunk) error { return tb.HandleChunk("a", c) }, record("a"))
	tb = NewTransport(keyB, func(_ string, c Chunk) error { return ta.HandleChunk("b", c) }, record("b"))
	ta.SetChunkSize(128)
	tb.SetChunkSize(128)
	if err := ta.RegisterPeer("b", keyB, zero, 0); err != nil {
		t.Fatal(err)
	}
	if err := tb.RegisterPeer("a", keyA, zero, 0); err != nil {
		t.Fatal(err)
	}
	if !ta.IsInitiator("b") || tb.IsInitiator("a") {
		t.Fatal("initiator roles wrong")
	}
	if err := ta.EnsureRotation("b"); err != nil {
		t.Fatalf("EnsureRotation: %v", err)
	}
	pskA, epochA, okA := ta.ActivePSK("b")
	pskB, epochB, okB := tb.ActivePSK("a")
	if !okA || !okB || epochA != 1 || epochB != 1 || pskA != pskB || pskA == zero {
		t.Fatalf("after rotation A=%x/%d B=%x/%d", pskA, epochA, pskB, epochB)
	}
	mu.Lock()
	if len(commits) < 2 {
		mu.Unlock()
		t.Fatalf("commit callbacks = %+v, want both sides", commits)
	}
	mu.Unlock()
	// Force a second rotation.
	if err := ta.Rotate("b"); err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	pskA2, epochA2, _ := ta.ActivePSK("b")
	pskB2, epochB2, _ := tb.ActivePSK("a")
	if epochA2 != 2 || epochB2 != 2 || pskA2 != pskB2 || pskA2 == pskA {
		t.Fatalf("after second rotation A=%x/%d B=%x/%d", pskA2, epochA2, pskB2, epochB2)
	}
	// Retransmission is idempotent and preserves the active key.
	if err := ta.EnsureRotation("b"); err != nil {
		t.Fatalf("retransmit: %v", err)
	}
	if psk, epoch, _ := tb.ActivePSK("a"); psk != pskB2 || epoch != 2 {
		t.Fatalf("retransmit changed peer state: epoch=%d", epoch)
	}
	// Unknown peer handling.
	if err := ta.EnsureRotation("missing"); err == nil {
		t.Fatal("expected unknown peer error")
	}
}

func TestTransportRecoversWhenResponderRestarts(t *testing.T) {
	keyA, keyB := testKeys()
	var zero [32]byte
	var ta, tb *Transport
	ta = NewTransport(keyA, func(_ string, c Chunk) error { return tb.HandleChunk("a", c) }, func(string, [32]byte, uint64) {})
	tb = NewTransport(keyB, func(_ string, c Chunk) error { return ta.HandleChunk("b", c) }, func(string, [32]byte, uint64) {})
	ta.SetChunkSize(128)
	tb.SetChunkSize(128)
	if err := ta.RegisterPeer("b", keyB, zero, 0); err != nil {
		t.Fatal(err)
	}
	if err := tb.RegisterPeer("a", keyA, zero, 0); err != nil {
		t.Fatal(err)
	}
	if err := ta.EnsureRotation("b"); err != nil {
		t.Fatal(err)
	}
	if err := ta.Rotate("b"); err != nil {
		t.Fatal(err)
	}
	if _, epoch, _ := ta.ActivePSK("b"); epoch != 2 {
		t.Fatalf("initiator epoch = %d, want 2", epoch)
	}

	// Simulate the responder daemon restarting: it loses all in-memory PQ
	// state and comes back at epoch 0, while the initiator still has epoch 2.
	tb = NewTransport(keyB, func(_ string, c Chunk) error { return ta.HandleChunk("b", c) }, func(string, [32]byte, uint64) {})
	tb.SetChunkSize(128)
	if err := tb.RegisterPeer("a", keyA, zero, 0); err != nil {
		t.Fatal(err)
	}
	// Retransmitting the stale epoch-2 commit must trigger a RESET round-trip
	// and converge both sides on a fresh epoch-1 PSK.
	if err := ta.EnsureRotation("b"); err != nil {
		t.Fatal(err)
	}
	pskA, epochA, okA := ta.ActivePSK("b")
	pskB, epochB, okB := tb.ActivePSK("a")
	if !okA || !okB || epochA != 1 || epochB != 1 || pskA != pskB || pskA == zero {
		t.Fatalf("after responder restart A=%x/%d B=%x/%d", pskA, epochA, pskB, epochB)
	}
}

func TestTransportRecoversWhenInitiatorRestarts(t *testing.T) {
	keyA, keyB := testKeys()
	var zero [32]byte
	var ta, tb *Transport
	ta = NewTransport(keyA, func(_ string, c Chunk) error { return tb.HandleChunk("a", c) }, func(string, [32]byte, uint64) {})
	tb = NewTransport(keyB, func(_ string, c Chunk) error { return ta.HandleChunk("b", c) }, func(string, [32]byte, uint64) {})
	ta.SetChunkSize(128)
	tb.SetChunkSize(128)
	if err := ta.RegisterPeer("b", keyB, zero, 0); err != nil {
		t.Fatal(err)
	}
	if err := tb.RegisterPeer("a", keyA, zero, 0); err != nil {
		t.Fatal(err)
	}
	if err := ta.EnsureRotation("b"); err != nil {
		t.Fatal(err)
	}
	if err := ta.Rotate("b"); err != nil {
		t.Fatal(err)
	}
	if _, epoch, _ := tb.ActivePSK("a"); epoch != 2 {
		t.Fatalf("responder epoch = %d, want 2", epoch)
	}

	// Simulate the initiator restarting at epoch 0 while the responder still
	// holds the epoch-2 PSK. Its fresh epoch-1 proposal must reset the peer.
	ta = NewTransport(keyA, func(_ string, c Chunk) error { return tb.HandleChunk("a", c) }, func(string, [32]byte, uint64) {})
	ta.SetChunkSize(128)
	if err := ta.RegisterPeer("b", keyB, zero, 0); err != nil {
		t.Fatal(err)
	}
	if err := ta.EnsureRotation("b"); err != nil {
		t.Fatal(err)
	}
	pskA, epochA, okA := ta.ActivePSK("b")
	pskB, epochB, okB := tb.ActivePSK("a")
	if !okA || !okB || epochA != 1 || epochB != 1 || pskA != pskB || pskA == zero {
		t.Fatalf("after initiator restart A=%x/%d B=%x/%d", pskA, epochA, pskB, epochB)
	}
}

func TestTransportDuplicateResetConverges(t *testing.T) {
	keyA, keyB := testKeys()
	var zero [32]byte
	// Buffer chunks instead of delivering synchronously so we can simulate
	// multi-endpoint fanout delivering two TypeReset replies.
	var toA, toB []Chunk
	ta := NewTransport(keyA, func(_ string, c Chunk) error {
		toB = append(toB, c)
		return nil
	}, func(string, [32]byte, uint64) {})
	tb := NewTransport(keyB, func(_ string, c Chunk) error {
		toA = append(toA, c)
		return nil
	}, func(string, [32]byte, uint64) {})
	ta.SetChunkSize(128)
	tb.SetChunkSize(128)
	if err := ta.RegisterPeer("b", keyB, zero, 0); err != nil {
		t.Fatal(err)
	}
	if err := tb.RegisterPeer("a", keyA, zero, 0); err != nil {
		t.Fatal(err)
	}
	drain := func() {
		for len(toA) > 0 || len(toB) > 0 {
			for len(toB) > 0 {
				c := toB[0]
				toB = toB[1:]
				if err := tb.HandleChunk("a", c); err != nil {
					t.Fatalf("tb.HandleChunk: %v", err)
				}
			}
			for len(toA) > 0 {
				c := toA[0]
				toA = toA[1:]
				if err := ta.HandleChunk("b", c); err != nil {
					t.Fatalf("ta.HandleChunk: %v", err)
				}
			}
		}
	}

	// Bring both sides to epoch 2.
	if err := ta.EnsureRotation("b"); err != nil {
		t.Fatal(err)
	}
	drain()
	if err := ta.Rotate("b"); err != nil {
		t.Fatal(err)
	}
	drain()

	// Responder restarts and loses state.
	tb = NewTransport(keyB, func(_ string, c Chunk) error {
		toA = append(toA, c)
		return nil
	}, func(string, [32]byte, uint64) {})
	tb.SetChunkSize(128)
	if err := tb.RegisterPeer("a", keyA, zero, 0); err != nil {
		t.Fatal(err)
	}

	// Deliver two TypeReset messages back-to-back before B's ACK returns.
	resetChunks, err := SplitMessage(Message{Type: TypeReset}, 128)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range resetChunks {
		if err := ta.HandleChunk("b", c); err != nil {
			t.Fatalf("first RESET: %v", err)
		}
	}
	firstPropose := append([]Chunk(nil), toB...)
	toB = nil
	for _, c := range resetChunks {
		if err := ta.HandleChunk("b", c); err != nil {
			t.Fatalf("second RESET: %v", err)
		}
	}
	// Deliver the first proposal to B, then drain all replies (including the
	// second proposal's retransmission) to completion.
	for _, c := range firstPropose {
		if err := tb.HandleChunk("a", c); err != nil {
			t.Fatalf("deliver first propose: %v", err)
		}
	}
	drain()

	pskA, epochA, okA := ta.ActivePSK("b")
	pskB, epochB, okB := tb.ActivePSK("a")
	if !okA || !okB || epochA != 1 || epochB != 1 || pskA != pskB || pskA == zero {
		t.Fatalf("after duplicate RESET A=%x/%d B=%x/%d", pskA, epochA, pskB, epochB)
	}
}
