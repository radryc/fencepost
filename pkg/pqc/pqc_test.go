package pqc

import (
	"bytes"
	"testing"
)

func testKeys() ([32]byte, [32]byte) {
	var a, b [32]byte
	a[0] = 0x01
	b[0] = 0x02
	return a, b
}

func TestPQCExchangeAndRotation(t *testing.T) {
	keyA, keyB := testKeys()
	var zero [32]byte
	a, err := NewSession(keyA, keyB, zero, 0)
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewSession(keyB, keyA, zero, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !a.IsInitiator() || b.IsInitiator() {
		t.Fatalf("initiator roles = %v/%v, want true/false", a.IsInitiator(), b.IsInitiator())
	}
	if _, err := b.Begin(); err == nil {
		t.Fatal("responder should not begin a rotation")
	}

	propose, err := a.Begin()
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	if propose.Type != TypePropose || propose.Epoch != 1 || len(propose.EncapsulationKey) != 1184 {
		t.Fatalf("propose = type:%s epoch:%d eklen:%d", propose.Type, propose.Epoch, len(propose.EncapsulationKey))
	}
	ack, err := b.Handle(*propose)
	if err != nil {
		t.Fatalf("Handle propose: %v", err)
	}
	if ack.Type != TypeAck || ack.Epoch != 1 || len(ack.Ciphertext) != 1088 || len(ack.Confirmation) != 32 {
		t.Fatalf("ack = type:%s epoch:%d ctlen:%d conflen:%d", ack.Type, ack.Epoch, len(ack.Ciphertext), len(ack.Confirmation))
	}
	// Duplicate PROPOSE retransmits the same ACK.
	ack2, err := b.Handle(*propose)
	if err != nil || !bytes.Equal(ack2.Ciphertext, ack.Ciphertext) || !bytes.Equal(ack2.Confirmation, ack.Confirmation) {
		t.Fatalf("duplicate propose ack = %+v, err=%v", ack2, err)
	}

	commit, err := a.Handle(*ack)
	if err != nil {
		t.Fatalf("Handle ack: %v", err)
	}
	if commit.Type != TypeCommit || commit.Epoch != 1 || len(commit.Confirmation) != 32 {
		t.Fatalf("commit = %+v", commit)
	}
	if a.ActiveEpoch() != 1 || b.ActiveEpoch() != 0 {
		t.Fatalf("epochs after ack = a:%d b:%d, want 1/0", a.ActiveEpoch(), b.ActiveEpoch())
	}
	if _, err := b.Handle(*commit); err != nil {
		t.Fatalf("Handle commit: %v", err)
	}
	psk1 := a.ActivePSK()
	if psk1 == zero {
		t.Fatal("derived PSK is zero")
	}
	if b.ActivePSK() != psk1 || b.ActiveEpoch() != 1 {
		t.Fatalf("B active mismatch: psk equal=%v epoch=%d", b.ActivePSK() == psk1, b.ActiveEpoch())
	}
	// Duplicate ACK and COMMIT are idempotent.
	if again, err := a.Handle(*ack); err != nil || again == nil || again.Type != TypeCommit {
		t.Fatalf("duplicate ack = %+v, err=%v", again, err)
	}
	if _, err := b.Handle(*commit); err != nil {
		t.Fatalf("duplicate commit: %v", err)
	}
	if cm := a.CommitMessage(); cm == nil || cm.Epoch != 1 {
		t.Fatalf("CommitMessage = %+v", cm)
	}

	// Rotate using psk1 as prev_psk.
	propose2, err := a.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if propose2.Epoch != 2 {
		t.Fatalf("rotation epoch = %d, want 2", propose2.Epoch)
	}
	ack2, err = b.Handle(*propose2)
	if err != nil {
		t.Fatal(err)
	}
	commit2, err := a.Handle(*ack2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Handle(*commit2); err != nil {
		t.Fatal(err)
	}
	psk2 := a.ActivePSK()
	if psk2 == psk1 || psk2 == zero || b.ActivePSK() != psk2 || b.ActiveEpoch() != 2 {
		t.Fatalf("rotation failed: equal_prev=%v equal_peer=%v epoch=%d", psk2 == psk1, b.ActivePSK() == psk2, b.ActiveEpoch())
	}
}

func TestPQCRejectsInvalidMessagesAndTampering(t *testing.T) {
	keyA, keyB := testKeys()
	if _, err := NewSession(keyA, keyA, [32]byte{}, 0); err == nil {
		t.Fatal("expected error for identical NodeKeys")
	}
	var zero [32]byte
	a, _ := NewSession(keyA, keyB, zero, 0)
	b, _ := NewSession(keyB, keyA, zero, 0)

	if _, err := a.Handle(Message{Type: "unknown"}); err == nil {
		t.Fatal("expected unknown message type error")
	}
	propose, err := a.Begin()
	if err != nil {
		t.Fatal(err)
	}
	// Wrong encapsulation key length and wrong epoch.
	bad := *propose
	bad.EncapsulationKey = bad.EncapsulationKey[:10]
	if _, err := b.Handle(bad); err == nil {
		t.Fatal("expected short encapsulation key rejection")
	}
	bad = *propose
	bad.Epoch = 5
	if _, err := b.Handle(bad); err == nil {
		t.Fatal("expected out-of-order epoch rejection")
	}
	// Bad propose must not have advanced B.
	if b.ActiveEpoch() != 0 {
		t.Fatalf("B epoch changed on invalid propose: %d", b.ActiveEpoch())
	}

	ack, err := b.Handle(*propose)
	if err != nil {
		t.Fatal(err)
	}
	// Tampered ciphertext changes decapsulation output and fails confirmation.
	tampered := *ack
	tampered.Ciphertext = append([]byte(nil), ack.Ciphertext...)
	tampered.Ciphertext[0] ^= 0xff
	if _, err := a.Handle(tampered); err == nil {
		t.Fatal("expected tampered ciphertext rejection")
	}
	if a.ActivePSK() != zero || a.ActiveEpoch() != 0 {
		t.Fatalf("A committed tampered key: epoch=%d psk_zero=%v", a.ActiveEpoch(), a.ActivePSK() == zero)
	}
	// Bad confirmation also rejected without committing.
	badConf := *ack
	badConf.Confirmation = append([]byte(nil), ack.Confirmation...)
	badConf.Confirmation[0] ^= 0xff
	if _, err := a.Handle(badConf); err == nil {
		t.Fatal("expected bad confirmation rejection")
	}

	commit, err := a.Handle(*ack)
	if err != nil {
		t.Fatalf("valid ack after failed attempts: %v", err)
	}
	badCommit := *commit
	badCommit.Confirmation = append([]byte(nil), commit.Confirmation...)
	badCommit.Confirmation[0] ^= 0xff
	if _, err := b.Handle(badCommit); err == nil {
		t.Fatal("expected bad commit confirmation rejection")
	}
	if b.ActiveEpoch() != 0 || b.ActivePSK() != zero {
		t.Fatal("B committed tampered commit")
	}
	if _, err := b.Handle(*commit); err != nil {
		t.Fatalf("valid commit after tampered commit: %v", err)
	}
	if b.ActivePSK() != a.ActivePSK() {
		t.Fatal("PSK mismatch after valid commit")
	}
}

func TestPQCCommitterRoleErrors(t *testing.T) {
	keyA, keyB := testKeys()
	var zero [32]byte
	a, _ := NewSession(keyA, keyB, zero, 0)
	b, _ := NewSession(keyB, keyA, zero, 0)
	propose, _ := a.Begin()
	if _, err := a.Handle(*propose); err == nil {
		t.Fatal("initiator should reject propose")
	}
	ack, _ := b.Handle(*propose)
	if _, err := b.Handle(*ack); err == nil {
		t.Fatal("responder should reject ack")
	}
	commit, _ := a.Handle(*ack)
	if _, err := a.Handle(*commit); err == nil {
		t.Fatal("initiator should reject commit")
	}
}

func TestPQCResponderReencapsulatesOnNewEncapsulationKey(t *testing.T) {
	keyA, keyB := testKeys()
	var zero [32]byte
	a, _ := NewSession(keyA, keyB, zero, 0)
	b, _ := NewSession(keyB, keyA, zero, 0)

	propose1, err := a.Begin()
	if err != nil {
		t.Fatal(err)
	}
	ack1, err := b.Handle(*propose1)
	if err != nil {
		t.Fatal(err)
	}

	// Initiator resets and creates a second epoch-1 proposal with a new EK.
	a.Reset()
	propose2, err := a.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if propose2.Epoch != 1 || bytes.Equal(propose1.EncapsulationKey, propose2.EncapsulationKey) {
		t.Fatalf("expected fresh epoch-1 proposal with different EK")
	}
	ack2, err := b.Handle(*propose2)
	if err != nil {
		t.Fatalf("responder Handle second propose: %v", err)
	}
	if bytes.Equal(ack1.Ciphertext, ack2.Ciphertext) {
		t.Fatal("responder returned stale ACK ciphertext for a different EncapsulationKey")
	}
	commit2, err := a.Handle(*ack2)
	if err != nil {
		t.Fatalf("initiator Handle ack2: %v", err)
	}
	if _, err := b.Handle(*commit2); err != nil {
		t.Fatalf("responder Handle commit2: %v", err)
	}
	if a.ActiveEpoch() != 1 || b.ActiveEpoch() != 1 || a.ActivePSK() != b.ActivePSK() {
		t.Fatalf("did not converge: a=%d b=%d match=%v", a.ActiveEpoch(), b.ActiveEpoch(), a.ActivePSK() == b.ActivePSK())
	}
}

func TestPQCStaleProposeAfterCommitReplaysAck(t *testing.T) {
	keyA, keyB := testKeys()
	var zero [32]byte
	a, _ := NewSession(keyA, keyB, zero, 0)
	b, _ := NewSession(keyB, keyA, zero, 0)

	propose, err := a.Begin()
	if err != nil {
		t.Fatal(err)
	}
	ack, err := b.Handle(*propose)
	if err != nil {
		t.Fatal(err)
	}
	commit, err := a.Handle(*ack)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Handle(*commit); err != nil {
		t.Fatal(err)
	}

	// A delayed duplicate of the already-committed proposal must replay the
	// original ACK, not reset the responder to epoch 0.
	dupAck, err := b.Handle(*propose)
	if err != nil {
		t.Fatalf("duplicate propose after commit: %v", err)
	}
	if dupAck == nil || !bytes.Equal(dupAck.Ciphertext, ack.Ciphertext) {
		t.Fatal("duplicate propose did not replay the original ACK")
	}
	dupCommit, err := a.Handle(*dupAck)
	if err != nil {
		t.Fatalf("initiator duplicate ack: %v", err)
	}
	if dupCommit == nil || !bytes.Equal(dupCommit.Confirmation, commit.Confirmation) {
		t.Fatal("initiator did not retransmit the committed confirmation")
	}
	if _, err := b.Handle(*dupCommit); err != nil {
		t.Fatalf("duplicate commit: %v", err)
	}
	if a.ActiveEpoch() != 1 || b.ActiveEpoch() != 1 || a.ActivePSK() != b.ActivePSK() {
		t.Fatalf("convergence broke after duplicate propose: a=%d b=%d", a.ActiveEpoch(), b.ActiveEpoch())
	}

	// A genuinely restarted initiator produces a fresh epoch-1 EncapsulationKey
	// and must still reset the responder even though epoch 1 was committed.
	restarted, _ := NewSession(keyA, keyB, zero, 0)
	fresh, err := restarted.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(fresh.EncapsulationKey, propose.EncapsulationKey) {
		t.Fatal("expected a fresh encapsulation key after restart")
	}
	freshAck, err := b.Handle(*fresh)
	if err != nil {
		t.Fatalf("fresh epoch-1 propose after commit: %v", err)
	}
	freshCommit, err := restarted.Handle(*freshAck)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Handle(*freshCommit); err != nil {
		t.Fatal(err)
	}
	if restarted.ActiveEpoch() != 1 || b.ActiveEpoch() != 1 || restarted.ActivePSK() != b.ActivePSK() {
		t.Fatalf("did not converge after initiator restart: a=%d b=%d", restarted.ActiveEpoch(), b.ActiveEpoch())
	}
}
