// Package auth implements the canonical Ed25519 request signature used for
// all node-authenticated control-plane calls.
package auth

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const (
	// CanonicalDomain is prepended to every signed payload to domain-separate
	// control-plane requests from any other Ed25519 use of MachineKey.
	CanonicalDomain = "fencepost-req-v1"

	HeaderNodeID    = "X-FP-Node-ID"
	HeaderTimestamp = "X-FP-Timestamp"
	HeaderNonce     = "X-FP-Nonce"
	HeaderSignature = "X-FP-Signature"

	// ClockSkew is the maximum accepted difference between client and server
	// timestamps.
	ClockSkew = 5 * time.Minute
)

// Canonical builds the string that is signed:
//
//	fencepost-req-v1\nMETHOD\nPATH\nQUERY\nTIMESTAMP\nNONCE\nhex(sha256(body))
func Canonical(method, path, query, timestamp, nonce string, body []byte) string {
	sum := sha256.Sum256(body)
	return strings.Join([]string{
		CanonicalDomain,
		strings.ToUpper(method),
		path,
		query,
		timestamp,
		nonce,
		hex.EncodeToString(sum[:]),
	}, "\n")
}

// Sign returns the standard-base64 Ed25519 signature over the canonical form.
func Sign(priv ed25519.PrivateKey, method, path, query, timestamp, nonce string, body []byte) string {
	msg := Canonical(method, path, query, timestamp, nonce, body)
	return base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(msg)))
}

// Verify checks a base64 signature against a base64 Ed25519 public key.
func Verify(pubBase64, method, path, query, timestamp, nonce, signature string, body []byte) error {
	pub, err := DecodePublicKey(pubBase64)
	if err != nil {
		return err
	}
	sig, err := base64.StdEncoding.DecodeString(signature)
	if err != nil {
		return fmt.Errorf("decode signature: %w", err)
	}
	if len(sig) != ed25519.SignatureSize {
		return errors.New("invalid signature length")
	}
	msg := Canonical(method, path, query, timestamp, nonce, body)
	if !ed25519.Verify(pub, []byte(msg), sig) {
		return errors.New("signature verification failed")
	}
	return nil
}

// DecodePublicKey decodes a standard-base64 32-byte Ed25519 public key.
func DecodePublicKey(s string) (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("decode public key: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid public key length %d", len(raw))
	}
	return ed25519.PublicKey(raw), nil
}

// EncodePublicKey encodes an Ed25519 public key as standard base64.
func EncodePublicKey(pub ed25519.PublicKey) string {
	return base64.StdEncoding.EncodeToString(pub)
}

// ParseTimestamp accepts RFC3339/RFC3339Nano or Unix seconds/milliseconds.
func ParseTimestamp(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, errors.New("empty timestamp")
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		if n > 1e12 {
			return time.UnixMilli(n).UTC(), nil
		}
		return time.Unix(n, 0).UTC(), nil
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("parse timestamp: %w", err)
	}
	return t.UTC(), nil
}

// CheckTimestamp verifies that ts is within ClockSkew of now.
func CheckTimestamp(ts string, now time.Time) error {
	t, err := ParseTimestamp(ts)
	if err != nil {
		return err
	}
	if d := now.Sub(t); d > ClockSkew || d < -ClockSkew {
		return fmt.Errorf("timestamp outside allowed ±%s skew", ClockSkew)
	}
	return nil
}

// NewNonce returns a 128-bit random nonce encoded as lowercase hex.
func NewNonce() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}
