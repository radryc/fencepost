package relay

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/radryc/fencepost/pkg/auth"
	"github.com/radryc/fencepost/pkg/keys"
)

const relaySignMethod = "RELAY"

// SignAuth builds a signed challenge response for the connected node.
func SignAuth(machineKey ed25519.PrivateKey, nodeID, machinePublic, challenge string, now time.Time) (AuthMessage, error) {
	if len(machineKey) != ed25519.PrivateKeySize {
		return AuthMessage{}, errors.New("relay: MachineKey private key is required")
	}
	requestNonce, err := auth.NewNonce()
	if err != nil {
		return AuthMessage{}, err
	}
	ts := now.UTC().Format(time.RFC3339Nano)
	sig := auth.Sign(machineKey, relaySignMethod, Path, relayChallengeQuery(challenge), ts, requestNonce, nil)
	return AuthMessage{
		NodeID:     nodeID,
		MachineKey: machinePublic,
		Timestamp:  ts,
		Nonce:      requestNonce,
		Signature:  sig,
	}, nil
}

// VerifyAuth checks the Ed25519 MachineKey challenge response. The caller must
// also verify the challenge was issued by this relay and is not expired.
func VerifyAuth(msg AuthMessage, challenge string, now time.Time) (string, error) {
	pub, err := auth.DecodePublicKey(msg.MachineKey)
	if err != nil {
		return "", err
	}
	derived := keys.DeriveNodeID(pub)
	if strings.TrimSpace(msg.NodeID) == "" || msg.NodeID != derived {
		return "", errors.New("relay: nodeId does not match MachineKey")
	}
	if len(msg.Nonce) < 16 || len(msg.Nonce) > 128 {
		return "", errors.New("relay: invalid request nonce")
	}
	if err := auth.CheckTimestamp(msg.Timestamp, now); err != nil {
		return "", err
	}
	if err := auth.Verify(msg.MachineKey, relaySignMethod, Path, relayChallengeQuery(challenge), msg.Timestamp, msg.Nonce, msg.Signature, nil); err != nil {
		return "", fmt.Errorf("relay: invalid auth signature: %w", err)
	}
	return auth.EncodePublicKey(pub), nil
}

func relayChallengeQuery(challenge string) string {
	return "challenge=" + challenge
}
