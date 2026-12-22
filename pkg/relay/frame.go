package relay

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
)

const (
	// Path is the HTTP/WebSocket path for relay sessions.
	Path = "/v1/relay/ws"
	// MaxCiphertextBytes bounds one opaque WireGuard ciphertext payload.
	MaxCiphertextBytes = 64 << 10
	// MaxFrameBytes includes the marker, length prefix, and 32-byte peer key.
	MaxFrameBytes = 1 + 4 + 32 + MaxCiphertextBytes

	markerJSON = 'J'
	markerData = 'F'
)

// ControlMessage is the JSON control-plane payload exchanged on the WebSocket
// before/alongside binary relay frames.
type ControlMessage struct {
	Type         string `json:"type"`
	Nonce        string `json:"nonce,omitempty"`
	NodeID       string `json:"nodeId,omitempty"`
	MachineKey   string `json:"machineKey,omitempty"`
	Timestamp    string `json:"timestamp,omitempty"`
	RequestNonce string `json:"requestNonce,omitempty"`
	Signature    string `json:"signature,omitempty"`
	Error        string `json:"error,omitempty"`
}

// AuthMessage is the client's signed challenge response.
type AuthMessage struct {
	NodeID     string `json:"nodeId"`
	MachineKey string `json:"machineKey"`
	Timestamp  string `json:"timestamp"`
	Nonce      string `json:"nonce"`
	Signature  string `json:"signature"`
}

// EncodeControl serializes a control message with the 'J' marker.
func EncodeControl(msg ControlMessage) ([]byte, error) {
	raw, err := json.Marshal(msg)
	if err != nil {
		return nil, err
	}
	return append([]byte{markerJSON}, raw...), nil
}

// DecodeControl decodes a control frame.
func DecodeControl(frame []byte) (ControlMessage, error) {
	var msg ControlMessage
	if len(frame) < 2 || frame[0] != markerJSON {
		return msg, errors.New("relay: frame is not a control message")
	}
	if err := json.Unmarshal(frame[1:], &msg); err != nil {
		return msg, fmt.Errorf("relay: decode control message: %w", err)
	}
	return msg, nil
}

// EncodeData encodes a length-prefixed binary relay frame carrying a 32-byte
// peer NodeKey and opaque ciphertext: 'F' | uint32 payloadLen | key | ciphertext.
func EncodeData(peerKey [32]byte, ciphertext []byte) ([]byte, error) {
	if len(ciphertext) == 0 || len(ciphertext) > MaxCiphertextBytes {
		return nil, fmt.Errorf("relay: ciphertext length %d out of range", len(ciphertext))
	}
	payloadLen := 32 + len(ciphertext)
	out := make([]byte, 1+4+payloadLen)
	out[0] = markerData
	binary.BigEndian.PutUint32(out[1:5], uint32(payloadLen))
	copy(out[5:37], peerKey[:])
	copy(out[37:], ciphertext)
	return out, nil
}

// DecodeData decodes a binary relay frame into its 32-byte peer NodeKey and
// ciphertext payload.
func DecodeData(frame []byte) ([32]byte, []byte, error) {
	var key [32]byte
	if len(frame) < 1+4+32 {
		return key, nil, errors.New("relay: truncated data frame")
	}
	if frame[0] != markerData {
		return key, nil, errors.New("relay: frame is not a data frame")
	}
	payloadLen := int(binary.BigEndian.Uint32(frame[1:5]))
	if payloadLen < 32 || payloadLen > 32+MaxCiphertextBytes {
		return key, nil, fmt.Errorf("relay: payload length %d out of range", payloadLen)
	}
	if len(frame) != 5+payloadLen {
		return key, nil, errors.New("relay: data frame length mismatch")
	}
	copy(key[:], frame[5:37])
	payload := append([]byte(nil), frame[37:]...)
	return key, payload, nil
}
