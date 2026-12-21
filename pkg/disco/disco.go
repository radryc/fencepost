// Package disco implements Fencepost's authenticated UDP NAT-traversal probe
// protocol (Disco). Each datagram is a NaCl box encrypted to the peer's
// long-term DiscoKey, containing a JSON Ping or Pong message.
package disco

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/nacl/box"
)

const (
	// ProtocolVersion is the framing version byte of Disco UDP packets.
	ProtocolVersion = 1
	// TypePing is the probe request message type.
	TypePing = "ping"
	// TypePong is the probe response message type.
	TypePong = "pong"
	// TypePayload carries opaque authenticated application payloads (for
	// example chunked post-quantum key-rotation messages).
	TypePayload = "payload"

	headerSize    = 1 + 32 + 24
	maxPacketSize = 4096
	maxFieldLen   = 64
)

// Message is the authenticated payload carried inside a Disco packet.
type Message struct {
	Type       string `json:"type"`
	NodeID     string `json:"nodeId"`
	TxID       string `json:"txId"`
	InReplyTo  string `json:"inReplyTo,omitempty"`
	SentUnixMs int64  `json:"sentUnixMs,omitempty"`

	// Optional chunked application payload fields used with TypePayload.
	PayloadKind  string `json:"payloadKind,omitempty"`
	PayloadEpoch uint64 `json:"payloadEpoch,omitempty"`
	PayloadSeq   int    `json:"payloadSeq,omitempty"`
	PayloadTotal int    `json:"payloadTotal,omitempty"`
	PayloadData  []byte `json:"payloadData,omitempty"`
}

// Endpoint holds a node's DiscoKey pair and signs/verifies Disco probes.
type Endpoint struct {
	NodeID string
	priv   [32]byte
	pub    [32]byte
}

// NewEndpoint builds a Disco endpoint from a node's X25519 DiscoKey.
func NewEndpoint(nodeID string, privateKey *ecdh.PrivateKey) (*Endpoint, error) {
	if privateKey == nil {
		return nil, errors.New("disco private key is nil")
	}
	pubBytes := privateKey.PublicKey().Bytes()
	privBytes := privateKey.Bytes()
	if len(pubBytes) != 32 || len(privBytes) != 32 {
		return nil, errors.New("disco key must be a 32-byte Curve25519 keypair")
	}
	var priv, pub [32]byte
	copy(priv[:], privBytes)
	copy(pub[:], pubBytes)
	return &Endpoint{NodeID: nodeID, priv: priv, pub: pub}, nil
}

// NewEndpointFromKeys builds an endpoint from raw 32-byte private/public keys.
func NewEndpointFromKeys(nodeID string, priv, pub [32]byte) *Endpoint {
	return &Endpoint{NodeID: nodeID, priv: priv, pub: pub}
}

// PublicKey returns the raw 32-byte Disco public key.
func (e *Endpoint) PublicKey() [32]byte { return e.pub }

// ValidateMessage checks the structural invariants of a Disco message.
func ValidateMessage(m Message) error {
	if m.Type != TypePing && m.Type != TypePong && m.Type != TypePayload {
		return fmt.Errorf("disco: invalid message type %q", m.Type)
	}
	if m.NodeID == "" || len(m.NodeID) > maxFieldLen {
		return errors.New("disco: nodeId must be 1-64 characters")
	}
	if m.TxID == "" || len(m.TxID) > maxFieldLen {
		return errors.New("disco: txId must be 1-64 characters")
	}
	if len(m.InReplyTo) > maxFieldLen {
		return errors.New("disco: inReplyTo must be at most 64 characters")
	}
	if m.Type == TypePayload {
		if m.PayloadKind == "" || len(m.PayloadKind) > 32 {
			return errors.New("disco: payloadKind is required for payload messages")
		}
		if m.PayloadTotal < 1 || m.PayloadTotal > 64 || m.PayloadSeq < 0 || m.PayloadSeq >= m.PayloadTotal {
			return errors.New("disco: invalid payload chunk sequence")
		}
		if len(m.PayloadData) == 0 || len(m.PayloadData) > 1100 {
			return errors.New("disco: invalid payload chunk size")
		}
	}
	return nil
}

// Seal encrypts and authenticates msg to peerPublic. Packet layout is:
// [version(1) | senderDiscoKey(32) | nonce(24) | box(json(message))].
func (e *Endpoint) Seal(peerPublic [32]byte, msg Message) ([]byte, error) {
	if e.NodeID == "" {
		return nil, errors.New("disco: endpoint nodeId is empty")
	}
	if msg.NodeID == "" {
		msg.NodeID = e.NodeID
	}
	if msg.NodeID != e.NodeID {
		return nil, errors.New("disco: message nodeId does not match endpoint")
	}
	if err := ValidateMessage(msg); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(msg)
	if err != nil {
		return nil, err
	}
	var nonce [24]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	packet := make([]byte, headerSize)
	packet[0] = ProtocolVersion
	copy(packet[1:33], e.pub[:])
	copy(packet[33:57], nonce[:])
	return box.Seal(packet, raw, &nonce, &peerPublic, &e.priv), nil
}

// Open authenticates and decrypts a Disco packet, returning its payload and
// the sender's raw Disco public key.
func (e *Endpoint) Open(packet []byte) (Message, [32]byte, error) {
	var senderPub [32]byte
	if len(packet) > maxPacketSize {
		return Message{}, senderPub, errors.New("disco: packet too large")
	}
	if len(packet) < headerSize+box.Overhead+2 {
		return Message{}, senderPub, errors.New("disco: packet too short")
	}
	if packet[0] != ProtocolVersion {
		return Message{}, senderPub, fmt.Errorf("disco: unsupported protocol version %d", packet[0])
	}
	copy(senderPub[:], packet[1:33])
	var nonce [24]byte
	copy(nonce[:], packet[33:57])
	raw, ok := box.Open(nil, packet[headerSize:], &nonce, &senderPub, &e.priv)
	if !ok {
		return Message{}, senderPub, errors.New("disco: authentication failed")
	}
	var msg Message
	if err := json.Unmarshal(raw, &msg); err != nil {
		return Message{}, senderPub, fmt.Errorf("disco: decode message: %w", err)
	}
	if err := ValidateMessage(msg); err != nil {
		return Message{}, senderPub, err
	}
	return msg, senderPub, nil
}

// Handler receives an authenticated packet and may return a reply message.
// A nil return sends nothing.
type Handler func(msg Message, from netip.AddrPort, senderPublic [32]byte) *Message

// PingResponder returns a Handler that answers authenticated Pings with Pongs
// and ignores other message types.
func PingResponder(ep *Endpoint) Handler {
	return func(msg Message, _ netip.AddrPort, _ [32]byte) *Message {
		if msg.Type != TypePing {
			return nil
		}
		return &Message{
			Type:       TypePong,
			NodeID:     ep.NodeID,
			TxID:       msg.TxID,
			InReplyTo:  msg.TxID,
			SentUnixMs: time.Now().UnixMilli(),
		}
	}
}

// Serve reads Disco packets from pc until ctx is canceled, invokes handler
// for each authenticated message, and sends any reply encrypted to the sender.
func Serve(ctx context.Context, pc net.PacketConn, ep *Endpoint, handler Handler) error {
	if handler == nil {
		handler = PingResponder(ep)
	}
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = pc.Close()
		case <-done:
		}
	}()
	buf := make([]byte, maxPacketSize+1)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		if n > maxPacketSize {
			continue
		}
		packet := append([]byte(nil), buf[:n]...)
		msg, senderPub, err := ep.Open(packet)
		if err != nil {
			continue // unauthenticated or malformed traffic is ignored
		}
		fromAP, _ := addrPortFromNet(from)
		reply := handler(msg, fromAP, senderPub)
		if reply == nil {
			continue
		}
		if reply.NodeID == "" {
			reply.NodeID = ep.NodeID
		}
		if reply.TxID == "" {
			reply.TxID = msg.TxID
		}
		out, err := ep.Seal(senderPub, *reply)
		if err != nil {
			continue
		}
		_, _ = pc.WriteTo(out, from)
	}
}

// ProbeResult reports a completed Disco Ping/Pong exchange.
type ProbeResult struct {
	RTT      time.Duration
	PeerAddr netip.AddrPort
	Reply    Message
}

// Probe sends an authenticated Ping to dst and waits for a Pong from the peer
// identified by peerPublic (and, when non-empty, peerNodeID).
func Probe(ctx context.Context, pc net.PacketConn, dst net.Addr, ep *Endpoint, peerPublic [32]byte, peerNodeID string, timeout time.Duration) (*ProbeResult, error) {
	if dst == nil {
		return nil, errors.New("disco: destination address is nil")
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	var txRaw [16]byte
	if _, err := rand.Read(txRaw[:]); err != nil {
		return nil, err
	}
	txID := hex.EncodeToString(txRaw[:])
	ping := Message{
		Type:       TypePing,
		NodeID:     ep.NodeID,
		TxID:       txID,
		SentUnixMs: time.Now().UnixMilli(),
	}
	packet, err := ep.Seal(peerPublic, ping)
	if err != nil {
		return nil, err
	}
	if _, err := pc.WriteTo(packet, dst); err != nil {
		return nil, fmt.Errorf("disco: send ping: %w", err)
	}
	start := time.Now()
	deadline := start.Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = pc.SetReadDeadline(deadline)
	buf := make([]byte, maxPacketSize+1)
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return nil, fmt.Errorf("disco: probe to %s timed out after %s", dst, timeout)
			}
			return nil, err
		}
		if n > maxPacketSize {
			continue
		}
		msg, senderPub, err := ep.Open(buf[:n])
		if err != nil || senderPub != peerPublic {
			continue
		}
		if msg.Type != TypePong || msg.InReplyTo != txID {
			continue
		}
		if peerNodeID != "" && msg.NodeID != peerNodeID {
			continue
		}
		fromAP, ok := addrPortFromNet(from)
		if !ok {
			continue
		}
		return &ProbeResult{RTT: time.Since(start), PeerAddr: fromAP, Reply: msg}, nil
	}
}

func addrPortFromNet(addr net.Addr) (netip.AddrPort, bool) {
	if addr == nil {
		return netip.AddrPort{}, false
	}
	switch a := addr.(type) {
	case *net.UDPAddr:
		ip, ok := netip.AddrFromSlice(a.IP)
		if !ok {
			return netip.AddrPort{}, false
		}
		return netip.AddrPortFrom(ip.Unmap(), uint16(a.Port)), true
	default:
		host, portStr, err := net.SplitHostPort(addr.String())
		if err != nil {
			return netip.AddrPort{}, false
		}
		ip, err := netip.ParseAddr(strings.Trim(host, "[]"))
		if err != nil {
			return netip.AddrPort{}, false
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 0 || port > 65535 {
			return netip.AddrPort{}, false
		}
		return netip.AddrPortFrom(ip, uint16(port)), true
	}
}
