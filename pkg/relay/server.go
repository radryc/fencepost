package relay

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/websocket"
)

const (
	defaultChallengeTimeout = 15 * time.Second
	defaultPingInterval     = 30 * time.Second
	defaultSendBuffer       = 64
	perSessionBytesPerSec   = 8 << 20
	perSessionBurstBytes    = 8 << 20
)

// Server is an authenticated WebSocket relay endpoint implementing the
// minimal DERP-like protocol described in docs/design.md. It only forwards
// opaque WireGuard ciphertext frames between authenticated netmap peers that
// the ACL policy permits to communicate.
type Server struct {
	Directory        Authorizer
	Logger           *slog.Logger
	ChallengeTimeout time.Duration
	PingInterval     time.Duration
	Now              func() time.Time

	ws       websocket.Server
	mu       sync.Mutex
	sessions map[string]*relaySession
	byKey    map[[32]byte]*relaySession
}

type relaySession struct {
	server *Server
	peer   Peer
	conn   *websocket.Conn
	send   chan []byte
	done   chan struct{}
	once   sync.Once

	limitMu    sync.Mutex
	tokens     float64
	lastRefill time.Time
}

// NewServer creates a relay server backed by directory.
func NewServer(directory Authorizer) *Server {
	s := &Server{
		Directory:        directory,
		Logger:           slog.Default(),
		ChallengeTimeout: defaultChallengeTimeout,
		PingInterval:     defaultPingInterval,
		Now:              func() time.Time { return time.Now().UTC() },
		sessions:         make(map[string]*relaySession),
		byKey:            make(map[[32]byte]*relaySession),
	}
	s.ws = websocket.Server{
		Handshake: func(_ *websocket.Config, _ *http.Request) error { return nil },
		Handler:   s.handleWS,
	}
	return s
}

// Handler returns the HTTP handler serving /v1/relay/ws.
func (s *Server) Handler() http.Handler { return s.ws }

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.ws.ServeHTTP(w, r) }

func (s *Server) handleWS(conn *websocket.Conn) {
	peer, err := s.authenticate(conn)
	if err != nil {
		s.sendControlDirect(conn, ControlMessage{Type: "error", Error: err.Error()})
		_ = conn.Close()
		return
	}
	key := peer.NodeKeyBytes
	sess := &relaySession{
		server:     s,
		peer:       peer,
		conn:       conn,
		send:       make(chan []byte, defaultSendBuffer),
		done:       make(chan struct{}),
		tokens:     perSessionBytesPerBurst(),
		lastRefill: s.Now(),
	}
	// Register/replace any existing session for this node/key.
	s.mu.Lock()
	if old := s.sessions[peer.NodeID]; old != nil {
		old.close()
	}
	if old := s.byKey[key]; old != nil && old != sess {
		old.close()
	}
	s.sessions[peer.NodeID] = sess
	s.byKey[key] = sess
	s.mu.Unlock()
	defer func() {
		sess.close()
		s.mu.Lock()
		if s.sessions[peer.NodeID] == sess {
			delete(s.sessions, peer.NodeID)
		}
		if s.byKey[key] == sess {
			delete(s.byKey, key)
		}
		s.mu.Unlock()
	}()

	if ready, err := EncodeControl(ControlMessage{Type: "ready", NodeID: peer.NodeID}); err == nil {
		if err := sess.enqueue(ready); err != nil {
			return
		}
	}

	pingInterval := s.PingInterval
	if pingInterval <= 0 {
		pingInterval = defaultPingInterval
	}
	go sess.writeLoop(pingInterval)
	sess.readLoop()
}

func perSessionBytesPerBurst() float64 { return float64(perSessionBurstBytes) }

func (s *Server) authenticate(conn *websocket.Conn) (Peer, error) {
	if s.Directory == nil {
		return Peer{}, errors.New("relay: no directory configured")
	}
	timeout := s.ChallengeTimeout
	if timeout <= 0 {
		timeout = defaultChallengeTimeout
	}
	_ = conn.SetDeadline(s.Now().Add(timeout))
	var nonceBytes [32]byte
	if _, err := rand.Read(nonceBytes[:]); err != nil {
		return Peer{}, err
	}
	challenge := hex.EncodeToString(nonceBytes[:])
	msg, err := EncodeControl(ControlMessage{Type: "challenge", Nonce: challenge})
	if err != nil {
		return Peer{}, err
	}
	if err := s.writeMessage(conn, msg); err != nil {
		return Peer{}, err
	}
	buf := make([]byte, MaxFrameBytes+1024)
	n, err := conn.Read(buf)
	if err != nil {
		return Peer{}, err
	}
	ctrl, err := DecodeControl(buf[:n])
	if err != nil {
		return Peer{}, err
	}
	if ctrl.Type != "auth" {
		return Peer{}, errors.New("relay: expected auth message")
	}
	authMsg := AuthMessage{
		NodeID: ctrl.NodeID, MachineKey: ctrl.MachineKey, Timestamp: ctrl.Timestamp,
		Nonce: ctrl.RequestNonce, Signature: ctrl.Signature,
	}
	machineKey, err := VerifyAuth(authMsg, challenge, s.Now())
	if err != nil {
		return Peer{}, err
	}
	peer, err := s.Directory.Authenticate(authMsg.NodeID, machineKey)
	if err != nil {
		return Peer{}, err
	}
	if peer.NodeKeyBytes == [32]byte{} {
		return Peer{}, errors.New("relay: peer has no NodeKey")
	}
	_ = conn.SetDeadline(time.Time{})
	return peer, nil
}

func (s *Server) writeMessage(conn *websocket.Conn, data []byte) error {
	_ = conn.SetWriteDeadline(s.Now().Add(10 * time.Second))
	_, err := conn.Write(data)
	return err
}

func (s *Server) sendControlDirect(conn *websocket.Conn, msg ControlMessage) {
	if raw, err := EncodeControl(msg); err == nil {
		_ = s.writeMessage(conn, raw)
	}
}

func (s *relaySession) enqueue(frame []byte) error {
	select {
	case s.send <- frame:
		return nil
	case <-s.done:
		return errors.New("relay: session closed")
	default:
		// Drop under backpressure rather than blocking the read path; the
		// client continues direct-path probing and WireGuard retries.
		return errors.New("relay: send queue full")
	}
}

func (s *relaySession) allowBytes(n int, now time.Time) bool {
	s.limitMu.Lock()
	defer s.limitMu.Unlock()
	elapsed := now.Sub(s.lastRefill).Seconds()
	if elapsed > 0 {
		s.tokens += elapsed * perSessionBytesPerSec
		if s.tokens > perSessionBurstBytes {
			s.tokens = perSessionBurstBytes
		}
		s.lastRefill = now
	}
	if float64(n) > s.tokens {
		return false
	}
	s.tokens -= float64(n)
	return true
}

func (s *relaySession) writeLoop(pingInterval time.Duration) {
	ticker := time.NewTicker(pingInterval)
	defer ticker.Stop()
	for {
		select {
		case <-s.done:
			return
		case frame := <-s.send:
			if err := s.server.writeMessage(s.conn, frame); err != nil {
				s.close()
				return
			}
		case <-ticker.C:
			ping, err := EncodeControl(ControlMessage{Type: "ping"})
			if err != nil {
				continue
			}
			if err := s.server.writeMessage(s.conn, ping); err != nil {
				s.close()
				return
			}
		}
	}
}

func (s *relaySession) readLoop() {
	buf := make([]byte, MaxFrameBytes+1024)
	for {
		n, err := s.conn.Read(buf)
		if err != nil {
			if !errors.Is(err, io.EOF) {
				s.server.Logger.Debug("relay session read ended", "peer", s.peer.NodeID, "error", err)
			}
			return
		}
		if n == 0 {
			continue
		}
		frame := buf[:n]
		if frame[0] == markerJSON {
			msg, err := DecodeControl(frame)
			if err != nil {
				continue
			}
			switch msg.Type {
			case "ping":
				if reply, err := EncodeControl(ControlMessage{Type: "pong"}); err == nil {
					_ = s.enqueue(reply)
				}
			case "pong":
				// keepalive acknowledged
			}
			continue
		}
		dstKey, ciphertext, err := DecodeData(frame)
		if err != nil {
			// Malformed frames are rejected without affecting other sessions.
			continue
		}
		if !s.allowBytes(len(ciphertext), s.server.Now()) {
			s.server.Logger.Debug("relay session rate limit exceeded", "peer", s.peer.NodeID)
			continue
		}
		dstPeer, err := s.server.Directory.AuthorizeForward(s.peer, dstKey)
		if err != nil {
			s.server.Logger.Debug("relay forward denied", "src", s.peer.NodeID, "error", err)
			continue
		}
		forwarded, err := EncodeData(s.peer.NodeKeyBytes, ciphertext)
		if err != nil {
			continue
		}
		s.server.mu.Lock()
		dst := s.server.byKey[dstPeer.NodeKeyBytes]
		s.server.mu.Unlock()
		if dst == nil {
			continue
		}
		if err := dst.enqueue(forwarded); err != nil {
			s.server.Logger.Debug("relay forward dropped", "src", s.peer.NodeID, "dst", dstPeer.NodeID, "error", err)
		}
	}
}

func (s *relaySession) close() {
	s.once.Do(func() {
		close(s.done)
		_ = s.conn.Close()
	})
}

// ActiveSessions returns the number of authenticated relay connections.
func (s *Server) ActiveSessions() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sessions)
}

// NormalizeURL converts http(s):// relay URLs into ws(s):// and appends the
// /v1/relay/ws path when missing.
func NormalizeURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("relay: URL is empty")
	}
	if !strings.Contains(raw, "://") {
		raw = "wss://" + raw
	}
	if strings.HasPrefix(raw, "https://") {
		raw = "wss://" + strings.TrimPrefix(raw, "https://")
	} else if strings.HasPrefix(raw, "http://") {
		raw = "ws://" + strings.TrimPrefix(raw, "http://")
	}
	// Parse with net/url to append the path safely.
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	if u.Path == "" || u.Path == "/" {
		u.Path = Path
	}
	return u.String(), nil
}
