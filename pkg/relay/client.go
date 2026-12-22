package relay

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"sync"
	"time"

	"golang.org/x/net/websocket"
)

// ErrNotConnected is returned by Send while the WebSocket relay session is
// disconnected (for example during reconnect or when no relay is configured).
var ErrNotConnected = errors.New("relay: not connected")

// Frame is one opaque WireGuard ciphertext frame received from a relay.
type Frame struct {
	SrcKey  [32]byte
	Payload []byte
}

// Client maintains an authenticated WebSocket relay connection with automatic
// reconnect and exposes Send/Recv for opaque peer-keyed ciphertext frames.
type Client struct {
	URL            string
	NodeID         string
	machineKey     ed25519.PrivateKey
	machinePublic  string
	LoginTimeout   time.Duration
	ReconnectDelay time.Duration
	Logger         *slog.Logger

	recv chan Frame

	mu        sync.Mutex
	ctx       context.Context
	cancel    context.CancelFunc
	conn      *websocket.Conn
	writeMu   sync.Mutex
	connected bool
	lastErr   error
	wg        sync.WaitGroup
	started   bool
	closed    bool
}

// NewClient creates a relay client for rawURL authenticating as nodeID with
// machineKey.
func NewClient(rawURL, nodeID string, machineKey ed25519.PrivateKey, logger *slog.Logger) (*Client, error) {
	normalized, err := NormalizeURL(rawURL)
	if err != nil {
		return nil, err
	}
	if len(machineKey) != ed25519.PrivateKeySize {
		return nil, errors.New("relay: MachineKey private key is required")
	}
	if logger == nil {
		logger = slog.Default()
	}
	pub := machineKey.Public().(ed25519.PublicKey)
	return &Client{
		URL:            normalized,
		NodeID:         nodeID,
		machineKey:     machineKey,
		machinePublic:  base64.StdEncoding.EncodeToString(pub),
		LoginTimeout:   10 * time.Second,
		ReconnectDelay: time.Second,
		Logger:         logger,
		recv:           make(chan Frame, 256),
	}, nil
}

// Start begins connecting/reconnecting in the background. It is non-blocking;
// observe Connected() or wait for traffic. Context cancellation closes the
// client.
func (c *Client) Start(ctx context.Context) error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return errors.New("relay: client is closed")
	}
	if c.started {
		c.mu.Unlock()
		return nil
	}
	runCtx, cancel := context.WithCancel(ctx)
	c.ctx = runCtx
	c.cancel = cancel
	c.started = true
	c.mu.Unlock()
	c.wg.Add(1)
	go c.run(runCtx)
	return nil
}

// Close stops the client and closes any active relay connection.
func (c *Client) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	cancel := c.cancel
	conn := c.conn
	c.conn = nil
	c.connected = false
	c.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if conn != nil {
		_ = conn.Close()
	}
	c.wg.Wait()
	return nil
}

// Recv returns the receive channel of inbound relay frames.
func (c *Client) Recv() <-chan Frame { return c.recv }

// Connected reports whether an authenticated relay session is active.
func (c *Client) Connected() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.connected
}

// LastError returns the most recent connection/handshake error, if any.
func (c *Client) LastError() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lastErr
}

func (c *Client) setError(err error) {
	c.mu.Lock()
	c.lastErr = err
	c.mu.Unlock()
}

func (c *Client) run(ctx context.Context) {
	defer c.wg.Done()
	backoff := c.ReconnectDelay
	if backoff <= 0 {
		backoff = time.Second
	}
	for {
		if ctx.Err() != nil {
			return
		}
		conn, err := c.dialAndAuth(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			c.setError(err)
			c.Logger.Debug("relay connect failed", "url", c.URL, "error", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			if backoff < 10*time.Second {
				backoff *= 2
			}
			continue
		}
		backoff = c.ReconnectDelay
		if backoff <= 0 {
			backoff = time.Second
		}
		c.mu.Lock()
		if c.closed || ctx.Err() != nil {
			c.mu.Unlock()
			_ = conn.Close()
			return
		}
		c.conn = conn
		c.connected = true
		c.lastErr = nil
		c.mu.Unlock()
		c.Logger.Debug("relay connected", "url", c.URL, "nodeId", c.NodeID)

		c.readLoop(ctx, conn)

		c.mu.Lock()
		if c.conn == conn {
			c.conn = nil
		}
		c.connected = false
		c.mu.Unlock()
		_ = conn.Close()
		if ctx.Err() != nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
	}
}

func (c *Client) dialAndAuth(ctx context.Context) (*websocket.Conn, error) {
	u, err := url.Parse(c.URL)
	if err != nil {
		return nil, err
	}
	originScheme := "http"
	if u.Scheme == "wss" {
		originScheme = "https"
	}
	origin := originScheme + "://" + u.Host
	cfg, err := websocket.NewConfig(c.URL, origin)
	if err != nil {
		return nil, err
	}
	loginTimeout := c.LoginTimeout
	if loginTimeout <= 0 {
		loginTimeout = 10 * time.Second
	}
	dctx, cancel := context.WithTimeout(ctx, loginTimeout)
	defer cancel()
	conn, err := cfg.DialContext(dctx)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(loginTimeout))
	buf := make([]byte, MaxFrameBytes+1024)
	n, err := conn.Read(buf)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	ctrl, err := DecodeControl(buf[:n])
	if err != nil || ctrl.Type != "challenge" || ctrl.Nonce == "" {
		_ = conn.Close()
		if err != nil {
			return nil, err
		}
		return nil, errors.New("relay: server did not send auth challenge")
	}
	authMsg, err := SignAuth(c.machineKey, c.NodeID, c.machinePublic, ctrl.Nonce, time.Now().UTC())
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	raw, err := EncodeControl(ControlMessage{
		Type: "auth", NodeID: authMsg.NodeID, MachineKey: authMsg.MachineKey,
		Timestamp: authMsg.Timestamp, RequestNonce: authMsg.Nonce, Signature: authMsg.Signature,
	})
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if _, err := conn.Write(raw); err != nil {
		_ = conn.Close()
		return nil, err
	}
	n, err = conn.Read(buf)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	reply, err := DecodeControl(buf[:n])
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if reply.Type == "error" {
		_ = conn.Close()
		return nil, fmt.Errorf("relay: auth rejected: %s", reply.Error)
	}
	if reply.Type != "ready" {
		_ = conn.Close()
		return nil, fmt.Errorf("relay: unexpected auth reply %q", reply.Type)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func (c *Client) readLoop(ctx context.Context, conn *websocket.Conn) {
	buf := make([]byte, MaxFrameBytes+1024)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			if ctx.Err() == nil && !errors.Is(err, io.EOF) {
				c.setError(err)
				c.Logger.Debug("relay connection read ended", "error", err)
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
			if msg.Type == "ping" {
				if reply, err := EncodeControl(ControlMessage{Type: "pong"}); err == nil {
					_ = c.writeRaw(reply)
				}
			}
			continue
		}
		src, payload, err := DecodeData(frame)
		if err != nil {
			continue
		}
		select {
		case c.recv <- Frame{SrcKey: src, Payload: payload}:
		case <-ctx.Done():
			return
		default:
			// Drop under backpressure; WireGuard will retransmit.
		}
	}
}

func (c *Client) writeRaw(data []byte) error {
	c.mu.Lock()
	conn := c.conn
	c.mu.Unlock()
	if conn == nil {
		return ErrNotConnected
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, err := conn.Write(data)
	return err
}

// Send writes one opaque ciphertext packet addressed to dstKey through the
// relay session.
func (c *Client) Send(dstKey [32]byte, ciphertext []byte) error {
	frame, err := EncodeData(dstKey, ciphertext)
	if err != nil {
		return err
	}
	if !c.Connected() {
		return ErrNotConnected
	}
	return c.writeRaw(frame)
}
