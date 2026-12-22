// Package connector implements the unprivileged fencepost-connector gateway:
// it enrolls a Kubernetes node, runs a userspace WireGuard/netstack data
// plane, serves Strata HTTP/SNI and L4 forwarding, and reconciles dynamic
// lb-edge port listeners.
package connector

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/radryc/fencepost/pkg/lbedge"
)

const (
	// StatusPath is served on VPN port 80 by the connector and exposes the
	// current filtered lb-edge snapshot for `fencepost lb list`.
	StatusPath = "/.fencepost/lb/services"

	maxHTTPHeaderBytes  = 64 << 10
	maxClientHelloBytes = 32 << 10
)

// GatewayOptions configures Gateway.
type GatewayOptions struct {
	Listen         lbedge.ListenFunc // required listener factory (VPN/netstack IP)
	Dial           lbedge.DialFunc   // defaults to a standard TCP dialer
	LBDialHost     string            // lb-edge proxy host (pod IP, headless service, or 127.0.0.1)
	IngressHost    string            // Strata Ingress controller host
	StaticForwards map[int]string    // VPN port -> target host[:port]
	Reserved       map[int]bool      // ports skipped by dynamic lb-edge listeners
	LBRegistry     *lbedge.RegistryClient
	LBAccount      string
	PollInterval   time.Duration
	DrainTimeout   time.Duration
	Logger         *slog.Logger
	OnError        func(port int, err error)
}

// Gateway owns the VPN-side HTTP Host router, TLS SNI passthrough router,
// static L4 forwards, and dynamic lb-edge listeners.
type Gateway struct {
	opts   GatewayOptions
	logger *slog.Logger
	router *lbedge.Router
	rec    *lbedge.Reconciler
	dial   lbedge.DialFunc

	mu          sync.RWMutex
	services    []lbedge.Service
	lastPollErr string

	startMu sync.Mutex
	started bool
	closed  bool
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	connWG  sync.WaitGroup

	fixedMu  sync.Mutex
	fixedLns []net.Listener
}

// NewGateway validates opts and constructs a Gateway. Call Start to bind
// listeners and begin polling lb-edge.
func NewGateway(opts GatewayOptions) (*Gateway, error) {
	if opts.Listen == nil {
		return nil, errors.New("connector: Listen is required")
	}
	if opts.Dial == nil {
		opts.Dial = (&net.Dialer{Timeout: 10 * time.Second}).DialContext
	}
	if strings.TrimSpace(opts.LBDialHost) == "" {
		opts.LBDialHost = "127.0.0.1"
	}
	if opts.PollInterval <= 0 {
		opts.PollInterval = 2 * time.Second
	}
	if opts.DrainTimeout <= 0 {
		opts.DrainTimeout = 30 * time.Second
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.Reserved == nil {
		opts.Reserved = map[int]bool{80: true, 443: true, 4317: true, 4318: true, 30089: true}
	}
	rec := lbedge.NewReconciler(lbedge.ReconcilerOptions{
		Listen:       opts.Listen,
		Dial:         opts.Dial,
		DialHost:     opts.LBDialHost,
		Reserved:     opts.Reserved,
		DrainTimeout: opts.DrainTimeout,
		Logger:       opts.Logger,
		OnError:      opts.OnError,
	})
	return &Gateway{
		opts:   opts,
		logger: opts.Logger,
		router: lbedge.NewRouter(),
		rec:    rec,
		dial:   opts.Dial,
	}, nil
}

// Start binds the fixed HTTP/HTTPS/static listeners and starts the lb-edge
// poll loop when configured.
func (g *Gateway) Start(ctx context.Context) error {
	g.startMu.Lock()
	defer g.startMu.Unlock()
	if g.started {
		return errors.New("connector: gateway already started")
	}
	if g.closed {
		return errors.New("connector: gateway is closed")
	}
	runCtx, cancel := context.WithCancel(ctx)
	g.cancel = cancel
	g.started = true

	if err := g.startFixed(runCtx, 80, func(ln net.Listener) { g.serveHTTP(runCtx, ln) }); err != nil {
		cancel()
		g.closeFixed()
		g.started = false
		return fmt.Errorf("connector: bind VPN HTTP :80: %w", err)
	}
	if err := g.startFixed(runCtx, 443, func(ln net.Listener) { g.serveSNI(runCtx, ln) }); err != nil {
		cancel()
		g.closeFixed()
		g.started = false
		return fmt.Errorf("connector: bind VPN HTTPS :443: %w", err)
	}
	ports := make([]int, 0, len(g.opts.StaticForwards))
	for port := range g.opts.StaticForwards {
		ports = append(ports, port)
	}
	sort.Ints(ports)
	for _, port := range ports {
		target := g.opts.StaticForwards[port]
		if target == "" || port < 1 || port > 65535 {
			continue
		}
		p := port
		t := target
		if err := g.startFixed(runCtx, p, func(ln net.Listener) { g.serveStatic(runCtx, ln, p, t) }); err != nil {
			g.logger.Warn("static forward unavailable", "port", p, "target", t, "error", err)
			if g.opts.OnError != nil {
				g.opts.OnError(p, err)
			}
		}
	}
	if g.opts.LBRegistry != nil {
		g.wg.Add(1)
		go g.pollLoop(runCtx)
	}
	return nil
}

func (g *Gateway) startFixed(ctx context.Context, port int, serve func(net.Listener)) error {
	ln, err := g.opts.Listen(port)
	if err != nil {
		return err
	}
	g.fixedMu.Lock()
	g.fixedLns = append(g.fixedLns, ln)
	g.fixedMu.Unlock()
	g.wg.Add(1)
	go func() {
		defer g.wg.Done()
		serve(ln)
	}()
	return nil
}

func (g *Gateway) closeFixed() {
	g.fixedMu.Lock()
	lns := g.fixedLns
	g.fixedLns = nil
	g.fixedMu.Unlock()
	for _, ln := range lns {
		_ = ln.Close()
	}
}

func (g *Gateway) pollLoop(ctx context.Context) {
	defer g.wg.Done()
	if err := g.PollRegistry(ctx); err != nil {
		g.logger.Debug("lb-edge registry poll failed", "error", err)
	}
	ticker := time.NewTicker(g.opts.PollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := g.PollRegistry(ctx); err != nil {
				g.logger.Debug("lb-edge registry poll failed", "error", err)
			}
		}
	}
}

// PollRegistry fetches the lb-edge snapshot once, applies account filtering,
// and reconciles all listeners/routes.
func (g *Gateway) PollRegistry(ctx context.Context) error {
	if g.opts.LBRegistry == nil {
		return errors.New("connector: lb-edge registry is not configured")
	}
	pollCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	snap, err := g.opts.LBRegistry.ListServices(pollCtx)
	if err != nil {
		g.mu.Lock()
		g.lastPollErr = err.Error()
		g.mu.Unlock()
		return err
	}
	filtered := snap.FilterAccount(g.opts.LBAccount)
	g.UpdateServices(filtered.Services)
	g.mu.Lock()
	g.lastPollErr = ""
	g.mu.Unlock()
	return nil
}

// UpdateServices replaces the active lb-edge service snapshot, routing table,
// and dynamic port listeners.
func (g *Gateway) UpdateServices(services []lbedge.Service) {
	copied := make([]lbedge.Service, len(services))
	copy(copied, services)
	g.router.Update(copied)
	g.mu.Lock()
	g.services = copied
	g.mu.Unlock()
	g.rec.Update(copied)
}

// Services returns the current filtered lb-edge service snapshot.
func (g *Gateway) Services() []lbedge.Service {
	g.mu.RLock()
	defer g.mu.RUnlock()
	out := make([]lbedge.Service, len(g.services))
	copy(out, g.services)
	return out
}

// ActiveDynamicPorts returns the currently bound dynamic lb-edge listener ports.
func (g *Gateway) ActiveDynamicPorts() []int { return g.rec.ActivePorts() }

// LastRegistryError returns the last lb-edge poll error, if any.
func (g *Gateway) LastRegistryError() string {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.lastPollErr
}

// Close stops all listeners and waits for accept loops to exit.
func (g *Gateway) Close() error {
	g.startMu.Lock()
	if g.closed {
		g.startMu.Unlock()
		return nil
	}
	g.closed = true
	cancel := g.cancel
	g.startMu.Unlock()
	if cancel != nil {
		cancel()
	}
	g.closeFixed()
	_ = g.rec.Close()
	g.wg.Wait()
	g.connWG.Wait()
	return nil
}

func (g *Gateway) snapshotJSON() []byte {
	raw, _ := json.Marshal(lbedge.Snapshot{Services: g.Services()})
	return raw
}

func (g *Gateway) lbTarget(svc lbedge.Service) string {
	return lbedge.Address(g.opts.LBDialHost, svc.ExternalPort)
}

func (g *Gateway) ingressTarget(port int) string {
	if strings.TrimSpace(g.opts.IngressHost) == "" {
		return ""
	}
	return TargetAddr(g.opts.IngressHost, port)
}

func (g *Gateway) serveStatic(ctx context.Context, ln net.Listener, port int, target string) {
	addr := target
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = lbedge.Address(addr, port)
	}
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			g.logger.Debug("static forward accept failed", "port", port, "error", err)
			continue
		}
		g.connWG.Add(1)
		go func(c net.Conn) {
			defer g.connWG.Done()
			defer c.Close()
			dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			backend, err := g.dial(dctx, "tcp", addr)
			cancel()
			if err != nil {
				g.logger.Debug("static forward dial failed", "port", port, "target", addr, "error", err)
				return
			}
			defer backend.Close()
			if err := lbedge.ProxyConns(c, backend, nil); err != nil {
				g.logger.Debug("static forward failed", "port", port, "error", err)
			}
		}(conn)
	}
}

func (g *Gateway) serveHTTP(ctx context.Context, ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			g.logger.Debug("connector HTTP accept failed", "error", err)
			continue
		}
		g.connWG.Add(1)
		go func(c net.Conn) {
			defer g.connWG.Done()
			g.handleHTTP(ctx, c)
		}(conn)
	}
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

func (c *bufferedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (g *Gateway) handleHTTP(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	br := bufio.NewReaderSize(conn, 32<<10)
	var header bytes.Buffer
	host := ""
	requestLine := ""
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			if header.Len() == 0 {
				return
			}
			break
		}
		if header.Len()+len(line) > maxHTTPHeaderBytes {
			writeSimpleHTTP(conn, http.StatusRequestHeaderFieldsTooLarge, "request headers too large")
			return
		}
		if header.Len() == 0 {
			requestLine = strings.TrimSpace(line)
		} else if strings.HasPrefix(strings.ToLower(line), "host:") {
			host = strings.TrimSpace(line[len("host:"):])
		}
		header.WriteString(line)
		if line == "\r\n" || line == "\n" {
			break
		}
	}
	_ = conn.SetReadDeadline(time.Time{})
	if requestLine == "" {
		writeSimpleHTTP(conn, http.StatusBadRequest, "bad request")
		return
	}
	fields := strings.Fields(requestLine)
	method, path := "", ""
	if len(fields) >= 2 {
		method, path = fields[0], fields[1]
	}
	if path == StatusPath {
		if method != http.MethodGet && method != http.MethodHead {
			writeSimpleHTTP(conn, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		body := g.snapshotJSON()
		hdr := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", len(body))
		_, _ = conn.Write([]byte(hdr))
		if method == http.MethodGet {
			_, _ = conn.Write(body)
		}
		return
	}
	backendAddr := ""
	if svc, ok := g.router.MatchHost(host); ok {
		backendAddr = g.lbTarget(svc)
	} else {
		backendAddr = g.ingressTarget(80)
	}
	if backendAddr == "" {
		writeSimpleHTTP(conn, http.StatusBadGateway, "no route")
		return
	}
	dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	backend, err := g.dial(dctx, "tcp", backendAddr)
	cancel()
	if err != nil {
		writeSimpleHTTP(conn, http.StatusBadGateway, "backend unavailable")
		return
	}
	defer backend.Close()
	reqHeader := forceConnectionClose(header.String())
	if _, err := backend.Write([]byte(reqHeader)); err != nil {
		return
	}
	client := &bufferedConn{Conn: conn, r: br}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(backend, client)
		closeWrite(backend)
	}()
	_, _ = io.Copy(conn, backend)
	closeWrite(conn)
	_ = backend.Close()
	_ = conn.Close()
	<-done
}

func forceConnectionClose(header string) string {
	lines := strings.Split(strings.ReplaceAll(header, "\r\n", "\n"), "\n")
	var out strings.Builder
	seenEnd := false
	for _, line := range lines {
		if line == "" {
			seenEnd = true
			break
		}
		if strings.HasPrefix(strings.ToLower(line), "connection:") {
			continue
		}
		out.WriteString(line)
		out.WriteString("\r\n")
	}
	if !seenEnd && out.Len() == 0 {
		return ""
	}
	out.WriteString("Connection: close\r\n\r\n")
	return out.String()
}

func writeSimpleHTTP(conn net.Conn, status int, message string) {
	body := message + "\n"
	if status == http.StatusBadGateway {
		body = "502 Bad Gateway\n"
	}
	resp := fmt.Sprintf("HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		status, http.StatusText(status), len(body), body)
	_, _ = conn.Write([]byte(resp))
}

func (g *Gateway) serveSNI(ctx context.Context, ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			g.logger.Debug("connector SNI accept failed", "error", err)
			continue
		}
		g.connWG.Add(1)
		go func(c net.Conn) {
			defer g.connWG.Done()
			g.handleSNI(ctx, c)
		}(conn)
	}
}

func (g *Gateway) handleSNI(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 0, 4096)
	tmp := make([]byte, 4096)
	sni := ""
	for len(buf) < maxClientHelloBytes {
		n, err := conn.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
			host, perr := lbedge.ParseClientHelloSNI(buf)
			if perr == nil {
				sni = host
				break
			}
			if errors.Is(perr, lbedge.ErrNotClientHello) {
				return
			}
			if !errors.Is(perr, lbedge.ErrIncompleteHello) {
				// Complete ClientHello without SNI (or malformed): fall back to
				// the cluster Ingress controller only for valid TLS records.
				if len(buf) >= 5 && buf[0] == 0x16 {
					break
				}
				return
			}
		}
		if err != nil {
			return
		}
	}
	_ = conn.SetReadDeadline(time.Time{})
	backendAddr := ""
	if sni != "" {
		if svc, ok := g.router.MatchSNI(sni); ok {
			backendAddr = g.lbTarget(svc)
		}
	}
	if backendAddr == "" {
		backendAddr = g.ingressTarget(443)
	}
	if backendAddr == "" {
		return
	}
	dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	backend, err := g.dial(dctx, "tcp", backendAddr)
	cancel()
	if err != nil {
		g.logger.Debug("connector SNI dial failed", "sni", sni, "target", backendAddr, "error", err)
		return
	}
	defer backend.Close()
	_ = lbedge.ProxyConns(conn, backend, buf)
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

// TargetAddr joins a host and default port unless host already includes a port.
func TargetAddr(host string, defaultPort int) string {
	host = strings.TrimSpace(host)
	if host == "" {
		return ""
	}
	if _, _, err := net.SplitHostPort(host); err == nil {
		return host
	}
	return net.JoinHostPort(host, strconv.Itoa(defaultPort))
}
