package lbedge

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ListenFunc opens a TCP listener bound to a VPN or local port.
type ListenFunc func(port int) (net.Listener, error)

// DialFunc dials a backend or lb-edge proxy target.
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// ReconcilerOptions configures a dynamic lb-edge port reconciler.
type ReconcilerOptions struct {
	Listen       ListenFunc
	Dial         DialFunc
	TargetFor    func(Service) string // defaults to DialHost:service.ExternalPort
	DialHost     string               // lb-edge proxy host (pod IP, headless service, or 127.0.0.1)
	Reserved     map[int]bool
	DrainTimeout time.Duration
	Logger       *slog.Logger
	OnError      func(port int, err error)
}

// Reconciler keeps TCP listeners in sync with lb-edge's allocated ports. Each
// listener proxies raw TCP into lb-edge's own proxy listener so lb-edge keeps
// ownership of round-robin balancing, circuit breaking, drains, and metrics.
type Reconciler struct {
	opts ReconcilerOptions

	mu       sync.Mutex
	active   map[int]*managedListener
	services []Service
	closed   bool
}

type managedListener struct {
	port         int
	ln           net.Listener
	cancel       context.CancelFunc
	target       string
	dial         DialFunc
	drainTimeout time.Duration
	logger       *slog.Logger
	onError      func(port int, err error)

	connMu   sync.Mutex
	conns    map[net.Conn]struct{}
	wg       sync.WaitGroup
	stopOnce sync.Once
}

// NewReconciler creates a reconciled port forwarder. Call Update to reconcile
// listeners and Close to drain/stop them all.
func NewReconciler(opts ReconcilerOptions) *Reconciler {
	if opts.Dial == nil {
		opts.Dial = (&net.Dialer{Timeout: 10 * time.Second}).DialContext
	}
	if opts.DialHost == "" {
		opts.DialHost = "127.0.0.1"
	}
	if opts.TargetFor == nil {
		dialHost := opts.DialHost
		opts.TargetFor = func(s Service) string {
			return Address(dialHost, s.ExternalPort)
		}
	}
	if opts.DrainTimeout <= 0 {
		opts.DrainTimeout = 30 * time.Second
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	return &Reconciler{
		opts:   opts,
		active: make(map[int]*managedListener),
	}
}

// Address joins host and port, tolerating a host that already includes a port.
func Address(host string, port int) string {
	host = strings.TrimSpace(host)
	if host == "" {
		host = "127.0.0.1"
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

// Update reconciles listener ports with the provided services. Reserved ports
// and UDP/HTTP-only non-TCP entries are ignored. Removed listeners stop
// accepting immediately and drain existing connections up to DrainTimeout.
func (r *Reconciler) Update(services []Service) {
	desired := make(map[int]Service)
	for _, svc := range services {
		if !svc.Valid() {
			continue
		}
		if r.opts.Reserved[svc.ExternalPort] {
			continue
		}
		desired[svc.ExternalPort] = svc
	}
	var stopping []*managedListener
	var errs []struct {
		port int
		err  error
	}

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	for port, ml := range r.active {
		if _, ok := desired[port]; !ok {
			delete(r.active, port)
			stopping = append(stopping, ml)
		}
	}
	for port, svc := range desired {
		target := r.opts.TargetFor(svc)
		if existing, ok := r.active[port]; ok {
			if existing.target == target {
				continue
			}
			delete(r.active, port)
			existing.stop(false)
		}
		ln, err := r.opts.Listen(port)
		if err != nil {
			errs = append(errs, struct {
				port int
				err  error
			}{port: port, err: err})
			continue
		}
		ctx, cancel := context.WithCancel(context.Background())
		ml := &managedListener{
			port:         port,
			ln:           ln,
			cancel:       cancel,
			target:       target,
			dial:         r.opts.Dial,
			drainTimeout: r.opts.DrainTimeout,
			logger:       r.opts.Logger,
			onError:      r.opts.OnError,
			conns:        make(map[net.Conn]struct{}),
		}
		r.active[port] = ml
		go ml.acceptLoop(ctx)
	}
	r.services = append([]Service(nil), services...)
	r.mu.Unlock()

	for _, ml := range stopping {
		ml.stop(false)
	}
	for _, item := range errs {
		r.opts.Logger.Debug("lb-edge dynamic listener bind failed", "port", item.port, "error", item.err)
		if r.opts.OnError != nil {
			r.opts.OnError(item.port, item.err)
		}
	}
}

// ActivePorts returns the currently bound dynamic listener ports.
func (r *Reconciler) ActivePorts() []int {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]int, 0, len(r.active))
	for port := range r.active {
		out = append(out, port)
	}
	sort.Ints(out)
	return out
}

// Services returns the last reconciled service snapshot.
func (r *Reconciler) Services() []Service {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Service, len(r.services))
	copy(out, r.services)
	return out
}

// Close stops accepting new connections and drains or closes active ones.
func (r *Reconciler) Close() error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	r.closed = true
	active := make([]*managedListener, 0, len(r.active))
	for port, ml := range r.active {
		active = append(active, ml)
		delete(r.active, port)
	}
	r.mu.Unlock()
	for _, ml := range active {
		ml.stop(true)
	}
	return nil
}

func (l *managedListener) acceptLoop(ctx context.Context) {
	for {
		conn, err := l.ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			l.logger.Debug("lb-edge listener accept failed", "port", l.port, "error", err)
			if l.onError != nil {
				l.onError(l.port, err)
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(50 * time.Millisecond):
			}
			continue
		}
		l.connMu.Lock()
		l.conns[conn] = struct{}{}
		l.connMu.Unlock()
		l.wg.Add(1)
		go func(c net.Conn) {
			defer l.wg.Done()
			defer func() {
				l.connMu.Lock()
				delete(l.conns, c)
				l.connMu.Unlock()
			}()
			defer c.Close()
			dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			backend, err := l.dial(dctx, "tcp", l.target)
			cancel()
			if err != nil {
				l.logger.Debug("lb-edge proxy dial failed", "port", l.port, "target", l.target, "error", err)
				return
			}
			defer backend.Close()
			if err := ProxyConns(c, backend, nil); err != nil {
				l.logger.Debug("lb-edge proxy failed", "port", l.port, "error", err)
			}
		}(conn)
	}
}

func (l *managedListener) stop(immediate bool) {
	l.stopOnce.Do(func() {
		l.cancel()
		_ = l.ln.Close()
		if immediate {
			l.connMu.Lock()
			for c := range l.conns {
				_ = c.Close()
			}
			l.connMu.Unlock()
			return
		}
		go func() {
			done := make(chan struct{})
			go func() {
				l.wg.Wait()
				close(done)
			}()
			timer := time.NewTimer(l.drainTimeout)
			defer timer.Stop()
			select {
			case <-done:
				return
			case <-timer.C:
				l.connMu.Lock()
				for c := range l.conns {
					_ = c.Close()
				}
				l.connMu.Unlock()
			}
		}()
	})
}

// ProxyConns copies bytes bidirectionally between client and backend, closes
// write halves on EOF, and returns once both directions finish.
func ProxyConns(client, backend net.Conn, prelude []byte) error {
	if len(prelude) > 0 {
		if _, err := backend.Write(prelude); err != nil {
			return err
		}
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(backend, client)
		closeWrite(backend)
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(client, backend)
		closeWrite(client)
	}()
	wg.Wait()
	return nil
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

// NewLocalForwarder returns a reconciler that mirrors remote connector ports on
// localHost (for example 127.0.0.1) over the VPN to connectorHost.
func NewLocalForwarder(localHost, connectorHost string, logger *slog.Logger) *Reconciler {
	if connectorHost == "" {
		connectorHost = "127.0.0.1"
	}
	targetHost := connectorHost
	return NewReconciler(ReconcilerOptions{
		Listen: func(port int) (net.Listener, error) {
			return net.Listen("tcp4", Address(localHost, port))
		},
		TargetFor: func(s Service) string {
			return Address(targetHost, s.ExternalPort)
		},
		Logger: logger,
	})
}

// ValidateServicePort returns an error for out-of-range service ports.
func ValidateServicePort(port int) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("lbedge: invalid port %d", port)
	}
	return nil
}
