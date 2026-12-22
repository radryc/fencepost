package lbedge

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestSnapshotParsingVariants(t *testing.T) {
	cases := []string{
		`[{"service_name":"api","external_port":10001,"protocol":"tcp","account":"acme","backends":[{"address":"10.0.0.5","port":8080}]}]`,
		`{"account":"acme","services":[{"serviceName":"api","externalPort":"10001","protocol":"tcp","backends":["10.0.0.5:8080"]}]}`,
		`{"api":{"external_port":10001,"account":"acme","backends":["10.0.0.6:8080"],"metadata":{"tls":true}}}`,
		`{"service_name":"api","external_port":10001,"account":"acme","protocol":"tcp","backends":["10.0.0.7:8080"],"tls":"true"}`,
	}
	for i, raw := range cases {
		var snap Snapshot
		if err := json.Unmarshal([]byte(raw), &snap); err != nil {
			t.Fatalf("case %d: %v", i, err)
		}
		if len(snap.Services) != 1 {
			t.Fatalf("case %d: services = %+v", i, snap.Services)
		}
		svc := snap.Services[0]
		if svc.ServiceName != "api" && i != 2 {
			t.Fatalf("case %d: name = %q", i, svc.ServiceName)
		}
		if svc.ExternalPort != 10001 || svc.Protocol != "tcp" || svc.Account != "acme" {
			t.Fatalf("case %d: service = %+v", i, svc)
		}
		if len(svc.Backends) != 1 {
			t.Fatalf("case %d: backends = %+v", i, svc.Backends)
		}
		if i == 2 || i == 3 {
			if !svc.TLS {
				t.Fatalf("case %d: expected TLS=true, got %+v", i, svc)
			}
		}
	}
	snap := Snapshot{Services: []Service{
		{ServiceName: "api", Account: "acme", ExternalPort: 10001, Protocol: "tcp"},
		{ServiceName: "other", Account: "beta", ExternalPort: 10002, Protocol: "tcp"},
	}}
	filtered := snap.FilterAccount("acme")
	if len(filtered.Services) != 1 || filtered.Services[0].ServiceName != "api" {
		t.Fatalf("filtered = %+v", filtered.Services)
	}
	if got := snap.FilterAccount("").Services; len(got) != 2 {
		t.Fatalf("unfiltered = %+v", got)
	}
	if got := snap.Services[0].Hostnames(); len(got) != 2 || got[0] != "10001.lb.strata.local" || got[1] != "api.lb.strata.local" {
		t.Fatalf("hostnames = %+v", got)
	}
}

func TestRegistryClient(t *testing.T) {
	var gotPath, gotAuth string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		if gotAuth != "Bearer secret" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":"unauthorized"}`)
			return
		}
		_, _ = io.WriteString(w, `{"services":[{"service_name":"web","external_port":18080,"protocol":"tcp","account":"acme","metadata":{"tls":true}}]}`)
	}))
	defer ts.Close()
	if got := ServicesURL(ts.URL); !strings.HasSuffix(got, "/services") {
		t.Fatalf("ServicesURL = %q", got)
	}
	if got := ServicesURL(ts.URL + "/services/"); got != ts.URL+"/services" {
		t.Fatalf("ServicesURL explicit = %q", got)
	}
	cl := NewRegistryClient(ts.URL, "secret", nil)
	snap, err := cl.ListServices(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if gotPath != "/services" || gotAuth != "Bearer secret" {
		t.Fatalf("path=%q auth=%q", gotPath, gotAuth)
	}
	if len(snap.Services) != 1 || snap.Services[0].ExternalPort != 18080 || !snap.Services[0].TLS {
		t.Fatalf("snapshot = %+v", snap.Services)
	}
	unauth := NewRegistryClient(ts.URL, "wrong", nil)
	if _, err := unauth.ListServices(context.Background()); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("unauth error = %v", err)
	}
}

func TestRouterHostAndSNI(t *testing.T) {
	r := NewRouter()
	r.Update([]Service{
		{ServiceName: "web", ExternalPort: 18080, Protocol: "tcp", TLS: false},
		{ServiceName: "secure", ExternalPort: 18443, Protocol: "tcp", TLS: true},
		{ServiceName: "dns-udp", ExternalPort: 15353, Protocol: "udp"},
	})
	if svc, ok := r.MatchHost("8080.lb.strata.local:80"); ok {
		t.Fatalf("unexpected match for unallocated port: %+v", svc)
	}
	if svc, ok := r.MatchHost("18080.lb.strata.local"); !ok || svc.ServiceName != "web" {
		t.Fatalf("port host match = %+v/%v", svc, ok)
	}
	if svc, ok := r.MatchHost("WEB.lb.strata.local."); !ok || svc.ExternalPort != 18080 {
		t.Fatalf("name host match = %+v/%v", svc, ok)
	}
	if _, ok := r.MatchSNI("web.lb.strata.local"); ok {
		t.Fatal("non-TLS route should not match SNI router")
	}
	if svc, ok := r.MatchSNI("secure.lb.strata.local"); !ok || svc.ExternalPort != 18443 {
		t.Fatalf("TLS SNI match = %+v/%v", svc, ok)
	}
	if _, ok := r.MatchHost("guardian.strata.local"); ok {
		t.Fatal("non-lb host should not match lb-edge router")
	}
}

func TestParseClientHelloSNI(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()

	cert := selfSigned(t)
	client := tls.Client(clientConn, &tls.Config{
		ServerName:         "secure.lb.strata.local",
		InsecureSkipVerify: true,
		Certificates:       []tls.Certificate{cert},
	})
	errCh := make(chan error, 1)
	go func() {
		errCh <- client.Handshake()
	}()
	_ = serverConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 0, 4096)
	tmp := make([]byte, 512)
	deadline := time.Now().Add(2 * time.Second)
	var sni string
	for time.Now().Before(deadline) {
		n, err := serverConn.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
			// Verify incremental parsing tolerates partial ClientHello data.
			s, perr := ParseClientHelloSNI(buf)
			if perr == nil {
				sni = s
				break
			}
			if !errors.Is(perr, ErrIncompleteHello) && len(buf) > 5 {
				// A complete record may still be partial from TLS's view; keep
				// reading until a full hello is available.
				if !strings.Contains(perr.Error(), "incomplete") {
					t.Logf("parse attempt with %d bytes: %v", len(buf), perr)
				}
			}
		}
		if err != nil {
			break
		}
	}
	_ = client.Close()
	<-errCh
	if sni != "secure.lb.strata.local" {
		t.Fatalf("SNI = %q (read %d bytes)", sni, len(buf))
	}
	if _, err := ParseClientHelloSNI([]byte("GET / HTTP/1.1")); !errors.Is(err, ErrNotClientHello) {
		t.Fatalf("non-TLS parse err = %v", err)
	}
}

func selfSigned(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestReconcilerProxyAndDrain(t *testing.T) {
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	go func() {
		for {
			c, err := backend.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	listenPort := freePort(t)
	var bindErrors []int
	rec := NewReconciler(ReconcilerOptions{
		Listen: func(port int) (net.Listener, error) {
			return net.Listen("tcp", Address("127.0.0.1", port))
		},
		TargetFor: func(s Service) string { return backend.Addr().String() },
		Reserved:  map[int]bool{80: true},
		OnError: func(port int, err error) {
			bindErrors = append(bindErrors, port)
		},
		DrainTimeout: 100 * time.Millisecond,
	})
	defer rec.Close()
	rec.Update([]Service{
		{ServiceName: "echo", ExternalPort: listenPort, Protocol: "tcp"},
		{ServiceName: "reserved", ExternalPort: 80, Protocol: "tcp"},
		{ServiceName: "udp", ExternalPort: 15353, Protocol: "udp"},
	})
	if ports := rec.ActivePorts(); len(ports) != 1 || ports[0] != listenPort {
		t.Fatalf("active ports = %v, want [%d]", ports, listenPort)
	}
	conn, err := net.DialTimeout("tcp", Address("127.0.0.1", listenPort), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("hello-lb\n")); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil || line != "hello-lb\n" {
		t.Fatalf("echo = %q, %v", line, err)
	}
	// Removing the service closes the listener and drains the active socket.
	rec.Update(nil)
	if ports := rec.ActivePorts(); len(ports) != 0 {
		t.Fatalf("active ports after removal = %v", ports)
	}
	if _, err := net.DialTimeout("tcp", Address("127.0.0.1", listenPort), 200*time.Millisecond); err == nil {
		t.Fatal("expected listener closed after removal")
	}
	_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	_, _ = conn.Read(make([]byte, 1))
	_ = conn.Close()
	if len(bindErrors) != 0 {
		t.Fatalf("unexpected bind errors: %v", bindErrors)
	}
}

func TestLocalForwarderOverLoopback(t *testing.T) {
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	go func() {
		for {
			c, err := backend.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("pong"))
			_ = c.Close()
		}
	}()
	_, portStr, _ := net.SplitHostPort(backend.Addr().String())
	port, _ := strconv.Atoi(portStr)
	connectorHost, connectorPortStr, _ := net.SplitHostPort(backend.Addr().String())
	_ = connectorHost
	// Mirror backend port on loopback under the same port number is impossible
	// when backend already holds it, so pick a distinct local port and map via
	// a custom reconciler (same helper path as lb forward).
	localPort := freePort(t)
	rec := NewReconciler(ReconcilerOptions{
		Listen: func(p int) (net.Listener, error) {
			return net.Listen("tcp4", Address("127.0.0.1", p))
		},
		TargetFor: func(s Service) string { return Address(connectorHost, port) },
	})
	defer rec.Close()
	rec.Update([]Service{{ServiceName: "svc", ExternalPort: localPort, Protocol: "tcp"}})
	conn, err := net.Dial("tcp", Address("127.0.0.1", localPort))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	raw, _ := io.ReadAll(conn)
	if string(raw) != "pong" {
		t.Fatalf("forwarded = %q", raw)
	}
	_ = connectorPortStr
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}
