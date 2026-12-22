package nat

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestAutoMapperPrefersNATPMP(t *testing.T) {
	addr, _ := startNATPMPMock(t, 0)
	ap := netip.MustParseAddrPort(addr)
	mapper := &AutoMapper{
		Gateway:    func(context.Context) (netip.Addr, error) { return ap.Addr(), nil },
		NATPMPPort: ap.Port(),
		Timeout:    time.Second,
	}
	active, err := mapper.OpenMapping(context.Background(), netip.MustParseAddr("192.168.1.42"), 41820, time.Hour)
	if err != nil {
		t.Fatalf("OpenMapping: %v", err)
	}
	if active.Method != "natpmp" || active.ExternalAddr.String() != "203.0.113.1" {
		t.Fatalf("active mapping = %+v", active)
	}
	if err := active.Close(context.Background()); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestAutoMapperFallsBackToUPnP(t *testing.T) {
	var mu sync.Mutex
	deleted := false
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/desc.xml" {
			io.WriteString(w, `<root><device><serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/ctl</controlURL></service></serviceList></device></root>`)
			return
		}
		action := r.Header.Get("SOAPAction")
		w.Header().Set("Content-Type", "text/xml")
		switch {
		case strings.Contains(action, "GetExternalIPAddress"):
			io.WriteString(w, `<root><NewExternalIPAddress>198.51.100.7</NewExternalIPAddress></root>`)
		case strings.Contains(action, "AddPortMapping"):
			io.WriteString(w, `<ok/>`)
		case strings.Contains(action, "DeletePortMapping"):
			mu.Lock()
			deleted = true
			mu.Unlock()
			io.WriteString(w, `<ok/>`)
		}
	}))
	defer ts.Close()
	mapper := &AutoMapper{
		Gateway:        func(context.Context) (netip.Addr, error) { return netip.Addr{}, errors.New("no gateway") },
		DescriptionURL: ts.URL + "/desc.xml",
		Timeout:        time.Second,
	}
	active, err := mapper.OpenMapping(context.Background(), netip.MustParseAddr("192.168.1.42"), 41820, time.Hour)
	if err != nil {
		t.Fatalf("OpenMapping fallback: %v", err)
	}
	if active.Method != "upnp" || active.ExternalAddr.String() != "198.51.100.7" {
		t.Fatalf("active mapping = %+v", active)
	}
	if err := active.Close(context.Background()); err != nil {
		t.Fatalf("Close: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if !deleted {
		t.Fatal("UPnP DeletePortMapping was not called")
	}
}

func TestAutoMapperFailure(t *testing.T) {
	mapper := &AutoMapper{
		Gateway:      func(context.Context) (netip.Addr, error) { return netip.Addr{}, errors.New("no gateway") },
		DiscoverUPnP: func(context.Context, time.Duration) ([]string, error) { return nil, errors.New("no IGD") },
		Timeout:      100 * time.Millisecond,
	}
	if _, err := mapper.OpenMapping(context.Background(), netip.MustParseAddr("192.168.1.2"), 41820, time.Hour); err == nil || !strings.Contains(err.Error(), "automatic port mapping failed") {
		t.Fatalf("OpenMapping failure = %v", err)
	}
	if _, err := mapper.OpenMapping(context.Background(), netip.MustParseAddr("192.168.1.2"), 0, time.Hour); err == nil {
		t.Fatal("expected zero port error")
	}
}
