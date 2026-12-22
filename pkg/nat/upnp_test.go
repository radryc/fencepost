package nat

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestUPnPMapAndUnmap(t *testing.T) {
	var mu sync.Mutex
	var actions []string
	var addBody string
	var srvURL string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/upnp/desc.xml":
			fmt.Fprintf(w, `<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <device>
    <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
    <deviceList><device><serviceList>
      <service>
        <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
        <controlURL>ctl/IPConn</controlURL>
      </service>
    </serviceList></device></deviceList>
  </device>
</root>`)
		case "/upnp/ctl/IPConn":
			body, _ := io.ReadAll(r.Body)
			action := r.Header.Get("SOAPAction")
			mu.Lock()
			actions = append(actions, action)
			if strings.Contains(action, "AddPortMapping") {
				addBody = string(body)
			}
			mu.Unlock()
			w.Header().Set("Content-Type", "text/xml; charset=utf-8")
			switch {
			case strings.Contains(action, "GetExternalIPAddress"):
				io.WriteString(w, `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:GetExternalIPAddressResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1"><NewExternalIPAddress>203.0.113.9</NewExternalIPAddress></u:GetExternalIPAddressResponse></s:Body></s:Envelope>`)
			case strings.Contains(action, "AddPortMapping"):
				io.WriteString(w, `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:AddPortMappingResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1"/></s:Body></s:Envelope>`)
			case strings.Contains(action, "DeletePortMapping"):
				io.WriteString(w, `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:DeletePortMappingResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1"/></s:Body></s:Envelope>`)
			default:
				http.Error(w, "unknown action", 500)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()
	srvURL = ts.URL + "/upnp/desc.xml"

	client := &UPnPClient{DescriptionURL: srvURL, Timeout: 2 * time.Second}
	ctx := context.Background()
	internal := netip.MustParseAddr("192.168.1.42")
	m, err := client.MapUDP(ctx, internal, 41820, time.Hour)
	if err != nil {
		t.Fatalf("MapUDP: %v", err)
	}
	if m.Method != "upnp" || m.Protocol != "udp" || m.InternalPort != 41820 || m.ExternalPort != 41820 || m.ExternalAddr.String() != "203.0.113.9" || m.Lifetime != time.Hour {
		t.Fatalf("mapping = %+v", m)
	}
	mu.Lock()
	if len(actions) != 2 || !strings.Contains(actions[0], "GetExternalIPAddress") || !strings.Contains(actions[1], "AddPortMapping") {
		mu.Unlock()
		t.Fatalf("actions = %v", actions)
	}
	for _, want := range []string{
		"<NewExternalPort>41820</NewExternalPort>",
		"<NewInternalPort>41820</NewInternalPort>",
		"<NewInternalClient>192.168.1.42</NewInternalClient>",
		"<NewProtocol>UDP</NewProtocol>",
		"<NewLeaseDuration>3600</NewLeaseDuration>",
	} {
		if !strings.Contains(addBody, want) {
			mu.Unlock()
			t.Fatalf("AddPortMapping body missing %q: %s", want, addBody)
		}
	}
	mu.Unlock()

	if err := client.UnmapUDP(ctx, internal, 41820); err != nil {
		t.Fatalf("UnmapUDP: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(actions) != 3 || !strings.Contains(actions[2], "DeletePortMapping") {
		t.Fatalf("actions after unmap = %v", actions)
	}
}

func TestUPnPValidationAndServiceDiscoveryErrors(t *testing.T) {
	client := &UPnPClient{DescriptionURL: "http://127.0.0.1:1/desc.xml", Timeout: 300 * time.Millisecond}
	if _, err := client.MapUDP(context.Background(), netip.MustParseAddr("::1"), 41820, time.Hour); err == nil {
		t.Fatal("expected non-IPv4 internal client error")
	}
	if _, err := client.MapUDP(context.Background(), netip.MustParseAddr("192.168.1.2"), 0, time.Hour); err == nil {
		t.Fatal("expected zero internal port error")
	}
	if _, err := client.MapUDP(context.Background(), netip.MustParseAddr("192.168.1.2"), 41820, time.Hour); err == nil {
		t.Fatal("expected discovery/connect error")
	}

	// ParseSSDPLocation is case-insensitive and trims whitespace.
	loc := ParseSSDPLocation([]byte("HTTP/1.1 200 OK\r\nlocation:  http://192.168.1.1:5000/rootDesc.xml \r\n\r\n"))
	if loc != "http://192.168.1.1:5000/rootDesc.xml" {
		t.Fatalf("ParseSSDPLocation = %q", loc)
	}
	if got := ParseSSDPLocation([]byte("NOTIFY * HTTP/1.1\r\nHOST: x\r\n")); got != "" {
		t.Fatalf("ParseSSDPLocation missing = %q", got)
	}

	// Description without a WAN service is rejected.
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `<root><device><serviceList><service><serviceType>urn:other</serviceType><controlURL>/x</controlURL></service></serviceList></device></root>`)
	}))
	defer ts.Close()
	bad := &UPnPClient{DescriptionURL: ts.URL, Timeout: time.Second}
	if _, err := bad.MapUDP(context.Background(), netip.MustParseAddr("192.168.1.2"), 41820, time.Hour); err == nil || !strings.Contains(err.Error(), "no WANIPConnection") {
		t.Fatalf("missing service error = %v", err)
	}
}
