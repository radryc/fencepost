package nat

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

const ssdpIGDAddress = "239.255.255.250:1900"

// UPnPClient maps UDP ports via a UPnP IGD (WANIPConnection/WANPPPConnection).
type UPnPClient struct {
	// DescriptionURL overrides SSDP discovery; when empty the client performs
	// SSDP M-SEARCH discovery on the local network.
	DescriptionURL string
	HTTPClient     *http.Client
	Timeout        time.Duration
}

func (c *UPnPClient) timeout() time.Duration {
	if c.Timeout > 0 {
		return c.Timeout
	}
	return 3 * time.Second
}

func (c *UPnPClient) httpClient() *http.Client {
	if c.HTTPClient != nil {
		return c.HTTPClient
	}
	return &http.Client{Timeout: c.timeout()}
}

// ParseSSDPLocation extracts the LOCATION header from an SSDP response.
func ParseSSDPLocation(data []byte) string {
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if len(line) >= 9 && strings.EqualFold(line[:9], "location:") {
			return strings.TrimSpace(line[9:])
		}
	}
	return ""
}

// DiscoverUPnPLocations performs SSDP M-SEARCH for IGD devices and returns
// unique description URLs.
func DiscoverUPnPLocations(ctx context.Context, timeout time.Duration) ([]string, error) {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	pc, err := net.ListenPacket("udp4", "0.0.0.0:0")
	if err != nil {
		return nil, err
	}
	defer pc.Close()
	deadline := time.Now().Add(timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = pc.SetDeadline(deadline)
	msg := "M-SEARCH * HTTP/1.1\r\n" +
		"HOST: 239.255.255.250:1900\r\n" +
		"MAN: \"ssdp:discover\"\r\n" +
		"MX: 2\r\n" +
		"ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n"
	dst := net.UDPAddrFromAddrPort(netip.MustParseAddrPort(ssdpIGDAddress))
	if _, err := pc.WriteTo([]byte(msg), dst); err != nil {
		return nil, fmt.Errorf("upnp: send SSDP M-SEARCH: %w", err)
	}
	seen := make(map[string]bool)
	var out []string
	buf := make([]byte, 4096)
	for {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				break
			}
			return out, err
		}
		loc := ParseSSDPLocation(buf[:n])
		if loc == "" || seen[loc] {
			continue
		}
		seen[loc] = true
		out = append(out, loc)
	}
	return out, nil
}

type upnpService struct {
	serviceType string
	controlURL  string // absolute URL
}

func (c *UPnPClient) resolveService(ctx context.Context) (*upnpService, error) {
	locations := []string{}
	if strings.TrimSpace(c.DescriptionURL) != "" {
		locations = []string{strings.TrimSpace(c.DescriptionURL)}
	} else {
		var err error
		locations, err = DiscoverUPnPLocations(ctx, c.timeout())
		if err != nil {
			return nil, err
		}
		if len(locations) == 0 {
			return nil, errors.New("upnp: no IGD device discovered via SSDP")
		}
	}
	var lastErr error
	for _, loc := range locations {
		srv, err := c.resolveServiceAt(ctx, loc)
		if err == nil {
			return srv, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("upnp: no IGD service found")
	}
	return nil, lastErr
}

func (c *UPnPClient) resolveServiceAt(ctx context.Context, location string) (*upnpService, error) {
	base, err := url.Parse(location)
	if err != nil || (base.Scheme != "http" && base.Scheme != "https") {
		return nil, fmt.Errorf("upnp: invalid description URL %q", location)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, location, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("upnp: fetch description %s: %w", location, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("upnp: description %s returned HTTP %d", location, resp.StatusCode)
	}
	srv, err := parseIGDDescription(body)
	if err != nil {
		return nil, err
	}
	ref, err := url.Parse(srv.controlURL)
	if err != nil {
		return nil, fmt.Errorf("upnp: invalid control URL %q", srv.controlURL)
	}
	srv.controlURL = base.ResolveReference(ref).String()
	return srv, nil
}

func parseIGDDescription(data []byte) (*upnpService, error) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	var best *upnpService
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("upnp: parse description XML: %w", err)
		}
		se, ok := tok.(xml.StartElement)
		if !ok || se.Name.Local != "service" {
			continue
		}
		var svc struct {
			ServiceType string `xml:"serviceType"`
			ControlURL  string `xml:"controlURL"`
		}
		if err := dec.DecodeElement(&svc, &se); err != nil {
			return nil, fmt.Errorf("upnp: parse service: %w", err)
		}
		if !strings.Contains(svc.ServiceType, "WANIPConnection") && !strings.Contains(svc.ServiceType, "WANPPPConnection") {
			continue
		}
		if svc.ControlURL == "" {
			continue
		}
		cand := &upnpService{serviceType: svc.ServiceType, controlURL: svc.ControlURL}
		if best == nil || (strings.Contains(svc.ServiceType, "WANIPConnection") && !strings.Contains(best.serviceType, "WANIPConnection")) {
			best = cand
		}
	}
	if best == nil {
		return nil, errors.New("upnp: IGD description has no WANIPConnection or WANPPPConnection service")
	}
	return best, nil
}

// MapUDP creates or renews a UDP mapping via the discovered IGD.
func (c *UPnPClient) MapUDP(ctx context.Context, internalClient netip.Addr, internalPort uint16, lifetime time.Duration) (*Mapping, error) {
	if internalClient.Unmap().Is4() == false {
		return nil, errors.New("upnp: internal client must be an IPv4 address")
	}
	if internalPort == 0 {
		return nil, errors.New("upnp: internal port is required")
	}
	srv, err := c.resolveService(ctx)
	if err != nil {
		return nil, err
	}
	secs := uint32(lifetime / time.Second)
	if secs == 0 {
		secs = 3600
	}
	extStr, err := c.getExternalIP(ctx, srv)
	if err != nil {
		return nil, err
	}
	extIP, err := netip.ParseAddr(strings.TrimSpace(extStr))
	if err != nil {
		return nil, fmt.Errorf("upnp: invalid external IP %q", extStr)
	}
	inner := fmt.Sprintf(
		"<NewRemoteHost></NewRemoteHost>"+
			"<NewExternalPort>%d</NewExternalPort>"+
			"<NewProtocol>UDP</NewProtocol>"+
			"<NewInternalPort>%d</NewInternalPort>"+
			"<NewInternalClient>%s</NewInternalClient>"+
			"<NewEnabled>1</NewEnabled>"+
			"<NewPortMappingDescription>fencepost</NewPortMappingDescription>"+
			"<NewLeaseDuration>%d</NewLeaseDuration>",
		internalPort, internalPort, internalClient.Unmap().String(), secs)
	if _, err := c.soapCall(ctx, srv, "AddPortMapping", inner); err != nil {
		return nil, err
	}
	return &Mapping{
		Method:       "upnp",
		Protocol:     "udp",
		InternalPort: internalPort,
		ExternalPort: internalPort,
		ExternalAddr: extIP.Unmap(),
		Lifetime:     time.Duration(secs) * time.Second,
	}, nil
}

// UnmapUDP deletes the UDP mapping via the discovered IGD.
func (c *UPnPClient) UnmapUDP(ctx context.Context, _ netip.Addr, internalPort uint16) error {
	if internalPort == 0 {
		return nil
	}
	srv, err := c.resolveService(ctx)
	if err != nil {
		return err
	}
	inner := fmt.Sprintf(
		"<NewRemoteHost></NewRemoteHost>"+
			"<NewExternalPort>%d</NewExternalPort>"+
			"<NewProtocol>UDP</NewProtocol>",
		internalPort)
	_, err = c.soapCall(ctx, srv, "DeletePortMapping", inner)
	return err
}

func (c *UPnPClient) getExternalIP(ctx context.Context, srv *upnpService) (string, error) {
	resp, err := c.soapCall(ctx, srv, "GetExternalIPAddress", "")
	if err != nil {
		return "", err
	}
	return xmlElementText(resp, "NewExternalIPAddress"), nil
}

func (c *UPnPClient) soapCall(ctx context.Context, srv *upnpService, action, inner string) ([]byte, error) {
	body := fmt.Sprintf(`<?xml version="1.0"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">
<s:Body><u:%s xmlns:u="%s">%s</u:%s></s:Body></s:Envelope>`, action, srv.serviceType, inner, action)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, srv.controlURL, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", `text/xml; charset="utf-8"`)
	req.Header.Set("SOAPAction", fmt.Sprintf(`"%s#%s"`, srv.serviceType, action))
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("upnp: SOAP %s: %w", action, err)
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("upnp: SOAP %s returned HTTP %d: %s", action, resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	return respBody, nil
}

func xmlElementText(data []byte, local string) string {
	dec := xml.NewDecoder(bytes.NewReader(data))
	for {
		tok, err := dec.Token()
		if err != nil {
			return ""
		}
		if se, ok := tok.(xml.StartElement); ok && se.Name.Local == local {
			var text string
			if err := dec.DecodeElement(&text, &se); err == nil {
				return strings.TrimSpace(text)
			}
			return ""
		}
	}
}
