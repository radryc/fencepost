package nat

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"
)

// PortMapper opens a UDP port mapping on a gateway and can revert it.
type PortMapper interface {
	MapUDP(ctx context.Context, internalClient netip.Addr, internalPort uint16, lifetime time.Duration) (*Mapping, error)
	UnmapUDP(ctx context.Context, internalClient netip.Addr, internalPort uint16) error
}

// ActiveMapping is a mapping together with the mapper that established it.
type ActiveMapping struct {
	Mapping
	mapper         PortMapper
	InternalClient netip.Addr
}

// ExternalEndpoint returns the external ip:port advertised by the mapping.
func (a *ActiveMapping) ExternalEndpoint() (netip.AddrPort, bool) {
	if a == nil {
		return netip.AddrPort{}, false
	}
	return a.Mapping.ExternalEndpoint()
}

// Close removes the port mapping on its gateway.
func (a *ActiveMapping) Close(ctx context.Context) error {
	if a == nil || a.mapper == nil {
		return nil
	}
	return a.mapper.UnmapUDP(ctx, a.InternalClient, a.Mapping.InternalPort)
}

// NATPMPMapper adapts NATPMPClient to PortMapper.
type NATPMPMapper struct {
	Gateway netip.Addr
	Port    uint16
	Timeout time.Duration
}

// MapUDP creates a NAT-PMP UDP mapping.
func (m *NATPMPMapper) MapUDP(ctx context.Context, _ netip.Addr, internalPort uint16, lifetime time.Duration) (*Mapping, error) {
	c := &NATPMPClient{Gateway: m.Gateway, Port: m.Port, Timeout: m.Timeout}
	return c.MapUDP(ctx, internalPort, lifetime)
}

// UnmapUDP removes a NAT-PMP UDP mapping.
func (m *NATPMPMapper) UnmapUDP(ctx context.Context, _ netip.Addr, internalPort uint16) error {
	c := &NATPMPClient{Gateway: m.Gateway, Port: m.Port, Timeout: m.Timeout}
	return c.UnmapUDP(ctx, internalPort)
}

// AutoMapper tries NAT-PMP on the default gateway first, then UPnP IGD
// discovery/SOAP. Test hooks allow overriding gateway and discovery behavior.
type AutoMapper struct {
	Gateway        func(ctx context.Context) (netip.Addr, error)
	DiscoverUPnP   func(ctx context.Context, timeout time.Duration) ([]string, error)
	DescriptionURL string // test override: skip SSDP and use this description URL
	NATPMPPort     uint16 // override NAT-PMP UDP port (default 5351)
	Timeout        time.Duration
	DisableNATPMP  bool
	DisableUPnP    bool
}

func (a *AutoMapper) timeout() time.Duration {
	if a != nil && a.Timeout > 0 {
		return a.Timeout
	}
	return 2 * time.Second
}

// OpenMapping establishes a UDP mapping using NAT-PMP or UPnP.
func (a *AutoMapper) OpenMapping(ctx context.Context, internalClient netip.Addr, internalPort uint16, lifetime time.Duration) (*ActiveMapping, error) {
	if internalPort == 0 {
		return nil, errors.New("nat: internal port is required")
	}
	var errs []error
	if a == nil || !a.DisableNATPMP {
		var gw netip.Addr
		var err error
		if a != nil && a.Gateway != nil {
			gw, err = a.Gateway(ctx)
		} else {
			gw, err = DefaultGateway(ctx)
		}
		if err == nil && gw.IsValid() && gw.Unmap().Is4() {
			mapper := &NATPMPMapper{Gateway: gw.Unmap(), Port: a.NATPMPPort, Timeout: a.timeout()}
			if m, err := mapper.MapUDP(ctx, internalClient, internalPort, lifetime); err == nil {
				return &ActiveMapping{Mapping: *m, mapper: mapper, InternalClient: internalClient}, nil
			} else {
				errs = append(errs, fmt.Errorf("natpmp: %w", err))
			}
		} else if err != nil {
			errs = append(errs, fmt.Errorf("gateway: %w", err))
		}
	}
	if a == nil || !a.DisableUPnP {
		locations := []string{}
		if a != nil && a.DescriptionURL != "" {
			locations = []string{a.DescriptionURL}
		} else {
			discover := DiscoverUPnPLocations
			if a != nil && a.DiscoverUPnP != nil {
				discover = a.DiscoverUPnP
			}
			locs, err := discover(ctx, a.timeout())
			if err != nil {
				errs = append(errs, fmt.Errorf("upnp discovery: %w", err))
			} else {
				locations = locs
			}
		}
		for _, loc := range locations {
			client := &UPnPClient{DescriptionURL: loc, Timeout: a.timeout()}
			if m, err := client.MapUDP(ctx, internalClient, internalPort, lifetime); err == nil {
				return &ActiveMapping{Mapping: *m, mapper: client, InternalClient: internalClient}, nil
			} else {
				errs = append(errs, fmt.Errorf("upnp %s: %w", loc, err))
			}
		}
	}
	if len(errs) == 0 {
		return nil, errors.New("nat: no port mapping method succeeded")
	}
	return nil, fmt.Errorf("nat: automatic port mapping failed: %v", errors.Join(errs...))
}
