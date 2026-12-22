package lbedge

import (
	"strconv"
	"strings"
	"sync"
)

const lbHostSuffix = ".lb.strata.local"

// Router maps Strata HTTP Host names and TLS SNI names to allocated lb-edge
// services.
type Router struct {
	mu      sync.RWMutex
	byPort  map[int]Service
	byName  map[string]Service
	byIndex []Service
}

// NewRouter creates an empty router.
func NewRouter() *Router {
	return &Router{
		byPort: make(map[int]Service),
		byName: make(map[string]Service),
	}
}

// Update replaces the router's service index.
func (r *Router) Update(services []Service) {
	byPort := make(map[int]Service)
	byName := make(map[string]Service)
	byIndex := make([]Service, 0, len(services))
	for _, svc := range services {
		if !svc.Valid() {
			continue
		}
		svcCopy := svc
		svcCopy.Backends = append([]string(nil), svc.Backends...)
		byPort[svcCopy.ExternalPort] = svcCopy
		if name := strings.ToLower(strings.TrimSpace(svcCopy.ServiceName)); name != "" {
			byName[name] = svcCopy
		}
		byIndex = append(byIndex, svcCopy)
	}
	r.mu.Lock()
	r.byPort = byPort
	r.byName = byName
	r.byIndex = byIndex
	r.mu.Unlock()
}

// Services returns a copy of the indexed services.
func (r *Router) Services() []Service {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Service, len(r.byIndex))
	copy(out, r.byIndex)
	return out
}

// ByPort looks up an allocated lb-edge service by external port.
func (r *Router) ByPort(port int) (Service, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	svc, ok := r.byPort[port]
	return svc, ok
}

// MatchHost maps an HTTP Host header (<port>.lb.strata.local or
// <service_name>.lb.strata.local) to an lb-edge service.
func (r *Router) MatchHost(host string) (Service, bool) {
	host = normalizeHost(host)
	if !strings.HasSuffix(host, lbHostSuffix) {
		return Service{}, false
	}
	label := strings.TrimSuffix(host, lbHostSuffix)
	if label == "" || strings.Contains(label, ".") {
		return Service{}, false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if port, err := strconv.Atoi(label); err == nil {
		svc, ok := r.byPort[port]
		return svc, ok
	}
	svc, ok := r.byName[label]
	return svc, ok
}

// MatchSNI maps a TLS SNI hostname to an lb-edge service only when the
// snapshot flags that route as TLS-enabled; otherwise callers fall through to
// the cluster Ingress controller.
func (r *Router) MatchSNI(host string) (Service, bool) {
	svc, ok := r.MatchHost(host)
	if !ok || !svc.TLS {
		return Service{}, false
	}
	return svc, true
}

func normalizeHost(host string) string {
	host = strings.TrimSpace(strings.ToLower(host))
	if i := strings.LastIndex(host, ":"); i > 0 && !strings.Contains(host[i+1:], "]") {
		// Strip a trailing :port when present; bracket IPv6 literals are not
		// strata Host names anyway.
		if _, err := strconv.Atoi(host[i+1:]); err == nil {
			host = host[:i]
		}
	}
	return strings.TrimSuffix(host, ".")
}
