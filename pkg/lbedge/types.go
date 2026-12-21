// Package lbedge integrates Fencepost with Strata's L4 traffic plane. It
// models lb-edge service registry snapshots, exposes an HTTP registry client,
// builds HTTP Host / TLS SNI routing rules, and reconciles dynamic TCP
// listeners that proxy into lb-edge without bypassing its load balancing,
// circuit breaking, drain controller, or metrics.
package lbedge

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// Service is one lb-edge allocated service from a registry snapshot.
type Service struct {
	Account      string            `json:"account,omitempty"`
	ServiceName  string            `json:"serviceName,omitempty"`
	Protocol     string            `json:"protocol,omitempty"`
	Description  string            `json:"description,omitempty"`
	ExternalPort int               `json:"externalPort,omitempty"`
	Backends     []string          `json:"backends,omitempty"`
	TLS          bool              `json:"tls,omitempty"`
	Metadata     map[string]any    `json:"metadata,omitempty"`
	Labels       map[string]string `json:"labels,omitempty"`
	Annotations  map[string]string `json:"annotations,omitempty"`
}

// Snapshot is the set of allocated lb-edge services.
type Snapshot struct {
	Services []Service `json:"services"`
}

// MarshalJSON emits a stable {"services":[...]} document.
func (s Snapshot) MarshalJSON() ([]byte, error) {
	type alias Snapshot
	if s.Services == nil {
		s.Services = []Service{}
	}
	return json.Marshal(alias(s))
}

// UnmarshalJSON accepts several lb-edge snapshot shapes: a bare service array,
// {"services":[...]}, {"services":{...}}, a single service object, or a map of
// service name to service object.
func (s *Snapshot) UnmarshalJSON(raw []byte) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		s.Services = nil
		return nil
	}
	switch trimmed[0] {
	case '[':
		svcs, err := parseServiceArray(trimmed)
		if err != nil {
			return err
		}
		s.Services = svcs
		return nil
	case '{':
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &obj); err != nil {
			return fmt.Errorf("lbedge: decode snapshot: %w", err)
		}
		topAccount := firstString(obj, "account")
		if field, ok := obj["services"]; ok {
			svcs, err := parseServicesValue(field)
			if err != nil {
				return err
			}
			if topAccount != "" {
				for i := range svcs {
					if svcs[i].Account == "" {
						svcs[i].Account = topAccount
					}
				}
			}
			s.Services = svcs
			return nil
		}
		if nested, ok := obj["snapshot"]; ok {
			var snap Snapshot
			if err := json.Unmarshal(nested, &snap); err != nil {
				return err
			}
			s.Services = snap.Services
			return nil
		}
		if looksLikeService(obj) {
			svc, err := parseServiceObject(trimmed)
			if err != nil {
				return err
			}
			s.Services = []Service{svc}
			return nil
		}
		// Map of service name -> service object.
		names := make([]string, 0, len(obj))
		for k := range obj {
			names = append(names, k)
		}
		sort.Strings(names)
		svcs := make([]Service, 0, len(names))
		for _, name := range names {
			svc, err := parseServiceObject(obj[name])
			if err != nil {
				return fmt.Errorf("lbedge: decode service %q: %w", name, err)
			}
			if svc.ServiceName == "" {
				svc.ServiceName = name
			}
			svcs = append(svcs, svc)
		}
		s.Services = svcs
		return nil
	default:
		return fmt.Errorf("lbedge: unsupported snapshot JSON")
	}
}

func parseServicesValue(raw json.RawMessage) ([]Service, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	switch trimmed[0] {
	case '[':
		return parseServiceArray(trimmed)
	case '{':
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &obj); err != nil {
			return nil, err
		}
		if looksLikeService(obj) {
			svc, err := parseServiceObject(trimmed)
			if err != nil {
				return nil, err
			}
			return []Service{svc}, nil
		}
		var snap Snapshot
		if err := json.Unmarshal(trimmed, &snap); err == nil && snap.Services != nil {
			return snap.Services, nil
		}
		names := make([]string, 0, len(obj))
		for k := range obj {
			names = append(names, k)
		}
		sort.Strings(names)
		out := make([]Service, 0, len(names))
		for _, name := range names {
			svc, err := parseServiceObject(obj[name])
			if err != nil {
				return nil, fmt.Errorf("lbedge: decode service %q: %w", name, err)
			}
			if svc.ServiceName == "" {
				svc.ServiceName = name
			}
			out = append(out, svc)
		}
		return out, nil
	default:
		return nil, fmt.Errorf("lbedge: unsupported services JSON")
	}
}

func parseServiceArray(raw json.RawMessage) ([]Service, error) {
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, fmt.Errorf("lbedge: decode services array: %w", err)
	}
	out := make([]Service, 0, len(items))
	for i, item := range items {
		svc, err := parseServiceObject(item)
		if err != nil {
			return nil, fmt.Errorf("lbedge: decode service[%d]: %w", i, err)
		}
		out = append(out, svc)
	}
	return out, nil
}

func looksLikeService(obj map[string]json.RawMessage) bool {
	for _, key := range []string{"service_name", "serviceName", "external_port", "externalPort"} {
		if _, ok := obj[key]; ok {
			return true
		}
	}
	return false
}

func (s *Service) UnmarshalJSON(raw []byte) error {
	svc, err := parseServiceObject(raw)
	if err != nil {
		return err
	}
	*s = svc
	return nil
}

func parseServiceObject(raw json.RawMessage) (Service, error) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return Service{}, err
	}
	var svc Service
	svc.Account = firstString(obj, "account")
	svc.ServiceName = firstString(obj, "service_name", "serviceName", "name")
	svc.Protocol = firstString(obj, "protocol")
	if svc.Protocol == "" {
		svc.Protocol = "tcp"
	}
	svc.Description = firstString(obj, "description")
	svc.ExternalPort = firstInt(obj, "external_port", "externalPort", "port")
	svc.Backends = parseBackends(obj["backends"])
	svc.TLS = firstBool(obj, "tls")
	if rawMeta, ok := obj["metadata"]; ok {
		_ = json.Unmarshal(rawMeta, &svc.Metadata)
	}
	if rawLabels, ok := obj["labels"]; ok {
		_ = json.Unmarshal(rawLabels, &svc.Labels)
	}
	if rawAnn, ok := obj["annotations"]; ok {
		_ = json.Unmarshal(rawAnn, &svc.Annotations)
	}
	if svc.Account == "" {
		svc.Account = metadataString(svc.Metadata, "guardian.intent/account", "account", "guardian_account")
	}
	if !svc.TLS {
		svc.TLS = metadataBool(svc.Metadata, "tls", "TLS", "lb.tls")
	}
	if svc.Account == "" {
		svc.Account = lookupStringMap(svc.Annotations, svc.Labels, "guardian.intent/account", "account")
	}
	if !svc.TLS {
		if v, ok := lookupStringMapPresent(svc.Annotations, svc.Labels, "tls", "TLS", "lb.tls"); ok {
			svc.TLS = parseBoolValue(v)
		}
	}
	return svc, nil
}

func firstString(obj map[string]json.RawMessage, keys ...string) string {
	for _, key := range keys {
		raw, ok := obj[key]
		if !ok {
			continue
		}
		var s string
		if err := json.Unmarshal(raw, &s); err == nil && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
		var n json.Number
		if err := json.Unmarshal(raw, &n); err == nil && n.String() != "" {
			return n.String()
		}
	}
	return ""
}

func firstInt(obj map[string]json.RawMessage, keys ...string) int {
	for _, key := range keys {
		raw, ok := obj[key]
		if !ok {
			continue
		}
		var n int
		if err := json.Unmarshal(raw, &n); err == nil {
			return n
		}
		var f float64
		if err := json.Unmarshal(raw, &f); err == nil {
			return int(f)
		}
		var s string
		if err := json.Unmarshal(raw, &s); err == nil {
			if v, err := strconv.Atoi(strings.TrimSpace(s)); err == nil {
				return v
			}
		}
	}
	return 0
}

func firstBool(obj map[string]json.RawMessage, keys ...string) bool {
	for _, key := range keys {
		raw, ok := obj[key]
		if !ok {
			continue
		}
		return parseBoolRaw(raw)
	}
	return false
}

func parseBoolRaw(raw json.RawMessage) bool {
	var b bool
	if err := json.Unmarshal(raw, &b); err == nil {
		return b
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return parseBoolValue(s)
	}
	return false
}

func parseBoolValue(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes", "on", "enabled":
		return true
	default:
		return false
	}
}

func parseBackends(raw json.RawMessage) []string {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	var simple []string
	if err := json.Unmarshal(raw, &simple); err == nil {
		return simple
	}
	var objects []map[string]any
	if err := json.Unmarshal(raw, &objects); err == nil {
		out := make([]string, 0, len(objects))
		for _, obj := range objects {
			addr := ""
			for _, key := range []string{"address", "addr", "url", "target", "endpoint", "host", "podIP"} {
				if v, ok := obj[key]; ok {
					if s := anyString(v); s != "" {
						addr = s
						if port, ok := obj["port"]; ok && !strings.Contains(addr, ":") {
							if p := anyString(port); p != "" {
								addr = addr + ":" + p
							}
						}
						break
					}
				}
			}
			if addr != "" {
				out = append(out, addr)
			}
		}
		return out
	}
	return nil
}

func anyString(v any) string {
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t)
	case json.Number:
		return t.String()
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(t)
	default:
		return ""
	}
}

func metadataString(meta map[string]any, keys ...string) string {
	for _, key := range keys {
		if v, ok := meta[key]; ok {
			if s := anyString(v); s != "" {
				return s
			}
		}
	}
	return ""
}

func metadataBool(meta map[string]any, keys ...string) bool {
	for _, key := range keys {
		if v, ok := meta[key]; ok {
			switch t := v.(type) {
			case bool:
				return t
			case string:
				return parseBoolValue(t)
			}
		}
	}
	return false
}

func lookupStringMap(annotations, labels map[string]string, keys ...string) string {
	v, _ := lookupStringMapPresent(annotations, labels, keys...)
	return v
}

func lookupStringMapPresent(annotations, labels map[string]string, keys ...string) (string, bool) {
	for _, key := range keys {
		if v, ok := annotations[key]; ok {
			return strings.TrimSpace(v), true
		}
		if v, ok := labels[key]; ok {
			return strings.TrimSpace(v), true
		}
	}
	return "", false
}

// FilterAccount returns a copy containing only services for account. An empty
// account keeps every service.
func (s Snapshot) FilterAccount(account string) Snapshot {
	out := Snapshot{Services: make([]Service, 0, len(s.Services))}
	account = strings.TrimSpace(account)
	for _, svc := range s.Services {
		if account != "" && !strings.EqualFold(strings.TrimSpace(svc.Account), account) {
			continue
		}
		out.Services = append(out.Services, svc)
	}
	return out
}

// Valid reports whether the service has a usable TCP port.
func (s Service) Valid() bool {
	if s.ExternalPort < 1 || s.ExternalPort > 65535 {
		return false
	}
	return !strings.EqualFold(strings.TrimSpace(s.Protocol), "udp")
}

// Hostnames returns the Strata MagicDNS convenience names for the service:
// <external_port>.lb.strata.local and <service_name>.lb.strata.local.
func (s Service) Hostnames() []string {
	out := make([]string, 0, 2)
	if s.ExternalPort > 0 {
		out = append(out, fmt.Sprintf("%d.lb.strata.local", s.ExternalPort))
	}
	if name := strings.ToLower(strings.TrimSpace(s.ServiceName)); name != "" {
		out = append(out, name+".lb.strata.local")
	}
	return out
}
