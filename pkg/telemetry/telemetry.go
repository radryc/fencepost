// Package telemetry exports fencepostd health metrics using OTLP/HTTP JSON
// (OpenTelemetry Protocol) for Doctor and observability integrations.
package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/radryc/fencepost/pkg/api"
)

// Exporter sends OTLP/HTTP JSON metrics to an OpenTelemetry-compatible
// collector endpoint.
type Exporter struct {
	Endpoint    string
	HTTPClient  *http.Client
	ServiceName string
	Version     string
}

func (e *Exporter) endpointURL() string {
	base := strings.TrimSpace(e.Endpoint)
	if base == "" {
		return ""
	}
	u, err := url.Parse(base)
	if err != nil {
		return base
	}
	if u.Path == "" || u.Path == "/" {
		u.Path = "/v1/metrics"
	}
	return u.String()
}

func (e *Exporter) httpClient() *http.Client {
	if e.HTTPClient != nil {
		return e.HTTPClient
	}
	return &http.Client{Timeout: 10 * time.Second}
}

type otlpValue struct {
	StringValue *string `json:"stringValue,omitempty"`
	IntValue    *string `json:"intValue,omitempty"`
}

type otlpAttribute struct {
	Key   string    `json:"key"`
	Value otlpValue `json:"value"`
}

type otlpDataPoint struct {
	Attributes   []otlpAttribute `json:"attributes,omitempty"`
	TimeUnixNano string          `json:"timeUnixNano"`
	AsInt        *string         `json:"asInt,omitempty"`
	AsDouble     *float64        `json:"asDouble,omitempty"`
}

type otlpGauge struct {
	DataPoints []otlpDataPoint `json:"dataPoints"`
}

type otlpMetric struct {
	Name  string    `json:"name"`
	Gauge otlpGauge `json:"gauge"`
}

type otlpScopeMetrics struct {
	Scope   map[string]any `json:"scope"`
	Metrics []otlpMetric   `json:"metrics"`
}

type otlpResourceMetrics struct {
	Resource     map[string]any     `json:"resource"`
	ScopeMetrics []otlpScopeMetrics `json:"scopeMetrics"`
}

type otlpRequest struct {
	ResourceMetrics []otlpResourceMetrics `json:"resourceMetrics"`
}

func attrString(k, v string) otlpAttribute {
	return otlpAttribute{Key: k, Value: otlpValue{StringValue: &v}}
}

func attrInt(k string, v int64) otlpAttribute {
	s := strconv.FormatInt(v, 10)
	return otlpAttribute{Key: k, Value: otlpValue{IntValue: &s}}
}

func intPoint(now string, v int64, attrs ...otlpAttribute) otlpDataPoint {
	s := strconv.FormatInt(v, 10)
	return otlpDataPoint{Attributes: attrs, TimeUnixNano: now, AsInt: &s}
}

func doublePoint(now string, v float64, attrs ...otlpAttribute) otlpDataPoint {
	return otlpDataPoint{Attributes: attrs, TimeUnixNano: now, AsDouble: &v}
}

func gauge(name string, points []otlpDataPoint) otlpMetric {
	return otlpMetric{Name: name, Gauge: otlpGauge{DataPoints: points}}
}

// BuildMetrics converts daemon status into the OTLP JSON metrics payload.
func (e *Exporter) BuildMetrics(st *api.DaemonStatus, now time.Time) *otlpRequest {
	nowStr := strconv.FormatInt(now.UnixNano(), 10)
	service := e.ServiceName
	if service == "" {
		service = "fencepostd"
	}
	version := e.Version
	if version == "" {
		version = st.Version
	}
	resourceAttrs := []otlpAttribute{
		attrString("service.name", service),
		attrString("service.version", version),
	}
	if st.NodeID != "" {
		resourceAttrs = append(resourceAttrs, attrString("fencepost.node.id", st.NodeID))
	}
	if st.TenantID != "" {
		resourceAttrs = append(resourceAttrs, attrString("fencepost.tenant.id", st.TenantID))
	}
	boolInt := func(b bool) int64 {
		if b {
			return 1
		}
		return 0
	}
	metrics := []otlpMetric{
		gauge("fencepost.enrolled", []otlpDataPoint{intPoint(nowStr, boolInt(st.Enrolled))}),
		gauge("fencepost.connected", []otlpDataPoint{intPoint(nowStr, boolInt(st.Connected))}),
		gauge("fencepost.revoked", []otlpDataPoint{intPoint(nowStr, boolInt(st.Revoked))}),
		gauge("fencepost.peers", []otlpDataPoint{intPoint(nowStr, int64(st.Peers))}),
		gauge("fencepost.mesh.running", []otlpDataPoint{intPoint(nowStr, boolInt(st.MeshRunning))}),
		gauge("fencepost.data_plane.active", []otlpDataPoint{intPoint(nowStr, boolInt(st.DataPlaneActive))}),
		gauge("fencepost.data_plane.peers", []otlpDataPoint{intPoint(nowStr, int64(st.DataPlanePeers))}),
		gauge("fencepost.pending_punches", []otlpDataPoint{intPoint(nowStr, int64(st.PendingPunches))}),
		gauge("fencepost.fast_polling", []otlpDataPoint{intPoint(nowStr, boolInt(st.FastPolling))}),
		gauge("fencepost.dns.running", []otlpDataPoint{intPoint(nowStr, boolInt(st.DNSRunning))}),
		gauge("fencepost.dns.config_error", []otlpDataPoint{intPoint(nowStr, boolInt(st.DNSConfigError != ""))}),
		gauge("fencepost.os_config_error", []otlpDataPoint{intPoint(nowStr, boolInt(st.OSConfigError != ""))}),
	}
	if st.LastHeartbeat != nil {
		metrics = append(metrics, gauge("fencepost.heartbeat.age_seconds", []otlpDataPoint{
			doublePoint(nowStr, now.Sub(*st.LastHeartbeat).Seconds()),
		}))
	}
	if st.LastSync != nil {
		metrics = append(metrics, gauge("fencepost.netmap.age_seconds", []otlpDataPoint{
			doublePoint(nowStr, now.Sub(*st.LastSync).Seconds()),
		}))
	}
	peerRTT := make([]otlpDataPoint, 0, len(st.PeerList))
	peerConnected := make([]otlpDataPoint, 0, len(st.PeerList))
	for _, p := range st.PeerList {
		pathType := p.Path
		if pathType == "" {
			pathType = "none"
		}
		attrs := []otlpAttribute{
			attrString("fencepost.peer.id", p.ID),
			attrString("fencepost.peer.hostname", p.Hostname),
			attrString("fencepost.path.type", pathType),
		}
		peerRTT = append(peerRTT, doublePoint(nowStr, float64(p.RTTMs), attrs...))
		hasPath := int64(0)
		if p.Path != "" {
			hasPath = 1
		}
		peerConnected = append(peerConnected, intPoint(nowStr, hasPath, attrs...))
	}
	if len(peerRTT) > 0 {
		metrics = append(metrics, gauge("fencepost.peer.rtt_ms", peerRTT))
		metrics = append(metrics, gauge("fencepost.peer.direct_path", peerConnected))
	}
	req := &otlpRequest{}
	req.ResourceMetrics = []otlpResourceMetrics{{
		Resource: map[string]any{"attributes": resourceAttrs},
		ScopeMetrics: []otlpScopeMetrics{{
			Scope:   map[string]any{"name": "fencepostd", "version": version},
			Metrics: metrics,
		}},
	}}
	return req
}

// Export sends the current daemon metrics to the configured OTLP endpoint.
func (e *Exporter) Export(ctx context.Context, st *api.DaemonStatus, now time.Time) error {
	url := e.endpointURL()
	if url == "" {
		return nil
	}
	payload, err := json.Marshal(e.BuildMetrics(st, now))
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := e.httpClient().Do(req)
	if err != nil {
		return fmt.Errorf("telemetry: export to %s: %w", url, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("telemetry: collector returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}
