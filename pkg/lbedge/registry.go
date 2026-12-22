package lbedge

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const maxRegistryResponseBytes = 8 << 20

// RegistryClient polls lb-edge's registry HTTP API (GET /services).
type RegistryClient struct {
	BaseURL string
	Token   string
	HTTP    *http.Client
}

// NewRegistryClient creates a registry client for baseURL. baseURL may be the
// lb-edge base address (for example http://lb-edge:18081) or the full
// /services endpoint.
func NewRegistryClient(baseURL, token string, hc *http.Client) *RegistryClient {
	if hc == nil {
		hc = &http.Client{Timeout: 10 * time.Second}
	}
	return &RegistryClient{
		BaseURL: strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		Token:   strings.TrimSpace(token),
		HTTP:    hc,
	}
}

// ServicesURL returns the /services endpoint for baseURL.
func ServicesURL(baseURL string) string {
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if baseURL == "" {
		return ""
	}
	u, err := url.Parse(baseURL)
	if err == nil {
		if strings.HasSuffix(strings.TrimRight(u.Path, "/"), "/services") || u.Path == "/services" {
			return baseURL
		}
	}
	if strings.HasSuffix(baseURL, "/services") {
		return baseURL
	}
	return baseURL + "/services"
}

// ListServices fetches and decodes the current lb-edge snapshot.
func (c *RegistryClient) ListServices(ctx context.Context) (*Snapshot, error) {
	endpoint := ServicesURL(c.BaseURL)
	if endpoint == "" {
		return nil, fmt.Errorf("lbedge: registry URL is empty")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 10 * time.Second}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("lbedge: fetch %s: %w", endpoint, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxRegistryResponseBytes))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(raw))
		if len(msg) > 200 {
			msg = msg[:200] + "..."
		}
		if msg == "" {
			msg = http.StatusText(resp.StatusCode)
		}
		return nil, fmt.Errorf("lbedge: registry returned HTTP %d: %s", resp.StatusCode, msg)
	}
	var snap Snapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return nil, fmt.Errorf("lbedge: decode registry snapshot from %s: %w", endpoint, err)
	}
	return &snap, nil
}
