package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/radryc/fencepost/pkg/api"
	"github.com/radryc/fencepost/pkg/auth"
	"github.com/radryc/fencepost/pkg/keys"
)

const maxResponseBytes = 8 << 20

// Client talks to a Fencepost control plane using a node's MachineKey.
type Client struct {
	BaseURL string
	HTTP    *http.Client
	ID      *keys.Identity
	now     func() time.Time
}

// New builds a control-plane client for baseURL. id may be nil for unsigned
// calls such as registration.
func New(baseURL string, id *keys.Identity) *Client {
	return &Client{
		BaseURL: normalizeControlURL(baseURL),
		HTTP:    &http.Client{Timeout: 20 * time.Second},
		ID:      id,
		now:     func() time.Time { return time.Now().UTC() },
	}
}

// Discover fetches https://<input>/.well-known/fencepost and returns the
// document plus the effective API base URL.
func Discover(ctx context.Context, input string, hc *http.Client) (*api.WellKnown, string, error) {
	input = strings.TrimSpace(input)
	if input == "" {
		return nil, "", errors.New("server domain is empty")
	}
	if !strings.Contains(input, "://") {
		input = "https://" + input
	}
	u, err := url.Parse(input)
	if err != nil {
		return nil, "", fmt.Errorf("parse server address: %w", err)
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return nil, "", errors.New("server address must use https:// (or http:// for local development)")
	}
	if u.Host == "" {
		return nil, "", errors.New("server address is missing a host")
	}
	if hc == nil {
		hc = &http.Client{Timeout: 15 * time.Second}
	}
	discoveryURL := u.Scheme + "://" + u.Host + "/.well-known/fencepost"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, discoveryURL, nil)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("contact %s: %w", discoveryURL, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, "", err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, "", decodeAPIError(resp.StatusCode, raw)
	}
	var wk api.WellKnown
	if err := json.Unmarshal(raw, &wk); err != nil {
		return nil, "", fmt.Errorf("decode well-known document: %w", err)
	}
	apiBase := normalizeControlURL(wk.APIURL)
	if apiBase == "" {
		apiBase = u.Scheme + "://" + u.Host
	}
	if err := validateControlURL(apiBase); err != nil {
		return nil, "", fmt.Errorf("well-known apiUrl: %w", err)
	}
	return &wk, apiBase, nil
}

// StartDeviceAuth begins a browser-assisted device login for this node's
// MachineKey.
func (c *Client) StartDeviceAuth(ctx context.Context, machineKey string) (*api.DeviceAuthStartResponse, error) {
	body, err := json.Marshal(api.DeviceAuthStartRequest{MachineKey: machineKey})
	if err != nil {
		return nil, err
	}
	var out api.DeviceAuthStartResponse
	if _, _, err := c.do(ctx, http.MethodPost, "/v1/auth/device/start", "", body, false, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// PollDeviceAuth polls the device login status using the node's MachineKey
// signature. Once approved, EnrollmentToken can be passed to Register.
func (c *Client) PollDeviceAuth(ctx context.Context, deviceCode string) (*api.DeviceAuthPollResponse, error) {
	body, err := json.Marshal(api.DeviceAuthPollRequest{DeviceCode: deviceCode})
	if err != nil {
		return nil, err
	}
	var out api.DeviceAuthPollResponse
	if _, _, err := c.do(ctx, http.MethodPost, "/v1/auth/device/poll", "", body, true, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Register enrolls or refreshes a node. Enrollment uses an invite token,
// auth key, or device-login enrollment grant in the request body.
func (c *Client) Register(ctx context.Context, req *api.RegisterRequest) (*api.RegisterResponse, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	var out api.RegisterResponse
	if _, _, err := c.do(ctx, http.MethodPost, "/v1/nodes/register", "", body, false, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetMap conditionally fetches the node's netmap. When etag matches the
// server's cached snapshot it returns (nil, etag, nil) for HTTP 304.
func (c *Client) GetMap(ctx context.Context, tenantID, nodeID, etag string) (*api.Netmap, string, error) {
	headers := map[string]string{}
	if etag != "" {
		headers["If-None-Match"] = `"` + strings.Trim(etag, `"`) + `"`
	}
	path := fmt.Sprintf("/v1/tenants/%s/nodes/%s/map", url.PathEscape(tenantID), url.PathEscape(nodeID))
	var nm api.Netmap
	status, respHeaders, err := c.do(ctx, http.MethodGet, path, "", nil, true, headers, &nm)
	if err != nil {
		return nil, etag, err
	}
	if status == http.StatusNotModified {
		if h := strings.Trim(respHeaders.Get("ETag"), `"`); h != "" {
			etag = h
		}
		return nil, etag, nil
	}
	if h := strings.Trim(respHeaders.Get("ETag"), `"`); h != "" {
		etag = h
	} else if nm.ETag != "" {
		etag = nm.ETag
	}
	return &nm, etag, nil
}

// Heartbeat updates presence and pops pending punch signals.
func (c *Client) Heartbeat(ctx context.Context, tenantID, nodeID string, req api.HeartbeatRequest) (*api.HeartbeatResponse, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	path := fmt.Sprintf("/v1/tenants/%s/nodes/%s/heartbeat", url.PathEscape(tenantID), url.PathEscape(nodeID))
	var out api.HeartbeatResponse
	if _, _, err := c.do(ctx, http.MethodPost, path, "", body, true, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// UpdateEndpoints publishes the node's LAN/WAN UDP candidates.
func (c *Client) UpdateEndpoints(ctx context.Context, tenantID, nodeID string, endpoints []string) (*api.EndpointsResponse, error) {
	if endpoints == nil {
		endpoints = []string{}
	}
	body, err := json.Marshal(api.EndpointsRequest{Endpoints: endpoints})
	if err != nil {
		return nil, err
	}
	path := fmt.Sprintf("/v1/tenants/%s/nodes/%s/endpoints", url.PathEscape(tenantID), url.PathEscape(nodeID))
	var out api.EndpointsResponse
	if _, _, err := c.do(ctx, http.MethodPost, path, "", body, true, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Punch posts a rendezvous signal to a target peer.
func (c *Client) Punch(ctx context.Context, tenantID, targetID string, req api.PunchRequest) (*api.PunchResponse, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	path := fmt.Sprintf("/v1/tenants/%s/nodes/%s/punch", url.PathEscape(tenantID), url.PathEscape(targetID))
	var out api.PunchResponse
	if _, _, err := c.do(ctx, http.MethodPost, path, "", body, true, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteNode revokes the caller's node using its MachineKey signature.
func (c *Client) DeleteNode(ctx context.Context, tenantID, nodeID string) error {
	path := fmt.Sprintf("/v1/tenants/%s/nodes/%s", url.PathEscape(tenantID), url.PathEscape(nodeID))
	_, _, err := c.do(ctx, http.MethodDelete, path, "", nil, true, nil, nil)
	return err
}

func (c *Client) do(ctx context.Context, method, path, query string, body []byte, signed bool, headers map[string]string, out any) (int, http.Header, error) {
	full := c.BaseURL + path
	if query != "" {
		full += "?" + query
	}
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, full, reader)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if signed {
		if c.ID == nil {
			return 0, nil, errors.New("client identity is required for signed requests")
		}
		ts := c.now().UTC().Format(time.RFC3339Nano)
		nonce, err := auth.NewNonce()
		if err != nil {
			return 0, nil, err
		}
		sig := auth.Sign(c.ID.MachineKey(), method, req.URL.Path, req.URL.RawQuery, ts, nonce, body)
		req.Header.Set(auth.HeaderNodeID, c.ID.NodeID)
		req.Header.Set(auth.HeaderTimestamp, ts)
		req.Header.Set(auth.HeaderNonce, nonce)
		req.Header.Set(auth.HeaderSignature, sig)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return resp.StatusCode, resp.Header, err
	}
	if resp.StatusCode == http.StatusNotModified {
		return resp.StatusCode, resp.Header, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, resp.Header, decodeAPIError(resp.StatusCode, raw)
	}
	if out != nil && len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return resp.StatusCode, resp.Header, fmt.Errorf("decode response from %s %s: %w", method, path, err)
		}
	}
	return resp.StatusCode, resp.Header, nil
}

func decodeAPIError(status int, raw []byte) error {
	var apiErr api.Error
	if err := json.Unmarshal(raw, &apiErr); err == nil && (apiErr.Code != "" || apiErr.Message != "") {
		apiErr.Status = status
		if apiErr.Code == "" {
			apiErr.Code = "http_error"
		}
		return &apiErr
	}
	msg := strings.TrimSpace(string(raw))
	if len(msg) > 200 {
		msg = msg[:200] + "..."
	}
	if msg == "" {
		msg = http.StatusText(status)
	}
	return &api.Error{Status: status, Code: "http_error", Message: fmt.Sprintf("control plane returned HTTP %d: %s", status, msg)}
}
