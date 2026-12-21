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
)

// AdminClient calls the control plane's platform-admin management API using a
// bearer token (--admin-token / FENCEPOST_ADMIN_TOKEN).
type AdminClient struct {
	BaseURL string
	Token   string
	HTTP    *http.Client
}

// NewAdmin builds an admin API client for baseURL.
func NewAdmin(baseURL, token string) *AdminClient {
	return &AdminClient{
		BaseURL: normalizeControlURL(baseURL),
		Token:   strings.TrimSpace(token),
		HTTP:    &http.Client{Timeout: 20 * time.Second},
	}
}

func (a *AdminClient) do(ctx context.Context, method, path string, body, out any) error {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, a.BaseURL+path, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "Bearer "+a.Token)
	resp, err := a.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return decodeAPIError(resp.StatusCode, raw)
	}
	if out != nil && len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("decode response from %s %s: %w", method, path, err)
		}
	}
	return nil
}

// CreateTenant creates a tenant and its default network.
func (a *AdminClient) CreateTenant(ctx context.Context, req api.CreateTenantRequest) (*api.TenantWithNetwork, error) {
	var out api.TenantWithNetwork
	if err := a.do(ctx, http.MethodPost, "/v1/admin/tenants", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListTenants lists all tenants with live endpoint usage.
func (a *AdminClient) ListTenants(ctx context.Context) ([]*api.Tenant, error) {
	var out struct {
		Tenants []*api.Tenant `json:"tenants"`
	}
	if err := a.do(ctx, http.MethodGet, "/v1/admin/tenants", nil, &out); err != nil {
		return nil, err
	}
	return out.Tenants, nil
}

// UpdateTenant patches mutable tenant fields.
func (a *AdminClient) UpdateTenant(ctx context.Context, tenantID string, req api.UpdateTenantRequest) (*api.Tenant, error) {
	var out api.Tenant
	if err := a.do(ctx, http.MethodPatch, "/v1/admin/tenants/"+url.PathEscape(tenantID), req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteTenant removes a tenant and all of its resources.
func (a *AdminClient) DeleteTenant(ctx context.Context, tenantID string) error {
	return a.do(ctx, http.MethodDelete, "/v1/admin/tenants/"+url.PathEscape(tenantID), nil, nil)
}

// Quota reads live endpoint usage for a tenant.
func (a *AdminClient) Quota(ctx context.Context, tenantID string) (*api.Quota, error) {
	var out api.Quota
	if err := a.do(ctx, http.MethodGet, "/v1/tenants/"+url.PathEscape(tenantID)+"/quota", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListNodes lists tenant nodes with online/offline presence.
func (a *AdminClient) ListNodes(ctx context.Context, tenantID, networkID string) ([]api.NodeStatus, error) {
	path := "/v1/tenants/" + url.PathEscape(tenantID) + "/nodes"
	if networkID != "" {
		path += "?networkId=" + url.QueryEscape(networkID)
	}
	var out struct {
		Nodes []api.NodeStatus `json:"nodes"`
	}
	if err := a.do(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return out.Nodes, nil
}

// DeleteNode revokes a node from a tenant.
func (a *AdminClient) DeleteNode(ctx context.Context, tenantID, nodeID string) error {
	return a.do(ctx, http.MethodDelete, "/v1/tenants/"+url.PathEscape(tenantID)+"/nodes/"+url.PathEscape(nodeID), nil, nil)
}

// ApproveDeviceAuth approves a pending browser device login for a tenant.
func (a *AdminClient) ApproveDeviceAuth(ctx context.Context, req api.DeviceAuthApproveRequest) (*api.DeviceAuth, error) {
	var out api.DeviceAuth
	if err := a.do(ctx, http.MethodPost, "/v1/auth/device/approve", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListMembers lists tenant memberships and roles.
func (a *AdminClient) ListMembers(ctx context.Context, tenantID string) ([]api.Member, error) {
	var out struct {
		Members []api.Member `json:"members"`
	}
	if err := a.do(ctx, http.MethodGet, "/v1/tenants/"+url.PathEscape(tenantID)+"/members", nil, &out); err != nil {
		return nil, err
	}
	return out.Members, nil
}

// PutMember adds or updates a tenant member and role.
func (a *AdminClient) PutMember(ctx context.Context, tenantID string, req api.UpsertMemberRequest) (*api.Member, error) {
	var out api.Member
	if err := a.do(ctx, http.MethodPost, "/v1/tenants/"+url.PathEscape(tenantID)+"/members", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteMember removes a tenant membership.
func (a *AdminClient) DeleteMember(ctx context.Context, tenantID, uid string) error {
	return a.do(ctx, http.MethodDelete, "/v1/tenants/"+url.PathEscape(tenantID)+"/members/"+url.PathEscape(uid), nil, nil)
}

// CreateInvite creates an invite token and returns its fencepost:// join link.
func (a *AdminClient) CreateInvite(ctx context.Context, tenantID string, req api.CreateInviteRequest) (*api.InviteCreated, error) {
	var out api.InviteCreated
	if err := a.do(ctx, http.MethodPost, "/v1/tenants/"+url.PathEscape(tenantID)+"/invites", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListInvites lists invite metadata for a tenant.
func (a *AdminClient) ListInvites(ctx context.Context, tenantID string) ([]*api.Invite, error) {
	var out struct {
		Invites []*api.Invite `json:"invites"`
	}
	if err := a.do(ctx, http.MethodGet, "/v1/tenants/"+url.PathEscape(tenantID)+"/invites", nil, &out); err != nil {
		return nil, err
	}
	return out.Invites, nil
}

// RevokeInvite revokes an invite by its ID (hash).
func (a *AdminClient) RevokeInvite(ctx context.Context, tenantID, inviteID string) error {
	return a.do(ctx, http.MethodDelete, "/v1/tenants/"+url.PathEscape(tenantID)+"/invites/"+url.PathEscape(inviteID), nil, nil)
}

// CreateAuthKey creates a pre-auth key for non-interactive enrollment.
func (a *AdminClient) CreateAuthKey(ctx context.Context, tenantID string, req api.CreateAuthKeyRequest) (*api.AuthKeyCreated, error) {
	var out api.AuthKeyCreated
	if err := a.do(ctx, http.MethodPost, "/v1/tenants/"+url.PathEscape(tenantID)+"/auth-keys", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListAuthKeys lists pre-auth key metadata for a tenant.
func (a *AdminClient) ListAuthKeys(ctx context.Context, tenantID string) ([]*api.AuthKey, error) {
	var out struct {
		AuthKeys []*api.AuthKey `json:"authKeys"`
	}
	if err := a.do(ctx, http.MethodGet, "/v1/tenants/"+url.PathEscape(tenantID)+"/auth-keys", nil, &out); err != nil {
		return nil, err
	}
	return out.AuthKeys, nil
}

// RevokeAuthKey revokes a pre-auth key by its ID (hash).
func (a *AdminClient) RevokeAuthKey(ctx context.Context, tenantID, keyID string) error {
	return a.do(ctx, http.MethodDelete, "/v1/tenants/"+url.PathEscape(tenantID)+"/auth-keys/"+url.PathEscape(keyID), nil, nil)
}

// GetPolicy reads the network's declarative ACL/DNS policy document.
func (a *AdminClient) GetPolicy(ctx context.Context, tenantID, networkID string) (*api.PolicyResponse, error) {
	var out api.PolicyResponse
	if err := a.do(ctx, http.MethodGet, "/v1/tenants/"+url.PathEscape(tenantID)+"/networks/"+url.PathEscape(networkID)+"/policy", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// PutPolicy replaces a network's policy document.
func (a *AdminClient) PutPolicy(ctx context.Context, tenantID, networkID string, policy json.RawMessage) (*api.PolicyResponse, error) {
	if !json.Valid(policy) {
		return nil, errors.New("policy is not valid JSON")
	}
	var out api.PolicyResponse
	if err := a.do(ctx, http.MethodPut, "/v1/tenants/"+url.PathEscape(tenantID)+"/networks/"+url.PathEscape(networkID)+"/policy", policy, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListDNSRecords lists custom MagicDNS overrides for a network.
func (a *AdminClient) ListDNSRecords(ctx context.Context, tenantID, networkID string) ([]api.DNSRecord, error) {
	var out api.DNSRecordsResponse
	if err := a.do(ctx, http.MethodGet, "/v1/tenants/"+url.PathEscape(tenantID)+"/networks/"+url.PathEscape(networkID)+"/dns-records", nil, &out); err != nil {
		return nil, err
	}
	return out.Records, nil
}

// CreateDNSRecord adds a custom MagicDNS override.
func (a *AdminClient) CreateDNSRecord(ctx context.Context, tenantID, networkID string, req api.CreateDNSRecordRequest) (*api.DNSRecord, error) {
	var out api.DNSRecord
	if err := a.do(ctx, http.MethodPost, "/v1/tenants/"+url.PathEscape(tenantID)+"/networks/"+url.PathEscape(networkID)+"/dns-records", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteDNSRecord removes a custom MagicDNS override.
func (a *AdminClient) DeleteDNSRecord(ctx context.Context, tenantID, networkID, recordID string) error {
	return a.do(ctx, http.MethodDelete, "/v1/tenants/"+url.PathEscape(tenantID)+"/networks/"+url.PathEscape(networkID)+"/dns-records/"+url.PathEscape(recordID), nil, nil)
}
