package control

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/radryc/fencepost/pkg/api"
)

// applyBootstrap ensures the default tenant plus optional long-lived bootstrap
// auth key/invite exist. It lets Helm/Kubernetes deployments bootstrap the
// connector and print a ready join link with no manual curl/secret steps.
func (s *Server) applyBootstrap() {
	if strings.TrimSpace(s.cfg.BootstrapAuthKey) == "" && strings.TrimSpace(s.cfg.BootstrapInviteToken) == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	now := s.now().UTC()
	const tenantID = "default"
	if _, err := s.store.GetTenant(ctx, tenantID); err != nil {
		tenant := &api.Tenant{
			ID: tenantID, Slug: tenantID, Name: "Default", Status: api.StatusActive,
			MaxEndpoints: -1, MaxNetworks: 1, DefaultNetworkID: "default",
			CreatedAt: now, UpdatedAt: now,
		}
		net := &api.Network{
			ID: "default", TenantID: tenantID, Name: "default",
			CIDR: s.cfg.DefaultCIDR, Domain: api.DefaultDomain, MagicDNSIP: s.cfg.DefaultMagicDNSIP,
			MaxOfflineCacheHours: s.cfg.MaxOfflineCacheHours, PolicyJSON: defaultPolicyJSON(),
			CreatedAt: now, UpdatedAt: now,
		}
		if err := s.store.CreateTenant(ctx, tenant, net); err != nil && !isBootstrapConflict(err) {
			s.logger.Warn("bootstrap default tenant failed", "error", err)
			return
		}
	}
	const longLived = 10 * 365 * 24 * time.Hour
	if key := strings.TrimSpace(s.cfg.BootstrapAuthKey); key != "" {
		hash := hashSecret(key)
		tenant, err := s.store.GetTenant(ctx, tenantID)
		if err != nil {
			s.logger.Warn("bootstrap auth key: load default tenant failed", "error", err)
			return
		}
		meta := &api.AuthKey{
			ID: hash, TenantID: tenantID, NetworkID: tenant.DefaultNetworkID,
			Reusable: true, Tags: []string{"tag:strata-cluster"},
			ClusterName: strings.TrimSpace(s.cfg.BootstrapClusterName),
			ExpiresAt:   now.Add(longLived), CreatedAt: now,
		}
		if err := s.store.CreateAuthKey(ctx, tenantID, meta, hash); err != nil && !isBootstrapConflict(err) {
			s.logger.Warn("bootstrap connector auth key failed", "error", err)
		}
	}
	if token := strings.TrimSpace(s.cfg.BootstrapInviteToken); token != "" {
		hash := hashSecret(token)
		inv := &api.Invite{
			ID: hash, TenantID: tenantID, NetworkID: "default", Role: api.RoleMember,
			MaxUses: 1000, ExpiresAt: now.Add(longLived), CreatedAt: now,
		}
		if err := s.store.CreateInvite(ctx, tenantID, inv, hash); err != nil && !isBootstrapConflict(err) {
			s.logger.Warn("bootstrap invite failed", "error", err)
		}
	}
}

func isBootstrapConflict(err error) bool {
	var apiErr *api.Error
	if errors.As(err, &apiErr) && (apiErr.Status == http.StatusConflict || apiErr.Code == "tenant_exists" || apiErr.Code == "auth_key_exists" || apiErr.Code == "invite_exists") {
		return true
	}
	return false
}
