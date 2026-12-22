package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/radryc/fencepost/pkg/api"
	"github.com/radryc/fencepost/pkg/strata"
)

// applyBootstrap ensures the default tenant plus optional long-lived bootstrap
// auth key/invite exist. It lets Helm/Kubernetes deployments bootstrap the
// connector and print a ready join link with no manual curl/secret steps.
func (s *Server) applyBootstrap() {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	s.ensureStrataAliases(ctx, "default", "default")
	if strings.TrimSpace(s.cfg.BootstrapAuthKey) == "" && strings.TrimSpace(s.cfg.BootstrapInviteToken) == "" {
		return
	}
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
			CIDR: s.cfg.DefaultCIDR, Domain: api.DefaultDomain, MeshDNSIP: s.cfg.DefaultMeshDNSIP,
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

// ensureStrataAliases migrates pre-existing networks to policy-provided Strata
// MeshDNS aliases. Older clients fall back to their compiled DefaultAliases
// when the policy omits aliases, so publishing the complete list lets already
// enrolled devices resolve newly added console hostnames without upgrading.
func (s *Server) ensureStrataAliases(ctx context.Context, tenantID, networkID string) {
	net, err := s.store.GetNetwork(ctx, tenantID, networkID)
	if err != nil || net == nil {
		return
	}
	updated, changed, err := mergeStrataAliases(net.PolicyJSON)
	if err != nil {
		s.logger.Warn("bootstrap policy aliases: parse existing policy failed", "error", err)
		return
	}
	if !changed {
		return
	}
	net, err = s.store.PutPolicy(ctx, tenantID, networkID, updated)
	if err != nil {
		s.logger.Warn("bootstrap policy aliases: update failed", "error", err)
		return
	}
	if _, err := s.getOrBuildSnapshot(ctx, tenantID, net); err != nil {
		s.logger.Warn("bootstrap policy aliases: rebuild snapshot failed", "error", err)
		return
	}
	s.logger.Info("bootstrap policy aliases updated", "tenant", tenantID, "network", networkID)
}

func mergeStrataAliases(raw json.RawMessage) (json.RawMessage, bool, error) {
	policy := map[string]json.RawMessage{}
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &policy); err != nil {
			return raw, false, err
		}
	}
	clusters := map[string]json.RawMessage{}
	if doc, ok := policy["strataClusters"]; ok && len(bytes.TrimSpace(doc)) > 0 {
		if err := json.Unmarshal(doc, &clusters); err != nil {
			return raw, false, err
		}
	}
	var aliases []string
	if doc, ok := clusters["aliases"]; ok && len(bytes.TrimSpace(doc)) > 0 {
		if err := json.Unmarshal(doc, &aliases); err != nil {
			return raw, false, err
		}
	}
	seen := make(map[string]bool, len(aliases))
	for _, alias := range aliases {
		seen[strings.ToLower(strings.TrimSpace(alias))] = true
	}
	changed := false
	for _, alias := range strata.DefaultAliases {
		key := strings.ToLower(strings.TrimSpace(alias))
		if key == "" || seen[key] {
			continue
		}
		aliases = append(aliases, alias)
		seen[key] = true
		changed = true
	}
	if !changed {
		return raw, false, nil
	}
	aliasesRaw, err := json.Marshal(aliases)
	if err != nil {
		return raw, false, err
	}
	clusters["aliases"] = aliasesRaw
	clustersRaw, err := json.Marshal(clusters)
	if err != nil {
		return raw, false, err
	}
	policy["strataClusters"] = clustersRaw
	out, err := json.Marshal(policy)
	if err != nil {
		return raw, false, err
	}
	return out, true, nil
}

func isBootstrapConflict(err error) bool {
	var apiErr *api.Error
	if errors.As(err, &apiErr) && (apiErr.Status == http.StatusConflict || apiErr.Code == "tenant_exists" || apiErr.Code == "auth_key_exists" || apiErr.Code == "invite_exists") {
		return true
	}
	return false
}
