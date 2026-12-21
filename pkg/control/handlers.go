package control

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/radryc/fencepost/pkg/api"
	"github.com/radryc/fencepost/pkg/auth"
	"github.com/radryc/fencepost/pkg/ipam"
	"github.com/radryc/fencepost/pkg/keys"
	"github.com/radryc/fencepost/pkg/meshdns"
	"github.com/radryc/fencepost/pkg/policy"
	"github.com/radryc/fencepost/pkg/store"
	"github.com/radryc/fencepost/pkg/strata"
	"github.com/radryc/fencepost/pkg/transparency"
	"github.com/radryc/fencepost/pkg/version"
)

var (
	slugRe     = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	nodeIDRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	tagRe      = regexp.MustCompile(`^tag:[a-z0-9][a-z0-9._-]{0,62}$`)
	punchIDRe  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	dnsLabelRe = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	validOS    = map[string]bool{api.OSWindows: true, api.OSUbuntu: true, api.OSFedora: true, api.OSK8s: true, api.OSLinux: true}
	validRoles = map[string]bool{api.RoleMember: true, api.RoleTenantAdmin: true}
)

func (s *Server) handleDeviceStart(w http.ResponseWriter, r *http.Request) {
	raw, err := readBody(r, maxBodyBytes)
	if err != nil {
		s.writeLogged(w, err)
		return
	}
	var req api.DeviceAuthStartRequest
	if err := decodeOptionalJSON(raw, &req); err != nil {
		writeError(w, err)
		return
	}
	machineKeyRaw := strings.TrimSpace(req.MachineKey)
	if machineKeyRaw == "" {
		writeError(w, api.ErrBadRequest("invalid_machine_key", "machineKey is required"))
		return
	}
	pub, err := auth.DecodePublicKey(machineKeyRaw)
	if err != nil {
		writeError(w, api.ErrBadRequest("invalid_machine_key", "machineKey must be a base64-encoded Ed25519 public key"))
		return
	}
	machineKey := auth.EncodePublicKey(pub)
	deviceCode, err := newSecretToken("", 32)
	if err != nil {
		s.writeLogged(w, err)
		return
	}
	userCode, err := newUserCode()
	if err != nil {
		s.writeLogged(w, err)
		return
	}
	now := s.now().UTC()
	const deviceTTL = 10 * time.Minute
	rec := api.DeviceAuth{
		UserCode:   userCode,
		MachineKey: machineKey,
		Status:     "pending",
		ExpiresAt:  now.Add(deviceTTL),
		CreatedAt:  now,
	}
	if err := s.store.CreateDeviceAuth(r.Context(), hashSecret(deviceCode), rec); err != nil {
		s.writeLogged(w, err)
		return
	}
	verificationBase := s.cfg.ConsoleURL
	if verificationBase == "" {
		if s.cfg.Domain != "" {
			verificationBase = "https://" + s.cfg.Domain
		} else {
			verificationBase = s.requestBaseURL(r)
		}
	}
	verifyURL := strings.TrimRight(verificationBase, "/") + "/login?code=" + url.QueryEscape(userCode)
	writeJSON(w, http.StatusOK, api.DeviceAuthStartResponse{
		DeviceCode:       deviceCode,
		UserCode:         userCode,
		VerificationURL:  verifyURL,
		ExpiresInSeconds: int(deviceTTL / time.Second),
		IntervalSeconds:  2,
	})
}

func (s *Server) handleDeviceApprove(w http.ResponseWriter, r *http.Request) {
	ident, err := s.authenticateUser(r)
	if err != nil {
		writeError(w, err)
		return
	}
	raw, err := readBody(r, maxBodyBytes)
	if err != nil {
		s.writeLogged(w, err)
		return
	}
	var req api.DeviceAuthApproveRequest
	if err := decodeJSON(raw, &req); err != nil {
		writeError(w, err)
		return
	}
	userCode := strings.ToUpper(strings.TrimSpace(req.UserCode))
	tenantID := strings.TrimSpace(req.TenantID)
	networkID := strings.TrimSpace(req.NetworkID)
	if userCode == "" || tenantID == "" {
		writeError(w, api.ErrBadRequest("invalid_request", "userCode and tenantId are required"))
		return
	}
	tenant, err := s.store.GetTenant(r.Context(), tenantID)
	if err != nil {
		s.writeLogged(w, err)
		return
	}
	if networkID == "" {
		networkID = tenant.DefaultNetworkID
	}
	if _, err := s.store.GetNetwork(r.Context(), tenantID, networkID); err != nil {
		s.writeLogged(w, err)
		return
	}
	allowed := ident.PlatformAdmin
	if !allowed {
		for _, cand := range ident.candidates() {
			if mem, err := s.store.GetMember(r.Context(), tenantID, cand); err == nil && mem != nil {
				allowed = true
				break
			}
		}
	}
	if !allowed {
		writeError(w, api.ErrForbidden("device_approval_forbidden", "user is not a member of tenant %q", tenantID))
		return
	}
	rec, err := s.store.GetDeviceAuthByUserCode(r.Context(), userCode)
	if err != nil {
		s.writeLogged(w, err)
		return
	}
	now := s.now().UTC()
	updated, err := s.store.UpdateDeviceAuth(r.Context(), rec.DeviceCodeHash, func(d *api.DeviceAuth) error {
		if d.GrantIssued || d.Status == "consumed" {
			return api.ErrConflict("device_auth_consumed", "device authorization has already been issued")
		}
		if !d.ExpiresAt.After(now) {
			d.Status = "expired"
			return api.NewError(http.StatusGone, "device_code_expired", "device code has expired; restart login")
		}
		d.Status = "approved"
		d.TenantID = tenantID
		d.NetworkID = networkID
		d.ApprovedBy = ident.display()
		return nil
	})
	if err != nil {
		s.writeLogged(w, err)
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleDevicePoll(w http.ResponseWriter, r *http.Request) {
	raw, err := readBody(r, maxBodyBytes)
	if err != nil {
		s.writeLogged(w, err)
		return
	}
	var req api.DeviceAuthPollRequest
	if err := decodeJSON(raw, &req); err != nil {
		writeError(w, err)
		return
	}
	deviceCode := strings.TrimSpace(req.DeviceCode)
	if deviceCode == "" {
		writeError(w, api.ErrBadRequest("invalid_request", "deviceCode is required"))
		return
	}
	codeHash := hashSecret(deviceCode)
	rec, err := s.store.GetDeviceAuthByHash(r.Context(), codeHash)
	if err != nil {
		var apiErr *api.Error
		if errors.As(err, &apiErr) && apiErr.Code == "not_found" {
			writeError(w, api.ErrNotFound("device authorization"))
			return
		}
		s.writeLogged(w, err)
		return
	}
	nodeID := r.Header.Get(auth.HeaderNodeID)
	timestamp := r.Header.Get(auth.HeaderTimestamp)
	nonce := r.Header.Get(auth.HeaderNonce)
	signature := r.Header.Get(auth.HeaderSignature)
	if nodeID == "" || timestamp == "" || nonce == "" || signature == "" {
		writeError(w, api.ErrUnauthorized("missing_signature_headers", "MachineKey signature headers are required"))
		return
	}
	if len(nonce) < 16 || len(nonce) > 128 {
		writeError(w, api.ErrUnauthorized("invalid_nonce", "nonce must be between 16 and 128 characters"))
		return
	}
	now := s.now().UTC()
	if err := auth.CheckTimestamp(timestamp, now); err != nil {
		writeError(w, api.ErrUnauthorized("invalid_timestamp", "%s", err.Error()))
		return
	}
	pub, err := auth.DecodePublicKey(rec.MachineKey)
	if err != nil {
		writeError(w, api.ErrUnauthorized("invalid_device_key", "device authorization has an invalid MachineKey"))
		return
	}
	if nodeID != keys.DeriveNodeID(pub) {
		writeError(w, api.ErrUnauthorized("invalid_node_id", "X-FP-Node-ID does not match the device MachineKey"))
		return
	}
	if err := auth.Verify(rec.MachineKey, r.Method, r.URL.Path, r.URL.RawQuery, timestamp, nonce, signature, raw); err != nil {
		writeError(w, api.ErrUnauthorized("invalid_signature", "MachineKey signature verification failed"))
		return
	}
	fresh, err := s.store.UseNonce(r.Context(), "device:"+codeHash, nonce, now.Add(2*auth.ClockSkew))
	if err != nil {
		s.writeLogged(w, err)
		return
	}
	if !fresh {
		writeError(w, api.ErrUnauthorized("replayed_nonce", "request nonce was already used"))
		return
	}
	const grantTTL = 10 * time.Minute
	if rec.Status == "expired" || !rec.ExpiresAt.After(now) {
		if rec.Status != "expired" {
			_, _ = s.store.UpdateDeviceAuth(r.Context(), codeHash, func(d *api.DeviceAuth) error {
				if !d.GrantIssued {
					d.Status = "expired"
				}
				return nil
			})
		}
		writeJSON(w, http.StatusOK, api.DeviceAuthPollResponse{Status: "expired"})
		return
	}
	if rec.GrantIssued {
		writeError(w, api.ErrConflict("device_grant_used", "device authorization grant was already issued"))
		return
	}
	if rec.Status == "pending" {
		writeJSON(w, http.StatusOK, api.DeviceAuthPollResponse{Status: "pending"})
		return
	}
	if rec.Status != "approved" {
		writeJSON(w, http.StatusOK, api.DeviceAuthPollResponse{Status: rec.Status})
		return
	}
	if _, err := s.store.GetTenant(r.Context(), rec.TenantID); err != nil {
		s.writeLogged(w, err)
		return
	}
	if _, err := s.store.GetNetwork(r.Context(), rec.TenantID, rec.NetworkID); err != nil {
		s.writeLogged(w, err)
		return
	}
	grantToken, err := newSecretToken("fpg_", 32)
	if err != nil {
		s.writeLogged(w, err)
		return
	}
	grantHash := hashSecret(grantToken)
	if _, err := s.store.UpdateDeviceAuth(r.Context(), codeHash, func(d *api.DeviceAuth) error {
		if d.GrantIssued || d.Status != "approved" {
			return api.ErrConflict("device_grant_used", "device authorization grant was already issued")
		}
		if !d.ExpiresAt.After(now) {
			return api.NewError(http.StatusGone, "device_code_expired", "device code has expired")
		}
		d.GrantIssued = true
		return nil
	}); err != nil {
		s.writeLogged(w, err)
		return
	}
	if err := s.store.CreateAuthKey(r.Context(), rec.TenantID, &api.AuthKey{
		TenantID:  rec.TenantID,
		NetworkID: rec.NetworkID,
		Reusable:  false,
		ExpiresAt: now.Add(grantTTL),
		CreatedAt: now,
	}, grantHash); err != nil {
		s.writeLogged(w, err)
		return
	}
	writeJSON(w, http.StatusOK, api.DeviceAuthPollResponse{
		Status:           "approved",
		EnrollmentToken:  grantToken,
		TenantID:         rec.TenantID,
		NetworkID:        rec.NetworkID,
		ExpiresInSeconds: int(grantTTL / time.Second),
	})
}

func newUserCode() (string, error) {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	raw := make([]byte, 8)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	out := make([]byte, 8)
	for i, b := range raw {
		out[i] = alphabet[int(b)%len(alphabet)]
	}
	return string(out[:4]) + "-" + string(out[4:]), nil
}

func defaultPolicyJSON() json.RawMessage {
	aliases, _ := json.Marshal(strata.DefaultAliases)
	return json.RawMessage(`{"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}],"strataClusters":{"aliases":` + string(aliases) + `}}`)
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, api.Health{
		Status:  "ok",
		Version: version.Version,
		Time:    s.now(),
	})
}

func (s *Server) handleWellKnown(w http.ResponseWriter, r *http.Request) {
	apiURL := s.cfg.APIURL
	if apiURL == "" {
		apiURL = s.requestBaseURL(r)
	}
	consoleURL := s.cfg.ConsoleURL
	if consoleURL == "" {
		if s.cfg.Domain != "" {
			consoleURL = "https://" + s.cfg.Domain
		} else {
			consoleURL = apiURL
		}
	}
	wk := api.WellKnown{
		Version:                  api.APIVersion,
		APIURL:                   apiURL,
		ConsoleURL:               consoleURL,
		Domain:                   s.cfg.Domain,
		MeshDomain:               s.cfg.MeshDomain,
		AuthModes:                []string{s.cfg.AuthMode},
		STUNServers:              s.cfg.STUNServers,
		HeartbeatIntervalSeconds: int(s.cfg.HeartbeatInterval / time.Second),
		DefaultMaxEndpoints:      s.cfg.DefaultMaxEndpoints,
		MeshDNSIP:                s.cfg.DefaultMeshDNSIP,
	}
	if s.transparency != nil {
		wk.TransparencyKey = s.transparency.PublicKey()
		wk.TransparencyURL = apiURL + "/v1/transparency/log"
	}
	writeJSON(w, http.StatusOK, wk)
}

func (s *Server) handleCreateTenant(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	raw, err := readBody(r, maxBodyBytes)
	if err != nil {
		s.writeLogged(w, err)
		return
	}
	var req api.CreateTenantRequest
	if err := decodeJSON(raw, &req); err != nil {
		writeError(w, err)
		return
	}
	slug := strings.TrimSpace(req.Slug)
	if !slugRe.MatchString(slug) {
		writeError(w, api.ErrBadRequest("invalid_slug", "slug must be 1-63 lowercase letters, digits, or hyphens"))
		return
	}
	maxEndpoints := s.cfg.DefaultMaxEndpoints
	if req.MaxEndpoints != nil {
		maxEndpoints = *req.MaxEndpoints
	}
	if maxEndpoints < -1 || maxEndpoints > 1_000_000 {
		writeError(w, api.ErrBadRequest("invalid_max_endpoints", "maxEndpoints must be -1 (unlimited) or between 0 and 1000000"))
		return
	}
	maxNetworks := req.MaxNetworks
	if maxNetworks == 0 {
		maxNetworks = 1
	}
	if maxNetworks < 1 || maxNetworks > 16 {
		writeError(w, api.ErrBadRequest("invalid_max_networks", "maxNetworks must be between 1 and 16"))
		return
	}
	cidr := strings.TrimSpace(req.CIDR)
	if cidr == "" {
		cidr = s.cfg.DefaultCIDR
	}
	alloc, err := ipam.New(cidr, s.cfg.DefaultMeshDNSIP)
	if err != nil {
		writeError(w, api.ErrBadRequest("invalid_cidr", "%s", err.Error()))
		return
	}
	dnsIP, err := netip.ParseAddr(s.cfg.DefaultMeshDNSIP)
	if err != nil || !dnsIP.Is4() || !alloc.Contains(dnsIP) {
		writeError(w, api.ErrBadRequest("invalid_cidr", "MeshDNS IP %s does not lie inside CIDR %s; adjust --mesh-dns-ip", s.cfg.DefaultMeshDNSIP, cidr))
		return
	}
	hours := s.cfg.MaxOfflineCacheHours
	if req.MaxOfflineCacheHours != 0 {
		if req.MaxOfflineCacheHours < 1 || req.MaxOfflineCacheHours > 168 {
			writeError(w, api.ErrBadRequest("invalid_cache_hours", "maxOfflineCacheHours must be between 1 and 168"))
			return
		}
		hours = req.MaxOfflineCacheHours
	}
	domain := strings.TrimSpace(req.Domain)
	if domain == "" {
		domain = api.DefaultDomain
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = slug
	}
	networkName := strings.TrimSpace(req.NetworkName)
	if networkName == "" {
		networkName = "default"
	}
	now := s.now()
	const networkID = "default"
	tenant := &api.Tenant{
		ID:               slug,
		Slug:             slug,
		Name:             name,
		Status:           api.StatusActive,
		MaxEndpoints:     maxEndpoints,
		MaxNetworks:      maxNetworks,
		DefaultNetworkID: networkID,
		CreatedAt:        now,
		UpdatedAt:        now,
	}
	network := &api.Network{
		ID:                   networkID,
		TenantID:             slug,
		Name:                 networkName,
		CIDR:                 cidr,
		Domain:               domain,
		PublicMeshDomain:     strings.TrimSpace(req.PublicMeshDomain),
		MeshDNSIP:            s.cfg.DefaultMeshDNSIP,
		MaxOfflineCacheHours: hours,
		PolicyJSON:           defaultPolicyJSON(),
		CreatedAt:            now,
		UpdatedAt:            now,
	}
	if err := s.store.CreateTenant(r.Context(), tenant, network); err != nil {
		s.writeLogged(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, api.TenantWithNetwork{Tenant: tenant, Network: network})
}

func (s *Server) handleListTenants(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	tenants, err := s.store.ListTenants(r.Context())
	if err != nil {
		s.writeLogged(w, err)
		return
	}
	if tenants == nil {
		tenants = []*api.Tenant{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"tenants": tenants})
}

func (s *Server) handleUpdateTenant(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	raw, err := readBody(r, maxBodyBytes)
	if err != nil {
		s.writeLogged(w, err)
		return
	}
	var req api.UpdateTenantRequest
	if err := decodeJSON(raw, &req); err != nil {
		writeError(w, err)
		return
	}
	if req.MaxEndpoints == nil && req.MaxNetworks == nil && req.Status == nil {
		writeError(w, api.ErrBadRequest("invalid_request", "at least one of maxEndpoints, maxNetworks, or status is required"))
		return
	}
	if req.MaxEndpoints != nil && (*req.MaxEndpoints < -1 || *req.MaxEndpoints > 1_000_000) {
		writeError(w, api.ErrBadRequest("invalid_max_endpoints", "maxEndpoints must be -1 (unlimited) or between 0 and 1000000"))
		return
	}
	if req.MaxNetworks != nil && (*req.MaxNetworks < 1 || *req.MaxNetworks > 16) {
		writeError(w, api.ErrBadRequest("invalid_max_networks", "maxNetworks must be between 1 and 16"))
		return
	}
	if req.Status != nil && *req.Status != api.StatusActive && *req.Status != api.StatusSuspended {
		writeError(w, api.ErrBadRequest("invalid_status", "status must be active or suspended"))
		return
	}
	tenantID := r.PathValue("tenantID")
	updated, err := s.store.UpdateTenant(r.Context(), tenantID, func(t *api.Tenant) error {
		if req.MaxEndpoints != nil {
			t.MaxEndpoints = *req.MaxEndpoints
		}
		if req.MaxNetworks != nil {
			t.MaxNetworks = *req.MaxNetworks
		}
		if req.Status != nil {
			t.Status = *req.Status
		}
		return nil
	})
	if err != nil {
		s.writeLogged(w, err)
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleDeleteTenant(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	if err := s.store.DeleteTenant(r.Context(), r.PathValue("tenantID")); err != nil {
		s.writeLogged(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleQuota(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireTenantRole(w, r, r.PathValue("tenantID"), api.RoleTenantAdmin, api.RoleMember); !ok {
		return
	}
	t, err := s.store.GetTenant(r.Context(), r.PathValue("tenantID"))
	if err != nil {
		s.writeLogged(w, err)
		return
	}
	used := t.ActiveEndpointCount
	remaining := -1
	if t.MaxEndpoints >= 0 {
		remaining = t.MaxEndpoints - used
		if remaining < 0 {
			remaining = 0
		}
	}
	writeJSON(w, http.StatusOK, api.Quota{
		Used:      used,
		Limit:     t.MaxEndpoints,
		Remaining: remaining,
		Status:    t.Status,
	})
}

func (s *Server) handleListNodes(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireTenantRole(w, r, r.PathValue("tenantID"), api.RoleTenantAdmin, api.RoleMember); !ok {
		return
	}
	nodes, err := s.store.ListNodes(r.Context(), r.PathValue("tenantID"), r.URL.Query().Get("networkId"))
	if err != nil {
		s.writeLogged(w, err)
		return
	}
	now := s.now()
	onlineWindow := 3 * s.cfg.HeartbeatInterval
	out := make([]api.NodeStatus, 0, len(nodes))
	for _, n := range nodes {
		out = append(out, api.NodeStatus{
			Node:   *n,
			Online: !n.LastSeen.IsZero() && now.Sub(n.LastSeen) <= onlineWindow,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"nodes": out})
}

func (s *Server) handleListMembers(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireTenantRole(w, r, r.PathValue("tenantID"), api.RoleTenantAdmin); !ok {
		return
	}
	members, err := s.store.ListMembers(r.Context(), r.PathValue("tenantID"))
	if err != nil {
		s.writeLogged(w, err)
		return
	}
	if members == nil {
		members = []api.Member{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"members": members})
}

func (s *Server) handleGetMember(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireTenantRole(w, r, r.PathValue("tenantID"), api.RoleTenantAdmin); !ok {
		return
	}
	mem, err := s.store.GetMember(r.Context(), r.PathValue("tenantID"), r.PathValue("uid"))
	if err != nil {
		s.writeLogged(w, err)
		return
	}
	writeJSON(w, http.StatusOK, mem)
}

func (s *Server) handlePutMember(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireTenantRole(w, r, r.PathValue("tenantID"), api.RoleTenantAdmin); !ok {
		return
	}
	raw, err := readBody(r, maxBodyBytes)
	if err != nil {
		s.writeLogged(w, err)
		return
	}
	var req api.UpsertMemberRequest
	if err := decodeJSON(raw, &req); err != nil {
		writeError(w, err)
		return
	}
	uid := strings.TrimSpace(req.UID)
	email := strings.TrimSpace(req.Email)
	if uid == "" && email != "" {
		uid = strings.ToLower(email)
	}
	if uid == "" || len(uid) > 128 || strings.ContainsAny(uid, " \t\r\n/") {
		writeError(w, api.ErrBadRequest("invalid_uid", "uid (or email) is required and must be at most 128 characters without whitespace or '/'"))
		return
	}
	if len(email) > 254 {
		writeError(w, api.ErrBadRequest("invalid_email", "email must be at most 254 characters"))
		return
	}
	role := strings.TrimSpace(req.Role)
	if !validRoles[role] {
		writeError(w, api.ErrBadRequest("invalid_role", "role must be tenant_admin or member"))
		return
	}
	tenantID := r.PathValue("tenantID")
	_, existingErr := s.store.GetMember(r.Context(), tenantID, uid)
	created := existingErr != nil
	mem, err := s.store.PutMember(r.Context(), tenantID, api.Member{UID: uid, Email: email, Role: role})
	if err != nil {
		s.writeLogged(w, err)
		return
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	writeJSON(w, status, mem)
}

func (s *Server) handleDeleteMember(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireTenantRole(w, r, r.PathValue("tenantID"), api.RoleTenantAdmin); !ok {
		return
	}
	if err := s.store.DeleteMember(r.Context(), r.PathValue("tenantID"), r.PathValue("uid")); err != nil {
		s.writeLogged(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleDeleteNode(w http.ResponseWriter, r *http.Request) {
	tenantID := r.PathValue("tenantID")
	nodeID := r.PathValue("nodeID")
	if r.Header.Get("Authorization") != "" {
		if _, ok := s.requireTenantRole(w, r, tenantID, api.RoleTenantAdmin); !ok {
			return
		}
	} else {
		raw, err := readBody(r, maxBodyBytes)
		if err != nil {
			s.writeLogged(w, err)
			return
		}
		node, err := s.authenticateNode(r, raw)
		if err != nil {
			writeError(w, err)
			return
		}
		if node.ID != nodeID {
			writeError(w, api.ErrForbidden("node_mismatch", "signed node identity does not match the path node id"))
			return
		}
	}
	revokedNode, _ := s.store.GetNode(r.Context(), tenantID, nodeID)
	if _, _, err := s.store.DeleteNode(r.Context(), tenantID, nodeID); err != nil {
		s.writeLogged(w, err)
		return
	}
	if revokedNode != nil {
		s.recordTransparency(transparencyEntry(transparency.ActionRevoke, tenantID, revokedNode.NetworkID, revokedNode))
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleCreateInvite(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireTenantRole(w, r, r.PathValue("tenantID"), api.RoleTenantAdmin); !ok {
		return
	}
	tenantID := r.PathValue("tenantID")
	t, err := s.store.GetTenant(r.Context(), tenantID)
	if err != nil {
		s.writeLogged(w, err)
		return
	}
	raw, err := readBody(r, maxBodyBytes)
	if err != nil {
		s.writeLogged(w, err)
		return
	}
	var req api.CreateInviteRequest
	if err := decodeOptionalJSON(raw, &req); err != nil {
		writeError(w, err)
		return
	}
	role := req.Role
	if role == "" {
		role = api.RoleMember
	}
	if !validRoles[role] {
		writeError(w, api.ErrBadRequest("invalid_role", "role must be member or tenant_admin"))
		return
	}
	maxUses := req.MaxUses
	if maxUses == 0 {
		maxUses = 1
	}
	if maxUses < 1 || maxUses > 1000 {
		writeError(w, api.ErrBadRequest("invalid_max_uses", "maxUses must be between 1 and 1000"))
		return
	}
	ttl := s.cfg.InviteTTL
	if req.TTLSeconds != 0 {
		ttl = time.Duration(req.TTLSeconds) * time.Second
		if ttl < 5*time.Minute || ttl > 7*24*time.Hour {
			writeError(w, api.ErrBadRequest("invalid_ttl", "invite ttl must be between 300 and 604800 seconds"))
			return
		}
	}
	token, err := newSecretToken("", 32)
	if err != nil {
		s.writeLogged(w, err)
		return
	}
	hash := hashSecret(token)
	now := s.now()
	inv := &api.Invite{
		ID:        hash,
		TenantID:  tenantID,
		NetworkID: t.DefaultNetworkID,
		Role:      role,
		MaxUses:   maxUses,
		ExpiresAt: now.Add(ttl),
		CreatedAt: now,
	}
	if err := s.store.CreateInvite(r.Context(), tenantID, inv, hash); err != nil {
		s.writeLogged(w, err)
		return
	}
	base := s.cfg.APIURL
	if base == "" {
		base = s.requestBaseURL(r)
	}
	q := url.Values{}
	q.Set("control", base)
	q.Set("token", token)
	q.Set("tenant", tenantID)
	writeJSON(w, http.StatusCreated, api.InviteCreated{
		Invite:    *inv,
		Token:     token,
		InviteURL: "fencepost://join?" + q.Encode(),
	})
}

func (s *Server) handleListInvites(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireTenantRole(w, r, r.PathValue("tenantID"), api.RoleTenantAdmin); !ok {
		return
	}
	invs, err := s.store.ListInvites(r.Context(), r.PathValue("tenantID"))
	if err != nil {
		s.writeLogged(w, err)
		return
	}
	if invs == nil {
		invs = []*api.Invite{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"invites": invs})
}

func (s *Server) handleRevokeInvite(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireTenantRole(w, r, r.PathValue("tenantID"), api.RoleTenantAdmin); !ok {
		return
	}
	if err := s.store.RevokeInvite(r.Context(), r.PathValue("tenantID"), r.PathValue("inviteID")); err != nil {
		s.writeLogged(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleCreateAuthKey(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireTenantRole(w, r, r.PathValue("tenantID"), api.RoleTenantAdmin); !ok {
		return
	}
	tenantID := r.PathValue("tenantID")
	t, err := s.store.GetTenant(r.Context(), tenantID)
	if err != nil {
		s.writeLogged(w, err)
		return
	}
	raw, err := readBody(r, maxBodyBytes)
	if err != nil {
		s.writeLogged(w, err)
		return
	}
	var req api.CreateAuthKeyRequest
	if err := decodeOptionalJSON(raw, &req); err != nil {
		writeError(w, err)
		return
	}
	tags, err := validateTags(req.Tags)
	if err != nil {
		writeError(w, err)
		return
	}
	if len(req.ClusterName) > 64 {
		writeError(w, api.ErrBadRequest("invalid_cluster_name", "clusterName must be at most 64 characters"))
		return
	}
	ttl := s.cfg.InviteTTL
	if req.TTLSeconds != 0 {
		ttl = time.Duration(req.TTLSeconds) * time.Second
		if ttl < 5*time.Minute || ttl > 7*24*time.Hour {
			writeError(w, api.ErrBadRequest("invalid_ttl", "auth key ttl must be between 300 and 604800 seconds"))
			return
		}
	}
	key, err := newSecretToken("fpsk_", 32)
	if err != nil {
		s.writeLogged(w, err)
		return
	}
	hash := hashSecret(key)
	now := s.now()
	meta := &api.AuthKey{
		ID:          hash,
		TenantID:    tenantID,
		NetworkID:   t.DefaultNetworkID,
		Reusable:    req.Reusable,
		Ephemeral:   req.Ephemeral,
		Tags:        tags,
		ClusterName: req.ClusterName,
		ExpiresAt:   now.Add(ttl),
		CreatedAt:   now,
	}
	if err := s.store.CreateAuthKey(r.Context(), tenantID, meta, hash); err != nil {
		s.writeLogged(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, api.AuthKeyCreated{AuthKey: *meta, Key: key})
}

func (s *Server) handleListAuthKeys(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireTenantRole(w, r, r.PathValue("tenantID"), api.RoleTenantAdmin); !ok {
		return
	}
	list, err := s.store.ListAuthKeys(r.Context(), r.PathValue("tenantID"))
	if err != nil {
		s.writeLogged(w, err)
		return
	}
	if list == nil {
		list = []*api.AuthKey{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"authKeys": list})
}

func (s *Server) handleRevokeAuthKey(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireTenantRole(w, r, r.PathValue("tenantID"), api.RoleTenantAdmin); !ok {
		return
	}
	if err := s.store.RevokeAuthKey(r.Context(), r.PathValue("tenantID"), r.PathValue("keyID")); err != nil {
		s.writeLogged(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleGetPolicy(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireTenantRole(w, r, r.PathValue("tenantID"), api.RoleTenantAdmin); !ok {
		return
	}
	net, err := s.store.GetNetwork(r.Context(), r.PathValue("tenantID"), r.PathValue("networkID"))
	if err != nil {
		s.writeLogged(w, err)
		return
	}
	writeJSON(w, http.StatusOK, api.PolicyResponse{
		Policy:        net.PolicyJSON,
		PolicyVersion: net.PolicyVersion,
		NetmapVersion: net.NetmapVersion,
		KeyEpoch:      net.KeyEpoch,
	})
}

func (s *Server) handlePutPolicy(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireTenantRole(w, r, r.PathValue("tenantID"), api.RoleTenantAdmin); !ok {
		return
	}
	raw, err := readBody(r, maxPolicyBytes)
	if err != nil {
		s.writeLogged(w, err)
		return
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || !json.Valid([]byte(trimmed)) {
		writeError(w, api.ErrBadRequest("invalid_policy", "policy body must be valid JSON"))
		return
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal([]byte(trimmed), &obj); err != nil {
		writeError(w, api.ErrBadRequest("invalid_policy", "policy body must be a JSON object"))
		return
	}
	if err := policy.Validate(json.RawMessage(trimmed)); err != nil {
		writeError(w, api.ErrBadRequest("invalid_policy", "%s", err.Error()))
		return
	}
	net, err := s.store.PutPolicy(r.Context(), r.PathValue("tenantID"), r.PathValue("networkID"), json.RawMessage(trimmed))
	if err != nil {
		s.writeLogged(w, err)
		return
	}
	writeJSON(w, http.StatusOK, api.PolicyResponse{
		Policy:        net.PolicyJSON,
		PolicyVersion: net.PolicyVersion,
		NetmapVersion: net.NetmapVersion,
		KeyEpoch:      net.KeyEpoch,
	})
}

func normalizeDNSName(raw string) (string, error) {
	name := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if name == "" || len(name) > 253 {
		return "", api.ErrBadRequest("invalid_dns_name", "name must be a DNS name of 1-253 characters")
	}
	for _, label := range strings.Split(name, ".") {
		if !dnsLabelRe.MatchString(label) {
			return "", api.ErrBadRequest("invalid_dns_name", "name %q contains an invalid DNS label", raw)
		}
	}
	return name, nil
}

func (s *Server) handleListDNSRecords(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireTenantRole(w, r, r.PathValue("tenantID"), api.RoleTenantAdmin); !ok {
		return
	}
	records, err := s.store.ListDNSRecords(r.Context(), r.PathValue("tenantID"), r.PathValue("networkID"))
	if err != nil {
		s.writeLogged(w, err)
		return
	}
	if records == nil {
		records = []api.DNSRecord{}
	}
	writeJSON(w, http.StatusOK, api.DNSRecordsResponse{Records: records})
}

func (s *Server) handleMeshDNS(w http.ResponseWriter, r *http.Request) {
	tenantID := r.PathValue("tenantID")
	networkID := r.PathValue("networkID")
	if _, ok := s.requireTenantRole(w, r, tenantID, api.RoleTenantAdmin); !ok {
		return
	}
	net, err := s.store.GetNetwork(r.Context(), tenantID, networkID)
	if err != nil {
		s.writeLogged(w, err)
		return
	}
	snap, err := s.getOrBuildSnapshot(r.Context(), tenantID, net)
	if err != nil {
		s.writeLogged(w, err)
		return
	}
	nm := &api.Netmap{
		TenantID:   tenantID,
		Network:    snap.Network,
		Peers:      snap.Nodes,
		DNSRecords: snap.DNSRecords,
		Policy:     snap.Policy,
		MeshDNSIP:  net.MeshDNSIP,
	}
	active := strata.ResolveActive(nm, "")
	clusters := strata.Clusters(nm)
	clusterResp := make([]api.MeshDNSCluster, 0, len(clusters))
	for _, c := range clusters {
		clusterResp = append(clusterResp, api.MeshDNSCluster{
			Name:              c.Name,
			IPv4:              c.IPv4,
			ConnectorID:       c.ConnectorID,
			ConnectorHostname: c.ConnectorHostname,
			Connectors:        c.Connectors,
		})
	}
	served := []string{"strata.local", "strata.internal"}
	for _, domain := range []string{net.Domain, net.PublicMeshDomain} {
		domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
		if domain == "" {
			continue
		}
		found := false
		for _, existing := range served {
			if existing == domain {
				found = true
				break
			}
		}
		if !found {
			served = append(served, domain)
		}
	}
	entries := meshdns.Entries(nm, active)
	entryResp := make([]api.MeshDNSEntry, 0, len(entries))
	for _, e := range entries {
		entryResp = append(entryResp, api.MeshDNSEntry{
			Name:       e.Name,
			TargetIPv4: e.TargetIPv4,
			TargetIPv6: e.TargetIPv6,
			Wildcard:   e.Wildcard,
			Source:     e.Source,
			Detail:     e.Detail,
		})
	}
	writeJSON(w, http.StatusOK, api.MeshDNSResponse{
		NetworkID:        net.ID,
		Domain:           net.Domain,
		PublicMeshDomain: net.PublicMeshDomain,
		MeshDNSIP:        net.MeshDNSIP,
		ActiveCluster:    active,
		Clusters:         clusterResp,
		ServedDomains:    served,
		Entries:          entryResp,
	})
}

func (s *Server) handleCreateDNSRecord(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireTenantRole(w, r, r.PathValue("tenantID"), api.RoleTenantAdmin); !ok {
		return
	}
	raw, err := readBody(r, maxBodyBytes)
	if err != nil {
		s.writeLogged(w, err)
		return
	}
	var req api.CreateDNSRecordRequest
	if err := decodeJSON(raw, &req); err != nil {
		writeError(w, err)
		return
	}
	name, err := normalizeDNSName(req.Name)
	if err != nil {
		writeError(w, err)
		return
	}
	targetNodeID := strings.TrimSpace(req.TargetNodeID)
	targetIPv4Raw := strings.TrimSpace(req.TargetIPv4)
	if (targetNodeID == "") == (targetIPv4Raw == "") {
		writeError(w, api.ErrBadRequest("invalid_target", "provide exactly one of targetNodeId or targetIPv4"))
		return
	}
	tenantID := r.PathValue("tenantID")
	networkID := r.PathValue("networkID")
	net, err := s.store.GetNetwork(r.Context(), tenantID, networkID)
	if err != nil {
		s.writeLogged(w, err)
		return
	}
	var targetIPv4 string
	if targetNodeID != "" {
		node, err := s.store.GetNode(r.Context(), tenantID, targetNodeID)
		if err != nil {
			var apiErr *api.Error
			if errors.As(err, &apiErr) && apiErr.Code == "not_found" {
				writeError(w, api.ErrBadRequest("invalid_target", "target node %q does not exist", targetNodeID))
				return
			}
			s.writeLogged(w, err)
			return
		}
		if node.NetworkID != networkID {
			writeError(w, api.ErrBadRequest("invalid_target", "target node %q is not in network %q", targetNodeID, networkID))
			return
		}
		targetIPv4 = node.IPv4
	} else {
		ip, err := netip.ParseAddr(targetIPv4Raw)
		if err != nil || !ip.Is4() {
			writeError(w, api.ErrBadRequest("invalid_target", "targetIPv4 must be a valid IPv4 address"))
			return
		}
		alloc, err := ipam.New(net.CIDR, net.MeshDNSIP)
		if err != nil {
			s.writeLogged(w, err)
			return
		}
		if !alloc.Contains(ip) {
			writeError(w, api.ErrBadRequest("invalid_target", "targetIPv4 %s is outside network CIDR %s", ip, net.CIDR))
			return
		}
		targetIPv4 = ip.String()
	}
	id, err := randomHex(8)
	if err != nil {
		s.writeLogged(w, err)
		return
	}
	stored, err := s.store.PutDNSRecord(r.Context(), tenantID, networkID, api.DNSRecord{
		ID:           id,
		Name:         name,
		TargetNodeID: targetNodeID,
		TargetIPv4:   targetIPv4,
	})
	if err != nil {
		s.writeLogged(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, stored)
}

func (s *Server) handleDeleteDNSRecord(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireTenantRole(w, r, r.PathValue("tenantID"), api.RoleTenantAdmin); !ok {
		return
	}
	if err := s.store.DeleteDNSRecord(r.Context(), r.PathValue("tenantID"), r.PathValue("networkID"), r.PathValue("recordID")); err != nil {
		s.writeLogged(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	raw, err := readBody(r, maxBodyBytes)
	if err != nil {
		s.writeLogged(w, err)
		return
	}
	var req api.RegisterRequest
	if err := decodeJSON(raw, &req); err != nil {
		writeError(w, err)
		return
	}
	pub, err := auth.DecodePublicKey(strings.TrimSpace(req.MachineKey))
	if err != nil {
		writeError(w, api.ErrBadRequest("invalid_machine_key", "machineKey must be a base64-encoded Ed25519 public key"))
		return
	}
	nodeID := strings.TrimSpace(req.NodeID)
	if nodeID == "" {
		nodeID = keys.DeriveNodeID(pub)
	}
	if !nodeIDRe.MatchString(nodeID) {
		writeError(w, api.ErrBadRequest("invalid_node_id", "nodeId must be 1-64 characters of letters, digits, '.', '_' or '-'"))
		return
	}
	if !validCurveKey(req.NodeKey) {
		writeError(w, api.ErrBadRequest("invalid_node_key", "nodeKey must be a base64-encoded 32-byte Curve25519 public key"))
		return
	}
	if !validCurveKey(req.DiscoKey) {
		writeError(w, api.ErrBadRequest("invalid_disco_key", "discoKey must be a base64-encoded 32-byte Curve25519 public key"))
		return
	}
	if req.PQPublicKey != "" {
		if b, err := decodeBase64Loose(req.PQPublicKey); err != nil || len(b) == 0 || len(b) > 4096 {
			writeError(w, api.ErrBadRequest("invalid_pq_key", "pqPublicKey must be base64-encoded and at most 4096 bytes"))
			return
		}
	}
	osName := strings.TrimSpace(req.OS)
	if osName == "" {
		osName = api.OSLinux
	}
	if !validOS[osName] {
		writeError(w, api.ErrBadRequest("invalid_os", "os must be one of windows, ubuntu, fedora, k8s, or linux"))
		return
	}
	if len(req.Hostname) > 128 {
		writeError(w, api.ErrBadRequest("invalid_hostname", "hostname must be at most 128 characters"))
		return
	}
	if len(req.ClientVersion) > 64 {
		writeError(w, api.ErrBadRequest("invalid_client_version", "clientVersion must be at most 64 characters"))
		return
	}
	if len(req.ClusterName) > 64 {
		writeError(w, api.ErrBadRequest("invalid_cluster_name", "clusterName must be at most 64 characters"))
		return
	}
	if req.LeaseTTLSeconds < 0 || req.LeaseTTLSeconds > 86400 {
		writeError(w, api.ErrBadRequest("invalid_lease_ttl", "leaseTtlSec must be between 0 and 86400"))
		return
	}
	routes, err := normalizeAdvertiseRoutes(req.AdvertiseRoutes)
	if err != nil {
		writeError(w, err)
		return
	}
	endpoints, err := validateEndpoints(req.Endpoints)
	if err != nil {
		writeError(w, err)
		return
	}
	tags, err := validateTags(req.Tags)
	if err != nil {
		writeError(w, err)
		return
	}
	inviteToken := strings.TrimSpace(req.InviteToken)
	authKey := strings.TrimSpace(req.AuthKey)
	enrollmentGrant := strings.TrimSpace(req.EnrollmentGrant)
	credCount := 0
	for _, c := range []string{inviteToken, authKey, enrollmentGrant} {
		if c != "" {
			credCount++
		}
	}
	if credCount > 1 {
		writeError(w, api.ErrBadRequest("invalid_request", "provide only one of inviteToken, authKey, or enrollmentGrant"))
		return
	}
	authCredential := authKey
	if enrollmentGrant != "" {
		authCredential = enrollmentGrant
	}
	// Tags are an authorization boundary: they may only be assigned by an
	// auth key (which carries operator-configured tags), never self-asserted
	// by an invite or device-login enrollment.
	if len(tags) > 0 && authKey == "" {
		writeError(w, api.ErrForbidden("tag_ownership_required", "tags can only be assigned through an auth key"))
		return
	}
	node := &api.Node{
		ID:              nodeID,
		Hostname:        strings.TrimSpace(req.Hostname),
		MachineKey:      auth.EncodePublicKey(pub),
		NodeKey:         req.NodeKey,
		DiscoKey:        req.DiscoKey,
		PQPublicKey:     req.PQPublicKey,
		OS:              osName,
		ClientVersion:   req.ClientVersion,
		Tags:            tags,
		ClusterName:     req.ClusterName,
		RelayPeer:       req.RelayPeer,
		AdvertiseRoutes: routes,
		ExitNode:        req.ExitNode,
		Ephemeral:       req.Ephemeral,
		LeaseTTLSeconds: req.LeaseTTLSeconds,
		Endpoints:       endpoints,
	}
	res, err := s.store.RegisterNode(r.Context(), store.RegisterNodeRequest{
		TenantID:    strings.TrimSpace(req.TenantID),
		NetworkID:   strings.TrimSpace(req.NetworkID),
		Node:        node,
		InviteHash:  hashSecretIfSet(inviteToken),
		AuthKeyHash: hashSecretIfSet(authCredential),
		Now:         s.now(),
	})
	if err != nil {
		s.writeLogged(w, err)
		return
	}
	action := transparency.ActionRegister
	if !res.Created {
		action = transparency.ActionUpdate
	}
	s.recordTransparency(transparencyEntry(action, res.Tenant.ID, res.Network.ID, res.Node))
	status := http.StatusOK
	if res.Created {
		status = http.StatusCreated
	}
	writeJSON(w, status, api.RegisterResponse{
		TenantID:                 res.Tenant.ID,
		NetworkID:                res.Network.ID,
		NodeID:                   res.Node.ID,
		Hostname:                 res.Node.Hostname,
		IPv4:                     res.Node.IPv4,
		IPv6:                     res.Node.IPv6,
		Domain:                   res.Network.Domain,
		ETag:                     networkETag(res.Network),
		HeartbeatIntervalSeconds: int(s.cfg.HeartbeatInterval / time.Second),
		MaxOfflineCacheHours:     res.Network.MaxOfflineCacheHours,
		ServerTime:               s.now(),
	})
}

func (s *Server) handleMap(w http.ResponseWriter, r *http.Request) {
	raw, err := readBody(r, maxBodyBytes)
	if err != nil {
		s.writeLogged(w, err)
		return
	}
	node, err := s.authenticateSelf(r, raw)
	if err != nil {
		s.writeLogged(w, err)
		return
	}
	tenantID := r.PathValue("tenantID")
	net, err := s.store.GetNetwork(r.Context(), tenantID, node.NetworkID)
	if err != nil {
		s.writeLogged(w, err)
		return
	}
	snap, err := s.getOrBuildSnapshot(r.Context(), tenantID, net)
	if err != nil {
		s.writeLogged(w, err)
		return
	}
	w.Header().Set("ETag", formatETagHeader(snap.ETag))
	w.Header().Set("Cache-Control", "no-cache")
	if etagMatches(r.Header.Get("If-None-Match"), snap.ETag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	var self *api.NodeView
	peers := make([]api.NodeView, 0, len(snap.Nodes))
	for i := range snap.Nodes {
		v := snap.Nodes[i]
		if v.ID == node.ID {
			cp := v
			self = &cp
			continue
		}
		peers = append(peers, v)
	}
	if self == nil {
		writeError(w, &api.Error{Status: http.StatusNotFound, Code: "node_not_found", Message: "node not found in netmap", Revoked: true})
		return
	}
	records := snap.DNSRecords
	if records == nil {
		records = []api.DNSRecord{}
	}
	policy := snap.Policy
	if len(policy) == 0 {
		policy = json.RawMessage(`{}`)
	}
	writeJSON(w, http.StatusOK, api.Netmap{
		ETag:                     snap.ETag,
		TenantID:                 tenantID,
		Network:                  snap.Network,
		Self:                     *self,
		Peers:                    peers,
		DNSRecords:               records,
		Policy:                   policy,
		MeshDNSIP:                net.MeshDNSIP,
		HeartbeatIntervalSeconds: int(s.cfg.HeartbeatInterval / time.Second),
		MaxOfflineCacheHours:     net.MaxOfflineCacheHours,
		NetmapVersion:            net.NetmapVersion,
		PolicyVersion:            net.PolicyVersion,
		KeyEpoch:                 net.KeyEpoch,
		ServerTime:               s.now(),
	})
}

func (s *Server) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	raw, err := readBody(r, maxBodyBytes)
	if err != nil {
		s.writeLogged(w, err)
		return
	}
	node, err := s.authenticateSelf(r, raw)
	if err != nil {
		s.writeLogged(w, err)
		return
	}
	var req api.HeartbeatRequest
	if err := decodeOptionalJSON(raw, &req); err != nil {
		writeError(w, err)
		return
	}
	if len(req.ClientVersion) > 64 {
		writeError(w, api.ErrBadRequest("invalid_client_version", "clientVersion must be at most 64 characters"))
		return
	}
	if req.PathSummary != nil {
		switch req.PathSummary.Type {
		case "lan", "wan", "relay", "none":
		default:
			writeError(w, api.ErrBadRequest("invalid_path_summary", "pathSummary.type must be lan, wan, relay, or none"))
			return
		}
		if req.PathSummary.RTTMs < 0 {
			writeError(w, api.ErrBadRequest("invalid_path_summary", "pathSummary.rttMs must be non-negative"))
			return
		}
	}
	res, err := s.store.Heartbeat(r.Context(), r.PathValue("tenantID"), node.ID, req.ClientVersion, req.PathSummary, s.now())
	if err != nil {
		s.writeLogged(w, err)
		return
	}
	punches := res.PendingPunches
	if punches == nil {
		punches = []api.Punch{}
	}
	writeJSON(w, http.StatusOK, api.HeartbeatResponse{
		PendingPunches:           punches,
		NetmapVersion:            res.Network.NetmapVersion,
		PolicyVersion:            res.Network.PolicyVersion,
		KeyEpoch:                 res.Network.KeyEpoch,
		Revoked:                  false,
		ServerTime:               res.ServerTime,
		HeartbeatIntervalSeconds: int(s.cfg.HeartbeatInterval / time.Second),
	})
}

func (s *Server) handleEndpoints(w http.ResponseWriter, r *http.Request) {
	raw, err := readBody(r, maxBodyBytes)
	if err != nil {
		s.writeLogged(w, err)
		return
	}
	node, err := s.authenticateSelf(r, raw)
	if err != nil {
		s.writeLogged(w, err)
		return
	}
	var req api.EndpointsRequest
	if err := decodeJSON(raw, &req); err != nil {
		writeError(w, err)
		return
	}
	endpoints, err := validateEndpoints(req.Endpoints)
	if err != nil {
		writeError(w, err)
		return
	}
	_, net, err := s.store.UpdateEndpoints(r.Context(), r.PathValue("tenantID"), node.ID, endpoints, s.now())
	if err != nil {
		s.writeLogged(w, err)
		return
	}
	writeJSON(w, http.StatusOK, api.EndpointsResponse{
		ETag:          networkETag(net),
		NetmapVersion: net.NetmapVersion,
		PolicyVersion: net.PolicyVersion,
		KeyEpoch:      net.KeyEpoch,
	})
}

func (s *Server) handlePunch(w http.ResponseWriter, r *http.Request) {
	raw, err := readBody(r, maxBodyBytes)
	if err != nil {
		s.writeLogged(w, err)
		return
	}
	caller, err := s.authenticateNode(r, raw)
	if err != nil {
		s.writeLogged(w, err)
		return
	}
	var req api.PunchRequest
	if err := decodeOptionalJSON(raw, &req); err != nil {
		writeError(w, err)
		return
	}
	tenantID := r.PathValue("tenantID")
	targetID := r.PathValue("nodeID")
	if targetID == caller.ID {
		writeError(w, api.ErrBadRequest("invalid_target", "cannot punch yourself"))
		return
	}
	target, err := s.store.GetNode(r.Context(), tenantID, targetID)
	if err != nil {
		s.writeLogged(w, err)
		return
	}
	if target.NetworkID != caller.NetworkID {
		writeError(w, api.ErrForbidden("cross_network_punch", "target node is in a different network"))
		return
	}
	// Enforce network ACL reachability before queueing a rendezvous signal.
	// The receiver-side filter remains authoritative for actual traffic; the
	// control plane denies rendezvous for pairs that policy cannot allow.
	net, err := s.store.GetNetwork(r.Context(), tenantID, caller.NetworkID)
	if err != nil {
		s.writeLogged(w, err)
		return
	}
	compiled, err := policy.Compile(net.PolicyJSON, nodeView(target), []api.NodeView{nodeView(caller)})
	if err != nil {
		writeError(w, api.ErrForbidden("acl_denied", "network policy could not be evaluated for this punch"))
		return
	}
	callerIP, err := netip.ParseAddr(strings.TrimSpace(caller.IPv4))
	if err != nil || !compiled.AllowsAnyInbound(callerIP) {
		writeError(w, api.ErrForbidden("acl_denied", "network ACL policy does not permit %s to reach %s", caller.Hostname, target.Hostname))
		return
	}
	now := s.now()
	if !s.allowPunch(caller.ID, now) {
		writeError(w, api.NewError(http.StatusTooManyRequests, "rate_limited", "too many punch requests; retry shortly"))
		return
	}
	endpoints, err := validateEndpoints(req.Endpoints)
	if err != nil {
		writeError(w, err)
		return
	}
	if len(endpoints) == 0 {
		writeError(w, api.ErrBadRequest("invalid_endpoints", "at least one candidate endpoint is required"))
		return
	}
	punchID := strings.TrimSpace(req.PunchID)
	if punchID == "" {
		punchID, err = randomHex(8)
		if err != nil {
			s.writeLogged(w, err)
			return
		}
	}
	if !punchIDRe.MatchString(punchID) {
		writeError(w, api.ErrBadRequest("invalid_punch_id", "punchId must be 1-64 characters of letters, digits, '.', '_' or '-'"))
		return
	}
	inReplyTo := strings.TrimSpace(req.InReplyTo)
	if inReplyTo != "" && !punchIDRe.MatchString(inReplyTo) {
		writeError(w, api.ErrBadRequest("invalid_in_reply_to", "inReplyTo must be 1-64 characters of letters, digits, '.', '_' or '-'"))
		return
	}
	var startAt *time.Time
	if req.StartAt != nil {
		sa := req.StartAt.UTC()
		if sa.Before(now.Add(-60*time.Second)) || sa.After(now.Add(60*time.Second)) {
			writeError(w, api.ErrBadRequest("invalid_start_at", "startAt must be within 60 seconds of server time"))
			return
		}
		startAt = &sa
	}
	ttl := 2 * s.cfg.HeartbeatInterval
	if ttl < 120*time.Second {
		ttl = 120 * time.Second
	}
	if req.TTLSec > 0 {
		requested := time.Duration(req.TTLSec) * time.Second
		if requested > ttl {
			ttl = requested
		}
		if ttl > 600*time.Second {
			ttl = 600 * time.Second
		}
	}
	stored, err := s.store.AddPunch(r.Context(), tenantID, targetID, &api.Punch{
		FromNodeID: caller.ID,
		PunchID:    punchID,
		InReplyTo:  inReplyTo,
		Endpoints:  endpoints,
		StartAt:    startAt,
		ExpiresAt:  now.Add(ttl),
	}, now)
	if err != nil {
		s.writeLogged(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, api.PunchResponse{
		OK:         true,
		ExpiresAt:  stored.ExpiresAt,
		ServerTime: now,
	})
}

func etagMatches(header, etag string) bool {
	if header == "" {
		return false
	}
	for _, part := range strings.Split(header, ",") {
		p := strings.TrimSpace(part)
		p = strings.TrimPrefix(p, "W/")
		p = strings.Trim(p, `"`)
		if p == "*" || p == etag {
			return true
		}
	}
	return false
}

func hashSecret(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

func hashSecretIfSet(secret string) string {
	if secret == "" {
		return ""
	}
	return hashSecret(secret)
}

func newSecretToken(prefix string, n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return prefix + base64.RawURLEncoding.EncodeToString(b), nil
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func decodeBase64Loose(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawStdEncoding.DecodeString(strings.TrimRight(s, "="))
}

func validCurveKey(s string) bool {
	b, err := decodeBase64Loose(s)
	return err == nil && len(b) == 32
}

func normalizeAdvertiseRoutes(in []string) ([]string, error) {
	if len(in) == 0 {
		return nil, nil
	}
	if len(in) > 64 {
		return nil, api.ErrBadRequest("invalid_routes", "at most 64 advertised routes are allowed")
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		pfx, err := netip.ParsePrefix(raw)
		if err != nil {
			return nil, api.ErrBadRequest("invalid_routes", "advertised route %q is not a valid CIDR prefix", raw)
		}
		pfx = pfx.Masked()
		if pfx.Bits() == 0 {
			return nil, api.ErrBadRequest("invalid_routes", "advertised route %q covers the default route; use exitNode instead", raw)
		}
		s := pfx.String()
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out, nil
}

func validateTags(tags []string) ([]string, error) {
	if len(tags) > 16 {
		return nil, api.ErrBadRequest("invalid_tags", "at most 16 tags are allowed")
	}
	if len(tags) == 0 {
		return nil, nil
	}
	seen := make(map[string]bool, len(tags))
	out := make([]string, 0, len(tags))
	for _, raw := range tags {
		t := strings.TrimSpace(raw)
		if !tagRe.MatchString(t) {
			return nil, api.ErrBadRequest("invalid_tags", "tag %q must match tag:<lowercase name>", raw)
		}
		if !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	return out, nil
}

func validateEndpoints(endpoints []string) ([]string, error) {
	if len(endpoints) > 32 {
		return nil, api.ErrBadRequest("invalid_endpoints", "at most 32 endpoints are allowed")
	}
	seen := make(map[string]bool, len(endpoints))
	out := make([]string, 0, len(endpoints))
	for _, raw := range endpoints {
		ep := strings.TrimSpace(raw)
		if len(ep) == 0 || len(ep) > 128 {
			return nil, api.ErrBadRequest("invalid_endpoints", "endpoint %q is not a valid ip:port", raw)
		}
		host, portStr, err := net.SplitHostPort(ep)
		if err != nil || host == "" {
			return nil, api.ErrBadRequest("invalid_endpoints", "endpoint %q must be host:port", raw)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return nil, api.ErrBadRequest("invalid_endpoints", "endpoint %q has an invalid port", raw)
		}
		if !seen[ep] {
			seen[ep] = true
			out = append(out, ep)
		}
	}
	return out, nil
}
