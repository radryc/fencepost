package control

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"

	"github.com/radryc/fencepost/pkg/api"
	"github.com/radryc/fencepost/pkg/auth"
	"github.com/radryc/fencepost/pkg/store"
	"github.com/radryc/fencepost/pkg/transparency"
)

const (
	maxBodyBytes       = 1 << 20 // 1 MiB
	maxPolicyBytes     = 256 << 10
	punchRatePerMinute = 30
)

// Server is the stateless Fencepost control-plane HTTP handler.
type Server struct {
	cfg     Config
	store   store.Store
	mux     *http.ServeMux
	logger  *slog.Logger
	now     func() time.Time
	punchMu sync.Mutex
	punch   map[string][]time.Time

	oidcVerifier     *oidc.IDTokenVerifier
	oidcProviderErr  error
	firebaseVerifier *oidc.IDTokenVerifier
	firebaseErr      error
	transparency     *transparency.Log
	transparencyErr  error
	platformAdmins   map[string]bool
}

// NewServer wires all control-plane routes onto st.
func NewServer(cfg Config, st store.Store) *Server {
	s := &Server{
		cfg:            cfg,
		store:          st,
		mux:            http.NewServeMux(),
		logger:         slog.Default(),
		now:            func() time.Time { return time.Now().UTC() },
		punch:          make(map[string][]time.Time),
		platformAdmins: make(map[string]bool),
	}
	for _, admin := range cfg.PlatformAdmins {
		admin = strings.ToLower(strings.TrimSpace(admin))
		if admin != "" {
			s.platformAdmins[admin] = true
		}
	}
	if cfg.AuthMode == "oidc" {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		provider, err := oidc.NewProvider(ctx, cfg.OIDCIssuer)
		cancel()
		if err != nil {
			s.oidcProviderErr = err
		} else {
			s.oidcVerifier = provider.Verifier(&oidc.Config{ClientID: cfg.OIDCAudience})
		}
	}
	if cfg.AuthMode == "firebase" {
		jwksURL := strings.TrimSpace(cfg.FirebaseJWKSURL)
		if jwksURL == "" {
			jwksURL = defaultFirebaseJWKSURL
		}
		issuer := "https://securetoken.google.com/" + strings.TrimSpace(cfg.GCPProject)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		keys := oidc.NewRemoteKeySet(ctx, jwksURL)
		cancel()
		s.firebaseVerifier = oidc.NewVerifier(issuer, keys, &oidc.Config{ClientID: strings.TrimSpace(cfg.GCPProject)})
	}
	if cfg.TransparencyKeyFile != "" {
		tlog, err := transparency.NewLog(cfg.TransparencyKeyFile, cfg.TransparencyLogFile)
		if err != nil {
			s.transparencyErr = err
		} else {
			s.transparency = tlog
		}
	}
	s.routes()
	s.applyBootstrap()
	return s
}

// SetLogger overrides the logger used for server-side diagnostics.
func (s *Server) SetLogger(l *slog.Logger) {
	if l != nil {
		s.logger = l
	}
}

func (s *Server) routes() {
	s.mux.HandleFunc("GET /healthz", s.handleHealth)
	s.mux.HandleFunc("GET /.well-known/fencepost", s.handleWellKnown)
	s.mux.HandleFunc("GET /v1/transparency/key", s.handleTransparencyKey)
	s.mux.HandleFunc("GET /v1/transparency/log", s.handleTransparencyLog)

	// Browser-assisted device login flow.
	s.mux.HandleFunc("POST /v1/auth/device/start", s.handleDeviceStart)
	s.mux.HandleFunc("POST /v1/auth/device/approve", s.handleDeviceApprove)
	s.mux.HandleFunc("POST /v1/auth/device/poll", s.handleDevicePoll)

	// Platform admin: tenants.
	s.mux.HandleFunc("POST /v1/admin/tenants", s.handleCreateTenant)
	s.mux.HandleFunc("GET /v1/admin/tenants", s.handleListTenants)
	s.mux.HandleFunc("PATCH /v1/admin/tenants/{tenantID}", s.handleUpdateTenant)
	s.mux.HandleFunc("DELETE /v1/admin/tenants/{tenantID}", s.handleDeleteTenant)

	// Tenant-scoped management.
	s.mux.HandleFunc("GET /v1/tenants/{tenantID}/quota", s.handleQuota)
	s.mux.HandleFunc("GET /v1/tenants/{tenantID}/nodes", s.handleListNodes)
	s.mux.HandleFunc("DELETE /v1/tenants/{tenantID}/nodes/{nodeID}", s.handleDeleteNode)

	s.mux.HandleFunc("GET /v1/tenants/{tenantID}/members", s.handleListMembers)
	s.mux.HandleFunc("POST /v1/tenants/{tenantID}/members", s.handlePutMember)
	s.mux.HandleFunc("GET /v1/tenants/{tenantID}/members/{uid}", s.handleGetMember)
	s.mux.HandleFunc("DELETE /v1/tenants/{tenantID}/members/{uid}", s.handleDeleteMember)

	s.mux.HandleFunc("POST /v1/tenants/{tenantID}/invites", s.handleCreateInvite)
	s.mux.HandleFunc("GET /v1/tenants/{tenantID}/invites", s.handleListInvites)
	s.mux.HandleFunc("DELETE /v1/tenants/{tenantID}/invites/{inviteID}", s.handleRevokeInvite)

	s.mux.HandleFunc("POST /v1/tenants/{tenantID}/auth-keys", s.handleCreateAuthKey)
	s.mux.HandleFunc("GET /v1/tenants/{tenantID}/auth-keys", s.handleListAuthKeys)
	s.mux.HandleFunc("DELETE /v1/tenants/{tenantID}/auth-keys/{keyID}", s.handleRevokeAuthKey)

	s.mux.HandleFunc("GET /v1/tenants/{tenantID}/networks/{networkID}/policy", s.handleGetPolicy)
	s.mux.HandleFunc("PUT /v1/tenants/{tenantID}/networks/{networkID}/policy", s.handlePutPolicy)
	s.mux.HandleFunc("GET /v1/tenants/{tenantID}/networks/{networkID}/meshdns", s.handleMeshDNS)
	s.mux.HandleFunc("GET /v1/tenants/{tenantID}/networks/{networkID}/dns-records", s.handleListDNSRecords)
	s.mux.HandleFunc("POST /v1/tenants/{tenantID}/networks/{networkID}/dns-records", s.handleCreateDNSRecord)
	s.mux.HandleFunc("DELETE /v1/tenants/{tenantID}/networks/{networkID}/dns-records/{recordID}", s.handleDeleteDNSRecord)

	// Enrollment and node-authenticated endpoints.
	s.mux.HandleFunc("POST /v1/nodes/register", s.handleRegister)
	s.mux.HandleFunc("GET /v1/tenants/{tenantID}/nodes/{nodeID}/map", s.handleMap)
	s.mux.HandleFunc("POST /v1/tenants/{tenantID}/nodes/{nodeID}/heartbeat", s.handleHeartbeat)
	s.mux.HandleFunc("POST /v1/tenants/{tenantID}/nodes/{nodeID}/endpoints", s.handleEndpoints)
	s.mux.HandleFunc("POST /v1/tenants/{tenantID}/nodes/{nodeID}/punch", s.handlePunch)
}

// ServeHTTP implements http.Handler with panic recovery and basic headers.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	defer func() {
		if rec := recover(); rec != nil {
			s.logger.Error("panic serving request", "method", r.Method, "path", r.URL.Path, "panic", rec)
			writeError(w, api.NewError(http.StatusInternalServerError, "internal_error", "internal server error"))
		}
	}()
	w.Header().Set("X-Content-Type-Options", "nosniff")
	s.mux.ServeHTTP(w, r)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if v == nil {
		return
	}
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func writeError(w http.ResponseWriter, err error) {
	var apiErr *api.Error
	if errors.As(err, &apiErr) {
		if apiErr.Status == 0 {
			apiErr.Status = http.StatusInternalServerError
		}
		writeJSON(w, apiErr.Status, apiErr)
		return
	}
	writeJSON(w, http.StatusInternalServerError, api.NewError(http.StatusInternalServerError, "internal_error", "internal server error"))
}

func (s *Server) writeLogged(w http.ResponseWriter, err error) {
	var apiErr *api.Error
	if errors.As(err, &apiErr) && apiErr.Status >= 500 {
		s.logger.Error("request failed", "code", apiErr.Code, "message", apiErr.Message)
	} else if !errors.As(err, &apiErr) {
		s.logger.Error("request failed", "error", err)
	}
	writeError(w, err)
}

func readBody(r *http.Request, limit int64) ([]byte, error) {
	if r.Body == nil {
		return nil, nil
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil {
		return nil, api.ErrBadRequest("invalid_body", "could not read request body")
	}
	if int64(len(raw)) > limit {
		return nil, api.NewError(http.StatusRequestEntityTooLarge, "body_too_large", "request body exceeds %d bytes", limit)
	}
	return raw, nil
}

func decodeJSON(raw []byte, dst any) error {
	if len(strings.TrimSpace(string(raw))) == 0 {
		return api.ErrBadRequest("invalid_json", "request body is required")
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return api.ErrBadRequest("invalid_json", "invalid JSON body: %v", err)
	}
	return nil
}

func decodeOptionalJSON(raw []byte, dst any) error {
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return api.ErrBadRequest("invalid_json", "invalid JSON body: %v", err)
	}
	return nil
}

func (s *Server) requestBaseURL(r *http.Request) string {
	proto := r.Header.Get("X-Forwarded-Proto")
	if proto == "" {
		if r.TLS != nil {
			proto = "https"
		} else {
			proto = "http"
		}
	}
	host := r.Header.Get("X-Forwarded-Host")
	if host == "" {
		host = r.Host
	}
	return proto + "://" + host
}

type authIdentity struct {
	Subject           string
	Email             string
	PreferredUsername string
	PlatformAdmin     bool
}

func (a *authIdentity) candidates() []string {
	if a == nil {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	for _, v := range []string{a.Email, a.PreferredUsername, strings.ToLower(a.Subject)} {
		v = strings.ToLower(strings.TrimSpace(v))
		if v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

func (a *authIdentity) display() string {
	if a == nil {
		return ""
	}
	if a.Email != "" {
		return a.Email
	}
	if a.PreferredUsername != "" {
		return a.PreferredUsername
	}
	return a.Subject
}

func (s *Server) authenticateUser(r *http.Request) (*authIdentity, error) {
	h := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if len(h) <= len(prefix) || !strings.EqualFold(h[:len(prefix)], prefix) {
		return nil, api.ErrUnauthorized("unauthorized", "a valid admin or OIDC bearer token is required")
	}
	tok := strings.TrimSpace(h[len(prefix):])
	if tok == "" {
		return nil, api.ErrUnauthorized("unauthorized", "bearer token is empty")
	}
	if s.cfg.AdminToken != "" && subtle.ConstantTimeCompare([]byte(tok), []byte(s.cfg.AdminToken)) == 1 {
		return &authIdentity{Subject: "platform_admin", Email: "platform_admin", PlatformAdmin: true}, nil
	}
	switch s.cfg.AuthMode {
	case "oidc", "firebase":
		verifier := s.oidcVerifier
		providerErr := s.oidcProviderErr
		providerName := "OIDC"
		if s.cfg.AuthMode == "firebase" {
			verifier = s.firebaseVerifier
			providerErr = s.firebaseErr
			providerName = "Firebase"
		}
		if verifier == nil {
			if providerErr != nil {
				return nil, api.NewError(http.StatusServiceUnavailable, "oidc_unavailable", "%s provider initialization failed: %v", providerName, providerErr)
			}
			return nil, api.ErrUnauthorized("invalid_token", "%s verifier is not configured", providerName)
		}
		idToken, err := verifier.Verify(r.Context(), tok)
		if err != nil {
			return nil, api.ErrUnauthorized("invalid_token", "%s token verification failed: %v", providerName, err)
		}
		var claims struct {
			Email             string `json:"email"`
			Name              string `json:"name"`
			PreferredUsername string `json:"preferred_username"`
			UserID            string `json:"user_id"`
		}
		if err := idToken.Claims(&claims); err != nil {
			return nil, api.ErrUnauthorized("invalid_token", "could not decode %s claims", providerName)
		}
		subject := strings.TrimSpace(idToken.Subject)
		if subject == "" {
			subject = strings.TrimSpace(claims.UserID)
		}
		preferred := strings.TrimSpace(claims.PreferredUsername)
		if preferred == "" {
			preferred = strings.TrimSpace(claims.Name)
		}
		if preferred == "" && s.cfg.AuthMode == "firebase" {
			preferred = strings.TrimSpace(claims.Email)
		}
		ident := &authIdentity{
			Subject:           subject,
			Email:             strings.ToLower(strings.TrimSpace(claims.Email)),
			PreferredUsername: strings.ToLower(preferred),
		}
		for _, cand := range ident.candidates() {
			if s.platformAdmins[cand] {
				ident.PlatformAdmin = true
				break
			}
		}
		return ident, nil
	}
	return nil, api.ErrUnauthorized("unauthorized", "a valid platform admin bearer token is required")
}

func (s *Server) requireAdmin(w http.ResponseWriter, r *http.Request) bool {
	if s.cfg.AdminToken == "" && s.cfg.AuthMode != "oidc" && s.cfg.AuthMode != "firebase" {
		writeError(w, api.ErrForbidden("admin_api_disabled", "admin API is disabled; set --admin-token or FENCEPOST_ADMIN_TOKEN at startup"))
		return false
	}
	ident, err := s.authenticateUser(r)
	if err != nil {
		writeError(w, err)
		return false
	}
	if !ident.PlatformAdmin {
		writeError(w, api.ErrForbidden("admin_required", "platform admin role is required"))
		return false
	}
	return true
}

// requireTenantRole authorizes platform admins plus OIDC users who hold one
// of the requested roles in the tenant. tenant_admin satisfies member-level
// access.
func (s *Server) requireTenantRole(w http.ResponseWriter, r *http.Request, tenantID string, roles ...string) (*authIdentity, bool) {
	ident, err := s.authenticateUser(r)
	if err != nil {
		writeError(w, err)
		return nil, false
	}
	if ident.PlatformAdmin {
		return ident, true
	}
	if s.cfg.AuthMode != "oidc" && s.cfg.AuthMode != "firebase" {
		writeError(w, api.ErrForbidden("tenant_role_required", "tenant role is required"))
		return nil, false
	}
	allowed := make(map[string]bool, len(roles))
	for _, role := range roles {
		allowed[role] = true
	}
	var found *api.Member
	for _, cand := range ident.candidates() {
		mem, err := s.store.GetMember(r.Context(), tenantID, cand)
		if err == nil && mem != nil {
			found = mem
			break
		}
	}
	if found == nil {
		writeError(w, api.ErrForbidden("tenant_role_required", "user is not a member of tenant %q", tenantID))
		return nil, false
	}
	ok := allowed[found.Role] || (found.Role == api.RoleTenantAdmin && allowed[api.RoleMember])
	if !ok {
		writeError(w, api.ErrForbidden("tenant_role_required", "tenant role %q is not permitted for this operation", found.Role))
		return nil, false
	}
	return ident, true
}

func (s *Server) adminAuthorized(r *http.Request) bool {
	ident, err := s.authenticateUser(r)
	return err == nil && ident.PlatformAdmin
}

// authenticateNode verifies the canonical Ed25519 MachineKey request
// signature for the caller named in X-FP-Node-ID. The node must belong to the
// {tenantID} path segment.
func (s *Server) authenticateNode(r *http.Request, body []byte) (*api.Node, error) {
	nodeID := r.Header.Get(auth.HeaderNodeID)
	timestamp := r.Header.Get(auth.HeaderTimestamp)
	nonce := r.Header.Get(auth.HeaderNonce)
	signature := r.Header.Get(auth.HeaderSignature)
	if nodeID == "" || timestamp == "" || nonce == "" || signature == "" {
		return nil, api.ErrUnauthorized("missing_signature_headers", "MachineKey signature headers are required")
	}
	if len(nonce) < 16 || len(nonce) > 128 {
		return nil, api.ErrUnauthorized("invalid_nonce", "nonce must be between 16 and 128 characters")
	}
	now := s.now()
	if err := auth.CheckTimestamp(timestamp, now); err != nil {
		return nil, api.ErrUnauthorized("invalid_timestamp", "%s", err.Error())
	}
	tenantID := r.PathValue("tenantID")
	node, err := s.store.GetNode(r.Context(), tenantID, nodeID)
	if err != nil {
		var apiErr *api.Error
		if errors.As(err, &apiErr) && apiErr.Code == "not_found" {
			return nil, &api.Error{Status: http.StatusUnauthorized, Code: "node_not_found", Message: "node is not registered in this tenant", Revoked: true}
		}
		return nil, err
	}
	if err := auth.Verify(node.MachineKey, r.Method, r.URL.Path, r.URL.RawQuery, timestamp, nonce, signature, body); err != nil {
		return nil, api.ErrUnauthorized("invalid_signature", "MachineKey signature verification failed")
	}
	fresh, err := s.store.UseNonce(r.Context(), nodeID, nonce, now.Add(2*auth.ClockSkew))
	if err != nil {
		return nil, err
	}
	if !fresh {
		return nil, api.ErrUnauthorized("replayed_nonce", "request nonce was already used")
	}
	return node, nil
}

// authenticateSelf authenticates a signed request whose caller is the node ID
// in the path. Punch targets another node, so it uses authenticateNode.
func (s *Server) authenticateSelf(r *http.Request, body []byte) (*api.Node, error) {
	node, err := s.authenticateNode(r, body)
	if err != nil {
		return nil, err
	}
	if node.ID != r.PathValue("nodeID") {
		return nil, api.ErrForbidden("node_mismatch", "signed node identity does not match the path node id")
	}
	return node, nil
}

func (s *Server) allowPunch(nodeID string, now time.Time) bool {
	s.punchMu.Lock()
	defer s.punchMu.Unlock()
	cutoff := now.Add(-time.Minute)
	hits := s.punch[nodeID]
	kept := hits[:0]
	for _, t := range hits {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= punchRatePerMinute {
		s.punch[nodeID] = kept
		return false
	}
	kept = append(kept, now)
	s.punch[nodeID] = kept
	if len(s.punch) > 10000 {
		for id, list := range s.punch {
			if len(list) == 0 || !list[len(list)-1].After(cutoff) {
				delete(s.punch, id)
			}
		}
	}
	return true
}

func formatETagHeader(etag string) string {
	return fmt.Sprintf("%q", etag)
}
