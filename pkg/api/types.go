// Package api defines the shared wire types used by the Fencepost control
// plane, daemon, CLI, and connector.
package api

import (
	"encoding/json"
	"time"
)

const (
	// DefaultCIDR is the default IPv4 mesh address pool. It sits inside the
	// RFC 6598 shared address space while avoiding common overlay VPN ranges.
	DefaultCIDR = "100.120.0.0/13"

	// DefaultMeshDNSIP is the reserved in-mesh resolver address.
	DefaultMeshDNSIP = "100.120.0.53"

	// DefaultDomain is the MeshDNS search domain.
	DefaultDomain = "fp.internal"

	// DefaultListenPort is the default UDP port used by MeshSock.
	DefaultListenPort = 41820

	// DefaultMTU is the default WireGuard tunnel MTU. 1200 leaves enough
	// headroom for WireGuard/IPv4/IPv6 overhead even when the outer path is a
	// WSL2 vEthernet/NAT link with a 1280-byte MTU (1200 + 80 = 1280).
	DefaultMTU = 1200

	// APIVersion is the version of the HTTP wire protocol.
	APIVersion = 1

	// Tenant statuses.
	StatusActive    = "active"
	StatusSuspended = "suspended"

	// Tenant roles.
	RolePlatformAdmin = "platform_admin"
	RoleTenantAdmin   = "tenant_admin"
	RoleMember        = "member"

	// Node operating-system values.
	OSWindows = "windows"
	OSUbuntu  = "ubuntu"
	OSFedora  = "fedora"
	OSK8s     = "k8s"
	OSLinux   = "linux"
	OSAndroid = "android"
)

// Tenant is an isolated account that owns one or more networks.
type Tenant struct {
	ID                  string    `json:"id"`
	Slug                string    `json:"slug"`
	Name                string    `json:"name"`
	Status              string    `json:"status"`
	MaxEndpoints        int       `json:"maxEndpoints"`
	ActiveEndpointCount int       `json:"activeEndpointCount"`
	MaxNetworks         int       `json:"maxNetworks"`
	DefaultNetworkID    string    `json:"defaultNetworkId"`
	CreatedAt           time.Time `json:"createdAt"`
	UpdatedAt           time.Time `json:"updatedAt"`
}

// Network is a single mesh address space owned by a tenant.
type Network struct {
	ID                   string          `json:"id"`
	TenantID             string          `json:"tenantId"`
	Name                 string          `json:"name"`
	CIDR                 string          `json:"cidr"`
	Domain               string          `json:"domain"`
	PublicMeshDomain     string          `json:"publicMeshDomain,omitempty"`
	MeshDNSIP            string          `json:"meshDnsIp,omitempty"`
	NextIPv4Cursor       uint32          `json:"nextIPv4Cursor"`
	NetmapVersion        uint64          `json:"netmapVersion"`
	KeyEpoch             uint64          `json:"keyEpoch"`
	PolicyVersion        uint64          `json:"policyVersion"`
	PolicyJSON           json.RawMessage `json:"policyJson,omitempty"`
	MaxOfflineCacheHours int             `json:"maxOfflineCacheHours"`
	CreatedAt            time.Time       `json:"createdAt"`
	UpdatedAt            time.Time       `json:"updatedAt"`
}

// Node is a registered device in a tenant network.
type Node struct {
	ID              string     `json:"id"`
	TenantID        string     `json:"tenantId"`
	NetworkID       string     `json:"networkId"`
	OwnerUID        string     `json:"ownerUid,omitempty"`
	Hostname        string     `json:"hostname"`
	IPv4            string     `json:"ipv4"`
	IPv6            string     `json:"ipv6,omitempty"`
	MachineKey      string     `json:"machineKey"`
	NodeKey         string     `json:"nodeKey"`
	DiscoKey        string     `json:"discoKey"`
	PQPublicKey     string     `json:"pqPublicKey,omitempty"`
	OS              string     `json:"os"`
	ClientVersion   string     `json:"clientVersion,omitempty"`
	Tags            []string   `json:"tags,omitempty"`
	ClusterName     string     `json:"clusterName,omitempty"`
	RelayPeer       bool       `json:"relayPeer,omitempty"`
	AdvertiseRoutes []string   `json:"advertiseRoutes,omitempty"`
	ExitNode        bool       `json:"exitNode,omitempty"`
	Ephemeral       bool       `json:"ephemeral,omitempty"`
	LeaseTTLSeconds int        `json:"leaseTtlSeconds,omitempty"`
	LeaseExpiresAt  *time.Time `json:"leaseExpiresAt,omitempty"`
	Endpoints       []string   `json:"endpoints,omitempty"`
	LastSeen        time.Time  `json:"lastSeen"`
	CreatedAt       time.Time  `json:"createdAt"`
	UpdatedAt       time.Time  `json:"updatedAt"`
}

// NodeStatus augments a node with live presence for inventory views.
type NodeStatus struct {
	Node
	Online bool `json:"online"`
}

// PathSummary is the compact path health reported by a heartbeat.
type PathSummary struct {
	Type  string `json:"type"` // lan | wan | relay | none
	RTTMs int    `json:"rttMs,omitempty"`
}

// Presence is the hot-path state for a node. It is never part of a netmap.
type Presence struct {
	NodeID         string           `json:"nodeId"`
	NetworkID      string           `json:"networkId"`
	ClientVersion  string           `json:"clientVersion,omitempty"`
	LastSeen       time.Time        `json:"lastSeen"`
	PathSummary    *PathSummary     `json:"pathSummary,omitempty"`
	PendingPunches map[string]Punch `json:"pendingPunches,omitempty"`
}

// Punch is a NAT-traversal rendezvous signal delivered through a heartbeat.
type Punch struct {
	FromNodeID string     `json:"fromNodeId"`
	PunchID    string     `json:"punchId"`
	InReplyTo  string     `json:"inReplyTo,omitempty"`
	Endpoints  []string   `json:"endpoints,omitempty"`
	StartAt    *time.Time `json:"startAt,omitempty"`
	ExpiresAt  time.Time  `json:"expiresAt"`
}

// DNSRecord is a custom MeshDNS override.
type DNSRecord struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	TargetNodeID string `json:"targetNodeId,omitempty"`
	TargetIPv4   string `json:"targetIPv4"`
}

// NetworkInfo is the subset of a network embedded in a netmap.
type NetworkInfo struct {
	ID               string `json:"id"`
	Name             string `json:"name"`
	CIDR             string `json:"cidr"`
	Domain           string `json:"domain"`
	PublicMeshDomain string `json:"publicMeshDomain,omitempty"`
}

// NodeView is the peer-visible portion of a node.
type NodeView struct {
	ID              string   `json:"id"`
	Hostname        string   `json:"hostname"`
	IPv4            string   `json:"ipv4"`
	IPv6            string   `json:"ipv6,omitempty"`
	OwnerUID        string   `json:"ownerUid,omitempty"`
	MachineKey      string   `json:"machineKey"`
	NodeKey         string   `json:"nodeKey"`
	DiscoKey        string   `json:"discoKey"`
	PQPublicKey     string   `json:"pqPublicKey,omitempty"`
	OS              string   `json:"os"`
	ClientVersion   string   `json:"clientVersion,omitempty"`
	Tags            []string `json:"tags,omitempty"`
	ClusterName     string   `json:"clusterName,omitempty"`
	RelayPeer       bool     `json:"relayPeer,omitempty"`
	AdvertiseRoutes []string `json:"advertiseRoutes,omitempty"`
	ExitNode        bool     `json:"exitNode,omitempty"`
	Ephemeral       bool     `json:"ephemeral,omitempty"`
	Endpoints       []string `json:"endpoints,omitempty"`
}

// Snapshot is the materialized, presence-free view of a network. It is
// cached by the control plane and invalidated by version bumps.
type Snapshot struct {
	ETag          string          `json:"etag"`
	NetmapVersion uint64          `json:"netmapVersion"`
	PolicyVersion uint64          `json:"policyVersion"`
	KeyEpoch      uint64          `json:"keyEpoch"`
	Network       NetworkInfo     `json:"network"`
	Nodes         []NodeView      `json:"nodes"`
	DNSRecords    []DNSRecord     `json:"dnsRecords,omitempty"`
	Policy        json.RawMessage `json:"policy,omitempty"`
	UpdatedAt     time.Time       `json:"updatedAt"`
}

// Netmap is the per-node document returned by GET /map.
type Netmap struct {
	ETag                     string          `json:"etag"`
	TenantID                 string          `json:"tenantId"`
	Network                  NetworkInfo     `json:"network"`
	Self                     NodeView        `json:"self"`
	Peers                    []NodeView      `json:"peers"`
	DNSRecords               []DNSRecord     `json:"dnsRecords,omitempty"`
	Policy                   json.RawMessage `json:"policy,omitempty"`
	MeshDNSIP                string          `json:"meshDnsIp"`
	HeartbeatIntervalSeconds int             `json:"heartbeatIntervalSeconds"`
	MaxOfflineCacheHours     int             `json:"maxOfflineCacheHours"`
	NetmapVersion            uint64          `json:"netmapVersion"`
	PolicyVersion            uint64          `json:"policyVersion"`
	KeyEpoch                 uint64          `json:"keyEpoch"`
	ServerTime               time.Time       `json:"serverTime"`
}

// RegisterRequest enrolls or refreshes a node.
type RegisterRequest struct {
	TenantID        string   `json:"tenantId,omitempty"`
	NodeID          string   `json:"nodeId,omitempty"`
	NetworkID       string   `json:"networkId,omitempty"`
	Hostname        string   `json:"hostname"`
	MachineKey      string   `json:"machineKey"`
	NodeKey         string   `json:"nodeKey"`
	DiscoKey        string   `json:"discoKey"`
	PQPublicKey     string   `json:"pqPublicKey,omitempty"`
	OS              string   `json:"os"`
	ClientVersion   string   `json:"clientVersion,omitempty"`
	Tags            []string `json:"tags,omitempty"`
	ClusterName     string   `json:"clusterName,omitempty"`
	RelayPeer       bool     `json:"relayPeer,omitempty"`
	AdvertiseRoutes []string `json:"advertiseRoutes,omitempty"`
	ExitNode        bool     `json:"exitNode,omitempty"`
	Ephemeral       bool     `json:"ephemeral,omitempty"`
	LeaseTTLSeconds int      `json:"leaseTtlSec,omitempty"`
	Endpoints       []string `json:"endpoints,omitempty"`
	InviteToken     string   `json:"inviteToken,omitempty"`
	AuthKey         string   `json:"authKey,omitempty"`
	EnrollmentGrant string   `json:"enrollmentGrant,omitempty"`
}

// RegisterResponse is returned after successful enrollment.
type RegisterResponse struct {
	TenantID                 string    `json:"tenantId"`
	NetworkID                string    `json:"networkId"`
	NodeID                   string    `json:"nodeId"`
	Hostname                 string    `json:"hostname"`
	IPv4                     string    `json:"ipv4"`
	IPv6                     string    `json:"ipv6,omitempty"`
	Domain                   string    `json:"domain"`
	ETag                     string    `json:"etag"`
	HeartbeatIntervalSeconds int       `json:"heartbeatIntervalSeconds"`
	MaxOfflineCacheHours     int       `json:"maxOfflineCacheHours"`
	ServerTime               time.Time `json:"serverTime"`
}

// HeartbeatRequest is the hot-path presence update.
type HeartbeatRequest struct {
	ClientVersion string       `json:"clientVersion,omitempty"`
	PathSummary   *PathSummary `json:"pathSummary,omitempty"`
}

// HeartbeatResponse reports pending rendezvous signals and version changes.
type HeartbeatResponse struct {
	PendingPunches           []Punch   `json:"pendingPunches"`
	NetmapVersion            uint64    `json:"netmapVersion"`
	PolicyVersion            uint64    `json:"policyVersion"`
	KeyEpoch                 uint64    `json:"keyEpoch"`
	Revoked                  bool      `json:"revoked"`
	ServerTime               time.Time `json:"serverTime"`
	HeartbeatIntervalSeconds int       `json:"heartbeatIntervalSeconds"`
}

// EndpointsRequest updates a node's LAN/WAN candidates.
type EndpointsRequest struct {
	Endpoints []string `json:"endpoints"`
}

// EndpointsResponse reports the resulting versions.
type EndpointsResponse struct {
	ETag          string `json:"etag"`
	NetmapVersion uint64 `json:"netmapVersion"`
	PolicyVersion uint64 `json:"policyVersion"`
	KeyEpoch      uint64 `json:"keyEpoch"`
}

// PunchRequest asks the control plane to rendezvous with a peer.
type PunchRequest struct {
	PunchID   string     `json:"punchId,omitempty"`
	InReplyTo string     `json:"inReplyTo,omitempty"`
	Endpoints []string   `json:"endpoints,omitempty"`
	StartAt   *time.Time `json:"startAt,omitempty"`
	TTLSec    int        `json:"ttlSec,omitempty"`
}

// PunchResponse acknowledges a stored rendezvous signal.
type PunchResponse struct {
	OK         bool      `json:"ok"`
	ExpiresAt  time.Time `json:"expiresAt"`
	ServerTime time.Time `json:"serverTime"`
}

// CreateTenantRequest creates a tenant and its default network.
type CreateTenantRequest struct {
	Slug                 string `json:"slug"`
	Name                 string `json:"name,omitempty"`
	MaxEndpoints         *int   `json:"maxEndpoints,omitempty"`
	MaxNetworks          int    `json:"maxNetworks,omitempty"`
	NetworkName          string `json:"networkName,omitempty"`
	CIDR                 string `json:"cidr,omitempty"`
	Domain               string `json:"domain,omitempty"`
	PublicMeshDomain     string `json:"publicMeshDomain,omitempty"`
	MaxOfflineCacheHours int    `json:"maxOfflineCacheHours,omitempty"`
}

// UpdateTenantRequest patches mutable tenant fields.
type UpdateTenantRequest struct {
	MaxEndpoints *int    `json:"maxEndpoints,omitempty"`
	MaxNetworks  *int    `json:"maxNetworks,omitempty"`
	Status       *string `json:"status,omitempty"`
}

// Member is a tenant-scoped user membership record.
type Member struct {
	UID       string    `json:"uid"`
	TenantID  string    `json:"tenantId"`
	Email     string    `json:"email,omitempty"`
	Role      string    `json:"role"`
	AddedAt   time.Time `json:"addedAt"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// UpsertMemberRequest adds or updates a tenant member and role.
type UpsertMemberRequest struct {
	UID   string `json:"uid,omitempty"`
	Email string `json:"email,omitempty"`
	Role  string `json:"role"`
}

// TenantWithNetwork is returned when a tenant is created.
type TenantWithNetwork struct {
	Tenant  *Tenant  `json:"tenant"`
	Network *Network `json:"network"`
}

// Quota describes tenant endpoint usage.
type Quota struct {
	Used      int    `json:"used"`
	Limit     int    `json:"limit"`
	Remaining int    `json:"remaining"`
	Status    string `json:"status"`
}

// CreateInviteRequest creates a short-lived opaque invite.
type CreateInviteRequest struct {
	Role       string `json:"role,omitempty"`
	MaxUses    int    `json:"maxUses,omitempty"`
	TTLSeconds int    `json:"ttlSec,omitempty"`
}

// Invite is the public metadata for an invite token.
type Invite struct {
	ID        string    `json:"id"`
	TenantID  string    `json:"tenantId"`
	NetworkID string    `json:"networkId"`
	Role      string    `json:"role"`
	MaxUses   int       `json:"maxUses"`
	Uses      int       `json:"uses"`
	ExpiresAt time.Time `json:"expiresAt"`
	Revoked   bool      `json:"revoked"`
	CreatedAt time.Time `json:"createdAt"`
}

// InviteCreated includes the one-time plaintext token and a ready-to-paste
// fencepost:// link.
type InviteCreated struct {
	Invite
	Token     string `json:"token"`
	InviteURL string `json:"inviteUrl"`
}

// CreateAuthKeyRequest creates a reusable or single-use pre-auth key.
type CreateAuthKeyRequest struct {
	Reusable    bool     `json:"reusable,omitempty"`
	Ephemeral   bool     `json:"ephemeral,omitempty"`
	Tags        []string `json:"tags,omitempty"`
	ClusterName string   `json:"clusterName,omitempty"`
	TTLSeconds  int      `json:"ttlSec,omitempty"`
}

// AuthKey is the public metadata for a pre-auth key.
type AuthKey struct {
	ID          string    `json:"id"`
	TenantID    string    `json:"tenantId"`
	NetworkID   string    `json:"networkId"`
	Reusable    bool      `json:"reusable"`
	Ephemeral   bool      `json:"ephemeral"`
	Tags        []string  `json:"tags,omitempty"`
	ClusterName string    `json:"clusterName,omitempty"`
	ExpiresAt   time.Time `json:"expiresAt"`
	Revoked     bool      `json:"revoked"`
	CreatedAt   time.Time `json:"createdAt"`
}

// AuthKeyCreated includes the one-time plaintext key.
type AuthKeyCreated struct {
	AuthKey
	Key string `json:"key"`
}

// WellKnown is served at /.well-known/fencepost for auto-discovery.
type WellKnown struct {
	Version                  int      `json:"version"`
	APIURL                   string   `json:"apiUrl"`
	ConsoleURL               string   `json:"consoleUrl,omitempty"`
	Domain                   string   `json:"domain,omitempty"`
	MeshDomain               string   `json:"meshDomain,omitempty"`
	AuthModes                []string `json:"authModes"`
	STUNServers              []string `json:"stunServers"`
	HeartbeatIntervalSeconds int      `json:"heartbeatIntervalSeconds"`
	DefaultMaxEndpoints      int      `json:"defaultMaxEndpoints"`
	MeshDNSIP                string   `json:"meshDnsIp,omitempty"`
	TransparencyKey          string   `json:"transparencyKey,omitempty"`
	TransparencyURL          string   `json:"transparencyUrl,omitempty"`
}

// Health is returned by /healthz.
type Health struct {
	Status  string    `json:"status"`
	Version string    `json:"version"`
	Time    time.Time `json:"time"`
}

// PolicyResponse wraps a network policy document.
type PolicyResponse struct {
	Policy        json.RawMessage `json:"policy"`
	PolicyVersion uint64          `json:"policyVersion"`
	NetmapVersion uint64          `json:"netmapVersion"`
	KeyEpoch      uint64          `json:"keyEpoch"`
}

// DeviceAuth records a browser-assisted device login flow.
type DeviceAuth struct {
	DeviceCodeHash string    `json:"-"`
	UserCode       string    `json:"userCode"`
	MachineKey     string    `json:"machineKey"`
	Status         string    `json:"status"` // pending | approved | expired | consumed
	TenantID       string    `json:"tenantId,omitempty"`
	NetworkID      string    `json:"networkId,omitempty"`
	ApprovedBy     string    `json:"approvedBy,omitempty"`
	GrantIssued    bool      `json:"grantIssued,omitempty"`
	ExpiresAt      time.Time `json:"expiresAt"`
	CreatedAt      time.Time `json:"createdAt"`
}

// DeviceAuthStartRequest starts a device login. MachineKey is the node's
// Ed25519 public key used to authenticate poll requests until enrollment.
type DeviceAuthStartRequest struct {
	MachineKey string `json:"machineKey"`
}

// DeviceAuthStartResponse is returned by /v1/auth/device/start.
type DeviceAuthStartResponse struct {
	DeviceCode       string `json:"deviceCode"`
	UserCode         string `json:"userCode"`
	VerificationURL  string `json:"verificationUrl"`
	ExpiresInSeconds int    `json:"expiresInSeconds"`
	IntervalSeconds  int    `json:"intervalSeconds"`
}

// DeviceAuthApproveRequest approves a pending device login from the console
// or an administrator.
type DeviceAuthApproveRequest struct {
	UserCode  string `json:"userCode"`
	TenantID  string `json:"tenantId"`
	NetworkID string `json:"networkId,omitempty"`
}

// DeviceAuthPollRequest polls a pending device login using MachineKey-signed
// headers.
type DeviceAuthPollRequest struct {
	DeviceCode string `json:"deviceCode"`
}

// DeviceAuthPollResponse reports login approval and returns a short-lived
// single-use enrollment grant token once approved.
type DeviceAuthPollResponse struct {
	Status           string `json:"status"`
	EnrollmentToken  string `json:"enrollmentToken,omitempty"`
	TenantID         string `json:"tenantId,omitempty"`
	NetworkID        string `json:"networkId,omitempty"`
	ExpiresInSeconds int    `json:"expiresInSeconds,omitempty"`
}

// CreateDNSRecordRequest adds a custom MeshDNS override. Exactly one of
// TargetNodeID or TargetIPv4 must be supplied.
type CreateDNSRecordRequest struct {
	Name         string `json:"name"`
	TargetNodeID string `json:"targetNodeId,omitempty"`
	TargetIPv4   string `json:"targetIPv4,omitempty"`
}

// DNSRecordsResponse lists custom MeshDNS overrides for a network.
type DNSRecordsResponse struct {
	Records []DNSRecord `json:"records"`
}

// MeshDNSEntry describes one effective MeshDNS answer and where it comes from.
type MeshDNSEntry struct {
	Name       string `json:"name"`
	TargetIPv4 string `json:"targetIpv4,omitempty"`
	TargetIPv6 string `json:"targetIpv6,omitempty"`
	Wildcard   bool   `json:"wildcard,omitempty"`
	Source     string `json:"source"` // node | cluster-alias | cluster-internal | custom
	Detail     string `json:"detail,omitempty"`
}

// MeshDNSCluster describes a discovered Strata cluster connector.
type MeshDNSCluster struct {
	Name              string `json:"name"`
	IPv4              string `json:"ipv4,omitempty"`
	ConnectorID       string `json:"connectorId,omitempty"`
	ConnectorHostname string `json:"connectorHostname,omitempty"`
	Connectors        int    `json:"connectors,omitempty"`
}

// MeshDNSResponse explains the effective MeshDNS records and built-in names
// for a network, including their origin (enrolled node, Strata alias, cluster
// internal suffix, or custom override).
type MeshDNSResponse struct {
	NetworkID        string           `json:"networkId"`
	Domain           string           `json:"domain"`
	PublicMeshDomain string           `json:"publicMeshDomain,omitempty"`
	MeshDNSIP        string           `json:"meshDnsIp,omitempty"`
	ActiveCluster    string           `json:"activeCluster,omitempty"`
	Clusters         []MeshDNSCluster `json:"clusters,omitempty"`
	ServedDomains    []string         `json:"servedDomains,omitempty"`
	Entries          []MeshDNSEntry   `json:"entries"`
}
