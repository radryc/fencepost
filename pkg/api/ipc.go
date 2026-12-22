package api

import "time"

// IPC command names used between the unprivileged fencepost CLI and the
// privileged fencepostd daemon.
const (
	IPCCommandStatus = "status"
	IPCCommandSync   = "sync"
	IPCCommandEvents = "events"
	IPCCommandPing   = "ping"
	IPCCommandUp     = "up"
	IPCCommandDown   = "down"

	// IPCCommandStrataUse updates the active Strata cluster whose connector
	// receives *.strata.local MeshDNS answers.
	IPCCommandStrataUse = "strata_use"

	// IPCCommandExitNodeUse selects or clears the exit node ("none") for
	// default-route traffic.
	IPCCommandExitNodeUse = "exit_node_use"

	// IPCCommandEnroll performs invite/auth-key enrollment on the privileged
	// daemon side so unprivileged users can join after package/service install.
	IPCCommandEnroll = "enroll"
)

// Daemon event types published over local IPC for optional UI helpers such as
// the Phase 4 per-user system tray. fencepostd itself does not depend on any
// GUI process or notification channel.
const (
	DaemonEventConnected      = "connected"
	DaemonEventDisconnected   = "disconnected"
	DaemonEventNodeRevoked    = "node_revoked"
	DaemonEventKeyRejected    = "key_rejected"
	DaemonEventCacheExpired   = "cache_expired"
	DaemonEventUpdateRequired = "update_required"
	DaemonEventDoctorWarning  = "doctor_warning"
)

// Event severities used by status clients/tray helpers.
const (
	EventSeverityInfo    = "info"
	EventSeverityWarning = "warning"
	EventSeverityError   = "error"
)

// DaemonEvent is a connection or security event published by fencepostd.
// Seq is a monotonically increasing cursor so IPC clients can poll for events
// newer than the last cursor they observed.
type DaemonEvent struct {
	Seq      uint64    `json:"seq"`
	Time     time.Time `json:"time"`
	Type     string    `json:"type"`
	Severity string    `json:"severity"`
	Message  string    `json:"message"`
	Action   string    `json:"action,omitempty"` // suggested CLI/doctor action for notification clicks
}

// IPCRequest is the single-request JSON message sent over the local IPC
// socket/pipe. Since is only used by the events command.
type IPCRequest struct {
	Command    string   `json:"command"`
	Since      uint64   `json:"since,omitempty"`
	Target     string   `json:"target,omitempty"`
	Invite     string   `json:"invite,omitempty"`
	AuthKey    string   `json:"authKey,omitempty"`
	ControlURL string   `json:"controlUrl,omitempty"`
	Hostname   string   `json:"hostname,omitempty"`
	Tags       []string `json:"tags,omitempty"`
}

// IPCResponse is the daemon's reply to an IPCRequest. Error is populated when
// OK is false.
type IPCResponse struct {
	OK          bool          `json:"ok"`
	Error       string        `json:"error,omitempty"`
	Message     string        `json:"message,omitempty"`
	Status      *DaemonStatus `json:"status,omitempty"`
	Events      []DaemonEvent `json:"events,omitempty"`
	EventCursor uint64        `json:"eventCursor,omitempty"`
}

// DaemonPeer is the CLI-facing summary of a netmap peer.
type DaemonPeer struct {
	ID              string     `json:"id"`
	Hostname        string     `json:"hostname"`
	IPv4            string     `json:"ipv4,omitempty"`
	IPv6            string     `json:"ipv6,omitempty"`
	OS              string     `json:"os,omitempty"`
	Tags            []string   `json:"tags,omitempty"`
	Endpoints       []string   `json:"endpoints,omitempty"`
	Path            string     `json:"path,omitempty"`
	PathEndpoint    string     `json:"pathEndpoint,omitempty"`
	RTTMs           int        `json:"rttMs,omitempty"`
	LastProbe       *time.Time `json:"lastProbe,omitempty"`
	PQEpoch         uint64     `json:"pqEpoch,omitempty"`
	ClusterName     string     `json:"clusterName,omitempty"`
	AdvertiseRoutes []string   `json:"advertiseRoutes,omitempty"`
	ExitNode        bool       `json:"exitNode,omitempty"`
}

// StrataCluster is a Strata cluster connector discovered from the netmap.
type StrataCluster struct {
	Name              string `json:"name"`
	IPv4              string `json:"ipv4,omitempty"`
	ConnectorID       string `json:"connectorId,omitempty"`
	ConnectorHostname string `json:"connectorHostname,omitempty"`
	Connectors        int    `json:"connectors,omitempty"`
}

// DaemonStatus reports the daemon's current enrollment, control-plane sync,
// MeshDNS, and data-plane state.
type DaemonStatus struct {
	Version                  string          `json:"version"`
	Enrolled                 bool            `json:"enrolled"`
	ControlURL               string          `json:"controlUrl,omitempty"`
	TenantID                 string          `json:"tenantId,omitempty"`
	NetworkID                string          `json:"networkId,omitempty"`
	NodeID                   string          `json:"nodeId,omitempty"`
	Hostname                 string          `json:"hostname,omitempty"`
	IPv4                     string          `json:"ipv4,omitempty"`
	Domain                   string          `json:"domain,omitempty"`
	MeshDNSIP               string          `json:"meshDnsIp,omitempty"`
	ETag                     string          `json:"etag,omitempty"`
	NetmapVersion            uint64          `json:"netmapVersion"`
	PolicyVersion            uint64          `json:"policyVersion"`
	KeyEpoch                 uint64          `json:"keyEpoch"`
	Peers                    int             `json:"peers"`
	PeerList                 []DaemonPeer    `json:"peerList,omitempty"`
	Connected                bool            `json:"connected"`
	Ready                    bool            `json:"ready"`
	ReadyDetail              string          `json:"readyDetail,omitempty"`
	Revoked                  bool            `json:"revoked,omitempty"`
	KeyRejected              bool            `json:"keyRejected,omitempty"`
	CacheExpired             bool            `json:"cacheExpired,omitempty"`
	MaxOfflineCacheHours     int             `json:"maxOfflineCacheHours,omitempty"`
	LastHeartbeat            *time.Time      `json:"lastHeartbeat,omitempty"`
	LastSync                 *time.Time      `json:"lastSync,omitempty"`
	LastError                string          `json:"lastError,omitempty"`
	PendingPunches           int             `json:"pendingPunches"`
	HeartbeatIntervalSeconds int             `json:"heartbeatIntervalSeconds,omitempty"`
	MeshRunning              bool            `json:"meshRunning"`
	DiscoListenAddr          string          `json:"discoListenAddr,omitempty"`
	Endpoints                []string        `json:"endpoints,omitempty"`
	ReflexiveEndpoint        string          `json:"reflexiveEndpoint,omitempty"`
	NATMapping               string          `json:"natMapping,omitempty"`
	FastPolling              bool            `json:"fastPolling,omitempty"`
	TUNInterface             string          `json:"tunInterface,omitempty"`
	Routes                   []string        `json:"routes,omitempty"`
	ExcludedUplinks          []string        `json:"excludedUplinks,omitempty"`
	OSConfigError            string          `json:"osConfigError,omitempty"`
	DataPlaneActive          bool            `json:"dataPlaneActive"`
	DataPlanePeers           int             `json:"dataPlanePeers,omitempty"`
	DataPlaneLastError       string          `json:"dataPlaneLastError,omitempty"`
	DNSListenAddr            string          `json:"dnsListenAddr,omitempty"`
	DNSRunning               bool            `json:"dnsRunning"`
	DNSLastError             string          `json:"dnsLastError,omitempty"`
	DNSDomains               []string        `json:"dnsDomains,omitempty"`
	DNSConfigError           string          `json:"dnsConfigError,omitempty"`
	DataPlane                string          `json:"dataPlane"`
	ActiveCluster            string          `json:"activeCluster,omitempty"`
	StrataClusters           []StrataCluster `json:"strataClusters,omitempty"`
	ExitNode                 string          `json:"exitNode,omitempty"`
	AdvertiseRoutes          []string        `json:"advertiseRoutes,omitempty"`
	ExitNodeAdvertised       bool            `json:"exitNodeAdvertised,omitempty"`
}
