package api

import "time"

// IPC command names used between the unprivileged fencepost CLI and the
// privileged fencepostd daemon.
const (
	IPCCommandStatus = "status"
	IPCCommandSync   = "sync"
	IPCCommandPing   = "ping"
	IPCCommandUp     = "up"
	IPCCommandDown   = "down"
)

// IPCRequest is the single-request JSON message sent over the local IPC
// socket.
type IPCRequest struct {
	Command string `json:"command"`
}

// IPCResponse is the daemon's reply to an IPCRequest. Error is populated when
// OK is false.
type IPCResponse struct {
	OK      bool          `json:"ok"`
	Error   string        `json:"error,omitempty"`
	Message string        `json:"message,omitempty"`
	Status  *DaemonStatus `json:"status,omitempty"`
}

// DaemonPeer is the CLI-facing summary of a netmap peer.
type DaemonPeer struct {
	ID        string   `json:"id"`
	Hostname  string   `json:"hostname"`
	IPv4      string   `json:"ipv4,omitempty"`
	IPv6      string   `json:"ipv6,omitempty"`
	OS        string   `json:"os,omitempty"`
	Tags      []string `json:"tags,omitempty"`
	Endpoints []string `json:"endpoints,omitempty"`
}

// DaemonStatus reports the daemon's current enrollment, control-plane sync,
// MagicDNS, and data-plane state.
type DaemonStatus struct {
	Version                  string       `json:"version"`
	Enrolled                 bool         `json:"enrolled"`
	ControlURL               string       `json:"controlUrl,omitempty"`
	TenantID                 string       `json:"tenantId,omitempty"`
	NetworkID                string       `json:"networkId,omitempty"`
	NodeID                   string       `json:"nodeId,omitempty"`
	Hostname                 string       `json:"hostname,omitempty"`
	IPv4                     string       `json:"ipv4,omitempty"`
	Domain                   string       `json:"domain,omitempty"`
	MagicDNSIP               string       `json:"magicDnsIp,omitempty"`
	ETag                     string       `json:"etag,omitempty"`
	NetmapVersion            uint64       `json:"netmapVersion"`
	PolicyVersion            uint64       `json:"policyVersion"`
	KeyEpoch                 uint64       `json:"keyEpoch"`
	Peers                    int          `json:"peers"`
	PeerList                 []DaemonPeer `json:"peerList,omitempty"`
	Connected                bool         `json:"connected"`
	Revoked                  bool         `json:"revoked,omitempty"`
	LastHeartbeat            *time.Time   `json:"lastHeartbeat,omitempty"`
	LastSync                 *time.Time   `json:"lastSync,omitempty"`
	LastError                string       `json:"lastError,omitempty"`
	PendingPunches           int          `json:"pendingPunches"`
	HeartbeatIntervalSeconds int          `json:"heartbeatIntervalSeconds,omitempty"`
	DNSListenAddr            string       `json:"dnsListenAddr,omitempty"`
	DNSRunning               bool         `json:"dnsRunning"`
	DNSLastError             string       `json:"dnsLastError,omitempty"`
	DataPlane                string       `json:"dataPlane"`
}
