// Package fencepostmobile provides the gomobile-bound Android bridge to
// github.com/radryc/fencepost/pkg/mobile.
package fencepostmobile

import (
	"github.com/radryc/fencepost/pkg/mobile"
)

// Callback receives asynchronous lifecycle updates from the embedded controller.
type Callback interface {
	OnStatusChanged(statusJSON string)
	OnLog(level, message string)
}

// Controller wraps mobile.Controller for gobind export to Kotlin/Java.
type Controller struct {
	inner *mobile.Controller
}

// NewController creates a new mobile VPN controller backed by stateDir.
func NewController(stateDir string, cb Callback) (*Controller, error) {
	inner, err := mobile.NewController(stateDir, cb)
	if err != nil {
		return nil, err
	}
	return &Controller{inner: inner}, nil
}

// Version returns the Fencepost engine version string.
func (c *Controller) Version() string { return c.inner.Version() }

// IsEnrolled reports whether the state directory holds an enrolled node config.
func (c *Controller) IsEnrolled() bool { return c.inner.IsEnrolled() }

// EnrollInvite validates and enrolls using an invite link.
func (c *Controller) EnrollInvite(inviteLink, hostname string) (string, error) {
	return c.inner.EnrollInvite(inviteLink, hostname)
}

// EnrollAuthKey enrolls using an explicit control URL and auth key.
func (c *Controller) EnrollAuthKey(controlURL, authKey, hostname string) (string, error) {
	return c.inner.EnrollAuthKey(controlURL, authKey, hostname)
}

// TunnelConfigJSON returns JSON-encoded VpnService.Builder settings.
func (c *Controller) TunnelConfigJSON() (string, error) {
	return c.inner.TunnelConfigJSON()
}

// Start binds the embedded WireGuard + MeshDNS daemon onto tunFd.
func (c *Controller) Start(tunFd int, dnsUpstreamsCSV string) error {
	return c.inner.Start(tunFd, dnsUpstreamsCSV)
}

// Stop gracefully stops the embedded daemon.
func (c *Controller) Stop() error { return c.inner.Stop() }

// StatusJSON returns the current daemon status as JSON.
func (c *Controller) StatusJSON() string { return c.inner.StatusJSON() }

// SyncNow forces an immediate netmap refresh.
func (c *Controller) SyncNow() (string, error) { return c.inner.SyncNow() }

// Ping sends a Disco/mesh ping to target.
func (c *Controller) Ping(target string) (string, error) { return c.inner.Ping(target) }

// UseStrataCluster updates the active Strata cluster alias target.
func (c *Controller) UseStrataCluster(cluster string) (string, error) {
	return c.inner.UseStrataCluster(cluster)
}

// UseExitNode selects or clears ("none") the active exit node.
func (c *Controller) UseExitNode(target string) (string, error) {
	return c.inner.UseExitNode(target)
}

// UpdateNetwork refreshes DNS upstreams and triggers roaming endpoint discovery.
func (c *Controller) UpdateNetwork(dnsUpstreamsCSV string) {
	c.inner.UpdateNetwork(dnsUpstreamsCSV)
}

// ResetEnrollment stops any running tunnel and removes local state.
func (c *Controller) ResetEnrollment() error { return c.inner.ResetEnrollment() }
