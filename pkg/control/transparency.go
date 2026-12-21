package control

import (
	"net/http"
	"strconv"

	"github.com/radryc/fencepost/pkg/api"
	"github.com/radryc/fencepost/pkg/transparency"
)

func transparencyEntry(action, tenantID, networkID string, node *api.Node) transparency.Entry {
	e := transparency.Entry{Action: action, TenantID: tenantID, NetworkID: networkID}
	if node != nil {
		if networkID == "" {
			e.NetworkID = node.NetworkID
		}
		e.NodeID = node.ID
		e.MachineKey = node.MachineKey
		e.NodeKey = node.NodeKey
	}
	return e
}

func (s *Server) recordTransparency(entry transparency.Entry) {
	if s.transparency == nil {
		return
	}
	if _, err := s.transparency.Append(entry); err != nil {
		s.logger.Warn("failed to append key transparency entry", "error", err)
	}
}

func (s *Server) requireTransparency(w http.ResponseWriter) bool {
	if s.transparency != nil {
		return true
	}
	if s.transparencyErr != nil {
		writeError(w, api.NewError(http.StatusServiceUnavailable, "transparency_unavailable", "key transparency log initialization failed: %v", s.transparencyErr))
		return false
	}
	writeError(w, api.NewError(http.StatusNotFound, "transparency_disabled", "key transparency log is not enabled; configure --transparency-key-file"))
	return false
}

func (s *Server) handleTransparencyKey(w http.ResponseWriter, r *http.Request) {
	if !s.requireTransparency(w) {
		return
	}
	writeJSON(w, http.StatusOK, s.transparency.KeyInfo())
}

func (s *Server) handleTransparencyLog(w http.ResponseWriter, r *http.Request) {
	if !s.requireTransparency(w) {
		return
	}
	var since uint64
	if raw := r.URL.Query().Get("since"); raw != "" {
		v, err := strconv.ParseUint(raw, 10, 64)
		if err != nil {
			writeError(w, api.ErrBadRequest("invalid_since", "since must be a non-negative integer"))
			return
		}
		since = v
	}
	resp := s.transparency.Response(since)
	writeJSON(w, http.StatusOK, resp)
}
