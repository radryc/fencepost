package api

import (
	"fmt"
	"net/http"
)

// Error is a structured API error. Code is serialized as "error", matching
// the control-plane REST contract.
type Error struct {
	Status   int    `json:"-"`
	Code     string `json:"error"`
	Message  string `json:"message"`
	TenantID string `json:"tenantId,omitempty"`
	Used     *int   `json:"used,omitempty"`
	Limit    *int   `json:"limit,omitempty"`
	Revoked  bool   `json:"revoked,omitempty"`
}

func (e *Error) Error() string {
	if e.Message == "" {
		return e.Code
	}
	return e.Code + ": " + e.Message
}

// NewError builds a generic structured error.
func NewError(status int, code, format string, args ...any) *Error {
	return &Error{
		Status:  status,
		Code:    code,
		Message: fmt.Sprintf(format, args...),
	}
}

// QuotaExceededError is the operator- and user-facing quota rejection defined
// by the control-plane contract (HTTP 403).
func QuotaExceededError(tenantID string, used, limit int) *Error {
	return &Error{
		Status:   http.StatusForbidden,
		Code:     "tenant_endpoint_quota_exceeded",
		TenantID: tenantID,
		Used:     &used,
		Limit:    &limit,
		Message: fmt.Sprintf(
			"Tenant '%s' has reached its limit of %d/%d endpoints. Remove an unused device or ask your administrator to raise the quota.",
			tenantID, used, limit),
	}
}

// StatusFor returns the HTTP status associated with err.
func StatusFor(err error) int {
	if e, ok := err.(*Error); ok && e.Status != 0 {
		return e.Status
	}
	return http.StatusInternalServerError
}

// Common sentinel-style errors returned by the store.
func ErrNotFound(resource string) *Error {
	return NewError(http.StatusNotFound, "not_found", "%s not found", resource)
}

func ErrConflict(code, format string, args ...any) *Error {
	return NewError(http.StatusConflict, code, format, args...)
}

func ErrBadRequest(code, format string, args ...any) *Error {
	return NewError(http.StatusBadRequest, code, format, args...)
}

func ErrUnauthorized(code, format string, args ...any) *Error {
	return NewError(http.StatusUnauthorized, code, format, args...)
}

func ErrForbidden(code, format string, args ...any) *Error {
	return NewError(http.StatusForbidden, code, format, args...)
}
