package main

import (
	"testing"

	"github.com/radryc/fencepost/pkg/api"
)

func TestResolvePingTarget(t *testing.T) {
	st := &api.DaemonStatus{PeerList: []api.DaemonPeer{
		{ID: "abc123", Hostname: "beta", IPv4: "100.120.0.2"},
		{ID: "def456", Hostname: "gamma", IPv4: "100.120.0.3"},
	}}
	cases := map[string]string{
		"beta":               "abc123",
		"BETA":               "abc123",
		"beta.fp.internal":   "abc123",
		"100.120.0.3":        "def456",
		"abc123":             "abc123",
		"unknown-host":       "unknown-host",
		"gamma.fp.internal.": "def456",
	}
	for input, want := range cases {
		got := resolvePingTarget(st, input)
		if got != want {
			t.Fatalf("resolvePingTarget(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestDaemonConnectionPhrase(t *testing.T) {
	cases := []struct {
		st   api.DaemonStatus
		want string
	}{
		{api.DaemonStatus{}, "not enrolled"},
		{api.DaemonStatus{Enrolled: true}, "disconnected"},
		{api.DaemonStatus{Enrolled: true, Connected: true}, "connected"},
		{api.DaemonStatus{Enrolled: true, Revoked: true}, "revoked"},
		{api.DaemonStatus{Enrolled: true, KeyRejected: true}, "key rejected"},
	}
	for _, tc := range cases {
		if got := daemonConnectionPhrase(&tc.st); got != tc.want {
			t.Fatalf("daemonConnectionPhrase(%+v) = %q, want %q", tc.st, got, tc.want)
		}
	}
}
