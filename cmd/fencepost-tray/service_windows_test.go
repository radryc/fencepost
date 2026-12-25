//go:build windows

package main

import "testing"

func TestValidateServiceAction(t *testing.T) {
	cases := map[string]string{
		"start":     "start",
		" START ":   "start",
		"stop":      "stop",
		"Stop":      "stop",
		"restart":   "restart",
		"RESTART\n": "restart",
	}
	for input, want := range cases {
		got, err := validateServiceAction(input)
		if err != nil || got != want {
			t.Fatalf("validateServiceAction(%q) = %q, %v; want %q, nil", input, got, err, want)
		}
	}
	for _, bad := range []string{"", "reload", "delete", "start --force"} {
		if _, err := validateServiceAction(bad); err == nil {
			t.Fatalf("expected validateServiceAction(%q) to fail", bad)
		}
	}
}

func TestQueryNonExistentService(t *testing.T) {
	got := queryWindowsServiceState("FencepostNonExistentServiceTest12345")
	if got != serviceNotInstalled {
		t.Fatalf("queryWindowsServiceState(nonexistent) = %v, want %v (serviceNotInstalled)", got, serviceNotInstalled)
	}
}
