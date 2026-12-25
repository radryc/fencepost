//go:build windows

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

const windowsServiceName = "FencepostService"

var errServiceActionCancelled = errors.New("service control cancelled by user")

type serviceState int

const (
	serviceUnknown serviceState = iota
	serviceNotInstalled
	serviceStopped
	serviceStartPending
	serviceStopPending
	serviceRunning
)

func validateServiceAction(action string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "start":
		return "start", nil
	case "stop":
		return "stop", nil
	case "restart":
		return "restart", nil
	default:
		return "", fmt.Errorf("invalid service action %q (want start, stop, or restart)", action)
	}
}

func mapServiceState(raw uint32) serviceState {
	switch raw {
	case windows.SERVICE_RUNNING:
		return serviceRunning
	case windows.SERVICE_STOPPED:
		return serviceStopped
	case windows.SERVICE_START_PENDING:
		return serviceStartPending
	case windows.SERVICE_STOP_PENDING:
		return serviceStopPending
	default:
		return serviceUnknown
	}
}

func queryWindowsServiceState(name string) serviceState {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return serviceUnknown
	}
	defer windows.CloseServiceHandle(scm)

	namePtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return serviceUnknown
	}
	h, err := windows.OpenService(scm, namePtr, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return serviceNotInstalled
		}
		return serviceUnknown
	}
	defer windows.CloseServiceHandle(h)

	var st windows.SERVICE_STATUS
	if err := windows.QueryServiceStatus(h, &st); err != nil {
		return serviceUnknown
	}
	return mapServiceState(st.CurrentState)
}

func waitForServiceHandleState(h windows.Handle, target uint32, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		var st windows.SERVICE_STATUS
		if err := windows.QueryServiceStatus(h, &st); err != nil {
			return err
		}
		if st.CurrentState == target {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out waiting for service state %d (current %d)", target, st.CurrentState)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func waitForServiceState(name string, target serviceState, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		cur := queryWindowsServiceState(name)
		if cur == target {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out waiting for %s to reach desired state", name)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func controlWindowsServiceDirect(name, action string, timeout time.Duration) error {
	act, err := validateServiceAction(action)
	if err != nil {
		return err
	}
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return err
	}
	defer windows.CloseServiceHandle(scm)

	namePtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	access := uint32(windows.SERVICE_QUERY_STATUS)
	if act == "start" || act == "restart" {
		access |= windows.SERVICE_START
	}
	if act == "stop" || act == "restart" {
		access |= windows.SERVICE_STOP
	}
	h, err := windows.OpenService(scm, namePtr, access)
	if err != nil {
		return err
	}
	defer windows.CloseServiceHandle(h)

	if act == "stop" || act == "restart" {
		var st windows.SERVICE_STATUS
		if err := windows.ControlService(h, windows.SERVICE_CONTROL_STOP, &st); err != nil {
			if !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
				return err
			}
		}
		if err := waitForServiceHandleState(h, windows.SERVICE_STOPPED, timeout); err != nil {
			return err
		}
		if act == "stop" {
			return nil
		}
	}

	if err := windows.StartService(h, 0, nil); err != nil {
		if !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
			return err
		}
	}
	return waitForServiceHandleState(h, windows.SERVICE_RUNNING, timeout)
}

func runServiceAction(action string) error {
	act, err := validateServiceAction(action)
	if err != nil {
		return err
	}
	return controlWindowsServiceDirect(windowsServiceName, act, 25*time.Second)
}

func controlWindowsService(owner windows.Handle, action string) error {
	act, err := validateServiceAction(action)
	if err != nil {
		return err
	}
	err = controlWindowsServiceDirect(windowsServiceName, act, 20*time.Second)
	if err == nil {
		return nil
	}
	if !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return err
	}

	exe, exeErr := os.Executable()
	if exeErr != nil {
		return fmt.Errorf("locate tray executable for elevation: %w", exeErr)
	}
	verbPtr, _ := windows.UTF16PtrFromString("runas")
	filePtr, _ := windows.UTF16PtrFromString(exe)
	argsPtr, _ := windows.UTF16PtrFromString("-service " + act)
	cwdPtr, _ := windows.UTF16PtrFromString(filepath.Dir(exe))

	if serr := windows.ShellExecute(owner, verbPtr, filePtr, argsPtr, cwdPtr, windows.SW_HIDE); serr != nil {
		if errors.Is(serr, windows.ERROR_CANCELLED) {
			return errServiceActionCancelled
		}
		return fmt.Errorf("elevate %s %s: %w", windowsServiceName, act, serr)
	}

	target := serviceRunning
	if act == "stop" {
		target = serviceStopped
	}
	if act == "restart" {
		// Brief pause so polling doesn't observe the pre-restart RUNNING state.
		time.Sleep(600 * time.Millisecond)
	}
	return waitForServiceState(windowsServiceName, target, 25*time.Second)
}
