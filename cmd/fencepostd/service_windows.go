//go:build windows

package main

import (
	"context"
	"log/slog"
	"time"

	"golang.org/x/sys/windows/svc"

	"github.com/radryc/fencepost/pkg/daemon"
)

func runServiceIfNeeded(logger *slog.Logger, d *daemon.Daemon) (bool, error) {
	isService, err := svc.IsWindowsService()
	if err != nil {
		return false, err
	}
	if !isService {
		return false, nil
	}
	h := &windowsService{logger: logger, d: d}
	if err := svc.Run("FencepostService", h); err != nil {
		return true, err
	}
	return true, nil
}

type windowsService struct {
	logger *slog.Logger
	d      *daemon.Daemon
}

const (
	pbtAPMResumeSuspend   = 7
	pbtAPMResumeAutomatic = 18
)

func (s *windowsService) Execute(_ []string, requests <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	const accepts = svc.AcceptStop | svc.AcceptShutdown | svc.AcceptPowerEvent
	changes <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.d.Run(ctx) }()
	changes <- svc.Status{State: svc.Running, Accepts: accepts}

	for {
		select {
		case err := <-done:
			changes <- svc.Status{State: svc.Stopped}
			if err != nil {
				s.logger.Error("fencepostd service stopped with error", "error", err)
				return false, 1
			}
			return false, 0
		case req := <-requests:
			switch req.Cmd {
			case svc.Interrogate:
				changes <- req.CurrentStatus
			case svc.PowerEvent:
				if req.EventType == pbtAPMResumeAutomatic || req.EventType == pbtAPMResumeSuspend {
					s.logger.Info("system resumed from suspend; refreshing mesh endpoints", "eventType", req.EventType)
					s.d.NotifyNetworkChange()
				}
			case svc.Stop, svc.Shutdown:
				changes <- svc.Status{State: svc.StopPending}
				cancel()
				select {
				case err := <-done:
					changes <- svc.Status{State: svc.Stopped}
					if err != nil {
						s.logger.Error("fencepostd service stopped with error", "error", err)
						return false, 1
					}
					return false, 0
				case <-time.After(15 * time.Second):
					changes <- svc.Status{State: svc.Stopped}
					return false, 1
				}
			}
		}
	}
}
