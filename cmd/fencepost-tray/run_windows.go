//go:build windows

package main

import (
	"bytes"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"image"
	"image/png"
	"math"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/radryc/fencepost/pkg/api"
	"github.com/radryc/fencepost/pkg/tray"
)

const (
	trayWindowClass = "FencepostTrayWindow"
	trayMutexName   = `Local\FencepostTrayIndicator`
	trayIconID      = 1
	trayIconSize    = 32

	// Window styles & messages.
	wsOverlapped   = 0x00000000
	wmNull         = 0x0000
	wmDestroy      = 0x0002
	wmClose        = 0x0010
	wmEndSession   = 0x0016
	wmContextMenu  = 0x007B
	wmLButtonUp    = 0x0202
	wmRButtonUp    = 0x0205
	wmApp          = 0x8000
	wmTrayCallback = wmApp + 1
	wmAppRefresh   = wmApp + 2
	wmAppNotify    = wmApp + 3

	// Shell_NotifyIconW constants.
	nimAdd     = 0x00000000
	nimModify  = 0x00000001
	nimDelete  = 0x00000002
	nifMessage = 0x00000001
	nifIcon    = 0x00000002
	nifTip     = 0x00000004
	nifInfo    = 0x00000010

	niifInfo    = 0x00000001
	niifWarning = 0x00000002
	niifError   = 0x00000003

	// Menu flags.
	mfString    = 0x00000000
	mfGrayed    = 0x00000001
	mfDisabled  = 0x00000002
	mfSeparator = 0x00000800

	tpmRightButton = 0x0002
	tpmBottomAlign = 0x0020
	tpmReturnCmd   = 0x0100
	tpmNonotify    = 0x0080

	// Menu command IDs.
	cmdConnect        = 101
	cmdDisconnect     = 102
	cmdSync           = 103
	cmdCopyIP         = 104
	cmdOpenStatus     = 105
	cmdOpenDoctor     = 106
	cmdQuit           = 107
	cmdStartService   = 108
	cmdStopService    = 109
	cmdRestartService = 110

	// GDI / Clipboard constants.
	dibRGBColors  = 0
	cfUnicodeText = 13
	gmemMoveable  = 0x0002
)

var (
	user32   = windows.NewLazySystemDLL("user32.dll")
	shell32  = windows.NewLazySystemDLL("shell32.dll")
	gdi32    = windows.NewLazySystemDLL("gdi32.dll")
	kernel32 = windows.NewLazySystemDLL("kernel32.dll")

	procRegisterClassExW     = user32.NewProc("RegisterClassExW")
	procCreateWindowExW      = user32.NewProc("CreateWindowExW")
	procDestroyWindow        = user32.NewProc("DestroyWindow")
	procDefWindowProcW       = user32.NewProc("DefWindowProcW")
	procGetMessageW          = user32.NewProc("GetMessageW")
	procTranslateMessage     = user32.NewProc("TranslateMessage")
	procDispatchMessageW     = user32.NewProc("DispatchMessageW")
	procPostMessageW         = user32.NewProc("PostMessageW")
	procPostQuitMessage      = user32.NewProc("PostQuitMessage")
	procRegisterWindowMsgW   = user32.NewProc("RegisterWindowMessageW")
	procCreatePopupMenu      = user32.NewProc("CreatePopupMenu")
	procAppendMenuW          = user32.NewProc("AppendMenuW")
	procDestroyMenu          = user32.NewProc("DestroyMenu")
	procTrackPopupMenu       = user32.NewProc("TrackPopupMenu")
	procGetCursorPos         = user32.NewProc("GetCursorPos")
	procSetForegroundWindow  = user32.NewProc("SetForegroundWindow")
	procCreateIconIndirect   = user32.NewProc("CreateIconIndirect")
	procDestroyIcon          = user32.NewProc("DestroyIcon")
	procOpenClipboard        = user32.NewProc("OpenClipboard")
	procCloseClipboard       = user32.NewProc("CloseClipboard")
	procEmptyClipboard       = user32.NewProc("EmptyClipboard")
	procSetClipboardData     = user32.NewProc("SetClipboardData")

	procShellNotifyIconW = shell32.NewProc("Shell_NotifyIconW")

	procCreateDIBSection = gdi32.NewProc("CreateDIBSection")
	procCreateBitmap     = gdi32.NewProc("CreateBitmap")
	procDeleteObject     = gdi32.NewProc("DeleteObject")

	procGetModuleHandleW = kernel32.NewProc("GetModuleHandleW")
	procGlobalAlloc      = kernel32.NewProc("GlobalAlloc")
	procGlobalLock       = kernel32.NewProc("GlobalLock")
	procGlobalUnlock     = kernel32.NewProc("GlobalUnlock")
	procGlobalFree       = kernel32.NewProc("GlobalFree")
)

type wndClassEx struct {
	CbSize        uint32
	Style         uint32
	LpfnWndProc   uintptr
	CbClsExtra    int32
	CbWndExtra    int32
	HInstance     windows.Handle
	HIcon         windows.Handle
	HCursor       windows.Handle
	HbrBackground windows.Handle
	LpszMenuName  *uint16
	LpszClassName *uint16
	HIconSm       windows.Handle
}

type notifyIconData struct {
	CbSize           uint32
	Hwnd             windows.Handle
	UID              uint32
	UFlags           uint32
	UCallbackMessage uint32
	HIcon            windows.Handle
	SzTip            [128]uint16
	DwState          uint32
	DwStateMask      uint32
	SzInfo           [256]uint16
	UTimeoutOrVer    uint32
	SzInfoTitle      [64]uint16
	DwInfoFlags      uint32
	GuidItem         windows.GUID
	HBalloonIcon     windows.Handle
}

type point struct {
	X int32
	Y int32
}

type msg struct {
	Hwnd    windows.Handle
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      point
}

type bitmapInfoHeader struct {
	BiSize          uint32
	BiWidth         int32
	BiHeight        int32
	BiPlanes        uint16
	BiBitCount      uint16
	BiCompression   uint32
	BiSizeImage     uint32
	BiXPelsPerMeter int32
	BiYPelsPerMeter int32
	BiClrUsed       uint32
	BiClrImportant  uint32
}

type bitmapInfo struct {
	BmiHeader bitmapInfoHeader
	BmiColors [1]uint32
}

type iconInfo struct {
	FIcon    int32
	XHotspot uint32
	YHotspot uint32
	HbmMask  windows.Handle
	HbmColor windows.Handle
}

type balloonNotice struct {
	title string
	body  string
	flags uint32
}

type winTray struct {
	client    tray.IPCClient
	refreshCh chan struct{}
	ctx       context.Context

	hwnd              windows.Handle
	taskbarCreatedMsg uint32
	icons             map[tray.IndicatorState]windows.Handle
	app               *trayAppWindow

	mu            sync.Mutex
	snapshot      tray.Snapshot
	pendingNotice []balloonNotice
	iconAdded     bool
	serviceBusy   bool
	serviceAction string
}

var (
	activeTrayMu sync.Mutex
	activeTray   *winTray
)

func runTray(ctx context.Context, sock string, interval time.Duration) error {
	mutexName, err := windows.UTF16PtrFromString(trayMutexName)
	if err != nil {
		return err
	}
	hMutex, err := windows.CreateMutex(nil, false, mutexName)
	if err != nil {
		if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			if hMutex != 0 {
				_ = windows.CloseHandle(hMutex)
			}
			return nil
		}
		return fmt.Errorf("create single-instance mutex: %w", err)
	}
	defer windows.CloseHandle(hMutex)

	t := &winTray{
		client:    tray.IPCClient{Socket: sock},
		refreshCh: make(chan struct{}, 1),
		ctx:       ctx,
		icons:     make(map[tray.IndicatorState]windows.Handle),
		snapshot:  tray.SummarizeStatus(nil, errors.New("starting")),
	}
	defer t.destroyIcons()

	readyCh := make(chan error, 1)
	loopDone := make(chan error, 1)

	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		loopDone <- t.runMessageLoop(readyCh)
	}()

	if err := <-readyCh; err != nil {
		return err
	}

	pollCtx, cancelPoll := context.WithCancel(ctx)
	defer cancelPoll()

	pollDone := make(chan struct{})
	go func() {
		defer close(pollDone)
		t.pollLoop(pollCtx, interval)
	}()

	go func() {
		<-ctx.Done()
		if t.hwnd != 0 {
			_, _, _ = procPostMessageW.Call(uintptr(t.hwnd), wmClose, 0, 0)
		}
	}()

	err = <-loopDone
	cancelPoll()
	<-pollDone
	return err
}

func (t *winTray) runMessageLoop(ready chan<- error) error {
	enableDPIAwareness()
	hInst, _, _ := procGetModuleHandleW.Call(0)
	className, err := windows.UTF16PtrFromString(trayWindowClass)
	if err != nil {
		ready <- err
		return err
	}
	taskbarCreatedStr, err := windows.UTF16PtrFromString("TaskbarCreated")
	if err != nil {
		ready <- err
		return err
	}
	msgID, _, _ := procRegisterWindowMsgW.Call(uintptr(unsafe.Pointer(taskbarCreatedStr)))
	t.taskbarCreatedMsg = uint32(msgID)

	for _, state := range []tray.IndicatorState{
		tray.StateOffline,
		tray.StateNotEnrolled,
		tray.StateDisconnected,
		tray.StateConnecting,
		tray.StateConnected,
		tray.StateError,
	} {
		hIcon, err := createStatusIcon(state)
		if err != nil {
			t.destroyIcons()
			err = fmt.Errorf("create tray icon for state %d: %w", state, err)
			ready <- err
			return err
		}
		t.icons[state] = hIcon
	}

	wc := wndClassEx{
		CbSize:        uint32(unsafe.Sizeof(wndClassEx{})),
		LpfnWndProc:   syscall.NewCallback(trayWndProc),
		HInstance:     windows.Handle(hInst),
		LpszClassName: className,
	}
	if r, _, callErr := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))); r == 0 {
		err := fmt.Errorf("RegisterClassExW: %w", callErr)
		ready <- err
		return err
	}

	title, _ := windows.UTF16PtrFromString("Fencepost Tray Indicator")
	hwnd, _, callErr := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(title)),
		wsOverlapped,
		0, 0, 0, 0,
		0, 0,
		hInst,
		0,
	)
	if hwnd == 0 {
		err := fmt.Errorf("CreateWindowExW: %w", callErr)
		ready <- err
		return err
	}
	t.hwnd = windows.Handle(hwnd)

	activeTrayMu.Lock()
	activeTray = t
	activeTrayMu.Unlock()
	defer func() {
		activeTrayMu.Lock()
		if activeTray == t {
			activeTray = nil
		}
		activeTrayMu.Unlock()
	}()

	t.addIcon()
	ready <- nil

	var m msg
	for {
		ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(ret) <= 0 {
			break
		}
		_, _, _ = procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		_, _, _ = procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
	return nil
}

func trayWndProc(hwnd windows.Handle, uMsg uint32, wParam, lParam uintptr) uintptr {
	activeTrayMu.Lock()
	t := activeTray
	activeTrayMu.Unlock()
	if t != nil {
		if t.taskbarCreatedMsg != 0 && uMsg == t.taskbarCreatedMsg {
			t.addIcon()
			return 0
		}
		switch uMsg {
		case wmTrayCallback:
			event := uint32(lParam & 0xFFFF)
			switch event {
			case wmRButtonUp, wmLButtonUp, wmContextMenu:
				t.showContextMenu()
				return 0
			}
		case wmAppRefresh:
			t.updateIcon()
			return 0
		case wmAppNotify:
			t.flushNotices()
			return 0
		case wmClose:
			_, _, _ = procDestroyWindow.Call(uintptr(hwnd))
			return 0
		case wmEndSession:
			t.destroyAppWindow()
			t.deleteIcon()
			return 0
		case wmDestroy:
			t.destroyAppWindow()
			t.deleteIcon()
			_, _, _ = procPostQuitMessage.Call(0)
			return 0
		}
	}
	ret, _, _ := procDefWindowProcW.Call(uintptr(hwnd), uintptr(uMsg), wParam, lParam)
	return ret
}

func (t *winTray) pollLoop(ctx context.Context, interval time.Duration) {
	seeded := false
	mon := &tray.Monitor{
		Source: t.client,
		Notifier: tray.NotifierFunc(func(_ context.Context, title, body, _ string) error {
			t.enqueueNotice(title, body, notificationIconFlag(title))
			return nil
		}),
	}

	pollOnce := func() {
		reqCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		st, err := t.client.Status(reqCtx)
		cancel()

		snap := tray.SummarizeStatus(st, err)
		t.mu.Lock()
		changed := t.snapshot.State != snap.State ||
			t.snapshot.Tooltip != snap.Tooltip ||
			t.snapshot.Summary != snap.Summary ||
			t.snapshot.Detail != snap.Detail
		t.snapshot = snap
		app := t.app
		t.mu.Unlock()
		if changed && t.hwnd != 0 {
			_, _, _ = procPostMessageW.Call(uintptr(t.hwnd), wmAppRefresh, 0, 0)
		}
		if app != nil {
			app.onStatusSnapshot(snap)
		}

		if err != nil {
			return
		}
		evCtx, evCancel := context.WithTimeout(ctx, 3*time.Second)
		defer evCancel()
		if !seeded {
			if serr := mon.SeedCursor(evCtx); serr == nil {
				seeded = true
			}
			return
		}
		_, _ = mon.Poll(evCtx)
	}

	pollOnce()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.refreshCh:
			pollOnce()
		case <-ticker.C:
			pollOnce()
		}
	}
}

func (t *winTray) enqueueNotice(title, body string, flags uint32) {
	t.mu.Lock()
	t.pendingNotice = append(t.pendingNotice, balloonNotice{title: title, body: body, flags: flags})
	t.mu.Unlock()
	if t.hwnd != 0 {
		_, _, _ = procPostMessageW.Call(uintptr(t.hwnd), wmAppNotify, 0, 0)
	}
}

func (t *winTray) addIcon() {
	t.mu.Lock()
	snap := t.snapshot
	t.mu.Unlock()

	var nid notifyIconData
	nid.CbSize = uint32(unsafe.Sizeof(nid))
	nid.Hwnd = t.hwnd
	nid.UID = trayIconID
	nid.UFlags = nifMessage | nifIcon | nifTip
	nid.UCallbackMessage = wmTrayCallback
	nid.HIcon = t.icons[snap.State]
	copyUTF16(nid.SzTip[:], snap.Tooltip)

	r, _, _ := procShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&nid)))
	t.mu.Lock()
	t.iconAdded = r != 0
	t.mu.Unlock()
}

func (t *winTray) updateIcon() {
	t.mu.Lock()
	added := t.iconAdded
	snap := t.snapshot
	t.mu.Unlock()
	if !added {
		t.addIcon()
		return
	}

	var nid notifyIconData
	nid.CbSize = uint32(unsafe.Sizeof(nid))
	nid.Hwnd = t.hwnd
	nid.UID = trayIconID
	// Update icon and tooltip only; omit NIF_INFO so old balloons never replay.
	nid.UFlags = nifIcon | nifTip
	nid.HIcon = t.icons[snap.State]
	copyUTF16(nid.SzTip[:], snap.Tooltip)
	_, _, _ = procShellNotifyIconW.Call(nimModify, uintptr(unsafe.Pointer(&nid)))
}

func (t *winTray) flushNotices() {
	t.mu.Lock()
	notices := t.pendingNotice
	t.pendingNotice = nil
	added := t.iconAdded
	snap := t.snapshot
	t.mu.Unlock()
	if !added || len(notices) == 0 {
		return
	}
	// Show the latest queued notice via the persistent icon.
	n := notices[len(notices)-1]
	var nid notifyIconData
	nid.CbSize = uint32(unsafe.Sizeof(nid))
	nid.Hwnd = t.hwnd
	nid.UID = trayIconID
	nid.UFlags = nifInfo | nifIcon | nifTip
	nid.HIcon = t.icons[snap.State]
	nid.DwInfoFlags = n.flags
	copyUTF16(nid.SzTip[:], snap.Tooltip)
	copyUTF16(nid.SzInfoTitle[:], n.title)
	copyUTF16(nid.SzInfo[:], n.body)
	_, _, _ = procShellNotifyIconW.Call(nimModify, uintptr(unsafe.Pointer(&nid)))
}

func (t *winTray) deleteIcon() {
	t.mu.Lock()
	added := t.iconAdded
	t.iconAdded = false
	t.mu.Unlock()
	if !added || t.hwnd == 0 {
		return
	}
	var nid notifyIconData
	nid.CbSize = uint32(unsafe.Sizeof(nid))
	nid.Hwnd = t.hwnd
	nid.UID = trayIconID
	_, _, _ = procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))
}

func (t *winTray) destroyIcons() {
	for state, h := range t.icons {
		if h != 0 {
			_, _, _ = procDestroyIcon.Call(uintptr(h))
		}
		delete(t.icons, state)
	}
}

func (t *winTray) showContextMenu() {
	t.mu.Lock()
	snap := t.snapshot
	svcBusy := t.serviceBusy
	t.mu.Unlock()

	hMenu, _, _ := procCreatePopupMenu.Call()
	if hMenu == 0 {
		return
	}
	defer procDestroyMenu.Call(hMenu)

	appendMenuText(hMenu, mfString|mfDisabled|mfGrayed, 0, snap.Summary)
	if snap.Detail != "" {
		appendMenuText(hMenu, mfString|mfDisabled|mfGrayed, 0, snap.Detail)
	}
	appendMenuSep(hMenu)

	enrolled := snap.Status != nil && snap.Status.Enrolled
	connected := snap.Status != nil && snap.Status.Connected

	connectFlags := uint32(mfString)
	if !enrolled || connected {
		connectFlags |= mfDisabled | mfGrayed
	}
	disconnectFlags := uint32(mfString)
	if !enrolled || !connected {
		disconnectFlags |= mfDisabled | mfGrayed
	}
	syncFlags := uint32(mfString)
	if !enrolled {
		syncFlags |= mfDisabled | mfGrayed
	}
	appendMenuText(hMenu, connectFlags, cmdConnect, "Connect")
	appendMenuText(hMenu, disconnectFlags, cmdDisconnect, "Disconnect")
	appendMenuText(hMenu, syncFlags, cmdSync, "Sync Now")
	if svcState := queryWindowsServiceState(windowsServiceName); svcState != serviceNotInstalled {
		appendMenuSep(hMenu)
		startFlags := uint32(mfString)
		if svcBusy || svcState != serviceStopped {
			startFlags |= mfDisabled | mfGrayed
		}
		stopFlags := uint32(mfString)
		if svcBusy || svcState != serviceRunning {
			stopFlags |= mfDisabled | mfGrayed
		}
		restartFlags := uint32(mfString)
		if svcBusy || (svcState != serviceRunning && svcState != serviceStopped) {
			restartFlags |= mfDisabled | mfGrayed
		}
		appendMenuText(hMenu, startFlags, cmdStartService, "Start Service")
		appendMenuText(hMenu, stopFlags, cmdStopService, "Stop Service")
		appendMenuText(hMenu, restartFlags, cmdRestartService, "Restart Service")
	}
	appendMenuSep(hMenu)

	ipv4 := ""
	if snap.Status != nil {
		ipv4 = snap.Status.IPv4
	}
	copyLabel := "Copy VPN IP"
	copyFlags := uint32(mfString)
	if ipv4 != "" {
		copyLabel = fmt.Sprintf("Copy VPN IP (%s)", ipv4)
	} else {
		copyFlags |= mfDisabled | mfGrayed
	}
	appendMenuText(hMenu, copyFlags, cmdCopyIP, copyLabel)
	appendMenuText(hMenu, mfString, cmdOpenStatus, "Open Status")
	appendMenuText(hMenu, mfString, cmdOpenDoctor, "Run Doctor")
	appendMenuSep(hMenu)
	appendMenuText(hMenu, mfString, cmdQuit, "Quit Tray Indicator")

	var pt point
	_, _, _ = procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	_, _, _ = procSetForegroundWindow.Call(uintptr(t.hwnd))
	cmdID, _, _ := procTrackPopupMenu.Call(
		hMenu,
		tpmRightButton|tpmBottomAlign|tpmReturnCmd|tpmNonotify,
		uintptr(pt.X),
		uintptr(pt.Y),
		0,
		uintptr(t.hwnd),
		0,
	)
	// Per MSDN PRB Q135788, post WM_NULL after TrackPopupMenu so the menu closes cleanly.
	_, _, _ = procPostMessageW.Call(uintptr(t.hwnd), wmNull, 0, 0)

	t.handleMenuCommand(uint32(cmdID), ipv4)
}

func (t *winTray) handleMenuCommand(cmdID uint32, ipv4 string) {
	switch cmdID {
	case cmdConnect:
		t.runIPCCommandAsync(api.IPCCommandUp, "Fencepost connected")
	case cmdDisconnect:
		t.runIPCCommandAsync(api.IPCCommandDown, "Fencepost disconnected")
	case cmdSync:
		t.runIPCCommandAsync(api.IPCCommandSync, "Fencepost synced")
	case cmdCopyIP:
		if ipv4 != "" {
			if err := setClipboardText(t.hwnd, ipv4); err != nil {
				t.enqueueNotice("Fencepost", "Could not copy IP: "+err.Error(), niifWarning)
			} else {
				t.enqueueNotice("Fencepost", "Copied VPN IP: "+ipv4, niifInfo)
			}
		}
	case cmdOpenStatus:
		t.openApp(tabStatus, false)
	case cmdOpenDoctor:
		t.openApp(tabDoctor, true)
	case cmdStartService:
		t.runServiceControlAsync("start")
	case cmdStopService:
		t.runServiceControlAsync("stop")
	case cmdRestartService:
		t.runServiceControlAsync("restart")
	case cmdQuit:
		_, _, _ = procDestroyWindow.Call(uintptr(t.hwnd))
	}
}

func (t *winTray) serviceStatus() (busy bool, action string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.serviceBusy, t.serviceAction
}

func (t *winTray) runServiceControlAsync(action string) {
	act, err := validateServiceAction(action)
	if err != nil {
		return
	}
	t.mu.Lock()
	if t.serviceBusy {
		t.mu.Unlock()
		return
	}
	t.serviceBusy = true
	t.serviceAction = act
	app := t.app
	owner := t.hwnd
	if app != nil && app.hwnd != 0 {
		owner = app.hwnd
	}
	t.mu.Unlock()
	if app != nil {
		app.notifyServiceStateChanged()
	}

	go func() {
		ctrlErr := controlWindowsService(owner, act)
		t.mu.Lock()
		t.serviceBusy = false
		t.serviceAction = ""
		app := t.app
		t.mu.Unlock()

		if ctrlErr != nil && !errors.Is(ctrlErr, errServiceActionCancelled) {
			t.enqueueNotice("Fencepost service "+act+" failed", ctrlErr.Error(), niifError)
		}
		select {
		case t.refreshCh <- struct{}{}:
		default:
		}
		if app != nil {
			app.notifyServiceStateChanged()
		}
	}()
}

func (t *winTray) openApp(tab appTab, runDoctor bool) {
	t.mu.Lock()
	if t.app == nil {
		t.app = newTrayAppWindow(t)
	}
	app := t.app
	t.mu.Unlock()
	app.show(tab, runDoctor)
}

func (t *winTray) destroyAppWindow() {
	t.mu.Lock()
	app := t.app
	t.app = nil
	t.mu.Unlock()
	if app != nil {
		app.destroyForExit()
	}
}

func (t *winTray) runIPCCommandAsync(command, okTitle string) {
	go func() {
		ctx, cancel := context.WithTimeout(t.ctx, 15*time.Second)
		defer cancel()
		resp, err := t.client.Command(ctx, command)
		if err != nil {
			t.enqueueNotice("Fencepost action failed", err.Error(), niifError)
		} else if command == api.IPCCommandSync {
			msg := "Mesh metadata refreshed"
			if resp != nil && resp.Message != "" {
				msg = resp.Message
			}
			t.enqueueNotice(okTitle, msg, niifInfo)
		}
		select {
		case t.refreshCh <- struct{}{}:
		default:
		}
	}()
}

func appendMenuText(hMenu uintptr, flags uint32, id uint32, text string) {
	p, err := windows.UTF16PtrFromString(text)
	if err != nil {
		return
	}
	_, _, _ = procAppendMenuW.Call(hMenu, uintptr(flags), uintptr(id), uintptr(unsafe.Pointer(p)))
}

func appendMenuSep(hMenu uintptr) {
	_, _, _ = procAppendMenuW.Call(hMenu, mfSeparator, 0, 0)
}

func setClipboardText(hwnd windows.Handle, text string) error {
	encoded, err := windows.UTF16FromString(text)
	if err != nil {
		return err
	}
	byteLen := uintptr(len(encoded) * 2)
	hMem, _, callErr := procGlobalAlloc.Call(gmemMoveable, byteLen)
	if hMem == 0 {
		return fmt.Errorf("GlobalAlloc: %w", callErr)
	}
	ptr, _, callErr := procGlobalLock.Call(hMem)
	if ptr == 0 {
		_, _, _ = procGlobalFree.Call(hMem)
		return fmt.Errorf("GlobalLock: %w", callErr)
	}
	dst := unsafe.Slice((*uint16)(unsafe.Pointer(ptr)), len(encoded))
	copy(dst, encoded)
	_, _, _ = procGlobalUnlock.Call(hMem)

	r, _, callErr := procOpenClipboard.Call(uintptr(hwnd))
	if r == 0 {
		_, _, _ = procGlobalFree.Call(hMem)
		return fmt.Errorf("OpenClipboard: %w", callErr)
	}
	defer procCloseClipboard.Call()
	_, _, _ = procEmptyClipboard.Call()
	r, _, callErr = procSetClipboardData.Call(cfUnicodeText, hMem)
	if r == 0 {
		_, _, _ = procGlobalFree.Call(hMem)
		return fmt.Errorf("SetClipboardData: %w", callErr)
	}
	// Ownership of hMem transfers to the system after SetClipboardData succeeds.
	return nil
}

func notificationIconFlag(title string) uint32 {
	low := strings.ToLower(title)
	switch {
	case strings.Contains(low, "revoked"), strings.Contains(low, "rejected"), strings.Contains(low, "failed"):
		return niifError
	case strings.Contains(low, "warning"), strings.Contains(low, "expired"), strings.Contains(low, "disconnected"), strings.Contains(low, "update required"):
		return niifWarning
	default:
		return niifInfo
	}
}

func copyUTF16(dst []uint16, s string) {
	if len(dst) == 0 {
		return
	}
	for i := range dst {
		dst[i] = 0
	}
	if len(dst) == 1 || s == "" {
		return
	}
	maxUnits := len(dst) - 1
	pos := 0
	for _, r := range s {
		units := utf16.Encode([]rune{r})
		if pos+len(units) > maxUnits {
			break
		}
		copy(dst[pos:], units)
		pos += len(units)
	}
	dst[pos] = 0
}

//go:embed fencepost.png
var fencepostIconPNG []byte

var (
	embeddedIconOnce sync.Once
	embeddedIconImg  image.Image
	embeddedIconErr  error
)

func decodeEmbeddedIcon() (image.Image, error) {
	embeddedIconOnce.Do(func() {
		embeddedIconImg, embeddedIconErr = png.Decode(bytes.NewReader(fencepostIconPNG))
	})
	return embeddedIconImg, embeddedIconErr
}

type rgba struct {
	r, g, b uint8
}

func stateColors(state tray.IndicatorState) (badge, border rgba, brightness, saturation float64) {
	switch state {
	case tray.StateConnected:
		return rgba{0x22, 0xC5, 0x5E}, rgba{0x22, 0xD3, 0xEE}, 1.0, 1.0
	case tray.StateConnecting:
		return rgba{0xF5, 0x9E, 0x0B}, rgba{0x22, 0xD3, 0xEE}, 0.92, 0.95
	case tray.StateDisconnected, tray.StateNotEnrolled:
		return rgba{0xF5, 0x9E, 0x0B}, rgba{0xF5, 0x9E, 0x0B}, 0.80, 0.85
	case tray.StateError:
		return rgba{0xEF, 0x44, 0x44}, rgba{0xEF, 0x44, 0x44}, 0.78, 0.90
	default:
		return rgba{0x94, 0xA3, 0xB8}, rgba{0x64, 0x74, 0x8B}, 0.55, 0.0
	}
}

func createStatusIcon(state tray.IndicatorState) (windows.Handle, error) {
	bi := bitmapInfo{
		BmiHeader: bitmapInfoHeader{
			BiSize:        uint32(unsafe.Sizeof(bitmapInfoHeader{})),
			BiWidth:       trayIconSize,
			BiHeight:      -trayIconSize, // top-down DIB
			BiPlanes:      1,
			BiBitCount:    32,
			BiCompression: 0,
		},
	}
	var bits unsafe.Pointer
	hColor, _, callErr := procCreateDIBSection.Call(
		0,
		uintptr(unsafe.Pointer(&bi)),
		dibRGBColors,
		uintptr(unsafe.Pointer(&bits)),
		0,
		0,
	)
	if hColor == 0 || bits == nil {
		return 0, fmt.Errorf("CreateDIBSection: %w", callErr)
	}
	defer procDeleteObject.Call(hColor)

	pixels := unsafe.Slice((*byte)(bits), trayIconSize*trayIconSize*4)
	src, err := decodeEmbeddedIcon()
	if err == nil && src != nil {
		renderTrayIcon(pixels, trayIconSize, src, state)
	} else {
		badge, border, _, _ := stateColors(state)
		renderFallbackBadge(pixels, trayIconSize, badge, border)
	}

	maskBytes := make([]byte, (trayIconSize/8)*trayIconSize)
	hMask, _, callErr := procCreateBitmap.Call(
		trayIconSize,
		trayIconSize,
		1,
		1,
		uintptr(unsafe.Pointer(&maskBytes[0])),
	)
	if hMask == 0 {
		return 0, fmt.Errorf("CreateBitmap: %w", callErr)
	}
	defer procDeleteObject.Call(hMask)

	ii := iconInfo{
		FIcon:    1,
		HbmMask:  windows.Handle(hMask),
		HbmColor: windows.Handle(hColor),
	}
	hIcon, _, callErr := procCreateIconIndirect.Call(uintptr(unsafe.Pointer(&ii)))
	if hIcon == 0 {
		return 0, fmt.Errorf("CreateIconIndirect: %w", callErr)
	}
	return windows.Handle(hIcon), nil
}

func renderTrayIcon(pixels []byte, size int, src image.Image, state tray.IndicatorState) {
	badge, border, brightness, saturation := stateColors(state)
	bounds := src.Bounds()
	sw := bounds.Dx()
	sh := bounds.Dy()

	half := float64(size) / 2.0
	cornerR := float64(size) * 0.1875 // 6px on 32x32
	ih := half - cornerR

	dotCX := float64(size) - 6.0
	dotCY := float64(size) - 6.0
	dotR := 4.6
	ringR := 6.1

	for y := 0; y < size; y++ {
		sy0 := bounds.Min.Y + (y*sh)/size
		sy1 := bounds.Min.Y + ((y+1)*sh)/size
		if sy1 <= sy0 {
			sy1 = sy0 + 1
		}
		if sy1 > bounds.Max.Y {
			sy1 = bounds.Max.Y
		}
		for x := 0; x < size; x++ {
			sx0 := bounds.Min.X + (x*sw)/size
			sx1 := bounds.Min.X + ((x+1)*sw)/size
			if sx1 <= sx0 {
				sx1 = sx0 + 1
			}
			if sx1 > bounds.Max.X {
				sx1 = bounds.Max.X
			}

			var sr, sg, sb, sa float64
			var count float64
			for sy := sy0; sy < sy1; sy++ {
				for sx := sx0; sx < sx1; sx++ {
					cr, cg, cb, ca := src.At(sx, sy).RGBA()
					sr += float64(cr) / 257.0
					sg += float64(cg) / 257.0
					sb += float64(cb) / 257.0
					sa += float64(ca) / 257.0
					count++
				}
			}
			r := sr / count
			g := sg / count
			b := sb / count
			srcAlpha := (sa / count) / 255.0

			// Apply saturation and brightness treatment for non-connected states.
			luma := 0.299*r + 0.587*g + 0.114*b
			r = lerp(luma, r, saturation) * brightness
			g = lerp(luma, g, saturation) * brightness
			b = lerp(luma, b, saturation) * brightness

			// Rounded-square SDF mask + subtle border glow.
			px := math.Abs(float64(x)+0.5-half) - ih
			py := math.Abs(float64(y)+0.5-half) - ih
			outside := math.Hypot(math.Max(px, 0), math.Max(py, 0)) + math.Min(math.Max(px, py), 0) - cornerR
			maskAlpha := clamp01(0.5 - outside) * srcAlpha

			borderMix := clamp01(1.1+outside) * 0.28
			if state != tray.StateConnected {
				borderMix *= 0.85
			}
			r = lerp(r, float64(border.r), borderMix)
			g = lerp(g, float64(border.g), borderMix)
			b = lerp(b, float64(border.b), borderMix)

			// Base premultiplied icon color.
			outR := r * maskAlpha
			outG := g * maskAlpha
			outB := b * maskAlpha
			outA := maskAlpha

			// Bottom-right status cutout ring (#060D18) + crisp status badge dot.
			dx := float64(x) + 0.5 - dotCX
			dy := float64(y) + 0.5 - dotCY
			dist := math.Hypot(dx, dy)

			ringAlpha := clamp01(ringR + 0.5 - dist)
			if ringAlpha > 0 {
				outR = outR*(1-ringAlpha) + 6.0*ringAlpha
				outG = outG*(1-ringAlpha) + 13.0*ringAlpha
				outB = outB*(1-ringAlpha) + 24.0*ringAlpha
				outA = outA*(1-ringAlpha) + ringAlpha
			}

			dotAlpha := clamp01(dotR + 0.5 - dist)
			if dotAlpha > 0 {
				outR = outR*(1-dotAlpha) + float64(badge.r)*dotAlpha
				outG = outG*(1-dotAlpha) + float64(badge.g)*dotAlpha
				outB = outB*(1-dotAlpha) + float64(badge.b)*dotAlpha
				outA = outA*(1-dotAlpha) + dotAlpha
			}

			idx := (y*size + x) * 4
			pixels[idx+0] = byte(clamp255(outB))
			pixels[idx+1] = byte(clamp255(outG))
			pixels[idx+2] = byte(clamp255(outR))
			pixels[idx+3] = byte(clamp255(outA * 255.0))
		}
	}
}

func renderFallbackBadge(pixels []byte, size int, fill, border rgba) {
	cx := float64(size-1) / 2.0
	cy := float64(size-1) / 2.0
	outerR := float64(size)/2.0 - 1.0
	innerR := outerR - 2.0

	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			dist := math.Hypot(float64(x)-cx, float64(y)-cy)
			idx := (y*size + x) * 4
			alpha := clamp01(outerR + 0.5 - dist)
			if alpha <= 0 {
				pixels[idx+0], pixels[idx+1], pixels[idx+2], pixels[idx+3] = 0, 0, 0, 0
				continue
			}
			borderMix := clamp01(dist - (innerR - 0.5))
			r := lerp(float64(fill.r), float64(border.r), borderMix)
			g := lerp(float64(fill.g), float64(border.g), borderMix)
			b := lerp(float64(fill.b), float64(border.b), borderMix)
			pixels[idx+0] = byte(clamp255(b * alpha))
			pixels[idx+1] = byte(clamp255(g * alpha))
			pixels[idx+2] = byte(clamp255(r * alpha))
			pixels[idx+3] = byte(clamp255(255.0 * alpha))
		}
	}
}

func clamp255(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 255 {
		return 255
	}
	return math.Round(v)
}

func clamp01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

func lerp(a, b, t float64) float64 {
	return a + (b-a)*t
}
