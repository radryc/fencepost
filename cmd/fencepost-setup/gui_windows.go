//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/radryc/fencepost/pkg/api"
	"github.com/radryc/fencepost/pkg/ipc"
)

type guiOptions struct {
	ZipPath    string
	WintunPath string
	BaseURL    string
	Version    string
	Invite     string
	NoTray     bool
}

const (
	logicalClientW = 640
	logicalClientH = 656

	wsOverlapped   = 0x00000000
	wsCaption      = 0x00C00000
	wsSysMenu      = 0x00080000
	wsMinimizeBox  = 0x00020000
	wsClipChildren = 0x02000000
	wsChild        = 0x40000000
	wsVisible      = 0x10000000
	wsTabStop      = 0x00010000
	wsVScroll      = 0x00200000

	esAutoHScroll = 0x00000080
	esMultiline   = 0x00000004
	esReadOnly    = 0x00000800
	esAutoVScroll = 0x00000040

	wmDestroy        = 0x0002
	wmPaint          = 0x000F
	wmEraseBkgnd     = 0x0014
	wmSetCursor      = 0x0020
	wmSetFont        = 0x0030
	wmSetIcon        = 0x0080
	wmKeyDown        = 0x0100
	wmCommand        = 0x0111
	wmTimer          = 0x0113
	wmCtlColorEdit   = 0x0133
	wmCtlColorStatic = 0x0138
	wmMouseMove      = 0x0200
	wmLButtonDown    = 0x0201
	wmLButtonUp      = 0x0202
	wmMouseLeave     = 0x02A3
	wmDPIChanged     = 0x02E0
	wmPaste          = 0x0302
	wmApp            = 0x8000
	wmAppAppend      = wmApp + 1
	wmAppProgress    = wmApp + 2
	wmAppDone        = wmApp + 3
	wmAppReady       = wmApp + 4

	enSetFocus  = 0x0100
	enKillFocus = 0x0200
	enChange    = 0x0300

	emSetSel       = 0x00B1
	emScrollCaret  = 0x00B7
	emReplaceSel   = 0x00C2
	emSetLimitText = 0x00C5

	swHide    = 0
	swShow    = 5
	swpNoZOrd = 0x0004

	mbOK          = 0x00000000
	mbIconError   = 0x00000010
	csHRedraw     = 0x0002
	csVRedraw     = 0x0001
	htClient      = 1
	iconSmall     = 0
	iconBig       = 1
	idcArrow      = 32512
	idcIBeam      = 32513
	idcHand       = 32649
	tmeLeave      = 0x00000002
	spiGetWorkAre = 0x0030
	srcCopy       = 0x00CC0020

	transparentMode  = 1
	cleartypeQuality = 5
	defaultCharset   = 1
	dtLeft           = 0x00000000
	dtCenter         = 0x00000001
	dtRight          = 0x00000002
	dtVCenter        = 0x00000004
	dtWordBreak      = 0x00000010
	dtSingleLine     = 0x00000020
	dtNoPrefix       = 0x00000800
	dtEndEllipsis    = 0x00008000

	dwmwaDarkModeOld   = 19
	dwmwaDarkMode      = 20
	dwmwaBorderColor   = 34
	dwmwaCaptionColor  = 35
	dwmwaTextColor     = 36

	idInvite = 101
	idLog    = 106

	vkReturn  = 0x0D
	vkEscape  = 0x1B
	vkShift   = 0x10
	vkControl = 0x11
	vkInsert  = 0x2D
	cfUnicode = 13
	gmemMove  = 0x0002

	animTimerID = 1
	animTickMs  = 33

	invitePlaceholder = "fencepost://join?..."
)

// Brand palette matching web/styles.css and android Theme.kt.
var (
	colBg         = uiColor{0x06, 0x0D, 0x18}
	colCard       = uiColor{0x0E, 0x1A, 0x2B}
	colElevated   = uiColor{0x14, 0x24, 0x3A}
	colHover      = uiColor{0x1B, 0x30, 0x4D}
	colInputBg    = uiColor{0x08, 0x10, 0x1C}
	colLogBg      = uiColor{0x07, 0x0E, 0x18}
	colBorder     = uiColor{0x1E, 0x34, 0x4E}
	colDivider    = uiColor{0x1A, 0x2B, 0x42}
	colBorderCtrl = uiColor{0x2A, 0x42, 0x61}
	colIndigo     = uiColor{0x4F, 0x46, 0xE5}
	colIndigoGlow = uiColor{0x63, 0x66, 0xF1}
	colCyanDark   = uiColor{0x06, 0xB6, 0xD4}
	colCyan       = uiColor{0x22, 0xD3, 0xEE}
	colCyanSoft   = uiColor{0x9A, 0xF6, 0xFF}
	colGreen      = uiColor{0x22, 0xC5, 0x5E}
	colGreenSoft  = uiColor{0x86, 0xEF, 0xAC}
	colAmber      = uiColor{0xF5, 0x9E, 0x0B}
	colAmberSoft  = uiColor{0xFC, 0xD3, 0x4D}
	colRed        = uiColor{0xEF, 0x44, 0x44}
	colRedDark    = uiColor{0xDC, 0x26, 0x26}
	colRedSoft    = uiColor{0xFC, 0xA5, 0xA5}
	colText       = uiColor{0xF3, 0xF4, 0xF6}
	colTextSec    = uiColor{0x8C, 0xA3, 0xBA}
	colTextMuted  = uiColor{0x64, 0x74, 0x8B}
	colLogText    = uiColor{0xCB, 0xD5, 0xE1}
	colWhite      = uiColor{0xFF, 0xFF, 0xFF}
)

type hitID int

const (
	hitNone hitID = iota
	hitPaste
	hitTrayRow
	hitInstall
	hitUninstall
	hitClose
	hitOpenPS
	hitCopyLog
	hitConfirmKeepKeys
	hitConfirmCancel
	hitConfirmUninstall
)

type installOp int

const (
	opNone installOp = iota
	opInstall
	opUninstall
)

type opResult int

const (
	resNone opResult = iota
	resInstallOK
	resInstallWarming
	resUninstallOK
	resError
)

type guiPoint struct{ x, y int32 }

type guiMsg struct {
	hwnd     uintptr
	message  uint32
	wParam   uintptr
	lParam   uintptr
	time     uint32
	pt       guiPoint
	lPrivate uint32
}

type paintStruct struct {
	hdc         uintptr
	fErase      int32
	rcPaint     winRect
	fRestore    int32
	fIncUpdate  int32
	rgbReserved [32]byte
}

type trackMouseEvent struct {
	cbSize      uint32
	dwFlags     uint32
	hwndTrack   uintptr
	dwHoverTime uint32
}

type wndClassEx struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     uintptr
	hIcon         uintptr
	hCursor       uintptr
	hbrBackground uintptr
	lpszMenuName  uintptr
	lpszClassName uintptr
	hIconSm       uintptr
}

var (
	guiUser32   = windows.NewLazySystemDLL("user32.dll")
	guiKernel32 = windows.NewLazySystemDLL("kernel32.dll")
	guiGdi32    = windows.NewLazySystemDLL("gdi32.dll")
	guiDwmapi   = windows.NewLazySystemDLL("dwmapi.dll")
	guiUxtheme  = windows.NewLazySystemDLL("uxtheme.dll")

	guiProcRegisterClassExW       = guiUser32.NewProc("RegisterClassExW")
	guiProcCreateWindowExW        = guiUser32.NewProc("CreateWindowExW")
	guiProcDefWindowProcW         = guiUser32.NewProc("DefWindowProcW")
	guiProcShowWindow             = guiUser32.NewProc("ShowWindow")
	guiProcUpdateWindow           = guiUser32.NewProc("UpdateWindow")
	guiProcGetMessageW            = guiUser32.NewProc("GetMessageW")
	guiProcTranslateMessage       = guiUser32.NewProc("TranslateMessage")
	guiProcDispatchMessageW       = guiUser32.NewProc("DispatchMessageW")
	guiProcPostQuitMessage        = guiUser32.NewProc("PostQuitMessage")
	guiProcSendMessageW           = guiUser32.NewProc("SendMessageW")
	guiProcGetWindowTextLen       = guiUser32.NewProc("GetWindowTextLengthW")
	guiProcGetWindowTextW         = guiUser32.NewProc("GetWindowTextW")
	guiProcSetWindowTextW         = guiUser32.NewProc("SetWindowTextW")
	guiProcEnableWindow           = guiUser32.NewProc("EnableWindow")
	guiProcDestroyWindow          = guiUser32.NewProc("DestroyWindow")
	guiProcMessageBoxW            = guiUser32.NewProc("MessageBoxW")
	guiProcLoadCursorW            = guiUser32.NewProc("LoadCursorW")
	guiProcSetCursor              = guiUser32.NewProc("SetCursor")
	guiProcBeginPaint             = guiUser32.NewProc("BeginPaint")
	guiProcEndPaint               = guiUser32.NewProc("EndPaint")
	guiProcInvalidateRect         = guiUser32.NewProc("InvalidateRect")
	guiProcSetCapture             = guiUser32.NewProc("SetCapture")
	guiProcReleaseCapture         = guiUser32.NewProc("ReleaseCapture")
	guiProcTrackMouseEvent        = guiUser32.NewProc("TrackMouseEvent")
	guiProcSetTimer               = guiUser32.NewProc("SetTimer")
	guiProcKillTimer              = guiUser32.NewProc("KillTimer")
	guiProcMoveWindow             = guiUser32.NewProc("MoveWindow")
	guiProcSetWindowPos           = guiUser32.NewProc("SetWindowPos")
	guiProcAdjustWindowRectEx     = guiUser32.NewProc("AdjustWindowRectEx")
	guiProcSystemParametersInfoW  = guiUser32.NewProc("SystemParametersInfoW")
	guiProcGetDpiForWindow        = guiUser32.NewProc("GetDpiForWindow")
	guiProcSetProcessDpiCtx       = guiUser32.NewProc("SetProcessDpiAwarenessContext")
	guiProcSetProcessDPIAware     = guiUser32.NewProc("SetProcessDPIAware")
	guiProcDestroyIcon            = guiUser32.NewProc("DestroyIcon")
	guiProcDrawTextW              = guiUser32.NewProc("DrawTextW")
	guiProcGetKeyState            = guiUser32.NewProc("GetKeyState")
	guiProcSetFocus               = guiUser32.NewProc("SetFocus")
	guiProcOpenClipboard          = guiUser32.NewProc("OpenClipboard")
	guiProcCloseClipboard         = guiUser32.NewProc("CloseClipboard")
	guiProcEmptyClipboard         = guiUser32.NewProc("EmptyClipboard")
	guiProcGetClipboardData       = guiUser32.NewProc("GetClipboardData")
	guiProcSetClipboardData       = guiUser32.NewProc("SetClipboardData")
	guiProcGetConsoleWindow       = guiKernel32.NewProc("GetConsoleWindow")
	guiProcGetModuleHandleW       = guiKernel32.NewProc("GetModuleHandleW")
	guiProcGlobalAlloc            = guiKernel32.NewProc("GlobalAlloc")
	guiProcGlobalLock             = guiKernel32.NewProc("GlobalLock")
	guiProcGlobalUnlock           = guiKernel32.NewProc("GlobalUnlock")
	guiProcGlobalFree             = guiKernel32.NewProc("GlobalFree")
	guiProcBitBlt                 = guiGdi32.NewProc("BitBlt")
	guiProcCreateFontW            = guiGdi32.NewProc("CreateFontW")
	guiProcCreateSolidBrush       = guiGdi32.NewProc("CreateSolidBrush")
	guiProcSetBkMode              = guiGdi32.NewProc("SetBkMode")
	guiProcSetBkColor             = guiGdi32.NewProc("SetBkColor")
	guiProcSetTextColor           = guiGdi32.NewProc("SetTextColor")
	guiProcDwmSetWindowAttribute  = guiDwmapi.NewProc("DwmSetWindowAttribute")
	guiProcSetWindowTheme         = guiUxtheme.NewProc("SetWindowTheme")
)

type guiLayout struct {
	dpi int32
	w   int32
	h   int32

	headerH int32
	logo    uiRect

	configCard   uiRect
	inviteFrame  uiRect
	inviteEdit   uiRect
	pasteBtn     uiRect
	configDivY   int32
	trayRow      uiRect
	trayToggle   uiRect

	actionBar        uiRect
	installBtn       uiRect
	uninstallBtn     uiRect
	openPSBtn        uiRect
	closeBtn         uiRect
	confirmBar       uiRect
	confirmKeepBtn   uiRect
	confirmCancelBtn uiRect
	confirmGoBtn     uiRect

	progressCard uiRect
	statusIcon   uiRect
	copyLogBtn   uiRect
	progressBar  uiRect
	stepperY     int32
	stepperXs    [4]int32
	logFrame     uiRect
	logEdit      uiRect
}

func scaleDP(v, dpi int32) int32 {
	if dpi <= 0 {
		dpi = 96
	}
	return int32(math.Round(float64(v) * float64(dpi) / 96.0))
}

func computeLayout(dpi int32, showOpenPS bool, confirmUninstall bool) guiLayout {
	s := func(v int32) int32 { return scaleDP(v, dpi) }
	w := s(logicalClientW)
	h := s(logicalClientH)
	pad := s(24)
	contentW := w - pad*2

	l := guiLayout{
		dpi:     dpi,
		w:       w,
		h:       h,
		headerH: s(102),
		logo:    uiRect{x: pad, y: s(25), w: s(52), h: s(52)},
	}

	// Configuration card (y: 118..292)
	l.configCard = uiRect{x: pad, y: s(118), w: contentW, h: s(174)}
	cardInX := l.configCard.x + s(20)
	cardInW := l.configCard.w - s(40)
	pasteW := s(86)
	gap := s(10)
	l.inviteFrame = uiRect{x: cardInX, y: l.configCard.y + s(51), w: cardInW - pasteW - gap, h: s(38)}
	l.inviteEdit = uiRect{x: l.inviteFrame.x + s(12), y: l.inviteFrame.y + s(9), w: l.inviteFrame.w - s(24), h: s(20)}
	l.pasteBtn = uiRect{x: l.inviteFrame.right() + gap, y: l.inviteFrame.y, w: pasteW, h: l.inviteFrame.h}
	l.configDivY = l.configCard.y + s(118)
	l.trayRow = uiRect{x: l.configCard.x + s(12), y: l.configDivY + s(6), w: l.configCard.w - s(24), h: s(44)}
	l.trayToggle = uiRect{x: l.configCard.right() - s(20) - s(44), y: l.configDivY + s(16), w: s(44), h: s(24)}

	// Action bar (y: 308..350)
	l.actionBar = uiRect{x: pad, y: s(308), w: contentW, h: s(42)}
	l.installBtn = uiRect{x: pad, y: l.actionBar.y, w: s(186), h: l.actionBar.h}
	l.uninstallBtn = uiRect{x: l.installBtn.right() + s(10), y: l.actionBar.y, w: s(112), h: l.actionBar.h}
	l.closeBtn = uiRect{x: l.actionBar.right() - s(92), y: l.actionBar.y, w: s(92), h: l.actionBar.h}
	if showOpenPS {
		l.openPSBtn = uiRect{x: l.closeBtn.x - s(10) - s(142), y: l.actionBar.y, w: s(142), h: l.actionBar.h}
	}

	// Inline uninstall confirmation bar occupying the action bar footprint.
	l.confirmBar = l.actionBar
	confirmGoW := s(134)
	confirmCancelW := s(72)
	confirmKeepW := s(90)
	l.confirmGoBtn = uiRect{x: l.confirmBar.right() - s(8) - confirmGoW, y: l.confirmBar.y + s(5), w: confirmGoW, h: s(32)}
	l.confirmCancelBtn = uiRect{x: l.confirmGoBtn.x - s(6) - confirmCancelW, y: l.confirmBar.y + s(5), w: confirmCancelW, h: s(32)}
	l.confirmKeepBtn = uiRect{x: l.confirmCancelBtn.x - s(6) - confirmKeepW, y: l.confirmBar.y + s(5), w: confirmKeepW, h: s(32)}
	_ = confirmUninstall

	// Progress & activity card (y: 366..632)
	l.progressCard = uiRect{x: pad, y: s(366), w: contentW, h: s(266)}
	l.statusIcon = uiRect{x: l.progressCard.x + s(20), y: l.progressCard.y + s(18), w: s(20), h: s(20)}
	l.copyLogBtn = uiRect{x: l.progressCard.right() - s(20) - s(82), y: l.progressCard.y + s(14), w: s(82), h: s(26)}
	l.progressBar = uiRect{x: l.progressCard.x + s(20), y: l.progressCard.y + s(48), w: l.progressCard.w - s(40), h: s(6)}
	l.stepperY = l.progressCard.y + s(72)
	stepSpan := l.progressCard.w - s(108)
	for i := 0; i < 4; i++ {
		l.stepperXs[i] = l.progressCard.x + s(54) + (stepSpan*int32(i))/3
	}
	l.logFrame = uiRect{x: l.progressCard.x + s(18), y: l.progressCard.y + s(104), w: l.progressCard.w - s(36), h: l.progressCard.h - s(122)}
	l.logEdit = uiRect{x: l.logFrame.x + s(10), y: l.logFrame.y + s(8), w: l.logFrame.w - s(16), h: l.logFrame.h - s(16)}

	return l
}

var (
	guiMu  sync.Mutex
	guiApp *guiWindow
)

type guiProgressMsg struct {
	step  int
	pct   int
	label string
}

type guiWindow struct {
	opts  guiOptions
	hwnd  uintptr
	hinst uintptr
	dpi   int32

	layout guiLayout

	invite uintptr
	log    uintptr

	// GDI resources
	backdrop      *dibCanvas
	canvas        *dibCanvas
	fontTitle     uintptr
	fontBody      uintptr
	fontBodyBold  uintptr
	fontSmall     uintptr
	fontSmallBold uintptr
	fontMicro     uintptr
	fontMono      uintptr
	brushInput    uintptr
	brushLog      uintptr
	hIconBig      uintptr
	hIconSmall    uintptr

	// State
	installed        bool
	enrolled         bool
	trayEnabled      bool
	keepState        bool
	confirmUninstall bool
	inviteFocused    bool
	inviteIsPh       bool
	busy             bool
	activeOp         installOp
	lastResult       opResult
	lastError        string
	showOpenPS       bool

	stepIndex  int
	progress   int
	statusText string
	logBuffer  string

	hovered      hitID
	pressed      hitID
	mouseTracked bool

	timerActive   bool
	spinnerAngle  float64
	shimmerPos    float64
	pastedUntil   time.Time
	copiedUntil   time.Time
	busyNoteUntil time.Time

	uninstalled  bool
	uninstallErr error

	pendingMu    sync.Mutex
	pendingLog   string
	pendingProg  []guiProgressMsg
	resultErr    error
	resultOp     installOp
	readyCancel  context.CancelFunc
}

type guiWriter struct{ app *guiWindow }

func (w guiWriter) Write(p []byte) (int, error) {
	if w.app == nil || len(p) == 0 {
		return len(p), nil
	}
	w.app.pendingMu.Lock()
	w.app.pendingLog += string(p)
	w.app.pendingMu.Unlock()
	_, _, _ = procPostMessageW.Call(w.app.hwnd, wmAppAppend, 0, 0)
	return len(p), nil
}

func (a *guiWindow) postProgress(step, pct int, label string) {
	a.pendingMu.Lock()
	a.pendingProg = append(a.pendingProg, guiProgressMsg{step: step, pct: pct, label: label})
	a.pendingMu.Unlock()
	_, _, _ = procPostMessageW.Call(a.hwnd, wmAppProgress, 0, 0)
}

func detectInstallState() (installed, enrolled bool) {
	installed = fileExists(filepath.Join(defaultInstallDir, "fencepostd.exe"))
	enrolled = isAlreadyEnrolled()
	return installed, enrolled
}

func hideConsoleWindow() {
	if hwnd, _, _ := guiProcGetConsoleWindow.Call(); hwnd != 0 {
		_, _, _ = guiProcShowWindow.Call(hwnd, swHide)
	}
}

func guiMessageBox(title, text string, flags uint32) int {
	t, _ := windows.UTF16PtrFromString(title)
	m, _ := windows.UTF16PtrFromString(text)
	r, _, _ := guiProcMessageBoxW.Call(0, uintptr(unsafe.Pointer(m)), uintptr(unsafe.Pointer(t)), uintptr(flags))
	return int(r)
}

func enableDPIAwareness() {
	// DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = (HANDLE)-4
	if guiProcSetProcessDpiCtx.Find() == nil {
		if r, _, _ := guiProcSetProcessDpiCtx.Call(^uintptr(3)); r != 0 {
			return
		}
	}
	if guiProcSetProcessDPIAware.Find() == nil {
		_, _, _ = guiProcSetProcessDPIAware.Call()
	}
}

func windowDPI(hwnd uintptr) int32 {
	if hwnd != 0 && guiProcGetDpiForWindow.Find() == nil {
		if d, _, _ := guiProcGetDpiForWindow.Call(hwnd); d >= 72 && d <= 480 {
			return int32(d)
		}
	}
	return 96
}

func applyDarkTitleBar(hwnd uintptr) {
	if guiProcDwmSetWindowAttribute.Find() != nil {
		return
	}
	dark := uint32(1)
	if r, _, _ := guiProcDwmSetWindowAttribute.Call(hwnd, dwmwaDarkMode, uintptr(unsafe.Pointer(&dark)), 4); r != 0 {
		_, _, _ = guiProcDwmSetWindowAttribute.Call(hwnd, dwmwaDarkModeOld, uintptr(unsafe.Pointer(&dark)), 4)
	}
	caption := colBg.colorRef()
	text := uiColor{0xE6, 0xED, 0xF3}.colorRef()
	border := colBorder.colorRef()
	_, _, _ = guiProcDwmSetWindowAttribute.Call(hwnd, dwmwaCaptionColor, uintptr(unsafe.Pointer(&caption)), 4)
	_, _, _ = guiProcDwmSetWindowAttribute.Call(hwnd, dwmwaTextColor, uintptr(unsafe.Pointer(&text)), 4)
	_, _, _ = guiProcDwmSetWindowAttribute.Call(hwnd, dwmwaBorderColor, uintptr(unsafe.Pointer(&border)), 4)
}

func applyDarkScrollTheme(hwnd uintptr) {
	if hwnd == 0 || guiProcSetWindowTheme.Find() != nil {
		return
	}
	theme, _ := windows.UTF16PtrFromString("DarkMode_Explorer")
	_, _, _ = guiProcSetWindowTheme.Call(hwnd, uintptr(unsafe.Pointer(theme)), 0)
	runtime.KeepAlive(theme)
}

func makeFont(px int32, weight int32, family string) uintptr {
	face, _ := windows.UTF16PtrFromString(family)
	h, _, _ := guiProcCreateFontW.Call(
		uintptr(int32(-px)),
		0, 0, 0,
		uintptr(weight),
		0, 0, 0,
		defaultCharset,
		0, 0,
		cleartypeQuality,
		0,
		uintptr(unsafe.Pointer(face)),
	)
	runtime.KeepAlive(face)
	return h
}

func runGUI(opts guiOptions) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	enableDPIAwareness()

	className, _ := windows.UTF16PtrFromString("FencepostSetupWindow")
	title, _ := windows.UTF16PtrFromString("Fencepost Setup")
	hinst, _, _ := guiProcGetModuleHandleW.Call(0)
	cursor, _, _ := guiProcLoadCursorW.Call(0, idcArrow)

	wc := wndClassEx{
		cbSize:        uint32(unsafe.Sizeof(wndClassEx{})),
		style:         csHRedraw | csVRedraw,
		lpfnWndProc:   syscall.NewCallback(guiWndProc),
		hInstance:     hinst,
		hCursor:       cursor,
		hbrBackground: 0, // We paint the full client area double-buffered.
		lpszClassName: uintptr(unsafe.Pointer(className)),
	}
	if atom, _, err := guiProcRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))); atom == 0 {
		return fmt.Errorf("register setup window class: %v", err)
	}

	style := uint32(wsOverlapped | wsCaption | wsSysMenu | wsMinimizeBox | wsClipChildren)
	hwnd, _, err := guiProcCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(title)),
		uintptr(style),
		uintptr(0x80000000),
		uintptr(0x80000000),
		logicalClientW, logicalClientH,
		0, 0, hinst, 0,
	)
	if hwnd == 0 {
		return fmt.Errorf("create setup window: %v", err)
	}

	installed, enrolled := detectInstallState()
	initialLog := "Fencepost Setup ready.\r\n"
	if installed && enrolled {
		initialLog += "Existing installation and enrollment detected. Leave the invite link blank to keep your current identity when updating.\r\n"
	} else if installed {
		initialLog += "Existing installation detected. Paste an invite link to enroll this device, or click Update Fencepost.\r\n"
	} else {
		initialLog += "Paste a Fencepost/Strata invite link above and click Install Fencepost, or leave it blank to enroll later.\r\n"
	}

	app := &guiWindow{
		opts:        opts,
		hwnd:        hwnd,
		hinst:       hinst,
		dpi:         windowDPI(hwnd),
		installed:   installed,
		enrolled:    enrolled,
		trayEnabled: !opts.NoTray,
		keepState:   false,
		stepIndex:   -1,
		statusText:  "Ready to install",
		logBuffer:   initialLog,
	}
	if installed {
		app.statusText = "Ready to update"
	}
	app.layout = computeLayout(app.dpi, app.showOpenPS, app.confirmUninstall)

	guiMu.Lock()
	guiApp = app
	guiMu.Unlock()

	applyDarkTitleBar(hwnd)
	app.loadIcons()
	app.createGDIResources()
	app.positionWindowCentered(style)
	app.createChildControls()
	app.setInviteInitial(strings.TrimSpace(opts.Invite))

	_, _, _ = guiProcShowWindow.Call(hwnd, swShow)
	_, _, _ = guiProcUpdateWindow.Call(hwnd)

	var m guiMsg
	for {
		r, _, _ := guiProcGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(r) == -1 {
			return fmt.Errorf("setup message loop failed")
		}
		if r == 0 {
			break
		}
		if m.hwnd == app.invite && m.message == wmPaste {
			app.pasteInviteFromClipboard(false)
			continue
		}
		if m.hwnd == app.invite && m.message == wmKeyDown {
			if app.isPasteShortcut(m.wParam) {
				app.pasteInviteFromClipboard(false)
				continue
			}
			if app.isSelectAllShortcut(m.wParam) {
				if !app.inviteIsPh {
					_, _, _ = guiProcSendMessageW.Call(app.invite, emSetSel, 0, ^uintptr(0))
				}
				continue
			}
			if m.wParam == vkReturn && !app.busy && !app.confirmUninstall {
				app.startInstall()
				continue
			}
		}
		if m.message == wmKeyDown && m.wParam == vkEscape && app.confirmUninstall && !app.busy {
			app.confirmUninstall = false
			app.invalidate()
			continue
		}
		_, _, _ = guiProcTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		_, _, _ = guiProcDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}

	guiMu.Lock()
	if guiApp == app {
		guiApp = nil
	}
	guiMu.Unlock()

	app.pendingMu.Lock()
	uninstalled := app.uninstalled && app.uninstallErr == nil
	app.pendingMu.Unlock()
	if uninstalled && dirExists(defaultInstallDir) {
		if err := scheduleInstallDirRemoval(defaultInstallDir); err != nil {
			return fmt.Errorf("schedule removal of %s: %w", defaultInstallDir, err)
		}
	}
	return nil
}

func (a *guiWindow) loadIcons() {
	img, err := decodeSetupLogo()
	if err != nil || img == nil {
		return
	}
	if h, err := createAppIcon(img, 48); err == nil {
		a.hIconBig = h
		_, _, _ = guiProcSendMessageW.Call(a.hwnd, wmSetIcon, iconBig, h)
	}
	if h, err := createAppIcon(img, 16); err == nil {
		a.hIconSmall = h
		_, _, _ = guiProcSendMessageW.Call(a.hwnd, wmSetIcon, iconSmall, h)
	}
}

func (a *guiWindow) destroyGDIResources() {
	for _, fp := range []*uintptr{
		&a.fontTitle, &a.fontBody, &a.fontBodyBold,
		&a.fontSmall, &a.fontSmallBold, &a.fontMicro, &a.fontMono,
		&a.brushInput, &a.brushLog,
	} {
		if *fp != 0 {
			_, _, _ = procDeleteObject.Call(*fp)
			*fp = 0
		}
	}
	if a.backdrop != nil {
		a.backdrop.destroy()
		a.backdrop = nil
	}
	if a.canvas != nil {
		a.canvas.destroy()
		a.canvas = nil
	}
}

func (a *guiWindow) createGDIResources() {
	a.destroyGDIResources()
	s := func(v int32) int32 { return scaleDP(v, a.dpi) }
	a.layout = computeLayout(a.dpi, a.showOpenPS, a.confirmUninstall)

	a.fontTitle = makeFont(s(22), 700, "Segoe UI")
	a.fontBody = makeFont(s(13), 400, "Segoe UI")
	a.fontBodyBold = makeFont(s(13), 600, "Segoe UI")
	a.fontSmall = makeFont(s(11), 400, "Segoe UI")
	a.fontSmallBold = makeFont(s(11), 600, "Segoe UI")
	a.fontMicro = makeFont(s(10), 700, "Segoe UI")
	a.fontMono = makeFont(s(11), 400, "Consolas")

	bi, _, _ := guiProcCreateSolidBrush.Call(uintptr(colInputBg.colorRef()))
	bl, _, _ := guiProcCreateSolidBrush.Call(uintptr(colLogBg.colorRef()))
	a.brushInput = bi
	a.brushLog = bl

	w, h := int(a.layout.w), int(a.layout.h)
	if bg, err := newDIBCanvas(w, h); err == nil {
		a.renderBackdrop(bg, a.layout)
		a.backdrop = bg
	}
	if cv, err := newDIBCanvas(w, h); err == nil {
		a.canvas = cv
	}
}

func (a *guiWindow) renderBackdrop(c *dibCanvas, l guiLayout) {
	c.clear(colBg)
	dpiF := float64(l.dpi) / 96.0
	// Subtle hero radial glows matching web console atmosphere.
	c.fillRadialGlow(105*dpiF, 12*dpiF, 320*dpiF, 180*dpiF, colIndigoGlow, 0.20)
	c.fillRadialGlow(float64(l.w)-75*dpiF, 18*dpiF, 280*dpiF, 165*dpiF, colCyan, 0.14)
	c.drawHLine(0, l.w, l.headerH, colDivider)

	if img, err := decodeSetupLogo(); err == nil && img != nil {
		c.drawRoundedImage(l.logo, 12*dpiF, img, colCyan, 0.35)
	} else {
		c.fillRoundedRectGradient(l.logo, 12*dpiF, colIndigo, colCyanDark)
	}
}

func (a *guiWindow) positionWindowCentered(style uint32) {
	rc := winRect{right: a.layout.w, bottom: a.layout.h}
	_, _, _ = guiProcAdjustWindowRectEx.Call(uintptr(unsafe.Pointer(&rc)), uintptr(style), 0, 0)
	winW := rc.right - rc.left
	winH := rc.bottom - rc.top
	var work winRect
	x := int32(120)
	y := int32(80)
	if ok, _, _ := guiProcSystemParametersInfoW.Call(spiGetWorkAre, 0, uintptr(unsafe.Pointer(&work)), 0); ok != 0 {
		x = work.left + (work.right-work.left-winW)/2
		y = work.top + (work.bottom-work.top-winH)/2
		if x < work.left {
			x = work.left
		}
		if y < work.top {
			y = work.top
		}
	}
	_, _, _ = guiProcSetWindowPos.Call(a.hwnd, 0, uintptr(x), uintptr(y), uintptr(winW), uintptr(winH), swpNoZOrd)
}

func (a *guiWindow) createChildControls() {
	editCls, _ := windows.UTF16PtrFromString("EDIT")
	emptyTxt, _ := windows.UTF16PtrFromString("")
	l := a.layout

	inviteStyle := uint32(wsChild | wsVisible | wsTabStop | esAutoHScroll)
	a.invite, _, _ = guiProcCreateWindowExW.Call(
		0, uintptr(unsafe.Pointer(editCls)), uintptr(unsafe.Pointer(emptyTxt)),
		uintptr(inviteStyle),
		uintptr(l.inviteEdit.x), uintptr(l.inviteEdit.y), uintptr(l.inviteEdit.w), uintptr(l.inviteEdit.h),
		a.hwnd, idInvite, a.hinst, 0,
	)
	if a.invite != 0 && a.fontBody != 0 {
		_, _, _ = guiProcSendMessageW.Call(a.invite, wmSetFont, a.fontBody, 1)
	}

	logStyle := uint32(wsChild | wsVisible | wsVScroll | esMultiline | esReadOnly | esAutoVScroll)
	logTxt, _ := windows.UTF16PtrFromString(a.logBuffer)
	a.log, _, _ = guiProcCreateWindowExW.Call(
		0, uintptr(unsafe.Pointer(editCls)), uintptr(unsafe.Pointer(logTxt)),
		uintptr(logStyle),
		uintptr(l.logEdit.x), uintptr(l.logEdit.y), uintptr(l.logEdit.w), uintptr(l.logEdit.h),
		a.hwnd, idLog, a.hinst, 0,
	)
	if a.log != 0 {
		if a.fontMono != 0 {
			_, _, _ = guiProcSendMessageW.Call(a.log, wmSetFont, a.fontMono, 1)
		}
		_, _, _ = guiProcSendMessageW.Call(a.log, emSetLimitText, 0, 0)
		applyDarkScrollTheme(a.log)
	}
	runtime.KeepAlive(editCls)
	runtime.KeepAlive(emptyTxt)
	runtime.KeepAlive(logTxt)
}

func (a *guiWindow) repositionChildControls() {
	l := a.layout
	if a.invite != 0 {
		_, _, _ = guiProcMoveWindow.Call(a.invite, uintptr(l.inviteEdit.x), uintptr(l.inviteEdit.y), uintptr(l.inviteEdit.w), uintptr(l.inviteEdit.h), 1)
		_, _, _ = guiProcSendMessageW.Call(a.invite, wmSetFont, a.fontBody, 1)
	}
	if a.log != 0 {
		_, _, _ = guiProcMoveWindow.Call(a.log, uintptr(l.logEdit.x), uintptr(l.logEdit.y), uintptr(l.logEdit.w), uintptr(l.logEdit.h), 1)
		_, _, _ = guiProcSendMessageW.Call(a.log, wmSetFont, a.fontMono, 1)
	}
}

func (a *guiWindow) setInviteInitial(value string) {
	if value != "" {
		a.inviteIsPh = false
		a.setText(a.invite, value)
	} else {
		a.inviteIsPh = true
		a.setText(a.invite, invitePlaceholder)
	}
}

func (a *guiWindow) getInviteText() string {
	if a.inviteIsPh || a.invite == 0 {
		return ""
	}
	return a.getText(a.invite)
}

func (a *guiWindow) setText(hwnd uintptr, text string) {
	if hwnd == 0 {
		return
	}
	ptr, _ := windows.UTF16PtrFromString(text)
	_, _, _ = guiProcSetWindowTextW.Call(hwnd, uintptr(unsafe.Pointer(ptr)))
	runtime.KeepAlive(ptr)
}

func (a *guiWindow) getText(hwnd uintptr) string {
	if hwnd == 0 {
		return ""
	}
	n, _, _ := guiProcGetWindowTextLen.Call(hwnd)
	if int(n) <= 0 {
		return ""
	}
	buf := make([]uint16, int(n)+1)
	_, _, _ = guiProcGetWindowTextW.Call(hwnd, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	return strings.TrimSpace(windows.UTF16ToString(buf))
}

func (a *guiWindow) appendLog(text string) {
	if text == "" {
		return
	}
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\n", "\r\n")
	a.logBuffer += text
	if a.log == 0 {
		return
	}
	ptr, _ := windows.UTF16PtrFromString(text)
	n, _, _ := guiProcGetWindowTextLen.Call(a.log)
	_, _, _ = guiProcSendMessageW.Call(a.log, emSetSel, n, n)
	_, _, _ = guiProcSendMessageW.Call(a.log, emReplaceSel, 0, uintptr(unsafe.Pointer(ptr)))
	_, _, _ = guiProcSendMessageW.Call(a.log, emScrollCaret, 0, 0)
	runtime.KeepAlive(ptr)
}

func (a *guiWindow) invalidate() {
	if a.hwnd != 0 {
		_, _, _ = guiProcInvalidateRect.Call(a.hwnd, 0, 0)
	}
}

func (a *guiWindow) syncTimer() {
	now := time.Now()
	need := a.busy || now.Before(a.pastedUntil) || now.Before(a.copiedUntil) || now.Before(a.busyNoteUntil)
	if need && !a.timerActive && a.hwnd != 0 {
		_, _, _ = guiProcSetTimer.Call(a.hwnd, animTimerID, animTickMs, 0)
		a.timerActive = true
	} else if !need && a.timerActive && a.hwnd != 0 {
		_, _, _ = guiProcKillTimer.Call(a.hwnd, animTimerID)
		a.timerActive = false
	}
}

func (a *guiWindow) onTimer() {
	now := time.Now()
	if a.busy {
		a.spinnerAngle = math.Mod(a.spinnerAngle+11.0, 360.0)
		a.shimmerPos = math.Mod(a.shimmerPos+0.028, 1.45)
	}
	if !a.pastedUntil.IsZero() && !now.Before(a.pastedUntil) {
		a.pastedUntil = time.Time{}
	}
	if !a.copiedUntil.IsZero() && !now.Before(a.copiedUntil) {
		a.copiedUntil = time.Time{}
	}
	if !a.busyNoteUntil.IsZero() && !now.Before(a.busyNoteUntil) {
		a.busyNoteUntil = time.Time{}
	}
	a.syncTimer()
	a.invalidate()
}

func (a *guiWindow) isPasteShortcut(key uintptr) bool {
	ctrl, _, _ := guiProcGetKeyState.Call(vkControl)
	shift, _, _ := guiProcGetKeyState.Call(vkShift)
	ctrlDown := uint16(ctrl)&0x8000 != 0
	shiftDown := uint16(shift)&0x8000 != 0
	if key == 'V' || key == 'v' {
		return ctrlDown
	}
	if key == vkInsert {
		return shiftDown
	}
	return false
}

func (a *guiWindow) isSelectAllShortcut(key uintptr) bool {
	ctrl, _, _ := guiProcGetKeyState.Call(vkControl)
	return uint16(ctrl)&0x8000 != 0 && (key == 'A' || key == 'a')
}

func readWindowsClipboardText(owner uintptr) string {
	if ok, _, _ := guiProcOpenClipboard.Call(owner); ok == 0 {
		return ""
	}
	defer guiProcCloseClipboard.Call()
	h, _, _ := guiProcGetClipboardData.Call(cfUnicode)
	if h == 0 {
		return ""
	}
	ptr, _, _ := guiProcGlobalLock.Call(h)
	if ptr == 0 {
		return ""
	}
	defer guiProcGlobalUnlock.Call(h)
	var units []uint16
	for i := uintptr(0); i < 65536; i++ {
		v := *(*uint16)(unsafe.Pointer(ptr + i*2))
		if v == 0 {
			break
		}
		units = append(units, v)
	}
	return strings.TrimSpace(windows.UTF16ToString(units))
}

func writeWindowsClipboardText(owner uintptr, text string) bool {
	encoded, err := windows.UTF16FromString(text)
	if err != nil {
		return false
	}
	byteLen := uintptr(len(encoded) * 2)
	hMem, _, _ := guiProcGlobalAlloc.Call(gmemMove, byteLen)
	if hMem == 0 {
		return false
	}
	ptr, _, _ := guiProcGlobalLock.Call(hMem)
	if ptr == 0 {
		_, _, _ = guiProcGlobalFree.Call(hMem)
		return false
	}
	dst := unsafe.Slice((*uint16)(unsafe.Pointer(ptr)), len(encoded))
	copy(dst, encoded)
	_, _, _ = guiProcGlobalUnlock.Call(hMem)
	if ok, _, _ := guiProcOpenClipboard.Call(owner); ok == 0 {
		_, _, _ = guiProcGlobalFree.Call(hMem)
		return false
	}
	defer guiProcCloseClipboard.Call()
	_, _, _ = guiProcEmptyClipboard.Call()
	if r, _, _ := guiProcSetClipboardData.Call(cfUnicode, hMem); r == 0 {
		_, _, _ = guiProcGlobalFree.Call(hMem)
		return false
	}
	return true
}

func (a *guiWindow) pasteInviteFromClipboard(showFeedback bool) {
	if a == nil || a.invite == 0 || a.busy {
		return
	}
	text := readWindowsClipboardText(a.hwnd)
	if text == "" {
		return
	}
	a.inviteIsPh = false
	a.setText(a.invite, text)
	_, _, _ = guiProcSetFocus.Call(a.invite)
	n := len(text)
	_, _, _ = guiProcSendMessageW.Call(a.invite, emSetSel, uintptr(n), uintptr(n))
	if showFeedback {
		a.pastedUntil = time.Now().Add(1500 * time.Millisecond)
		a.syncTimer()
	}
	a.invalidate()
}

func (a *guiWindow) copyLogToClipboard() {
	if a.logBuffer == "" {
		return
	}
	if writeWindowsClipboardText(a.hwnd, a.logBuffer) {
		a.copiedUntil = time.Now().Add(1500 * time.Millisecond)
		a.syncTimer()
		a.invalidate()
	}
}

func (a *guiWindow) openStatusPowerShell() {
	cli := filepath.Join(defaultInstallDir, "fencepost.exe")
	if !fileExists(cli) {
		cli = "fencepost.exe"
	}
	escaped := strings.ReplaceAll(cli, "'", "''")
	script := fmt.Sprintf("& '%s' status", escaped)
	_ = exec.Command("powershell.exe", "-NoLogo", "-NoExit", "-Command", script).Start()
}

func (a *guiWindow) setBusy(busy bool, op installOp) {
	a.busy = busy
	if busy {
		a.activeOp = op
		a.lastResult = resNone
		a.lastError = ""
		a.confirmUninstall = false
	}
	enabled := uintptr(1)
	if busy {
		enabled = 0
	}
	if a.invite != 0 {
		_, _, _ = guiProcEnableWindow.Call(a.invite, enabled)
	}
	a.syncTimer()
	a.invalidate()
}

func (a *guiWindow) stopReadyWatcher() {
	if a.readyCancel != nil {
		a.readyCancel()
		a.readyCancel = nil
	}
}

func (a *guiWindow) startReadyWatcher() {
	a.stopReadyWatcher()
	ctx, cancel := context.WithCancel(context.Background())
	a.readyCancel = cancel
	go func() {
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				reqCtx, reqCancel := context.WithTimeout(ctx, 1500*time.Millisecond)
				resp, err := ipc.Call(reqCtx, "unix", ipc.DefaultNamedPipe, api.IPCRequest{Command: api.IPCCommandStatus})
				reqCancel()
				if err == nil && resp != nil && resp.OK && resp.Status != nil && resp.Status.Ready {
					_ = runQuiet("ipconfig.exe", "/flushdns")
					_, _, _ = procPostMessageW.Call(a.hwnd, wmAppReady, 0, 0)
					return
				}
			}
		}
	}()
}

func (a *guiWindow) startInstall() {
	if a.busy {
		return
	}
	a.stopReadyWatcher()
	invite := a.getInviteText()
	opts := installOptions{
		ZipPath:        a.opts.ZipPath,
		WintunPath:     a.opts.WintunPath,
		BaseURL:        a.opts.BaseURL,
		Version:        a.opts.Version,
		Invite:         invite,
		NoTray:         !a.trayEnabled,
		NonInteractive: true,
		OnProgress: func(step, pct int, label string) {
			a.postProgress(step, pct, label)
		},
	}
	a.stepIndex = 0
	a.progress = 5
	a.statusText = "Starting installation..."
	a.setBusy(true, opInstall)
	a.appendLog("\r\n── Installing / updating Fencepost ─────────────────────\r\n")
	go func() {
		err := installFencepost(opts, guiWriter{app: a})
		a.pendingMu.Lock()
		a.resultErr = err
		a.resultOp = opInstall
		a.pendingMu.Unlock()
		_, _, _ = procPostMessageW.Call(a.hwnd, wmAppDone, 0, 0)
	}()
}

func (a *guiWindow) startUninstallConfirmed() {
	if a.busy {
		return
	}
	a.stopReadyWatcher()
	keepState := a.keepState
	a.stepIndex = 0
	a.progress = 8
	a.statusText = "Stopping Fencepost..."
	a.setBusy(true, opUninstall)
	if keepState {
		a.appendLog("\r\n── Uninstalling Fencepost (keeping keys) ───────────────\r\n")
	} else {
		a.appendLog("\r\n── Uninstalling Fencepost ──────────────────────────────\r\n")
	}
	go func() {
		err := uninstallFencepostProgress(defaultInstallDir, keepState, guiWriter{app: a}, false, func(step, pct int, label string) {
			a.postProgress(step, pct, label)
		})
		a.pendingMu.Lock()
		a.resultErr = err
		a.resultOp = opUninstall
		if err == nil {
			a.uninstalled = true
		} else {
			a.uninstallErr = err
		}
		a.pendingMu.Unlock()
		_, _, _ = procPostMessageW.Call(a.hwnd, wmAppDone, 0, 0)
	}()
}

func (a *guiWindow) finishWork() {
	a.pendingMu.Lock()
	err := a.resultErr
	op := a.resultOp
	a.resultErr = nil
	a.resultOp = opNone
	a.pendingMu.Unlock()

	if err != nil {
		var notReady *installNotReadyError
		if op == opInstall && errors.As(err, &notReady) {
			a.lastResult = resInstallWarming
			a.stepIndex = 3
			a.progress = 95
			a.installed, a.enrolled = detectInstallState()
			a.showOpenPS = true
			detail := strings.TrimSpace(notReady.Detail)
			if detail == "" {
				detail = "connecting to mesh..."
			}
			a.statusText = "Installed — " + detail
			a.startReadyWatcher()
		} else {
			a.lastResult = resError
			a.lastError = err.Error()
			a.statusText = "Operation failed"
			a.appendLog("\r\nERROR: " + err.Error() + "\r\n")
		}
	} else if op == opUninstall {
		a.lastResult = resUninstallOK
		a.stepIndex = 4
		a.progress = 100
		a.statusText = "Fencepost uninstalled"
		a.installed = false
		a.enrolled = false
		a.showOpenPS = false
		if dirExists(defaultInstallDir) {
			a.appendLog("\r\nUninstall complete. The remaining setup executable and folder will be removed when you close this window.\r\n")
		} else {
			a.appendLog("\r\nUninstall complete. Fencepost has been completely removed.\r\n")
		}
	} else {
		a.lastResult = resInstallOK
		a.stepIndex = 4
		a.progress = 100
		a.installed, a.enrolled = detectInstallState()
		if a.enrolled {
			a.statusText = "VPN connected and ready"
		} else {
			a.statusText = "Installed — ready to enroll"
		}
		a.showOpenPS = true
	}
	a.layout = computeLayout(a.dpi, a.showOpenPS, a.confirmUninstall)
	a.setBusy(false, op)
}

func (a *guiWindow) hitTest(px, py int32) hitID {
	l := a.layout
	if l.copyLogBtn.contains(px, py) {
		return hitCopyLog
	}
	if a.busy {
		return hitNone
	}
	if l.pasteBtn.contains(px, py) {
		return hitPaste
	}
	if l.trayRow.contains(px, py) {
		return hitTrayRow
	}
	if a.confirmUninstall {
		if l.confirmGoBtn.contains(px, py) {
			return hitConfirmUninstall
		}
		if l.confirmCancelBtn.contains(px, py) {
			return hitConfirmCancel
		}
		if l.confirmKeepBtn.contains(px, py) {
			return hitConfirmKeepKeys
		}
		return hitNone
	}
	if l.installBtn.contains(px, py) {
		return hitInstall
	}
	if l.uninstallBtn.contains(px, py) {
		return hitUninstall
	}
	if a.showOpenPS && l.openPSBtn.contains(px, py) {
		return hitOpenPS
	}
	if l.closeBtn.contains(px, py) {
		return hitClose
	}
	return hitNone
}

func (a *guiWindow) handleClick(id hitID) {
	switch id {
	case hitPaste:
		a.pasteInviteFromClipboard(true)
	case hitTrayRow:
		a.trayEnabled = !a.trayEnabled
		a.invalidate()
	case hitInstall:
		a.startInstall()
	case hitUninstall:
		a.confirmUninstall = true
		a.invalidate()
	case hitConfirmKeepKeys:
		a.keepState = !a.keepState
		a.invalidate()
	case hitConfirmCancel:
		a.confirmUninstall = false
		a.invalidate()
	case hitConfirmUninstall:
		a.startUninstallConfirmed()
	case hitOpenPS:
		a.openStatusPowerShell()
	case hitCopyLog:
		a.copyLogToClipboard()
	case hitClose:
		if a.busy {
			a.busyNoteUntil = time.Now().Add(2000 * time.Millisecond)
			a.syncTimer()
			a.invalidate()
		} else {
			_, _, _ = guiProcDestroyWindow.Call(a.hwnd)
		}
	}
}

func (a *guiWindow) drawText(hdc uintptr, text string, r uiRect, font uintptr, col uiColor, flags uint32) {
	if text == "" || r.w <= 0 || r.h <= 0 {
		return
	}
	ptr, err := windows.UTF16PtrFromString(text)
	if err != nil {
		return
	}
	oldFont, _, _ := procSelectObject.Call(hdc, font)
	_, _, _ = guiProcSetBkMode.Call(hdc, transparentMode)
	_, _, _ = guiProcSetTextColor.Call(hdc, uintptr(col.colorRef()))
	wr := r.winRect()
	_, _, _ = guiProcDrawTextW.Call(
		hdc,
		uintptr(unsafe.Pointer(ptr)),
		^uintptr(0),
		uintptr(unsafe.Pointer(&wr)),
		uintptr(flags|dtNoPrefix),
	)
	if oldFont != 0 {
		_, _, _ = procSelectObject.Call(hdc, oldFont)
	}
	runtime.KeepAlive(ptr)
}

func (a *guiWindow) paintFrame(c *dibCanvas, drawFakeInputs bool) {
	l := a.layout
	dpiF := float64(l.dpi) / 96.0
	s := func(v int32) int32 { return scaleDP(v, l.dpi) }
	now := time.Now()

	// 1. Copy cached backdrop.
	if a.backdrop != nil && a.backdrop.w == c.w && a.backdrop.h == c.h {
		c.copyFrom(a.backdrop.pixels)
	} else {
		a.renderBackdrop(c, l)
	}

	// 2. Hero pixel elements: version pill + status pill.
	verText := strings.TrimSpace(a.opts.Version)
	if verText == "" {
		verText = "0.1.0-dev"
	}
	if !strings.HasPrefix(verText, "v") {
		verText = "v" + verText
	}
	verPillW := int32(len(verText))*s(6) + s(20)
	if verPillW < s(64) {
		verPillW = s(64)
	}
	verPill := uiRect{x: l.logo.right() + s(16) + s(112), y: s(29), w: verPillW, h: s(20)}
	c.fillRoundedRect(verPill, 10*dpiF, colCyan, 0.14)
	c.strokeRoundedRect(verPill, 10*dpiF, 1.0*dpiF, colCyan, 0.35)

	statusDotCol := colCyan
	statusLabel := "Ready to install"
	pillW := s(120)
	if a.installed && a.enrolled {
		statusDotCol = colGreen
		statusLabel = "Installed · Enrolled"
		pillW = s(148)
	} else if a.installed {
		statusDotCol = colAmber
		statusLabel = "Installed · Not enrolled"
		pillW = s(172)
	}
	statusPill := uiRect{x: l.w - s(24) - pillW, y: s(28), w: pillW, h: s(26)}
	c.fillRoundedRect(statusPill, 13*dpiF, statusDotCol, 0.12)
	c.strokeRoundedRect(statusPill, 13*dpiF, 1.0*dpiF, statusDotCol, 0.34)
	c.fillCircle(float64(statusPill.x+s(13)), float64(statusPill.y+statusPill.h/2), 3.5*dpiF, statusDotCol, 1.0)

	// 3. Configuration card.
	c.fillRoundedRect(l.configCard, 12*dpiF, colCard, 1.0)
	c.strokeRoundedRect(l.configCard, 12*dpiF, 1.0*dpiF, colBorder, 1.0)

	// Invite input frame (with cyan focus ring when focused).
	c.fillRoundedRect(l.inviteFrame, 8*dpiF, colInputBg, 1.0)
	if a.inviteFocused && !a.busy {
		c.strokeRoundedRect(l.inviteFrame, 8*dpiF, 1.5*dpiF, colCyan, 0.90)
	} else {
		c.strokeRoundedRect(l.inviteFrame, 8*dpiF, 1.0*dpiF, colBorderCtrl, 1.0)
	}

	// Paste button.
	pastedActive := now.Before(a.pastedUntil)
	pasteBg := colElevated
	pasteBorder := colBorderCtrl
	pasteTextCol := colText
	pasteLabel := "Paste"
	if pastedActive {
		pasteBg = colGreen
		pasteBorder = colGreen
		pasteTextCol = colGreenSoft
		pasteLabel = "Pasted ✓"
	} else if a.hovered == hitPaste && !a.busy {
		pasteBg = colHover
		pasteBorder = colCyan
	}
	if pastedActive {
		c.fillRoundedRect(l.pasteBtn, 8*dpiF, pasteBg, 0.16)
		c.strokeRoundedRect(l.pasteBtn, 8*dpiF, 1.0*dpiF, pasteBorder, 0.45)
	} else {
		alpha := 1.0
		if a.busy {
			alpha = 0.55
			pasteTextCol = colTextMuted
		}
		c.fillRoundedRect(l.pasteBtn, 8*dpiF, pasteBg, alpha)
		c.strokeRoundedRect(l.pasteBtn, 8*dpiF, 1.0*dpiF, pasteBorder, alpha)
	}

	// Divider inside config card.
	c.drawHLine(l.configCard.x+s(20), l.configCard.right()-s(20), l.configDivY, colDivider)

	// Subtle hover highlight on tray row.
	if a.hovered == hitTrayRow && !a.busy {
		c.fillRoundedRect(l.trayRow, 8*dpiF, colWhite, 0.03)
	}

	// Pill toggle switch for taskbar tray indicator.
	tRect := l.trayToggle
	tRad := float64(tRect.h) / 2.0
	knobR := tRad - 3.0*dpiF
	knobCY := float64(tRect.y) + tRad
	var knobCX float64
	if a.trayEnabled {
		alpha := 1.0
		if a.busy {
			alpha = 0.5
		}
		if a.busy {
			c.fillRoundedRect(tRect, tRad, colCyanDark, alpha)
		} else {
			c.fillRoundedRectGradient(tRect, tRad, colIndigoGlow, colCyanDark)
		}
		knobCX = float64(tRect.right()) - tRad
	} else {
		c.fillRoundedRect(tRect, tRad, colElevated, 1.0)
		c.strokeRoundedRect(tRect, tRad, 1.0*dpiF, colBorderCtrl, 1.0)
		knobCX = float64(tRect.x) + tRad
	}
	c.fillCircle(knobCX, knobCY, knobR, colWhite, 0.96)

	// 4. Action bar (normal vs inline uninstall confirmation).
	if a.confirmUninstall && !a.busy {
		c.fillRoundedRect(l.confirmBar, 10*dpiF, uiColor{0x23, 0x10, 0x15}, 1.0)
		c.strokeRoundedRect(l.confirmBar, 10*dpiF, 1.0*dpiF, colRed, 0.55)

		// Keep keys mini-toggle.
		keepBg := colElevated
		keepBorder := colBorderCtrl
		keepCol := colTextSec
		if a.keepState {
			keepBg = colAmber
			keepBorder = colAmber
			keepCol = colAmberSoft
			c.fillRoundedRect(l.confirmKeepBtn, 7*dpiF, keepBg, 0.16)
			c.strokeRoundedRect(l.confirmKeepBtn, 7*dpiF, 1.0*dpiF, keepBorder, 0.5)
		} else {
			if a.hovered == hitConfirmKeepKeys {
				keepBg = colHover
			}
			c.fillRoundedRect(l.confirmKeepBtn, 7*dpiF, keepBg, 1.0)
			c.strokeRoundedRect(l.confirmKeepBtn, 7*dpiF, 1.0*dpiF, keepBorder, 1.0)
		}
		// Mini checkbox dot.
		cbX := float64(l.confirmKeepBtn.x + s(14))
		cbY := float64(l.confirmKeepBtn.y + l.confirmKeepBtn.h/2)
		if a.keepState {
			c.fillRoundedRect(uiRect{x: l.confirmKeepBtn.x + s(8), y: l.confirmKeepBtn.y + s(10), w: s(12), h: s(12)}, 3*dpiF, colAmber, 1.0)
			c.drawCheckmark(cbX, cbY, 9*dpiF, 1.8*dpiF, colBg)
		} else {
			c.strokeRoundedRect(uiRect{x: l.confirmKeepBtn.x + s(8), y: l.confirmKeepBtn.y + s(10), w: s(12), h: s(12)}, 3*dpiF, 1.2*dpiF, colTextMuted, 1.0)
		}

		// Cancel button.
		cancelBg := colElevated
		if a.hovered == hitConfirmCancel {
			cancelBg = colHover
		}
		c.fillRoundedRect(l.confirmCancelBtn, 7*dpiF, cancelBg, 1.0)
		c.strokeRoundedRect(l.confirmCancelBtn, 7*dpiF, 1.0*dpiF, colBorderCtrl, 1.0)

		// Confirm Uninstall button.
		goLeft, goRight := colRedDark, colRed
		if a.hovered == hitConfirmUninstall {
			goLeft, goRight = uiColor{0xE8, 0x35, 0x35}, uiColor{0xF8, 0x5F, 0x5F}
		}
		c.fillRoundedRectGradient(l.confirmGoBtn, 7*dpiF, goLeft, goRight)
		_ = keepCol
	} else {
		// Primary CTA button.
		if a.busy {
			c.fillRoundedRectGradient(l.installBtn, 9*dpiF, uiColor{0x2A, 0x2A, 0x7A}, uiColor{0x09, 0x5F, 0x78})
			c.strokeRoundedRect(l.installBtn, 9*dpiF, 1.0*dpiF, colCyan, 0.40)
			c.strokeArc(float64(l.installBtn.x+s(46)), float64(l.installBtn.y+l.installBtn.h/2), 7*dpiF, 2.0*dpiF, a.spinnerAngle, 250, colCyan)
		} else {
			leftCol, rightCol := colIndigo, colCyanDark
			if a.hovered == hitInstall {
				leftCol = uiColor{0x63, 0x66, 0xF1}
				rightCol = colCyan
			} else if a.pressed == hitInstall {
				leftCol = uiColor{0x43, 0x38, 0xCA}
				rightCol = uiColor{0x08, 0x91, 0xB2}
			}
			c.fillRoundedRectGradient(l.installBtn, 9*dpiF, leftCol, rightCol)
		}

		// Secondary danger Uninstall button.
		uAlpha := 0.10
		if a.hovered == hitUninstall && !a.busy {
			uAlpha = 0.20
		}
		if a.busy {
			uAlpha = 0.05
		}
		c.fillRoundedRect(l.uninstallBtn, 9*dpiF, colRed, uAlpha)
		uBorderA := 0.36
		if a.busy {
			uBorderA = 0.18
		}
		c.strokeRoundedRect(l.uninstallBtn, 9*dpiF, 1.0*dpiF, colRed, uBorderA)

		// Optional Open PowerShell button after install completes.
		if a.showOpenPS && l.openPSBtn.w > 0 {
			psBg := colElevated
			psBorder := colBorderCtrl
			if a.hovered == hitOpenPS && !a.busy {
				psBg = colHover
				psBorder = colCyan
			}
			c.fillRoundedRect(l.openPSBtn, 9*dpiF, psBg, 1.0)
			c.strokeRoundedRect(l.openPSBtn, 9*dpiF, 1.0*dpiF, psBorder, 1.0)
		}

		// Close button.
		clBg := colElevated
		clBorder := colBorderCtrl
		if a.hovered == hitClose && !a.busy {
			clBg = colHover
		}
		c.fillRoundedRect(l.closeBtn, 9*dpiF, clBg, 1.0)
		c.strokeRoundedRect(l.closeBtn, 9*dpiF, 1.0*dpiF, clBorder, 1.0)
	}

	// 5. Progress & Activity card.
	c.fillRoundedRect(l.progressCard, 12*dpiF, colCard, 1.0)
	c.strokeRoundedRect(l.progressCard, 12*dpiF, 1.0*dpiF, colBorder, 1.0)

	// Status icon at top-left of progress card.
	icX := float64(l.statusIcon.x) + float64(l.statusIcon.w)/2.0
	icY := float64(l.statusIcon.y) + float64(l.statusIcon.h)/2.0
	switch {
	case a.busy:
		c.strokeArc(icX, icY, 7.5*dpiF, 2.2*dpiF, a.spinnerAngle, 260, colCyan)
	case a.lastResult == resInstallOK || a.lastResult == resUninstallOK:
		c.fillCircle(icX, icY, 8.5*dpiF, colGreen, 1.0)
		c.drawCheckmark(icX, icY, 10*dpiF, 2.0*dpiF, colBg)
	case a.lastResult == resInstallWarming:
		c.fillCircle(icX, icY, 8.5*dpiF, colAmber, 0.22)
		c.fillCircle(icX, icY, 4.5*dpiF, colAmber, 1.0)
	case a.lastResult == resError:
		c.fillCircle(icX, icY, 8.5*dpiF, colRed, 1.0)
		c.drawCross(icX, icY, 10*dpiF, 2.0*dpiF, colWhite)
	default:
		dotCol := colCyan
		if a.installed && a.enrolled {
			dotCol = colGreen
		} else if a.installed {
			dotCol = colAmber
		}
		c.fillCircle(icX, icY, 5.5*dpiF, dotCol, 0.25)
		c.fillCircle(icX, icY, 3.2*dpiF, dotCol, 1.0)
	}

	// Copy log pill button.
	copiedActive := now.Before(a.copiedUntil)
	if copiedActive {
		c.fillRoundedRect(l.copyLogBtn, 6*dpiF, colGreen, 0.16)
		c.strokeRoundedRect(l.copyLogBtn, 6*dpiF, 1.0*dpiF, colGreen, 0.45)
	} else {
		cpBg := colElevated
		cpBorder := colBorder
		if a.hovered == hitCopyLog {
			cpBg = colHover
			cpBorder = colCyan
		}
		c.fillRoundedRect(l.copyLogBtn, 6*dpiF, cpBg, 1.0)
		c.strokeRoundedRect(l.copyLogBtn, 6*dpiF, 1.0*dpiF, cpBorder, 1.0)
	}

	// Progress bar track + fill.
	pb := l.progressBar
	pbRad := float64(pb.h) / 2.0
	c.fillRoundedRect(pb, pbRad, colInputBg, 1.0)
	pct := a.progress
	if pct < 0 {
		pct = 0
	}
	if pct > 100 {
		pct = 100
	}
	if pct > 0 {
		fillW := (pb.w * int32(pct)) / 100
		if fillW < pb.h {
			fillW = pb.h
		}
		fillRect := uiRect{x: pb.x, y: pb.y, w: fillW, h: pb.h}
		switch a.lastResult {
		case resInstallOK, resUninstallOK:
			c.fillRoundedRect(fillRect, pbRad, colGreen, 1.0)
		case resInstallWarming:
			c.fillRoundedRect(fillRect, pbRad, colAmber, 1.0)
		case resError:
			c.fillRoundedRect(fillRect, pbRad, colRed, 1.0)
		default:
			c.fillRoundedRectGradient(fillRect, pbRad, colIndigoGlow, colCyan)
			if a.busy {
				// Subtle moving highlight strictly clipped to the filled bar rounded rect.
				shimX := float64(pb.x) + float64(fillW)*(a.shimmerPos-0.22)
				c.fillRoundedRectShimmer(fillRect, pbRad, shimX, 46*dpiF, colWhite, 0.42)
			}
		}
	}

	// 4-step horizontal stepper.
	sy := float64(l.stepperY)
	for i := 0; i < 3; i++ {
		lineCol := colBorder
		lineA := 1.0
		if a.stepIndex > i || a.lastResult == resInstallOK || a.lastResult == resUninstallOK {
			lineCol = colGreen
			lineA = 0.75
		}
		c.drawSegment(float64(l.stepperXs[i])+9*dpiF, sy, float64(l.stepperXs[i+1])-9*dpiF, sy, 2.0*dpiF, lineCol, lineA)
	}
	for i := 0; i < 4; i++ {
		sx := float64(l.stepperXs[i])
		isDone := a.lastResult == resInstallOK || a.lastResult == resUninstallOK || (a.stepIndex > i)
		isActive := a.busy && a.stepIndex == i
		isWarm := a.lastResult == resInstallWarming && a.stepIndex == i
		isErr := a.lastResult == resError && a.stepIndex == i
		switch {
		case isDone:
			c.fillCircle(sx, sy, 7.5*dpiF, colGreen, 1.0)
			c.drawCheckmark(sx, sy, 8.5*dpiF, 1.7*dpiF, colBg)
		case isWarm:
			c.fillCircle(sx, sy, 9.5*dpiF, colAmber, 0.18)
			c.fillCircle(sx, sy, 7.5*dpiF, colAmber, 1.0)
			c.fillCircle(sx, sy, 3.0*dpiF, colBg, 1.0)
		case isErr:
			c.fillCircle(sx, sy, 7.5*dpiF, colRed, 1.0)
			c.drawCross(sx, sy, 8.0*dpiF, 1.7*dpiF, colWhite)
		case isActive:
			c.fillCircle(sx, sy, 9.5*dpiF, colCyan, 0.18)
			c.fillCircle(sx, sy, 7.5*dpiF, colCyan, 1.0)
			c.fillCircle(sx, sy, 3.0*dpiF, colBg, 1.0)
		default:
			c.fillCircle(sx, sy, 7.5*dpiF, colInputBg, 1.0)
			c.strokeArc(sx, sy, 6.8*dpiF, 1.4*dpiF, 0, 360, colBorderCtrl)
		}
	}

	// Dark terminal frame for log EDIT control.
	c.fillRoundedRect(l.logFrame, 8*dpiF, colLogBg, 1.0)
	c.strokeRoundedRect(l.logFrame, 8*dpiF, 1.0*dpiF, colDivider, 1.0)

	// 6. All ClearType text drawn onto canvas HDC.
	hdc := c.hdc
	a.drawText(hdc, "Fencepost", uiRect{x: l.logo.right() + s(16), y: s(22), w: s(112), h: s(32)}, a.fontTitle, colText, dtLeft|dtVCenter|dtSingleLine)
	a.drawText(hdc, verText, verPill, a.fontMicro, colCyanSoft, dtCenter|dtVCenter|dtSingleLine)
	a.drawText(hdc, "Post-quantum mesh VPN for Windows", uiRect{x: l.logo.right() + s(16), y: s(54), w: s(270), h: s(20)}, a.fontBody, colTextSec, dtLeft|dtVCenter|dtSingleLine)

	a.drawText(hdc, statusLabel, uiRect{x: statusPill.x + s(21), y: statusPill.y, w: statusPill.w - s(27), h: statusPill.h}, a.fontSmallBold, statusDotCol, dtLeft|dtVCenter|dtSingleLine)
	a.drawText(hdc, defaultInstallDir, uiRect{x: l.w - s(24) - s(200), y: s(58), w: s(200), h: s(18)}, a.fontSmall, colTextMuted, dtRight|dtVCenter|dtSingleLine)

	// Config card text.
	a.drawText(hdc, "SETUP CONFIGURATION", uiRect{x: l.configCard.x + s(20), y: l.configCard.y + s(12), w: s(220), h: s(16)}, a.fontMicro, colTextMuted, dtLeft|dtVCenter|dtSingleLine)
	if a.enrolled {
		a.drawText(hdc, "Existing identity preserved if blank", uiRect{x: l.configCard.right() - s(20) - s(230), y: l.configCard.y + s(12), w: s(230), h: s(16)}, a.fontSmall, colGreenSoft, dtRight|dtVCenter|dtSingleLine)
	}
	a.drawText(hdc, "Invite link (optional)", uiRect{x: l.configCard.x + s(20), y: l.configCard.y + s(32), w: s(220), h: s(16)}, a.fontSmallBold, colTextSec, dtLeft|dtVCenter|dtSingleLine)
	a.drawText(hdc, pasteLabel, l.pasteBtn, a.fontBodyBold, pasteTextCol, dtCenter|dtVCenter|dtSingleLine)

	helper := "Paste a fencepost://join?... invite link to enroll now, or leave blank to join later."
	if a.enrolled {
		helper = "Leave blank to keep your current enrollment, or paste a new link to re-enroll."
	}
	a.drawText(hdc, helper, uiRect{x: l.configCard.x + s(20), y: l.inviteFrame.bottom() + s(6), w: l.configCard.w - s(40), h: s(17)}, a.fontSmall, colTextMuted, dtLeft|dtVCenter|dtSingleLine|dtEndEllipsis)

	a.drawText(hdc, "Taskbar tray indicator", uiRect{x: l.configCard.x + s(20), y: l.configDivY + s(10), w: s(320), h: s(18)}, a.fontBodyBold, colText, dtLeft|dtVCenter|dtSingleLine)
	a.drawText(hdc, "Launch automatically at sign-in for quick status and connect controls.", uiRect{x: l.configCard.x + s(20), y: l.configDivY + s(29), w: s(430), h: s(16)}, a.fontSmall, colTextMuted, dtLeft|dtVCenter|dtSingleLine)

	// Action bar text.
	if a.confirmUninstall && !a.busy {
		a.drawText(hdc, "Remove service, binaries, PATH & firewall?", uiRect{x: l.confirmBar.x + s(14), y: l.confirmBar.y, w: l.confirmKeepBtn.x - l.confirmBar.x - s(20), h: l.confirmBar.h}, a.fontSmallBold, colRedSoft, dtLeft|dtVCenter|dtSingleLine|dtEndEllipsis)
		keepTextCol := colTextSec
		if a.keepState {
			keepTextCol = colAmberSoft
		}
		a.drawText(hdc, "Keep keys", uiRect{x: l.confirmKeepBtn.x + s(24), y: l.confirmKeepBtn.y, w: l.confirmKeepBtn.w - s(28), h: l.confirmKeepBtn.h}, a.fontSmallBold, keepTextCol, dtLeft|dtVCenter|dtSingleLine)
		a.drawText(hdc, "Cancel", l.confirmCancelBtn, a.fontSmallBold, colText, dtCenter|dtVCenter|dtSingleLine)
		a.drawText(hdc, "Confirm Uninstall", l.confirmGoBtn, a.fontSmallBold, colWhite, dtCenter|dtVCenter|dtSingleLine)
	} else {
		ctaText := "Install Fencepost"
		if a.installed {
			ctaText = "Update Fencepost"
		}
		if a.busy {
			if a.activeOp == opUninstall {
				ctaText = "Uninstalling…"
			} else {
				ctaText = "Installing…"
			}
			a.drawText(hdc, ctaText, uiRect{x: l.installBtn.x + s(62), y: l.installBtn.y, w: l.installBtn.w - s(70), h: l.installBtn.h}, a.fontBodyBold, colCyanSoft, dtLeft|dtVCenter|dtSingleLine)
		} else {
			a.drawText(hdc, ctaText, l.installBtn, a.fontBodyBold, colWhite, dtCenter|dtVCenter|dtSingleLine)
		}

		uTextCol := colRedSoft
		if a.busy {
			uTextCol = colTextMuted
		}
		a.drawText(hdc, "Uninstall", l.uninstallBtn, a.fontBodyBold, uTextCol, dtCenter|dtVCenter|dtSingleLine)

		if a.showOpenPS && l.openPSBtn.w > 0 {
			psTextCol := colCyanSoft
			if a.busy {
				psTextCol = colTextMuted
			}
			a.drawText(hdc, "Open PowerShell", l.openPSBtn, a.fontSmallBold, psTextCol, dtCenter|dtVCenter|dtSingleLine)
		}

		clTextCol := colTextSec
		if now.Before(a.busyNoteUntil) {
			clTextCol = colAmberSoft
		}
		a.drawText(hdc, "Close", l.closeBtn, a.fontBodyBold, clTextCol, dtCenter|dtVCenter|dtSingleLine)
	}

	// Progress card header text.
	statusTitle := a.statusText
	if now.Before(a.busyNoteUntil) {
		statusTitle = "Please wait for the operation to finish..."
	}
	titleCol := colText
	switch a.lastResult {
	case resInstallOK, resUninstallOK:
		titleCol = colGreenSoft
	case resInstallWarming:
		titleCol = colAmberSoft
	case resError:
		titleCol = colRedSoft
	}
	if a.busy {
		titleCol = colCyanSoft
	}
	a.drawText(hdc, statusTitle, uiRect{x: l.statusIcon.right() + s(10), y: l.progressCard.y + s(14), w: s(340), h: s(26)}, a.fontBodyBold, titleCol, dtLeft|dtVCenter|dtSingleLine|dtEndEllipsis)

	if a.busy || pct > 0 {
		pctLabel := fmt.Sprintf("%d%%", pct)
		a.drawText(hdc, pctLabel, uiRect{x: l.copyLogBtn.x - s(58), y: l.progressCard.y + s(14), w: s(48), h: s(26)}, a.fontSmallBold, colTextSec, dtRight|dtVCenter|dtSingleLine)
	}

	cpLabel := "Copy log"
	cpCol := colTextSec
	if copiedActive {
		cpLabel = "Copied ✓"
		cpCol = colGreenSoft
	}
	a.drawText(hdc, cpLabel, l.copyLogBtn, a.fontSmallBold, cpCol, dtCenter|dtVCenter|dtSingleLine)

	// Stepper labels.
	labels := [4]string{"Payload", "Files & Wintun", "Service & Net", "Tray & Enroll"}
	if a.activeOp == opUninstall || a.lastResult == resUninstallOK {
		labels = [4]string{"Stop", "Service & Net", "Cleanup", "Finish"}
	}
	for i := 0; i < 4; i++ {
		lblCol := colTextMuted
		isDone := a.lastResult == resInstallOK || a.lastResult == resUninstallOK || (a.stepIndex > i)
		if isDone {
			lblCol = colGreenSoft
		} else if a.lastResult == resInstallWarming && a.stepIndex == i {
			lblCol = colAmberSoft
		} else if a.lastResult == resError && a.stepIndex == i {
			lblCol = colRedSoft
		} else if a.busy && a.stepIndex == i {
			lblCol = colCyanSoft
		}
		a.drawText(hdc, labels[i], uiRect{x: l.stepperXs[i] - s(52), y: l.stepperY + s(12), w: s(104), h: s(16)}, a.fontSmall, lblCol, dtCenter|dtVCenter|dtSingleLine)
	}

	// For headless preview tests, render simulated child EDIT text directly.
	if drawFakeInputs {
		invText := a.getInviteText()
		invCol := colText
		if invText == "" {
			invText = invitePlaceholder
			invCol = colTextMuted
		}
		a.drawText(hdc, invText, l.inviteEdit, a.fontBody, invCol, dtLeft|dtVCenter|dtSingleLine|dtEndEllipsis)
		a.drawText(hdc, a.logBuffer, l.logEdit, a.fontMono, colLogText, dtLeft|dtWordBreak)
	}
}

func (a *guiWindow) onPaint() {
	var ps paintStruct
	hdc, _, _ := guiProcBeginPaint.Call(a.hwnd, uintptr(unsafe.Pointer(&ps)))
	if hdc == 0 {
		return
	}
	defer guiProcEndPaint.Call(a.hwnd, uintptr(unsafe.Pointer(&ps)))

	if a.canvas == nil {
		return
	}
	a.paintFrame(a.canvas, false)
	_, _, _ = guiProcBitBlt.Call(
		hdc, 0, 0, uintptr(a.layout.w), uintptr(a.layout.h),
		a.canvas.hdc, 0, 0, srcCopy,
	)
}

func guiWndProc(hwnd, msg, wParam, lParam uintptr) uintptr {
	guiMu.Lock()
	app := guiApp
	guiMu.Unlock()
	if app == nil {
		r, _, _ := guiProcDefWindowProcW.Call(hwnd, msg, wParam, lParam)
		return r
	}

	switch uint32(msg) {
	case wmEraseBkgnd:
		return 1

	case wmPaint:
		app.onPaint()
		return 0

	case wmCtlColorEdit, wmCtlColorStatic:
		hdc := wParam
		ctl := lParam
		if ctl == app.invite {
			_, _, _ = guiProcSetBkColor.Call(hdc, uintptr(colInputBg.colorRef()))
			if app.inviteIsPh {
				_, _, _ = guiProcSetTextColor.Call(hdc, uintptr(colTextMuted.colorRef()))
			} else if app.busy {
				_, _, _ = guiProcSetTextColor.Call(hdc, uintptr(colTextSec.colorRef()))
			} else {
				_, _, _ = guiProcSetTextColor.Call(hdc, uintptr(colText.colorRef()))
			}
			return app.brushInput
		}
		if ctl == app.log {
			_, _, _ = guiProcSetBkColor.Call(hdc, uintptr(colLogBg.colorRef()))
			_, _, _ = guiProcSetTextColor.Call(hdc, uintptr(colLogText.colorRef()))
			return app.brushLog
		}

	case wmCommand:
		id := uint32(wParam & 0xFFFF)
		code := uint32((wParam >> 16) & 0xFFFF)
		if id == idInvite {
			switch code {
			case enSetFocus:
				app.inviteFocused = true
				if app.inviteIsPh {
					app.inviteIsPh = false
					app.setText(app.invite, "")
				}
				app.invalidate()
			case enKillFocus:
				app.inviteFocused = false
				if app.getText(app.invite) == "" {
					app.inviteIsPh = true
					app.setText(app.invite, invitePlaceholder)
				}
				app.invalidate()
			case enChange:
				if app.inviteFocused && app.inviteIsPh {
					app.inviteIsPh = false
				}
			}
			return 0
		}

	case wmMouseMove:
		px := int32(int16(lParam & 0xFFFF))
		py := int32(int16((lParam >> 16) & 0xFFFF))
		if !app.mouseTracked {
			tme := trackMouseEvent{
				cbSize:    uint32(unsafe.Sizeof(trackMouseEvent{})),
				dwFlags:   tmeLeave,
				hwndTrack: hwnd,
			}
			_, _, _ = guiProcTrackMouseEvent.Call(uintptr(unsafe.Pointer(&tme)))
			app.mouseTracked = true
		}
		h := app.hitTest(px, py)
		if h != app.hovered {
			app.hovered = h
			app.invalidate()
		}
		return 0

	case wmMouseLeave:
		app.mouseTracked = false
		if app.hovered != hitNone {
			app.hovered = hitNone
			app.invalidate()
		}
		return 0

	case wmLButtonDown:
		px := int32(int16(lParam & 0xFFFF))
		py := int32(int16((lParam >> 16) & 0xFFFF))
		if app.layout.inviteFrame.contains(px, py) && app.invite != 0 && !app.busy {
			_, _, _ = guiProcSetFocus.Call(app.invite)
			return 0
		}
		h := app.hitTest(px, py)
		if h != hitNone {
			app.pressed = h
			_, _, _ = guiProcSetCapture.Call(hwnd)
			app.invalidate()
		}
		return 0

	case wmLButtonUp:
		px := int32(int16(lParam & 0xFFFF))
		py := int32(int16((lParam >> 16) & 0xFFFF))
		if app.pressed != hitNone {
			was := app.pressed
			app.pressed = hitNone
			_, _, _ = guiProcReleaseCapture.Call()
			if app.hitTest(px, py) == was {
				app.handleClick(was)
			}
			app.invalidate()
		}
		return 0

	case wmSetCursor:
		hitArea := uint32(lParam & 0xFFFF)
		if hitArea == htClient {
			if wParam == app.invite {
				cur, _, _ := guiProcLoadCursorW.Call(0, idcIBeam)
				_, _, _ = guiProcSetCursor.Call(cur)
				return 1
			}
			if app.hovered != hitNone {
				cur, _, _ := guiProcLoadCursorW.Call(0, idcHand)
				_, _, _ = guiProcSetCursor.Call(cur)
				return 1
			}
		}

	case wmTimer:
		if wParam == animTimerID {
			app.onTimer()
			return 0
		}

	case wmDPIChanged:
		newDPI := int32(wParam & 0xFFFF)
		if newDPI >= 72 && newDPI <= 480 && newDPI != app.dpi {
			app.dpi = newDPI
			app.createGDIResources()
			app.repositionChildControls()
			if lParam != 0 {
				sug := (*winRect)(unsafe.Pointer(lParam))
				style := uint32(wsOverlapped | wsCaption | wsSysMenu | wsMinimizeBox | wsClipChildren)
				rc := winRect{right: app.layout.w, bottom: app.layout.h}
				_, _, _ = guiProcAdjustWindowRectEx.Call(uintptr(unsafe.Pointer(&rc)), uintptr(style), 0, 0)
				_, _, _ = guiProcSetWindowPos.Call(hwnd, 0, uintptr(sug.left), uintptr(sug.top), uintptr(rc.right-rc.left), uintptr(rc.bottom-rc.top), swpNoZOrd)
			}
			app.invalidate()
		}
		return 0

	case wmAppAppend:
		app.pendingMu.Lock()
		text := app.pendingLog
		app.pendingLog = ""
		app.pendingMu.Unlock()
		app.appendLog(text)
		return 0

	case wmAppProgress:
		app.pendingMu.Lock()
		msgs := app.pendingProg
		app.pendingProg = nil
		app.pendingMu.Unlock()
		if len(msgs) > 0 {
			last := msgs[len(msgs)-1]
			app.stepIndex = last.step
			app.progress = last.pct
			if last.label != "" {
				app.statusText = last.label
			}
			app.invalidate()
		}
		return 0

	case wmAppDone:
		app.pendingMu.Lock()
		text := app.pendingLog
		app.pendingLog = ""
		msgs := app.pendingProg
		app.pendingProg = nil
		app.pendingMu.Unlock()
		app.appendLog(text)
		if len(msgs) > 0 {
			last := msgs[len(msgs)-1]
			app.stepIndex = last.step
			app.progress = last.pct
			if last.label != "" {
				app.statusText = last.label
			}
		}
		app.finishWork()
		return 0

	case wmAppReady:
		if app.lastResult == resInstallWarming {
			app.stopReadyWatcher()
			app.lastResult = resInstallOK
			app.stepIndex = 4
			app.progress = 100
			app.statusText = "VPN connected and ready"
			app.installed, app.enrolled = detectInstallState()
			app.appendLog("\r\nVPN tunnel, MeshDNS, and peer paths are now ready.\r\n")
			app.invalidate()
		}
		return 0

	case wmClose:
		if app.busy {
			app.busyNoteUntil = time.Now().Add(2000 * time.Millisecond)
			app.syncTimer()
			app.invalidate()
			return 0
		}
		_, _, _ = guiProcDestroyWindow.Call(hwnd)
		return 0

	case wmDestroy:
		app.stopReadyWatcher()
		if app.timerActive {
			_, _, _ = guiProcKillTimer.Call(hwnd, animTimerID)
			app.timerActive = false
		}
		app.destroyGDIResources()
		if app.hIconBig != 0 {
			_, _, _ = guiProcDestroyIcon.Call(app.hIconBig)
			app.hIconBig = 0
		}
		if app.hIconSmall != 0 {
			_, _, _ = guiProcDestroyIcon.Call(app.hIconSmall)
			app.hIconSmall = 0
		}
		guiMu.Lock()
		if guiApp == app {
			guiApp = nil
		}
		guiMu.Unlock()
		_, _, _ = guiProcPostQuitMessage.Call(0)
		return 0
	}

	r, _, _ := guiProcDefWindowProcW.Call(hwnd, msg, wParam, lParam)
	return r
}
