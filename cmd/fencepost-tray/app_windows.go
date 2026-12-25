//go:build windows

package main

import (
	"context"
	"fmt"
	"math"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/radryc/fencepost/pkg/api"
	"github.com/radryc/fencepost/pkg/doctor"
	"github.com/radryc/fencepost/pkg/tray"
	"github.com/radryc/fencepost/pkg/version"
)

const (
	appWindowClass = "FencepostStatusDoctorWindow"
	appLogicalW    = 780
	appLogicalH    = 660

	// Window styles & messages not already declared in run_windows.go.
	appWSCaption     = 0x00C00000
	appWSSysMenu     = 0x00080000
	appWSMinimizeBox = 0x00020000
	appCSHRedraw     = 0x0002
	appCSVRedraw     = 0x0001

	appWMPaint       = 0x000F
	appWMEraseBkgnd  = 0x0014
	appWMSetCursor   = 0x0020
	appWMSetIcon     = 0x0080
	appWMKeyDown     = 0x0100
	appWMTimer       = 0x0113
	appWMMouseMove   = 0x0200
	appWMLButtonDown = 0x0201
	appWMMouseWheel  = 0x020A
	appWMMouseLeave  = 0x02A3
	appWMDPIChanged  = 0x02E0

	wmAppStatusUpdate = wmApp + 10
	wmAppDoctorDone   = wmApp + 11
	wmAppPingDone     = wmApp + 12

	appSWHide    = 0
	appSWShow    = 5
	appSWRestore = 9
	appSWPNoZOrd = 0x0004
	appIconSmall = 0
	appIconBig   = 1
	appIDCArrow  = 32512
	appIDCHand   = 32649
	appHTClient  = 1
	appTMELeave  = 0x00000002
	appSPIWork   = 0x0030
	appSrcCopy   = 0x00CC0020

	appVKReturn = 0x0D
	appVKEscape = 0x1B

	appTransparentMode  = 1
	appClearTypeQuality = 5
	appDefaultCharset   = 1
	appDTLeft           = 0x00000000
	appDTCenter         = 0x00000001
	appDTRight          = 0x00000002
	appDTVCenter        = 0x00000004
	appDTWordBreak      = 0x00000010
	appDTSingleLine     = 0x00000020
	appDTCalcRect       = 0x00000400
	appDTNoPrefix       = 0x00000800
	appDTEndEllipsis    = 0x00008000

	appDWMDarkModeOld  = 19
	appDWMDarkMode     = 20
	appDWMBorderColor  = 34
	appDWMCaptionColor = 35
	appDWMTextColor    = 36

	appAnimTimerID = 7
	appAnimTickMs  = 33
)

var (
	appDwmapi = windows.NewLazySystemDLL("dwmapi.dll")

	appProcShowWindow                 = user32.NewProc("ShowWindow")
	appProcUpdateWindow               = user32.NewProc("UpdateWindow")
	appProcIsIconic                   = user32.NewProc("IsIconic")
	appProcIsWindowVisible            = user32.NewProc("IsWindowVisible")
	appProcSendMessageW               = user32.NewProc("SendMessageW")
	appProcLoadCursorW                = user32.NewProc("LoadCursorW")
	appProcSetCursor                  = user32.NewProc("SetCursor")
	appProcBeginPaint                 = user32.NewProc("BeginPaint")
	appProcEndPaint                   = user32.NewProc("EndPaint")
	appProcInvalidateRect             = user32.NewProc("InvalidateRect")
	appProcSetCapture                 = user32.NewProc("SetCapture")
	appProcReleaseCapture             = user32.NewProc("ReleaseCapture")
	appProcTrackMouseEvent            = user32.NewProc("TrackMouseEvent")
	appProcSetTimer                   = user32.NewProc("SetTimer")
	appProcKillTimer                  = user32.NewProc("KillTimer")
	appProcSetWindowPos               = user32.NewProc("SetWindowPos")
	appProcAdjustWindowRectEx         = user32.NewProc("AdjustWindowRectEx")
	appProcSystemParametersInfoW      = user32.NewProc("SystemParametersInfoW")
	appProcGetDpiForWindow            = user32.NewProc("GetDpiForWindow")
	appProcSetProcessDpiAwarenessCtx  = user32.NewProc("SetProcessDpiAwarenessContext")
	appProcSetProcessDPIAware         = user32.NewProc("SetProcessDPIAware")
	appProcDrawTextW                  = user32.NewProc("DrawTextW")
	appProcBitBlt                     = gdi32.NewProc("BitBlt")
	appProcCreateFontW                = gdi32.NewProc("CreateFontW")
	appProcSetBkMode                  = gdi32.NewProc("SetBkMode")
	appProcSetTextColor               = gdi32.NewProc("SetTextColor")
	appProcCreateRectRgn              = gdi32.NewProc("CreateRectRgn")
	appProcSelectClipRgn              = gdi32.NewProc("SelectClipRgn")
	appProcDwmSetWindowAttribute      = appDwmapi.NewProc("DwmSetWindowAttribute")
)

type appTab int

const (
	tabStatus appTab = iota
	tabDoctor
)

type appHitKind int

const (
	appHitNone appHitKind = iota
	appHitTabStatus
	appHitTabDoctor
	appHitConnToggle
	appHitServiceToggle
	appHitTestAll
	appHitSync
	appHitCopyStatus
	appHitHeroCTA
	appHitMetricIP
	appHitRunDoctor
	appHitCopyDoctor
	appHitPeerPing
)

type appHit struct {
	kind   appHitKind
	peerID string
	rect   uiRect
}

type appPaintStruct struct {
	hdc         uintptr
	fErase      int32
	rcPaint     winRect
	fRestore    int32
	fIncUpdate  int32
	rgbReserved [32]byte
}

type appTrackMouseEvent struct {
	cbSize      uint32
	dwFlags     uint32
	hwndTrack   uintptr
	dwHoverTime uint32
}

type appLayout struct {
	dpi int32
	w   int32
	h   int32

	headerH     int32
	logo        uiRect
	statusPill  uiRect
	connBtn     uiRect
	svcBtn      uiRect

	tabBarY       int32
	tabBarH       int32
	tabStatus     uiRect
	tabDoctor     uiRect
	testAllBtn    uiRect
	syncBtn       uiRect
	copyStatusBtn uiRect
	runDoctorBtn  uiRect
	copyDoctorBtn uiRect

	heroCard uiRect
	heroCTA  uiRect

	metricCards [4]uiRect

	nodesCard     uiRect
	nodesHeaderH  int32
	nodesViewport uiRect

	doctorCard     uiRect
	doctorHeaderH  int32
	doctorViewport uiRect
}

func computeAppLayout(dpi int32) appLayout {
	s := func(v int32) int32 { return scaleDP(v, dpi) }
	w := s(appLogicalW)
	h := s(appLogicalH)
	pad := s(24)
	contentW := w - pad*2

	l := appLayout{
		dpi:     dpi,
		w:       w,
		h:       h,
		headerH: s(88),
		logo:    uiRect{x: pad, y: s(22), w: s(44), h: s(44)},
	}

	l.svcBtn = uiRect{x: w - pad - s(104), y: s(27), w: s(104), h: s(34)}
	l.connBtn = uiRect{x: l.svcBtn.x - s(8) - s(96), y: s(27), w: s(96), h: s(34)}
	l.statusPill = uiRect{x: l.connBtn.x - s(10) - s(110), y: s(30), w: s(110), h: s(28)}

	// Tab bar + actions.
	l.tabBarY = s(100)
	l.tabBarH = s(38)
	l.tabStatus = uiRect{x: pad, y: l.tabBarY, w: s(174), h: l.tabBarH}
	l.tabDoctor = uiRect{x: l.tabStatus.right() + s(8), y: l.tabBarY, w: s(160), h: l.tabBarH}

	l.copyStatusBtn = uiRect{x: w - pad - s(70), y: l.tabBarY + s(2), w: s(70), h: s(34)}
	l.syncBtn = uiRect{x: l.copyStatusBtn.x - s(8) - s(66), y: l.tabBarY + s(2), w: s(66), h: s(34)}
	l.testAllBtn = uiRect{x: l.syncBtn.x - s(8) - s(132), y: l.tabBarY + s(2), w: s(132), h: s(34)}

	l.copyDoctorBtn = uiRect{x: w - pad - s(112), y: l.tabBarY + s(2), w: s(112), h: s(34)}
	l.runDoctorBtn = uiRect{x: l.copyDoctorBtn.x - s(8) - s(124), y: l.tabBarY + s(2), w: s(124), h: s(34)}

	// Hero card (shared footprint across both tabs).
	l.heroCard = uiRect{x: pad, y: s(152), w: contentW, h: s(72)}
	l.heroCTA = uiRect{x: l.heroCard.right() - s(18) - s(120), y: l.heroCard.y + s(19), w: s(120), h: s(34)}

	// 4 Metric cards (Status tab).
	metricGap := s(12)
	metricW := (contentW - metricGap*3) / 4
	for i := 0; i < 4; i++ {
		l.metricCards[i] = uiRect{
			x: pad + int32(i)*(metricW+metricGap),
			y: s(238),
			w: metricW,
			h: s(72),
		}
	}

	// Nodes scrollable card (Status tab).
	l.nodesCard = uiRect{x: pad, y: s(324), w: contentW, h: s(320)}
	l.nodesHeaderH = s(40)
	l.nodesViewport = uiRect{
		x: l.nodesCard.x + s(10),
		y: l.nodesCard.y + l.nodesHeaderH + s(4),
		w: l.nodesCard.w - s(20),
		h: l.nodesCard.h - l.nodesHeaderH - s(12),
	}

	// Doctor scrollable card (Doctor tab).
	l.doctorCard = uiRect{x: pad, y: s(238), w: contentW, h: s(406)}
	l.doctorHeaderH = s(38)
	l.doctorViewport = uiRect{
		x: l.doctorCard.x + s(12),
		y: l.doctorCard.y + l.doctorHeaderH + s(4),
		w: l.doctorCard.w - s(24),
		h: l.doctorCard.h - l.doctorHeaderH - s(12),
	}

	return l
}

type peerPingState struct {
	Pinging   bool
	Reachable bool
	Initiated bool
	HasResult bool
	Path      string
	Endpoint  string
	RTTMs     int
	Detail    string
	Error     string
	TestedAt  time.Time
}

type connectivitySummary struct {
	color     uiColor
	softColor uiColor
	headline  string
	detail    string
	ctaLabel  string
	ctaAction appHitKind
	reachable int
	total     int
}

func computeConnectivitySummary(st *api.DaemonStatus, pings map[string]peerPingState) connectivitySummary {
	if st == nil {
		return connectivitySummary{
			color:     colRed,
			softColor: colRedSoft,
			headline:  "Daemon offline — cannot connect to other nodes",
			detail:    "FencepostService is stopped or unreachable. Click Start Service or run Doctor.",
			ctaLabel:  "Start Service",
			ctaAction: appHitServiceToggle,
		}
	}
	if !st.Enrolled {
		return connectivitySummary{
			color:     colAmber,
			softColor: colAmberSoft,
			headline:  "Not enrolled yet",
			detail:    "Enroll this device with an invite link to join your mesh network.",
			ctaLabel:  "Run Doctor",
			ctaAction: appHitRunDoctor,
		}
	}
	if st.Revoked || st.KeyRejected {
		detail := "This device's key was rejected or revoked by the control plane."
		if st.LastError != "" {
			detail = st.LastError
		}
		return connectivitySummary{
			color:     colRed,
			softColor: colRedSoft,
			headline:  "Access revoked — cannot connect to other nodes",
			detail:    detail,
			ctaLabel:  "Run Doctor",
			ctaAction: appHitRunDoctor,
		}
	}
	if !st.Connected {
		detail := "Tunnel is stopped. Click Connect to rejoin the mesh network."
		if st.LastError != "" {
			detail = st.LastError
		}
		return connectivitySummary{
			color:     colAmber,
			softColor: colAmberSoft,
			headline:  "Disconnected — cannot reach other nodes",
			detail:    detail,
			ctaLabel:  "Run Doctor",
			ctaAction: appHitRunDoctor,
		}
	}

	total := len(st.PeerList)
	if total == 0 {
		return connectivitySummary{
			color:     colCyan,
			softColor: colCyanSoft,
			headline:  "Connected — no other nodes in network yet",
			detail:    "This device is online, waiting for other peers to join the same tenant.",
			ctaLabel:  "Copy IP",
			ctaAction: appHitMetricIP,
		}
	}

	reachable, direct, relay, punching := 0, 0, 0, 0
	for _, p := range st.PeerList {
		eff := effectivePeerState(p, pings)
		if eff.Reachable {
			reachable++
			if strings.EqualFold(eff.Path, "relay") {
				relay++
			} else {
				direct++
			}
		} else if eff.Initiated || strings.EqualFold(eff.Path, "punching") {
			punching++
		}
	}

	switch {
	case reachable == total:
		return connectivitySummary{
			color:     colGreen,
			softColor: colGreenSoft,
			headline:  fmt.Sprintf("All %d nodes reachable", total),
			detail:    fmt.Sprintf("Connected to every peer (%d direct, %d relay).", direct, relay),
			ctaLabel:  "Copy IP",
			ctaAction: appHitMetricIP,
			reachable: reachable,
			total:     total,
		}
	case reachable > 0:
		return connectivitySummary{
			color:     colAmber,
			softColor: colAmberSoft,
			headline:  fmt.Sprintf("Connected to %d of %d nodes", reachable, total),
			detail:    fmt.Sprintf("%d direct, %d relay, %d unreachable. Try Ping or Run Doctor.", direct, relay, total-reachable),
			ctaLabel:  "Run Doctor",
			ctaAction: appHitRunDoctor,
			reachable: reachable,
			total:     total,
		}
	case punching > 0:
		return connectivitySummary{
			color:     colAmber,
			softColor: colAmberSoft,
			headline:  fmt.Sprintf("Establishing connection to %d nodes", total),
			detail:    fmt.Sprintf("%d NAT hole-punch in progress. Wait a moment and test again.", punching),
			ctaLabel:  "Run Doctor",
			ctaAction: appHitRunDoctor,
			reachable: 0,
			total:     total,
		}
	default:
		return connectivitySummary{
			color:     colRed,
			softColor: colRedSoft,
			headline:  fmt.Sprintf("Cannot reach any of %d nodes", total),
			detail:    "No active peer paths found. Check peer status, UDP 41820, or Run Doctor.",
			ctaLabel:  "Run Doctor",
			ctaAction: appHitRunDoctor,
			reachable: 0,
			total:     total,
		}
	}
}

func effectivePeerState(p api.DaemonPeer, pings map[string]peerPingState) peerPingState {
	path := strings.ToLower(strings.TrimSpace(p.Path))
	if path == "" {
		path = "none"
	}
	st := peerPingState{
		Reachable: doctor.IsLivePath(path),
		Path:      path,
		Endpoint:  p.PathEndpoint,
		RTTMs:     p.RTTMs,
	}
	if ps, ok := pings[p.ID]; ok {
		st.Pinging = ps.Pinging
		if ps.HasResult {
			st.HasResult = true
			st.Reachable = ps.Reachable
			st.Initiated = ps.Initiated
			st.Detail = ps.Detail
			st.Error = ps.Error
			st.TestedAt = ps.TestedAt
			if ps.Path != "" {
				st.Path = ps.Path
			}
			if ps.Endpoint != "" {
				st.Endpoint = ps.Endpoint
			}
			if ps.RTTMs > 0 {
				st.RTTMs = ps.RTTMs
			}
		}
	}
	return st
}

func clampScroll(offset, contentH, viewportH int32) int32 {
	maxScroll := contentH - viewportH
	if maxScroll < 0 {
		maxScroll = 0
	}
	if offset < 0 {
		return 0
	}
	if offset > maxScroll {
		return maxScroll
	}
	return offset
}

type trayAppWindow struct {
	tray   *winTray
	client tray.IPCClient
	ctx    context.Context

	hwnd  windows.Handle
	hinst uintptr
	dpi   int32
	l     appLayout

	backdrop *dibCanvas
	canvas   *dibCanvas

	fontTitle     uintptr
	fontHeading   uintptr
	fontBody      uintptr
	fontBodyBold  uintptr
	fontSmall     uintptr
	fontSmallBold uintptr
	fontMicro     uintptr
	fontMono      uintptr
	hIconBig      windows.Handle
	hIconSmall    windows.Handle

	classRegistered bool
	exiting         bool

	mu             sync.Mutex
	tab            appTab
	snapshot       tray.Snapshot
	doctorReport   *doctor.Report
	doctorRunning  bool
	testingAll     bool
	pings          map[string]peerPingState
	statusScroll   int32
	doctorScroll   int32
	nodesContentH  int32
	doctorContentH int32

	hits         []appHit
	hovered      appHit
	pressed      appHit
	mouseTracked bool
	timerActive  bool
	spinnerAngle float64
	copiedUntil  time.Time
	ipCopyUntil  time.Time
}

var (
	activeAppMu sync.Mutex
	activeApp   *trayAppWindow
)

func enableDPIAwareness() {
	if appProcSetProcessDpiAwarenessCtx.Find() == nil {
		// DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = (HANDLE)-4
		if r, _, _ := appProcSetProcessDpiAwarenessCtx.Call(^uintptr(3)); r != 0 {
			return
		}
	}
	if appProcSetProcessDPIAware.Find() == nil {
		_, _, _ = appProcSetProcessDPIAware.Call()
	}
}

func appWindowDPI(hwnd windows.Handle) int32 {
	if hwnd != 0 && appProcGetDpiForWindow.Find() == nil {
		if d, _, _ := appProcGetDpiForWindow.Call(uintptr(hwnd)); d >= 72 && d <= 480 {
			return int32(d)
		}
	}
	return 96
}

func applyAppDarkTitleBar(hwnd windows.Handle) {
	if hwnd == 0 || appProcDwmSetWindowAttribute.Find() != nil {
		return
	}
	dark := uint32(1)
	if r, _, _ := appProcDwmSetWindowAttribute.Call(uintptr(hwnd), appDWMDarkMode, uintptr(unsafe.Pointer(&dark)), 4); r != 0 {
		_, _, _ = appProcDwmSetWindowAttribute.Call(uintptr(hwnd), appDWMDarkModeOld, uintptr(unsafe.Pointer(&dark)), 4)
	}
	caption := colBg.colorRef()
	text := uiColor{0xE6, 0xED, 0xF3}.colorRef()
	border := colBorder.colorRef()
	_, _, _ = appProcDwmSetWindowAttribute.Call(uintptr(hwnd), appDWMCaptionColor, uintptr(unsafe.Pointer(&caption)), 4)
	_, _, _ = appProcDwmSetWindowAttribute.Call(uintptr(hwnd), appDWMTextColor, uintptr(unsafe.Pointer(&text)), 4)
	_, _, _ = appProcDwmSetWindowAttribute.Call(uintptr(hwnd), appDWMBorderColor, uintptr(unsafe.Pointer(&border)), 4)
}

func makeAppFont(px int32, weight int32, family string) uintptr {
	face, _ := windows.UTF16PtrFromString(family)
	h, _, _ := appProcCreateFontW.Call(
		uintptr(int32(-px)),
		0, 0, 0,
		uintptr(weight),
		0, 0, 0,
		appDefaultCharset,
		0, 0,
		appClearTypeQuality,
		0,
		uintptr(unsafe.Pointer(face)),
	)
	runtime.KeepAlive(face)
	return h
}

func newTrayAppWindow(t *winTray) *trayAppWindow {
	return &trayAppWindow{
		tray:   t,
		client: t.client,
		ctx:    t.ctx,
		pings:  make(map[string]peerPingState),
	}
}

func (a *trayAppWindow) ensureCreated() error {
	if a.hwnd != 0 {
		return nil
	}
	hinst, _, _ := procGetModuleHandleW.Call(0)
	a.hinst = hinst
	className, err := windows.UTF16PtrFromString(appWindowClass)
	if err != nil {
		return err
	}
	if !a.classRegistered {
		cursor, _, _ := appProcLoadCursorW.Call(0, appIDCArrow)
		wc := wndClassEx{
			CbSize:        uint32(unsafe.Sizeof(wndClassEx{})),
			Style:         appCSHRedraw | appCSVRedraw,
			LpfnWndProc:   syscall.NewCallback(trayAppWndProc),
			HInstance:     windows.Handle(hinst),
			HCursor:       windows.Handle(cursor),
			LpszClassName: className,
		}
		if r, _, callErr := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))); r == 0 {
			return fmt.Errorf("RegisterClassExW(app): %w", callErr)
		}
		a.classRegistered = true
	}

	style := uint32(wsOverlapped | appWSCaption | appWSSysMenu | appWSMinimizeBox)
	title, _ := windows.UTF16PtrFromString("Fencepost")
	hwnd, _, callErr := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(title)),
		uintptr(style),
		uintptr(0x80000000),
		uintptr(0x80000000),
		appLogicalW,
		appLogicalH,
		0, 0,
		hinst,
		0,
	)
	if hwnd == 0 {
		return fmt.Errorf("CreateWindowExW(app): %w", callErr)
	}
	a.hwnd = windows.Handle(hwnd)
	a.dpi = appWindowDPI(a.hwnd)

	activeAppMu.Lock()
	activeApp = a
	activeAppMu.Unlock()

	applyAppDarkTitleBar(a.hwnd)
	a.loadIcons()
	a.createGDIResources()
	a.positionCentered(style)
	return nil
}

func (a *trayAppWindow) show(tab appTab, runDoctor bool) {
	if err := a.ensureCreated(); err != nil {
		if a.tray != nil {
			a.tray.enqueueNotice("Fencepost", "Could not open status window: "+err.Error(), niifError)
		}
		return
	}
	a.mu.Lock()
	a.tab = tab
	if a.tray != nil {
		a.tray.mu.Lock()
		a.snapshot = a.tray.snapshot
		a.tray.mu.Unlock()
	}
	a.mu.Unlock()

	if iconic, _, _ := appProcIsIconic.Call(uintptr(a.hwnd)); iconic != 0 {
		_, _, _ = appProcShowWindow.Call(uintptr(a.hwnd), appSWRestore)
	} else {
		_, _, _ = appProcShowWindow.Call(uintptr(a.hwnd), appSWShow)
	}
	_, _, _ = appProcUpdateWindow.Call(uintptr(a.hwnd))
	_, _, _ = procSetForegroundWindow.Call(uintptr(a.hwnd))

	if a.tray != nil {
		select {
		case a.tray.refreshCh <- struct{}{}:
		default:
		}
	}
	if runDoctor {
		a.startDoctorRun()
	}
	a.syncTimer()
	a.invalidate()
}

func (a *trayAppWindow) isVisible() bool {
	if a == nil || a.hwnd == 0 {
		return false
	}
	r, _, _ := appProcIsWindowVisible.Call(uintptr(a.hwnd))
	return r != 0
}

func (a *trayAppWindow) hide() {
	if a == nil || a.hwnd == 0 {
		return
	}
	if a.timerActive {
		_, _, _ = appProcKillTimer.Call(uintptr(a.hwnd), appAnimTimerID)
		a.timerActive = false
	}
	_, _, _ = appProcShowWindow.Call(uintptr(a.hwnd), appSWHide)
}

func (a *trayAppWindow) destroyForExit() {
	if a == nil || a.hwnd == 0 {
		return
	}
	a.exiting = true
	_, _, _ = procDestroyWindow.Call(uintptr(a.hwnd))
}

func (a *trayAppWindow) loadIcons() {
	img, err := decodeEmbeddedIcon()
	if err != nil || img == nil {
		return
	}
	if h, err := createAppWindowIcon(img, 48); err == nil {
		a.hIconBig = h
		_, _, _ = appProcSendMessageW.Call(uintptr(a.hwnd), appWMSetIcon, appIconBig, uintptr(h))
	}
	if h, err := createAppWindowIcon(img, 16); err == nil {
		a.hIconSmall = h
		_, _, _ = appProcSendMessageW.Call(uintptr(a.hwnd), appWMSetIcon, appIconSmall, uintptr(h))
	}
}

func (a *trayAppWindow) destroyIcons() {
	if a.hIconBig != 0 {
		_, _, _ = procDestroyIcon.Call(uintptr(a.hIconBig))
		a.hIconBig = 0
	}
	if a.hIconSmall != 0 {
		_, _, _ = procDestroyIcon.Call(uintptr(a.hIconSmall))
		a.hIconSmall = 0
	}
}

func (a *trayAppWindow) destroyGDIResources() {
	for _, fp := range []*uintptr{
		&a.fontTitle, &a.fontHeading, &a.fontBody, &a.fontBodyBold,
		&a.fontSmall, &a.fontSmallBold, &a.fontMicro, &a.fontMono,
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

func (a *trayAppWindow) createGDIResources() {
	a.destroyGDIResources()
	s := func(v int32) int32 { return scaleDP(v, a.dpi) }
	a.l = computeAppLayout(a.dpi)

	a.fontTitle = makeAppFont(s(20), 700, "Segoe UI")
	a.fontHeading = makeAppFont(s(15), 700, "Segoe UI")
	a.fontBody = makeAppFont(s(13), 400, "Segoe UI")
	a.fontBodyBold = makeAppFont(s(13), 600, "Segoe UI")
	a.fontSmall = makeAppFont(s(11), 400, "Segoe UI")
	a.fontSmallBold = makeAppFont(s(11), 600, "Segoe UI")
	a.fontMicro = makeAppFont(s(10), 700, "Segoe UI")
	a.fontMono = makeAppFont(s(11), 400, "Consolas")

	w, h := int(a.l.w), int(a.l.h)
	if bg, err := newDIBCanvas(w, h); err == nil {
		a.renderBackdrop(bg, a.l)
		a.backdrop = bg
	}
	if cv, err := newDIBCanvas(w, h); err == nil {
		a.canvas = cv
	}
}

func (a *trayAppWindow) renderBackdrop(c *dibCanvas, l appLayout) {
	c.clear(colBg)
	dpiF := float64(l.dpi) / 96.0
	c.fillRadialGlow(120*dpiF, 12*dpiF, 360*dpiF, 175*dpiF, colIndigoGlow, 0.18)
	c.fillRadialGlow(float64(l.w)-90*dpiF, 16*dpiF, 300*dpiF, 155*dpiF, colCyan, 0.13)
	c.drawHLine(0, l.w, l.headerH, colDivider)
	if img, err := decodeEmbeddedIcon(); err == nil && img != nil {
		c.drawRoundedImage(l.logo, 10*dpiF, img, colCyan, 0.35)
	} else {
		c.fillRoundedRectGradient(l.logo, 10*dpiF, colIndigo, colCyanDark)
	}
}

func (a *trayAppWindow) positionCentered(style uint32) {
	rc := winRect{right: a.l.w, bottom: a.l.h}
	_, _, _ = appProcAdjustWindowRectEx.Call(uintptr(unsafe.Pointer(&rc)), uintptr(style), 0, 0)
	winW := rc.right - rc.left
	winH := rc.bottom - rc.top
	var work winRect
	x, y := int32(120), int32(80)
	if ok, _, _ := appProcSystemParametersInfoW.Call(appSPIWork, 0, uintptr(unsafe.Pointer(&work)), 0); ok != 0 {
		x = work.left + (work.right-work.left-winW)/2
		y = work.top + (work.bottom-work.top-winH)/2
		if x < work.left {
			x = work.left
		}
		if y < work.top {
			y = work.top
		}
	}
	_, _, _ = appProcSetWindowPos.Call(uintptr(a.hwnd), 0, uintptr(x), uintptr(y), uintptr(winW), uintptr(winH), appSWPNoZOrd)
}

func (a *trayAppWindow) invalidate() {
	if a != nil && a.hwnd != 0 {
		_, _, _ = appProcInvalidateRect.Call(uintptr(a.hwnd), 0, 0)
	}
}

func (a *trayAppWindow) anyPingingLocked() bool {
	if a.testingAll {
		return true
	}
	for _, ps := range a.pings {
		if ps.Pinging {
			return true
		}
	}
	return false
}

func (a *trayAppWindow) syncTimer() {
	if a == nil || a.hwnd == 0 {
		return
	}
	now := time.Now()
	svcBusy := false
	if a.tray != nil {
		svcBusy, _ = a.tray.serviceStatus()
	}
	a.mu.Lock()
	need := a.doctorRunning || a.anyPingingLocked() || svcBusy || now.Before(a.copiedUntil) || now.Before(a.ipCopyUntil)
	a.mu.Unlock()
	if !a.isVisible() {
		need = false
	}
	if need && !a.timerActive {
		_, _, _ = appProcSetTimer.Call(uintptr(a.hwnd), appAnimTimerID, appAnimTickMs, 0)
		a.timerActive = true
	} else if !need && a.timerActive {
		_, _, _ = appProcKillTimer.Call(uintptr(a.hwnd), appAnimTimerID)
		a.timerActive = false
	}
}

func (a *trayAppWindow) startDoctorRun() {
	a.mu.Lock()
	if a.doctorRunning {
		a.mu.Unlock()
		return
	}
	a.doctorRunning = true
	a.tab = tabDoctor
	a.doctorScroll = 0
	sock := a.client.Socket
	ctx := a.ctx
	a.mu.Unlock()

	a.syncTimer()
	a.invalidate()

	go func() {
		runCtx, cancel := context.WithTimeout(ctx, 35*time.Second)
		defer cancel()
		report := doctor.Run(runCtx, doctor.Options{
			IPCSocket:   sock,
			ProbePeers:  true,
			PingTimeout: 5 * time.Second,
		})
		a.mu.Lock()
		a.doctorReport = report
		a.doctorRunning = false
		if report != nil && report.DaemonStatus != nil {
			a.snapshot = tray.SummarizeStatus(report.DaemonStatus, nil)
		}
		if report != nil {
			now := time.Now()
			for _, pr := range report.PeerProbes {
				a.pings[pr.PeerID] = peerPingState{
					HasResult: true,
					Reachable: pr.Reachable,
					Initiated: pr.Initiated,
					Path:      pr.Path,
					Endpoint:  pr.Endpoint,
					RTTMs:     pr.RTTMs,
					Detail:    pr.Detail,
					Error:     pr.Error,
					TestedAt:  now,
				}
			}
		}
		a.mu.Unlock()
		if a.hwnd != 0 {
			_, _, _ = procPostMessageW.Call(uintptr(a.hwnd), wmAppDoctorDone, 0, 0)
		}
	}()
}

func (a *trayAppWindow) startPingPeer(peerID string) {
	if peerID == "" {
		return
	}
	a.mu.Lock()
	cur := a.pings[peerID]
	if cur.Pinging {
		a.mu.Unlock()
		return
	}
	cur.Pinging = true
	a.pings[peerID] = cur
	client := a.client
	ctx := a.ctx
	a.mu.Unlock()

	a.syncTimer()
	a.invalidate()

	go func() {
		reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		resp, err := client.Ping(reqCtx, peerID)
		res := peerPingState{
			HasResult: true,
			TestedAt:  time.Now(),
		}
		if err != nil {
			res.Error = err.Error()
			res.Detail = err.Error()
		} else if resp != nil {
			msg := strings.TrimSpace(resp.Message)
			if strings.HasPrefix(strings.ToLower(msg), "punch initiated") {
				res.Initiated = true
				res.Path = "punching"
				res.Detail = msg
			} else {
				res.Reachable = true
				res.Detail = msg
				if resp.Status != nil {
					for _, sp := range resp.Status.PeerList {
						if sp.ID == peerID {
							res.Path = sp.Path
							res.Endpoint = sp.PathEndpoint
							res.RTTMs = sp.RTTMs
							break
						}
					}
				}
			}
		}
		a.mu.Lock()
		a.pings[peerID] = res
		if resp != nil && resp.Status != nil {
			a.snapshot = tray.SummarizeStatus(resp.Status, nil)
		}
		a.mu.Unlock()
		if a.hwnd != 0 {
			_, _, _ = procPostMessageW.Call(uintptr(a.hwnd), wmAppPingDone, 0, 0)
		}
	}()
}

func (a *trayAppWindow) startTestAllNodes() {
	a.mu.Lock()
	if a.testingAll || a.snapshot.Status == nil || !a.snapshot.Status.Connected || len(a.snapshot.Status.PeerList) == 0 {
		a.mu.Unlock()
		return
	}
	a.testingAll = true
	peers := make([]string, 0, len(a.snapshot.Status.PeerList))
	for _, p := range a.snapshot.Status.PeerList {
		peers = append(peers, p.ID)
		cur := a.pings[p.ID]
		cur.Pinging = true
		a.pings[p.ID] = cur
	}
	client := a.client
	ctx := a.ctx
	a.mu.Unlock()

	a.syncTimer()
	a.invalidate()

	go func() {
		sem := make(chan struct{}, 4)
		var wg sync.WaitGroup
		for _, peerID := range peers {
			peerID := peerID
			wg.Add(1)
			go func() {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
					defer func() { <-sem }()
				case <-ctx.Done():
					return
				}
				reqCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
				resp, err := client.Ping(reqCtx, peerID)
				cancel()
				res := peerPingState{
					HasResult: true,
					TestedAt:  time.Now(),
				}
				if err != nil {
					res.Error = err.Error()
					res.Detail = err.Error()
				} else if resp != nil {
					msg := strings.TrimSpace(resp.Message)
					if strings.HasPrefix(strings.ToLower(msg), "punch initiated") {
						res.Initiated = true
						res.Path = "punching"
						res.Detail = msg
					} else {
						res.Reachable = true
						res.Detail = msg
						if resp.Status != nil {
							for _, sp := range resp.Status.PeerList {
								if sp.ID == peerID {
									res.Path = sp.Path
									res.Endpoint = sp.PathEndpoint
									res.RTTMs = sp.RTTMs
									break
								}
							}
						}
					}
				}
				a.mu.Lock()
				a.pings[peerID] = res
				if resp != nil && resp.Status != nil {
					a.snapshot = tray.SummarizeStatus(resp.Status, nil)
				}
				a.mu.Unlock()
				if a.hwnd != 0 {
					_, _, _ = procPostMessageW.Call(uintptr(a.hwnd), wmAppPingDone, 0, 0)
				}
			}()
		}
		wg.Wait()
		a.mu.Lock()
		a.testingAll = false
		a.mu.Unlock()
		if a.hwnd != 0 {
			_, _, _ = procPostMessageW.Call(uintptr(a.hwnd), wmAppPingDone, 0, 0)
		}
	}()
}

func (a *trayAppWindow) formatStatusText() string {
	a.mu.Lock()
	st := a.snapshot.Status
	pings := make(map[string]peerPingState, len(a.pings))
	for k, v := range a.pings {
		pings[k] = v
	}
	a.mu.Unlock()

	var b strings.Builder
	summary := computeConnectivitySummary(st, pings)
	fmt.Fprintf(&b, "Fencepost Status\n")
	fmt.Fprintf(&b, "Connectivity: %s\n", summary.headline)
	if summary.detail != "" {
		fmt.Fprintf(&b, "Detail: %s\n", summary.detail)
	}
	if st == nil {
		return b.String()
	}
	fmt.Fprintf(&b, "Daemon: fencepostd %s\n", st.Version)
	if st.Enrolled {
		fmt.Fprintf(&b, "Control: %s\n", st.ControlURL)
		fmt.Fprintf(&b, "Tenant: %s (network %s)\n", st.TenantID, st.NetworkID)
		fmt.Fprintf(&b, "Node: %s (%s)\n", st.Hostname, st.NodeID)
		fmt.Fprintf(&b, "IPv4: %s\n", st.IPv4)
		fmt.Fprintf(&b, "Data plane: active=%v tun=%s peers=%d\n", st.DataPlaneActive, st.TUNInterface, st.DataPlanePeers)
		fmt.Fprintf(&b, "MeshDNS: %s (running=%v addr=%s)\n", st.MeshDNSIP, st.DNSRunning, st.DNSListenAddr)
		if st.NATMapping != "" {
			fmt.Fprintf(&b, "NAT: %s (reflexive=%s)\n", st.NATMapping, st.ReflexiveEndpoint)
		}
		if len(st.PeerList) > 0 {
			b.WriteString("\nPeers:\n")
			for _, p := range st.PeerList {
				eff := effectivePeerState(p, pings)
				state := "UNREACHABLE"
				if eff.Reachable {
					state = "REACHABLE"
				} else if eff.Initiated {
					state = "PUNCHING"
				}
				line := fmt.Sprintf("  - %-20s %-15s %-11s path=%s", p.Hostname, p.IPv4, state, eff.Path)
				if eff.RTTMs > 0 {
					line += fmt.Sprintf(" rtt=%dms", eff.RTTMs)
				}
				if eff.Endpoint != "" {
					line += " via " + eff.Endpoint
				}
				b.WriteString(line + "\n")
			}
		}
	}
	return b.String()
}

func (a *trayAppWindow) drawText(hdc uintptr, text string, r uiRect, font uintptr, col uiColor, flags uint32) {
	if text == "" || r.w <= 0 || r.h <= 0 {
		return
	}
	p, err := windows.UTF16PtrFromString(text)
	if err != nil {
		return
	}
	if font != 0 {
		_, _, _ = procSelectObject.Call(hdc, font)
	}
	_, _, _ = appProcSetBkMode.Call(hdc, appTransparentMode)
	_, _, _ = appProcSetTextColor.Call(hdc, uintptr(col.colorRef()))
	wr := r.winRect()
	_, _, _ = appProcDrawTextW.Call(hdc, uintptr(unsafe.Pointer(p)), ^uintptr(0), uintptr(unsafe.Pointer(&wr)), uintptr(flags|appDTNoPrefix))
	runtime.KeepAlive(p)
}

func (a *trayAppWindow) measureWrappedHeight(hdc uintptr, text string, width int32, font uintptr) int32 {
	if text == "" || width <= 0 {
		return 0
	}
	p, err := windows.UTF16PtrFromString(text)
	if err != nil {
		return 0
	}
	if font != 0 {
		_, _, _ = procSelectObject.Call(hdc, font)
	}
	wr := winRect{left: 0, top: 0, right: width, bottom: 0}
	_, _, _ = appProcDrawTextW.Call(
		hdc,
		uintptr(unsafe.Pointer(p)),
		^uintptr(0),
		uintptr(unsafe.Pointer(&wr)),
		uintptr(appDTLeft|appDTWordBreak|appDTCalcRect|appDTNoPrefix),
	)
	runtime.KeepAlive(p)
	if wr.bottom < 0 {
		return 0
	}
	return wr.bottom
}

func (a *trayAppWindow) paintFrame(c *dibCanvas) {
	if c == nil || a.backdrop == nil {
		return
	}
	c.clearClip()
	c.copyFrom(a.backdrop.pixels)

	l := a.l
	dpiF := float64(l.dpi) / 96.0
	s := func(v int32) int32 { return scaleDP(v, l.dpi) }
	now := time.Now()

	a.mu.Lock()
	tab := a.tab
	snap := a.snapshot
	report := a.doctorReport
	doctorRunning := a.doctorRunning
	testingAll := a.testingAll
	statusScroll := a.statusScroll
	doctorScroll := a.doctorScroll
	hovered := a.hovered
	copiedActive := now.Before(a.copiedUntil)
	ipCopiedActive := now.Before(a.ipCopyUntil)
	pings := make(map[string]peerPingState, len(a.pings))
	for k, v := range a.pings {
		pings[k] = v
	}
	a.mu.Unlock()

	var hits []appHit
	addHit := func(kind appHitKind, peerID string, r uiRect) {
		hits = append(hits, appHit{kind: kind, peerID: peerID, rect: r})
	}

	st := snap.Status
	summary := computeConnectivitySummary(st, pings)

	// 1. Header.
	verText := "v" + strings.TrimPrefix(version.Version, "v")
	if verText == "v" {
		verText = "dev"
	}
	verPill := uiRect{x: l.logo.right() + s(112), y: s(25), w: s(68), h: s(19)}
	c.fillRoundedRect(verPill, 9*dpiF, colIndigo, 0.25)
	c.strokeRoundedRect(verPill, 9*dpiF, 1.0*dpiF, colIndigoGlow, 0.48)

	pillCol := colTextMuted
	pillText := "Offline"
	switch snap.State {
	case tray.StateConnected:
		pillCol = colGreen
		pillText = "Connected"
	case tray.StateConnecting:
		pillCol = colAmber
		pillText = "Connecting"
	case tray.StateDisconnected:
		pillCol = colAmber
		pillText = "Disconnected"
	case tray.StateNotEnrolled:
		pillCol = colAmber
		pillText = "Not enrolled"
	case tray.StateError:
		pillCol = colRed
		pillText = "Attention"
	}
	c.fillRoundedRect(l.statusPill, 14*dpiF, pillCol, 0.14)
	c.strokeRoundedRect(l.statusPill, 14*dpiF, 1.0*dpiF, pillCol, 0.40)
	c.fillCircle(float64(l.statusPill.x+s(18)), float64(l.statusPill.y+l.statusPill.h/2), 3.8*dpiF, pillCol, 1.0)

	enrolled := st != nil && st.Enrolled
	connected := st != nil && st.Connected
	if enrolled {
		btnBg, btnBorder := colElevated, colBorderCtrl
		btnLabel := "Connect"
		btnTextCol := colCyanSoft
		if connected {
			btnBg, btnBorder = colRed, colRed
			btnLabel = "Disconnect"
			btnTextCol = colRedSoft
			alpha := 0.12
			if hovered.kind == appHitConnToggle {
				alpha = 0.22
			}
			c.fillRoundedRect(l.connBtn, 8*dpiF, btnBg, alpha)
			c.strokeRoundedRect(l.connBtn, 8*dpiF, 1.0*dpiF, btnBorder, 0.42)
		} else {
			if hovered.kind == appHitConnToggle {
				btnBg = colHover
				btnBorder = colCyan
			}
			c.fillRoundedRect(l.connBtn, 8*dpiF, btnBg, 1.0)
			c.strokeRoundedRect(l.connBtn, 8*dpiF, 1.0*dpiF, btnBorder, 1.0)
		}
		addHit(appHitConnToggle, "", l.connBtn)
		a.drawText(c.hdc, btnLabel, l.connBtn, a.fontSmallBold, btnTextCol, appDTCenter|appDTVCenter|appDTSingleLine)
	} else {
		c.fillRoundedRect(l.connBtn, 8*dpiF, colElevated, 0.55)
		c.strokeRoundedRect(l.connBtn, 8*dpiF, 1.0*dpiF, colBorder, 0.65)
		a.drawText(c.hdc, "Connect", l.connBtn, a.fontSmallBold, colTextMuted, appDTCenter|appDTVCenter|appDTSingleLine)
	}

	svcBusy, svcAct := false, ""
	if a.tray != nil {
		svcBusy, svcAct = a.tray.serviceStatus()
	}
	if svcBusy {
		label := "Working…"
		switch svcAct {
		case "start":
			label = "Starting…"
		case "stop":
			label = "Stopping…"
		case "restart":
			label = "Restarting…"
		}
		c.fillRoundedRectGradient(l.svcBtn, 8*dpiF, uiColor{0x2A, 0x2A, 0x7A}, uiColor{0x09, 0x5F, 0x78})
		c.strokeRoundedRect(l.svcBtn, 8*dpiF, 1.0*dpiF, colCyan, 0.45)
		c.strokeArc(float64(l.svcBtn.x+s(16)), float64(l.svcBtn.y+l.svcBtn.h/2), 5.5*dpiF, 1.7*dpiF, a.spinnerAngle, 250, colCyan)
		a.drawText(c.hdc, label, uiRect{x: l.svcBtn.x + s(27), y: l.svcBtn.y, w: l.svcBtn.w - s(32), h: l.svcBtn.h}, a.fontSmallBold, colCyanSoft, appDTLeft|appDTVCenter|appDTSingleLine)
	} else if st == nil {
		left, right := colIndigo, colCyanDark
		if hovered.kind == appHitServiceToggle {
			left, right = colIndigoGlow, colCyan
		}
		c.fillRoundedRectGradient(l.svcBtn, 8*dpiF, left, right)
		a.drawText(c.hdc, "Start Service", l.svcBtn, a.fontSmallBold, colWhite, appDTCenter|appDTVCenter|appDTSingleLine)
		addHit(appHitServiceToggle, "", l.svcBtn)
	} else {
		alpha := 0.12
		if hovered.kind == appHitServiceToggle {
			alpha = 0.22
		}
		c.fillRoundedRect(l.svcBtn, 8*dpiF, colRed, alpha)
		c.strokeRoundedRect(l.svcBtn, 8*dpiF, 1.0*dpiF, colRed, 0.42)
		a.drawText(c.hdc, "Stop Service", l.svcBtn, a.fontSmallBold, colRedSoft, appDTCenter|appDTVCenter|appDTSingleLine)
		addHit(appHitServiceToggle, "", l.svcBtn)
	}

	subTitle := "Daemon offline — start FencepostService"
	if st != nil {
		if !st.Enrolled {
			subTitle = fmt.Sprintf("fencepostd %s · not enrolled", st.Version)
		} else {
			parts := []string{}
			if st.Hostname != "" {
				parts = append(parts, st.Hostname)
			}
			if st.TenantID != "" {
				parts = append(parts, st.TenantID)
			}
			if st.IPv4 != "" {
				parts = append(parts, st.IPv4)
			}
			subTitle = strings.Join(parts, " · ")
		}
	}
	a.drawText(c.hdc, "Fencepost", uiRect{x: l.logo.right() + s(14), y: s(20), w: s(98), h: s(28)}, a.fontTitle, colText, appDTLeft|appDTVCenter|appDTSingleLine)
	a.drawText(c.hdc, verText, verPill, a.fontMicro, colCyanSoft, appDTCenter|appDTVCenter|appDTSingleLine)
	a.drawText(c.hdc, subTitle, uiRect{x: l.logo.right() + s(14), y: s(48), w: l.statusPill.x - l.logo.right() - s(24), h: s(18)}, a.fontSmall, colTextSec, appDTLeft|appDTVCenter|appDTSingleLine|appDTEndEllipsis)
	a.drawText(c.hdc, pillText, uiRect{x: l.statusPill.x + s(29), y: l.statusPill.y, w: l.statusPill.w - s(37), h: l.statusPill.h}, a.fontSmallBold, pillCol, appDTLeft|appDTVCenter|appDTSingleLine)

	// 2. Tabs + right-aligned action buttons.
	drawTab := func(r uiRect, active bool, label, badge string, badgeCol uiColor, kind appHitKind) {
		bg, border, textCol := colCard, colBorder, colTextSec
		if active {
			bg, border, textCol = colElevated, colCyan, colText
		} else if hovered.kind == kind {
			bg, border = colHover, colBorderCtrl
		}
		c.fillRoundedRect(r, 9*dpiF, bg, 1.0)
		alpha := 1.0
		if active {
			alpha = 0.72
		}
		c.strokeRoundedRect(r, 9*dpiF, 1.0*dpiF, border, alpha)
		if badge != "" {
			bw := s(44)
			if len(badge) > 5 {
				bw = s(58)
			}
			bRect := uiRect{x: r.right() - s(10) - bw, y: r.y + s(9), w: bw, h: s(20)}
			c.fillRoundedRect(bRect, 10*dpiF, badgeCol, 0.16)
			c.strokeRoundedRect(bRect, 10*dpiF, 1.0*dpiF, badgeCol, 0.42)
			a.drawText(c.hdc, label, uiRect{x: r.x + s(12), y: r.y, w: bRect.x - r.x - s(16), h: r.h}, a.fontSmallBold, textCol, appDTLeft|appDTVCenter|appDTSingleLine)
			a.drawText(c.hdc, badge, bRect, a.fontMicro, badgeCol, appDTCenter|appDTVCenter|appDTSingleLine)
		} else {
			a.drawText(c.hdc, label, r, a.fontSmallBold, textCol, appDTCenter|appDTVCenter|appDTSingleLine)
		}
		addHit(kind, "", r)
	}

	nodesBadge, nodesBadgeCol := "", colTextMuted
	if st != nil && st.Enrolled && len(st.PeerList) > 0 {
		nodesBadge = fmt.Sprintf("%d/%d", summary.reachable, summary.total)
		nodesBadgeCol = summary.color
	}
	drawTab(l.tabStatus, tab == tabStatus, "Status & Nodes", nodesBadge, nodesBadgeCol, appHitTabStatus)

	docBadge, docBadgeCol := "", colTextMuted
	if doctorRunning {
		docBadge = "…"
		docBadgeCol = colCyan
	} else if report != nil {
		if report.Fails > 0 {
			docBadge = fmt.Sprintf("%d fail", report.Fails)
			docBadgeCol = colRed
		} else if report.Warns > 0 {
			docBadge = fmt.Sprintf("%d warn", report.Warns)
			docBadgeCol = colAmber
		} else {
			docBadge = "OK"
			docBadgeCol = colGreen
		}
	}
	drawTab(l.tabDoctor, tab == tabDoctor, "Doctor", docBadge, docBadgeCol, appHitTabDoctor)

	if tab == tabStatus {
		canTest := st != nil && st.Connected && len(st.PeerList) > 0
		if testingAll {
			c.fillRoundedRectGradient(l.testAllBtn, 8*dpiF, uiColor{0x2A, 0x2A, 0x7A}, uiColor{0x09, 0x5F, 0x78})
			c.strokeRoundedRect(l.testAllBtn, 8*dpiF, 1.0*dpiF, colCyan, 0.45)
			c.strokeArc(float64(l.testAllBtn.x+s(20)), float64(l.testAllBtn.y+l.testAllBtn.h/2), 6*dpiF, 1.8*dpiF, a.spinnerAngle, 250, colCyan)
			a.drawText(c.hdc, "Testing…", uiRect{x: l.testAllBtn.x + s(32), y: l.testAllBtn.y, w: l.testAllBtn.w - s(38), h: l.testAllBtn.h}, a.fontSmallBold, colCyanSoft, appDTLeft|appDTVCenter|appDTSingleLine)
		} else if canTest {
			left, right := colIndigo, colCyanDark
			if hovered.kind == appHitTestAll {
				left, right = colIndigoGlow, colCyan
			}
			c.fillRoundedRectGradient(l.testAllBtn, 8*dpiF, left, right)
			a.drawText(c.hdc, "Test All Nodes", l.testAllBtn, a.fontSmallBold, colWhite, appDTCenter|appDTVCenter|appDTSingleLine)
			addHit(appHitTestAll, "", l.testAllBtn)
		} else {
			c.fillRoundedRect(l.testAllBtn, 8*dpiF, colElevated, 0.55)
			c.strokeRoundedRect(l.testAllBtn, 8*dpiF, 1.0*dpiF, colBorder, 0.65)
			a.drawText(c.hdc, "Test All Nodes", l.testAllBtn, a.fontSmallBold, colTextMuted, appDTCenter|appDTVCenter|appDTSingleLine)
		}

		syncBg, syncBorder, syncCol := colElevated, colBorderCtrl, colText
		if !enrolled {
			syncCol = colTextMuted
		} else if hovered.kind == appHitSync {
			syncBg, syncBorder = colHover, colCyan
		}
		c.fillRoundedRect(l.syncBtn, 8*dpiF, syncBg, 1.0)
		c.strokeRoundedRect(l.syncBtn, 8*dpiF, 1.0*dpiF, syncBorder, 1.0)
		a.drawText(c.hdc, "Sync", l.syncBtn, a.fontSmallBold, syncCol, appDTCenter|appDTVCenter|appDTSingleLine)
		if enrolled {
			addHit(appHitSync, "", l.syncBtn)
		}

		cpLabel, cpCol := "Copy", colText
		if copiedActive {
			cpLabel, cpCol = "Copied ✓", colGreenSoft
			c.fillRoundedRect(l.copyStatusBtn, 8*dpiF, colGreen, 0.16)
			c.strokeRoundedRect(l.copyStatusBtn, 8*dpiF, 1.0*dpiF, colGreen, 0.45)
		} else {
			bg, bd := colElevated, colBorderCtrl
			if hovered.kind == appHitCopyStatus {
				bg, bd = colHover, colCyan
			}
			c.fillRoundedRect(l.copyStatusBtn, 8*dpiF, bg, 1.0)
			c.strokeRoundedRect(l.copyStatusBtn, 8*dpiF, 1.0*dpiF, bd, 1.0)
		}
		a.drawText(c.hdc, cpLabel, l.copyStatusBtn, a.fontSmallBold, cpCol, appDTCenter|appDTVCenter|appDTSingleLine)
		addHit(appHitCopyStatus, "", l.copyStatusBtn)
	} else {
		if doctorRunning {
			c.fillRoundedRectGradient(l.runDoctorBtn, 8*dpiF, uiColor{0x2A, 0x2A, 0x7A}, uiColor{0x09, 0x5F, 0x78})
			c.strokeRoundedRect(l.runDoctorBtn, 8*dpiF, 1.0*dpiF, colCyan, 0.45)
			c.strokeArc(float64(l.runDoctorBtn.x+s(20)), float64(l.runDoctorBtn.y+l.runDoctorBtn.h/2), 6*dpiF, 1.8*dpiF, a.spinnerAngle, 250, colCyan)
			a.drawText(c.hdc, "Running…", uiRect{x: l.runDoctorBtn.x + s(32), y: l.runDoctorBtn.y, w: l.runDoctorBtn.w - s(38), h: l.runDoctorBtn.h}, a.fontSmallBold, colCyanSoft, appDTLeft|appDTVCenter|appDTSingleLine)
		} else {
			left, right := colIndigo, colCyanDark
			if hovered.kind == appHitRunDoctor {
				left, right = colIndigoGlow, colCyan
			}
			c.fillRoundedRectGradient(l.runDoctorBtn, 8*dpiF, left, right)
			a.drawText(c.hdc, "Run Doctor", l.runDoctorBtn, a.fontSmallBold, colWhite, appDTCenter|appDTVCenter|appDTSingleLine)
			addHit(appHitRunDoctor, "", l.runDoctorBtn)
		}

		cpLabel, cpCol := "Copy Report", colText
		if copiedActive {
			cpLabel, cpCol = "Copied ✓", colGreenSoft
			c.fillRoundedRect(l.copyDoctorBtn, 8*dpiF, colGreen, 0.16)
			c.strokeRoundedRect(l.copyDoctorBtn, 8*dpiF, 1.0*dpiF, colGreen, 0.45)
		} else {
			bg, bd := colElevated, colBorderCtrl
			if report == nil {
				cpCol = colTextMuted
			} else if hovered.kind == appHitCopyDoctor {
				bg, bd = colHover, colCyan
			}
			c.fillRoundedRect(l.copyDoctorBtn, 8*dpiF, bg, 1.0)
			c.strokeRoundedRect(l.copyDoctorBtn, 8*dpiF, 1.0*dpiF, bd, 1.0)
		}
		a.drawText(c.hdc, cpLabel, l.copyDoctorBtn, a.fontSmallBold, cpCol, appDTCenter|appDTVCenter|appDTSingleLine)
		if report != nil {
			addHit(appHitCopyDoctor, "", l.copyDoctorBtn)
		}
	}

	if tab == tabStatus {
		a.paintStatusTab(c, l, st, summary, pings, statusScroll, hovered, ipCopiedActive, dpiF, s, &hits)
	} else {
		a.paintDoctorTab(c, l, report, doctorRunning, doctorScroll, dpiF, s)
	}

	a.mu.Lock()
	a.hits = hits
	a.mu.Unlock()
}

func (a *trayAppWindow) paintStatusTab(
	c *dibCanvas,
	l appLayout,
	st *api.DaemonStatus,
	summary connectivitySummary,
	pings map[string]peerPingState,
	scroll int32,
	hovered appHit,
	ipCopiedActive bool,
	dpiF float64,
	s func(int32) int32,
	hits *[]appHit,
) {
	// Hero connectivity banner.
	c.fillRoundedRect(l.heroCard, 12*dpiF, colCard, 1.0)
	c.fillRoundedRect(l.heroCard, 12*dpiF, summary.color, 0.06)
	c.strokeRoundedRect(l.heroCard, 12*dpiF, 1.2*dpiF, summary.color, 0.45)

	icX := float64(l.heroCard.x + s(32))
	icY := float64(l.heroCard.y + l.heroCard.h/2)
	c.fillCircle(icX, icY, 15*dpiF, summary.color, 0.16)
	c.strokeArc(icX, icY, 14*dpiF, 1.2*dpiF, 0, 360, summary.color)
	switch summary.color {
	case colGreen:
		c.drawCheckmark(icX, icY, 13*dpiF, 2.2*dpiF, colGreen)
	case colRed:
		c.drawCross(icX, icY, 13*dpiF, 2.2*dpiF, colRed)
	default:
		c.fillCircle(icX, icY, 5*dpiF, summary.color, 1.0)
	}

	textW := l.heroCTA.x - (l.heroCard.x + s(58)) - s(12)
	a.drawText(c.hdc, summary.headline, uiRect{x: l.heroCard.x + s(58), y: l.heroCard.y + s(13), w: textW, h: s(24)}, a.fontHeading, summary.softColor, appDTLeft|appDTVCenter|appDTSingleLine|appDTEndEllipsis)
	a.drawText(c.hdc, summary.detail, uiRect{x: l.heroCard.x + s(58), y: l.heroCard.y + s(38), w: textW, h: s(20)}, a.fontSmall, colTextSec, appDTLeft|appDTVCenter|appDTSingleLine|appDTEndEllipsis)

	ctaBg, ctaBd := colElevated, colBorderCtrl
	ctaLabel := summary.ctaLabel
	ctaTextCol := colCyanSoft
	if summary.ctaAction == appHitMetricIP && ipCopiedActive {
		ctaLabel = "Copied ✓"
		ctaTextCol = colGreenSoft
		c.fillRoundedRect(l.heroCTA, 8*dpiF, colGreen, 0.16)
		c.strokeRoundedRect(l.heroCTA, 8*dpiF, 1.0*dpiF, colGreen, 0.45)
	} else {
		if hovered.kind == appHitHeroCTA {
			ctaBg, ctaBd = colHover, summary.color
		}
		c.fillRoundedRect(l.heroCTA, 8*dpiF, ctaBg, 1.0)
		c.strokeRoundedRect(l.heroCTA, 8*dpiF, 1.0*dpiF, ctaBd, 1.0)
	}
	a.drawText(c.hdc, ctaLabel, l.heroCTA, a.fontSmallBold, ctaTextCol, appDTCenter|appDTVCenter|appDTSingleLine)
	*hits = append(*hits, appHit{kind: appHitHeroCTA, rect: l.heroCTA})

	// 4 Metric cards.
	metrics := [4]struct {
		label, val, sub string
		valCol          uiColor
		clickableIP     bool
	}{
		{label: "VPN IP", val: "—", sub: "not assigned", valCol: colTextMuted},
		{label: "DATA PLANE", val: "Inactive", sub: "daemon offline", valCol: colTextMuted},
		{label: "MESHDNS", val: "Offline", sub: "not running", valCol: colTextMuted},
		{label: "HEARTBEAT / NAT", val: "—", sub: "no telemetry", valCol: colTextMuted},
	}
	if st != nil {
		if st.IPv4 != "" {
			metrics[0].val = st.IPv4
			metrics[0].sub = "click to copy"
			if ipCopiedActive {
				metrics[0].sub = "copied ✓"
				metrics[0].valCol = colGreenSoft
			} else {
				metrics[0].valCol = colCyanSoft
			}
			metrics[0].clickableIP = true
		}
		if st.DataPlaneActive {
			tun := st.TUNInterface
			if tun == "" {
				tun = "TUN"
			}
			metrics[1].val = "Active (" + tun + ")"
			metrics[1].sub = fmt.Sprintf("%d WireGuard peer(s)", st.DataPlanePeers)
			metrics[1].valCol = colGreenSoft
		} else if st.DataPlaneLastError != "" {
			metrics[1].val = "Error"
			metrics[1].sub = st.DataPlaneLastError
			metrics[1].valCol = colRedSoft
		} else {
			metrics[1].val = "Stopped"
			metrics[1].sub = st.DataPlane
			metrics[1].valCol = colAmberSoft
		}
		if st.DNSRunning {
			metrics[2].val = st.MeshDNSIP
			if metrics[2].val == "" {
				metrics[2].val = "Running"
			}
			metrics[2].sub = fmt.Sprintf("listening (%d domain(s))", len(st.DNSDomains))
			metrics[2].valCol = colGreenSoft
		} else if st.DNSLastError != "" {
			metrics[2].val = "Error"
			metrics[2].sub = st.DNSLastError
			metrics[2].valCol = colRedSoft
		} else {
			metrics[2].val = "Disabled"
			metrics[2].sub = "not listening"
			metrics[2].valCol = colAmberSoft
		}
		hb := "not yet"
		if st.LastHeartbeat != nil {
			hb = doctor.FormatAge(time.Since(*st.LastHeartbeat))
		}
		metrics[3].val = hb
		metrics[3].valCol = colText
		if st.ActiveCluster != "" {
			metrics[3].sub = "Cluster: " + st.ActiveCluster
		} else if st.NATMapping != "" {
			metrics[3].sub = "NAT: " + st.NATMapping
		} else {
			metrics[3].sub = "last heartbeat"
		}
	}

	for i, m := range metrics {
		r := l.metricCards[i]
		bg, bd := colCard, colBorder
		if m.clickableIP && hovered.kind == appHitMetricIP {
			bg, bd = colElevated, colCyan
		}
		c.fillRoundedRect(r, 10*dpiF, bg, 1.0)
		c.strokeRoundedRect(r, 10*dpiF, 1.0*dpiF, bd, 1.0)
		a.drawText(c.hdc, m.label, uiRect{x: r.x + s(14), y: r.y + s(10), w: r.w - s(28), h: s(14)}, a.fontMicro, colTextMuted, appDTLeft|appDTVCenter|appDTSingleLine)
		a.drawText(c.hdc, m.val, uiRect{x: r.x + s(14), y: r.y + s(26), w: r.w - s(28), h: s(22)}, a.fontBodyBold, m.valCol, appDTLeft|appDTVCenter|appDTSingleLine|appDTEndEllipsis)
		a.drawText(c.hdc, m.sub, uiRect{x: r.x + s(14), y: r.y + s(48), w: r.w - s(28), h: s(16)}, a.fontSmall, colTextSec, appDTLeft|appDTVCenter|appDTSingleLine|appDTEndEllipsis)
		if m.clickableIP {
			*hits = append(*hits, appHit{kind: appHitMetricIP, rect: r})
		}
	}

	// Other Nodes scrollable card.
	c.fillRoundedRect(l.nodesCard, 12*dpiF, colCard, 1.0)
	c.strokeRoundedRect(l.nodesCard, 12*dpiF, 1.0*dpiF, colBorder, 1.0)
	a.drawText(c.hdc, "OTHER NODES", uiRect{x: l.nodesCard.x + s(18), y: l.nodesCard.y + s(10), w: s(180), h: s(20)}, a.fontMicro, colTextMuted, appDTLeft|appDTVCenter|appDTSingleLine)
	if st != nil && len(st.PeerList) > 0 {
		rp := uiRect{x: l.nodesCard.right() - s(18) - s(108), y: l.nodesCard.y + s(9), w: s(108), h: s(22)}
		c.fillRoundedRect(rp, 11*dpiF, summary.color, 0.14)
		c.strokeRoundedRect(rp, 11*dpiF, 1.0*dpiF, summary.color, 0.40)
		a.drawText(c.hdc, fmt.Sprintf("%d/%d reachable", summary.reachable, summary.total), rp, a.fontMicro, summary.softColor, appDTCenter|appDTVCenter|appDTSingleLine)
	}
	c.drawHLine(l.nodesCard.x+s(14), l.nodesCard.right()-s(14), l.nodesCard.y+l.nodesHeaderH, colDivider)

	vp := l.nodesViewport
	if st == nil || !st.Enrolled || len(st.PeerList) == 0 {
		title := "No peers to show"
		sub := "Start FencepostService to inspect mesh nodes and connectivity."
		if st != nil && !st.Enrolled {
			title = "This device is not enrolled"
			sub = "Run `fencepost join <invite-link>` or enroll via Fencepost Setup."
		} else if st != nil && len(st.PeerList) == 0 {
			title = "No other nodes in your network yet"
			sub = "Enroll another device in the same tenant network to test node-to-node connectivity."
		}
		a.drawText(c.hdc, title, uiRect{x: vp.x, y: vp.y + s(86), w: vp.w, h: s(24)}, a.fontHeading, colTextSec, appDTCenter|appDTVCenter|appDTSingleLine)
		a.drawText(c.hdc, sub, uiRect{x: vp.x + s(40), y: vp.y + s(114), w: vp.w - s(80), h: s(40)}, a.fontSmall, colTextMuted, appDTCenter|appDTWordBreak)
		a.mu.Lock()
		a.nodesContentH = 0
		a.statusScroll = 0
		a.mu.Unlock()
		return
	}

	rowH := s(58)
	rowGap := s(6)
	totalH := int32(len(st.PeerList))*rowH + int32(len(st.PeerList)-1)*rowGap
	scroll = clampScroll(scroll, totalH, vp.h)
	a.mu.Lock()
	a.nodesContentH = totalH
	a.statusScroll = scroll
	a.mu.Unlock()

	hasScrollbar := totalH > vp.h
	rowW := vp.w - s(4)
	if hasScrollbar {
		rowW -= s(10)
	}

	c.setClip(vp)
	rgn, _, _ := appProcCreateRectRgn.Call(uintptr(vp.x), uintptr(vp.y), uintptr(vp.right()), uintptr(vp.bottom()))
	if rgn != 0 {
		_, _, _ = appProcSelectClipRgn.Call(c.hdc, rgn)
	}

	for i, p := range st.PeerList {
		ry := vp.y + int32(i)*(rowH+rowGap) - scroll
		row := uiRect{x: vp.x + s(2), y: ry, w: rowW, h: rowH}
		if row.bottom() < vp.y || row.y > vp.bottom() {
			continue
		}
		eff := effectivePeerState(p, pings)
		c.fillRoundedRect(row, 9*dpiF, colWell, 1.0)
		borderCol := colDivider
		if hovered.kind == appHitPeerPing && hovered.peerID == p.ID {
			borderCol = colCyan
		}
		c.strokeRoundedRect(row, 9*dpiF, 1.0*dpiF, borderCol, 1.0)

		// Status indicator dot or spinner.
		dotCol := colRed
		if eff.Pinging {
			dotCol = colCyan
		} else if eff.Reachable {
			dotCol = colGreen
		} else if eff.Initiated || eff.Path == "punching" {
			dotCol = colAmber
		}
		dx := float64(row.x + s(20))
		dy := float64(row.y + row.h/2)
		if eff.Pinging {
			c.strokeArc(dx, dy, 6.5*dpiF, 2.0*dpiF, a.spinnerAngle, 250, colCyan)
		} else {
			c.fillCircle(dx, dy, 6.5*dpiF, dotCol, 0.22)
			c.fillCircle(dx, dy, 3.8*dpiF, dotCol, 1.0)
		}

		// Ping button on right.
		pingBtn := uiRect{x: row.right() - s(12) - s(62), y: row.y + s(14), w: s(62), h: s(30)}
		if eff.Pinging {
			c.fillRoundedRect(pingBtn, 7*dpiF, colElevated, 0.7)
			c.strokeRoundedRect(pingBtn, 7*dpiF, 1.0*dpiF, colCyan, 0.4)
			a.drawText(c.hdc, "…", pingBtn, a.fontSmallBold, colCyanSoft, appDTCenter|appDTVCenter|appDTSingleLine)
		} else {
			bg, bd := colElevated, colBorderCtrl
			if hovered.kind == appHitPeerPing && hovered.peerID == p.ID {
				bg, bd = colHover, colCyan
			}
			c.fillRoundedRect(pingBtn, 7*dpiF, bg, 1.0)
			c.strokeRoundedRect(pingBtn, 7*dpiF, 1.0*dpiF, bd, 1.0)
			a.drawText(c.hdc, "Ping", pingBtn, a.fontSmallBold, colText, appDTCenter|appDTVCenter|appDTSingleLine)
			if st.Connected && row.y >= vp.y-s(10) && row.bottom() <= vp.bottom()+s(10) {
				*hits = append(*hits, appHit{kind: appHitPeerPing, peerID: p.ID, rect: pingBtn})
			}
		}

		// RTT readout.
		rttRect := uiRect{x: pingBtn.x - s(8) - s(56), y: row.y, w: s(56), h: row.h}
		rttText, rttCol := "—", colTextMuted
		if eff.RTTMs > 0 {
			rttText = fmt.Sprintf("%d ms", eff.RTTMs)
			switch {
			case eff.RTTMs < 40:
				rttCol = colGreenSoft
			case eff.RTTMs < 120:
				rttCol = colAmberSoft
			default:
				rttCol = colRedSoft
			}
		}
		a.drawText(c.hdc, rttText, rttRect, a.fontMono, rttCol, appDTRight|appDTVCenter|appDTSingleLine)

		// Reachability + path pill.
		pathText, pathCol := "Unreachable", colRed
		switch {
		case eff.Pinging:
			pathText, pathCol = "Testing…", colCyan
		case eff.Reachable:
			switch strings.ToLower(eff.Path) {
			case "lan":
				pathText, pathCol = "Reachable · LAN", colGreen
			case "wan":
				pathText, pathCol = "Reachable · Direct", colGreen
			case "relay":
				pathText, pathCol = "Reachable · Relay", colAmber
			default:
				pathText, pathCol = "Reachable", colGreen
			}
		case eff.Initiated || strings.EqualFold(eff.Path, "punching"):
			pathText, pathCol = "Punching NAT…", colAmber
		}
		pathPill := uiRect{x: rttRect.x - s(10) - s(134), y: row.y + s(17), w: s(134), h: s(24)}
		c.fillRoundedRect(pathPill, 12*dpiF, pathCol, 0.14)
		c.strokeRoundedRect(pathPill, 12*dpiF, 1.0*dpiF, pathCol, 0.38)
		a.drawText(c.hdc, pathText, pathPill, a.fontMicro, pathCol, appDTCenter|appDTVCenter|appDTSingleLine)

		// Hostname + tags/badges.
		leftX := row.x + s(38)
		maxLeftW := pathPill.x - leftX - s(10)
		host := p.Hostname
		if host == "" {
			host = p.ID
		}
		nameW := maxLeftW
		var badgeLabels []string
		if p.ExitNode {
			badgeLabels = append(badgeLabels, "EXIT")
		}
		if p.ClusterName != "" {
			badgeLabels = append(badgeLabels, "STRATA")
		}
		if p.PQEpoch > 0 {
			badgeLabels = append(badgeLabels, "PQ")
		}
		if len(badgeLabels) > 0 {
			bx := pathPill.x - s(10)
			for j := len(badgeLabels) - 1; j >= 0; j-- {
				bw := s(44)
				if badgeLabels[j] == "PQ" {
					bw = s(28)
				} else if badgeLabels[j] == "EXIT" {
					bw = s(38)
				}
				if bx-bw < leftX+s(110) {
					break
				}
				br := uiRect{x: bx - bw, y: row.y + s(11), w: bw, h: s(17)}
				c.fillRoundedRect(br, 6*dpiF, colIndigo, 0.24)
				c.strokeRoundedRect(br, 6*dpiF, 1.0*dpiF, colIndigoGlow, 0.42)
				a.drawText(c.hdc, badgeLabels[j], br, a.fontMicro, colCyanSoft, appDTCenter|appDTVCenter|appDTSingleLine)
				bx -= bw + s(4)
				nameW = bx - leftX - s(6)
			}
		}
		a.drawText(c.hdc, host, uiRect{x: leftX, y: row.y + s(9), w: nameW, h: s(20)}, a.fontBodyBold, colText, appDTLeft|appDTVCenter|appDTSingleLine|appDTEndEllipsis)

		subParts := []string{}
		if p.IPv4 != "" {
			subParts = append(subParts, p.IPv4)
		}
		switch {
		case eff.Error != "":
			subParts = append(subParts, eff.Error)
		case eff.Endpoint != "":
			subParts = append(subParts, eff.Endpoint)
		case eff.Detail != "":
			subParts = append(subParts, eff.Detail)
		}
		a.drawText(c.hdc, strings.Join(subParts, "  ·  "), uiRect{x: leftX, y: row.y + s(30), w: maxLeftW, h: s(18)}, a.fontMono, colTextSec, appDTLeft|appDTVCenter|appDTSingleLine|appDTEndEllipsis)
	}

	if rgn != 0 {
		_, _, _ = appProcSelectClipRgn.Call(c.hdc, 0)
		_, _, _ = procDeleteObject.Call(rgn)
	}
	c.clearClip()

	if hasScrollbar {
		track := uiRect{x: vp.right() - s(5), y: vp.y, w: s(4), h: vp.h}
		c.fillRoundedRect(track, 2*dpiF, colWell, 1.0)
		thumbH := (vp.h * vp.h) / totalH
		if thumbH < s(28) {
			thumbH = s(28)
		}
		thumbY := vp.y + ((vp.h - thumbH) * scroll) / (totalH - vp.h)
		c.fillRoundedRect(uiRect{x: track.x, y: thumbY, w: track.w, h: thumbH}, 2*dpiF, colBorderCtrl, 1.0)
	}
}

func (a *trayAppWindow) paintDoctorTab(
	c *dibCanvas,
	l appLayout,
	report *doctor.Report,
	running bool,
	scroll int32,
	dpiF float64,
	s func(int32) int32,
) {
	// Summary banner.
	bannerCol := colCyan
	bannerSoft := colCyanSoft
	headline := "Click Run Doctor to diagnose Fencepost & test all nodes"
	sub := "Checks enrollment, control plane, data plane, DNS, and node-to-node reachability."
	if running {
		headline = "Running diagnostics & testing node connectivity…"
		sub = "Probing control plane, local daemon state, and every peer node over IPC."
	} else if report != nil {
		if report.Fails > 0 {
			bannerCol, bannerSoft = colRed, colRedSoft
			headline = fmt.Sprintf("%d issue(s) found — %d warning(s)", report.Fails, report.Warns)
		} else if report.Warns > 0 {
			bannerCol, bannerSoft = colAmber, colAmberSoft
			headline = fmt.Sprintf("Core checks passed with %d warning(s)", report.Warns)
		} else {
			bannerCol, bannerSoft = colGreen, colGreenSoft
			headline = "All diagnostic checks passed"
		}
		sub = fmt.Sprintf("Last run: %s", report.RanAt.Format("15:04:05"))
		if report.TotalPeers > 0 {
			sub += fmt.Sprintf("  ·  Nodes reachable: %d/%d", report.ReachablePeers, report.TotalPeers)
		}
	}

	c.fillRoundedRect(l.heroCard, 12*dpiF, colCard, 1.0)
	c.fillRoundedRect(l.heroCard, 12*dpiF, bannerCol, 0.06)
	c.strokeRoundedRect(l.heroCard, 12*dpiF, 1.2*dpiF, bannerCol, 0.45)

	icX := float64(l.heroCard.x + s(32))
	icY := float64(l.heroCard.y + l.heroCard.h/2)
	if running {
		c.strokeArc(icX, icY, 13*dpiF, 2.4*dpiF, a.spinnerAngle, 250, colCyan)
	} else {
		c.fillCircle(icX, icY, 15*dpiF, bannerCol, 0.16)
		c.strokeArc(icX, icY, 14*dpiF, 1.2*dpiF, 0, 360, bannerCol)
		switch bannerCol {
		case colGreen:
			c.drawCheckmark(icX, icY, 13*dpiF, 2.2*dpiF, colGreen)
		case colRed:
			c.drawCross(icX, icY, 13*dpiF, 2.2*dpiF, colRed)
		default:
			c.fillCircle(icX, icY, 5*dpiF, bannerCol, 1.0)
		}
	}

	pillsW := s(228)
	textW := l.heroCard.w - s(76) - pillsW
	a.drawText(c.hdc, headline, uiRect{x: l.heroCard.x + s(58), y: l.heroCard.y + s(13), w: textW, h: s(24)}, a.fontHeading, bannerSoft, appDTLeft|appDTVCenter|appDTSingleLine|appDTEndEllipsis)
	a.drawText(c.hdc, sub, uiRect{x: l.heroCard.x + s(58), y: l.heroCard.y + s(38), w: textW, h: s(20)}, a.fontSmall, colTextSec, appDTLeft|appDTVCenter|appDTSingleLine|appDTEndEllipsis)

	if report != nil && !running {
		drawCountPill := func(idx int32, label string, col uiColor) {
			pw := s(68)
			pr := uiRect{x: l.heroCard.right() - s(16) - (3-idx)*(pw+s(6)) + s(6), y: l.heroCard.y + s(21), w: pw, h: s(30)}
			c.fillRoundedRect(pr, 9*dpiF, col, 0.14)
			c.strokeRoundedRect(pr, 9*dpiF, 1.0*dpiF, col, 0.40)
			a.drawText(c.hdc, label, pr, a.fontMicro, col, appDTCenter|appDTVCenter|appDTSingleLine)
		}
		drawCountPill(0, fmt.Sprintf("%d PASS", report.Passes), colGreen)
		drawCountPill(1, fmt.Sprintf("%d WARN", report.Warns), colAmber)
		drawCountPill(2, fmt.Sprintf("%d FAIL", report.Fails), colRed)
	}

	// Diagnostics scrollable card.
	c.fillRoundedRect(l.doctorCard, 12*dpiF, colCard, 1.0)
	c.strokeRoundedRect(l.doctorCard, 12*dpiF, 1.0*dpiF, colBorder, 1.0)
	a.drawText(c.hdc, "DIAGNOSTIC CHECKS", uiRect{x: l.doctorCard.x + s(18), y: l.doctorCard.y + s(10), w: s(220), h: s(18)}, a.fontMicro, colTextMuted, appDTLeft|appDTVCenter|appDTSingleLine)
	c.drawHLine(l.doctorCard.x+s(14), l.doctorCard.right()-s(14), l.doctorCard.y+l.doctorHeaderH, colDivider)

	vp := l.doctorViewport
	if report == nil && !running {
		a.drawText(c.hdc, "No diagnostics run yet", uiRect{x: vp.x, y: vp.y + s(130), w: vp.w, h: s(24)}, a.fontHeading, colTextSec, appDTCenter|appDTVCenter|appDTSingleLine)
		a.drawText(c.hdc, "Click Run Doctor to check health and actively ping every peer node.", uiRect{x: vp.x + s(40), y: vp.y + s(158), w: vp.w - s(80), h: s(24)}, a.fontSmall, colTextMuted, appDTCenter|appDTVCenter|appDTSingleLine)
		return
	}
	if report == nil && running {
		a.drawText(c.hdc, "Testing system health and peer connectivity…", uiRect{x: vp.x, y: vp.y + s(146), w: vp.w, h: s(24)}, a.fontBodyBold, colCyanSoft, appDTCenter|appDTVCenter|appDTSingleLine)
		return
	}

	// Measure total scrollable content height first.
	itemW := vp.w - s(16)
	type measuredCheck struct {
		h, detailH, fixH int32
	}
	mc := make([]measuredCheck, len(report.Checks))
	var totalH int32
	textColW := itemW - s(86)
	for i, ch := range report.Checks {
		dh := a.measureWrappedHeight(c.hdc, ch.Detail, textColW, a.fontSmall)
		var fh int32
		if ch.Status != doctor.StatusPass && ch.Fix != "" {
			fh = a.measureWrappedHeight(c.hdc, "Fix: "+ch.Fix, textColW, a.fontSmall)
		}
		h := s(36) + dh
		if fh > 0 {
			h += s(5) + fh
		}
		if h < s(52) {
			h = s(52)
		}
		mc[i] = measuredCheck{h: h, detailH: dh, fixH: fh}
		totalH += h + s(6)
	}

	probeRowH := s(44)
	if len(report.PeerProbes) > 0 {
		totalH += s(34) + int32(len(report.PeerProbes))*(probeRowH+s(5))
	}
	if totalH > 0 {
		totalH += s(4)
	}

	scroll = clampScroll(scroll, totalH, vp.h)
	a.mu.Lock()
	a.doctorContentH = totalH
	a.doctorScroll = scroll
	a.mu.Unlock()

	hasScrollbar := totalH > vp.h
	c.setClip(vp)
	rgn, _, _ := appProcCreateRectRgn.Call(uintptr(vp.x), uintptr(vp.y), uintptr(vp.right()), uintptr(vp.bottom()))
	if rgn != 0 {
		_, _, _ = appProcSelectClipRgn.Call(c.hdc, rgn)
	}

	curY := vp.y + s(2) - scroll
	for i, ch := range report.Checks {
		m := mc[i]
		row := uiRect{x: vp.x + s(2), y: curY, w: itemW, h: m.h}
		curY += m.h + s(6)
		if row.bottom() < vp.y || row.y > vp.bottom() {
			continue
		}
		col, soft := colGreen, colGreenSoft
		if ch.Status == doctor.StatusWarn {
			col, soft = colAmber, colAmberSoft
		} else if ch.Status == doctor.StatusFail {
			col, soft = colRed, colRedSoft
		}
		c.fillRoundedRect(row, 8*dpiF, colWell, 1.0)
		c.strokeRoundedRect(row, 8*dpiF, 1.0*dpiF, colDivider, 1.0)

		badge := uiRect{x: row.x + s(12), y: row.y + s(12), w: s(52), h: s(21)}
		c.fillRoundedRect(badge, 6*dpiF, col, 0.16)
		c.strokeRoundedRect(badge, 6*dpiF, 1.0*dpiF, col, 0.44)
		a.drawText(c.hdc, ch.Status, badge, a.fontMicro, soft, appDTCenter|appDTVCenter|appDTSingleLine)

		tx := row.x + s(74)
		a.drawText(c.hdc, ch.Name, uiRect{x: tx, y: row.y + s(7), w: textColW, h: s(18)}, a.fontBodyBold, colText, appDTLeft|appDTVCenter|appDTSingleLine)
		dy := row.y + s(25)
		a.drawText(c.hdc, ch.Detail, uiRect{x: tx, y: dy, w: textColW, h: m.detailH + s(2)}, a.fontSmall, colTextSec, appDTLeft|appDTWordBreak)
		if m.fixH > 0 {
			a.drawText(c.hdc, "Fix: "+ch.Fix, uiRect{x: tx, y: dy + m.detailH + s(4), w: textColW, h: m.fixH + s(2)}, a.fontSmall, soft, appDTLeft|appDTWordBreak)
		}
	}

	if len(report.PeerProbes) > 0 {
		hdr := uiRect{x: vp.x + s(4), y: curY + s(8), w: itemW, h: s(20)}
		a.drawText(c.hdc, "NODE REACHABILITY PROBES", hdr, a.fontMicro, colTextMuted, appDTLeft|appDTVCenter|appDTSingleLine)
		curY += s(32)
		for _, pr := range report.PeerProbes {
			row := uiRect{x: vp.x + s(2), y: curY, w: itemW, h: probeRowH}
			curY += probeRowH + s(5)
			if row.bottom() < vp.y || row.y > vp.bottom() {
				continue
			}
			c.fillRoundedRect(row, 8*dpiF, colWell, 1.0)
			c.strokeRoundedRect(row, 8*dpiF, 1.0*dpiF, colDivider, 1.0)

			stateText, stateCol := "UNREACHABLE", colRed
			if pr.Reachable {
				stateText, stateCol = "REACHABLE", colGreen
			} else if pr.Initiated {
				stateText, stateCol = "PUNCHING", colAmber
			}
			badge := uiRect{x: row.x + s(12), y: row.y + s(11), w: s(90), h: s(22)}
			c.fillRoundedRect(badge, 6*dpiF, stateCol, 0.14)
			c.strokeRoundedRect(badge, 6*dpiF, 1.0*dpiF, stateCol, 0.40)
			a.drawText(c.hdc, stateText, badge, a.fontMicro, stateCol, appDTCenter|appDTVCenter|appDTSingleLine)

			rttRect := uiRect{x: row.right() - s(12) - s(60), y: row.y, w: s(60), h: row.h}
			rtt := "—"
			if pr.RTTMs > 0 {
				rtt = fmt.Sprintf("%d ms", pr.RTTMs)
			}
			a.drawText(c.hdc, rtt, rttRect, a.fontMono, colTextSec, appDTRight|appDTVCenter|appDTSingleLine)

			tx := badge.right() + s(12)
			tw := rttRect.x - tx - s(10)
			name := pr.Hostname
			if name == "" {
				name = pr.PeerID
			}
			if pr.IPv4 != "" {
				name += "  (" + pr.IPv4 + ")"
			}
			detail := pr.Detail
			if pr.Error != "" {
				detail = pr.Error
			}
			a.drawText(c.hdc, name, uiRect{x: tx, y: row.y + s(5), w: tw, h: s(18)}, a.fontSmallBold, colText, appDTLeft|appDTVCenter|appDTSingleLine|appDTEndEllipsis)
			a.drawText(c.hdc, detail, uiRect{x: tx, y: row.y + s(23), w: tw, h: s(16)}, a.fontMono, colTextMuted, appDTLeft|appDTVCenter|appDTSingleLine|appDTEndEllipsis)
		}
	}

	if rgn != 0 {
		_, _, _ = appProcSelectClipRgn.Call(c.hdc, 0)
		_, _, _ = procDeleteObject.Call(rgn)
	}
	c.clearClip()

	if hasScrollbar {
		track := uiRect{x: vp.right() - s(5), y: vp.y, w: s(4), h: vp.h}
		c.fillRoundedRect(track, 2*dpiF, colWell, 1.0)
		thumbH := (vp.h * vp.h) / totalH
		if thumbH < s(28) {
			thumbH = s(28)
		}
		thumbY := vp.y + ((vp.h - thumbH) * scroll) / (totalH - vp.h)
		c.fillRoundedRect(uiRect{x: track.x, y: thumbY, w: track.w, h: thumbH}, 2*dpiF, colBorderCtrl, 1.0)
	}
}

func (a *trayAppWindow) onPaint() {
	var ps appPaintStruct
	hdc, _, _ := appProcBeginPaint.Call(uintptr(a.hwnd), uintptr(unsafe.Pointer(&ps)))
	if hdc == 0 {
		return
	}
	defer appProcEndPaint.Call(uintptr(a.hwnd), uintptr(unsafe.Pointer(&ps)))
	if a.canvas == nil {
		return
	}
	a.paintFrame(a.canvas)
	_, _, _ = appProcBitBlt.Call(hdc, 0, 0, uintptr(a.l.w), uintptr(a.l.h), a.canvas.hdc, 0, 0, appSrcCopy)
}

func (a *trayAppWindow) hitTest(x, y int32) appHit {
	a.mu.Lock()
	defer a.mu.Unlock()
	for i := len(a.hits) - 1; i >= 0; i-- {
		if a.hits[i].rect.contains(x, y) {
			return a.hits[i]
		}
	}
	return appHit{kind: appHitNone}
}

func (a *trayAppWindow) handleClick(h appHit) {
	switch h.kind {
	case appHitTabStatus:
		a.mu.Lock()
		a.tab = tabStatus
		a.mu.Unlock()
		a.invalidate()
	case appHitTabDoctor:
		a.mu.Lock()
		a.tab = tabDoctor
		needRun := a.doctorReport == nil && !a.doctorRunning
		a.mu.Unlock()
		if needRun {
			a.startDoctorRun()
		} else {
			a.invalidate()
		}
	case appHitConnToggle:
		a.mu.Lock()
		st := a.snapshot.Status
		a.mu.Unlock()
		if st != nil && st.Enrolled && a.tray != nil {
			if st.Connected {
				a.tray.runIPCCommandAsync(api.IPCCommandDown, "Fencepost disconnected")
			} else {
				a.tray.runIPCCommandAsync(api.IPCCommandUp, "Fencepost connected")
			}
		}
	case appHitServiceToggle:
		if a.tray != nil {
			a.mu.Lock()
			st := a.snapshot.Status
			a.mu.Unlock()
			if st == nil {
				a.tray.runServiceControlAsync("start")
			} else {
				a.tray.runServiceControlAsync("stop")
			}
		}
	case appHitSync:
		if a.tray != nil {
			a.tray.runIPCCommandAsync(api.IPCCommandSync, "Fencepost synced")
		}
	case appHitTestAll:
		a.startTestAllNodes()
	case appHitRunDoctor:
		a.startDoctorRun()
	case appHitHeroCTA:
		a.mu.Lock()
		st := a.snapshot.Status
		pings := make(map[string]peerPingState, len(a.pings))
		for k, v := range a.pings {
			pings[k] = v
		}
		a.mu.Unlock()
		summary := computeConnectivitySummary(st, pings)
		if summary.ctaAction == appHitMetricIP && st != nil && st.IPv4 != "" {
			if err := setClipboardText(a.hwnd, st.IPv4); err == nil {
				a.mu.Lock()
				a.ipCopyUntil = time.Now().Add(1500 * time.Millisecond)
				a.mu.Unlock()
				a.syncTimer()
				a.invalidate()
			}
		} else if summary.ctaAction == appHitServiceToggle {
			if a.tray != nil {
				a.tray.runServiceControlAsync("start")
			}
		} else {
			a.startDoctorRun()
		}
	case appHitMetricIP:
		a.mu.Lock()
		st := a.snapshot.Status
		a.mu.Unlock()
		if st != nil && st.IPv4 != "" {
			if err := setClipboardText(a.hwnd, st.IPv4); err == nil {
				a.mu.Lock()
				a.ipCopyUntil = time.Now().Add(1500 * time.Millisecond)
				a.mu.Unlock()
				a.syncTimer()
				a.invalidate()
			}
		}
	case appHitCopyStatus:
		text := a.formatStatusText()
		if err := setClipboardText(a.hwnd, text); err == nil {
			a.mu.Lock()
			a.copiedUntil = time.Now().Add(1500 * time.Millisecond)
			a.mu.Unlock()
			a.syncTimer()
			a.invalidate()
		}
	case appHitCopyDoctor:
		a.mu.Lock()
		rep := a.doctorReport
		a.mu.Unlock()
		if rep != nil {
			if err := setClipboardText(a.hwnd, doctor.FormatReportText(rep)); err == nil {
				a.mu.Lock()
				a.copiedUntil = time.Now().Add(1500 * time.Millisecond)
				a.mu.Unlock()
				a.syncTimer()
				a.invalidate()
			}
		}
	case appHitPeerPing:
		a.startPingPeer(h.peerID)
	}
}

func (a *trayAppWindow) onMouseWheel(delta int16) {
	step := scaleDP(48, a.dpi)
	if delta > 0 {
		step = -step
	}
	a.mu.Lock()
	if a.tab == tabStatus {
		a.statusScroll = clampScroll(a.statusScroll+step, a.nodesContentH, a.l.nodesViewport.h)
	} else {
		a.doctorScroll = clampScroll(a.doctorScroll+step, a.doctorContentH, a.l.doctorViewport.h)
	}
	a.mu.Unlock()
	a.invalidate()
}

func (a *trayAppWindow) onStatusSnapshot(snap tray.Snapshot) {
	a.mu.Lock()
	a.snapshot = snap
	a.mu.Unlock()
	if a.isVisible() && a.hwnd != 0 {
		_, _, _ = procPostMessageW.Call(uintptr(a.hwnd), wmAppStatusUpdate, 0, 0)
	}
}

func (a *trayAppWindow) notifyServiceStateChanged() {
	if a != nil && a.hwnd != 0 && a.isVisible() {
		_, _, _ = procPostMessageW.Call(uintptr(a.hwnd), wmAppStatusUpdate, 0, 0)
	}
}

func trayAppWndProc(hwnd windows.Handle, uMsg uint32, wParam, lParam uintptr) uintptr {
	activeAppMu.Lock()
	a := activeApp
	activeAppMu.Unlock()
	if a == nil || hwnd != a.hwnd {
		ret, _, _ := procDefWindowProcW.Call(uintptr(hwnd), uintptr(uMsg), wParam, lParam)
		return ret
	}

	switch uMsg {
	case appWMEraseBkgnd:
		return 1
	case appWMPaint:
		a.onPaint()
		return 0
	case appWMSetCursor:
		if uint32(lParam&0xFFFF) == appHTClient && a.hovered.kind != appHitNone {
			cur, _, _ := appProcLoadCursorW.Call(0, appIDCHand)
			_, _, _ = appProcSetCursor.Call(cur)
			return 1
		}
	case appWMMouseMove:
		if !a.mouseTracked {
			tme := appTrackMouseEvent{
				cbSize:    uint32(unsafe.Sizeof(appTrackMouseEvent{})),
				dwFlags:   appTMELeave,
				hwndTrack: uintptr(hwnd),
			}
			_, _, _ = appProcTrackMouseEvent.Call(uintptr(unsafe.Pointer(&tme)))
			a.mouseTracked = true
		}
		x := int32(int16(lParam & 0xFFFF))
		y := int32(int16((lParam >> 16) & 0xFFFF))
		h := a.hitTest(x, y)
		if h != a.hovered {
			a.hovered = h
			a.invalidate()
		}
		return 0
	case appWMMouseLeave:
		a.mouseTracked = false
		if a.hovered.kind != appHitNone {
			a.hovered = appHit{kind: appHitNone}
			a.invalidate()
		}
		return 0
	case appWMLButtonDown:
		x := int32(int16(lParam & 0xFFFF))
		y := int32(int16((lParam >> 16) & 0xFFFF))
		a.pressed = a.hitTest(x, y)
		_, _, _ = appProcSetCapture.Call(uintptr(hwnd))
		return 0
	case wmLButtonUp:
		x := int32(int16(lParam & 0xFFFF))
		y := int32(int16((lParam >> 16) & 0xFFFF))
		_, _, _ = appProcReleaseCapture.Call()
		h := a.hitTest(x, y)
		pressed := a.pressed
		a.pressed = appHit{kind: appHitNone}
		if pressed.kind != appHitNone && pressed.kind == h.kind && pressed.peerID == h.peerID {
			a.handleClick(h)
		}
		return 0
	case appWMMouseWheel:
		delta := int16((wParam >> 16) & 0xFFFF)
		a.onMouseWheel(delta)
		return 0
	case appWMKeyDown:
		if wParam == appVKEscape {
			a.hide()
			return 0
		}
		if wParam == appVKReturn {
			a.mu.Lock()
			tab := a.tab
			a.mu.Unlock()
			if tab == tabDoctor {
				a.startDoctorRun()
			} else {
				a.startTestAllNodes()
			}
			return 0
		}
	case appWMTimer:
		if wParam == appAnimTimerID {
			a.spinnerAngle = math.Mod(a.spinnerAngle+11.0, 360.0)
			a.syncTimer()
			a.invalidate()
			return 0
		}
	case appWMDPIChanged:
		newDPI := int32(wParam & 0xFFFF)
		if newDPI >= 72 && newDPI <= 480 && newDPI != a.dpi {
			a.dpi = newDPI
			a.createGDIResources()
			style := uint32(wsOverlapped | appWSCaption | appWSSysMenu | appWSMinimizeBox)
			a.positionCentered(style)
			a.invalidate()
		}
		return 0
	case wmAppStatusUpdate, wmAppDoctorDone, wmAppPingDone:
		a.syncTimer()
		a.invalidate()
		return 0
	case wmClose:
		if !a.exiting {
			a.hide()
			return 0
		}
		_, _, _ = procDestroyWindow.Call(uintptr(hwnd))
		return 0
	case wmDestroy:
		if a.timerActive {
			_, _, _ = appProcKillTimer.Call(uintptr(hwnd), appAnimTimerID)
			a.timerActive = false
		}
		a.destroyGDIResources()
		a.destroyIcons()
		a.hwnd = 0
		activeAppMu.Lock()
		if activeApp == a {
			activeApp = nil
		}
		activeAppMu.Unlock()
		return 0
	}

	ret, _, _ := procDefWindowProcW.Call(uintptr(hwnd), uintptr(uMsg), wParam, lParam)
	return ret
}
