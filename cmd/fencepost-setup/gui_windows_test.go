//go:build windows

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func rectsOverlap(a, b uiRect) bool {
	return a.x < b.right() && a.right() > b.x && a.y < b.bottom() && a.bottom() > b.y
}

func rectInside(inner uiRect, w, h int32) bool {
	return inner.w > 0 && inner.h > 0 && inner.x >= 0 && inner.y >= 0 && inner.right() <= w && inner.bottom() <= h
}

func TestComputeLayoutInvariants(t *testing.T) {
	dpis := []int32{96, 120, 144, 192}
	for _, dpi := range dpis {
		for _, showPS := range []bool{false, true} {
			l := computeLayout(dpi, showPS, false)
			// Verify all major regions stay inside client bounds.
			regions := map[string]uiRect{
				"logo":             l.logo,
				"configCard":       l.configCard,
				"inviteFrame":      l.inviteFrame,
				"inviteEdit":       l.inviteEdit,
				"pasteBtn":         l.pasteBtn,
				"trayRow":          l.trayRow,
				"trayToggle":       l.trayToggle,
				"actionBar":        l.actionBar,
				"installBtn":       l.installBtn,
				"uninstallBtn":     l.uninstallBtn,
				"closeBtn":         l.closeBtn,
				"confirmBar":       l.confirmBar,
				"confirmKeepBtn":   l.confirmKeepBtn,
				"confirmCancelBtn": l.confirmCancelBtn,
				"confirmGoBtn":     l.confirmGoBtn,
				"progressCard":     l.progressCard,
				"statusIcon":       l.statusIcon,
				"copyLogBtn":       l.copyLogBtn,
				"progressBar":      l.progressBar,
				"logFrame":         l.logFrame,
				"logEdit":          l.logEdit,
			}
			if showPS {
				regions["openPSBtn"] = l.openPSBtn
			}
			for name, r := range regions {
				if !rectInside(r, l.w, l.h) {
					t.Fatalf("dpi=%d showPS=%v region %s %+v out of bounds (%dx%d)", dpi, showPS, name, r, l.w, l.h)
				}
			}

			// Verify major cards do not overlap.
			if rectsOverlap(l.configCard, l.actionBar) {
				t.Fatalf("dpi=%d configCard overlaps actionBar", dpi)
			}
			if rectsOverlap(l.actionBar, l.progressCard) {
				t.Fatalf("dpi=%d actionBar overlaps progressCard", dpi)
			}
			if rectsOverlap(l.inviteFrame, l.pasteBtn) {
				t.Fatalf("dpi=%d inviteFrame overlaps pasteBtn", dpi)
			}

			// Action buttons must not overlap each other.
			actionBtns := []uiRect{l.installBtn, l.uninstallBtn, l.closeBtn}
			if showPS {
				actionBtns = append(actionBtns, l.openPSBtn)
			}
			for i := 0; i < len(actionBtns); i++ {
				for j := i + 1; j < len(actionBtns); j++ {
					if rectsOverlap(actionBtns[i], actionBtns[j]) {
						t.Fatalf("dpi=%d showPS=%v action button %d %+v overlaps %d %+v", dpi, showPS, i, actionBtns[i], j, actionBtns[j])
					}
				}
			}

			// Confirm bar buttons must not overlap each other.
			confirmBtns := []uiRect{l.confirmKeepBtn, l.confirmCancelBtn, l.confirmGoBtn}
			for i := 0; i < len(confirmBtns); i++ {
				for j := i + 1; j < len(confirmBtns); j++ {
					if rectsOverlap(confirmBtns[i], confirmBtns[j]) {
						t.Fatalf("dpi=%d confirm button %d overlaps %d", dpi, i, j)
					}
				}
			}

			// Stepper dots strictly increasing.
			for i := 0; i < 3; i++ {
				if l.stepperXs[i] >= l.stepperXs[i+1] {
					t.Fatalf("dpi=%d stepperXs not strictly increasing: %v", dpi, l.stepperXs)
				}
			}
		}
	}
}

func TestCanvasPrimitivesAndIcon(t *testing.T) {
	c, err := newDIBCanvas(128, 128)
	if err != nil {
		t.Fatalf("newDIBCanvas: %v", err)
	}
	defer c.destroy()

	c.clear(colBg)
	c.fillRoundedRect(uiRect{x: 8, y: 8, w: 60, h: 40}, 8, colCard, 1.0)
	c.fillRoundedRectGradient(uiRect{x: 16, y: 60, w: 96, h: 32}, 8, colIndigo, colCyanDark)
	c.strokeRoundedRect(uiRect{x: 8, y: 8, w: 60, h: 40}, 8, 1.5, colCyan, 0.8)
	c.drawCheckmark(40, 28, 14, 2.0, colGreen)
	c.drawCross(80, 28, 14, 2.0, colRed)
	c.strokeArc(100, 28, 10, 2.0, 45, 240, colCyan)

	// Center of gradient button should not equal background color.
	idx := (76*c.w + 64) * 4
	if c.pixels[idx+0] == colBg.b && c.pixels[idx+1] == colBg.g && c.pixels[idx+2] == colBg.r {
		t.Fatalf("gradient rect did not paint center pixel")
	}

	img, err := decodeSetupLogo()
	if err != nil {
		t.Fatalf("decodeSetupLogo: %v", err)
	}
	c.drawRoundedImage(uiRect{x: 10, y: 10, w: 48, h: 48}, 10, img, colCyan, 0.35)

	hIcon, err := createAppIcon(img, 32)
	if err != nil {
		t.Fatalf("createAppIcon: %v", err)
	}
	defer guiProcDestroyIcon.Call(hIcon)
}

func TestInvitePlaceholderLogic(t *testing.T) {
	app := &guiWindow{inviteIsPh: true}
	if got := app.getInviteText(); got != "" {
		t.Fatalf("getInviteText() when placeholder active = %q, want empty", got)
	}
}

func TestRenderGUIPreview(t *testing.T) {
	dir := os.Getenv("FENCEPOST_RENDER_PREVIEW_DIR")
	if dir == "" {
		t.Skip("FENCEPOST_RENDER_PREVIEW_DIR not set")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}

	const previewDPI = 144

	render := func(name string, configure func(a *guiWindow)) {
		t.Helper()
		app := &guiWindow{
			opts:        guiOptions{Version: "0.1.0-dev"},
			dpi:         previewDPI,
			trayEnabled: true,
			stepIndex:   -1,
			statusText:  "Ready to install",
			logBuffer: "Fencepost Setup ready.\r\n" +
				"Paste a Fencepost/Strata invite link above and click Install Fencepost, or leave it blank to enroll later.\r\n",
		}
		configure(app)
		app.createGDIResources()
		defer app.destroyGDIResources()
		app.paintFrame(app.canvas, true)
		outPath := filepath.Join(dir, name)
		if err := app.canvas.savePNG(outPath); err != nil {
			t.Fatalf("savePNG(%s): %v", outPath, err)
		}
		t.Logf("rendered %s (%dx%d)", outPath, app.canvas.w, app.canvas.h)
	}

	render("preview_idle.png", func(a *guiWindow) {
		a.installed = false
		a.enrolled = false
		a.inviteIsPh = true
		a.statusText = "Ready to install"
	})

	render("preview_installing.png", func(a *guiWindow) {
		a.installed = true
		a.enrolled = true
		a.inviteFocused = true
		a.busy = true
		a.activeOp = opInstall
		a.stepIndex = 2
		a.progress = 68
		a.spinnerAngle = 42
		a.shimmerPos = 0.65
		a.statusText = "Configuring PATH and Windows service..."
		a.logBuffer = "── Installing / updating Fencepost ─────────────────────\r\n" +
			"  installed C:\\Program Files\\Fencepost\\fencepost.exe\r\n" +
			"  installed C:\\Program Files\\Fencepost\\fencepostd.exe\r\n" +
			"  installed C:\\Program Files\\Fencepost\\fencepost-tray.exe\r\n" +
			"  installed C:\\Program Files\\Fencepost\\wintun.dll\r\n" +
			"  added to machine PATH: C:\\Program Files\\Fencepost\r\n" +
			"  installed and started service FencepostService\r\n"
	})

	render("preview_uninstall_confirm.png", func(a *guiWindow) {
		a.installed = true
		a.enrolled = true
		a.confirmUninstall = true
		a.keepState = true
		a.showOpenPS = true
		a.lastResult = resInstallOK
		a.stepIndex = 4
		a.progress = 100
		a.statusText = "Installation complete"
		a.logBuffer = "── Installing / updating Fencepost ─────────────────────\r\n" +
			"  installed C:\\Program Files\\Fencepost\\fencepost.exe\r\n" +
			"  installed C:\\Program Files\\Fencepost\\fencepostd.exe\r\n" +
			"  installed C:\\Program Files\\Fencepost\\wintun.dll\r\n" +
			"  allowed inbound UDP 41820 in Windows Firewall\r\n" +
			"  registered taskbar tray indicator auto-start: FencepostTray\r\n" +
			"\r\nDone. Open a new PowerShell and try: fencepost status | fencepost doctor\r\n"
	})

	render("preview_complete.png", func(a *guiWindow) {
		a.installed = true
		a.enrolled = true
		a.showOpenPS = true
		a.lastResult = resInstallOK
		a.stepIndex = 4
		a.progress = 100
		a.statusText = "Installation complete"
		a.logBuffer = "── Installing / updating Fencepost ─────────────────────\r\n" +
			"  installed C:\\Program Files\\Fencepost\\fencepost.exe\r\n" +
			"  installed C:\\Program Files\\Fencepost\\fencepostd.exe\r\n" +
			"  installed C:\\Program Files\\Fencepost\\wintun.dll\r\n" +
			"  allowed inbound UDP 41820 in Windows Firewall\r\n" +
			"  registered taskbar tray indicator auto-start: FencepostTray\r\n" +
			"\r\nDone. Open a new PowerShell and try: fencepost status | fencepost doctor\r\n"
	})
}
