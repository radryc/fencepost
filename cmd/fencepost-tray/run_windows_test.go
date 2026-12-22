//go:build windows

package main

import (
	"bytes"
	"testing"
	"unicode/utf16"

	"github.com/radryc/fencepost/pkg/tray"
)

func TestCopyUTF16BoundsAndNullTermination(t *testing.T) {
	// Empty destination must not panic.
	copyUTF16(nil, "hello")

	// Normal string fits cleanly with NUL terminator.
	buf := make([]uint16, 8)
	copyUTF16(buf, "hello")
	if got := string(utf16.Decode(buf[:5])); got != "hello" {
		t.Fatalf("got %q, want hello", got)
	}
	if buf[5] != 0 || buf[7] != 0 {
		t.Fatalf("expected NUL padding, got %v", buf)
	}

	// Truncation preserves trailing NUL.
	short := make([]uint16, 4)
	copyUTF16(short, "abcdefg")
	if short[3] != 0 {
		t.Fatalf("missing NUL terminator: %v", short)
	}
	if got := string(utf16.Decode(short[:3])); got != "abc" {
		t.Fatalf("got %q, want abc", got)
	}

	// Surrogate pair (4-byte rune) must not be split across the boundary.
	pairBuf := make([]uint16, 3) // room for 2 UTF-16 code units + NUL
	copyUTF16(pairBuf, "a😀b")
	if pairBuf[2] != 0 {
		t.Fatalf("missing NUL terminator: %v", pairBuf)
	}
	if pairBuf[0] != 'a' || pairBuf[1] != 0 {
		t.Fatalf("expected surrogate pair to be omitted cleanly, got %v", pairBuf)
	}
}

func TestCreateStatusIconAllStates(t *testing.T) {
	states := []tray.IndicatorState{
		tray.StateOffline,
		tray.StateNotEnrolled,
		tray.StateDisconnected,
		tray.StateConnected,
		tray.StateError,
	}
	for _, state := range states {
		hIcon, err := createStatusIcon(state)
		if err != nil {
			t.Fatalf("createStatusIcon(%d): %v", state, err)
		}
		if hIcon == 0 {
			t.Fatalf("createStatusIcon(%d) returned 0 handle", state)
		}
		r, _, callErr := procDestroyIcon.Call(uintptr(hIcon))
		if r == 0 {
			t.Fatalf("DestroyIcon(%d): %v", state, callErr)
		}
	}
}

func TestEmbeddedFencepostIconAndStatusRendering(t *testing.T) {
	img, err := decodeEmbeddedIcon()
	if err != nil {
		t.Fatalf("decodeEmbeddedIcon: %v", err)
	}
	b := img.Bounds()
	if b.Dx() != 256 || b.Dy() != 256 {
		t.Fatalf("embedded icon size = %dx%d, want 256x256", b.Dx(), b.Dy())
	}

	connected := make([]byte, trayIconSize*trayIconSize*4)
	offline := make([]byte, trayIconSize*trayIconSize*4)
	renderTrayIcon(connected, trayIconSize, img, tray.StateConnected)
	renderTrayIcon(offline, trayIconSize, img, tray.StateOffline)
	if bytes.Equal(connected, offline) {
		t.Fatal("expected connected and offline rendered icon buffers to differ")
	}

	// Verify corner status badge dot pixel at (26, 26) is green for connected and slate for offline.
	idx := (26*trayIconSize + 26) * 4
	if connected[idx+1] <= connected[idx+2] {
		t.Fatalf("expected green-dominant connected badge pixel at (26,26), got BGRA=%v", connected[idx:idx+4])
	}
	if connected[idx+3] == 0 {
		t.Fatal("expected opaque connected badge pixel at (26,26)")
	}
}
