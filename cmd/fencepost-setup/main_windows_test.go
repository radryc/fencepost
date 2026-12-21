//go:build windows

package main

import (
	"archive/zip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows/registry"
)

func createTestZip(t *testing.T, files map[string]string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "test.zip")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			_ = zw.Close()
			_ = f.Close()
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			_ = zw.Close()
			_ = f.Close()
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestExtractWintunFromZip(t *testing.T) {
	z := createTestZip(t, map[string]string{
		"wintun/LICENSE.txt":          "license",
		"wintun/bin/amd64/wintun.dll": "amd64-dll",
		"wintun/bin/arm64/wintun.dll": "arm64-dll",
	})
	for arch, want := range map[string]string{"amd64": "amd64-dll", "arm64": "arm64-dll"} {
		gotPath, err := extractWintunFromZip(z, arch)
		if err != nil {
			t.Fatalf("extractWintunFromZip(%s): %v", arch, err)
		}
		t.Cleanup(func() { _ = os.Remove(gotPath) })
		data, err := os.ReadFile(gotPath)
		if err != nil {
			t.Fatalf("read extracted %s: %v", arch, err)
		}
		if string(data) != want {
			t.Fatalf("arch %s content = %q, want %q", arch, string(data), want)
		}
	}
}

func TestLocateWintunPrefersInstalledCopy(t *testing.T) {
	installDir := t.TempDir()
	want := filepath.Join(installDir, "wintun.dll")
	if err := os.WriteFile(want, []byte("installed"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, cleanup, err := locateWintunIn(t.TempDir(), t.TempDir(), installDir, "", "amd64", "http://127.0.0.1:0/missing.zip")
	if err != nil {
		t.Fatalf("locateWintunIn: %v", err)
	}
	if got != want || cleanup != "" {
		t.Fatalf("got=(%q, %q), want=(%q, \"\")", got, cleanup, want)
	}
}

func TestLocatePayloadSingleTopLevelDirCleanup(t *testing.T) {
	z := createTestZip(t, map[string]string{
		"fencepost_0.1.0-dev_windows_amd64/fencepost.exe":  "cli",
		"fencepost_0.1.0-dev_windows_amd64/fencepostd.exe": "daemon",
	})
	payloadDir, cleanupRoot, err := locatePayload(t.TempDir(), z, "0.1.0-dev", "http://127.0.0.1:0")
	if err != nil {
		t.Fatalf("locatePayload: %v", err)
	}
	if filepath.Dir(payloadDir) != cleanupRoot {
		t.Fatalf("expected cleanupRoot %q to be parent of payloadDir %q", cleanupRoot, payloadDir)
	}
	if !fileExists(filepath.Join(payloadDir, "fencepost.exe")) {
		t.Fatalf("missing fencepost.exe in %s", payloadDir)
	}
	if err := os.RemoveAll(cleanupRoot); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(cleanupRoot); !os.IsNotExist(err) {
		t.Fatalf("cleanupRoot still exists after RemoveAll: %v", err)
	}
}

func TestCopyFile(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src.bin")
	dst := filepath.Join(dir, "dst.bin")
	if err := os.WriteFile(src, []byte("v1"), 0o644); err != nil {
		t.Fatal(err)
	}
	// New file.
	if err := copyFile(src, dst); err != nil {
		t.Fatalf("copyFile new: %v", err)
	}
	if got, _ := os.ReadFile(dst); string(got) != "v1" {
		t.Fatalf("got %q, want v1", got)
	}
	// Overwrite existing file.
	if err := os.WriteFile(src, []byte("v2"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := copyFile(src, dst); err != nil {
		t.Fatalf("copyFile overwrite: %v", err)
	}
	if got, _ := os.ReadFile(dst); string(got) != "v2" {
		t.Fatalf("got %q, want v2", got)
	}
	// Same-path no-op.
	if err := copyFile(dst, strings.ToUpper(dst)); err != nil {
		t.Fatalf("copyFile same path: %v", err)
	}
	if got, _ := os.ReadFile(dst); string(got) != "v2" {
		t.Fatalf("same path modified file: %q", got)
	}
}

func TestUnzipRejectsZipSlip(t *testing.T) {
	z := createTestZip(t, map[string]string{
		"../evil.txt": "nope",
	})
	dest := filepath.Join(t.TempDir(), "extract")
	err := unzip(z, dest)
	if err == nil || !strings.Contains(err.Error(), "unsafe path") {
		t.Fatalf("unzip zip-slip error = %v, want unsafe path error", err)
	}
}

func TestTrayAutoStartCommandAndRegistry(t *testing.T) {
	exe := `C:\Program Files\Fencepost\fencepost-tray.exe`
	want := `"C:\Program Files\Fencepost\fencepost-tray.exe"`
	if got := trayAutoStartCommand(exe); got != want {
		t.Fatalf("trayAutoStartCommand = %q, want %q", got, want)
	}

	testKey := `Software\FencepostTest\TrayRun`
	t.Cleanup(func() {
		_ = registry.DeleteKey(registry.CURRENT_USER, testKey)
		_ = registry.DeleteKey(registry.CURRENT_USER, `Software\FencepostTest`)
	})

	if err := registerTrayAutoStartIn(registry.CURRENT_USER, testKey, exe); err != nil {
		t.Fatalf("registerTrayAutoStartIn: %v", err)
	}
	k, err := registry.OpenKey(registry.CURRENT_USER, testKey, registry.QUERY_VALUE)
	if err != nil {
		t.Fatalf("OpenKey: %v", err)
	}
	defer k.Close()
	got, _, err := k.GetStringValue(trayRunValueName)
	if err != nil {
		t.Fatalf("GetStringValue: %v", err)
	}
	if got != want {
		t.Fatalf("registry value %s = %q, want %q", trayRunValueName, got, want)
	}
}

func TestRemoveInstallDirNowExternalExe(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "Fencepost")
	sub := filepath.Join(dir, "sub")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "fencepost.exe"), []byte("cli"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "extra.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	outsideExe := filepath.Join(t.TempDir(), "fencepost-setup.exe")
	needsDeferred, err := removeInstallDirNow(dir, outsideExe)
	if err != nil {
		t.Fatalf("removeInstallDirNow: %v", err)
	}
	if needsDeferred {
		t.Fatalf("needsDeferred = true, want false when exe is outside install dir")
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("install dir still exists after immediate removal: %v", err)
	}
}

func TestRemoveInstallDirNowSelfInsideDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "Fencepost")
	sub := filepath.Join(dir, "sub")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	selfInside := filepath.Join(dir, "fencepost-setup.exe")
	for _, p := range []string{selfInside, filepath.Join(dir, "fencepostd.exe"), filepath.Join(sub, "extra.txt")} {
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	needsDeferred, err := removeInstallDirNow(dir, selfInside)
	if err != nil {
		t.Fatalf("removeInstallDirNow: %v", err)
	}
	if !needsDeferred {
		t.Fatalf("needsDeferred = false, want true when exe is inside install dir")
	}
	if !fileExists(selfInside) {
		t.Fatalf("expected running setup exe %s to remain until process exit", selfInside)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || !strings.EqualFold(entries[0].Name(), "fencepost-setup.exe") {
		t.Fatalf("unexpected remaining entries in %s: %v", dir, entries)
	}
}

func TestRemovePathAndLegacyEnvInRegistry(t *testing.T) {
	testKey := `Software\FencepostTest\Env`
	t.Cleanup(func() {
		_ = registry.DeleteKey(registry.CURRENT_USER, testKey)
		_ = registry.DeleteKey(registry.CURRENT_USER, `Software\FencepostTest`)
	})

	k, _, err := registry.CreateKey(registry.CURRENT_USER, testKey, registry.SET_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	if err := k.SetExpandStringValue("Path", `C:\Windows\System32;C:\Program Files\Fencepost;C:\Tools`); err != nil {
		_ = k.Close()
		t.Fatal(err)
	}
	if err := k.SetStringValue(legacyPathEnvName, "1"); err != nil {
		_ = k.Close()
		t.Fatal(err)
	}
	_ = k.Close()

	changed, err := removePathFromKey(registry.CURRENT_USER, testKey, `c:\program files\fencepost`)
	if err != nil {
		t.Fatalf("removePathFromKey: %v", err)
	}
	if !changed {
		t.Fatalf("removePathFromKey changed = false, want true")
	}
	deleted, err := deleteEnvValueIn(registry.CURRENT_USER, testKey, legacyPathEnvName)
	if err != nil {
		t.Fatalf("deleteEnvValueIn: %v", err)
	}
	if !deleted {
		t.Fatalf("deleteEnvValueIn deleted = false, want true")
	}

	k, err = registry.OpenKey(registry.CURRENT_USER, testKey, registry.QUERY_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	defer k.Close()
	gotPath, _, err := k.GetStringValue("Path")
	if err != nil {
		t.Fatal(err)
	}
	wantPath := `C:\Windows\System32;C:\Tools`
	if gotPath != wantPath {
		t.Fatalf("Path = %q, want %q", gotPath, wantPath)
	}
	if _, _, err := k.GetStringValue(legacyPathEnvName); err != registry.ErrNotExist {
		t.Fatalf("expected %s to be deleted, got err=%v", legacyPathEnvName, err)
	}
}

func TestCleanupTempArtifactsIn(t *testing.T) {
	dir := t.TempDir()
	setupDir := filepath.Join(dir, "fencepost-setup-1234")
	if err := os.MkdirAll(setupDir, 0o755); err != nil {
		t.Fatal(err)
	}
	dlZip := filepath.Join(dir, "fencepost-download-999.zip")
	wintunDll := filepath.Join(dir, "fencepost-wintun-amd64-1.dll")
	keepFile := filepath.Join(dir, "unrelated.tmp")
	selfExe := filepath.Join(dir, "fencepost-setup-self.exe")
	for _, p := range []string{dlZip, wintunDll, keepFile, selfExe, filepath.Join(setupDir, "a.bin")} {
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	removed := cleanupTempArtifactsIn(dir, selfExe)
	if removed != 3 {
		t.Fatalf("removed = %d, want 3", removed)
	}
	for _, gone := range []string{setupDir, dlZip, wintunDll} {
		if _, err := os.Stat(gone); !os.IsNotExist(err) {
			t.Fatalf("expected %s to be removed", gone)
		}
	}
	for _, kept := range []string{keepFile, selfExe} {
		if !fileExists(kept) {
			t.Fatalf("expected %s to be kept", kept)
		}
	}
}

func TestCollectStateDirsDeduplicates(t *testing.T) {
	pd := filepath.Join(t.TempDir(), "ProgramData")
	t.Setenv("ProgramData", pd)
	t.Setenv("FENCEPOST_STATE_DIR", strings.ToLower(filepath.Join(pd, "fencepost")))
	appData := filepath.Join(t.TempDir(), "AppData")
	localAppData := filepath.Join(t.TempDir(), "LocalAppData")
	t.Setenv("APPDATA", appData)
	t.Setenv("LOCALAPPDATA", localAppData)

	dirs := collectStateDirs()
	seen := make(map[string]bool)
	for _, d := range dirs {
		low := strings.ToLower(filepath.Clean(d))
		if seen[low] {
			t.Fatalf("duplicate dir in collectStateDirs(): %v", dirs)
		}
		seen[low] = true
	}
	if !seen[strings.ToLower(filepath.Join(pd, "fencepost"))] {
		t.Fatalf("missing ProgramData Fencepost dir in %v", dirs)
	}
	if !seen[strings.ToLower(filepath.Join(appData, "fencepost"))] {
		t.Fatalf("missing APPDATA fencepost dir in %v", dirs)
	}
	if !seen[strings.ToLower(filepath.Join(localAppData, "fencepost"))] {
		t.Fatalf("missing LOCALAPPDATA fencepost dir in %v", dirs)
	}
}

func TestBuildInstallDirRemovalCmd(t *testing.T) {
	cmd := buildInstallDirRemovalCmd(`C:\Program Files\Fencepost`)
	if !strings.Contains(cmd, `rmdir /s /q "C:\Program Files\Fencepost"`) {
		t.Fatalf("unexpected removal cmd: %s", cmd)
	}
	if !strings.Contains(cmd, `if not exist "C:\Program Files\Fencepost"`) {
		t.Fatalf("missing existence check in removal cmd: %s", cmd)
	}
}
