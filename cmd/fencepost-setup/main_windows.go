//go:build windows

// Command fencepost-setup is the interactive Windows installer for Fencepost.
package main

import (
	"archive/zip"
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/radryc/fencepost/pkg/api"
	"github.com/radryc/fencepost/pkg/client"
	"github.com/radryc/fencepost/pkg/keys"
)

const (
	defaultInstallDir = `C:\Program Files\Fencepost`
	defaultWintunURL  = "https://www.wintun.net/builds/wintun-0.14.1.zip"
	serviceName       = "FencepostService"
	trayRunKeyPath    = `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`
	trayRunValueName  = "FencepostTray"
	uninstallKeyPath  = `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Fencepost`
	uninstallWow64Key = `SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\Fencepost`
	machineEnvKeyPath = `SYSTEM\CurrentControlSet\Control\Session Manager\Environment`
	userEnvKeyPath    = `Environment`
	legacyPathEnvName = "FENCEPOST_PATH_UPDATED"
	trayWindowClass   = "FencepostTrayWindow"
	wmClose           = 0x0010
	wmSettingChange   = 0x001A
	hwndBroadcast     = 0xFFFF
	smtoAbortIfHung   = 0x0002
)

var (
	user32Proc                   = windows.NewLazySystemDLL("user32.dll")
	advapi32Proc                 = windows.NewLazySystemDLL("advapi32.dll")
	procFindWindowW              = user32Proc.NewProc("FindWindowW")
	procPostMessageW             = user32Proc.NewProc("PostMessageW")
	procSendMessageTimeoutW      = user32Proc.NewProc("SendMessageTimeoutW")
	procGetShellWindow           = user32Proc.NewProc("GetShellWindow")
	procGetWindowThreadProcessId = user32Proc.NewProc("GetWindowThreadProcessId")
	procCreateProcessWithTokenW  = advapi32Proc.NewProc("CreateProcessWithTokenW")
)

var stdinReader = bufio.NewReader(os.Stdin)

func main() {
	fs := flag.NewFlagSet("fencepost-setup", flag.ContinueOnError)
	zipPath := fs.String("zip", "", "local fencepost Windows zip (optional)")
	wintunPath := fs.String("wintun", "", "local wintun.dll (optional; downloaded when absent)")
	baseURL := fs.String("base-url", envOr("FENCEPOST_RELEASE_BASE_URL", "https://github.com/radryc/fencepost/releases/latest/download"), "release download base URL")
	version := fs.String("version", envOr("FENCEPOST_VERSION", "0.1.0-dev"), "release version")
	inviteFlag := fs.String("invite", "", "invite link (skips the invite prompt)")
	noTray := fs.Bool("no-tray", false, "skip registering and starting the taskbar tray indicator")
	yes := fs.Bool("yes", false, "install or uninstall without the confirmation prompt")
	uninstall := fs.Bool("uninstall", false, "remove Fencepost from this Windows machine")
	keepState := fs.Bool("keep-state", false, "with -uninstall, keep enrollment/keys in ProgramData\\Fencepost")
	gui := fs.Bool("gui", false, "open the graphical installer")
	cli := fs.Bool("cli", false, "use the console installer instead of the graphical UI")
	if err := fs.Parse(os.Args[1:]); err != nil {
		os.Exit(2)
	}
	useGUI := *gui || (!*cli && len(os.Args) == 1)
	if useGUI {
		hideConsoleWindow()
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		if useGUI {
			if err := elevate(); err != nil {
				guiMessageBox("Fencepost Setup", "Administrator rights are required.\n\n"+err.Error(), mbOK|mbIconError)
				os.Exit(1)
			}
			return
		}
		fmt.Println("Fencepost setup needs Administrator rights; requesting elevation...")
		if err := elevate(); err != nil {
			fmt.Fprintln(os.Stderr, "could not elevate:", err)
			fmt.Fprintln(os.Stderr, "Right-click fencepost-setup.exe and choose 'Run as administrator'.")
			os.Exit(1)
		}
		return
	}
	if useGUI {
		opts := guiOptions{
			ZipPath:    *zipPath,
			WintunPath: *wintunPath,
			BaseURL:    *baseURL,
			Version:    *version,
			Invite:     *inviteFlag,
			NoTray:     *noTray,
		}
		if err := runGUI(opts); err != nil {
			guiMessageBox("Fencepost Setup", err.Error(), mbOK|mbIconError)
			os.Exit(1)
		}
		return
	}
	installDir := defaultInstallDir
	if *uninstall {
		fmt.Println("Fencepost Windows uninstall")
		fmt.Println("---------------------------")
		if !*yes {
			if !confirm("Remove Fencepost, its Windows service, firewall rule, PATH entry, tray auto-start, and app registration? [Y/n]: ", true) {
				fmt.Println("Aborted.")
				return
			}
		}
		if err := uninstallFencepost(installDir, *keepState); err != nil {
			fatalf("%v", err)
		}
		if *keepState {
			fmt.Println("\nFencepost has been uninstalled. Enrollment and keys were kept in", client.DefaultStateDir())
		} else {
			fmt.Println("\nFencepost has been uninstalled.")
		}
		return
	}
	fmt.Println("Fencepost Windows setup")
	fmt.Println("-----------------------")
	if !*yes {
		if !confirm(fmt.Sprintf("Install/update Fencepost to %s, install the Windows service, taskbar tray indicator, PATH entry, and firewall rule? [Y/n]: ", installDir), true) {
			fmt.Println("Aborted.")
			return
		}
	}
	opts := installOptions{
		ZipPath:        *zipPath,
		WintunPath:     *wintunPath,
		BaseURL:        *baseURL,
		Version:        *version,
		Invite:         *inviteFlag,
		NoTray:         *noTray,
		NonInteractive: *yes,
	}
	if err := installFencepost(opts, os.Stdout); err != nil {
		var notReady *installNotReadyError
		if errors.As(err, &notReady) {
			fmt.Fprintf(os.Stderr, "\nNOTE: %s\n", notReady.Error())
			return
		}
		fatalf("%v", err)
	}
}
func envOr(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func executableDir() string {
	p, err := os.Executable()
	if err != nil {
		wd, _ := os.Getwd()
		return wd
	}
	if resolved, err := filepath.EvalSymlinks(p); err == nil {
		p = resolved
	}
	return filepath.Dir(p)
}

func confirm(prompt string, def bool) bool {
	fmt.Print(prompt)
	line := strings.ToLower(strings.TrimSpace(readLine()))
	if line == "" {
		return def
	}
	return line == "y" || line == "yes"
}

func readLine() string {
	line, _ := stdinReader.ReadString('\n')
	return strings.TrimSpace(line)
}

func isAlreadyEnrolled() bool {
	paths := client.Paths(client.DefaultStateDir())
	cfg, err := client.LoadConfig(paths.ConfigPath)
	return err == nil && cfg != nil && cfg.Enrolled
}

func elevate() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	verb, _ := windows.UTF16PtrFromString("runas")
	file, _ := windows.UTF16PtrFromString(exe)
	var args []string
	for _, a := range os.Args[1:] {
		if strings.ContainsAny(a, " \t\"") {
			args = append(args, `"`+strings.ReplaceAll(a, `"`, `\"`)+`"`)
		} else {
			args = append(args, a)
		}
	}
	argStr, _ := windows.UTF16PtrFromString(strings.Join(args, " "))
	cwd, _ := windows.UTF16PtrFromString(filepath.Dir(exe))
	return windows.ShellExecute(0, verb, file, argStr, cwd, windows.SW_SHOWNORMAL)
}

func locatePayload(exeDir, explicitZip, version, baseURL string) (payloadDir string, cleanupZip string, err error) {
	return locatePayloadTo(exeDir, explicitZip, version, baseURL, os.Stdout)
}

func locatePayloadTo(exeDir, explicitZip, version, baseURL string, out io.Writer) (payloadDir string, cleanupZip string, err error) {
	// 1. Binaries shipped alongside setup.exe (for example extracted release zip).
	if fileExists(filepath.Join(exeDir, "fencepost.exe")) && fileExists(filepath.Join(exeDir, "fencepostd.exe")) {
		return exeDir, "", nil
	}
	if fileExists(filepath.Join(exeDir, "fencepostd.exe")) {
		return exeDir, "", nil
	}
	// 2. Explicit zip.
	z := explicitZip
	if z == "" {
		arch := archName()
		matches, _ := filepath.Glob(filepath.Join(exeDir, "fencepost*_windows_"+arch+".zip"))
		if len(matches) > 0 {
			z = matches[0]
		}
	}
	if z == "" {
		arch := archName()
		url := strings.TrimRight(baseURL, "/") + "/fencepost_" + version + "_windows_" + arch + ".zip"
		fmt.Fprintln(out, "  downloading", url)
		tmp, err := downloadTemp(url)
		if err != nil {
			return "", "", fmt.Errorf("payload zip not found next to setup.exe and download failed: %w", err)
		}
		defer os.Remove(tmp)
		z = tmp
	}
	extractRoot, err := os.MkdirTemp("", "fencepost-setup-*")
	if err != nil {
		return "", "", err
	}
	if err := unzip(z, extractRoot); err != nil {
		os.RemoveAll(extractRoot)
		return "", "", fmt.Errorf("extract %s: %w", z, err)
	}
	dir := extractRoot
	// If the zip contains a single top-level directory, use it.
	entries, _ := os.ReadDir(extractRoot)
	if len(entries) == 1 && entries[0].IsDir() {
		dir = filepath.Join(extractRoot, entries[0].Name())
	}
	return dir, extractRoot, nil
}

func locateWintun(exeDir, payloadDir, explicit string) (string, error) {
	p, _, err := locateWintunIn(exeDir, payloadDir, defaultInstallDir, explicit, archName(), envOr("FENCEPOST_WINTUN_URL", defaultWintunURL))
	return p, err
}

func locateWintunIn(exeDir, payloadDir, installDir, explicit, arch, wintunURL string) (path string, cleanup string, err error) {
	return locateWintunInTo(exeDir, payloadDir, installDir, explicit, arch, wintunURL, os.Stdout)
}

func locateWintunInTo(exeDir, payloadDir, installDir, explicit, arch, wintunURL string, out io.Writer) (path string, cleanup string, err error) {
	candidates := []string{
		explicit,
		filepath.Join(exeDir, "wintun.dll"),
		filepath.Join(payloadDir, "wintun.dll"),
		filepath.Join(exeDir, "bin", arch, "wintun.dll"),
		filepath.Join(exeDir, "wintun", "bin", arch, "wintun.dll"),
		filepath.Join(installDir, "wintun.dll"),
	}
	for _, c := range candidates {
		if c != "" && fileExists(c) {
			return c, "", nil
		}
	}
	fmt.Fprintln(out, "  wintun.dll not found locally; downloading", wintunURL)
	tmp, err := downloadTemp(wintunURL)
	if err != nil {
		return "", "", fmt.Errorf("wintun.dll is required for the Windows TUN device; copy wintun.dll next to setup.exe or pass -wintun <path>: %w", err)
	}
	defer os.Remove(tmp)
	dst, err := extractWintunFromZip(tmp, arch)
	if err != nil {
		return "", "", fmt.Errorf("extract wintun.dll from %s: %w", wintunURL, err)
	}
	return dst, dst, nil
}

func extractWintunFromZip(zipPath, arch string) (string, error) {
	dir, err := os.MkdirTemp("", "fencepost-wintun-*")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	if err := unzip(zipPath, dir); err != nil {
		return "", err
	}
	for _, c := range []string{
		filepath.Join(dir, "wintun", "bin", arch, "wintun.dll"),
		filepath.Join(dir, "bin", arch, "wintun.dll"),
		filepath.Join(dir, arch, "wintun.dll"),
		filepath.Join(dir, "wintun.dll"),
	} {
		if fileExists(c) {
			// Copy to a stable temp file before deleting dir.
			f, err := os.CreateTemp("", "fencepost-wintun-"+arch+"-*.dll")
			if err != nil {
				return "", err
			}
			dst := f.Name()
			_ = f.Close()
			if err := copyFile(c, dst); err != nil {
				_ = os.Remove(dst)
				return "", err
			}
			return dst, nil
		}
	}
	return "", fmt.Errorf("wintun.dll for %s not found inside %s", arch, zipPath)
}

func archName() string {
	switch runtime.GOARCH {
	case "arm64":
		return "arm64"
	default:
		return "amd64"
	}
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func dirExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

func downloadTemp(url string) (string, error) {
	resp, err := http.Get(url)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GET %s: HTTP %d", url, resp.StatusCode)
	}
	f, err := os.CreateTemp("", "fencepost-download-*.zip")
	if err != nil {
		return "", err
	}
	name := f.Name()
	if _, err := io.Copy(f, resp.Body); err != nil {
		f.Close()
		os.Remove(name)
		return "", err
	}
	if err := f.Close(); err != nil {
		os.Remove(name)
		return "", err
	}
	return name, nil
}

func unzip(zipPath, dest string) error {
	r, err := zip.OpenReader(zipPath)
	if err != nil {
		return err
	}
	defer r.Close()
	cleanDest := filepath.Clean(dest) + string(os.PathSeparator)
	for _, f := range r.File {
		target := filepath.Join(dest, f.Name)
		if !strings.HasPrefix(filepath.Clean(target)+string(os.PathSeparator), cleanDest) && filepath.Clean(target) != filepath.Clean(dest) {
			return fmt.Errorf("unsafe path in zip: %s", f.Name)
		}
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
		if err != nil {
			rc.Close()
			return err
		}
		_, err = io.Copy(out, rc)
		out.Close()
		rc.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

func copyFile(src, dst string) error {
	if strings.EqualFold(filepath.Clean(src), filepath.Clean(dst)) {
		return nil
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		// Windows cannot rename over a running exe; remove target first.
		_ = os.Remove(dst)
		if err2 := os.Rename(tmp, dst); err2 != nil {
			os.Remove(tmp)
			return err2
		}
	}
	return nil
}

func broadcastEnvironmentChange() {
	envPtr, err := windows.UTF16PtrFromString("Environment")
	if err != nil {
		return
	}
	var res uintptr
	_, _, _ = procSendMessageTimeoutW.Call(
		hwndBroadcast,
		wmSettingChange,
		0,
		uintptr(unsafe.Pointer(envPtr)),
		smtoAbortIfHung,
		5000,
		uintptr(unsafe.Pointer(&res)),
	)
	runtime.KeepAlive(envPtr)
}

func addMachinePath(dir string) error {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, machineEnvKeyPath, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	cur, _, err := k.GetStringValue("Path")
	if err != nil && err != registry.ErrNotExist {
		return err
	}
	for _, part := range strings.Split(cur, ";") {
		if strings.EqualFold(strings.TrimSpace(part), strings.TrimSpace(dir)) {
			return nil
		}
	}
	next := cur
	if next != "" && !strings.HasSuffix(next, ";") {
		next += ";"
	}
	next += dir
	if err := k.SetExpandStringValue("Path", next); err != nil {
		return err
	}
	broadcastEnvironmentChange()
	return nil
}

func registerUninstallEntry(installDir, version string) error {
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, uninstallKeyPath, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	if strings.TrimSpace(version) == "" {
		version = "0.1.0-dev"
	}
	uninstaller := filepath.Join(installDir, "fencepost-setup.exe")
	uninstallCmd := `"` + uninstaller + `" -uninstall -yes`
	icon := filepath.Join(installDir, "fencepost-tray.exe")
	if !fileExists(icon) {
		icon = filepath.Join(installDir, "fencepost.exe")
	}
	values := map[string]string{
		"DisplayName":          "Fencepost",
		"DisplayVersion":       version,
		"Publisher":            "Fencepost",
		"InstallLocation":      installDir,
		"UninstallString":      uninstallCmd,
		"QuietUninstallString": uninstallCmd,
		"DisplayIcon":          icon,
	}
	for name, value := range values {
		if err := k.SetStringValue(name, value); err != nil {
			return err
		}
	}
	if err := k.SetDWordValue("NoModify", 1); err != nil {
		return err
	}
	return k.SetDWordValue("NoRepair", 1)
}

func uninstallFencepost(installDir string, keepState bool) error {
	return uninstallFencepostTo(installDir, keepState, os.Stdout, true)
}

func uninstallFencepostTo(installDir string, keepState bool, out io.Writer, scheduleRemoval bool) error {
	return uninstallFencepostProgress(installDir, keepState, out, scheduleRemoval, nil)
}

func stopLingeringProcesses() {
	for _, proc := range []string{
		"fencepost-tray.exe",
		"fencepostd.exe",
		"fencepost-connector.exe",
		"fencepost-control.exe",
		"fencepost-console.exe",
		"fencepost.exe",
	} {
		_ = runQuiet("taskkill.exe", "/F", "/T", "/IM", proc)
	}
}

func removeFirewallRules(out io.Writer) {
	if err := runQuiet("netsh.exe", "advfirewall", "firewall", "delete", "rule", "name=Fencepost UDP 41820"); err == nil {
		fmt.Fprintln(out, "  removed Windows Firewall rule Fencepost UDP 41820")
	}
	_ = runHiddenPowerShell("Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -like 'Fencepost*' } | Remove-NetFirewallRule -ErrorAction SilentlyContinue")
}

func removeNRPTRulesAndFlushDNS(out io.Writer) {
	script := "$ErrorActionPreference='SilentlyContinue'\n" +
		"$rules = Get-DnsClientNrptRule | Where-Object { $_.Comment -eq 'Fencepost' }\n" +
		"if ($rules) { $rules | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue; Write-Output 'removed' }\n" +
		"exit 0"
	if res, err := runHiddenPowerShellOut(script); err == nil && strings.Contains(res, "removed") {
		fmt.Fprintln(out, "  removed Windows NRPT split-DNS rules")
	} else if err != nil {
		fmt.Fprintln(out, "warning: removing NRPT split-DNS rules:", err)
	}
	_ = runQuiet("ipconfig.exe", "/flushdns")
}

func runHiddenPowerShell(script string) error {
	_, err := runHiddenPowerShellOut(script)
	return err
}

func runHiddenPowerShellOut(script string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("powershell: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

func collectStateDirs() []string {
	candidates := []string{
		client.DefaultStateDir(),
	}
	if pd := strings.TrimSpace(os.Getenv("ProgramData")); pd != "" {
		candidates = append(candidates, filepath.Join(pd, "Fencepost"))
	}
	if appData := strings.TrimSpace(os.Getenv("APPDATA")); appData != "" {
		candidates = append(candidates, filepath.Join(appData, "fencepost"))
	}
	if localAppData := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); localAppData != "" {
		candidates = append(candidates, filepath.Join(localAppData, "fencepost"))
	}
	seen := make(map[string]bool, len(candidates))
	out := make([]string, 0, len(candidates))
	for _, c := range candidates {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		clean := filepath.Clean(c)
		key := strings.ToLower(clean)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, clean)
	}
	return out
}

func cleanupTempArtifactsIn(tempDir, selfExe string) int {
	cleanSelf := ""
	if strings.TrimSpace(selfExe) != "" {
		cleanSelf = strings.ToLower(filepath.Clean(selfExe))
	}
	patterns := []string{
		"fencepost-setup-*",
		"fencepost-download-*.zip",
		"fencepost-wintun-*",
	}
	removed := 0
	for _, pat := range patterns {
		matches, err := filepath.Glob(filepath.Join(tempDir, pat))
		if err != nil {
			continue
		}
		for _, m := range matches {
			cm := strings.ToLower(filepath.Clean(m))
			if cleanSelf != "" && (cm == cleanSelf || strings.HasPrefix(cleanSelf, cm+string(os.PathSeparator))) {
				continue
			}
			if err := os.RemoveAll(m); err == nil {
				removed++
			}
		}
	}
	return removed
}

func isPathWithinDir(path, dir string) bool {
	if strings.TrimSpace(path) == "" || strings.TrimSpace(dir) == "" {
		return false
	}
	p := strings.ToLower(filepath.Clean(path))
	d := strings.ToLower(filepath.Clean(dir))
	if p == d {
		return true
	}
	if !strings.HasSuffix(d, string(os.PathSeparator)) {
		d += string(os.PathSeparator)
	}
	return strings.HasPrefix(p, d)
}

func removeInstallDirNow(installDir, selfExe string) (needsDeferred bool, err error) {
	cleanDir := filepath.Clean(installDir)
	if !dirExists(cleanDir) {
		return false, nil
	}
	if isPathWithinDir(selfExe, cleanDir) {
		cleanSelf := strings.ToLower(filepath.Clean(selfExe))
		entries, readErr := os.ReadDir(cleanDir)
		if readErr != nil {
			return true, readErr
		}
		for _, e := range entries {
			entryPath := filepath.Join(cleanDir, e.Name())
			if strings.ToLower(filepath.Clean(entryPath)) == cleanSelf {
				continue
			}
			if rmErr := os.RemoveAll(entryPath); rmErr != nil {
				err = rmErr
			}
		}
		return true, err
	}
	for attempt := 0; attempt < 3; attempt++ {
		if err = os.RemoveAll(cleanDir); err == nil || os.IsNotExist(err) {
			return false, nil
		}
		time.Sleep(300 * time.Millisecond)
	}
	return true, err
}

func deregisterFromControlPlane(stateDir string, out io.Writer) {
	paths := client.Paths(stateDir)
	cfg, err := client.LoadConfig(paths.ConfigPath)
	if err != nil || cfg == nil || !cfg.Enrolled || cfg.ControlURL == "" || cfg.TenantID == "" || cfg.NodeID == "" {
		return
	}
	id, err := keys.Load(paths.KeysPath)
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err = client.New(cfg.ControlURL, id).DeleteNode(ctx, cfg.TenantID, cfg.NodeID)
	if err == nil {
		fmt.Fprintf(out, "  deregistered node %s (%s) from control plane\n", cfg.Hostname, cfg.NodeID)
		return
	}
	var apiErr *api.Error
	if errors.As(err, &apiErr) && (apiErr.Status == http.StatusNotFound || apiErr.Code == "node_not_found") {
		fmt.Fprintf(out, "  node %s already removed from control plane\n", cfg.NodeID)
		return
	}
	fmt.Fprintf(out, "warning: could not deregister node %s from control plane: %v\n", cfg.NodeID, err)
}

func uninstallFencepostProgress(installDir string, keepState bool, out io.Writer, scheduleRemoval bool, onProgress func(step, pct int, label string)) error {
	reportProgress(onProgress, 0, 20, "Stopping Fencepost processes and service...")
	cliExe := filepath.Join(installDir, "fencepost.exe")
	if fileExists(cliExe) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		cmd := exec.CommandContext(ctx, cliExe, "down")
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		_ = cmd.Run()
		cancel()
	}
	stopTrayApp(5 * time.Second)
	if queryOut, err := runQuietOut("sc.exe", "query", serviceName); err == nil {
		if err := stopServiceAndWait(serviceName, 15*time.Second); err != nil {
			fmt.Fprintln(out, "warning: stopping service:", err)
		}
		stopLingeringProcesses()
		reportProgress(onProgress, 1, 45, "Removing service, firewall, and DNS rules...")
		if _, err := runQuietOut("sc.exe", "delete", serviceName); err != nil {
			fmt.Fprintln(out, "warning: deleting service:", err)
		} else {
			fmt.Fprintln(out, "  removed service", serviceName)
		}
	} else {
		stopLingeringProcesses()
		reportProgress(onProgress, 1, 45, "Removing service, firewall, and DNS rules...")
		if !strings.Contains(queryOut, "1060") && !strings.Contains(strings.ToLower(queryOut), "does not exist") {
			fmt.Fprintln(out, "warning: querying service:", err)
		}
	}
	removeFirewallRules(out)
	removeNRPTRulesAndFlushDNS(out)

	reportProgress(onProgress, 2, 75, "Cleaning PATH, registry, state, and temp files...")
	if err := removeMachinePath(installDir); err != nil {
		fmt.Fprintln(out, "warning: removing PATH / environment entries:", err)
	} else {
		fmt.Fprintln(out, "  cleaned PATH and legacy environment entries")
	}
	if err := removeTrayAutoStart(); err != nil && err != registry.ErrNotExist {
		fmt.Fprintln(out, "warning: removing tray auto-start:", err)
	} else if err == nil {
		fmt.Fprintln(out, "  removed taskbar tray indicator auto-start")
	}
	removedApps := false
	for _, keyPath := range []string{uninstallKeyPath, uninstallWow64Key} {
		if err := registry.DeleteKey(registry.LOCAL_MACHINE, keyPath); err == nil {
			removedApps = true
		} else if err != registry.ErrNotExist {
			fmt.Fprintln(out, "warning: removing Add/Remove Programs entry:", keyPath, err)
		}
	}
	if removedApps {
		fmt.Fprintln(out, "  removed Windows Settings > Apps entry")
	}
	if !keepState {
		deregisterFromControlPlane(client.DefaultStateDir(), out)
		for _, dir := range collectStateDirs() {
			if !dirExists(dir) && !fileExists(dir) {
				continue
			}
			if err := os.RemoveAll(dir); err != nil {
				fmt.Fprintln(out, "warning: removing Fencepost state:", dir, err)
			} else {
				fmt.Fprintln(out, "  removed Fencepost state:", dir)
			}
		}
	}
	selfExe, _ := os.Executable()
	if n := cleanupTempArtifactsIn(os.TempDir(), selfExe); n > 0 {
		fmt.Fprintf(out, "  removed %d temporary installer item(s)\n", n)
	}

	reportProgress(onProgress, 3, 95, "Removing install directory...")
	needsDeferred, rmErr := removeInstallDirNow(installDir, selfExe)
	if rmErr != nil {
		fmt.Fprintln(out, "warning: removing install directory:", rmErr)
	}
	if !needsDeferred {
		fmt.Fprintln(out, "  removed install directory:", installDir)
	} else if scheduleRemoval {
		if err := scheduleInstallDirRemoval(installDir); err != nil {
			return fmt.Errorf("schedule removal of %s: %w", installDir, err)
		}
		fmt.Fprintln(out, "  scheduled removal of remaining install directory:", installDir)
	}
	reportProgress(onProgress, 3, 100, "Uninstall complete")
	return nil
}

func removePathFromKey(root registry.Key, keyPath, dir string) (bool, error) {
	k, err := registry.OpenKey(root, keyPath, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		if err == registry.ErrNotExist {
			return false, nil
		}
		return false, err
	}
	defer k.Close()
	cur, _, err := k.GetStringValue("Path")
	if err != nil {
		if err == registry.ErrNotExist {
			return false, nil
		}
		return false, err
	}
	parts := strings.Split(cur, ";")
	kept := make([]string, 0, len(parts))
	changed := false
	for _, part := range parts {
		if strings.EqualFold(strings.TrimSpace(part), strings.TrimSpace(dir)) {
			changed = true
			continue
		}
		if strings.TrimSpace(part) != "" {
			kept = append(kept, part)
		}
	}
	if !changed {
		return false, nil
	}
	if err := k.SetExpandStringValue("Path", strings.Join(kept, ";")); err != nil {
		return false, err
	}
	return true, nil
}

func deleteEnvValueIn(root registry.Key, keyPath, name string) (bool, error) {
	k, err := registry.OpenKey(root, keyPath, registry.SET_VALUE)
	if err != nil {
		if err == registry.ErrNotExist {
			return false, nil
		}
		return false, err
	}
	defer k.Close()
	if err := k.DeleteValue(name); err != nil {
		if err == registry.ErrNotExist {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

func removeMachinePath(dir string) error {
	var firstErr error
	anyChanged := false

	changed, err := removePathFromKey(registry.LOCAL_MACHINE, machineEnvKeyPath, dir)
	if err != nil {
		firstErr = err
	} else if changed {
		anyChanged = true
	}
	if changed, err := removePathFromKey(registry.CURRENT_USER, userEnvKeyPath, dir); err == nil && changed {
		anyChanged = true
	}
	if changed, err := deleteEnvValueIn(registry.LOCAL_MACHINE, machineEnvKeyPath, legacyPathEnvName); err == nil && changed {
		anyChanged = true
	}
	if anyChanged {
		broadcastEnvironmentChange()
	}
	return firstErr
}

func removeTrayAutoStart() error {
	var lastErr error
	removed := false
	for _, root := range []registry.Key{registry.LOCAL_MACHINE, registry.CURRENT_USER} {
		k, err := registry.OpenKey(root, trayRunKeyPath, registry.SET_VALUE)
		if err != nil {
			if err != registry.ErrNotExist {
				lastErr = err
			}
			continue
		}
		if derr := k.DeleteValue(trayRunValueName); derr == nil {
			removed = true
		} else if derr != registry.ErrNotExist {
			lastErr = derr
		}
		_ = k.Close()
	}
	if removed {
		return nil
	}
	if lastErr != nil {
		return lastErr
	}
	return registry.ErrNotExist
}

func buildInstallDirRemovalCmd(dir string) string {
	quoted := `"` + strings.ReplaceAll(filepath.Clean(dir), `"`, `""`) + `"`
	return fmt.Sprintf(`for /L %%i in (1,1,15) do @(rmdir /s /q %s 2>NUL & if not exist %s exit /b 0 & ping -n 2 127.0.0.1 >NUL)`, quoted, quoted)
}

func scheduleInstallDirRemoval(dir string) error {
	// Run cmd.exe from %TEMP% so it never holds a working-directory handle
	// inside installDir (which would prevent rmdir from deleting the folder).
	cmd := exec.Command("cmd.exe", "/C", buildInstallDirRemovalCmd(dir))
	cmd.Dir = os.TempDir()
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: windows.CREATE_NEW_PROCESS_GROUP | windows.DETACHED_PROCESS,
	}
	return cmd.Start()
}

func stopServiceAndWait(name string, timeout time.Duration) error {
	out, err := runQuietOut("sc.exe", "query", name)
	if err != nil {
		// Service does not exist yet (ERROR 1060).
		if strings.Contains(out, "1060") || strings.Contains(strings.ToLower(out), "does not exist") {
			return nil
		}
		return err
	}
	if strings.Contains(strings.ToUpper(out), "STOPPED") {
		return nil
	}
	_ = runQuiet("sc.exe", "stop", name)
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		qout, qerr := runQuietOut("sc.exe", "query", name)
		if qerr != nil {
			if strings.Contains(qout, "1060") || strings.Contains(strings.ToLower(qout), "does not exist") {
				return nil
			}
		} else if strings.Contains(strings.ToUpper(qout), "STOPPED") {
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return fmt.Errorf("timed out waiting for service %s to stop", name)
}

func waitForPipe(pipePath string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	var lastErr error
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		conn, err := winio.DialPipeContext(ctx, pipePath)
		cancel()
		if err == nil {
			_ = conn.Close()
			return nil
		}
		lastErr = err
		time.Sleep(200 * time.Millisecond)
	}
	return fmt.Errorf("timed out waiting for %s: %w", pipePath, lastErr)
}

func installService(daemonExe string) error {
	binPath := `"` + daemonExe + `"`
	if _, err := runQuietOut("sc.exe", "query", serviceName); err == nil {
		if err := stopServiceAndWait(serviceName, 15*time.Second); err != nil {
			return err
		}
		if _, err := runQuietOut("sc.exe", "config", serviceName, "binPath=", binPath, "start=", "auto"); err != nil {
			return err
		}
	} else {
		if _, err := runQuietOut("sc.exe", "create", serviceName, "binPath=", binPath, "start=", "auto"); err != nil {
			return err
		}
	}
	_, _ = runQuietOut("sc.exe", "description", serviceName, "Fencepost mesh VPN background service")
	if _, err := runQuietOut("sc.exe", "start", serviceName); err != nil {
		// Already running after config is fine; otherwise report.
		out, qerr := runQuietOut("sc.exe", "query", serviceName)
		if qerr != nil || !strings.Contains(strings.ToUpper(out), "RUNNING") {
			return err
		}
	}
	return nil
}

func runInteractive(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin
	return cmd.Run()
}

func runQuiet(name string, args ...string) error {
	_, err := runQuietOut(name, args...)
	return err
}

func runQuietOut(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

func trayAutoStartCommand(exePath string) string {
	return `"` + filepath.Clean(exePath) + `"`
}

func registerTrayAutoStart(exePath string) error {
	return registerTrayAutoStartIn(registry.LOCAL_MACHINE, trayRunKeyPath, exePath)
}

func registerTrayAutoStartIn(root registry.Key, keyPath, exePath string) error {
	k, _, err := registry.CreateKey(root, keyPath, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	return k.SetStringValue(trayRunValueName, trayAutoStartCommand(exePath))
}

func stopTrayApp(timeout time.Duration) {
	className, err := windows.UTF16PtrFromString(trayWindowClass)
	if err == nil {
		grace := 2 * time.Second
		if timeout > 0 && timeout < grace {
			grace = timeout
		}
		deadline := time.Now().Add(grace)
		for time.Now().Before(deadline) {
			hwnd, _, _ := procFindWindowW.Call(uintptr(unsafe.Pointer(className)), 0)
			if hwnd == 0 {
				break
			}
			_, _, _ = procPostMessageW.Call(hwnd, wmClose, 0, 0)
			time.Sleep(150 * time.Millisecond)
		}
	}
	// Fallback: ensure any lingering or console-less instance releases its exe handle.
	_ = runQuiet("taskkill.exe", "/IM", "fencepost-tray.exe", "/F")
	time.Sleep(200 * time.Millisecond)
}

func startTrayApp(exePath string) (bool, error) {
	shellHwnd, _, _ := procGetShellWindow.Call()
	if shellHwnd == 0 {
		// No interactive desktop shell (for example Session 0 / headless SSH);
		// HKLM Run will launch the indicator when a user signs in.
		return false, nil
	}
	if err := launchWithShellToken(windows.Handle(shellHwnd), exePath); err == nil {
		return true, nil
	}
	cmd := exec.Command(exePath)
	cmd.Dir = filepath.Dir(exePath)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: windows.CREATE_NEW_PROCESS_GROUP | windows.DETACHED_PROCESS,
	}
	if err := cmd.Start(); err != nil {
		return false, err
	}
	return true, nil
}

func launchWithShellToken(shellHwnd windows.Handle, exePath string) error {
	var pid uint32
	_, _, _ = procGetWindowThreadProcessId.Call(uintptr(shellHwnd), uintptr(unsafe.Pointer(&pid)))
	if pid == 0 {
		return fmt.Errorf("could not determine shell process id")
	}
	hProc, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION, false, pid)
	if err != nil {
		hProc, err = windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
		if err != nil {
			return err
		}
	}
	defer windows.CloseHandle(hProc)

	var hToken windows.Token
	if err := windows.OpenProcessToken(hProc, windows.TOKEN_DUPLICATE|windows.TOKEN_QUERY|windows.TOKEN_ASSIGN_PRIMARY, &hToken); err != nil {
		return err
	}
	defer hToken.Close()

	var hPrimary windows.Token
	if err := windows.DuplicateTokenEx(
		hToken,
		windows.MAXIMUM_ALLOWED,
		nil,
		windows.SecurityImpersonation,
		windows.TokenPrimary,
		&hPrimary,
	); err != nil {
		return err
	}
	defer hPrimary.Close()

	appPtr, err := windows.UTF16PtrFromString(exePath)
	if err != nil {
		return err
	}
	cmdPtr, err := windows.UTF16PtrFromString(trayAutoStartCommand(exePath))
	if err != nil {
		return err
	}
	cwdPtr, err := windows.UTF16PtrFromString(filepath.Dir(exePath))
	if err != nil {
		return err
	}

	var si windows.StartupInfo
	si.Cb = uint32(unsafe.Sizeof(si))
	var pi windows.ProcessInformation
	r, _, callErr := procCreateProcessWithTokenW.Call(
		uintptr(hPrimary),
		0,
		uintptr(unsafe.Pointer(appPtr)),
		uintptr(unsafe.Pointer(cmdPtr)),
		windows.CREATE_NEW_PROCESS_GROUP|windows.DETACHED_PROCESS,
		0,
		uintptr(unsafe.Pointer(cwdPtr)),
		uintptr(unsafe.Pointer(&si)),
		uintptr(unsafe.Pointer(&pi)),
	)
	if r == 0 {
		return fmt.Errorf("CreateProcessWithTokenW: %w", callErr)
	}
	_ = windows.CloseHandle(pi.Thread)
	_ = windows.CloseHandle(pi.Process)
	return nil
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "\nERROR: "+format+"\n", args...)
	os.Exit(1)
}
