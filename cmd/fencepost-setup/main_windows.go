//go:build windows

// Command fencepost-setup is the interactive Windows installer for Fencepost.
package main

import (
	"archive/zip"
	"bufio"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const defaultInstallDir = `C:\Program Files\Fencepost`

func main() {
	fs := flag.NewFlagSet("fencepost-setup", flag.ContinueOnError)
	zipPath := fs.String("zip", "", "local fencepost Windows zip (optional)")
	wintunPath := fs.String("wintun", "", "local wintun.dll (optional; downloaded when absent)")
	baseURL := fs.String("base-url", envOr("FENCEPOST_RELEASE_BASE_URL", "https://github.com/radryc/fencepost/releases/latest/download"), "release download base URL")
	version := fs.String("version", envOr("FENCEPOST_VERSION", "0.1.0-dev"), "release version")
	inviteFlag := fs.String("invite", "", "invite link (skips the invite prompt)")
	yes := fs.Bool("yes", false, "install without the confirmation prompt")
	if err := fs.Parse(os.Args[1:]); err != nil {
		os.Exit(2)
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		fmt.Println("Fencepost setup needs Administrator rights; requesting elevation...")
		if err := elevate(); err != nil {
			fmt.Fprintln(os.Stderr, "could not elevate:", err)
			fmt.Fprintln(os.Stderr, "Right-click fencepost-setup.exe and choose 'Run as administrator'.")
			os.Exit(1)
		}
		return
	}
	fmt.Println("Fencepost Windows setup")
	fmt.Println("-----------------------")
	installDir := defaultInstallDir
	if !*yes {
		if !confirm(fmt.Sprintf("Install/update Fencepost to %s, install the Windows service, PATH entry, and firewall rule? [Y/n]: ", installDir), true) {
			fmt.Println("Aborted.")
			return
		}
	}

	exeDir := executableDir()
	payloadDir, tmpZip, err := locatePayload(exeDir, *zipPath, *version, *baseURL)
	if err != nil {
		fatalf("%v", err)
	}
	if tmpZip != "" {
		defer os.RemoveAll(tmpZip)
	}
	wintunDll, err := locateWintun(exeDir, payloadDir, *wintunPath)
	if err != nil {
		fatalf("%v", err)
	}

	if err := os.MkdirAll(installDir, 0o755); err != nil {
		fatalf("create %s: %v", installDir, err)
	}
	// Stop an existing service before replacing binaries.
	_ = runQuiet("sc.exe", "stop", "FencepostService")
	time.Sleep(500 * time.Millisecond)

	for _, name := range []string{"fencepost.exe", "fencepostd.exe", "fencepost-control.exe", "fencepost-tray.exe", "fencepost-connector.exe"} {
		src := filepath.Join(payloadDir, name)
		if _, err := os.Stat(src); err != nil {
			if name == "fencepost.exe" || name == "fencepostd.exe" {
				fatalf("required file missing from installer payload: %s", src)
			}
			continue
		}
		if err := copyFile(src, filepath.Join(installDir, name)); err != nil {
			fatalf("install %s: %v", name, err)
		}
		fmt.Println("  installed", filepath.Join(installDir, name))
	}
	if err := copyFile(wintunDll, filepath.Join(installDir, "wintun.dll")); err != nil {
		fatalf("install wintun.dll: %v", err)
	}
	fmt.Println("  installed", filepath.Join(installDir, "wintun.dll"))

	if err := addMachinePath(installDir); err != nil {
		fmt.Fprintln(os.Stderr, "warning: could not update machine PATH:", err)
	} else {
		fmt.Println("  added to machine PATH:", installDir)
	}

	daemonExe := filepath.Join(installDir, "fencepostd.exe")
	if err := installService(daemonExe); err != nil {
		fatalf("install Windows service: %v", err)
	}
	fmt.Println("  installed and started service FencepostService")

	if _, err := runQuietOut("netsh.exe", "advfirewall", "firewall", "add", "rule",
		"name=Fencepost UDP 41820", "dir=in", "action=allow", "protocol=UDP", "localport=41820"); err != nil {
		fmt.Fprintln(os.Stderr, "warning: could not add Windows Firewall UDP 41820 rule:", err)
	} else {
		fmt.Println("  allowed inbound UDP 41820 in Windows Firewall")
	}

	invite := strings.TrimSpace(*inviteFlag)
	if invite == "" {
		fmt.Print("\nPaste your Fencepost/Strata invite link (leave blank to skip enrollment): ")
		invite = strings.TrimSpace(readLine())
	}
	if invite != "" {
		fencepostExe := filepath.Join(installDir, "fencepost.exe")
		fmt.Println("\n==> Enrolling this device")
		if err := runInteractive(fencepostExe, "join", invite); err != nil {
			fmt.Fprintln(os.Stderr, "warning: enrollment failed:", err)
			fmt.Fprintln(os.Stderr, "You can retry later with: fencepost join \"<invite-link>\"")
		} else {
			_ = runInteractive(fencepostExe, "status")
		}
	} else {
		fmt.Println("\nSkipped enrollment. Later run in a new PowerShell: fencepost join \"<invite-link>\"")
	}
	fmt.Println("\nDone. Open a new PowerShell and try: fencepost status | fencepost doctor")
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
	reader := bufio.NewReader(os.Stdin)
	line, _ := reader.ReadString('\n')
	return strings.TrimSpace(line)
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
		fmt.Println("  downloading", url)
		tmp, err := downloadTemp(url)
		if err != nil {
			return "", "", fmt.Errorf("payload zip not found next to setup.exe and download failed: %w", err)
		}
		z = tmp
	}
	dir, err := os.MkdirTemp("", "fencepost-setup-*")
	if err != nil {
		return "", "", err
	}
	if err := unzip(z, dir); err != nil {
		os.RemoveAll(dir)
		return "", "", fmt.Errorf("extract %s: %w", z, err)
	}
	// If the zip contains a single top-level directory, use it.
	entries, _ := os.ReadDir(dir)
	if len(entries) == 1 && entries[0].IsDir() {
		dir = filepath.Join(dir, entries[0].Name())
	}
	return dir, dir, nil
}

func locateWintun(exeDir, payloadDir, explicit string) (string, error) {
	candidates := []string{
		explicit,
		filepath.Join(exeDir, "wintun.dll"),
		filepath.Join(payloadDir, "wintun.dll"),
		filepath.Join(exeDir, "bin", archName(), "wintun.dll"),
		filepath.Join(exeDir, "wintun", "bin", archName(), "wintun.dll"),
	}
	for _, c := range candidates {
		if c != "" && fileExists(c) {
			return c, nil
		}
	}
	url := envOr("FENCEPOST_WINTUN_URL", "https://www.wintun.net/builds/wintun-0.14.1.zip")
	fmt.Println("  wintun.dll not found locally; downloading", url)
	tmp, err := downloadTemp(url)
	if err != nil {
		return "", fmt.Errorf("wintun.dll is required for the Windows TUN device; copy wintun.dll next to setup.exe or pass -wintun <path>: %w", err)
	}
	dir, err := os.MkdirTemp("", "fencepost-wintun-*")
	if err != nil {
		os.Remove(tmp)
		return "", err
	}
	defer os.RemoveAll(dir)
	if err := unzip(tmp, dir); err != nil {
		os.Remove(tmp)
		return "", err
	}
	os.Remove(tmp)
	for _, c := range []string{
		filepath.Join(dir, "bin", archName(), "wintun.dll"),
		filepath.Join(dir, archName(), "wintun.dll"),
		filepath.Join(dir, "wintun.dll"),
	} {
		if fileExists(c) {
			// Copy to a stable temp file before deleting dir.
			dst := filepath.Join(os.TempDir(), "fencepost-wintun-"+archName()+".dll")
			if err := copyFile(c, dst); err != nil {
				return "", err
			}
			return dst, nil
		}
	}
	return "", fmt.Errorf("wintun.dll not found inside %s", url)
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

func addMachinePath(dir string) error {
	const keyPath = `SYSTEM\CurrentControlSet\Control\Session Manager\Environment`
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, keyPath, registry.QUERY_VALUE|registry.SET_VALUE)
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
	// Best-effort broadcast of environment change.
	_ = exec.Command("setx.exe", "FENCEPOST_PATH_UPDATED", "1", "/M").Run()
	return nil
}

func installService(daemonExe string) error {
	binPath := `"` + daemonExe + `"`
	if _, err := runQuietOut("sc.exe", "query", "FencepostService"); err == nil {
		_ = runQuiet("sc.exe", "stop", "FencepostService")
		time.Sleep(700 * time.Millisecond)
		if _, err := runQuietOut("sc.exe", "config", "FencepostService", "binPath=", binPath, "start=", "auto"); err != nil {
			return err
		}
	} else {
		if _, err := runQuietOut("sc.exe", "create", "FencepostService", "binPath=", binPath, "start=", "auto"); err != nil {
			return err
		}
	}
	_, _ = runQuietOut("sc.exe", "description", "FencepostService", "Fencepost mesh VPN background service")
	if _, err := runQuietOut("sc.exe", "start", "FencepostService"); err != nil {
		// Already running after config is fine; otherwise report.
		out, qerr := runQuietOut("sc.exe", "query", "FencepostService")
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
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "\nERROR: "+format+"\n", args...)
	os.Exit(1)
}
