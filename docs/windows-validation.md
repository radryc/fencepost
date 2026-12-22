# Windows runtime validation checklist

The Windows daemon, named-pipe IPC, Wintun TUN, NRPT split-DNS, Windows service wrapper, and `fencepost-setup.exe` are built/cross-compiled from Linux. They still need a short run on a real Windows 10/11 machine (or VM) to verify runtime behavior. I do not need interactive access to Windows if you can run this checklist and return the outputs below; a temporary Windows VM/runner with admin access also works.

## Artifacts to copy from Linux

Run from the Fencepost repo:

```bash
./scripts/build-all.sh
```

Copy these to the Windows machine (same directory is easiest):

- `dist/fencepost-setup.exe`
- `dist/fencepost_0.1.0-dev_windows_amd64.zip` (or your `FENCEPOST_VERSION` name)

`fencepost-setup.exe` installs from binaries next to it (inside the extracted zip) or from a sibling zip; if `wintun.dll` is not next to it, it downloads Wintun from `wintun.net` (or pass `-wintun C:\path\to\wintun.dll`).

## 1. Fresh-machine install

Use a clean Windows 10/11 VM snapshot (amd64; repeat once on arm64 only if you have an arm64 machine).

1. Extract the zip, or place `fencepost-setup.exe` and the zip in one folder.
2. Open PowerShell (regular or Administrator is fine; the setup exe asks for UAC elevation).
3. Run:

```powershell
cd C:\path\to\fencepost
.\fencepost-setup.exe
```

Double-clicking `fencepost-setup.exe` (or running it with no arguments) opens
the graphical installer. Paste the join link printed by `./bin/strata up --vpn`
into the **Invite link** field (leave blank to keep an existing enrollment or
join later), optionally toggle the tray indicator, and click **Install /
Update**. The same window has an **Uninstall** button.

The console installer remains available with `-cli`, `-yes`, `-invite`, etc.:

```powershell
.\fencepost-setup.exe -cli
```

Expected CLI prompts/actions:

```text
Fencepost Windows setup
-----------------------
Install/update Fencepost to C:\Program Files\Fencepost, install the Windows service, PATH entry, and firewall rule? [Y/n]:
```

Answer `y`. When prompted:

```text
Paste your Fencepost/Strata invite link (leave blank to skip enrollment):
```

Paste the join link printed by `./bin/strata up --vpn` (or leave blank and join later).

Expected result:
- Files installed in `C:\Program Files\Fencepost` (`fencepost.exe`, `fencepostd.exe`, `fencepost-tray.exe`, `wintun.dll`, `fencepost-setup.exe`).
- Machine `PATH` includes `C:\Program Files\Fencepost`.
- Windows Firewall has an inbound UDP 41820 rule for Fencepost.
- Service `FencepostService` is installed and running.
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` has `FencepostTray` pointing to `C:\Program Files\Fencepost\fencepost-tray.exe`, and the taskbar notification-area indicator is running (unless `-no-tray` was passed).
- If an invite was supplied, enrollment succeeds and `fencepost status` shows connected with an IPv4 address.

## 2. Verify service and CLI

Open a **new** PowerShell (so PATH is refreshed) and run:

```powershell
Get-Service FencepostService
sc.exe qc FencepostService
Get-Process fencepost-tray
Get-ItemPropertyValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name FencepostTray
fencepost version
fencepost status --json
fencepost doctor
```

Expected:
- `FencepostService` is `Running` and `StartType` is `Automatic`.
- `fencepost-tray` is running with a taskbar notification-area icon matching the connection state (green = connected, amber = disconnected/not enrolled, red = error, gray = offline) and a menu offering status, Connect/Disconnect, Sync Now, Copy VPN IP, and PowerShell status/doctor actions.
- `fencepost status --json` shows `enrolled: true`, `connected: true`, a `100.120.x.y` IPv4, peers, and data-plane state.
- `fencepost doctor` has no FAIL items (WARN about missing peers is fine on a one-node mesh).

## 3. Verify Wintun, routes, and NRPT split-DNS

With the service connected/enrolled:

```powershell
Get-NetAdapter | Format-Table Name,InterfaceDescription,Status,ifIndex
Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -like '100.120.*' }
route print -4
Get-DnsClientNrptRule | Format-Table Namespace,NameServers
Resolve-DnsName guardian.strata.local
```

Expected:
- A Wintun adapter (typically named `fp0` / Fencepost) is Up.
- The adapter/interface has the node's `100.120.x.y` address (and the reserved `100.120.0.53` resolver IP).
- IPv4 routes for `100.120.0.0/13` (or per-peer routes when CGNAT overlaps) point at the TUN adapter.
- NRPT rules cover `.fp.internal`, `.strata.local`, `.strata.internal` (and any mesh domains) with DNS server `100.120.0.53`.
- `guardian.strata.local` resolves to the `strata-dev` connector's `100.120.x.y` IP after joining.
- `Invoke-WebRequest http://guardian.strata.local` succeeds from Windows through the VPN.

## 4. Test stop/start and cleanup

```powershell
fencepost down
Get-DnsClientNrptRule | Format-Table Namespace,NameServers
Get-NetAdapter | Where-Object { $_.Name -like 'fp*' }
fencepost up
fencepost status
```

Expected:
- `fencepost down` stops the tunnel/mesh and removes Fencepost NRPT rules, routes, and the TUN adapter.
- `fencepost up` reconnects.

Then test service restart:

```powershell
Restart-Service FencepostService
Start-Sleep -Seconds 3
fencepost status
```

Expected: reconnects using the persisted identity/IP without consuming a new endpoint quota slot.

## 5. Uninstall

The installer registers Fencepost under **Settings > Apps > Installed apps** as well as the standard Windows uninstall registry key. Uninstall from the Windows UI, or run:

```powershell
& 'C:\Program Files\Fencepost\fencepost-setup.exe' -uninstall
```

Pass `-yes` for non-interactive removal and `-keep-state` to preserve
`C:\ProgramData\Fencepost` (keys/enrollment). Uninstall stops the tray and
service, removes the service, firewall rule, machine PATH entry, tray
auto-start, Add/Remove Programs entry, and (unless `-keep-state`) state files.

## 5. Test re-running setup / repair

Run `.\fencepost-setup.exe -yes` again (or with `-invite "<link>"`). Expected:
- Existing service is stopped, binaries replaced, service reconfigured/restarted.
- Same node identity/IP is preserved (do not re-enroll a new node on repair).
- Setup exits successfully with no duplicate firewall rule errors breaking install.

## 6. Negative checks

- Run `fencepost-setup.exe` as a non-admin user and confirm UAC elevation appears or a clear "Run as administrator" message is shown.
- Try an invalid invite link and confirm enrollment reports the control-plane error clearly while the service remains installed/running.
- With invite left blank, confirm the installer completes and prints the `fencepost join` command for later.
- If testing ARM64: use the `arm64` zip/setup and confirm Wintun DLL arch matches (`bin\arm64\wintun.dll`).

## What to send back

Please return:

1. `fencepost version`
2. `fencepost status --json`
3. `fencepost doctor`
4. `Get-Service FencepostService | Format-List *` and `sc.exe qc FencepostService`
5. `Get-NetAdapter | Format-Table Name,InterfaceDescription,Status,ifIndex`
6. `Get-DnsClientNrptRule | Format-Table Namespace,NameServers`
7. `route print -4`
8. Any setup.exe error text or screenshot, plus Windows version/arch (`winver`, `$env:PROCESSOR_ARCHITECTURE`).

Also note whether `fencepost-setup.exe` downloaded Wintun successfully or whether you supplied `wintun.dll` manually, and whether service restart/repair worked.
