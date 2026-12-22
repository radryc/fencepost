# Fencepost Android App

Native Android VPN client for Fencepost built with Kotlin, Jetpack Compose Material 3, Android `VpnService`, and a `gomobile`-bound Go engine (`pkg/mobile` + `gobridge/`) sharing Fencepost's pure-Go WireGuard, `MeshSock`, `MeshDNS`, ACL filter, and PQ-PSK packages.

## Features
- 1-tap `fencepost://` deep-link onboarding with server/tenant confirmation dialog
- Offline invite QR code scanner (CameraX + ZXing, no Play Services required)
- Advanced enrollment with explicit Control URL & Auth Key
- In-TUN split-DNS (`100.120.0.53`) resolving mesh peers, `*.strata.local`, and `*.strata.internal`
- Wi-Fi ↔ cellular roaming hook via `ConnectivityManager.NetworkCallback`
- Live peers list with LAN/WAN/relay path badges, RTT, and on-demand Disco ping
- Strata cluster switcher & Exit Node selector
- Android Quick Settings tile (`Fencepost`)

## Build

1. Build the Go engine AAR (`arm64-v8a` + `x86_64`):
   ```powershell
   .\build-go.ps1
   ```
   (On Linux/macOS: `./build-go.sh`)

2. Build the debug APK and run unit tests:
   ```powershell
   .\gradlew.bat testDebugUnitTest assembleDebug
   ```

3. Install on a connected phone or emulator:
   ```powershell
   adb install -r app\build\outputs\apk\debug\app-debug.apk
   ```
