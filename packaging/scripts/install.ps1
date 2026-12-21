# Install Fencepost on Windows 10/11 from a release base URL.
# Set $env:FENCEPOST_RELEASE_BASE_URL to override the download mirror.
$ErrorActionPreference = "Stop"
$baseUrl = if ($env:FENCEPOST_RELEASE_BASE_URL) { $env:FENCEPOST_RELEASE_BASE_URL } else { "https://github.com/radryc/fencepost/releases/latest/download" }
$msi = Join-Path $env:TEMP "fencepost-0.1.0-amd64.msi"
Invoke-WebRequest -Uri "$baseUrl/fencepost-0.1.0-amd64.msi" -OutFile $msi
Start-Process msiexec.exe -Wait -ArgumentList "/i `"$msi`" /qn /norestart"
Write-Host "Fencepost installed. Run: fencepost up   (or fencepost join <invite-link>)"
