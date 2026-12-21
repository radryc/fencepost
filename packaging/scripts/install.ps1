# Install Fencepost on Windows 10/11 from a release base URL.
# Set $env:FENCEPOST_RELEASE_BASE_URL to override the download mirror.
$ErrorActionPreference = "Stop"
$baseUrl = if ($env:FENCEPOST_RELEASE_BASE_URL) { $env:FENCEPOST_RELEASE_BASE_URL } else { "https://github.com/radryc/fencepost/releases/latest/download" }
$version = if ($env:FENCEPOST_VERSION) { $env:FENCEPOST_VERSION } else { "0.1.0-dev" }
$setup = Join-Path $env:TEMP "fencepost-setup.exe"
Invoke-WebRequest -Uri "$baseUrl/fencepost-setup.exe" -OutFile $setup
$argsList = @("-base-url", $baseUrl, "-version", $version)
if ($env:FENCEPOST_JOIN_LINK) { $argsList += @("-invite", $env:FENCEPOST_JOIN_LINK, "-yes") }
& $setup @argsList
