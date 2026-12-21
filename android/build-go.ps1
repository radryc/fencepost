$ErrorActionPreference = 'Stop'

$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$Bridge = Join-Path $Root 'gobridge'
$LibsDir = Join-Path $Root 'app\libs'
$OutAar = Join-Path $LibsDir 'fencepost-mobile.aar'

if (-not $env:JAVA_HOME) {
  $candidates = @(
    'C:\Users\radek\.jdks\jbr-21.0.11',
    'C:\Program Files\Android\Android Studio\jbr'
  )
  foreach ($c in $candidates) {
    if (Test-Path (Join-Path $c 'bin\java.exe')) {
      $env:JAVA_HOME = $c
      break
    }
  }
}
if (-not $env:ANDROID_HOME) {
  $env:ANDROID_HOME = Join-Path $env:LOCALAPPDATA 'Android\Sdk'
}
if (-not $env:ANDROID_NDK_HOME) {
  $ndkRoot = Join-Path $env:ANDROID_HOME 'ndk'
  if (Test-Path $ndkRoot) {
    $latest = Get-ChildItem -Path $ndkRoot -Directory | Sort-Object Name -Descending | Select-Object -First 1
    if ($latest) { $env:ANDROID_NDK_HOME = $latest.FullName }
  }
}

Write-Host "JAVA_HOME=$env:JAVA_HOME"
Write-Host "ANDROID_HOME=$env:ANDROID_HOME"
Write-Host "ANDROID_NDK_HOME=$env:ANDROID_NDK_HOME"

if (-not $env:ANDROID_NDK_HOME -or -not (Test-Path $env:ANDROID_NDK_HOME)) {
  throw 'ANDROID_NDK_HOME not found. Install an Android NDK side-by-side package first.'
}

$env:PATH = "$env:JAVA_HOME\bin;$env:USERPROFILE\go\bin;$env:PATH"
if (-not $env:GOTOOLCHAIN) {
  $env:GOTOOLCHAIN = 'go1.26.12'
}
New-Item -ItemType Directory -Force -Path $LibsDir | Out-Null

Push-Location $Bridge
try {
  go mod tidy
  if ($LASTEXITCODE -ne 0) { throw 'go mod tidy failed' }
  gomobile bind -v '-target=android/arm64,android/amd64' '-androidapi=26' '-javapkg=dev.strata.fencepost.mobile' -o $OutAar .
  if ($LASTEXITCODE -ne 0) { throw 'gomobile bind failed' }
  Get-Item $OutAar | Select-Object FullName, Length, LastWriteTime
} finally {
  Pop-Location
}
