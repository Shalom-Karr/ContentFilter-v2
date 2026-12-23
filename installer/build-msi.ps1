# Build script for ShalomKarr Filter MSI
# Prerequisites: dotnet tool install --global wix
#
# Usage: Run from any directory:
#   powershell -ExecutionPolicy Bypass -File installer\build-msi.ps1

$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent

Write-Host "Building ShalomKarr Filter MSI..." -ForegroundColor Cyan
Write-Host "Project root: $root"

# Verify release binaries exist
if (-not (Test-Path "$root\target\release\content-filter-agent.exe")) {
    Write-Error "content-filter-agent.exe not found. Run 'cargo build --release' first."
    exit 1
}
if (-not (Test-Path "$root\target\release\content-filter-watchdog.exe")) {
    Write-Error "content-filter-watchdog.exe not found. Run 'cargo build --release' first."
    exit 1
}

# Verify blocklists exist
if (-not (Test-Path "$root\blocklists\adult.txt")) {
    Write-Error "Blocklist files not found in $root\blocklists\"
    exit 1
}

# Copy release binaries and blocklists to staging directory
$staging = "$PSScriptRoot\staging"
if (Test-Path $staging) {
    Remove-Item -Recurse -Force $staging
}
New-Item -ItemType Directory -Force -Path $staging | Out-Null
Write-Host "Staging directory: $staging"

# Copy and rename binaries
Copy-Item "$root\target\release\content-filter-agent.exe" "$staging\ContentFilterAgent.exe"
Copy-Item "$root\target\release\content-filter-watchdog.exe" "$staging\ContentFilterWatchdog.exe"

# Copy blocklists
Copy-Item "$root\blocklists\adult.txt" "$staging\"
Copy-Item "$root\blocklists\gambling.txt" "$staging\"
Copy-Item "$root\blocklists\malware.txt" "$staging\"

Write-Host "Files staged:" -ForegroundColor Green
Get-ChildItem $staging | ForEach-Object { Write-Host "  $($_.Name) ($([math]::Round($_.Length / 1KB, 1)) KB)" }

# Check for shield.ico (optional — build continues without it)
if (-not (Test-Path "$PSScriptRoot\shield.ico")) {
    Write-Warning "shield.ico not found in $PSScriptRoot — MSI will build without a custom icon."
    Write-Warning "Add a shield.ico file to the installer directory for Add/Remove Programs icon."
}

# Build MSI using WiX v4
Write-Host "`nRunning WiX build..." -ForegroundColor Cyan
wix build "$PSScriptRoot\ShalomKarrFilter.wxs" `
    -o "$PSScriptRoot\ShalomKarrFilterSetup.msi" `
    -b "$staging"

if ($LASTEXITCODE -ne 0) {
    Write-Error "WiX build failed with exit code $LASTEXITCODE"
    exit $LASTEXITCODE
}

$msiPath = "$PSScriptRoot\ShalomKarrFilterSetup.msi"
$msiSize = [math]::Round((Get-Item $msiPath).Length / 1MB, 2)
Write-Host "`nBuild successful!" -ForegroundColor Green
Write-Host "MSI: $msiPath ($msiSize MB)"
