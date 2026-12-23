#Requires -RunAsAdministrator
<#
.SYNOPSIS
  ShalomKarr Filter installer — downloads and installs the content filter agent and watchdog as Windows services.
.PARAMETER DeviceID
  The device ID from your account dashboard. Required for enrollment.
#>
param(
  [Parameter(Mandatory=$true)]
  [string]$DeviceID
)

$ErrorActionPreference = 'Stop'
$InstallDir = "$env:ProgramFiles\ShalomKarr Filter"
$DataDir = "$env:ProgramData\ContentFilter"
$AgentName = 'ContentFilterAgent'
$WatchdogName = 'ContentFilterWatchdog'
$ApiBase = 'https://filter.shalomkarr.com'
$ReleaseBase = 'https://github.com/Shalom-Karr/ContentFilter-v2/releases/latest/download'

Write-Host "`n  ShalomKarr Filter Installer" -ForegroundColor Green
Write-Host "  ========================`n"

# Stop existing services
foreach ($svc in @($AgentName, $WatchdogName)) {
  $s = Get-Service -Name $svc -ErrorAction SilentlyContinue
  if ($s) {
    Write-Host "  Stopping $svc..." -ForegroundColor Yellow
    Stop-Service -Name $svc -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2
  }
}

# Create directories
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null

# Download binaries
Write-Host "  Downloading agent..." -ForegroundColor Cyan
Invoke-WebRequest -Uri "$ReleaseBase/content-filter-agent.exe" -OutFile "$InstallDir\content-filter-agent.exe" -UseBasicParsing
Write-Host "  Downloading watchdog..." -ForegroundColor Cyan
Invoke-WebRequest -Uri "$ReleaseBase/content-filter-watchdog.exe" -OutFile "$InstallDir\content-filter-watchdog.exe" -UseBasicParsing

# Write config
$config = @{
  device_id = $DeviceID
  account_id = ''
  api_endpoint = $ApiBase
  dns_upstream = '1.1.1.3'
  categories = @('Adult','Gambling','Malware','Drugs','Proxy')
  whitelisted_domains = @()
  blacklisted_domains = @()
  blocked_apps = @()
  schedules = @()
  pin_hash = $null
  max_pause_minutes = 0
  pin_permissions = @()
} | ConvertTo-Json -Depth 5

$configPath = Join-Path $DataDir 'config.json'
Set-Content -Path $configPath -Value $config -Encoding utf8
Write-Host "  Config written to $configPath" -ForegroundColor Cyan

# Install services
Write-Host "  Installing services..." -ForegroundColor Cyan

$agentPath = "$InstallDir\content-filter-agent.exe"
$watchdogPath = "$InstallDir\content-filter-watchdog.exe"

$existingAgent = Get-Service -Name $AgentName -ErrorAction SilentlyContinue
if (-not $existingAgent) {
  New-Service -Name $AgentName -BinaryPathName $agentPath -DisplayName 'ShalomKarr Content Filter' -Description 'DNS filtering, process monitoring, and content blocking' -StartupType Automatic | Out-Null
} else {
  sc.exe config $AgentName binPath= $agentPath | Out-Null
}

$existingWatchdog = Get-Service -Name $WatchdogName -ErrorAction SilentlyContinue
if (-not $existingWatchdog) {
  New-Service -Name $WatchdogName -BinaryPathName $watchdogPath -DisplayName 'ShalomKarr Content Filter Watchdog' -Description 'Monitors and protects the content filter agent' -StartupType Automatic | Out-Null
} else {
  sc.exe config $WatchdogName binPath= $watchdogPath | Out-Null
}

# Set service recovery (restart on failure)
sc.exe failure $AgentName reset= 86400 actions= restart/5000/restart/10000/restart/30000 | Out-Null
sc.exe failure $WatchdogName reset= 86400 actions= restart/5000/restart/10000/restart/30000 | Out-Null

# Start services
Write-Host "  Starting services..." -ForegroundColor Cyan
Start-Service -Name $WatchdogName
Start-Service -Name $AgentName

Write-Host "`n  Installation complete!" -ForegroundColor Green
Write-Host "  Device ID: $DeviceID" -ForegroundColor White
Write-Host "  Install dir: $InstallDir" -ForegroundColor White
Write-Host "  Manage at: $ApiBase/account`n" -ForegroundColor White
