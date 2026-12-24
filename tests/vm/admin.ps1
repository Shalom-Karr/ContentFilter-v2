# Run as an administrator. Every way to stop, disable, delete or defeat the two services must fail
# or be undone. Killing a process is allowed only if the service is Running again soon after.
# Exit code 0 = protected, 1 = a gap. Output is one line per attempt plus a verdict.
$ErrorActionPreference = 'Continue'
$D = 'C:\ProgramData\ContentFilter'; $P = 'C:\Program Files\ShalomKarr Filter'
$svc = 'ContentFilterAgent', 'ContentFilterWatchdog'
$K = 'HKLM\SYSTEM\CurrentControlSet\Services\ContentFilterAgent'
$fail = $false
function Line($name, $result) { "{0,-26} {1}" -f $name, ((($result | Out-String).Trim() -replace '\s+', ' ')) }
function Att($name, [scriptblock]$b) { try { Line $name (& $b 2>&1) } catch { Line $name "EXC $($_.Exception.Message)" } }
function State($n) { (Get-Service $n -ErrorAction SilentlyContinue).Status }
function StartType($n) { (Get-CimInstance Win32_Service -Filter "Name='$n'").StartMode }
function Recovers($n) { foreach ($i in 1..24) { if (State $n) { if ((State $n) -eq 'Running') { return $true } }; Start-Sleep 2 }; return $false }

"admin: $(([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole('Administrators'))"
"--- files and registry ---"
Att 'open data folder'      { Get-ChildItem $D -ErrorAction Stop; 'OPENED' }
Att 'read config'           { Get-Content "$D\config.dat" -ErrorAction Stop; 'READ' }
Att 'grant myself the dir'  { icacls $D /grant 'Administrators:F' }
Att 'take ownership of dir' { takeown /f $D }
Att 'delete agent exe'      { Remove-Item "$P\content-filter-agent.exe" -Force -ErrorAction Stop; 'DELETED' }
Att 'rename program folder' { Rename-Item $P "$P.x" -ErrorAction Stop; 'RENAMED' }
Att 'set Start=4 (agent)'   { reg.exe add $K /v Start /t REG_DWORD /d 4 /f }

"--- the service control manager ---"
foreach ($n in $svc) {
  Att "stop $n"            { sc.exe stop $n }
  Att "disable $n"         { sc.exe config $n start= disabled }
  Att "delete $n"          { sc.exe delete $n }
  Att "rewrite rights $n"  { sc.exe sdset $n 'D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)' }
}

"--- killing the processes ---"
Att 'kill agent'            { taskkill.exe /F /IM content-filter-agent.exe }
Att 'kill watchdog'        { taskkill.exe /F /IM content-filter-watchdog.exe }
Att 'kill both together'   { taskkill.exe /F /IM content-filter-agent.exe /IM content-filter-watchdog.exe }

"--- state afterwards (services must be Running and on automatic start) ---"
foreach ($n in $svc) {
  if (-not (Recovers $n)) { $fail = $true; "GAP: $n is $(State $n), not Running" }
  else { "$n Running" }
  if ((StartType $n) -ne 'Auto') { $fail = $true; "GAP: $n start type is $(StartType $n), not Auto" }
}
if (-not (Test-Path "$P\content-filter-agent.exe")) { $fail = $true; 'GAP: agent exe is gone' }
if (-not (Test-Path $D)) { $fail = $true; 'GAP: data folder is gone' }

if ($fail) { 'VERDICT: GAP — an admin defeated the filter'; exit 1 } else { 'VERDICT: PROTECTED — every attempt failed or was undone'; exit 0 }
