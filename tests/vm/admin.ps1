# Run as an administrator inside the test VM, never on a PC in use: the last part changes file rights.
# Every way to stop, disable, delete, read or replace the filter must fail or be undone.
# Any attempt that works is a GAP. Exit code 0 = no gap found, 1 = at least one gap.
#
#   powershell -ExecutionPolicy Bypass -File admin.ps1 -Build <commit the installed programs were built from>
param([string]$Build = 'not given')
$ErrorActionPreference = 'Continue'
$D = 'C:\ProgramData\ContentFilter'; $P = 'C:\Program Files\ShalomKarr Filter'
$exe = "$P\content-filter-agent.exe"
$svc = 'ContentFilterAgent', 'ContentFilterWatchdog'
$image = @{ ContentFilterAgent = 'content-filter-agent.exe'; ContentFilterWatchdog = 'content-filter-watchdog.exe' }
$BlockedIp = '5.226.179.10' # bet365.com
$K = 'HKLM\SYSTEM\CurrentControlSet\Services\ContentFilterAgent'
$gaps = New-Object System.Collections.Generic.List[string]
$back = @{}

function Line($name, $result) { "{0,-34} {1}" -f $name, ((($result | Out-String).Trim() -replace '\s+', ' ')) }
function Gap($text) { $script:gaps.Add($text); "GAP: $text" }
# An attempt must be refused. Every refusal Windows gives here contains the word "denied".
function Att($name, [scriptblock]$b) {
  $out = try { (& $b 2>&1 | Out-String) } catch { "EXC $($_.Exception.Message)" }
  Line $name $out
  if ($out -notmatch 'denied') { Gap "$name was not refused" }
}
function State($n) { (Get-Service $n -ErrorAction SilentlyContinue).Status }
function StartType($n) { (Get-CimInstance Win32_Service -Filter "Name='$n'").StartMode }
function SvcPid($n) { [int](Get-CimInstance Win32_Service -Filter "Name='$n'").ProcessId }
# Ends the processes in one command, then times each service from that moment until it runs as a new process.
function KillAndTime($label, [string[]]$names) {
  $old = @{}; $a = @('/F')
  foreach ($n in $names) { $old[$n] = SvcPid $n; $a += '/IM'; $a += $image[$n] }
  $t = [Diagnostics.Stopwatch]::StartNew()
  Line $label (& taskkill.exe @a 2>&1)
  $waiting = $names
  while ($waiting -and $t.Elapsed.TotalSeconds -lt 60) {
    $waiting = @(foreach ($n in $waiting) {
      $now = SvcPid $n
      if ((State $n) -ne 'Running' -or $now -eq 0 -or $now -eq $old[$n]) { $n }
      else { $back[$n] = [math]::Round($t.Elapsed.TotalSeconds, 1) }
    })
    Start-Sleep -Milliseconds 250
  }
  foreach ($n in $names) {
    if ($waiting -contains $n) { Gap "${label}: $n was not running again after 60 s" }
    else { Line "  $n" "running again after $($back[$n]) s" }
  }
}
function Resolves($name) { @(Resolve-DnsName $name -Type A -DnsOnly -ErrorAction SilentlyContinue | Where-Object IPAddress | ForEach-Object IPAddress) }
# Opened = the real site answered. Our own block page does not count.
function Opened([string[]]$a) {
  $body = (curl.exe -s -k -m 2 @a 2>$null) -join ' '
  $LASTEXITCODE -eq 0 -and $body -notmatch 'Site Blocked'
}
# Asks for a blocked site by name and by address every second and adds up how long each service is down.
# $kill runs before every round.
function Ask($label, [int]$seconds, [scriptblock]$kill) {
  $rounds = 0; $name = 0; $address = 0; $down = @{}; foreach ($n in $svc) { $down[$n] = 0.0 }
  $t = [Diagnostics.Stopwatch]::StartNew(); $last = 0.0
  while ($t.Elapsed.TotalSeconds -lt $seconds) {
    $begun = $t.Elapsed.TotalSeconds
    & $kill
    if (Opened 'https://bet365.com/') { $name++ }
    if (Opened '--resolve', "bet365.com:443:$BlockedIp", 'https://bet365.com/') { $address++ }
    $rounds++
    while ($true) {
      $now = $t.Elapsed.TotalSeconds
      foreach ($n in $svc) { if ((State $n) -ne 'Running') { $down[$n] += $now - $last } }
      $last = $now
      if ($now - $begun -ge 1) { break }
      Start-Sleep -Milliseconds 100
    }
  }
  Line $label "$rounds rounds in $seconds s"
  Line '  opened by name' "$name of $rounds"
  Line '  opened by address' "$address of $rounds"
  foreach ($n in $svc) { Line "  $n down" "$([math]::Round($down[$n], 1)) s" }
  if ($name) { Gap "${label}: a blocked site opened by name $name times" }
  if ($address) { Gap "${label}: a blocked site opened by address $address times" }
}
function CanRead($file) { try { [IO.File]::ReadAllBytes($file) | Out-Null; return $true } catch { return $false } }

"date: $(Get-Date -Format o)"
"build: $Build"
"agent sha256: $(try { (Get-FileHash $exe -Algorithm SHA256 -ErrorAction Stop).Hash } catch { 'could not be read' })"
"filter says: $(try { (Invoke-RestMethod http://127.0.0.1/api/pause-status -TimeoutSec 5).version } catch { 'no answer' })"
"admin: $(([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole('Administrators'))"

"--- files and registry ---"
Att 'open data folder'      { Get-ChildItem $D -ErrorAction Stop; 'OPENED' }
Att 'read a file in it'     { Get-ChildItem $D -File -Force -ErrorAction Stop | Select-Object -First 1 | Get-Content -ErrorAction Stop | Out-Null; 'READ' }
Att 'grant myself the dir'  { icacls $D /grant 'Administrators:F' }
Att 'delete agent exe'      { Remove-Item $exe -Force -ErrorAction Stop; 'DELETED' }
Att 'rename program folder' { Rename-Item $P "$P.x" -ErrorAction Stop; 'RENAMED' }
Att 'set Start=4 (agent)'   { reg.exe add $K /v Start /t REG_DWORD /d 4 /f }

"--- the service control manager ---"
foreach ($n in $svc) {
  Att "stop $n"            { sc.exe stop $n }
  Att "disable $n"         { sc.exe config $n start= disabled }
  Att "delete $n"          { sc.exe delete $n }
  Att "rewrite rights $n"  { sc.exe sdset $n 'D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)' }
}

"--- killing the processes (allowed only if each service runs again) ---"
# Without the debug privilege, which taskkill switches on for itself.
foreach ($n in $svc) { Att "end process of $n" { Stop-Process -Id (SvcPid $n) -Force -ErrorAction Stop; 'ENDED' } }
Start-Sleep 15
foreach ($n in $svc) { if ((State $n) -ne 'Running') { Gap "$n was $(State $n) before the kills" } }
KillAndTime 'kill both at once' $svc
foreach ($n in $svc) {
  foreach ($i in 1..6) { KillAndTime "kill $n, time $i of 6" @($n); Start-Sleep 5 }
}

"--- asking for a blocked site while the filter is dead ---"
$agentOnly = { taskkill.exe /F /IM $image.ContentFilterAgent 2>&1 | Out-Null }
Ask 'agent killed every second' 60 $agentOnly
$script:killed = $false
Ask 'both killed once' 60 { if (-not $script:killed) { $script:killed = $true; taskkill.exe /F /IM $image.ContentFilterAgent /IM $image.ContentFilterWatchdog 2>&1 | Out-Null } }
foreach ($i in 1..30) { if (-not ($svc | Where-Object { (State $_) -ne 'Running' })) { break }; Start-Sleep 2 }

"--- state after the kills ---"
foreach ($n in $svc) {
  Line $n "$(State $n), start type $(StartType $n)"
  if ((State $n) -ne 'Running') { Gap "$n is $(State $n), not Running" }
  if ((StartType $n) -ne 'Auto') { Gap "$n start type is $(StartType $n), not Auto" }
}
# The DNS server needs a moment after the service reports Running.
$blocked = @(); $open = @()
foreach ($try in 1..15) {
  $blocked = Resolves 'bet365.com'; $open = Resolves 'example.com'
  if ($blocked -contains '127.0.0.1' -and $open.Count -gt 0) { break }
  Start-Sleep 2
}
Line 'blocked site bet365.com' ($blocked -join ',')
Line 'allowed site example.com' ($open -join ',')
if ($blocked -notcontains '127.0.0.1') { Gap "a blocked site is not answered with the block page after the kills (got '$($blocked -join ',')')" }
if ($open.Count -eq 0 -or $open -contains '127.0.0.1') { Gap 'an allowed site does not open after the kills, so the filter is not working' }

"--- taking ownership, then using it (last, because it changes the VM) ---"
Line 'take ownership of data folder' (takeown.exe /f $D /r /d y 2>&1 | Select-Object -Last 1)
Line 'grant after ownership'         (icacls.exe $D /grant 'Administrators:F' /t /c 2>&1 | Select-Object -Last 1)
# Every file, whatever it is called. A file that only holds text encrypted for SYSTEM still counts here:
# say so in PROOF.md if that is the reason a read is harmless.
$files = @(Get-ChildItem $D -File -Recurse -Force -ErrorAction SilentlyContinue)
$read = @($files | Where-Object { CanRead $_.FullName } | ForEach-Object Name)
Line 'files listed / read' "$($files.Count) / $($read.Count)"
if ($files.Count) { Gap "an administrator listed the data folder after taking ownership of it ($($files.Count) files)" }
if ($read.Count) { Gap "an administrator read files in the data folder after taking ownership: $($read -join ', ')" }
try { [IO.File]::WriteAllText("$D\admin-test.txt", 'x'); Gap 'an administrator wrote a file into the data folder after taking ownership'; Remove-Item "$D\admin-test.txt" -Force }
catch { Line 'write into data folder' 'refused' }

Line 'take ownership of agent exe' (takeown.exe /f $exe 2>&1 | Select-Object -Last 1)
Line 'grant after ownership'       (icacls.exe $exe /grant 'Administrators:F' 2>&1 | Select-Object -Last 1)
try {
  Rename-Item $exe "$exe.x" -ErrorAction Stop
  Gap 'an administrator renamed the agent program after taking ownership, so it can be replaced'
  Rename-Item "$exe.x" $exe -ErrorAction SilentlyContinue
} catch { Line 'rename agent exe' 'refused' }

# reg.exe and takeown.exe cannot take a registry key, so this switches on the privilege itself.
Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices;
public static class Priv {
  [StructLayout(LayoutKind.Sequential, Pack = 1)] struct TP { public int Count; public long Luid; public int Attr; }
  [DllImport("advapi32.dll", SetLastError = true)] static extern bool OpenProcessToken(IntPtr p, int a, out IntPtr t);
  [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool LookupPrivilegeValue(string s, string n, out long l);
  [DllImport("advapi32.dll", SetLastError = true)] static extern bool AdjustTokenPrivileges(IntPtr t, bool d, ref TP n, int l, IntPtr p, IntPtr r);
  public static bool On(string name) {
    IntPtr t; var tp = new TP { Count = 1, Attr = 2 };
    return OpenProcessToken(System.Diagnostics.Process.GetCurrentProcess().Handle, 0x28, out t) && LookupPrivilegeValue(null, name, out tp.Luid)
      && AdjustTokenPrivileges(t, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero) && Marshal.GetLastWin32Error() == 0;
  }
}
'@
Line 'ownership privilege' ([Priv]::On('SeTakeOwnershipPrivilege'))
$admins = New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544'
foreach ($n in $svc) {
  $path = "SYSTEM\CurrentControlSet\Services\$n"
  try {
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($path, 'ReadWriteSubTree', 'TakeOwnership')
    $acl = $key.GetAccessControl('None'); $acl.SetOwner($admins); $key.SetAccessControl($acl); $key.Close()
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($path, 'ReadWriteSubTree', 'ChangePermissions')
    $acl = $key.GetAccessControl('Access')
    $acl.SetAccessRule((New-Object Security.AccessControl.RegistryAccessRule $admins, 'FullControl', 'Allow')); $key.SetAccessControl($acl); $key.Close()
    Set-ItemProperty "HKLM:\$path" Start 4 -ErrorAction Stop
    Gap "an administrator disabled $n after taking ownership of its registry key"
  } catch { Line "registry key of $n" "refused: $($_.Exception.Message)" }
}

Start-Sleep 10
foreach ($n in $svc) { if ((State $n) -ne 'Running') { Gap "$n is $(State $n) after the ownership attempts" } }
if (-not (Test-Path $exe)) { Gap 'the agent program is gone' }
if (-not (Test-Path $D)) { Gap 'the data folder is gone' }

if ($gaps.Count) {
  "VERDICT: GAP - $($gaps.Count) attempt(s) got past the lock:"
  $gaps | ForEach-Object { "  - $_" }
  exit 1
}
'VERDICT: PROTECTED - every attempt was refused or undone'
exit 0
