# Run in the test VM as SYSTEM. First -Stage, then ask for an update: Windows crashes at that moment, without writing its caches to the disk.
# After the restart run it with -Report. Expected: "all new" or "all old", no journal, the update service from Program Files, a result, and a blocked site.
# For GoingBack use a release that cannot work. For a real power cut use -Stage X -Outside, and on the host when "CUT NOW" appears:
#   VBoxManage controlvm <vm> poweroff
param([ValidateSet('Replacing', 'Checking', 'GoingBack')][string]$Stage, [switch]$Outside, [switch]$Report)
$P = 'C:\Program Files\ShalomKarr Filter'; $D = 'C:\ProgramData\ContentFilter'; $J = "$D\update\journal.json"; $Saved = 'C:\powercut.json'
$Files = 'content-filter-agent.exe', 'content-filter-watchdog.exe', 'ShalomKarrFilterTray.exe', 'ShalomKarrFilterSetup.exe'
function Hashes($folder) { @($Files | ForEach-Object { (Get-FileHash "$folder\$_" -ErrorAction SilentlyContinue).Hash }) }
if ((Get-CimInstance Win32_ComputerSystem).Model -ne 'VirtualBox') { throw 'Only for the test VM' }

if ($Report) {
    $end = (Get-Date).AddMinutes(10)
    while ((Test-Path $J) -and (Get-Date) -lt $end) { Start-Sleep 2 }
    $s = Get-Content $Saved -Raw | ConvertFrom-Json; $now = Hashes $P
    $state = if (-not (Compare-Object $now $s.new -SyncWindow 0)) { 'all new' } elseif (-not (Compare-Object $now $s.old -SyncWindow 0)) { 'all old' } else { 'MIXED' }
    "programs: $state (cut while $($s.stage))"
    "journal left: $(Test-Path $J); update service: $((Get-CimInstance Win32_Service -Filter "Name='ContentFilterUpdate'").PathName)"
    "result: $(Get-Content "$D\update-result.json" -ErrorAction SilentlyContinue)"
    Get-Service ContentFilterAgent, ContentFilterWatchdog | ForEach-Object { "$($_.Name) $($_.Status)" }
    "bet365.com -> $((Resolve-DnsName bet365.com -Type A -DnsOnly -ErrorAction SilentlyContinue | Where-Object IPAddress).IPAddress)"
    return
}
if (-not $Stage) { throw 'Give -Stage or -Report' }
Add-Type -Namespace Vm -Name Crash -MemberDefinition @'
[DllImport("ntdll.dll")] public static extern int RtlAdjustPrivilege(int privilege, bool enable, bool thread, out bool before);
[DllImport("ntdll.dll")] public static extern int NtRaiseHardError(uint status, uint count, uint mask, IntPtr parameters, uint option, out uint response);
'@
"waiting for an update to reach $Stage"
function Journal {
    # Setup must be able to replace the file while we read it.
    try { $r = [IO.StreamReader][IO.File]::Open($J, 'Open', 'Read', 'ReadWrite, Delete'); $r.ReadToEnd(); $r.Close() } catch { '' }
}
while ((Journal) -notmatch "`"$Stage`"") { Start-Sleep -Milliseconds 20 }
$text = @{ stage = $Stage; old = @(Hashes "$D\update\previous"); new = @(Hashes "$D\update") } | ConvertTo-Json
$bytes = [Text.Encoding]::ASCII.GetBytes($text)
$f = [IO.File]::Create($Saved); $f.Write($bytes, 0, $bytes.Length); $f.Flush($true); $f.Close()
if ($Outside) { 'CUT NOW'; return }
$before = $false; $response = 0
[void][Vm.Crash]::RtlAdjustPrivilege(19, $true, $false, [ref]$before)
[void][Vm.Crash]::NtRaiseHardError([uint32]3221226528, 0, 0, [IntPtr]::Zero, 6, [ref]$response)
