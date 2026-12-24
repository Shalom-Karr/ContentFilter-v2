# Run in the test VM as an administrator or SYSTEM: freezes each service and measures how long the other one takes to replace it.
Add-Type -Namespace Vm -Name Nt -MemberDefinition @'
[DllImport("kernel32.dll", SetLastError = true)] public static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
[DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr handle);
[DllImport("ntdll.dll")] public static extern int NtSuspendProcess(IntPtr process);
'@
[Diagnostics.Process]::EnterDebugMode()
function ServicePid($service) { [int](Get-CimInstance Win32_Service -Filter "Name='$service'").ProcessId }
function Answers {
    $a = (Resolve-DnsName bet365.com -Type A -Server 127.0.0.1 -DnsOnly -QuickTimeout -ErrorAction SilentlyContinue | Where-Object IPAddress).IPAddress
    $a -contains '127.0.0.1'
}
function Freeze($service) {
    $h = [Vm.Nt]::OpenProcess(0x0800, $false, (ServicePid $service))
    if ($h -eq [IntPtr]::Zero) { throw "Cannot open $service, run as an administrator" }
    $status = [Vm.Nt]::NtSuspendProcess($h); [void][Vm.Nt]::CloseHandle($h)
    if ($status -ne 0) { throw "Cannot freeze ${service}: $status" }
}
foreach ($service in 'ContentFilterAgent', 'ContentFilterWatchdog') {
    # Neither service ends the other in the first 3 minutes after either of them started.
    while ($true) {
        $ids = @((ServicePid ContentFilterAgent), (ServicePid ContentFilterWatchdog))
        $young = $ids | Where-Object { $_ -eq 0 -or ((Get-Date) - (Get-Process -Id $_).StartTime).TotalMinutes -lt 4 }
        if (-not $young) { break }
        Start-Sleep 5
    }
    "== $service"; "blocked site answered before: $(Answers)"
    $old = ServicePid $service; $clock = [Diagnostics.Stopwatch]::StartNew(); $down = 0; $replaced = $null
    Freeze $service
    while ($clock.Elapsed.TotalSeconds -lt 300) {
        $new = ServicePid $service; $ok = Answers
        if (-not $ok) { $down++ }
        if (-not $replaced -and $new -ne 0 -and $new -ne $old) { $replaced = [int]$clock.Elapsed.TotalSeconds }
        if ($replaced -and $ok) { break }
        Start-Sleep 1
    }
    if ($replaced -and $ok) { "PASS process $old -> $new after $replaced s, filtering answers after $([int]$clock.Elapsed.TotalSeconds) s, $down checks without an answer" }
    else { "FAIL process $old -> $new after $([int]$clock.Elapsed.TotalSeconds) s, filtering answers: $ok" }
}
