param([string[]]$Urls)
$exe = 'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe'
foreach ($u in ($Urls -split ',')) {
    $o = "$env:TEMP\dom-$(Get-Random).txt"; $d = "$env:TEMP\edge-test"
    $pr = Start-Process $exe -ArgumentList "--headless=new --disable-gpu --no-first-run --user-data-dir=$d --timeout=15000 --dump-dom $u" -RedirectStandardOutput $o -RedirectStandardError "$o.err" -PassThru
    if (-not $pr.WaitForExit(40000)) { $pr.Kill() }
    $t = ((@(Get-Content $o) -join ' ') -replace '(?s)<(script|style).*?</\1>', '' -replace '<[^>]+>', ' ' -replace '\s+', ' ').Trim()
    "$u => $($t.Substring(0, [Math]::Min(110, $t.Length)))"
}