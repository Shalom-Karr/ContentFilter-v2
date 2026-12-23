param([int]$Seconds)
$end = (Get-Date).AddSeconds($Seconds); $ok = 0; $bad = @(); $leak = 0
while ((Get-Date) -lt $end) {
    $c = curl.exe -s -o NUL -m 4 -w '%{http_code}' https://example.com
    if ($c -eq '200') { $ok++ } else { $bad += (Get-Date).ToString('HH:mm:ss') }
    $b = (curl.exe -s -k -L -m 4 https://bet365.com) -join ' '
    if ($LASTEXITCODE -eq 0 -and $b -notmatch 'Site Blocked') { $leak++ }
    Start-Sleep -Milliseconds 500
}
"opened $ok times, failed $($bad.Count): $($bad -join ' '); blocked site opened $leak times"