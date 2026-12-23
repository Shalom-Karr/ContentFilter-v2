param($Out)
$ErrorActionPreference = 'SilentlyContinue'
$l = [System.Collections.Generic.List[string]]::new()
function Add($section, $items) { foreach ($i in $items) { $l.Add("[$section] $i") } }
Add 'service' (Get-CimInstance Win32_Service | ForEach-Object { "$($_.Name -replace '_[0-9a-f]{4,}$','_*')|$($_.StartMode)|$($_.PathName)" } | Sort-Object -Unique)
Add 'dns' (Get-DnsClientServerAddress | ForEach-Object { "$($_.InterfaceAlias)|$($_.AddressFamily)|$($_.ServerAddresses -join ',')" })
Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces' | ForEach-Object { Add 'dns-static' "$($_.PSChildName)|$($_.GetValue('NameServer'))" }
Add 'root-cert' (Get-ChildItem Cert:\LocalMachine\Root | ForEach-Object { "$($_.Thumbprint)|$($_.Subject)" } | Sort-Object)
Add 'hosts' (Get-Content C:\Windows\System32\drivers\etc\hosts)
Add 'task' (Get-ScheduledTask | ForEach-Object { "$($_.TaskPath)$($_.TaskName)" } | Sort-Object)
Add 'feature' (Get-WindowsOptionalFeature -Online | ForEach-Object { "$($_.FeatureName)|$($_.State)" } | Sort-Object)
Add 'folder' (Get-ChildItem C:\ProgramData, 'C:\Program Files', 'C:\Program Files (x86)' -Force | ForEach-Object FullName)
Add 'startmenu' (Get-ChildItem 'C:\ProgramData\Microsoft\Windows\Start Menu', 'C:\Users\TestUser\Desktop', 'C:\Users\Public\Desktop' -Recurse -Force | ForEach-Object FullName)
foreach ($k in 'HKLM\SOFTWARE\Policies', 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings', 'HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot') {
    $key = ''
    foreach ($line in (reg query $k /s)) { if ($line -match '^HKEY') { $key = $line; Add 'reg' $key } elseif ($line.Trim()) { Add 'reg' "$key|$($line.Trim())" } }
}
$x = "$env:TEMP\wfp.xml"
netsh wfp show filters file=$x | Out-Null
[xml]$w = Get-Content $x -Raw
$f = $w.SelectNodes('//filters/item')
Add 'wfp-count-persistent' @($f | Where-Object { $_.SelectNodes('flags/item') | Where-Object InnerText -match 'PERSISTENT' }).Count
Add 'wfp-ours' ($f | Where-Object { $_.displayData.name -match 'ContentFilter|ShalomKarr|Content Filter' } | ForEach-Object { $_.displayData.name })
Remove-Item $x
[IO.File]::WriteAllLines($Out, $l)
"$($l.Count) lines"
