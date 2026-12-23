$ErrorActionPreference='SilentlyContinue'
"== services"; Get-Service ContentFilter* | ForEach-Object { "$($_.Name) $($_.Status)" }
"== dns"; Get-DnsClientServerAddress | Where-Object InterfaceAlias -eq Ethernet | ForEach-Object { "$($_.AddressFamily) $($_.ServerAddresses -join ',')" }
"== resolve"; foreach($d in 'example.com','github.com','bet365.com','pornhub.com'){ $r=(Resolve-DnsName $d -Type A -DnsOnly | Where-Object IPAddress | ForEach-Object IPAddress) -join ','; "$d -> $r" }
"== outside dns directly (should fail)"; foreach($s in '8.8.8.8','10.254.48.55'){ $r=(Resolve-DnsName bet365.com -Type A -Server $s -DnsOnly -QuickTimeout | Where-Object IPAddress | ForEach-Object IPAddress) -join ','; "$s -> '$r'" }
"== web"; foreach($u in 'https://example.com','https://bet365.com','http://pornhub.com'){ try { $w=Invoke-WebRequest -UseBasicParsing $u -TimeoutSec 15 -ErrorAction Stop; $t=[regex]::Match($w.Content,'<title>(.*?)</title>').Groups[1].Value; "$u -> $($w.StatusCode) '$t'" } catch { "$u -> $($_.Exception.Message)" } }
"== DoH 8.8.8.8:443 (should fail)"; $c=New-Object Net.Sockets.TcpClient; if($c.ConnectAsync('8.8.8.8',443).Wait(4000)){"CONNECTED"}else{"blocked"}
"== backup"; Get-Content C:\ProgramData\ContentFilter\dns_backup.json