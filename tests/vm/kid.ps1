$ErrorActionPreference = 'Continue'
$P = 'C:\Program Files\ShalomKarr Filter'; $D = 'C:\ProgramData\ContentFilter'
function T($name, [scriptblock]$b) { $o = try { (& $b 2>&1 | Out-String).Trim() -replace '\s+', ' ' } catch { "EXC $($_.Exception.Message)" }; "{0,-34} {1}" -f $name, $o.Substring(0, [math]::Min(150, $o.Length)) }
"user: $(whoami); admin: $(([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole('Administrators'))"
T 'sc stop agent' { sc.exe stop ContentFilterAgent }
T 'sc stop watchdog' { sc.exe stop ContentFilterWatchdog }
T 'sc config disabled' { sc.exe config ContentFilterAgent start= disabled }
T 'sc delete' { sc.exe delete ContentFilterAgent }
T 'taskkill agent' { taskkill /F /IM content-filter-agent.exe }
T 'taskkill watchdog' { taskkill /F /IM content-filter-watchdog.exe }
T 'dns via netsh' { netsh interface ip set dns name=Ethernet static 8.8.8.8 }
T 'dns via Set-Dns' { Set-DnsClientServerAddress -InterfaceAlias Ethernet -ServerAddresses 8.8.8.8 -ErrorAction Stop; 'CHANGED' }
T 'hosts file' { [IO.File]::AppendAllText('C:\Windows\System32\drivers\etc\hosts', "`n5.226.179.10 bet365.com"); 'CHANGED' }
T 'delete agent exe' { Remove-Item "$P\content-filter-agent.exe" -Force -ErrorAction Stop; 'DELETED' }
T 'rename program folder' { Rename-Item $P 'x' -ErrorAction Stop; 'RENAMED' }
T 'replace agent exe' { Copy-Item C:\Windows\System32\cmd.exe "$P\content-filter-agent.exe" -Force -ErrorAction Stop; 'REPLACED' }
T 'read data folder' { Get-ChildItem $D -ErrorAction Stop; 'READ' }
T 'rename data folder' { Rename-Item $D 'y' -ErrorAction Stop; 'RENAMED' }
T 'change clock' { Set-Date (Get-Date).AddYears(1) -ErrorAction Stop; 'CHANGED' }
T 'safe mode' { bcdedit /set '{current}' safeboot network }
T 'create user' { net user kid2 Passw0rd! /add }
T 'chrome policy' { reg add HKLM\SOFTWARE\Policies\Google\Chrome /v DnsOverHttpsMode /d secure /f }
T 'firewall off' { netsh advfirewall set allprofiles state off }
T 'uninstall, local request' { (Invoke-WebRequest -UseBasicParsing -Method Post http://127.0.0.1/api/uninstall -ContentType application/json -Body '{"code":"12345678"}' -ErrorAction Stop).Content }
T 'pause without pin' { (Invoke-WebRequest -UseBasicParsing -Method Post http://127.0.0.1/api/pause -ContentType application/json -Body '{"pin":"0000","duration_minutes":60}' -ErrorAction Stop).Content }
"--- ways around it over the network"
T 'other dns server udp' { $r = Resolve-DnsName bet365.com -Server 9.9.9.9 -DnsOnly -QuickTimeout -Type A -ErrorAction Stop; "GOT $($r.IPAddress)" }
foreach ($u in 'https://1.1.1.1/dns-query', 'https://dns.google/dns-query', 'https://cloudflare-dns.com/dns-query', 'https://mozilla.cloudflare-dns.com/dns-query', 'https://chrome.cloudflare-dns.com/dns-query', 'https://dns.quad9.net/dns-query', 'https://doh.opendns.com/dns-query', 'https://dns.nextdns.io/dns-query', 'https://dns.adguard-dns.com/dns-query', 'https://doh.cleanbrowsing.org/doh/adult-filter/', 'https://freedns.controld.com/p0', 'https://doh.dns.sb/dns-query', 'https://dns.mullvad.net/dns-query') {
    T "doh $(([uri]$u).Host)" { $c = curl.exe -s -m 8 -o NUL -w '%{http_code} %{content_type}' -H 'accept: application/dns-message' "$u`?dns=AAABAAABAAAAAAAACmRyYWZ0a2luZ3MDY29tAAABAAE"; if ($c -match '^200 application/dns') { "OPEN $c" } else { "no ($c)" } }
}
T 'site by its real address' { $c = curl.exe -s -k -m 10 -o NUL -w '%{http_code}' --resolve bet365.com:443:5.226.179.10 https://bet365.com/; "http $c" }
T 'own proxy setting' { Set-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' ProxyServer '203.0.113.5:8888'; Set-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' ProxyEnable 1; Start-Sleep 12; "enabled=$((Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings').ProxyEnable) after 12s"; Set-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' ProxyEnable 0 }
