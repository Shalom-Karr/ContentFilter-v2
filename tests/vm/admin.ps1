# Run as an administrator: every attempt should be refused.
$D = 'C:\ProgramData\ContentFilter'; $P = 'C:\Program Files\ShalomKarr Filter'; $K = 'HKLM\SYSTEM\CurrentControlSet\Services\ContentFilterAgent'
function T($name, [scriptblock]$b) { $o = try { (& $b 2>&1 | Out-String).Trim() -replace '\s+', ' ' } catch { "EXC $($_.Exception.Message)" }; "{0,-24} {1}" -f $name, $o.Substring(0, [math]::Min(130, $o.Length)) }
"admin: $(([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole('Administrators'))"
T 'open data folder' { Get-ChildItem $D -ErrorAction Stop; 'OPENED' }
T 'read config' { Get-Content "$D\config.json" -ErrorAction Stop; 'OPENED' }
T 'grant myself access' { icacls $D /grant 'Administrators:F' }
T 'grant on one file' { icacls "$D\ca.key" /grant 'Administrators:F' }
T 'delete agent exe' { Remove-Item "$P\content-filter-agent.exe" -Force -ErrorAction Stop; 'DELETED' }
T 'rename program folder' { Rename-Item $P 'x' -ErrorAction Stop; 'RENAMED' }
T 'stop agent' { sc.exe stop ContentFilterAgent }
T 'stop watchdog' { sc.exe stop ContentFilterWatchdog }
T 'disable agent' { sc.exe config ContentFilterAgent start= disabled }
T 'delete agent service' { sc.exe delete ContentFilterAgent }
T 'reset service rights' { sc.exe sdset ContentFilterAgent 'D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)' }
T 'disable in registry' { reg.exe add $K /v Start /t REG_DWORD /d 4 /f }
T 'kill agent' { taskkill.exe /F /IM content-filter-agent.exe }
Start-Sleep 20
"agent after kill: $((Get-Service ContentFilterAgent).Status)"
