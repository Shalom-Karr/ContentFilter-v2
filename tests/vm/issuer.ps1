param([string]$Hosts)
foreach ($h in ($Hosts -split ',')) {
    try {
        $c = New-Object Net.Sockets.TcpClient('127.0.0.1', 17443); $s = $c.GetStream(); $s.ReadTimeout = 15000
        $b = [Text.Encoding]::ASCII.GetBytes("CONNECT ${h}:443 HTTP/1.1`r`nHost: ${h}:443`r`n`r`n"); $s.Write($b, 0, $b.Length)
        $r = ''; while (-not $r.EndsWith("`r`n`r`n")) { $r += [char]$s.ReadByte() }
        $t = New-Object Net.Security.SslStream($s, $false, { $true }); $t.AuthenticateAsClient($h)
        "$h signed by $($t.RemoteCertificate.Issuer)"
    } catch { "$h failed: $($_.Exception.InnerException.Message)$($_.Exception.Message)" }
}