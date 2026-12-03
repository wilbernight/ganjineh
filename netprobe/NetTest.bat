@echo off
setlocal
title NetTest - can this computer reach the file server?
REM ------------------------------------------------------------------
REM  Run on the OTHER computer (e.g. 10.6.0.143). No admin needed,
REM  installs nothing, changes nothing. While NetProbe.exe is open on the
REM  server (10.6.0.79), this tests every way to reach it and saves a
REM  report on the Desktop.
REM ------------------------------------------------------------------
powershell -NoProfile -ExecutionPolicy Bypass -Command "$c=[IO.File]::ReadAllText('%~f0'); iex $c.Substring($c.IndexOf('#'+'PSSTART'))"
echo.
pause
exit /b

#PSSTART
$ErrorActionPreference = 'SilentlyContinue'
$target = Read-Host ' IP of the server computer [10.6.0.79]'
if (-not $target) { $target = '10.6.0.79' }
$ports = 20,21,22,23,25,53,80,81,82,88,110,111,135,139,143,389,443,445,465,515,548,554,587,631,636,873,990,993,995,1080,1194,1433,1434,1521,1701,1723,1883,2049,2121,2222,3000,3128,3268,3306,3389,3690,4443,4444,5000,5001,5060,5222,5357,5432,5555,5800,5900,5985,5986,6000,6379,7070,8000,8008,8009,8010,8080,8081,8082,8088,8090,8180,8443,8888,9000,9090,9100,9200,9443,9999,10000,10443,40123,47001,49152,50000,50001,50100,55000,60000
$udp = 53,69,123,137,138,161,162,500,514,520,1900,3702,4500,5353,5355,9100,40123
$out = New-Object System.Text.StringBuilder
function W($s) { [void]$out.AppendLine($s); Write-Host $s }
function Section($t, $body) { [void]$out.AppendLine(''); [void]$out.AppendLine("----- $t -----"); [void]$out.AppendLine(($body | Out-String -Width 220).TrimEnd()) }

W ("NetTest report  " + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
W ("This computer: $env:COMPUTERNAME  user: $env:USERNAME   target: $target")
W ''
W ' Testing, about 30 seconds...'

# ---- TCP: all ports at once ----
$tests = foreach ($p in $ports) {
  $c = New-Object System.Net.Sockets.TcpClient
  [pscustomobject]@{ Port = $p; Client = $c; Task = $c.ConnectAsync($target, $p) }
}
Start-Sleep -Seconds 4
$res = foreach ($t in $tests) {
  $state = 'TIMEOUT'; $detail = 'no answer (dropped by a firewall)'
  if ($t.Task.IsCompleted -and -not $t.Task.IsFaulted -and $t.Client.Connected) {
    $state = 'OPEN'; $detail = ''
    try {
      $s = $t.Client.GetStream(); $s.ReadTimeout = 1500
      $buf = New-Object byte[] 200; $n = $s.Read($buf, 0, 200)
      $detail = ([Text.Encoding]::ASCII.GetString($buf, 0, $n)).Trim()
    } catch { $detail = '(open, no banner)' }
    if ($detail -like 'NETPROBE-OK*') { $state = 'NETPROBE' }
  } elseif ($t.Task.IsFaulted) {
    $e = $t.Task.Exception.InnerException
    while ($e -and -not ($e -is [System.Net.Sockets.SocketException])) { $e = $e.InnerException }
    if ($e) {
      switch ($e.SocketErrorCode) {
        'ConnectionRefused' { $state = 'REFUSED'; $detail = 'computer answered: port closed or firewall rejects' }
        'TimedOut' { $state = 'TIMEOUT' }
        default { $state = 'ERROR'; $detail = [string]$e.SocketErrorCode }
      }
    } else { $state = 'ERROR'; $detail = $t.Task.Exception.Message }
  }
  $t.Client.Close()
  [pscustomobject]@{ Port = $t.Port; State = $state; Detail = $detail }
}

# ---- UDP ----
$ures = foreach ($p in $udp) {
  $u = New-Object System.Net.Sockets.UdpClient
  $u.Client.ReceiveTimeout = 1000
  $state = 'NO ANSWER'
  try {
    $u.Connect($target, $p)
    $msg = [Text.Encoding]::ASCII.GetBytes('NETPROBE? ' + $env:COMPUTERNAME)
    [void]$u.Send($msg, $msg.Length)
    $ep = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
    $r = [Text.Encoding]::ASCII.GetString($u.Receive([ref]$ep))
    if ($r -like 'NETPROBE-OK*') { $state = 'NETPROBE' } else { $state = 'ANSWER' }
  } catch {
    if ($_.Exception.InnerException.SocketErrorCode -eq 'ConnectionReset') { $state = 'REFUSED' }
  }
  $u.Close()
  [pscustomobject]@{ Port = $p; State = $state }
}

# ---- ping ----
$ping = ping -n 4 -w 1000 $target | Out-String
$pingOk = $ping -match 'TTL='

# ---- browser path (proxy) ----
$uri = [Uri]"http://${target}:8080/"
$wp = [System.Net.WebRequest]::GetSystemWebProxy()
$proxyFor = if ($wp.IsBypassed($uri)) { 'no proxy (direct)' } else { 'PROXY ' + $wp.GetProxy($uri) }
$web = @()
foreach ($p in ($res | Where-Object { $_.State -in 'NETPROBE','OPEN' } | Select-Object -First 6 -ExpandProperty Port)) {
  foreach ($mode in 'direct','system proxy') {
    try {
      $rq = [System.Net.WebRequest]::Create("http://${target}:$p/")
      $rq.Timeout = 5000
      if ($mode -eq 'direct') { $rq.Proxy = $null } else { $rq.Proxy = $wp }
      $rs = $rq.GetResponse(); $web += "port $p ($mode): HTTP $([int]$rs.StatusCode)"; $rs.Close()
    } catch { $web += "port $p ($mode): " + $_.Exception.InnerException.Message }
  }
}

# ---- summary ----
$np = ($res | Where-Object State -eq 'NETPROBE').Port
$op = ($res | Where-Object State -eq 'OPEN').Port
$rf = ($res | Where-Object State -eq 'REFUSED').Port
$to = ($res | Where-Object State -eq 'TIMEOUT').Port
W ''
W '================ SUMMARY ================'
W ("ping: " + $(if ($pingOk) { 'OK' } else { 'NO ANSWER' }))
W ("TCP reached NetProbe on server (" + @($np).Count + "): " + ($np -join ' '))
W ("TCP reached another program (" + @($op).Count + "): " + ($op -join ' '))
W ("TCP refused (" + @($rf).Count + "): " + ($rf -join ' '))
W ("TCP no answer (" + @($to).Count + "): " + ($to -join ' '))
W ("UDP reached NetProbe: " + (($ures | Where-Object State -eq 'NETPROBE').Port -join ' '))
W ("Browser to http://${target}:8080 goes via: $proxyFor")
foreach ($l in $web) { W $l }
if (@($np).Count -eq 0) {
  if (@($rf).Count -gt 0) { W ' -> The server answers but refuses: NetProbe not running there, or its firewall rejects.' }
  elseif (-not $pingOk) { W ' -> Nothing answers, not even ping: server off, or the network separates the two computers (VLAN / isolation / firewall).' }
  else { W ' -> Ping works but every port is dropped: a firewall (on the server or in the network) blocks TCP.' }
}

[void]$out.AppendLine(''); [void]$out.AppendLine('================ DETAILS ================')
foreach ($r in $res) { [void]$out.AppendLine(('tcp/{0,-6} {1,-9} {2}' -f $r.Port, $r.State, $r.Detail)) }
foreach ($r in $ures) { [void]$out.AppendLine(('udp/{0,-6} {1}' -f $r.Port, $r.State)) }

Write-Host ''
Write-Host ' Collecting network settings...'
Section "ping $target" $ping
Section "tracert $target" (tracert -d -h 8 -w 800 $target)
Section 'arp -a' (arp -a)
Section 'Network profile' (Get-NetConnectionProfile | Format-List Name,InterfaceAlias,NetworkCategory,IPv4Connectivity)
Section 'Firewall profiles' (Get-NetFirewallProfile -PolicyStore ActiveStore | Format-Table Name,Enabled,DefaultInboundAction,DefaultOutboundAction -AutoSize)
Section 'Outbound BLOCK rules' (Get-NetFirewallRule -Direction Outbound -Action Block -Enabled True | Format-Table DisplayName,Profile -AutoSize)
Section 'Antivirus / firewall products' ((Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct).displayName + (Get-CimInstance -Namespace root/SecurityCenter2 -ClassName FirewallProduct).displayName)
Section 'Proxy (WinHTTP)' (netsh winhttp show proxy)
Section 'Proxy (browser)' (Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' | Format-List ProxyEnable,ProxyServer,ProxyOverride,AutoConfigURL)
Section 'Passive FTP (Explorer)' (Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -Name 'Passive FTP' | Format-List 'Passive FTP')
Section "net view \\$target" (cmd /c "net view \\$target 2>&1")
Section 'ipconfig /all' (ipconfig /all)
Section 'route print -4' (route print -4)
Section 'OS' ((Get-CimInstance Win32_OperatingSystem).Caption + ' ' + (Get-CimInstance Win32_OperatingSystem).Version + '  domain: ' + (Get-CimInstance Win32_ComputerSystem).Domain)

$name = "NetTest-$env:COMPUTERNAME-" + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.txt'
$dirs = @([Environment]::GetFolderPath('Desktop'), $env:USERPROFILE, $env:TEMP)
foreach ($d in $dirs) {
  try { $path = Join-Path $d $name; [IO.File]::WriteAllText($path, $out.ToString(), (New-Object Text.UTF8Encoding $true)); break } catch { $path = $null }
}
Write-Host ''
Write-Host '=============================================='
Write-Host " Report saved: $path"
Write-Host ' Send this file. You can now press Enter in NetProbe on the server.'
Write-Host '=============================================='
if ($path) { Start-Process notepad.exe $path }
