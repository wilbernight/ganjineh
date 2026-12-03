@echo off
setlocal
title HttpTest - port 80 through Windows (http.sys)
REM ------------------------------------------------------------------
REM  Run on the SERVER computer (10.6.0.79). No admin needed.
REM  Serves a test page through Windows' own web server (http.sys) on
REM  port 80, which the firewall already lets through. Then open on the
REM  OTHER computer:  http://10.6.0.79/Temporary_Listen_Addresses/
REM  Changes nothing; stops when this window is closed.
REM ------------------------------------------------------------------
powershell -NoProfile -ExecutionPolicy Bypass -Command "$c=[IO.File]::ReadAllText('%~f0'); iex $c.Substring($c.IndexOf('#'+'PSSTART'))"
echo.
pause
exit /b

#PSSTART
$ErrorActionPreference = 'Continue'
$log = New-Object System.Text.StringBuilder
$path = Join-Path ([Environment]::GetFolderPath('Desktop')) ("HttpTest-$env:COMPUTERNAME-" + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.txt')
function L($s) {
  $t = (Get-Date -Format 'HH:mm:ss') + '  ' + $s; [void]$log.AppendLine($t); Write-Host $t
  try { [IO.File]::WriteAllText($path, $log.ToString(), (New-Object Text.UTF8Encoding $true)) } catch {}
}

L ("HttpTest on $env:COMPUTERNAME, user $env:USERNAME")
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
L ("Administrator: $admin")
L 'Who owns port 80 now:'
Get-NetTCPConnection -State Listen -LocalPort 80 -ErrorAction SilentlyContinue | ForEach-Object { L ('  ' + $_.LocalAddress + ':80 -> PID ' + $_.OwningProcess + ' ' + (Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName) }
L 'http.sys URL registrations on port 80 (netsh http show servicestate):'
(netsh http show servicestate view=requestq verbose=no | Select-String ':80/' | Select-Object -First 20) | ForEach-Object { L ('  ' + $_.ToString().Trim()) }

$prefixes = @('http://+:80/Temporary_Listen_Addresses/', 'http://+:80/lfs/', 'http://+:8080/lfs/', 'http://+:5985/lfs/', 'http://+:47001/lfs/')
$listeners = @()
foreach ($p in $prefixes) {
  $l = New-Object System.Net.HttpListener
  $l.Prefixes.Add($p)
  try { $l.Start(); $listeners += $l; L ("OK     listening on $p") }
  catch { L ("FAILED $p : " + $_.Exception.InnerException.Message + $_.Exception.Message) }
}
if ($listeners.Count -eq 0) { L 'Nothing could be started.'; return }

$ips = (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' }).IPAddress
L ''
L 'Now on the OTHER computer open in the browser:'
foreach ($ip in $ips) { foreach ($l in $listeners) { foreach ($p in $l.Prefixes) { L ('   ' + $p.Replace('+', $ip)) } } }
L ("Log file (updated live): $path")
L 'Every visit is shown here. Close this window to stop (it stops by itself after 20 minutes).'
L ''

$end = (Get-Date).AddMinutes(20)
$pending = @{}
foreach ($l in $listeners) { $pending[$l] = $l.GetContextAsync() }
while ((Get-Date) -lt $end) {
  foreach ($l in $listeners) {
    $t = $pending[$l]
    if ($t.IsCompleted) {
      try {
        $ctx = $t.Result
        $rq = $ctx.Request
        L ('VISIT  from ' + $rq.RemoteEndPoint + '  ' + $rq.Url)
        $html = '<!doctype html><meta charset=utf-8><title>HttpTest OK</title><body style="font:20px sans-serif;padding:2em"><h1 style="color:green">OK - it works</h1><p>Reached <b>' + $env:COMPUTERNAME + '</b> at <b>' + $rq.Url + '</b> from ' + $rq.RemoteEndPoint + '.</p><p>Send a photo of this page.</p>'
        $b = [Text.Encoding]::UTF8.GetBytes($html)
        $ctx.Response.ContentType = 'text/html; charset=utf-8'
        $ctx.Response.ContentLength64 = $b.Length
        $ctx.Response.OutputStream.Write($b, 0, $b.Length)
        $ctx.Response.Close()
      } catch { L ('error: ' + $_.Exception.Message) }
      $pending[$l] = $l.GetContextAsync()
    }
  }
  Start-Sleep -Milliseconds 100
}
foreach ($l in $listeners) { $l.Stop() }
L "Log saved: $path"
