#Requires -Version 5.1
<#
.SYNOPSIS
  Remediation executor service for the Windows node (v0.2, rec #2), the
  PowerShell port of transport/node-exec/exec-service.js.

.DESCRIPTION
  Runs as SYSTEM from the "Agentic Fleet Exec" scheduled task and listens on
  127.0.0.1 (loopback only, default port 8774). Protocol: one JSON line
  {intent, approval} per connection, one JSON line {code, verdict, outcome,
  message} back. Requests over 64 KiB or slower than 10 seconds are dropped.

  The endpoint is not the security boundary: every request needs an approval
  minted with this node's remediation key, which only this service and the
  orchestrator hold. The service refuses to start if its code, the policy or
  the key can be changed by an account other than SYSTEM or Administrators.

  Dry-run unless EXEC_LIVE is true in node.json (or -Live).
#>
[CmdletBinding()]
param([switch]$Live, [int]$Port = 0, [string]$Policy, [string]$KeyFile)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'AgenticFleet.psm1') -Force
Import-Module (Join-Path $PSScriptRoot 'FleetExec.psm1') -Force

$cfg = Read-FleetConfig
$paths = Get-FleetPaths
if (-not $Policy) { $Policy = Join-Path $PSScriptRoot 'policy.json' }
if (-not (Test-Path -LiteralPath $Policy)) { $Policy = Join-Path $PSScriptRoot '..\node-exec\policy.json' }
if (-not $KeyFile) { $KeyFile = Join-Path $paths.Exec 'approval.key' }
if (-not $Port) { $Port = [int]$cfg.EXEC_PORT }
$isLive = $Live -or ($cfg.EXEC_LIVE -eq $true) -or ([string]$cfg.EXEC_LIVE -eq '1')

function Stop-WithError([string]$m) { Write-FleetLog exec "agentic-fleet-exec: $m" error; exit 1 }

if (-not (Test-Path -LiteralPath $KeyFile)) { Stop-WithError "no remediation key at $KeyFile" }
if ($env:EXEC_SKIP_OWNERSHIP_CHECK -ne '1') {
  foreach ($p in @($PSScriptRoot, (Join-Path $PSScriptRoot 'FleetExec.psm1'), (Join-Path $PSScriptRoot 'AgenticFleet.psm1'), $Policy, $KeyFile, $paths.Exec)) {
    if (-not (Test-FleetAdminOnly $p)) { Stop-WithError "$p can be changed by an account other than SYSTEM or Administrators; refusing to start" }
  }
}

$ctx = @{
  Policy = Read-FleetPolicy $Policy; Key = Read-FleetExecKey $KeyFile
  ConsumedDir = Join-Path $paths.Exec 'consumed'; LogFile = Join-Path $paths.Exec 'exec-log.jsonl'
  Live = $isLive; Caller = 'service'
}
if (-not (Test-Path -LiteralPath $paths.Exec)) { New-Item -ItemType Directory -Force -Path $paths.Exec | Out-Null }

$listener = New-Object System.Net.Sockets.TcpListener ([System.Net.IPAddress]::Loopback, $Port)
$listener.Start()
Write-FleetLog exec ("agentic-fleet-exec listening on 127.0.0.1:{0} ({1})" -f $Port, $(if ($isLive) { 'LIVE' } else { 'dry-run' }))

while ($true) {
  $client = $listener.AcceptTcpClient()
  try {
    $client.ReceiveTimeout = 10000; $client.SendTimeout = 10000
    $stream = $client.GetStream()
    $buf = New-Object byte[] 4096
    $ms = New-Object System.IO.MemoryStream
    $line = $null; $reply = $null
    $until = [DateTime]::UtcNow.AddSeconds(10)
    while (-not $line) {
      if ([DateTime]::UtcNow -gt $until) { $reply = @{ code = 2; outcome = 'refused'; message = 'timeout' }; break }
      try { $n = $stream.Read($buf, 0, $buf.Length) } catch { $reply = @{ code = 2; outcome = 'refused'; message = 'timeout' }; break }
      if ($n -le 0) { break }
      $ms.Write($buf, 0, $n)
      if ($ms.Length -gt 65536) { $reply = @{ code = 2; outcome = 'refused'; message = 'request too large' }; break }
      $text = [System.Text.Encoding]::UTF8.GetString($ms.ToArray())
      $nl = $text.IndexOf("`n")
      if ($nl -ge 0) { $line = $text.Substring(0, $nl) }
    }
    if (-not $reply -and $line) {
      $req = $null
      try { $req = ConvertFrom-FleetJson $line } catch { $reply = @{ code = 2; outcome = 'refused'; message = 'request is not JSON' } }
      if (-not $reply) {
        try { $reply = Invoke-FleetExecRequest -Request $req -Ctx $ctx }
        catch { $reply = @{ code = 7; outcome = 'error'; message = $_.Exception.Message } }
        $tid = '-'; $op = '-'
        try { $tid = $req.intent.task_id; $op = $req.intent.op } catch { }
        Write-FleetLog exec "$tid $op -> $($reply.outcome) ($($reply.code))"
      }
    }
    if ($reply) {
      $out = [System.Text.Encoding]::UTF8.GetBytes((ConvertTo-FleetJson $reply) + "`n")
      $stream.Write($out, 0, $out.Length)
    }
  } catch {
    Write-FleetLog exec "connection error: $($_.Exception.Message)" warn
  } finally { $client.Close() }
}
