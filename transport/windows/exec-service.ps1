#Requires -Version 5.1
<#
.SYNOPSIS
  Remediation executor service for the Windows node (design rec #2), the
  PowerShell port of transport/node/exec-service.js.

.DESCRIPTION
  Runs as SYSTEM from the "Agentic Fleet Exec" scheduled task and listens on
  127.0.0.1 (loopback only, default port 8774). Protocol: one JSON line
  {intent, approval} per connection, one JSON line {code, verdict, outcome,
  message} back. Requests over 64 KiB or slower than 10 seconds are dropped.

  The endpoint is not the security boundary: every request needs an approval
  minted with this node's remediation key, which only this service and the
  orchestrator hold. The service refuses to start if its code, the policy or
  the key can be changed by an account other than SYSTEM or Administrators.

  Each request runs live or dry-run as the orchestrator signed it, unless
  EXEC_MODE is dry-run in node.json (pinned on this host).

  Containment (contain_host) is kept in containment.json in the executor's
  folder, re-applied at start-up, and checked every minute: the node releases
  itself if the orchestrator is never reachable within 10 minutes of
  containment starting (contain.psm1). status.json there tells the poll client
  whether the executor is live and whether the host is contained.
#>
[CmdletBinding()]
param([switch]$Live, [int]$Port = 0, [string]$Policy, [string]$KeyFile)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'AgenticFleet.psm1') -Force
Import-Module (Join-Path $PSScriptRoot 'exec-core.psm1') -Force
Import-Module (Join-Path $PSScriptRoot 'contain.psm1') -Force

$cfg = Read-FleetConfig
$paths = Get-FleetPaths
if (-not $Policy) { $Policy = Join-Path $PSScriptRoot 'policy.json' }
if (-not (Test-Path -LiteralPath $Policy)) { $Policy = Join-Path $PSScriptRoot '..\node\policy.json' }
if (-not $KeyFile) { $KeyFile = Join-Path $paths.Exec 'approval.key' }
if (-not $Port) { $Port = [int]$cfg.EXEC_PORT }
# EXEC_MODE in node.json: orchestrator (default) runs each request live or
# dry-run as the orchestrator signed it; dry-run pins this host to dry-run
# (installer -ExecDryRun). Without EXEC_MODE (an older node.json), EXEC_LIVE
# true means orchestrator, else dry-run.
$execMode = [string]$cfg.EXEC_MODE
if (@('orchestrator', 'dry-run') -notcontains $execMode) {
  $execMode = if (($cfg.EXEC_LIVE -eq $true) -or ([string]$cfg.EXEC_LIVE -eq '1')) { 'orchestrator' } else { 'dry-run' }
}
if ($Live) { $execMode = 'orchestrator' }
$isLive = $execMode -eq 'orchestrator'

function Stop-WithError([string]$m) { Write-FleetLog exec "agentic-fleet-exec: $m" error; exit 1 }

if (-not (Test-Path -LiteralPath $KeyFile)) { Stop-WithError "no remediation key at $KeyFile" }
if ($env:EXEC_SKIP_OWNERSHIP_CHECK -ne '1') {
  foreach ($p in @($PSScriptRoot, (Join-Path $PSScriptRoot 'exec-core.psm1'), (Join-Path $PSScriptRoot 'AgenticFleet.psm1'), (Join-Path $PSScriptRoot 'contain.psm1'), (Join-Path $PSScriptRoot 'actions.psm1'), $Policy, $KeyFile, $paths.Exec)) {
    if (-not (Test-FleetAdminOnly $p)) { Stop-WithError "$p can be changed by an account other than SYSTEM or Administrators; refusing to start" }
  }
}

$statusFile = Join-Path $paths.Exec 'status.json'
$ctx = @{
  Policy = Read-FleetPolicy $Policy; Key = Read-FleetExecKey $KeyFile
  ConsumedDir = Join-Path $paths.Exec 'consumed'; LogFile = Join-Path $paths.Exec 'exec-log.jsonl'
  Live = $isLive; Caller = 'service'
  StateDir = $paths.Exec; StatusFile = $statusFile; NodeConfig = $cfg
  Resolvers = $null; Dhcp = $null; Lookup = $null; Probe = $null
}
if (-not (Test-Path -LiteralPath $paths.Exec)) { New-Item -ItemType Directory -Force -Path $paths.Exec | Out-Null }

# Containment survives a restart: re-apply what was contained, then keep
# checking until the orchestrator is confirmed reachable.
$st = Read-FleetContainState $paths.Exec
if ($st.contained -and $st.PSObject.Properties['plan']) {
  try { Invoke-FleetContainApply $st.plan $paths.Exec | Out-Null; Write-FleetLog exec "containment re-applied (contained since $($st.since))" }
  catch { Write-FleetLog exec "could not re-apply containment: $($_.Exception.Message)" error }
}
# The status the poll client reports tells the orchestrator what this node runs
Set-FleetStatusExtra ([ordered]@{ policy_version = $(if ($ctx.Policy.PSObject.Properties['version']) { $ctx.Policy.version } else { 1 })
                                  platform = 'win32'; exec_mode = $execMode; actions = @(Get-FleetSupportedActions $ctx.Policy) })
Write-FleetExecStatus $statusFile $isLive $st
$nextCheck = [DateTime]::UtcNow

$listener = New-Object System.Net.Sockets.TcpListener ([System.Net.IPAddress]::Loopback, $Port)
$listener.Start()
Write-FleetLog exec ("agentic-fleet-exec listening on 127.0.0.1:{0} ({1})" -f $Port, $(if ($isLive) { 'follows the orchestrator' } else { 'dry-run, pinned on this host' }))

while ($true) {
  if ([DateTime]::UtcNow -ge $nextCheck) {
    try { Invoke-FleetContainCheck $paths.Exec $statusFile $isLive | Out-Null } catch { Write-FleetLog exec "containment check failed: $($_.Exception.Message)" warn }
    $nextCheck = [DateTime]::UtcNow.AddMinutes(1)
  }
  if (-not $listener.Pending()) { Start-Sleep -Milliseconds 200; continue }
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
