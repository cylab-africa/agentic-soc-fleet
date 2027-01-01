#Requires -Version 5.1
<#
.SYNOPSIS
  Windows node poll client, the PowerShell port of
  transport/node/poll-client.js.

.DESCRIPTION
  Runs as SYSTEM from the "Agentic Fleet Poll" scheduled task. On each poll it
  makes an outbound mutual-TLS request to the orchestrator's poll port,
  reports the node's current addresses and MACs, acknowledges directives whose
  reports were submitted, and receives queued directives.

  Each directive runs in its own process (investigate-node.ps1, the
  bounded read-only investigation loop), which writes <spool>\<task>.txt and
  <task>.status. This script submits the report and acks the directive only
  after a confirmed submit, so a report that cannot be sent is retried on the
  next poll. A directive with no report by the deadline, or whose process
  exits without one, is escalated so a silent failure still surfaces.

  Remediations in the poll response carry an approval the orchestrator
  minted for an authorized analyst. Each is sent once to the local executor
  (exec-service.ps1, 127.0.0.1:EXEC_PORT), which checks the approval and the
  policy again; the result is reported on the next poll (made at once) until
  the orchestrator confirms it was recorded. The executor's status.json
  (live or dry-run, containment) is sent on every poll.

.PARAMETER Once
  Poll once and exit (testing).
#>
[CmdletBinding()]
param([switch]$Once)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'AgenticFleet.psm1') -Force
Import-Module (Join-Path $PSScriptRoot 'report-client.psm1') -Force

$cfg = Read-FleetConfig
$paths = Get-FleetPaths
if (-not $cfg.poll_url) { throw 'poll_url is not set in node.json' }
$stateFile = Join-Path $paths.Spool 'poll-state.json'
$deadlineMs = [double]$cfg.report_deadline_min * 60000
$staleMs = [double]$cfg.stale_notice_min * 60000
$maxConcurrent = [math]::Max(1, [int]$cfg.max_concurrent)
$loopScript = Join-Path $PSScriptRoot 'investigate-node.ps1'
# The version of the code this client runs (VERSION: line 1 the version, line 2
# "built ..."), reported on every poll
$script:CodeVersion = $null
$verLines = @(Get-Content -LiteralPath (Join-Path $PSScriptRoot 'VERSION') -TotalCount 2 -ErrorAction SilentlyContinue)
if ($verLines.Count -and ([string]$verLines[0]).Trim() -match '^[\w.+-]{1,60}$') {
  $built = if ($verLines.Count -gt 1) { (([string]$verLines[1]) -replace '^built ', '').Trim() } else { '' }
  $script:CodeVersion = [ordered]@{ version = ([string]$verLines[0]).Trim(); built = $(if ($built -match '^[\w :.-]{1,40}$') { $built } else { $null }) }
}
$psExe = [System.Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
foreach ($d in @($paths.Spool, $paths.Logs)) {
  if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Force -Path $d | Out-Null }
}

function Get-NowMs { [double]([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()) }

$execPort = [int]$cfg.EXEC_PORT
$execStatusFile = Join-Path $paths.Exec 'status.json'
$doneKeepMs = 7 * 86400000
# Remediation results not yet recorded by the orchestrator, and ids that must
# never run again. Loaded and saved with the dispatched directives.
$script:RemResults = @{}
$script:RemDone = @{}

function Get-Prop($o, [string]$name, $default) {
  if ($o -and $o.PSObject.Properties[$name] -and $null -ne $o.$name) { return $o.$name }
  return $default
}

function Read-State {
  $script:RemResults = @{}; $script:RemDone = @{}
  if (Test-Path -LiteralPath $stateFile) {
    try {
      $o = ConvertFrom-FleetJson ([System.IO.File]::ReadAllText($stateFile))
      $h = @{}
      if ($o -and $o.dispatched) { foreach ($p in $o.dispatched.PSObject.Properties) { $h[$p.Name] = $p.Value } }
      if ($o -and $o.PSObject.Properties['remediation'] -and $o.remediation) {
        foreach ($p in $o.remediation.PSObject.Properties) {
          $v = $p.Value
          $script:RemResults[$p.Name] = [ordered]@{ code = [int](Get-Prop $v 'code' 7); verdict = [string](Get-Prop $v 'verdict' '')
            outcome = [string](Get-Prop $v 'outcome' ''); message = [string](Get-Prop $v 'message' ''); at = [string](Get-Prop $v 'at' '') } } }
      if ($o -and $o.PSObject.Properties['remediation_done'] -and $o.remediation_done) {
        foreach ($p in $o.remediation_done.PSObject.Properties) { $script:RemDone[$p.Name] = [double]$p.Value } }
      return $h
    } catch { Write-FleetLog poll "poll state unreadable, starting empty: $($_.Exception.Message)" warn }
  }
  return @{}
}
function Save-State($dispatched) {
  $tmp = "$stateFile.tmp"
  [System.IO.File]::WriteAllText($tmp, (ConvertTo-FleetJson @{ dispatched = $dispatched; remediation = $script:RemResults
                                                               remediation_done = $script:RemDone } -Pretty))
  Move-Item -LiteralPath $tmp -Destination $stateFile -Force
}

# Send one {intent, approval} to the local executor and return its reply. A
# failure to reach it is returned as a result, so the analyst sees it.
function Invoke-ExecRequest($request) {
  $client = $null
  try {
    $client = New-Object System.Net.Sockets.TcpClient
    $iar = $client.BeginConnect('127.0.0.1', $execPort, $null, $null)
    if (-not $iar.AsyncWaitHandle.WaitOne(5000)) { throw 'connect timed out' }
    $client.EndConnect($iar)
    $client.ReceiveTimeout = 90000; $client.SendTimeout = 10000
    $stream = $client.GetStream()
    $bytes = [System.Text.Encoding]::UTF8.GetBytes((ConvertTo-FleetJson $request) + "`n")
    $stream.Write($bytes, 0, $bytes.Length); $stream.Flush()
    $reader = New-Object System.IO.StreamReader($stream, [System.Text.Encoding]::UTF8)
    $line = $reader.ReadLine()
    if (-not $line) { throw 'no answer' }
    return (ConvertFrom-FleetJson $line)
  } catch {
    return [pscustomobject]@{ code = 7; outcome = 'error'
      message = "the local executor is not reachable or gave no valid answer ($($_.Exception.Message)); is the Agentic Fleet Exec task running?" }
  } finally { if ($client) { $client.Close() } }
}

# Run the remediations from a poll response, each id at most once. Returns the
# number run.
# REMEDIATION_ENABLED false (installer -NoRemediation): an investigation-only
# node. No executor is installed; every remediation is refused here.
$remediationOn = -not ([string]$cfg.REMEDIATION_ENABLED -match '^(?i)(false|0|no|off)$')
$remediationOffMessage = 'Remediation is turned off on this node (REMEDIATION_ENABLED=false): it is investigation-only.'

function Invoke-Remediations($dispatched, $list) {
  $ran = 0
  foreach ($r in @($list)) {
    if (-not $r) { continue }
    $id = [string](Get-Prop $r 'id' '')
    if (-not $id -or -not (Get-Prop $r 'request' $null)) { continue }
    if ($script:RemResults.ContainsKey($id) -or $script:RemDone.ContainsKey($id)) { continue }
    if ($remediationOn) { $res = Invoke-ExecRequest $r.request }
    else { $res = [pscustomobject]@{ code = 3; verdict = 'DENY'; outcome = 'refused'; message = $remediationOffMessage } }
    $msg = [string](Get-Prop $res 'message' '')
    if ($msg.Length -gt 4000) { $msg = $msg.Substring(0, 4000) }
    $script:RemResults[$id] = [ordered]@{ code = [int](Get-Prop $res 'code' 7); verdict = [string](Get-Prop $res 'verdict' '')
      outcome = [string](Get-Prop $res 'outcome' ''); message = $msg; at = [DateTime]::UtcNow.ToString('o') }
    Save-State $dispatched
    Write-FleetLog poll ("remediation {0} ({1}): {2} ({3})" -f $id, $r.request.intent.op, $script:RemResults[$id].outcome, $script:RemResults[$id].code)
    $ran++
  }
  return $ran
}

# The orchestrator recorded these results: stop sending them.
function Clear-RecordedRemediations($ids) {
  $now = Get-NowMs
  foreach ($id in @($ids)) {
    if ($id -and $script:RemResults.ContainsKey([string]$id)) { $script:RemResults.Remove([string]$id); $script:RemDone[[string]$id] = $now }
  }
  foreach ($k in @($script:RemDone.Keys)) { if ($now - $script:RemDone[$k] -gt $doneKeepMs) { $script:RemDone.Remove($k) } }
}

function Read-ExecStatus {
  if (-not (Test-Path -LiteralPath $execStatusFile)) { return $null }
  try { return (ConvertFrom-FleetJson ([System.IO.File]::ReadAllText($execStatusFile))) } catch { return $null }
}

# Task IDs can hold ':' (op-<node>-<UTC>-...), which Windows file names
# cannot: map each ID to a safe, collision-free file stem.
function Get-SpoolStem([string]$id) {
  $safe = ($id -replace '[^A-Za-z0-9._-]', '_')
  if ($safe.Length -gt 80) { $safe = $safe.Substring(0, 80) }
  return $safe + '-' + (Get-FleetSha256Hex $id).Substring(0, 8)
}

function Get-QueueContext($d) {
  $q = [DateTime]::MinValue
  if (-not $d.enqueued_at -or -not [DateTime]::TryParse([string]$d.enqueued_at, [Globalization.CultureInfo]::InvariantCulture,
        [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$q)) { return '' }
  $ageMs = ([DateTime]::UtcNow - $q).TotalMilliseconds
  $line = "QUEUE CONTEXT (from the poll client): this directive was queued at $($d.enqueued_at)"
  if ($ageMs -lt $staleMs) { return "$line." }
  $h = [math]::Round($ageMs / 3600000, 1)
  return "$line and is being run $h hour(s) later, probably because this node was offline or busy. " +
    'The alerted activity may have ended and short-lived evidence (process lists, connections, ' +
    'rotated or size-capped logs) may be gone. Establish first whether the activity is still present, ' +
    'use historical sources (event logs, file timestamps) for the alert window, and state ' +
    'explicitly in the report which conclusions are limited by the delay.'
}

function Test-Running($rec) {
  # Running = no report yet and the process is alive (same PID and start time).
  if (Test-Path -LiteralPath $rec.file) { return $false }
  try {
    $p = Get-Process -Id ([int]$rec.pid) -ErrorAction Stop
    return ($p.StartTime.ToUniversalTime().Ticks -eq [long]$rec.started_ticks)
  } catch { return $false }
}

function Start-Directive($d, $rec) {
  $job = [ordered]@{ id = [string]$d.id; directive = [string]$d.directive; enqueued_at = $d.enqueued_at
                     queue_context = (Get-QueueContext $d); report_file = $rec.file; status_file = $rec.status_file }
  [System.IO.File]::WriteAllText($rec.job_file, (ConvertTo-FleetJson $job), (Get-FleetUtf8))
  $argList = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', "`"$loopScript`"", '-JobFile', "`"$($rec.job_file)`"")
  $p = Start-Process -FilePath $psExe -ArgumentList $argList -NoNewWindow -PassThru `
         -RedirectStandardOutput $rec.log_file -RedirectStandardError "$($rec.log_file).err"
  $rec.pid = $p.Id
  $rec.started_ticks = $p.StartTime.ToUniversalTime().Ticks
}

function Read-Status([string]$file) {
  try {
    $s = ([System.IO.File]::ReadAllText($file)).Trim().ToLowerInvariant()
    if (@('complete', 'escalation', 'failed') -contains $s) { return $s }
  } catch { }
  return 'complete'
}

function Write-Escalation($rec, [string]$id, [string]$why) {
  $msg = "ESCALATION: node $($cfg.hostname) produced no report for task $id ($why). " +
         'The directive ran but no report file was written; manual investigation required.'
  $tail = ''
  foreach ($f in @($rec.log_file, "$($rec.log_file).err")) {
    if (Test-Path -LiteralPath $f) {
      $t = [System.IO.File]::ReadAllText($f)
      if ($t.Length -gt 2000) { $t = $t.Substring($t.Length - 2000) }
      if ($t.Trim()) { $tail += "`n`n--- $(Split-Path $f -Leaf) (last 2000 characters) ---`n$t" }
    }
  }
  [System.IO.File]::WriteAllText($rec.file, $msg + $tail, (Get-FleetUtf8))
  [System.IO.File]::WriteAllText($rec.status_file, 'escalation', (Get-FleetUtf8))
}

# Submit finished reports; escalate missing ones. Returns the IDs to ack.
function Sync-Reports($dispatched) {
  $acked = New-Object System.Collections.Generic.List[string]
  foreach ($id in @($dispatched.Keys)) {
    $rec = $dispatched[$id]
    if (-not (Test-Path -LiteralPath $rec.file)) {
      $alive = Test-Running $rec
      if (-not $alive) { Write-Escalation $rec $id 'the investigation process exited without writing a report' }
      elseif ((Get-NowMs) - [double]$rec.dispatched_at -gt $deadlineMs) {
        try { Stop-Process -Id ([int]$rec.pid) -Force -ErrorAction Stop } catch { }
        Write-Escalation $rec $id "no report within $($cfg.report_deadline_min) minutes"
      } else { continue }
    }
    $status = Read-Status $rec.status_file
    try { $ok = Submit-FleetReport -TaskId $id -Status $status -File $rec.file -Config $cfg }
    catch { $ok = $false; Write-FleetLog poll "report for $id not sent: $($_.Exception.Message); retrying next poll" error }
    if ($ok) {
      Write-FleetLog poll "submitted report for $id ($status)"
      $acked.Add($id)
      $dispatched.Remove($id)
      foreach ($f in @($rec.job_file)) { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue }
    }
  }
  return ,$acked.ToArray()
}

function Clear-OldSpool {
  $cut = [DateTime]::UtcNow.AddDays(-14)
  Get-ChildItem -LiteralPath $paths.Spool -File -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -ne 'poll-state.json' -and $_.LastWriteTimeUtc -lt $cut } |
    Remove-Item -Force -ErrorAction SilentlyContinue
}

function Invoke-Poll {
  $dispatched = Read-State
  $acked = Sync-Reports $dispatched
  Save-State $dispatched
  $running = @($dispatched.Values | Where-Object { Test-Running $_ }).Count
  $slots = [math]::Max(0, $maxConcurrent - $running)
  $net = Get-FleetNetwork
  # hostname and host_id let the orchestrator follow a rename: cases are routed by
  # host_id (the SIEM's host.id) before names
  $results = @(foreach ($k in $script:RemResults.Keys) {
    $v = $script:RemResults[$k]
    [ordered]@{ id = $k; code = $v['code']; verdict = $v['verdict']; outcome = $v['outcome']; message = $v['message'] }
  })
  $fields = [ordered]@{ ips = $net.ips; macs = $net.macs; hostname = (Get-FleetHostName)
                        host_id = (Get-FleetHostId); ack = $acked; slots = $slots; remediation_results = $results
                        installs = (Get-FleetInstallTimes) }
  if ($script:CodeVersion) { $fields['version'] = $script:CodeVersion }
  if ($remediationOn) { $es = Read-ExecStatus } else { $es = [ordered]@{ disabled = $true } }
  if ($es) { $fields['exec_status'] = $es }
  $body = ConvertTo-FleetJson $fields
  Assert-FleetUrl -Name 'poll_url' -Url $cfg.poll_url -What 'this node''s details and its directives'
  $r = Invoke-FleetHttp -Url $cfg.poll_url -Body $body -TimeoutSec 60 `
         -ClientCertificate (Get-FleetClientCertificate) -CaFile (Join-Path $paths.Tls 'ca.crt')
  if ($r.Status -ne 200) { throw "poll failed: HTTP $($r.Status) $($r.Body)" }
  $resp = ConvertFrom-FleetJson $r.Body
  Clear-RecordedRemediations (Get-Prop $resp 'remediation_recorded' @())
  Save-State $dispatched
  $free = $slots
  $directives = @()
  if ($resp -and $resp.PSObject.Properties['directives'] -and $resp.directives) { $directives = @($resp.directives) }
  foreach ($d in $directives) {
    $id = [string]$d.id
    if (-not $id -or $dispatched.ContainsKey($id)) { continue }   # running or awaiting submit
    if ($free -le 0) { continue }                                 # the server re-sends it next poll
    $free--
    $stem = Get-SpoolStem $id
    $rec = [pscustomobject][ordered]@{
      file = Join-Path $paths.Spool "$stem.txt"; status_file = Join-Path $paths.Spool "$stem.status"
      job_file = Join-Path $paths.Spool "$stem.job.json"; log_file = Join-Path $paths.Spool "$stem.log"
      dispatched_at = Get-NowMs; pid = 0; started_ticks = 0
    }
    foreach ($f in @($rec.file, $rec.status_file)) { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue }
    try {
      Start-Directive $d $rec
      $dispatched[$id] = $rec
      Write-FleetLog poll "started investigation for $id (pid $($rec.pid))"
    } catch { Write-FleetLog poll "could not start the investigation for ${id}: $($_.Exception.Message)" error }
  }
  Save-State $dispatched
  $waiting = 0
  if ($resp -and $resp.PSObject.Properties['waiting']) { $waiting = $resp.waiting }
  Write-FleetLog poll ("poll ok as {0}: {1} directive(s), {2} waiting, {3} acked" -f $resp.node_uid, $directives.Count, $waiting, $acked.Count)
  $ran = Invoke-Remediations $dispatched (Get-Prop $resp 'remediations' @())
  return ($ran -gt 0)
}

$iteration = 0
while ($true) {
  try {
    # report remediation results at once rather than after the interval
    $again = [bool](Invoke-Poll | Select-Object -Last 1)
    for ($i = 0; $again -and $i -lt 3; $i++) { $again = [bool](Invoke-Poll | Select-Object -Last 1) }
  } catch { Write-FleetLog poll $_.Exception.Message error }
  if ($Once) { break }
  if ((++$iteration % 100) -eq 1) { Clear-OldSpool }
  Start-Sleep -Seconds ([math]::Max(10, [int]$cfg.poll_interval))
}
