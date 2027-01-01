#Requires -Version 5.1
<#
.SYNOPSIS
  Bounded, read-only investigation of one directive on this Windows node.

.DESCRIPTION
  Started by poll-client.ps1, one process per directive. Replaces the
  OpenClaw agent: the model chooses from a closed set of typed, read-only
  collection tools (tools-windows.psm1); this script runs them with a timeout,
  records each result under a query ID (Q1, Q2...), keeps the model's case
  file between steps, and ends with a finding whose evidence must cite query
  IDs that ran and returned data. The model never gets a shell.

  Writes the report to the job's report_file and complete, escalation or
  failed to its status_file (status first, so a report file always has its
  status). The poll client submits it.

  The instructions and control tools come from loop-spec.json, shared with
  the Linux and macOS loop.
#>
[CmdletBinding()]
param([Parameter(Mandatory)][string]$JobFile)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# The job first, with no module, so that any later failure can still be
# reported against it.
$started = [DateTime]::UtcNow
$job = ConvertFrom-Json -InputObject ([System.IO.File]::ReadAllText($JobFile))
$taskId = [string]$job.id
$hostName = [System.Environment]::MachineName
$logName = 'investigate'

function Write-Result([string]$status, [string]$text) {
  $utf8 = New-Object System.Text.UTF8Encoding ($false)
  [System.IO.File]::WriteAllText($job.status_file, $status, $utf8)
  $tmp = "$($job.report_file).tmp"
  [System.IO.File]::WriteAllText($tmp, $text, $utf8)
  Move-Item -LiteralPath $tmp -Destination $job.report_file -Force
}

# Any unexpected error still produces a report, so the analyst sees why. (A
# trap covers its whole scope, including the lines above it.)
trap {
  $why = "$($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber))"
  [Console]::Error.WriteLine("task ${taskId}: internal error: $why")
  try { Write-FleetLog $logName "task ${taskId}: internal error: $why" error } catch { }
  try { Write-Result 'failed' "FAILED: the node investigation on $hostName for task $taskId stopped on an internal error: $why" } catch { }
  exit 1
}

Import-Module (Join-Path $PSScriptRoot 'AgenticFleet.psm1') -Force
Import-Module (Join-Path $PSScriptRoot 'model.psm1') -Force
$toolsModule = Join-Path $PSScriptRoot 'tools-windows.psm1'
if ($env:FLEET_TOOLS_MODULE) { $toolsModule = $env:FLEET_TOOLS_MODULE }   # tests only
Import-Module $toolsModule -Force
$cfg = Read-FleetConfig
$hostName = [string]$cfg.hostname

# ------------------------------------------------------------------ settings

$specPath = Join-Path $PSScriptRoot 'loop-spec.json'
if (-not (Test-Path -LiteralPath $specPath)) { $specPath = Join-Path $PSScriptRoot '..\node\loop-spec.json' }
try {
  $spec = ConvertTo-FleetHashtable (ConvertFrom-FleetJson ([System.IO.File]::ReadAllText($specPath, (Get-FleetUtf8))))
  $model = Get-FleetModelSettings $cfg
} catch {
  Write-FleetLog $logName "task ${taskId}: cannot start: $($_.Exception.Message)" error
  Write-Result 'failed' ("FAILED: node $hostName could not run the investigation for task ${taskId}: $($_.Exception.Message)`n" +
                         'Check the model settings in node.json and the secrets folder on this node.')
  exit 1
}

$maxSteps = [math]::Max(2, [math]::Min(20, [int]$cfg.NODE_MAX_STEPS))
$maxCalls = [math]::Max(1, [math]::Min(80, [int]$cfg.NODE_MAX_TOOL_CALLS))
$perStep = [math]::Max(1, [math]::Min(8, [int]$cfg.NODE_CALLS_PER_STEP))
$toolTimeoutMs = [math]::Max(5, [int]$cfg.NODE_TOOL_TIMEOUT) * 1000
$toolStopMs = 10000      # how long a timed-out tool gets to stop
$deadline = $started.AddMinutes([math]::Max(2, [double]$cfg.NODE_DEADLINE_MIN))
$resultChars = [math]::Max(1000, [int]$cfg.NODE_RESULT_CHARS)
# NODE_DEPLOYMENT_CONTEXT = false leaves the description of this host's own
# fleet software out of the prompt (for example to measure what it changes).
$deploymentContext = -not ([string]$cfg.NODE_DEPLOYMENT_CONTEXT -match '^\s*(0|off|false|no)\s*$')
# NODE_FIRST_ROUND = false skips the fixed opening queries (loop-spec first_round)
# that otherwise run before the first model call.
$firstRound = -not ([string]$cfg.NODE_FIRST_ROUND -match '^\s*(0|off|false|no)\s*$')
$firstRoundNote = ''
$recentChars = [math]::Max(4000, [int]$cfg.NODE_RECENT_CHARS)
$maxRows = [math]::Max(10, [math]::Min(1000, [int]$cfg.NODE_MAX_ROWS))
$failedHint = 'A failed query is not evidence of absence. Retry it narrower, or say the point could not be checked.'

$collectNames = @(Get-FleetToolNames)
$collectDecl = @(Get-FleetToolDeclarations)
$controlDecl = @($spec.control_tools)
$platform = 'Windows'
try { $platform = (Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).Caption } catch { }

function Format-Template([string]$template, [hashtable]$values) {
  # One pass, so text inserted for one placeholder is never expanded again.
  return [regex]::Replace($template, '\{(\w+)\}', {
    param($m)
    $k = $m.Groups[1].Value
    if ($values.ContainsKey($k)) { return [string]$values[$k] }
    return $m.Value
  })
}
# What this host's own fleet software is, from the footprint list installed
# with this code and this node's settings and certificate, so the model does
# not report the fleet's own scheduled tasks as unexplained persistence.
function Get-SelfContext {
  if (-not $deploymentContext) { return '' }
  $orchestrator = 'at an unknown address'; $enrolledAt = 'an unknown time'; $items = @()
  try {
    $u = [Uri][string]$cfg.poll_url
    $orchestrator = "$($u.Host) (poll on tcp $($u.Port))"
  } catch { }
  try {
    $certPath = Join-Path (Get-FleetPaths).Tls 'node.crt'
    $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 (, [System.IO.File]::ReadAllBytes($certPath))
    $enrolledAt = $cert.NotBefore.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'")
  } catch { }
  foreach ($fpPath in @((Join-Path $PSScriptRoot 'fleet-footprint.json'), (Join-Path $PSScriptRoot '..\node\fleet-footprint.json'))) {
    if (-not (Test-Path -LiteralPath $fpPath)) { continue }
    try {
      $fp = ConvertTo-FleetHashtable (ConvertFrom-FleetJson ([System.IO.File]::ReadAllText($fpPath, (Get-FleetUtf8))))
      $items = @($fp.nodes.windows)
    } catch { }
    break
  }
  $footprint = "- its code in $PSScriptRoot, its settings in $((Get-FleetPaths).Root), and the 'Agentic Fleet Poll' scheduled task"
  if ($items.Count) { $footprint = (@($items | ForEach-Object { "- $_" })) -join "`n" }
  $tpl = if ($spec.self_context) { @($spec.self_context) -join "`n" } else { '{footprint}' }
  $runs = foreach ($i in (Get-FleetInstallTimes)) {
    $end = if ($i.finished) { $i.finished } else { '(not recorded as finished)' }
    "- $($i.action) from $($i.started) to $end$(if ($i.version) { " ($($i.version))" })"
  }
  $installs = if ($runs) { @($runs) -join "`n" } else { '- not recorded (installed before the installer kept these times)' }
  return Format-Template $tpl @{ orchestrator = $orchestrator; enrolled_at = $enrolledAt; footprint = $footprint; installs = $installs }
}
$system = Format-Template (@($spec.system_prompt) -join "`n") @{ host = $hostName; platform = $platform; calls_per_step = $perStep
                                                                 self_context = (Get-SelfContext) }

# ------------------------------------------------------------------ tool running

function ConvertTo-Cell($v) {
  if ($null -eq $v) { return '' }
  $s = [string]$v
  $s = $s -replace '[\r\n]+', ' '
  if ($s.Length -gt 600) { $s = $s.Substring(0, 600) + '...' }
  return $s
}

# Full value, for evidence on the node (no newline strip, no 600-char cap).
# ConvertTo-Csv quotes fields that contain commas, quotes or newlines.
function ConvertTo-RawCell($v) {
  if ($null -eq $v) { return '' }
  return [string]$v
}

# A result too long for the prompt: instead of cutting it, the model gets the
# row count, the most frequent values of each column (counted over every row)
# and as many whole rows as fit, and the full result stays on this node. Same
# output as digestCsv in node/result-digest.js.
function Get-ResultDigest($clean, [int]$maxChars, [string]$savedAs) {
  $rows = @($clean)
  $cols = @($rows[0].PSObject.Properties | ForEach-Object { $_.Name })
  $kept = if ($savedAs) { "; the full result is kept on this node as $savedAs)" } else { ')' }
  $lines = New-Object System.Collections.Generic.List[string]
  $lines.Add("(digest: $($rows.Count) rows do not fit in $maxChars characters$kept")
  $lines.Add('Most frequent values per column (counts over all rows):')
  foreach ($c in $cols) {
    # Case-sensitive, like the JavaScript digest. Counted through the enumerator:
    # $count.Count would return the entry of a value that is itself 'Count'.
    $count = New-Object 'System.Collections.Generic.Dictionary[string,int]' ([StringComparer]::Ordinal)
    foreach ($r in $rows) {
      $v = [string]$r.$c
      if ($v.Length -gt 80) { $v = $v.Substring(0, 80) }
      if ($v -ne '') { if ($count.ContainsKey($v)) { $count[$v]++ } else { $count[$v] = 1 } }
    }
    $distinct = @($count.GetEnumerator()).Count
    if ($distinct -eq 0) { continue }
    $top = @($count.GetEnumerator() | Sort-Object @{ Expression = 'Value'; Descending = $true }, @{ Expression = 'Key' } | Select-Object -First 5)
    $line = "  ${c}: " + (($top | ForEach-Object { "$($_.Key) ($($_.Value))" }) -join '; ')
    if ($distinct -gt 5) { $line += " [$distinct distinct]" }
    $lines.Add($line)
  }
  $head = $lines -join "`n"
  $cap = [int][math]::Floor($maxChars * 0.6)
  if ($head.Length -gt $cap) { $head = $head.Substring(0, $cap) + "`n  ..." }
  $csv = @($rows | ConvertTo-Csv -NoTypeInformation -WarningAction SilentlyContinue)
  $shown = New-Object System.Collections.Generic.List[string]
  $shown.Add($csv[0])
  $used = $head.Length + $csv[0].Length + 40
  for ($i = 1; $i -lt $csv.Count; $i++) {
    if ($used + $csv[$i].Length + 1 -gt $maxChars) { break }
    $shown.Add($csv[$i]); $used += $csv[$i].Length + 1
  }
  return "$head`nFirst $($shown.Count - 1) of $($rows.Count) rows:`n" + ($shown -join "`n")
}

# Where a digested result's full CSV is kept: next to the job file, removed
# with the job's other files. Returns the path, or '' when it cannot be saved.
function Save-FullResult($rows, [string]$qid) {
  try {
    $file = Join-Path (Split-Path -Parent $JobFile) "$taskId-$qid.csv"
    # Serialize the RAW rows (untruncated), not the prompt-truncated $clean, so
    # the full result the digest points to really is complete (findings 7).
    $full = foreach ($r in $rows) {
      $o = [ordered]@{}
      foreach ($p in $r.PSObject.Properties) { $o[$p.Name] = ConvertTo-RawCell $p.Value }
      [pscustomobject]$o
    }
    $text = (@($full | ConvertTo-Csv -NoTypeInformation -WarningAction SilentlyContinue) -join "`n") + "`n"
    [System.IO.File]::WriteAllText($file, $text, (New-Object System.Text.UTF8Encoding($false)))
    return $file
  } catch { return '' }
}

function Invoke-Collection([string]$name, [hashtable]$toolArgs) {
  # Runs one collection tool in its own runspace with a timeout.
  $ps = [powershell]::Create()
  [void]$ps.AddScript('param($m, $n, $a) $ErrorActionPreference = "Stop"; Import-Module $m; Invoke-FleetCollect -Name $n -ToolArgs $a')
  [void]$ps.AddArgument($toolsModule).AddArgument($name).AddArgument($toolArgs)
  $release = $true
  try {
    $h = $ps.BeginInvoke()
    if (-not $h.AsyncWaitHandle.WaitOne($toolTimeoutMs)) {
      # Wait for the stop, but not forever: a tool inside a system call only
      # stops when that call returns, and Dispose would wait for it too. Such a
      # tool is left to end with this process (one process per directive).
      $stop = $ps.BeginStop($null, $null)
      $release = $stop.AsyncWaitHandle.WaitOne($toolStopMs)
      if (-not $release) { Write-FleetLog $logName "task ${taskId}: $name did not stop within $($toolStopMs / 1000) seconds of its time limit" warn }
      throw "timed out after $($toolTimeoutMs / 1000) seconds"
    }
    try { $out = $ps.EndInvoke($h) }
    catch {
      $e = $_.Exception
      while ($e.InnerException) { $e = $e.InnerException }
      throw $e.Message
    }
    return @($out)
  } finally { if ($release) { $ps.Dispose() } }
}

$evidence = New-Object System.Collections.ArrayList
$script:case = [ordered]@{}
$script:toolCalls = 0
$script:tokens = 0; $script:cacheRead = 0; $script:cacheWrite = 0

# A query the investigation already ran, by tool and arguments (key order
# ignored). A repeat is not run again: it would spend a call on a result the
# model already has (or, for a failed query, the same failure).
$script:ran = @{}
$script:repeats = New-Object System.Collections.ArrayList
function Get-QueryKey([string]$tool, $toolArgs) { return "$tool $(Get-FleetCanonicalJson $toolArgs)" }
# The same query apart from its row limit. When an earlier run returned all of
# its rows, a different limit is a repeat too.
$script:ranComplete = @{}
function Get-FilterKey([string]$tool, $toolArgs) {
  $f = [ordered]@{}
  if ($toolArgs -is [System.Collections.IDictionary]) {
    foreach ($k in $toolArgs.Keys) { if ([string]$k -ne 'limit') { $f[[string]$k] = $toolArgs[$k] } }
  }
  return "$tool $(Get-FleetCanonicalJson $f)"
}
function Get-EarlierRun([string]$tool, $toolArgs) {
  $k = Get-QueryKey $tool $toolArgs
  if ($script:ran.ContainsKey($k)) { return $script:ran[$k] }
  $f = Get-FilterKey $tool $toolArgs
  if ($script:ranComplete.ContainsKey($f)) { return $script:ranComplete[$f] }
  return $null
}

function Add-Evidence([int]$step, [string]$tool, $toolArgs) {
  $q = [ordered]@{ id = "Q$($evidence.Count + 1)"; step = $step; tool = $tool; args = (ConvertTo-FleetJson $toolArgs)
                   rows = 0; error = $null; text = ''; complete = $false }
  $script:toolCalls++
  try {
    $a = Test-FleetToolArgs -Name $tool -ToolArgs $toolArgs -MaxRows $maxRows
    $limit = [int]$a.limit
    $rows = @(Invoke-Collection $tool $a)
    $more = $rows.Count -gt $limit
    if ($more) { $rows = $rows[0..($limit - 1)] }
    $q.rows = $rows.Count
    if ($rows.Count -eq 0) {
      $body = '(no rows)'
    } else {
      $clean = foreach ($r in $rows) {
        $o = [ordered]@{}
        foreach ($p in $r.PSObject.Properties) { $o[$p.Name] = ConvertTo-Cell $p.Value }
        [pscustomobject]$o
      }
      $body = (@($clean | ConvertTo-Csv -NoTypeInformation -WarningAction SilentlyContinue) -join "`n")
    }
    $cut = $body.Length -gt $resultChars
    if ($cut) { $body = Get-ResultDigest $clean $resultChars (Save-FullResult $rows $q.id) }
    if ($more) { $body += "`n(more rows exist: narrow the filters or the time window)" }
    $q.text = "$($q.id) $tool $($q.args) -> $($q.rows) row$(if ($q.rows -ne 1) { 's' })`n$body"
    # Every matching row fit and was shown, so the same filters with any other
    # limit cannot return anything new.
    $q.complete = (-not $more) -and (-not $cut)
  } catch {
    $msg = ($_.Exception.Message -replace '\s+', ' ')
    if ($msg.Length -gt 300) { $msg = $msg.Substring(0, 300) }
    $q.error = $msg
    $q.text = "$($q.id) $tool $($q.args) -> QUERY FAILED: $msg. $failedHint"
  }
  [void]$evidence.Add($q)
  $script:ran[(Get-QueryKey $tool $toolArgs)] = $q
  if ($q.complete) { $script:ranComplete[(Get-FilterKey $tool $toolArgs)] = $q }
  Write-FleetLog $logName "task ${taskId}: $($q.id) $tool -> $(if ($q.error) { "failed: $($q.error)" } else { "$($q.rows) rows" })"
}

function Get-Outcome($e) { if ($e.error) { "FAILED: $($e.error)" } else { "$($e.rows) row$(if ($e.rows -ne 1) { 's' })" } }

function Get-StepPrompt([int]$step, [string]$mode, [string]$nudge) {
  $queries = (@($evidence | ForEach-Object { "$($_.id) $($_.tool) $($_.args) -> $(Get-Outcome $_)" }) -join "`n")
  if (-not $queries) { $queries = 'none yet' }
  $recent = New-Object System.Collections.ArrayList; $used = 0
  for ($i = $evidence.Count - 1; $i -ge 0; $i--) {
    $e = $evidence[$i]
    if ($e.step -lt $step - 2 -or $used + $e.text.Length -gt $recentChars) { break }
    [void]$recent.Insert(0, $e.text); $used += $e.text.Length
  }
  $latest = if ($recent.Count) { $recent -join "`n`n" } else { 'none yet' }
  $instr = Format-Template $spec.instructions[$mode] @{ calls_per_step = $perStep }
  $caseText = if ($script:case.Count) { ConvertTo-FleetJson $script:case } else { 'empty' }
  $qc = [string]$job.queue_context
  # {cache_break} splits the prompt into its stable start (host, directive,
  # queue context) and the step's state, so the start can be cached.
  $text = Format-Template (@($spec.step_prompt) -join "`n") @{
    cache_break = $cacheBreak; first_round = $firstRoundNote; host = $hostName; step = $step; max_steps = $maxSteps; tool_calls = $script:toolCalls; max_tool_calls = $maxCalls
    minutes_left = [math]::Max(0, [int]($deadline - [DateTime]::UtcNow).TotalMinutes); now = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
    directive = [string]$job.directive; queue_context = $qc; case_file = $caseText; queries = $queries; latest = $latest
    nudge = $nudge; instruction = $instr }
  return ,@($text -split [regex]::Escape($cacheBreak))
}
$cacheBreak = [string][char]0 + 'cache-break' + [char]0

# ------------------------------------------------------------------ the loop

# The first evidence round: queries almost every investigation starts with,
# run before the first model call so the model starts from their results.
if ($firstRound -and $spec.Contains('first_round')) {   # $spec is a dictionary, not an object
  $ids = @()
  foreach ($f in @($spec.first_round)) {
    if (@(Get-FleetToolNames) -notcontains [string]$f.tool -or $script:toolCalls -ge $maxCalls) { continue }
    $fargs = @{}
    if ($f.Contains('args') -and $f.args) { foreach ($k in $f.args.Keys) { $fargs[[string]$k] = $f.args[$k] } }
    Add-Evidence 0 ([string]$f.tool) $fargs
    $ids += $evidence[$evidence.Count - 1].id
  }
  if ($ids.Count) { $firstRoundNote = Format-Template ([string]$spec.first_round_note) @{ ids = ($ids -join ', ') } }
}

$final = $null
$endReason = 'the step limit was reached'
$mode = 'normal'; $nudge = ''; $empty = 0; $step = 0; $modelError = ''
$modelTimeout = $model.timeout
Write-FleetLog $logName "task ${taskId}: investigating with $($model.backend)/$($model.model)"
while ($step -lt $maxSteps -or $mode -eq 'finish') {
  $step++
  if ($mode -eq 'normal' -or $mode -eq 'query') {
    if ($step -ge $maxSteps -or $script:toolCalls -ge $maxCalls -or $empty -ge 2 -or
        ([DateTime]::UtcNow.AddMinutes(3) -gt $deadline)) {
      $mode = 'final'
      # Used only if the model then gives no assessment
      $endReason = if ($empty -ge 2) { 'the model stopped calling tools' }
                   elseif ($script:toolCalls -ge $maxCalls) { 'the query limit was reached' }
                   elseif ($step -ge $maxSteps) { 'the step limit was reached' }
                   else { 'the time limit was near' }
    }
  }
  $offered = switch ($mode) {
    'normal' { $collectDecl + $controlDecl }
    'query'  { $collectDecl + @($controlDecl | Where-Object { $_.name -eq 'finish_investigation' }) }
    'final'  { $controlDecl }
    'finish' { @($controlDecl | Where-Object { $_.name -eq 'finish_investigation' }) }
  }
  $promptParts = Get-StepPrompt $step $mode $nudge
  $prompt = $promptParts -join ''
  $nudge = ''
  $reply = $null
  # No model call may outlast the investigation's deadline.
  $model.timeout = [int][math]::Max(60, [math]::Min($modelTimeout, ($deadline - [DateTime]::UtcNow).TotalSeconds))
  for ($attempt = 1; $attempt -le 2 -and -not $reply; $attempt++) {
    try { $reply = Invoke-FleetModel -Settings $model -System $system -User $prompt -UserParts $promptParts -Tools $offered -Force $true }
    catch {
      Write-FleetLog $logName "task ${taskId}: step $step model call failed (attempt $attempt): $($_.Exception.Message)" warn
      if ($attempt -eq 2) { $modelError = $_.Exception.Message } else { Start-Sleep -Seconds 10 }
    }
  }
  if (-not $reply) { $endReason = "the model failed: $modelError"; break }
  $script:tokens += [int]$reply.tokens
  $script:cacheRead += [int]$reply.cache_read; $script:cacheWrite += [int]$reply.cache_write
  $calls = @($reply.calls)
  if (-not $calls.Count) { $empty++; $nudge = $spec.nudges.no_calls; if ($mode -eq 'final') { $mode = 'finish' } elseif ($mode -eq 'finish') { break }; continue }
  $empty = 0
  $unknown = @(); $repeated = New-Object System.Collections.ArrayList; $queried = 0; $updated = $false
  foreach ($c in $calls) {
    $n = [string]$c.name
    $offeredNames = @($offered | ForEach-Object { $_.name })
    if ($offeredNames -notcontains $n) { $unknown += $n; continue }
    switch ($n) {
      'update_case_file' {
        $script:case = [ordered]@{}
        foreach ($k in @('timeline', 'indicators', 'open_questions', 'notes')) { if ($c.args.Contains($k)) { $script:case[$k] = $c.args[$k] } }
        $updated = $true
      }
      'finish_investigation' { $final = $c.args }
      default {
        $e = Get-EarlierRun $n $c.args
        if ($null -ne $e) {
          if (-not $repeated.Contains($e)) { [void]$repeated.Add($e) }
          [void]$script:repeats.Add($e.id)
          Write-FleetLog $logName "task ${taskId}: step ${step}: $n repeats $($e.id); not run again"
          continue
        }
        if ($queried -ge $perStep -or $script:toolCalls -ge $maxCalls) { continue }
        Add-Evidence $step $n $c.args
        $queried++
      }
    }
  }
  if ($unknown.Count) { $nudge = Format-Template $spec.nudges.unknown_tool @{ names = ($unknown -join ', ') } }
  if ($repeated.Count) {
    $nudge += Format-Template $spec.nudges.repeated_query @{
      queries = (@($repeated | ForEach-Object { "$($_.tool) $($_.args) = $($_.id)" }) -join '; ')
      results = (@($repeated | ForEach-Object { $_.text }) -join "`n`n") }
  }
  if ($final) { $endReason = 'finished'; break }
  if ($mode -eq 'final' -or $mode -eq 'finish') { if ($mode -eq 'finish') { break }; $mode = 'finish'; continue }
  $mode = if ($updated -and $queried -eq 0) { 'query' } else { 'normal' }
  if ([DateTime]::UtcNow -gt $deadline) { $endReason = 'the time limit was reached'; $mode = 'finish' }
}

# ------------------------------------------------------------------ the report

$valid = @{}
foreach ($e in $evidence) { if (-not $e.error) { $valid[$e.id] = $true } }
$warnings = New-Object System.Collections.ArrayList
if ($script:repeats.Count) {
  $ids = @($script:repeats | Select-Object -Unique) -join ', '
  [void]$warnings.Add("$($script:repeats.Count) repeated quer$(if ($script:repeats.Count -eq 1) { 'y was' } else { 'ies were' }) not run again (same as $ids).")
}
# Query IDs (Q1, Q2, ...) cited in a field. Models sometimes write prose there
# ("Q3: logons from ..."), so only the IDs are taken; the rest of the text is
# ignored. An ID that did not run or failed is removed and reported.
function Get-Cited($ids, [string]$where) {
  $good = @(); $bad = @(); $text = $false
  foreach ($i in @($ids)) {
    $str = [string]$i
    if ($str.Trim()) { $text = $true }
    foreach ($m in [regex]::Matches($str.ToUpperInvariant(), '\bQ(\d{1,4})\b')) {
      $s = 'Q' + [int]$m.Groups[1].Value
      if ($valid.ContainsKey($s)) { if ($good -notcontains $s) { $good += $s } }
      elseif ($bad -notcontains $s) { $bad += $s }
    }
  }
  if ($bad.Count) { [void]$warnings.Add("$where cited $($bad -join ', '), which did not run or failed; removed.") }
  elseif ($text -and -not $good.Count) { [void]$warnings.Add("$where cites no query by its ID.") }
  return $good
}
function Get-Field($h, [string]$k) { if ($h -and $h.Contains($k) -and $null -ne $h[$k]) { return $h[$k] } }
# The items of a list field. Some models send an array argument as a
# JSON-encoded string, sometimes with stray characters after it; it is
# decoded, not printed raw (and not dropped, for lists of objects).
function Get-ListField($h, [string]$k) {
  $v = Get-Field $h $k
  if ($v -is [string]) {
    $t = $v.Trim()
    if ($t.StartsWith('[')) {
      foreach ($cand in @($t, $t.Substring(0, $t.LastIndexOf(']') + 1))) {
        $parsed = $null
        try { $parsed = ConvertTo-FleetHashtable (ConvertFrom-FleetJson $cand) } catch { $parsed = $null }
        if ($null -ne $parsed) { foreach ($x in @($parsed)) { $x }; return }
      }
    }
  }
  foreach ($x in @($v)) { if ($null -ne $x) { $x } }
}

$lines = New-Object System.Collections.Generic.List[string]
$lines.Add("Node investigation report: $hostName")
$lines.Add("Task: $taskId")
$status = 'complete'
if ($final) {
  $verdict = [string](Get-Field $final 'verdict'); if (-not $verdict) { $verdict = 'inconclusive' }
  $conf = [string](Get-Field $final 'confidence'); if (-not $conf) { $conf = 'low' }
  $status = if ([string](Get-Field $final 'status') -eq 'escalation') { 'escalation' } else { 'complete' }
  $lines.Add("Verdict: $verdict (confidence $conf)")
  $lines.Add("Status: $status")
  $lines.Add(''); $lines.Add('Summary'); $lines.Add([string](Get-Field $final 'summary'))
  $findings = @(Get-ListField $final 'findings')
  $lines.Add(''); $lines.Add('Findings')
  $n = 0
  foreach ($f in $findings) {
    if (-not ($f -is [System.Collections.IDictionary])) { continue }
    $n++
    $cited = @(Get-Cited (Get-Field $f 'evidence') "Finding $n")
    $ev = if ($cited.Count) { " [$($cited -join ', ')]" } else { ' [no valid evidence cited]' }
    $lines.Add("- $([string](Get-Field $f 'statement'))$ev")
  }
  if (-not $n) { $lines.Add('- none recorded') }
} else {
  $status = if ($endReason -like 'the model failed*' -and -not $evidence.Count) { 'failed' } else { 'escalation' }
  $lines.Add('Verdict: none (the investigation ended without a final assessment)')
  $lines.Add("Status: $status")
  $lines.Add(''); $lines.Add('Summary')
  $lines.Add("The node investigation ended because $endReason, before the model gave a final assessment. " +
             'The case file and queries below are what it collected; an analyst needs to review them.')
}

# An entry that cites no query says so, as findings do, instead of printing [].
function Get-CiteTag($cited) { if (@($cited).Count) { " [$(@($cited) -join ', ')]" } else { ' [no query cited]' } }
# Timeline in time order: entries whose time does not parse go last, in the
# order the model gave them.
$tlRows = New-Object System.Collections.Generic.List[object]
foreach ($t in @(Get-ListField $script:case 'timeline')) {
  if (-not ($t -is [System.Collections.IDictionary])) { continue }
  $at = [datetime]::MinValue
  $ok = [datetime]::TryParse([string](Get-Field $t 'time'), [Globalization.CultureInfo]::InvariantCulture,
                             [Globalization.DateTimeStyles]::AdjustToUniversal, [ref]$at)
  $tlRows.Add([pscustomobject]@{ Entry = $t; Unparsed = [int](-not $ok); At = $at; Order = $tlRows.Count })
}
$tl = @($tlRows | Sort-Object Unparsed, At, Order | ForEach-Object { $_.Entry })
if ($tl.Count) {
  $lines.Add(''); $lines.Add('Timeline (case file)')
  $i = 0
  foreach ($t in $tl) {
    $i++
    $cited = @(Get-Cited (Get-Field $t 'evidence') "Timeline entry $i")
    $lines.Add("- $([string](Get-Field $t 'time')) $([string](Get-Field $t 'event'))$(Get-CiteTag $cited)")
  }
}
$ind = @(Get-ListField $script:case 'indicators')
if ($ind.Count) {
  $lines.Add(''); $lines.Add('Indicators (case file)')
  $i = 0
  foreach ($t in $ind) {
    if (-not ($t -is [System.Collections.IDictionary])) { continue }
    $i++
    $cited = @(Get-Cited (Get-Field $t 'evidence') "Indicator $i")
    $lines.Add("- $([string](Get-Field $t 'type')): $([string](Get-Field $t 'value'))$(Get-CiteTag $cited)")
  }
}
foreach ($sec in @(@('not_determined', 'Could not determine', $final), @('recommended_actions', 'Recommended actions (for the analyst; nothing was changed on this host)', $final),
                   @('open_questions', 'Open questions (case file)', $script:case))) {
  $items = @(Get-ListField $sec[2] $sec[0])
  if ($items.Count) { $lines.Add(''); $lines.Add($sec[1]); foreach ($x in $items) { $lines.Add("- $x") } }
}
$notes = [string](Get-Field $script:case 'notes')
if ($notes) { $lines.Add(''); $lines.Add('Notes (case file)'); $lines.Add($notes) }

$lines.Add(''); $lines.Add('Queries')
if ($evidence.Count) { foreach ($e in $evidence) { $lines.Add("$($e.id) $($e.tool) $($e.args) -> $(Get-Outcome $e)") } } else { $lines.Add('none') }
$failed = @($evidence | Where-Object { $_.error })
if ($failed.Count) { [void]$warnings.Add("$($failed.Count) quer$(if ($failed.Count -eq 1) { 'y' } else { 'ies' }) failed ($(@($failed | ForEach-Object { $_.id }) -join ', ')): what they would have shown was not checked.") }
if ($warnings.Count) { $lines.Add(''); $lines.Add('Check'); foreach ($w in $warnings) { $lines.Add("- $w") } }
$secs = [int]([DateTime]::UtcNow - $started).TotalSeconds
$lines.Add('')
$lines.Add("Engine: AI Fleet node loop (Windows PowerShell $($PSVersionTable.PSVersion)); model $($model.backend)/$($model.model); " +
           $(if ($deploymentContext) { '' } else { 'deployment context off (NODE_DEPLOYMENT_CONTEXT); ' }) +
           "$step step(s), $($evidence.Count) quer$(if ($evidence.Count -eq 1) { 'y' } else { 'ies' }), about $($script:tokens) tokens (cache read $($script:cacheRead), written $($script:cacheWrite)), $secs s; ended: $endReason. " +
           'Read-only collection; nothing on this host was changed.')

Write-Result $status ($lines -join "`n")
Write-FleetLog $logName "task ${taskId}: report written ($status, $endReason, $($evidence.Count) queries, $secs s)"
