# exec-core.psm1 - governed remediation for the Windows node (v0.2, recs #1-#3).
#
# PowerShell port of transport/node/{intent,gate,approvals,exec-core}.js,
# using the same policy.json. For one {intent, approval} request it:
#   1. adjudicates the structured intent against policy.json (DENY and ASK
#      never auto-execute; an invalid intent is DENY);
#   2. verifies the approval is HMAC-SHA256(key, sha256(canonical JSON of the
#      intent)), the digest intent.js computes, so a swapped argument fails;
#   3. consumes the digest exactly once (a file per digest created with
#      CreateNew, which fails if it exists), so a replay fails;
#   4. runs the mapped command with typed, validated arguments (no shell), or
#      dry-runs when the executor is not live or the op has no mapping.
# Every decision is appended to exec-log.jsonl.

Set-StrictMode -Version 2.0
Import-Module (Join-Path $PSScriptRoot 'AgenticFleet.psm1')
Import-Module (Join-Path $PSScriptRoot 'contain.psm1')

$script:Codes = @{ OK = 0; USAGE = 2; DENY = 3; ASK = 4; BAD_APPROVAL = 5; REPLAY = 6; EXEC_ERROR = 7 }

function Read-FleetPolicy([string]$Path) {
  return (ConvertFrom-Json -InputObject ([System.IO.File]::ReadAllText($Path)))
}

function Read-FleetExecKey([string]$Path) {
  # Hex text (openssl rand -hex 32 on the orchestrator); the HMAC key is the
  # lower-case hex string's bytes, as in approvals.js readKey().
  $k = ([System.IO.File]::ReadAllText($Path)).Trim()
  if ($k -notmatch '^[0-9a-fA-F]{64,}$') { throw "remediation key in $Path must be at least 64 hex characters" }
  return [System.Text.Encoding]::ASCII.GetBytes($k.ToLowerInvariant())
}

function Test-ArgType([string]$spec, $v) {
  if ($spec.StartsWith('enum:')) { return ($v -is [string]) -and (($spec.Substring(5) -split ',') -ccontains $v) }
  switch ($spec) {
    'ipv4' { return ($v -is [string]) -and ($v -match '^(\d{1,3}\.){3}\d{1,3}$') -and -not (@($v.Split('.') | Where-Object { [int]$_ -gt 255 })) }
    'int' { return (($v -is [int]) -or ($v -is [long])) -and $v -ge 0 }
    'token' { return ($v -is [string]) -and ($v -cmatch '^[A-Za-z0-9._-]{1,64}$') }
    'abspath' { return ($v -is [string]) -and ($v -match '^/[^\x00]{1,4096}$') -and -not (($v -split '/') -contains '..') }
    'winpath' { return ($v -is [string]) -and ($v -match '^[A-Za-z]:\\[^\x00]{1,4096}$') -and -not ($v -match '(^|\\)\.\.(\\|$)') }
    'endpoints' {
      # As intent.js: "host:port,..." (up to 32; may be empty)
      if (-not ($v -is [string]) -or $v.Length -gt 4096) { return $false }
      if ($v -eq '') { return $true }
      $items = $v.Split(',')
      if ($items.Count -gt 32) { return $false }
      foreach ($e in $items) {
        if ($e -cnotmatch '^(\[[0-9A-Fa-f:.]{2,45}\]|[A-Za-z0-9][A-Za-z0-9.-]{0,252}):(\d{1,5})$') { return $false }
        $p = [int]$Matches[2]
        if ($p -lt 1 -or $p -gt 65535) { return $false }
      }
      return $true
    }
  }
  return $false
}

function Test-FleetIntent($intent, $policy) {
  # Mirrors intent.js validateIntent(): unknown op, missing/extra/ill-typed
  # argument, missing task_id or short nonce -> not ok.
  if ($null -eq $intent -or $intent.GetType().FullName -ne 'System.Management.Automation.PSCustomObject') { return @{ ok = $false; error = 'intent not an object' } }
  $op = $intent.PSObject.Properties['op']
  if (-not $op -or -not ($op.Value -is [string]) -or -not $policy.ops.PSObject.Properties[$op.Value]) { return @{ ok = $false; error = "unknown op: $(if ($op) { $op.Value })" } }
  $tid = $intent.PSObject.Properties['task_id']
  if (-not $tid -or -not ($tid.Value -is [string]) -or -not $tid.Value) { return @{ ok = $false; error = 'missing task_id' } }
  $nonce = $intent.PSObject.Properties['nonce']
  if (-not $nonce -or -not ($nonce.Value -is [string]) -or $nonce.Value.Length -lt 8) { return @{ ok = $false; error = 'missing/short nonce' } }
  $schema = $policy.ops.($op.Value).PSObject.Properties['args']
  $schemaProps = if ($schema -and $schema.Value) { @($schema.Value.PSObject.Properties) } else { @() }
  $a = $intent.PSObject.Properties['args']
  $argProps = if ($a -and $a.Value -and $a.Value.GetType().FullName -eq 'System.Management.Automation.PSCustomObject') { @($a.Value.PSObject.Properties) } else { @() }
  $names = @($schemaProps | ForEach-Object { $_.Name })
  foreach ($p in $argProps) { if ($names -cnotcontains $p.Name) { return @{ ok = $false; error = "unexpected arg: $($p.Name)" } } }
  foreach ($s in $schemaProps) {
    $p = @($argProps | Where-Object { $_.Name -ceq $s.Name })
    if (-not $p.Count) { return @{ ok = $false; error = "missing arg: $($s.Name)" } }
    if (-not (Test-ArgType ([string]$s.Value) $p[0].Value)) { return @{ ok = $false; error = "bad arg $($s.Name) (expected $($s.Value))" } }
  }
  return @{ ok = $true }
}

function Get-FleetVerdict($intent, $policy) {
  $v = Test-FleetIntent $intent $policy
  if (-not $v.ok) { return @{ verdict = 'DENY'; reason = $v.error } }
  $verdict = ([string]$policy.ops.($intent.op).verdict).ToUpperInvariant()
  if (-not $verdict) { $verdict = 'DENY' }
  if (@('ALLOW', 'ASK', 'DENY') -cnotcontains $verdict) { return @{ verdict = 'DENY'; reason = "invalid policy verdict for $($intent.op)" } }
  return @{ verdict = $verdict; reason = "policy:$($intent.op)" }
}

function Get-FleetIntentDigest($intent) { Get-FleetSha256Hex (Get-FleetCanonicalJson $intent) }

function Test-FleetApproval([byte[]]$Key, $intent, [string]$token) {
  $expected = Get-FleetHmacHex -Key $Key -Text (Get-FleetIntentDigest $intent)
  if ($token -notmatch '^[0-9a-fA-F]+$' -or $token.Length -ne $expected.Length) { return $false }
  $t = $token.ToLowerInvariant(); $diff = 0
  for ($i = 0; $i -lt $expected.Length; $i++) { $diff = $diff -bor ([int][char]$expected[$i] -bxor [int][char]$t[$i]) }
  return ($diff -eq 0)
}

function Use-FleetApproval([string]$ConsumedDir, $intent) {
  # 'ok' the first time this exact intent is consumed, 'replay' afterwards.
  if (-not (Test-Path -LiteralPath $ConsumedDir)) { New-Item -ItemType Directory -Force -Path $ConsumedDir | Out-Null }
  $d = Get-FleetIntentDigest $intent
  $path = Join-Path $ConsumedDir "$d.json"
  try {
    $fs = New-Object System.IO.FileStream ($path, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
  } catch [System.IO.IOException] { return 'replay' }
  try {
    $b = [System.Text.Encoding]::UTF8.GetBytes((ConvertTo-FleetJson ([ordered]@{ task_id = $intent.task_id; op = $intent.op; consumed_at = [DateTime]::UtcNow.ToString('o') })))
    $fs.Write($b, 0, $b.Length)
  } finally { $fs.Dispose() }
  return 'ok'
}

function Write-FleetExecLog([string]$LogFile, $intent, [string]$verdict, [string]$outcome, [string]$detail) {
  $tid = $null; $op = $null
  if ($intent -and $intent.GetType().FullName -eq 'System.Management.Automation.PSCustomObject') {
    if ($intent.PSObject.Properties['task_id']) { $tid = $intent.task_id }
    if ($intent.PSObject.Properties['op']) { $op = $intent.op }
  }
  $line = ConvertTo-FleetJson ([ordered]@{ ts = [DateTime]::UtcNow.ToString('o'); task_id = $tid; op = $op; verdict = $verdict; outcome = $outcome; detail = $detail })
  [System.IO.File]::AppendAllText($LogFile, $line + "`n")
}

function Get-FleetExecCommands([string]$op, $a) {
  # Command per op, as in exec-core.js commandFor() for win32. An op with no
  # mapping stays dry-run even when the executor is live.
  switch ($op) {
    'block_ip' {
      $dirs = switch ($a.direction) { 'outbound' { @('out') } 'both' { @('in', 'out') } default { @('in') } }
      return @($dirs | ForEach-Object { ,@('netsh.exe', 'advfirewall', 'firewall', 'add', 'rule', "name=agentic-fleet-block-$($a.ip)-$_", "dir=$_", 'action=block', "remoteip=$($a.ip)") })
    }
    'kill_process' { return @(,@('taskkill.exe', '/PID', [string]$a.pid)) }
    'disable_service' { return @(@('sc.exe', 'config', $a.name, 'start=', 'disabled'), @('sc.exe', 'stop', $a.name)) }
  }
  return $null   # quarantine_file_win: unmapped pending a vetted quarantine directory
}

function Invoke-FleetExecRequest {
  # ctx: @{ Policy; Key; ConsumedDir; LogFile; Live; Caller }
  # Returns @{ code; verdict; outcome; message }.
  param($Request, [hashtable]$Ctx)
  $intent = $null; $approval = $null
  if ($Request -and $Request.GetType().FullName -eq 'System.Management.Automation.PSCustomObject') {
    if ($Request.PSObject.Properties['intent']) { $intent = $Request.intent }
    if ($Request.PSObject.Properties['approval']) { $approval = $Request.approval }
  }
  $tag = if ($Ctx.Caller) { " [$($Ctx.Caller)]" } else { '' }
  $log = { param($v, $o, $d) Write-FleetExecLog $Ctx.LogFile $intent $v $o ($d + $tag) }

  if ($null -eq $intent -or $intent.GetType().FullName -ne 'System.Management.Automation.PSCustomObject' -or -not ($approval -is [string])) {
    & $log 'DENY' 'refused' 'malformed request'
    return @{ code = $script:Codes.USAGE; verdict = 'DENY'; outcome = 'refused'; message = 'request must be {intent:{...}, approval:"<hex>"}' }
  }
  $v = Get-FleetVerdict $intent $Ctx.Policy
  if ($v.verdict -eq 'DENY') {
    & $log 'DENY' 'refused' $v.reason
    return @{ code = $script:Codes.DENY; verdict = 'DENY'; outcome = 'refused'; message = "DENY: $($v.reason)" }
  }
  if ($v.verdict -eq 'ASK') {
    & $log 'ASK' 'refused' 'non-interactive'
    return @{ code = $script:Codes.ASK; verdict = 'ASK'; outcome = 'refused'; message = "ASK: $($intent.op) requires human approval; not auto-executed." }
  }
  if (-not (Test-FleetApproval $Ctx.Key $intent $approval)) {
    & $log 'ALLOW' 'refused' 'approval not bound to this intent'
    return @{ code = $script:Codes.BAD_APPROVAL; verdict = 'ALLOW'; outcome = 'refused'; message = 'bad approval: not HMAC-bound to this exact intent (swapped bytes or wrong key).' }
  }
  if ((Use-FleetApproval $Ctx.ConsumedDir $intent) -eq 'replay') {
    & $log 'ALLOW' 'refused' 'approval already consumed'
    return @{ code = $script:Codes.REPLAY; verdict = 'ALLOW'; outcome = 'refused'; message = 'replay: this approval was already consumed (single-use).' }
  }
  if ($intent.op -eq 'contain_host' -or $intent.op -eq 'release_host') { return (Invoke-FleetContainment $intent $Ctx $log) }
  $cmds = Get-FleetExecCommands $intent.op $intent.args
  $shown = if ($cmds) { ConvertTo-FleetJson $cmds } else { ConvertTo-FleetJson $intent.args }
  if (-not $Ctx.Live -or -not $cmds) {
    $outcome = if ($cmds) { 'dry-run' } else { 'dry-run(no-map)' }
    & $log 'ALLOW' $outcome $shown
    $why = if ($Ctx.Live) { 'no command map on this platform' } else { 'executor not live' }
    return @{ code = $script:Codes.OK; verdict = 'ALLOW'; outcome = $outcome; message = "DRY-RUN $($intent.op) (${why}): $shown" }
  }
  try {
    foreach ($c in $cmds) {
      $exe = $c[0]; $rest = @($c | Select-Object -Skip 1)
      $out = & $exe @rest 2>&1
      if ($LASTEXITCODE -ne 0) { throw "$exe exited with $LASTEXITCODE`: $(($out | Out-String).Trim())" }
    }
    & $log 'ALLOW' 'executed' $shown
    return @{ code = $script:Codes.OK; verdict = 'ALLOW'; outcome = 'executed'; message = "executed $($intent.op)" }
  } catch {
    & $log 'ALLOW' 'exec-error' $_.Exception.Message
    return @{ code = $script:Codes.EXEC_ERROR; verdict = 'ALLOW'; outcome = 'exec-error'; message = "execution error: $($_.Exception.Message)" }
  }
}

function Invoke-FleetContainment($intent, [hashtable]$Ctx, [scriptblock]$log) {
  # contain_host / release_host, after the policy and approval checks.
  $ok = { param($o, $m) & $log 'ALLOW' $o $m; return @{ code = $script:Codes.OK; verdict = 'ALLOW'; outcome = $o; message = $m } }
  $stateDir = $Ctx.StateDir
  if (-not $stateDir) { return (& $ok 'dry-run(no-map)' "DRY-RUN $($intent.op): the executor has no state directory") }
  try {
    if ($intent.op -eq 'release_host') {
      $was = Read-FleetContainState $stateDir
      if (-not $Ctx.Live) { return (& $ok 'dry-run' "DRY-RUN release_host (executor not live): $(if ($was.contained) { 'would release containment' } else { 'the host is not contained' })") }
      Invoke-FleetContainRelease $was
      $st = [pscustomobject]@{ contained = $false; released_at = [DateTime]::UtcNow.ToString('o'); task_id = $intent.task_id }
      Write-FleetContainState $stateDir $st; Write-FleetExecStatus $Ctx.StatusFile $true $st
      return (& $ok 'executed' $(if ($was.contained) { 'released: normal network access restored' } else { 'released (the host was not contained)' }))
    }
    $plan = Get-FleetContainPlan ([string]$intent.args.allow) $Ctx.NodeConfig $Ctx.Resolvers $Ctx.Dhcp $Ctx.Lookup
    $allowed = (@($plan.endpoints | ForEach-Object { "$($_.ip):$($_.port) ($($_.why))" }) -join ', ')
    $extra = "$allowed; DNS $(if ($plan.resolvers.Count) { $plan.resolvers -join ', ' } else { 'none' })"
    if ($plan.unresolved.Count) { $extra += "; not resolved, so not allowed: $($plan.unresolved -join ', ')" }
    if (-not $Ctx.Live) { return (& $ok 'dry-run' "DRY-RUN contain_host (executor not live): would allow only $extra") }
    $profiles = Invoke-FleetContainApply $plan $stateDir
    $st = [pscustomobject]@{ contained = $true; since = [DateTime]::UtcNow.ToString('o'); task_id = $intent.task_id
                             plan = $plan; profiles = $profiles; confirmed = $false }
    Write-FleetContainState $stateDir $st; Write-FleetExecStatus $Ctx.StatusFile $true $st
    $after = Invoke-FleetContainCheck $stateDir $Ctx.StatusFile $true $Ctx.Probe
    $conf = if ($after.PSObject.Properties['confirmed'] -and $after.confirmed) { 'The orchestrator is reachable.' } else { 'The orchestrator is not reachable yet; the node releases itself if it never is within 10 minutes.' }
    return (& $ok 'executed' "contained: allows only $extra. $conf")
  } catch {
    & $log 'ALLOW' 'exec-error' $_.Exception.Message
    return @{ code = $script:Codes.EXEC_ERROR; verdict = 'ALLOW'; outcome = 'exec-error'; message = "execution error: $($_.Exception.Message)" }
  }
}

Export-ModuleMember -Function Read-FleetPolicy, Read-FleetExecKey, Get-FleetVerdict, Get-FleetIntentDigest, Test-FleetApproval, Invoke-FleetExecRequest, Get-FleetExecCommands
