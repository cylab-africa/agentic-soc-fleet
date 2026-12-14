# exec-core.psm1 - governed remediation for the Windows node (design recs #1-#3).
#
# PowerShell port of transport/node/{intent,gate,approvals,exec-core}.js,
# using the same policy.json. For one {intent, approval} request it:
#   1. adjudicates the structured intent against policy.json (DENY and ASK
#      never auto-execute; an invalid intent is DENY);
#   2. verifies the approval is HMAC-SHA256(key, sha256(canonical JSON of the
#      intent)), the digest intent.js computes, so a swapped argument fails;
#   3. consumes the digest exactly once (a file per digest created with
#      CreateNew, which fails if it exists), so a replay fails;
#   4. hands the intent to actions.psm1, which refuses protected objects,
#      records the prior state as evidence, runs cmdlets with every value as a
#      parameter (no shell), and checks the result; dry-run unless live.
# Every decision is appended to exec-log.jsonl.

Set-StrictMode -Version 2.0
Import-Module (Join-Path $PSScriptRoot 'AgenticFleet.psm1')
Import-Module (Join-Path $PSScriptRoot 'contain.psm1')
Import-Module (Join-Path $PSScriptRoot 'actions.psm1')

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

function Test-FleetAscii($v) { return ($v -is [string]) -and ($v -cmatch '^[\x20-\x7e]*$') }

function Test-FleetIpNet($v) {
  # As intent.js ipnet(): IPv4 or IPv6, optionally /prefix (>= /8 or /16); no zone ids
  if (-not ($v -is [string]) -or $v.Length -lt 1 -or $v.Length -gt 64 -or -not (Test-FleetAscii $v)) { return $false }
  $parts = $v.Split('/')
  if ($parts.Count -gt 2 -or $parts[0].Contains('%')) { return $false }
  $ip = $null
  if (-not [System.Net.IPAddress]::TryParse($parts[0], [ref]$ip)) { return $false }
  $v4 = $ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork
  if ($v4 -and $parts[0] -notmatch '^(\d{1,3}\.){3}\d{1,3}$') { return $false }
  if (-not $v4 -and -not $parts[0].Contains(':')) { return $false }
  if ($parts.Count -eq 1) { return $true }
  if ($parts[1] -notmatch '^\d{1,3}$') { return $false }
  $len = [int]$parts[1]
  if ($v4) { return ($len -ge 8 -and $len -le 32) } else { return ($len -ge 16 -and $len -le 128) }
}

function Test-FleetIsInt($v) { return ($v -is [int]) -or ($v -is [long]) }

function Test-ArgType([string]$spec, $v) {
  # Mirrors intent.js TYPES and checkType(); a trailing ? (optional) is ignored here.
  $spec = $spec -replace '\?$', ''
  if ($spec.StartsWith('enum:')) { return ($v -is [string]) -and (($spec.Substring(5) -split ',') -ccontains $v) }
  switch ($spec) {
    'ipv4' { return ($v -is [string]) -and ($v -cmatch '^(\d{1,3}\.){3}\d{1,3}$') -and -not (@($v.Split('.') | Where-Object { [int]$_ -gt 255 })) }
    'ipnet' { return (Test-FleetIpNet $v) }
    'int' { return (Test-FleetIsInt $v) -and $v -ge 0 }
    'pid' { return (Test-FleetIsInt $v) -and $v -gt 1 -and $v -le 4194304 }
    'bool' { return ($v -is [bool]) }
    'token' { return ($v -is [string]) -and ($v -cmatch '^[A-Za-z0-9_][A-Za-z0-9._@-]{0,63}$') }
    'username' { return ($v -is [string]) -and ($v -cmatch '^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$') -and ($v -cnotmatch '^\.+$') }
    'timestamp' {
      if (-not ($v -is [string]) -or $v -cnotmatch '^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,9})?Z$') { return $false }
      $d = [DateTime]::MinValue
      return [DateTime]::TryParse(($v -replace '(\.\d{1,7})\d*Z$', '$1Z'), [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal, [ref]$d)
    }
    'sha256' { return ($v -is [string]) -and ($v -cmatch '^[0-9a-fA-F]{64}$') }
    'fingerprint' { return ($v -is [string]) -and ($v -cmatch '^SHA256:[A-Za-z0-9+/]{43}$') }
    'domain' { return ($v -is [string]) -and $v.Length -le 253 -and ($v -cmatch '^(?=[A-Za-z0-9])([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z][A-Za-z0-9-]{0,61}[A-Za-z0-9]$') }
    'label' { return ($v -is [string]) -and ($v -cmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$') }
    'taskname' {
      return ($v -is [string]) -and $v.Length -le 256 -and (Test-FleetAscii $v) -and
             ($v -cmatch '^(\\[A-Za-z0-9 ._()-]{1,128})+$|^[A-Za-z0-9_][A-Za-z0-9._@-]{0,120}\.timer$') -and ($v -cnotmatch '(^|\\)\.\.?(\\|$)')
    }
    'entryname' { return ($v -is [string]) -and ($v -cmatch '^[A-Za-z0-9_][A-Za-z0-9 ._()@{}-]{0,254}$') -and -not $v.Contains('..') }
    'evidence' { return ($v -is [string]) -and ($v -cmatch '^rem-[A-Za-z0-9-]{8,64}$') }
    'abspath' {
      if (-not ($v -is [string]) -or $v -cnotmatch '^/[\x20-\x7e]{1,4095}$' -or $v.Contains('//')) { return $false }
      $segs = $v.Split('/'); return -not (($segs -ccontains '..') -or ($segs -ccontains '.'))
    }
    'winpath' {
      return ($v -is [string]) -and ($v -cmatch '^[A-Za-z]:\\[\x20-\x7e]{1,4093}$') -and ($v -cnotmatch '(^|\\)\.\.?(\\|$)') -and
             ($v.Substring(2) -cnotmatch '[<>"|?*]') -and -not $v.Contains('\\')
    }
    'filepath' { return (Test-ArgType 'abspath' $v) -or (Test-ArgType 'winpath' $v) }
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
  # argument (optional ones, typed "...?", may be left out), a malformed
  # task_id or a short nonce -> not ok.
  if ($null -eq $intent -or $intent.GetType().FullName -ne 'System.Management.Automation.PSCustomObject') { return @{ ok = $false; error = 'intent not an object' } }
  $op = $intent.PSObject.Properties['op']
  if (-not $op -or -not ($op.Value -is [string]) -or -not $policy.ops.PSObject.Properties[$op.Value]) { return @{ ok = $false; error = "unknown op: $(if ($op) { $op.Value })" } }
  $tid = $intent.PSObject.Properties['task_id']
  if (-not $tid -or -not ($tid.Value -is [string]) -or $tid.Value -cnotmatch '^[A-Za-z0-9._:-]{1,128}$') { return @{ ok = $false; error = 'missing task_id' } }
  $nonce = $intent.PSObject.Properties['nonce']
  if (-not $nonce -or -not ($nonce.Value -is [string]) -or $nonce.Value.Length -lt 8) { return @{ ok = $false; error = 'missing/short nonce' } }
  # The orchestrator's execution mode, signed with the rest of the intent (missing: dry-run)
  $mode = $intent.PSObject.Properties['mode']
  if ($mode -and @('live', 'dry-run') -cnotcontains [string]$mode.Value) { return @{ ok = $false; error = 'bad mode' } }
  $schema = $policy.ops.($op.Value).PSObject.Properties['args']
  $schemaProps = if ($schema -and $schema.Value) { @($schema.Value.PSObject.Properties) } else { @() }
  $a = $intent.PSObject.Properties['args']
  if ($a -and $null -ne $a.Value -and $a.Value.GetType().FullName -ne 'System.Management.Automation.PSCustomObject') { return @{ ok = $false; error = 'args must be an object' } }
  $argProps = if ($a -and $a.Value) { @($a.Value.PSObject.Properties) } else { @() }
  $names = @($schemaProps | ForEach-Object { $_.Name })
  foreach ($p in $argProps) { if ($names -cnotcontains $p.Name) { return @{ ok = $false; error = "unexpected arg: $($p.Name)" } } }
  foreach ($s in $schemaProps) {
    $spec = [string]$s.Value
    $p = @($argProps | Where-Object { $_.Name -ceq $s.Name })
    if (-not $p.Count) {
      if ($spec.EndsWith('?')) { continue }
      return @{ ok = $false; error = "missing arg: $($s.Name)" }
    }
    if (-not (Test-ArgType $spec $p[0].Value)) { return @{ ok = $false; error = "bad arg $($s.Name) (expected $($spec -replace '\?$', ''))" } }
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
  # Kept for older callers: the cmdlets an op runs (actions.psm1 Get-FleetCommandFor)
  return (Get-FleetCommandFor $op $a)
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
  # Live or dry-run: the orchestrator decides (the mode it signed into the
  # intent), unless this host is pinned to dry-run ($Ctx.Live false).
  $run = $Ctx.Clone()
  $run.Live = [bool]$Ctx.Live -and [bool]$intent.PSObject.Properties['mode'] -and ([string]$intent.mode -eq 'live')
  if ($intent.op -eq 'contain_host' -or $intent.op -eq 'release_host') { return (Invoke-FleetContainment $intent $run $log) }
  # Protected objects, the prior-state record, the evidence copies and the
  # check afterwards are in actions.psm1.
  $res = Invoke-FleetAction $intent $run
  $code = switch ($res.outcome) { 'refused' { $script:Codes.DENY } 'exec-error' { $script:Codes.EXEC_ERROR } 'partial' { $script:Codes.EXEC_ERROR } default { $script:Codes.OK } }
  $verdict = if ($res.outcome -eq 'refused') { 'DENY' } else { 'ALLOW' }
  & $log 'ALLOW' $res.outcome $res.message
  return @{ code = $code; verdict = $verdict; outcome = $res.outcome; message = $res.message }
}

function Invoke-FleetContainment($intent, [hashtable]$Ctx, [scriptblock]$log) {
  # contain_host / release_host, after the policy and approval checks.
  $ok = { param($o, $m) & $log 'ALLOW' $o $m; return @{ code = $script:Codes.OK; verdict = 'ALLOW'; outcome = $o; message = $m } }
  $stateDir = $Ctx.StateDir
  if (-not $stateDir) { return (& $ok 'dry-run(no-map)' "DRY-RUN $($intent.op): the executor has no state directory") }
  try {
    if ($intent.op -eq 'release_host') {
      $was = Read-FleetContainState $stateDir
      if (-not $Ctx.Live) { return (& $ok 'dry-run' "DRY-RUN release_host: $(if ($was.contained) { 'would release containment' } else { 'the host is not contained' })") }
      Invoke-FleetContainRelease $was
      $st = [pscustomobject]@{ contained = $false; released_at = [DateTime]::UtcNow.ToString('o'); task_id = $intent.task_id }
      Write-FleetContainState $stateDir $st; Write-FleetExecStatus $Ctx.StatusFile $true $st
      return (& $ok 'executed' $(if ($was.contained) { 'released: normal network access restored' } else { 'released (the host was not contained)' }))
    }
    $plan = Get-FleetContainPlan ([string]$intent.args.allow) $Ctx.NodeConfig $Ctx.Resolvers $Ctx.Dhcp $Ctx.Lookup
    $allowed = (@($plan.endpoints | ForEach-Object { "$($_.ip):$($_.port) ($($_.why))" }) -join ', ')
    $extra = "$allowed; DNS $(if ($plan.resolvers.Count) { $plan.resolvers -join ', ' } else { 'none' })"
    if ($plan.unresolved.Count) { $extra += "; not resolved, so not allowed: $($plan.unresolved -join ', ')" }
    if (-not $Ctx.Live) { return (& $ok 'dry-run' "DRY-RUN contain_host: would allow only $extra") }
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

Export-ModuleMember -Function Read-FleetPolicy, Read-FleetExecKey, Get-FleetVerdict, Get-FleetIntentDigest, Test-FleetApproval, Invoke-FleetExecRequest,
  Get-FleetExecCommands, Get-FleetCommandFor, Get-FleetSupportedActions, Test-ArgType, Test-FleetIntent
