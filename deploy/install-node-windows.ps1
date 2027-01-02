#Requires -Version 5.1
<#
.SYNOPSIS
  Install, upgrade or remove the Agentic Security Fleet node on Windows.

.DESCRIPTION
  Everything runs on Windows PowerShell 5.1, which is part of Windows: no
  Node.js, OpenSSL or OpenClaw is installed. The script:
    - copies the node code to %ProgramFiles%\agentic-fleet (Administrators and
      SYSTEM can change it; others can only read it);
    - keeps settings, certificates, secrets, the spool and logs in
      %ProgramData%\agentic-fleet (SYSTEM and Administrators only);
    - enrolls the node with only the orchestrator's address and the enrollment
      secret (the secret proves each side to the other and is never sent): a
      non-exportable key in a machine key container and a CSR go up; the fleet
      CA, the node certificate, the report-ingest token and the model defaults
      come back, and the remediation key generated here is registered;
    - writes the per-node model settings (backend, URL, model, API key),
      offering the orchestrator's defaults;
    - registers the "Agentic Fleet Poll" scheduled task (SYSTEM, at startup,
      restarts on failure) and "Agentic Fleet Exec", the remediation executor
      (loopback only; live or dry-run as the orchestrator says, unless
      -ExecDryRun pins this host to dry-run; every action also needs an
      approval minted on the orchestrator with this node's key). With
      -NoRemediation it registers no executor: the node is investigation-only.

  Re-running it on an installed node upgrades the code in place and keeps the
  settings, enrollment and secrets, unless you choose to change them.

  Run from an elevated Windows PowerShell in the unpacked windows-node bundle:
    powershell -ExecutionPolicy Bypass -File .\deploy\install-node-windows.ps1
  Remove:
    powershell -ExecutionPolicy Bypass -File .\deploy\install-node-windows.ps1 -Uninstall

.PARAMETER Reenroll
  Enroll again even if the node already has a certificate (new key).
.PARAMETER ExecFollow
  The remediation executor follows the orchestrator's live or dry-run setting
  (SIEM AI Assistant > Settings). This is the default; use it to undo
  -ExecDryRun. -ExecLive is an older name for it.
.PARAMETER ExecDryRun
  Pin this host's remediation executor to dry-run, whatever the orchestrator
  says. Re-runs keep the host's choice.
.PARAMETER NoRemediation
  Investigation-only node: no remediation executor, and the poll client
  refuses any remediation (REMEDIATION_ENABLED false in node.json). Re-runs
  keep the earlier choice; the default is on.
.PARAMETER Remediation
  Turn remediation back on after -NoRemediation.
.PARAMETER Uninstall
  Remove the scheduled tasks and the code. Asks before deleting settings,
  certificates, secrets and the node key.
#>
[CmdletBinding()]
param([switch]$Reenroll, [switch]$ExecFollow, [switch]$ExecLive, [switch]$ExecDryRun, [switch]$NoRemediation, [switch]$Remediation,
      [switch]$Uninstall)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

function Log ($m) { Write-Host "[*] $m" -ForegroundColor Cyan }
function Info ($m) { Write-Host "[+] $m" -ForegroundColor Green }
function Warn ($m) { Write-Host "[!] $m" -ForegroundColor Yellow }
function Die ($m) { Write-Host "[x] $m" -ForegroundColor Red; exit 1 }
function Ask ($q, $default) {
  $s = if ($default) { " [$default]" } else { '' }
  $v = Read-Host "$q$s"
  if ([string]::IsNullOrWhiteSpace($v)) { return $default } else { return $v.Trim() }
}
function Ask-Required ($q, $default) {
  while ($true) { $v = Ask $q $default; if ($v) { return $v }; Warn 'A value is required.' }
}
function Ask-Secret ($q) {
  $ss = Read-Host -AsSecureString $q
  $b = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($ss)
  try { return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($b) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b) }
}
function Confirm-Yes ($q) { $a = Read-Host "$q [Y/n]"; return -not ($a -match '^(n|no)$') }
function Confirm-No ($q) { $a = Read-Host "$q [y/N]"; return ($a -match '^(y|yes)$') }

# ------------------------------------------------------------------ checks
$me = New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Die 'Run this from an elevated PowerShell (Run as administrator).'
}
if ($PSVersionTable.PSVersion.Major -lt 5) { Die "Windows PowerShell 5.1 or later is required (found $($PSVersionTable.PSVersion))." }
$release = 0
try { $release = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction Stop).Release } catch { }
if ($release -lt 461808) {
  Die '.NET Framework 4.7.2 or later is required (Windows 10 1803+, Windows 11 and Server 2019+ have it). Install it from Windows Update, then re-run.'
}

$bundle = Split-Path -Parent $PSScriptRoot
$src = Join-Path $bundle 'agentic-fleet'
$codeDir = Join-Path $env:ProgramFiles 'agentic-fleet'
$dataDir = Join-Path $env:ProgramData 'agentic-fleet'
$taskPoll = 'Agentic Fleet Poll'
$taskExec = 'Agentic Fleet Exec'
$installStarted = (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'")
# Records this run in install-times, so the fleet's own install or upgrade is not
# taken for tampering. The end is - until the run finishes.
function Save-InstallTime ($action, [switch]$Finished) {
  try {
    $f = Join-Path $dataDir 'install-times'
    $end = if ($Finished) { (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'") } else { '-' }
    $ver = ([string](Get-Content -LiteralPath (Join-Path $bundle 'VERSION') -TotalCount 1 -ErrorAction SilentlyContinue)).Trim() -replace '[^\w.+-]', ''
    $keep = @()
    if (Test-Path -LiteralPath $f) { $keep = @([System.IO.File]::ReadAllLines($f) | Where-Object { $_ -and -not $_.StartsWith("$installStarted ") } | Select-Object -Last 19) }
    [System.IO.File]::WriteAllLines($f, [string[]]($keep + "$installStarted $end $action $ver".Trim()))
  } catch { Warn "could not record this run in install-times: $($_.Exception.Message)" }
}

# The shared module (ACL helpers, settings) from the bundle being installed.
if (-not (Test-Path -LiteralPath (Join-Path $src 'AgenticFleet.psm1'))) { Die "the bundle is incomplete: $src\AgenticFleet.psm1 not found. Unpack windows-node.zip and run from it." }
Import-Module (Join-Path $src 'AgenticFleet.psm1') -Force
$paths = Get-FleetPaths

# ------------------------------------------------------------------ uninstall
if ($Uninstall) {
  foreach ($t in @($taskPoll, $taskExec)) {
    if (Get-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue) {
      Stop-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue
      Unregister-ScheduledTask -TaskName $t -Confirm:$false; Info "removed scheduled task $t"
    }
  }
  if (Test-Path -LiteralPath $codeDir) { Remove-Item -LiteralPath $codeDir -Recurse -Force; Info "removed $codeDir" }
  if ((Test-Path -LiteralPath $dataDir) -and (Confirm-No "Also delete $dataDir (settings, certificates, secrets, reports, logs) and the node key? The node would have to enroll again.")) {
    Remove-Item -LiteralPath $dataDir -Recurse -Force
    Remove-FleetKey
    Info "removed $dataDir and the node key"
  } else {
    Info "kept $dataDir"
    if (Test-Path -LiteralPath $dataDir) { Save-InstallTime 'uninstall' -Finished }
  }
  Info 'Agentic Fleet node removed.'
  exit 0
}

# "v0.3-4abaaf2 (built 2026-12-14 09:41 UTC)" from a VERSION file (line 1: the
# version, line 2: "built ..."), or the fallback
function Get-VersionText([string]$Path, [string]$None = 'none') {
  $lines = @(Get-Content -LiteralPath $Path -TotalCount 2 -ErrorAction SilentlyContinue)
  if (-not $lines.Count -or -not ([string]$lines[0]).Trim()) { return $None }
  $v = ([string]$lines[0]).Trim() -replace '[^\w.+-]', ''
  $b = if ($lines.Count -gt 1) { (([string]$lines[1]) -replace '^built ', '' -replace '[^\w :.-]', '').Trim() } else { '' }
  if ($b) { return "$v (built $b)" } else { return $v }
}
Log ("Agentic Security Fleet - Windows node installer, version " + (Get-VersionText (Join-Path $bundle 'VERSION') 'from a repository copy (no VERSION file)'))

# ------------------------------------------------------------------ older installs
$old = @()
foreach ($t in @('agentic-fleet-node-mcp', 'openclaw-node-mcp')) { if (Get-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue) { $old += "scheduled task $t" } }
foreach ($r in @('Agentic Fleet node MCP 8771', 'OpenClaw node MCP 8771')) { if (Get-NetFirewallRule -DisplayName $r -ErrorAction SilentlyContinue) { $old += "firewall rule '$r'" } }
$oldExec = Join-Path $env:ProgramFiles 'agentic-fleet-exec'
if (Test-Path -LiteralPath $oldExec) { $old += "Node.js executor in $oldExec" }
if ($old.Count) {
  Warn 'Found pieces of an earlier (Node.js or OpenClaw based) node install:'
  $old | ForEach-Object { Write-Host "    - $_" }
  if (Confirm-Yes 'Remove them? (current nodes need no inbound port and no Node.js)') {
    foreach ($t in @('agentic-fleet-node-mcp', 'openclaw-node-mcp', $taskExec)) {
      if (Get-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue) { Stop-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue; Unregister-ScheduledTask -TaskName $t -Confirm:$false }
    }
    foreach ($r in @('Agentic Fleet node MCP 8771', 'OpenClaw node MCP 8771')) { Remove-NetFirewallRule -DisplayName $r -ErrorAction SilentlyContinue }
    if (Test-Path -LiteralPath $oldExec) { Remove-Item -LiteralPath $oldExec -Recurse -Force }
    Info 'earlier node pieces removed. OpenClaw itself, if still installed, can be removed with: openclaw uninstall'
  }
}

# ------------------------------------------------------------------ settings
$existing = Test-Path -LiteralPath $paths.Config
$cfg = Read-FleetConfig
$enrolled = Test-Path -LiteralPath (Join-Path $paths.Tls 'node.crt')
$keepSettings = $false
if ($existing) {
  Info "existing node settings found in $($paths.Config)"
  @"
    Node host name : $($cfg.hostname)
    Poll URL       : $($cfg.poll_url)
    Report URL     : $($cfg.report_url)
    Enrolled       : $(if ($enrolled) { 'yes' } else { 'no' })
"@ | Write-Host
  $keepSettings = Confirm-Yes 'Keep this host name and orchestrator? (No asks for them again; the model is asked separately)'
}

$secretsDir = $paths.Secrets
if (-not $keepSettings) {
  $hostDefault = if ($cfg.hostname) { $cfg.hostname } else { $env:COMPUTERNAME }
  $nodeHost = Ask-Required "This node's host name, exactly as the SIEM reports it (host.name)" $hostDefault
  if ($nodeHost -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$') { Die "invalid host name: $nodeHost" }
  $orchDefault = ''
  if ($cfg.poll_url) { try { $orchDefault = ([Uri]$cfg.poll_url).Host } catch { } }
  Write-Host '    Use the orchestrator name or IP address that its certificate lists (the installer printed them).'
  $orch = Ask-Required 'Orchestrator host name or IP address' $orchDefault
  $cfg.hostname = $nodeHost
  $cfg.registration_url = "https://${orch}:8772"
  $cfg.poll_url = "https://${orch}:8773/poll"
  $cfg.report_url = "https://${orch}:8770/mcp"
}
# The model is its own question, whatever was kept above: always asked when
# none is set, otherwise only if the operator wants to change it. Its questions
# come after enrollment, which brings the orchestrator's defaults.
function Get-ModelText {
  if ($cfg.LLM_BACKEND -eq 'fleet') { return "the orchestrator's relay ($($cfg.LLM_MODEL); no API key on this node)" }
  return "$($cfg.LLM_BACKEND) $($cfg.LLM_MODEL) at $($cfg.LLM_URL)"
}
if (-not $cfg.LLM_URL -and $cfg.LLM_BACKEND -ne 'fleet') {
  Info 'Model: not set yet (asked after you proceed)'
  $askModel = $true
} else {
  Info "Model: $(Get-ModelText)"
  $askModel = Confirm-No 'Change the model (backend, URL, name, API key)?'
}

$doEnroll = (-not $enrolled) -or $Reenroll -or (-not $keepSettings -and (Confirm-No 'Enroll this node again (new key, certificate and remediation key)?'))
$enrollSecret = $null
if ($doEnroll) {
  Write-Host ''
  Write-Host '    Enrollment needs only the enrollment secret. It proves the orchestrator is genuine before'
  Write-Host '    anything is sent, and brings the fleet CA, this node''s certificate, the report-ingest token'
  Write-Host '    and the model defaults.'
  $enrollSecret = Ask-Secret 'Enrollment secret from the orchestrator (sudo cat /etc/agentic-fleet/enrollment.secret)'
  if (-not $enrollSecret) { Die 'the enrollment secret is required' }
}

# Remediation on this node: on unless -NoRemediation (or an earlier run) turned it off
$remediationOn = -not ([string]$cfg.REMEDIATION_ENABLED -match '^(?i)(false|0|no|off)$')
if ($NoRemediation) { $remediationOn = $false }
if ($Remediation) { $remediationOn = $true }
$cfg.REMEDIATION_ENABLED = $remediationOn
if (-not $remediationOn) { Info 'Remediation: OFF. This node is investigation-only: no remediation executor is registered.' }

# The executor follows the orchestrator's live or dry-run setting unless this
# host is pinned to dry-run (-ExecDryRun). Re-runs keep the host's choice; a
# node.json from an older installer (no EXEC_MODE) follows the orchestrator.
$oldMode = if ([string]$cfg.EXEC_MODE -eq 'dry-run') { 'dry-run' } else { 'orchestrator' }
$execMode = $oldMode
if ($ExecFollow -or $ExecLive) { $execMode = 'orchestrator' }
if ($ExecDryRun) { $execMode = 'dry-run' }
if (-not $remediationOn) { $execMode = 'dry-run' }
$cfg.EXEC_MODE = $execMode
$execLive = $execMode -eq 'orchestrator'
$modeText = if ($execLive) { 'follows the orchestrator (live or dry-run, set in the SIEM AI Assistant''s Settings tab)' } else { 'dry-run, pinned on this host (-ExecFollow to follow the orchestrator)' }

# Protected objects the remediation executor always refuses to touch, on top
# of its built-in list (Administrator, SYSTEM, the fleet's tasks, Elastic
# Agent and Defend, Windows directories...). Comma-separated in node.json; a
# re-run keeps values already there.
#   PROTECTED_ACCOUNTS  the administrator running this installer
#   PROTECTED_SERVICES  WinRM and Remote Desktop, only if enabled now
#   SECURITY_AGENTS     what restore_security_agent may re-enable
function Set-CfgDefault([string]$Name, [string]$Value) {
  if (-not $cfg.PSObject.Properties[$Name]) { $cfg | Add-Member -NotePropertyName $Name -NotePropertyValue $Value }
}
$me = ([Security.Principal.WindowsIdentity]::GetCurrent().Name -split '\\')[-1]
if ($me -ieq 'SYSTEM' -or $me -like '*$') { $me = '' }
$remoteAdmin = @()
foreach ($svc in @('WinRM', 'TermService')) {
  $w = Get-CimInstance -ClassName Win32_Service -Filter ("Name = '{0}'" -f $svc) -ErrorAction SilentlyContinue
  if ($w -and $w.StartMode -ne 'Disabled') { $remoteAdmin += $svc }
}
Set-CfgDefault 'PROTECTED_ACCOUNTS' $me
Set-CfgDefault 'PROTECTED_SERVICES' ($remoteAdmin -join ',')
Set-CfgDefault 'SECURITY_AGENTS' 'WinDefend,Elastic Agent,ElasticEndpoint,Sysmon,Sysmon64,EventLog,defender-realtime'

Write-Host ''
Log 'Review'
@"
    Installing       : $(Get-VersionText (Join-Path $bundle 'VERSION') 'a repository copy')
    Installed now    : $(Get-VersionText (Join-Path $codeDir 'VERSION'))
    Node host name   : $($cfg.hostname)
    Orchestrator     : $($cfg.poll_url) (poll), $($cfg.report_url) (reports)
    Model            : $(if (-not $askModel) { Get-ModelText } elseif ($doEnroll) { 'the orchestrator''s, unless you choose another after enrollment' } else { 'asked after you proceed' })
    Enroll           : $(if ($doEnroll) { 'yes (CA, certificate, token and model defaults from the orchestrator)' } else { 'no (already enrolled)' })
    Executor         : $(if (-not $remediationOn) { 'none: remediation OFF, investigation-only (-Remediation turns it on)' } else { "remediation on; $modeText" })
    Code             : $codeDir
    Data             : $dataDir
"@ | Write-Host
if (-not (Confirm-Yes 'Proceed?')) { Die 'aborted' }

# ------------------------------------------------------------------ files
Log "Installing the node code in $codeDir"
foreach ($t in @($taskPoll, $taskExec)) { if (Get-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue) { Stop-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue } }
if (-not (Test-Path -LiteralPath $codeDir)) { New-Item -ItemType Directory -Path $codeDir | Out-Null }
Set-FleetAdminOnlyAcl $codeDir -ReadUsers
Get-ChildItem -LiteralPath $codeDir -File | Remove-Item -Force
Copy-Item -Path (Join-Path $src '*') -Destination $codeDir -Recurse -Force
Get-ChildItem -LiteralPath $codeDir -Recurse -File | Unblock-File -ErrorAction SilentlyContinue
(Get-Content -LiteralPath (Join-Path $bundle 'VERSION') -ErrorAction SilentlyContinue) | Set-Content -LiteralPath (Join-Path $codeDir 'VERSION') -ErrorAction SilentlyContinue

Log "Writing settings and secrets in $dataDir"
foreach ($d in @($paths.Root, $paths.Tls, $paths.Secrets, $paths.Spool, $paths.Logs, $paths.Exec)) {
  if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Force -Path $d | Out-Null }
}
Set-FleetAdminOnlyAcl $paths.Root
$utf8 = Get-FleetUtf8
function Save-NodeConfig {
  $out = [ordered]@{}
  foreach ($p in $cfg.PSObject.Properties) { $out[$p.Name] = $p.Value }
  [System.IO.File]::WriteAllText($paths.Config, (ConvertTo-FleetJson $out -Pretty), $utf8)
}
Save-NodeConfig

# The audit policy in force at install, which restore_audit_policy re-applies
# after an attacker clears or weakens it. Kept if already captured (a re-run
# must not adopt a policy an attacker left behind); delete it to re-capture.
$baseDir = Join-Path $paths.Exec 'baseline'
$baseline = Join-Path $baseDir 'audit.csv'
if ($remediationOn -and -not (Test-Path -LiteralPath $baseline)) {
  if (-not (Test-Path -LiteralPath $baseDir)) { New-Item -ItemType Directory -Force -Path $baseDir | Out-Null }
  & auditpol.exe /backup "/file:$baseline" | Out-Null
  if ($LASTEXITCODE -eq 0) { Info "Audit baseline saved for restore_audit_policy ($baseline)" } else { Warn "auditpol /backup failed ($LASTEXITCODE): restore_audit_policy will refuse" }
} elseif (Test-Path -LiteralPath $baseline) { Info "Audit baseline kept ($baseline)" }
$installAction = if ($existing) { 'upgrade' } else { 'install' }
Save-InstallTime $installAction

# ------------------------------------------------------------------ enrollment
if ($doEnroll) {
  Log 'Enrolling with the orchestrator'
  $secretTmp = Join-Path $secretsDir 'enroll.tmp'
  [System.IO.File]::WriteAllText($secretTmp, $enrollSecret, $utf8)
  $enrollSecret = $null
  try {
    $a = @{ SecretFile = $secretTmp }
    if ($enrolled -or $Reenroll) { $a.NewKey = $true }
    & (Join-Path $codeDir 'register-node.ps1') @a
  } catch { Die "enrollment failed: $($_.Exception.Message)" }
  finally { Remove-Item -LiteralPath $secretTmp -Force -ErrorAction SilentlyContinue }
  Info "enrolled as $(Get-Content -LiteralPath (Join-Path $paths.Tls 'node-uid.txt'))"
}
if (-not (Test-Path -LiteralPath (Join-Path $paths.Exec 'approval.key'))) {
  Die 'no remediation key on this node: re-run with -Reenroll to create and register one'
}

# ------------------------------------------------------------------ model
# A node uses the orchestrator's model provider and model (what enrollment
# brought) unless the operator picks another. The API key never comes from the
# orchestrator: it is asked here, unless the node keeps the model it has.
$oldBackend = [string]$cfg.LLM_BACKEND
$offer = $null
$offerFile = Join-Path $paths.Root 'model-defaults.json'
if ($askModel -and (Test-Path -LiteralPath $offerFile)) {
  try { $offer = ConvertFrom-FleetJson ([System.IO.File]::ReadAllText($offerFile)) } catch { $offer = $null }
  # Properties[name], not Properties.Name: an empty offer ({} when the orchestrator
  # has no node-model.env) has no properties, and strict mode throws on .Name
  if ($offer -and -not $offer.PSObject.Properties['LLM_URL'] -and -not $offer.PSObject.Properties['LLM_BACKEND']) { $offer = $null }
}
function Get-Offer ($name) {
  if ($offer -and $offer.PSObject.Properties[$name]) { return [string]$offer.$name }
  return ''
}
$useOffer = $false
$useRelay = $false
if ($offer -and (Get-Offer 'LLM_BACKEND') -eq 'fleet') {
  Info "The orchestrator relays its model ($(Get-Offer 'LLM_MODEL')): this node sends its model calls"
  Info 'through the orchestrator and holds no model provider key.'
  $useRelay = -not (Confirm-No 'Use a different model provider or model on this node?')
} elseif ($offer) {
  $offerAt = if (Get-Offer 'LLM_URL') { " at $(Get-Offer 'LLM_URL')" } else { '' }
  Info "The orchestrator's model: $(Get-Offer 'LLM_BACKEND') $(Get-Offer 'LLM_MODEL')$offerAt"
  $useOffer = -not (Confirm-No 'Use a different model provider or model on this node?')
}
if ($useRelay) {
  # The relay: the URL is the poll server's /model, derived from poll_url
  $cfg.LLM_BACKEND = 'fleet'; $cfg.LLM_URL = ''; $cfg.LLM_CA_CERT = ''
  $cfg.LLM_MODEL = if (Get-Offer 'LLM_MODEL') { Get-Offer 'LLM_MODEL' } else { 'orchestrator' }
  Save-NodeConfig
} elseif ($useOffer) {
  $backend = (Get-Offer 'LLM_BACKEND').ToLowerInvariant(); if (-not $backend) { $backend = 'ollama' }
  $url = Get-Offer 'LLM_URL'
  if (-not $url -and $backend -eq 'ollama') {
    Write-Host '    The orchestrator''s Ollama answers only on the orchestrator (deploy/setup-ollama-tls.sh there'
    Write-Host '    opens it to nodes). Enter the URL this node reaches Ollama at.'
  }
  while ($true) {
    if (-not $url) { $url = Ask-Required 'Model URL' '' }
    try { Assert-FleetUrl -Name 'Model URL' -Url $url -What 'prompts'; break } catch { Warn $_.Exception.Message; $url = '' }
  }
  $cfg.LLM_BACKEND = $backend; $cfg.LLM_URL = $url
  $cfg.LLM_MODEL = if (Get-Offer 'LLM_MODEL') { Get-Offer 'LLM_MODEL' } else { Ask-Required 'Model name' '' }
  $cfg.LLM_CA_CERT = ''
  if ((Get-Offer 'LLM_CA_CERT') -eq 'fleet') {
    $cfg.LLM_CA_CERT = Join-Path $paths.Tls 'ca.crt'
  } elseif ((Get-Offer 'LLM_CA_CERT') -eq 'private') {
    $ca = Ask 'CA certificate file of the model server (blank for a public CA)' ''
    if ($ca) {
      if (-not (Test-Path -LiteralPath $ca)) { Die "file not found: $ca" }
      $caDest = Join-Path $paths.Tls 'llm-ca.crt'
      Copy-Item -LiteralPath (Resolve-Path -LiteralPath $ca).Path -Destination $caDest -Force
      $cfg.LLM_CA_CERT = $caDest
    }
  }
  Save-NodeConfig
} elseif ($askModel) {
  Write-Host ''
  Write-Host '    Model for investigations on this node. Prompts carry command lines, user names and addresses,'
  Write-Host '    so the URL must be https:// unless the model runs on this machine.'
  $offerBackend = Get-Offer 'LLM_BACKEND'; if ($offer -and -not $offerBackend) { $offerBackend = 'ollama' }
  $backendDefault = if ($offerBackend) { $offerBackend } elseif ($cfg.LLM_BACKEND) { $cfg.LLM_BACKEND } else { 'ollama' }
  $backends = @('fleet', 'ollama', 'litellm', 'anthropic', 'openai', 'gemini', 'xai', 'grok', 'deepseek', 'moonshot', 'kimi', 'mistral', 'qwen', 'groq', 'openrouter', 'together', 'fireworks', 'bedrock')
  $backend = (Ask 'Model backend (fleet = the orchestrator''s relay, ollama, litellm, anthropic, openai, gemini, xai/grok, deepseek, moonshot/kimi, mistral, qwen, groq, openrouter, together, fireworks, bedrock)' $backendDefault).ToLowerInvariant()
  while ($backends -notcontains $backend) { Warn 'Unknown backend.'; $backend = (Ask 'Model backend' 'ollama').ToLowerInvariant() }
  if ($backend -eq 'fleet') {
    $cfg.LLM_BACKEND = 'fleet'; $cfg.LLM_URL = ''; $cfg.LLM_CA_CERT = ''
    $cfg.LLM_MODEL = if (Get-Offer 'LLM_MODEL') { Get-Offer 'LLM_MODEL' } else { 'orchestrator' }
    Save-NodeConfig
  } else {
  # Cloud providers using their OpenAI-compatible endpoint prefill a default base
  # URL; litellm and bedrock (region-scoped) have none and must be entered.
  $urlDefaults = @{ ollama = 'http://localhost:11434'; openai = 'https://api.openai.com/v1'; anthropic = 'https://api.anthropic.com'; litellm = ''; gemini = 'https://generativelanguage.googleapis.com/v1beta'; xai = 'https://api.x.ai/v1'; grok = 'https://api.x.ai/v1'; deepseek = 'https://api.deepseek.com/v1'; moonshot = 'https://api.moonshot.ai/v1'; kimi = 'https://api.moonshot.ai/v1'; mistral = 'https://api.mistral.ai/v1'; qwen = 'https://dashscope-intl.aliyuncs.com/compatible-mode/v1'; groq = 'https://api.groq.com/openai/v1'; openrouter = 'https://openrouter.ai/api/v1'; together = 'https://api.together.xyz/v1'; fireworks = 'https://api.fireworks.ai/inference/v1'; bedrock = '' }
  $urlDefault = $urlDefaults[$backend]
  $modelDefault = if ($backend -eq 'ollama') { 'gemma4:31b' } else { '' }
  if ($offer -and $backend -eq $offerBackend) {
    if (Get-Offer 'LLM_URL') { $urlDefault = Get-Offer 'LLM_URL' }
    if (Get-Offer 'LLM_MODEL') { $modelDefault = Get-Offer 'LLM_MODEL' }
  } elseif (-not $doEnroll -and $cfg.LLM_URL -and $backend -eq $cfg.LLM_BACKEND) {
    $urlDefault = $cfg.LLM_URL
    if ($cfg.LLM_MODEL) { $modelDefault = $cfg.LLM_MODEL }
  }
  while ($true) {
    $url = Ask-Required 'Model URL' $urlDefault
    try { Assert-FleetUrl -Name 'Model URL' -Url $url -What 'prompts'; break } catch { Warn $_.Exception.Message }
  }
  $cfg.LLM_BACKEND = $backend; $cfg.LLM_URL = $url
  $cfg.LLM_MODEL = Ask-Required 'Model name' $modelDefault
  Write-Host '    Model endpoint certificate: "fleet" if it is behind deploy/setup-ollama-tls.sh (fleet CA),'
  Write-Host '    a CA file path for another private CA, or blank for a public endpoint (Windows trusted roots).'
  $caDefault = if ($cfg.LLM_CA_CERT -eq (Join-Path $paths.Tls 'ca.crt')) { 'fleet' } else { $cfg.LLM_CA_CERT }
  if ($offer -and $url -eq (Get-Offer 'LLM_URL') -and (Get-Offer 'LLM_CA_CERT') -eq 'fleet') { $caDefault = Get-Offer 'LLM_CA_CERT' }
  $ca = Ask 'Model CA (fleet, a file path, or blank)' $caDefault
  if ($ca -eq 'fleet') {
    $cfg.LLM_CA_CERT = Join-Path $paths.Tls 'ca.crt'
  } elseif ($ca) {
    if (-not (Test-Path -LiteralPath $ca)) { Die "file not found: $ca" }
    $caDest = Join-Path $paths.Tls 'llm-ca.crt'
    Copy-Item -LiteralPath (Resolve-Path -LiteralPath $ca).Path -Destination $caDest -Force
    $cfg.LLM_CA_CERT = $caDest
  } else { $cfg.LLM_CA_CERT = '' }
  Save-NodeConfig
  }
}
# Every backend except ollama and the orchestrator's relay needs an API key
$needKey = $cfg.LLM_BACKEND -and $cfg.LLM_BACKEND -ne 'ollama' -and $cfg.LLM_BACKEND -ne 'fleet'
$oldKeyFile = Join-Path $secretsDir 'llm-api.key'
if ($needKey) {
  Warn "With its own model key, this node sends real addresses, host names, user names and command lines to $($cfg.LLM_BACKEND),"
  Warn "and the key is stored on this host. The orchestrator's model relay hides them and needs no key here:"
  Warn 'turn it on with install-orchestrator.sh --model-relay.'
}
if ($cfg.LLM_BACKEND -eq 'fleet' -and (Test-Path -LiteralPath $oldKeyFile)) {
  Remove-Item -LiteralPath $oldKeyFile -Force
  Info 'Removed the model API key from this node (it uses the orchestrator''s relay)'
}
# A key for another provider is not offered: it would only be refused
$haveKey = (Test-Path -LiteralPath (Join-Path $secretsDir 'llm-api.key')) -and ($cfg.LLM_BACKEND -eq $oldBackend)
if ($needKey -and ($askModel -or -not $haveKey)) {   # keeping the model keeps its key
  $prompt = if ($haveKey) { "$($cfg.LLM_BACKEND) API key (blank keeps the current one)" } else { "$($cfg.LLM_BACKEND) API key" }
  $newApiKey = $null
  while ($true) { $newApiKey = Ask-Secret $prompt; if ($newApiKey -or $haveKey) { break }; Warn "The $($cfg.LLM_BACKEND) backend needs an API key." }
  if ($newApiKey) { [System.IO.File]::WriteAllText((Join-Path $secretsDir 'llm-api.key'), $newApiKey, $utf8) }
  $newApiKey = $null
}

# ------------------------------------------------------------------ model check
Log 'Checking the model endpoint'
try {
  Import-Module (Join-Path $codeDir 'model.psm1') -Force
  $ms = Get-FleetModelSettings (Read-FleetConfig)
  $ms.timeout = [math]::Min($ms.timeout, 180)
  $ping = [ordered]@{ name = 'ping'; description = 'Confirms that tool calling works.'; parameters = [ordered]@{ type = 'object'; properties = [ordered]@{ ok = [ordered]@{ type = 'boolean' } } } }
  $r = Invoke-FleetModel -Settings $ms -System 'Reply only by calling the ping tool.' -User 'Call ping with ok=true.' -Tools @($ping)
  if (@($r.calls | Where-Object { $_.name -eq 'ping' }).Count) { Info "model $($ms.backend)/$($ms.model) answered with a tool call" }
  else { Warn "model $($ms.backend)/$($ms.model) answered without a tool call; investigations need a model with tool calling." }
} catch { Warn "model check failed: $($_.Exception.Message). Investigations will fail until the model is reachable; fix node.json or the API key and re-run." }

# ------------------------------------------------------------------ scheduled tasks
function Register-FleetTask ($name, $script, $description) {
  $ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
  $action = New-ScheduledTaskAction -Execute $ps -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$(Join-Path $codeDir $script)`"" -WorkingDirectory $codeDir
  $trigger = New-ScheduledTaskTrigger -AtStartup
  $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
    -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew
  $principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
  Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction SilentlyContinue
  Register-ScheduledTask -TaskName $name -Description $description -Action $action -Trigger $trigger -Settings $settings -Principal $principal | Out-Null
  Start-ScheduledTask -TaskName $name
}
Log "Registering the '$taskPoll' scheduled task (SYSTEM, at startup)"
Register-FleetTask $taskPoll 'poll-client.ps1' 'Agentic Security Fleet: polls the orchestrator and runs read-only investigations.'
if ($remediationOn) {
  Log "Registering the '$taskExec' scheduled task (SYSTEM, $modeText, 127.0.0.1:8774)"
  Register-FleetTask $taskExec 'exec-service.ps1' 'Agentic Security Fleet: governed remediation executor (loopback only).'
} else {
  # Investigation-only: remove an executor an earlier run registered. A
  # contained host keeps its firewall rules until released, so refuse then.
  $execStatus = Join-Path $paths.Exec 'status.json'
  if ((Test-Path -LiteralPath $execStatus) -and ((Get-Content -LiteralPath $execStatus -Raw) -match '"contained"\s*:\s*true')) {
    Die 'this host is contained. Release it from the SIEM AI Assistant (Remediate > Release host) before turning remediation off.'
  }
  if (Get-ScheduledTask -TaskName $taskExec -ErrorAction SilentlyContinue) {
    Log "Remediation is off: removing the '$taskExec' scheduled task"
    Stop-ScheduledTask -TaskName $taskExec -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $taskExec -Confirm:$false
  }
}
Start-Sleep -Seconds 5
$state = (Get-ScheduledTask -TaskName $taskPoll).State
if ($state -eq 'Running') { Info "$taskPoll is running" } else { Warn "$taskPoll state is '$state': see $($paths.Logs)\poll.log" }
$pollLog = Join-Path $paths.Logs 'poll.log'
if (Test-Path -LiteralPath $pollLog) { Get-Content -LiteralPath $pollLog -Tail 3 | ForEach-Object { Write-Host "    $_" } }

Save-InstallTime $installAction -Finished
Write-Host ''
Info 'Windows node install complete.'
@"
    Logs     : $($paths.Logs)  (poll.log, investigate.log, exec.log)
    Reports  : $($paths.Spool)
    Settings : $($paths.Config)  (re-run this installer to change them)
  On the orchestrator, the node appears under its host name in the AI Fleet tab of the SIEM AI Assistant,
  and in: node ~/agentic-fleet/registration/queue-status.js (as the orchestrator's service user)
"@ | Write-Host
