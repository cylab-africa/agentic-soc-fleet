#Requires -Version 5.1
<#
.SYNOPSIS
  install-security-node-windows.ps1 - provision an Agentic SOC Fleet security
  node on native Windows 11 (no WSL). PowerShell analogue of
  install-security-node.sh. Follows docs/04-security-node-setup.md and the
  deployment guide section 4.9.

.DESCRIPTION
  Does fleet setup only. It does NOT install OpenClaw or configure a model
  provider; OpenClaw must be installed and onboarded first (the script aborts
  via `openclaw -V` otherwise). It:
    - imports this node's pre-generated TLS material (the fleet CA lives on the
      Linux provisioning host; this node does not run the CA),
    - deploys the shared Node.js MCP investigate server and report client,
      pointing them at Windows paths via MCP_TLS_DIR / TASK_SPOOL_DIR,
    - registers the server as a Scheduled Task that runs at startup,
    - wires NODE_EXTRA_CA_CERTS so the gateway trusts the fleet CA,
    - opens the firewall for the fleet subnet to tcp/8771,
    - deploys the security-node-windows workspace files and skills,
    - best-effort installs the Windows forensic tooling via winget (see 4.9).

  Run from an elevated PowerShell, from a checkout of this repository:
    powershell -ExecutionPolicy Bypass -File .\deploy\install-security-node-windows.ps1
#>
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# --------------------------------------------------------------- helpers
function Log  ($m) { Write-Host "[*] $m" -ForegroundColor Cyan }
function Info ($m) { Write-Host "[+] $m" -ForegroundColor Green }
function Warn ($m) { Write-Host "[!] $m" -ForegroundColor Yellow }
function Die  ($m) { Write-Host "[x] $m" -ForegroundColor Red; exit 1 }

function Prompt-Val ($name, $desc, $default) {
  $suffix = if ($default) { " [$default]" } else { "" }
  $v = Read-Host "$desc$suffix"
  if ([string]::IsNullOrWhiteSpace($v)) { $default } else { $v }
}
function Prompt-Secret ($desc) {
  $s = Read-Host -AsSecureString $desc
  [Runtime.InteropServices.Marshal]::PtrToStringAuto(
    [Runtime.InteropServices.Marshal]::SecureStringToBSTR($s))
}
function Prompt-OrGenerate ($desc) {
  $v = Read-Host "$desc (blank = generate)"
  if ([string]::IsNullOrWhiteSpace($v)) {
    $bytes = New-Object 'System.Byte[]' 32
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    (($bytes | ForEach-Object { $_.ToString('x2') }) -join '')
  } else { $v }
}
function Confirm-Step ($m) {
  $a = Read-Host "$m [y/N]"
  return ($a -match '^(y|yes)$')
}
function Restrict-Acl ($path, $serviceUser) {
  # Owner + Administrators + SYSTEM + service user only; break inheritance.
  $acl = New-Object System.Security.AccessControl.FileSecurity
  $acl.SetAccessRuleProtection($true, $false)
  foreach ($id in @('BUILTIN\Administrators','NT AUTHORITY\SYSTEM', $serviceUser)) {
    try {
      $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
        $id, 'FullControl', 'Allow')
      $acl.AddAccessRule($rule)
    } catch { Warn "could not add ACL entry for $id ($_)" }
  }
  Set-Acl -Path $path -AclObject $acl
}

# --------------------------------------------------------------- preconditions
Log "Agentic SOC Fleet - Windows security node installer"

$principal = New-Object Security.Principal.WindowsPrincipal(
  [Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Die "Run this from an ELEVATED PowerShell (Administrator). Firewall, service, and ProgramData writes require it."
}

$os = Get-CimInstance Win32_OperatingSystem
if ($os.ProductType -eq 1 -and $os.Caption -notmatch 'Windows 1[01]') {
  Warn "This targets Windows 11 (also fine on Windows 10 / Server). Detected: $($os.Caption)"
}

# OpenClaw must already be installed and onboarded (model configured).
$openclawCmd = Get-Command openclaw -ErrorAction SilentlyContinue
if (-not $openclawCmd) { Die "openclaw not found on PATH. Install and onboard OpenClaw first, then re-run." }
try { $ver = (& openclaw -V) 2>$null } catch { $ver = $null }
if (-not $ver) { Die "``openclaw -V`` failed. Ensure OpenClaw is installed and onboarded first." }
$OPENCLAW_BIN = $openclawCmd.Source
Info "OpenClaw $ver at $OPENCLAW_BIN"
if ($OPENCLAW_BIN -notmatch '\.exe$') {
  Warn "Resolved openclaw is a shim ($([IO.Path]::GetExtension($OPENCLAW_BIN))), not an .exe. Node cannot spawn a .cmd/.bat directly (spawn EFTYPE/EINVAL), so node-server.js parses the shim for its Node CLI entry and launches that instead. If investigate still errors with spawn EFTYPE/EINVAL, resolution failed: check the spawn log in $((Join-Path $env:ProgramData 'openclaw\spool')) and set OPENCLAW_BIN in node-server.js to the real .exe or the CLI .js."
}

$nodeCmd = Get-Command node -ErrorAction SilentlyContinue
if (-not $nodeCmd) { Die "node.exe not found on PATH. Node.js is required to run the MCP server (see winget step in 4.9)." }
$NODE_BIN = $nodeCmd.Source
Info "Node.js $(& node -v) at $NODE_BIN"

$REPO_ROOT = Split-Path -Parent $PSScriptRoot

# --------------------------------------------------------------- placeholders
$defHost = $env:COMPUTERNAME
$defIp   = (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            Where-Object { $_.IPAddress -notlike '169.*' -and $_.IPAddress -ne '127.0.0.1' } |
            Select-Object -First 1 -ExpandProperty IPAddress)
$defUser = [Security.Principal.WindowsIdentity]::GetCurrent().Name

$SERVICE_USER      = Prompt-Val 'SERVICE_USER'      'Account that runs the node service (DOMAIN\user or .\user)' $defUser
$CLIENT_HOSTNAME   = Prompt-Val 'CLIENT_HOSTNAME'   "This node's SIEM host.name (== its MCP server name)" $defHost
$CLIENT_IP         = Prompt-Val 'CLIENT_IP'         "This node's IP address" $defIp
$ORCHESTRATOR_IP   = Prompt-Val 'ORCHESTRATOR_IP'   'Orchestrator IP address (where reports are sent)' ''
$FLEET_SUBNET_CIDR = Prompt-Val 'FLEET_SUBNET_CIDR' 'Fleet subnet CIDR (firewall scope)' '10.0.0.0/24'
$CLIENT_INVOKE_TOKEN = Prompt-OrGenerate "This node's invoke token (register it on the orchestrator)"
$REPORT_INGEST_TOKEN = Prompt-Secret 'Report-ingest token (the shared secret from the orchestrator)'
if ([string]::IsNullOrWhiteSpace($ORCHESTRATOR_IP)) { Die 'ORCHESTRATOR_IP is required.' }

# service-account password: blank => task runs only while that user is logged on
$svcPwd = Prompt-Secret "Password for $SERVICE_USER (blank = run only when logged on)"

$INSTALL_MEMORY = Confirm-Step 'Install the memory-forensics toolchain (WinPMEM + Volatility 3)?'

# Windows path layout (analogue of /etc/openclaw and /tmp on Ubuntu).
$TLS_DIR    = Join-Path $env:ProgramData 'openclaw\mcp-tls'
$SPOOL_DIR  = Join-Path $env:ProgramData 'openclaw\spool'
$ND_DIR     = Join-Path $env:USERPROFILE 'openclaw-node-mcp'
$WS_DIR     = Join-Path $env:USERPROFILE '.openclaw\workspace'

Write-Host ''
Log 'Review'
@"
  Service user      : $SERVICE_USER
  Node host / IP    : $CLIENT_HOSTNAME / $CLIENT_IP
  Orchestrator IP   : $ORCHESTRATOR_IP
  Fleet subnet      : $FLEET_SUBNET_CIDR
  Memory forensics  : $INSTALL_MEMORY  (WinPMEM + Volatility 3)
  TLS dir           : $TLS_DIR
  Spool dir         : $SPOOL_DIR
  MCP project       : $ND_DIR
  Invoke token      : (set; register this on the orchestrator as CLIENT_INVOKE_TOKEN)
"@ | Write-Host
if (-not (Confirm-Step 'Proceed with installation?')) { Die 'aborted' }

New-Item -ItemType Directory -Force -Path $TLS_DIR, $SPOOL_DIR, $ND_DIR, $WS_DIR | Out-Null

# --------------------------------------------------------------- forensic tooling (best-effort)
Log 'Installing base tooling via winget (best-effort; see guide 4.9 for the full list)'
$winget = Get-Command winget -ErrorAction SilentlyContinue
if ($winget) {
  $ids = @('Git.Git','OpenJS.NodeJS.LTS','Microsoft.Sysinternals.Suite')
  if ($INSTALL_MEMORY) { $ids += 'Python.Python.3.12' }
  foreach ($id in $ids) {
    try {
      Log "winget install $id"
      & winget install --id $id --silent --accept-source-agreements --accept-package-agreements -e | Out-Null
    } catch { Warn "winget install $id failed or already present ($($_.Exception.Message))" }
  }
  if ($INSTALL_MEMORY) {
    # Prefer the 'py' launcher: winget-installed Python is often shadowed by the
    # Microsoft Store 'python.exe' app-execution alias, which breaks 'python'.
    $pyExe = if (Get-Command py -ErrorAction SilentlyContinue) { 'py' }
             elseif (Get-Command python -ErrorAction SilentlyContinue) { 'python' } else { $null }
    if ($pyExe) {
      try { Log "$pyExe -m pip install volatility3"; & $pyExe -m pip install --quiet volatility3 }
      catch { Warn "volatility3 install failed: $_ (try '$pyExe -m pip install volatility3' in a new shell)" }
    } else {
      Warn "Python not found on PATH (Store alias may be shadowing it); install Python, open a new shell, then run 'py -m pip install volatility3'."
    }
    Info 'WinPMEM, Eric Zimmerman tools (PECmd/MFTECmd), and pe-sieve are GitHub-release downloads: install per deployment guide 4.9.'
  }
} else {
  Warn 'winget not found. Install the Windows forensic tooling manually per deployment guide 4.9.'
}

# --------------------------------------------------------------- TLS material (import pre-generated bundle)
Log 'Installing TLS material (import the bundle issued on the provisioning host)'
$existing = @('node.crt','node.key','ca.crt') | ForEach-Object { Test-Path (Join-Path $TLS_DIR $_) }
if ($existing -contains $false) {
  $NODE_CRT = Prompt-Val 'NODE_CRT' '  Path to node.crt' ''
  $NODE_KEY = Prompt-Val 'NODE_KEY' '  Path to node.key' ''
  $CA_CRT   = Prompt-Val 'CA_CRT'   '  Path to ca.crt'   ''
  foreach ($p in @($NODE_CRT,$NODE_KEY,$CA_CRT)) {
    if (-not (Test-Path $p)) { Die "cert bundle file not found: $p" }
  }
  Copy-Item $NODE_CRT (Join-Path $TLS_DIR 'node.crt') -Force
  Copy-Item $NODE_KEY (Join-Path $TLS_DIR 'node.key') -Force
  Copy-Item $CA_CRT   (Join-Path $TLS_DIR 'ca.crt')   -Force
} else {
  Info 'TLS bundle already present in the TLS dir; leaving it in place.'
}
Restrict-Acl (Join-Path $TLS_DIR 'node.key') $SERVICE_USER

# report-ingest and invoke tokens to permission-restricted files
Log 'Storing report-ingest and invoke tokens'
$ingestFile = Join-Path $TLS_DIR 'report-ingest.token'
$invokeFile = Join-Path $TLS_DIR 'invoke.token'
[IO.File]::WriteAllText($ingestFile, $REPORT_INGEST_TOKEN)
[IO.File]::WriteAllText($invokeFile, $CLIENT_INVOKE_TOKEN)
Restrict-Acl $ingestFile $SERVICE_USER
Restrict-Acl $invokeFile $SERVICE_USER

# --------------------------------------------------------------- node tool profile
Log 'Enabling the full tool profile (forensic collection needs exec access)'
& openclaw config set tools.profile 'full'          | Out-Null
& openclaw config set tools.exec.security 'full'    | Out-Null

# --------------------------------------------------------------- node MCP project (server + client)
Log 'Deploying the node MCP server and report client (from transport/node-mcp/)'
$srvTxt = Get-Content (Join-Path $REPO_ROOT 'transport\node-mcp\node-server.js') -Raw
$srvTxt = $srvTxt.Replace('<OPENCLAW_BINARY_PATH>', $OPENCLAW_BIN.Replace('\','\\'))
Set-Content -Path (Join-Path $ND_DIR 'node-server.js') -Value $srvTxt -Encoding UTF8
$cliTxt = Get-Content (Join-Path $REPO_ROOT 'transport\node-mcp\report-client.js') -Raw
$cliTxt = $cliTxt.Replace('<ORCHESTRATOR_IP>', $ORCHESTRATOR_IP)
Set-Content -Path (Join-Path $ND_DIR 'report-client.js') -Value $cliTxt -Encoding UTF8

Push-Location $ND_DIR
try {
  if (-not (Test-Path (Join-Path $ND_DIR 'package.json'))) { & npm init -y | Out-Null }
  & npm pkg set type=module | Out-Null
  & npm install '@modelcontextprotocol/sdk' express zod | Out-Null
} finally { Pop-Location }

# launcher: sets env (invoke token read from the protected file) then runs the server
$launcher = Join-Path $ND_DIR 'start-node-mcp.ps1'
@"
`$ErrorActionPreference = 'Stop'
`$env:CLIENT_INVOKE_TOKEN = (Get-Content -Raw '$invokeFile').Trim()
`$env:NODE_ID       = '$CLIENT_HOSTNAME'
`$env:MCP_TLS_DIR   = '$TLS_DIR'
`$env:TASK_SPOOL_DIR = '$SPOOL_DIR'
Set-Location '$ND_DIR'
& '$NODE_BIN' '$(Join-Path $ND_DIR 'node-server.js')'
"@ | Set-Content $launcher -Encoding UTF8

# --------------------------------------------------------------- service (Scheduled Task)
Log 'Registering the openclaw-node-mcp scheduled task (starts at boot, restarts on failure)'
$taskName = 'openclaw-node-mcp'
$action = New-ScheduledTaskAction -Execute 'powershell.exe' `
  -Argument "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$launcher`""
$trigger = New-ScheduledTaskTrigger -AtStartup
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries `
  -DontStopIfGoingOnBatteries -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) `
  -StartWhenAvailable
Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue

if ([string]::IsNullOrWhiteSpace($svcPwd)) {
  Warn "No password given: task runs as $SERVICE_USER only while that user is logged on (LogonType Interactive)."
  $principalTask = New-ScheduledTaskPrincipal -UserId $SERVICE_USER -LogonType Interactive -RunLevel Highest
  Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger `
    -Settings $settings -Principal $principalTask | Out-Null
} else {
  Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger `
    -Settings $settings -User $SERVICE_USER -Password $svcPwd -RunLevel Highest | Out-Null
}
Start-ScheduledTask -TaskName $taskName
Start-Sleep -Seconds 2
$state = (Get-ScheduledTask -TaskName $taskName).State
if ($state -eq 'Running') { Info 'node MCP scheduled task running (listening on :8771)' }
else { Warn "node MCP task state is '$state' - check Task Scheduler and the node console/log." }

# --------------------------------------------------------------- gateway trusts the fleet CA
Log 'Wiring NODE_EXTRA_CA_CERTS so the OpenClaw gateway trusts the fleet CA'
$caPath = Join-Path $TLS_DIR 'ca.crt'
[Environment]::SetEnvironmentVariable('NODE_EXTRA_CA_CERTS', $caPath, 'Machine')
$env:NODE_EXTRA_CA_CERTS = $caPath
Info "NODE_EXTRA_CA_CERTS set (Machine scope) to $caPath"

# --------------------------------------------------------------- firewall
Log "Firewall: allow $FLEET_SUBNET_CIDR -> tcp/8771 (investigate server)"
if (Get-NetFirewallRule -DisplayName 'OpenClaw node MCP 8771' -ErrorAction SilentlyContinue) {
  Remove-NetFirewallRule -DisplayName 'OpenClaw node MCP 8771'
}
New-NetFirewallRule -DisplayName 'OpenClaw node MCP 8771' -Direction Inbound -Action Allow `
  -Protocol TCP -LocalPort 8771 -RemoteAddress $FLEET_SUBNET_CIDR | Out-Null

# --------------------------------------------------------------- workspace files
Log 'Deploying security-node-windows workspace files and skills'
$src = Join-Path $REPO_ROOT 'workspace\security-node-windows'
Copy-Item (Join-Path $src 'SOUL.md')   (Join-Path $WS_DIR 'SOUL.md')   -Force
Copy-Item (Join-Path $src 'AGENTS.md') (Join-Path $WS_DIR 'AGENTS.md') -Force
$skillsDst = Join-Path $WS_DIR 'skills'
New-Item -ItemType Directory -Force -Path $skillsDst | Out-Null
Get-ChildItem (Join-Path $src 'skills') -Directory | ForEach-Object {
  $d = Join-Path $skillsDst $_.Name
  New-Item -ItemType Directory -Force -Path $d | Out-Null
  Copy-Item (Join-Path $_.FullName 'SKILL.md') (Join-Path $d 'SKILL.md') -Force
}
Info "installed skills: $((Get-ChildItem (Join-Path $src 'skills') -Directory).Name -join ' ')"

# --------------------------------------------------------------- restart gateway
Log 'Restarting the OpenClaw gateway'
try { & openclaw gateway restart | Out-Null } catch { Warn "gateway restart failed: $_ (restart it manually so NODE_EXTRA_CA_CERTS takes effect)." }

Write-Host ''
Log 'Windows security node install complete.'
@"
Register this node on the orchestrator (or re-run its installer's node step) with:
  host.name / server name : $CLIENT_HOSTNAME
  URL                     : https://${CLIENT_IP}:8771/mcp
  CLIENT_INVOKE_TOKEN     : $CLIENT_INVOKE_TOKEN

The gateway must be restarted in a session that sees the new NODE_EXTRA_CA_CERTS
machine variable. If it was already running, fully stop and start it.

Verify from the orchestrator:  openclaw mcp probe --json   (expect $CLIENT_HOSTNAME + investigate tool)
Memory forensics installed: $INSTALL_MEMORY  (WinPMEM + Volatility 3; finish per guide 4.9)
"@ | Write-Host
