<#
  Install the privileged remediation executor on a Windows node (v0.2, rec #2).

  Run by the operator from PowerShell started with "Run as administrator"
  (authenticate at the UAC prompt with the Administrator password):

    powershell -ExecutionPolicy Bypass -File .\install-node-exec-windows.ps1 -NodeUser <NODE_USER> [-Live]

  In an elevated session $env:USERPROFILE is the administrator's profile, so
  the node account is passed explicitly with -NodeUser.

  The remediation key is read from a hidden prompt (paste the value shown on
  the orchestrator), so it is never written anywhere <NODE_USER> - and so the
  agent - can read. No password is stored: the executor runs as the built-in
  SYSTEM principal, which needs none.

  Result:
    %ProgramFiles%\openclaw-exec\            code + policy.json (only administrators can write)
    %ProgramData%\openclaw\exec\             approval.key + remediation.db (SYSTEM + Administrators only)
    Scheduled task 'OpenClaw Exec'           SYSTEM, at startup, restarts on failure,
                                             listens on 127.0.0.1:<Port>; dry-run unless -Live
#>
param(
  [Parameter(Mandatory = $true)][string]$NodeUser,
  [string]$Source,
  [string]$NodeExe,
  [int]$Port = 8774,
  [switch]$Live
)
$ErrorActionPreference = 'Stop'
function Die ($m) { Write-Host "ERROR: $m" -ForegroundColor Red; exit 1 }

$me = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Die 'Run from PowerShell started with "Run as administrator".'
}
try { $null = Get-LocalUser -Name $NodeUser } catch { Die "no local account '$NodeUser'" }

if (-not $Source) { $Source = Join-Path $env:SystemDrive "Users\$NodeUser\openclaw-v02\node-exec" }
$files = 'intent.js','gate.js','approvals.js','exec-core.js','exec-service.js','policy.json'
foreach ($f in $files) { if (-not (Test-Path (Join-Path $Source $f))) { Die "missing $Source\$f" } }

# SYSTEM runs this Node binary, so it must live where only administrators can
# write (a per-user install would let the agent replace it).
if (-not $NodeExe) { $NodeExe = (Get-Command node -ErrorAction SilentlyContinue).Source }
if (-not $NodeExe) { Die 'node.exe not found; pass -NodeExe "C:\Program Files\nodejs\node.exe"' }
$NodeExe = (Resolve-Path $NodeExe).Path
$okRoots = @($env:ProgramFiles, ${env:ProgramFiles(x86)}) | Where-Object { $_ }
if (-not ($okRoots | Where-Object { $NodeExe.StartsWith($_ + '\', [StringComparison]::OrdinalIgnoreCase) })) {
  Die "refusing: $NodeExe is not under Program Files. Install Node.js >= 22.5 system-wide and pass -NodeExe."
}
& $NodeExe -e 'const [a,b]=process.versions.node.split(".").map(Number); process.exit(a>22||(a===22&&b>=5)?0:1)'
if ($LASTEXITCODE -ne 0) { Die 'Node.js >= 22.5 required (node:sqlite)' }

# Code + policy: Program Files (inherits: Users read/execute, Administrators/SYSTEM full).
$Code = Join-Path $env:ProgramFiles 'openclaw-exec'
New-Item -ItemType Directory -Force $Code | Out-Null
foreach ($f in $files) { Copy-Item (Join-Path $Source $f) (Join-Path $Code $f) -Force }
'{ "name": "openclaw-exec", "private": true, "type": "module" }' | Set-Content (Join-Path $Code 'package.json') -Encoding ASCII

# Data: key + approvals DB, SYSTEM and Administrators only (SIDs, locale-independent).
$Data = Join-Path $env:ProgramData 'openclaw\exec'
New-Item -ItemType Directory -Force $Data | Out-Null
& icacls $Data /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
$KeyFile = Join-Path $Data 'approval.key'
if (-not (Test-Path $KeyFile)) {
  $s = Read-Host -AsSecureString 'Remediation key for this node (paste, hidden)'
  $key = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($s))
  if ($key -notmatch '^[0-9a-fA-F]{64,}$') { Die 'key must be >= 64 hex characters' }
  Set-Content -Path $KeyFile -Value $key -Encoding ASCII
  Remove-Variable key, s
} else { Write-Host "keeping existing $KeyFile" }

# Task: SYSTEM at startup. No stored password.
$taskName = 'OpenClaw Exec'
$taskArgs = "`"$Code\exec-service.js`" --policy `"$Code\policy.json`" --key-file `"$KeyFile`" --db `"$Data\remediation.db`" --listen $Port"
if ($Live) { $taskArgs += ' --live' }
$action    = New-ScheduledTaskAction -Execute $NodeExe -Argument $taskArgs -WorkingDirectory $Code
$trigger   = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$settings  = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
  -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -StartWhenAvailable `
  -ExecutionTimeLimit ([TimeSpan]::Zero)
Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings | Out-Null
Start-ScheduledTask -TaskName $taskName
Start-Sleep -Seconds 2
$state = (Get-ScheduledTask -TaskName $taskName).State
$listening = Get-NetTCPConnection -LocalAddress 127.0.0.1 -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
Write-Host "installed: $Code ($(if ($Live) {'LIVE'} else {'dry-run'})), task '$taskName' state $state"
if ($listening) { Write-Host "listening on 127.0.0.1:$Port" } else { Write-Host "WARNING: nothing listening on 127.0.0.1:$Port yet - check Task Scheduler history" -ForegroundColor Yellow }
