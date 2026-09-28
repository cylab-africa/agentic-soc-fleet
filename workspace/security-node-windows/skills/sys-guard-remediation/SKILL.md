---
name: sys-guard-remediation
description: Controlled remediation skill for Windows hosts. Covers Windows
  Defender Firewall containment, process termination, service isolation, and
  persistence removal. Load ONLY when remediation has been explicitly
  authorized by the Orchestrator.
metadata:
  author: Edwin Kairu (ekairu@cmu.edu)
---

# Windows Controlled Remediation

> **GATED SKILL.** Load only when the Orchestrator directive explicitly
> authorizes remediation. All actions here modify system state. The mandatory
> safety guardrails in `sys-guard-triage` (state verification, no wildcards,
> anti-lockout, forensic preservation, change logging, minimal impact) apply to
> every command below. Contain first, eradicate methodically, recover cautiously.

---

## Blocking an IP
```powershell
# Verify management access is not about to be cut (Guardrail 4) BEFORE blocking.
New-NetFirewallRule -DisplayName "SOC block {{IP}}" -Direction Inbound  -Action Block -RemoteAddress {{IP}} -Profile Any
New-NetFirewallRule -DisplayName "SOC block {{IP}} out" -Direction Outbound -Action Block -RemoteAddress {{IP}} -Profile Any
# netsh equivalent:
# netsh advfirewall firewall add rule name="SOC block {{IP}}" dir=in action=block remoteip={{IP}}
```

## Persisting / Backing Up Firewall Rules
Rules from `New-NetFirewallRule` / `netsh advfirewall` are persistent by
default. Export a backup before and after changes:
```powershell
netsh advfirewall export "$env:TEMP\fw-backup-$(Get-Date -Format yyyyMMddHHmmss).wfw"
# Roll back if needed:  netsh advfirewall import "<backup>.wfw"
```

## Process Containment Strategy
Preferred escalation, least-force first:
```powershell
# 1. Observe (triage/memory-forensics already ran)
# 2. Preserve the on-disk image before killing (Guardrail 5)
$img = (Get-Process -Id {{PID}}).Path
if ($img) { Get-FileHash $img -Algorithm SHA256; New-Item -ItemType Directory 'C:\Quarantine' -Force | Out-Null; Copy-Item $img "C:\Quarantine\$(Split-Path $img -Leaf).vir" -Force }
# 3. Graceful stop by explicit PID
Stop-Process -Id {{PID}}
# 4. Force only as a last resort
Stop-Process -Id {{PID}} -Force
```
Never use `Stop-Process` without `-Id`, and never `taskkill /F /IM *`.

## Service Isolation
```powershell
Stop-Service -Name "{{SERVICE}}" -Force
Set-Service  -Name "{{SERVICE}}" -StartupType Disabled
# Verify it is stopped and disabled (post-change validation, Guardrail 1):
Get-Service "{{SERVICE}}" | Select-Object Name, Status, StartType
```

---

# Persistence & Backdoor Removal

Remove persistence only after the artifact is hashed and quarantined. Record
each removal (path, value, UTC timestamp, justification).

### Scheduled Tasks
```powershell
Get-ScheduledTask -TaskName "{{TASK}}" | Select-Object TaskName, TaskPath, State
Disable-ScheduledTask -TaskName "{{TASK}}" -TaskPath "{{TASKPATH}}"     # reversible first
Unregister-ScheduledTask -TaskName "{{TASK}}" -TaskPath "{{TASKPATH}}" -Confirm:$false  # only when confirmed malicious
```

### Registry Run Keys
```powershell
# Back up the value before removing it
Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run' -Name "{{VALUE}}"
Remove-ItemProperty -Path 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run' -Name "{{VALUE}}"
```

### Malicious Services
```powershell
Stop-Service -Name "{{SERVICE}}" -Force
Set-Service  -Name "{{SERVICE}}" -StartupType Disabled
# Deletion (only when confirmed malicious and backed up):
sc.exe delete "{{SERVICE}}"
```

### Startup Folder Entries
```powershell
Get-ChildItem "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup","$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup"
# Quarantine the entry rather than deleting outright:
Move-Item "{{STARTUP_ITEM}}" "C:\Quarantine\"
```

### Remote Access Backdoors (RDP)
```powershell
# Confirm RDP state; do not disable if it is your management channel (Guardrail 4)
Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections
```

---

# Post-Remediation Verification

1. Re-run the matching discovery command and confirm the intended effect
   (process gone, service disabled, rule present, persistence removed).
2. Re-check persistence surfaces (`sys-guard-triage` Guardrail 3) — confirm the
   threat does not respawn.
3. Run a scoped Defender scan of the affected path (`sys-guard-scanning`).
4. Confirm management access (RDP/WinRM) is intact.
5. Record the full change log and return it in the report; recommend any
   follow-up that requires further authorization.
