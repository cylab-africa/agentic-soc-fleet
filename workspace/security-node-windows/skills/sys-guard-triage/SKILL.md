---
name: sys-guard-triage
description: Default triage skill for Windows forensic collection and alert
  investigation. Covers network inspection, process analysis, authentication
  activity, alert investigation protocol, and Orchestrator telemetry sync.
  Load this skill for every incoming directive before loading any other skill.
metadata:
  author: Edwin Kairu (ekairu@cmu.edu)
---

# Windows Triage and Forensic Collection

This skill provides the baseline forensic collection and alert investigation
framework for an OpenClaw security node running on Windows. It is the default
skill loaded for every incoming directive.

It emphasizes:

- Non-destructive evidence collection
- Alert-driven investigation with structured methodology
- OS-version-aware command usage (PowerShell first)
- Secure, authenticated Orchestrator telemetry sync

---

# Environment Context

## Supported Systems

- Windows 10 (1809+)
- Windows 11 (21H2+)
- Windows Server 2016 / 2019 / 2022 / 2025

## Execution Assumptions

- Shell: PowerShell 5.1+ (preferred) or PowerShell 7
- Privilege: Administrator (elevated). Some commands degrade gracefully
  without elevation — document the gap and continue.
- Host-level access (NOT container-restricted environments such as Docker
  Desktop or Hyper-V isolated containers, where firewall, event logs, and
  service state may not reflect the host).
- Windows Defender / Microsoft Defender Antivirus present (used by
  `sys-guard-scanning`).

---

# Firewall Architecture Awareness

Modern Windows enforces host firewalling through Windows Defender Firewall on
top of the Windows Filtering Platform (WFP). A third-party endpoint agent may
override or shadow these rules. Identify the current state before drawing
conclusions:

```powershell
Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction
Get-NetFirewallRule -Enabled True | Select-Object DisplayName, Direction, Action, Profile
```

Do NOT assume the deprecated `netsh firewall` context reflects the full state;
prefer `Get-NetFirewallRule` / `netsh advfirewall`.

---

# Logging Differences by Windows Version

| Source | Access |
|--------|--------|
| All modern Windows | `Get-WinEvent` (preferred) / `Get-EventLog` (legacy) |
| Security events | `Get-WinEvent -FilterHashtable @{LogName='Security'}` |
| Sysmon (if installed) | `Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational'` |

Prefer `Get-WinEvent` with a `-FilterHashtable` for speed and precise scoping.

---

# Operational Toolkit

## 1. Network Inspection

### Listening Services
```powershell
Get-NetTCPConnection -State Listen |
  Select-Object LocalAddress, LocalPort, OwningProcess,
    @{n='Process';e={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).Name}} |
  Sort-Object LocalPort
```

### Active Connections
```powershell
Get-NetTCPConnection -State Established |
  Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, OwningProcess,
    @{n='Process';e={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).Name}}
```

### Firewall State
```powershell
Get-NetFirewallRule -Enabled True |
  Select-Object DisplayName, Direction, Action,
    @{n='RemoteAddress';e={($_ | Get-NetFirewallAddressFilter).RemoteAddress}}
# Is per-packet logging on? (LogAllowed/LogBlocked True => pfirewall.log is usable)
Get-NetFirewallProfile -Profile Domain,Private,Public |
  Select-Object Name, LogAllowed, LogBlocked, LogFileName, LogMaxSizeKilobytes
```

### Historical Flow Reconstruction (pfirewall.log)
When Windows Firewall per-packet logging is enabled (`LogAllowed`/`LogBlocked`
True), the profile's `LogFileName` (default
`C:\Windows\System32\LogFiles\Firewall\pfirewall.log`; it may be relocated) is the endpoint's
own record of inbound/outbound connection attempts and their **ALLOW/DROP
disposition** — the one source that lets this host reconstruct a past scan or
confirm whether a flagged source completed a handshake, which live `Get-NetTCPConnection`
snapshots cannot. When an alert concerns network activity, parse it for the
alert window instead of declaring packet history unavailable. Parse by the
`#Fields:` header (column order varies by build), not fixed positions:

```powershell
# Use the configured path (the log may be relocated); expand %systemroot%.
$log = [Environment]::ExpandEnvironmentVariables((Get-NetFirewallProfile -Profile Public).LogFileName)
$cols = ((Select-String -Path $log -Pattern '^#Fields:' | Select-Object -First 1).Line `
         -replace '^#Fields:\s*','') -split '\s+'
$rows = Get-Content $log | Where-Object { $_ -and $_[0] -ne '#' } | ForEach-Object {
  $v=$_ -split '\s+'; $o=[ordered]@{}; for($i=0;$i -lt $cols.Count;$i++){ $o[$cols[$i]]=$v[$i] }
  [pscustomobject]$o
}
# NOTE: pfirewall.log timestamps are HOST-LOCAL time; convert the SIEM alert
# window (usually UTC) to local before filtering.
$start=[datetime]'{{START_LOCAL}}'; $end=[datetime]'{{END_LOCAL}}'
$win = $rows | Where-Object { [datetime]("$($_.'date') $($_.'time')") -ge $start -and
                             [datetime]("$($_.'date') $($_.'time')") -le $end }
# Disposition for the flagged peer / port:
$win | Where-Object { $_.'src-ip' -eq '{{REMOTE_IP}}' -or $_.'dst-port' -eq '{{PORT}}' } |
  Group-Object action | Select-Object Name, Count
# Scan indicator: one source touching many distinct destination ports:
$win | Group-Object 'src-ip' | Sort-Object Count -Descending | Select-Object -First 15 `
  Name, Count, @{n='DistinctDstPorts';e={($_.Group.'dst-port' | Sort-Object -Unique).Count}}
```

A single `ALLOW` to the destination port with matching TCP flags corroborates a
completed connection; many `DROP`s or many distinct destination ports from one
source indicate scanning. Report the disposition counts and the top sources.

**Distinguish three "no data" cases precisely in the report** — they call for
different operator action:

- **Logging disabled** (`LogAllowed`/`LogBlocked` both `False`): recommend
  enabling firewall logging; no history exists to read.
- **Log present but not readable**: the read throws
  `UnauthorizedAccessException` / *Access is denied*. By default
  `pfirewall.log` grants read only to `SYSTEM` and the firewall service, so an
  elevated-admin node account is still denied. Report this as *"firewall logging
  is enabled but `pfirewall.log` is not readable by the node account (ACL);
  grant read or relocate the log"* — not as "no history." This is a fixable
  permission issue, not missing data.
- **Absent or rolled over**: the file does not exist, or the alert window
  predates the retained log (`LogMaxSizeKilobytes` rollover). Only here is the
  history genuinely unavailable.

Detect the unreadable case explicitly, e.g.:

```powershell
# Use the configured path (the log may be relocated); expand %systemroot%.
$log = [Environment]::ExpandEnvironmentVariables((Get-NetFirewallProfile -Profile Public).LogFileName)
try { Get-Content $log -TotalCount 1 -ErrorAction Stop | Out-Null; 'readable' }
catch [System.UnauthorizedAccessException] { 'access-denied' }
catch { if (Test-Path $log) { 'other-error' } else { 'absent' } }
```

### Conservative Port Reachability Check (no external scanner)
```powershell
Test-NetConnection -ComputerName localhost -Port {{PORT}} -InformationLevel Detailed
```

### Packet Capture (Short Snapshot)
```powershell
pktmon start --capture --pkt-size 0 --file-name "$env:TEMP\snap.etl"
Start-Sleep -Seconds 20; pktmon stop
# Convert: pktmon etl2txt "$env:TEMP\snap.etl" -o "$env:TEMP\snap.txt"
```

## 2. Process & Runtime Analysis

### Process List with Parent, Path, and Signer
```powershell
Get-CimInstance Win32_Process |
  Select-Object ProcessId, ParentProcessId, Name, CommandLine, ExecutablePath |
  Format-Table -AutoSize
```

### Process Tree / Owner
```powershell
Get-Process -IncludeUserName | Select-Object Id, Name, Path, UserName, Company | Sort-Object Name
tasklist /svc /fo list
```

### High CPU / Memory
```powershell
Get-Process | Sort-Object CPU -Descending | Select-Object -First 10 Id, Name, CPU, WS, Path
```

### Loaded Modules for a Suspect Process
```powershell
Get-Process -Id {{PID}} | Select-Object -ExpandProperty Modules |
  Select-Object ModuleName, FileName, FileVersion
```

### Kernel Drivers
```powershell
Get-CimInstance Win32_SystemDriver | Where-Object State -eq 'Running' |
  Select-Object Name, DisplayName, PathName, StartMode
driverquery /v /fo csv | ConvertFrom-Csv | Select-Object 'Module Name','Path','Link Date'
```

### Recent System Events
```powershell
Get-WinEvent -LogName System -MaxEvents 50 |
  Select-Object TimeCreated, Id, ProviderName, LevelDisplayName, Message
```

## 3. Authentication & User Activity

### Current Sessions
```powershell
query user 2>$null
Get-CimInstance Win32_LoggedOnUser | Select-Object Antecedent -Unique
```

### Successful Logons (4624) / Logoffs (4634)
```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4634} -MaxEvents 50 |
  Select-Object TimeCreated, Id, @{n='Account';e={$_.Properties[5].Value}},
    @{n='LogonType';e={$_.Properties[8].Value}}, @{n='Source';e={$_.Properties[18].Value}}
```

### Failed Logons (4625)
```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} -MaxEvents 25 |
  Select-Object TimeCreated, @{n='Account';e={$_.Properties[5].Value}},
    @{n='Source';e={$_.Properties[19].Value}}
```

### Privileged Logons / Special Privileges (4672)
```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4672} -MaxEvents 25 |
  Select-Object TimeCreated, @{n='Account';e={$_.Properties[1].Value}}
```

---

# Alert Investigation Protocol

When investigating a SIEM alert:

1. **Never stop at a single command failure.** If a privileged command fails
   (e.g. Security log requires elevation), document the gap and continue with
   available unprivileged commands.

2. **Establish a timeline first.** Use file `LastWriteTime`/`CreationTime`,
   `Get-WinEvent`, prefetch, and (in disk-forensics) the USN journal / $MFT to
   anchor when the alerted activity occurred before assessing whether it is
   malicious.

3. **For network alerts, reconstruct the flow from `pfirewall.log`.** Before
   concluding that packet history is unavailable, check whether firewall
   logging is on (`LogAllowed`/`LogBlocked`) and, if so, parse
   `pfirewall.log` for the alert window (see "Historical Flow Reconstruction"
   above) to attribute the source, count ALLOW vs DROP disposition, and judge
   whether a flagged source merely scanned or completed a connection. Only
   report the history as unavailable if the log is absent or has rolled over.

4. **Separate observable facts from inference.** Report what commands
   returned, then assess. Do not conclude legitimacy from file metadata or a
   file description string alone — those are trivially spoofed.

5. **Verify signatures and hash binaries.** Use `Get-AuthenticodeSignature`
   and `Get-FileHash -Algorithm SHA256` on any executable referenced in an
   alert. An unsigned or invalidly-signed binary in a system path is a strong
   signal; cross-reference the hash against known-good/IOC sources.

6. **Check for persistence beyond the alert.** A single artifact may be one
   link in a chain — check scheduled tasks, Run keys, services, and startup
   folders:
   ```powershell
   Get-ScheduledTask | Where-Object State -ne 'Disabled' |
     Select-Object TaskName, TaskPath, @{n='Action';e={($_.Actions.Execute -join '; ')}}
   Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run','HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -ErrorAction SilentlyContinue
   Get-CimInstance Win32_Service | Where-Object StartMode -ne 'Disabled' |
     Select-Object Name, PathName, StartName, State
   ```

7. **Escalate to additional skills when warranted.** If triage findings
   produce concrete evidence of disk artifacts, unsigned/injected binaries, or
   memory-resident threats, load the appropriate read-only skill autonomously
   and continue the investigation within the same task. Refer to the
   Autonomous Escalation protocol in `AGENTS.md`. If findings indicate
   remediation is required, include a recommendation in the report — do not
   load `sys-guard-remediation` without explicit Orchestrator authorization.

---

# Safety Guardrails

These guardrails are mandatory and apply to all task execution regardless of
which additional skills are loaded. Their purpose is to prevent self-inflicted
outages, preserve forensic integrity, and keep incident response reversible.

---

## 1. State Verification (Pre- and Post-Change Validation)

Before any state-changing command (remediation only):

1. Record the UTC timestamp: `Get-Date -Format "yyyy-MM-dd HH:mm:ss 'UTC'" -AsUTC`
2. Capture current state with the matching discovery command
   (`Get-NetTCPConnection -State Listen`, `Get-NetFirewallRule -Enabled True`,
   RDP status, service state).

After the change, re-run the same discovery command and confirm the intended
effect, no unintended service disruption, and no management lockout (RDP/WinRM
intact). Never assume a command succeeded without verifying its effect.

---

## 2. No Wildcards or Broad Termination

- NEVER use `Stop-Process` without an explicit `-Id`, `del /S /Q *`,
  `taskkill /F /IM *`, or unbounded recursive deletion on system drives.
- Always target explicit PIDs (`Stop-Process -Id <PID>`), use absolute paths,
  confirm existence with `Get-Item`, and hash suspect files before touching
  them (`Get-FileHash -Algorithm SHA256`).

Wildcard deletion and pattern-based termination are prohibited during response.

---

## 3. Persistence & Re-Spawn Inspection

After containing a malicious process or service, immediately inspect for
persistence so it does not simply respawn:

```powershell
Get-ScheduledTask | Where-Object State -ne 'Disabled'
Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run*','HKCU:\Software\Microsoft\Windows\CurrentVersion\Run*' -ErrorAction SilentlyContinue
Get-CimInstance Win32_Service | Where-Object StartMode -ne 'Disabled'
Get-ChildItem "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup","$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup" -ErrorAction SilentlyContinue
```

Do not consider a threat eradicated until persistence mechanisms are removed.

---

## 4. Firewall Rule Safety & Anti-Lockout

Before modifying firewall rules, confirm remote management stays reachable:

```powershell
Get-NetFirewallRule -DisplayGroup 'Remote Desktop' | Select-Object DisplayName, Enabled, Action
Get-NetFirewallRule -DisplayGroup 'Windows Remote Management' | Select-Object DisplayName, Enabled, Action
```

Never set a global inbound block without an explicit allow for your management
IP and port (3389 RDP / 5985 WinRM). Rules from `New-NetFirewallRule` /
`netsh advfirewall` are persistent by default; export a backup first
(`netsh advfirewall export "$env:TEMP\fw-backup.wfw"`).

---

## 5. Forensic Preservation Before Destruction

Before deleting or terminating anything, hash the artifact and quarantine it:

```powershell
Get-FileHash {{FILE}} -Algorithm SHA256
New-Item -ItemType Directory -Path 'C:\Quarantine' -Force | Out-Null
Move-Item {{FILE}} "C:\Quarantine\$(Split-Path {{FILE}} -Leaf).vir"
```

Record timestamp (UTC), original path, hash, and the reason for containment.
Prefer graceful termination (`Stop-Process -Id <PID>`) before `-Force`.

---

## 6. Change Logging Requirement

Every state-changing action must record: UTC timestamp, the exact command,
justification, and observed outcome. Remediation without documentation is
non-compliant.

---

## 7. Minimal-Impact Principle

Smallest necessary change; reversible where possible; no broad configuration
resets; no service restarts or full-system scans during active compromise
unless explicitly scoped. Contain first, eradicate methodically, recover
cautiously.

---

## 8. Report Transmission (Orchestrator Sync)

### Helper: report-client
**Description:** Transmits a completed forensic report to the Orchestrator by
calling its `submit_report` MCP tool. The helper is the Node.js client
installed with the node MCP server; invoke it with the shell execution tool.
It runs identically on Windows (`node report-client.js ...`).

**Parameters:**
- `TASK_ID`: The task identifier matching the originating investigate call.
- `STATUS`: complete, escalation, or failed.
- `REPORT_FILE`: Absolute path to the completed report file. Must exist and be
  non-empty before calling this helper.

**Command:**
```powershell
# Report to the orchestrator via the MCP report-client.
# Endpoint, bearer token, and mutual-TLS material are configured in the
# report-client and its service environment, NOT here.
$NodeMcpDir = Join-Path $env:USERPROFILE 'openclaw-node-mcp'

# --- Input validation ---
if ([string]::IsNullOrEmpty("{{TASK_ID}}")) { Write-Error "TASK_ID is required."; exit 1 }
$rf = "{{REPORT_FILE}}"
if (-not (Test-Path $rf) -or (Get-Item $rf).Length -eq 0) {
  Write-Error "report file $rf missing or empty."; exit 1
}

& node (Join-Path $NodeMcpDir 'report-client.js') "{{TASK_ID}}" "{{STATUS}}" $rf
if ($LASTEXITCODE -eq 0) { Write-Output "Report submitted for {{TASK_ID}}" }
else { Write-Error "submit_report failed for {{TASK_ID}}; retained"; exit 1 }
```

**Usage Rules:**
1. Call this helper ONLY after the report file is fully written.
2. Do NOT construct `Invoke-WebRequest`/`curl` or raw HTTP calls. The
   orchestrator is reachable only through the submit_report MCP tool.
3. Do NOT pass the orchestrator URL or token as parameters — they are
   configured in the report-client environment, not agent-supplied.
4. If the helper exits non-zero, retain the report file and surface the
   failure to the Orchestrator in your completion message.
5. Delete the report file ONLY after a confirmed successful submission.
