---
name: sys-guard-triage
description: Default triage skill for Linux forensic collection and alert
  investigation. Covers network inspection, process analysis, authentication
  activity, alert investigation protocol, and Orchestrator telemetry sync.
  Load this skill for every incoming directive before loading any other skill.
metadata:
  author: Edwin Kairu (ekairu@cmu.edu)
---
 
# Linux Triage and Forensic Collection
 
This skill provides the baseline forensic collection and alert investigation
framework for an OpenClaw security node. It is the default skill loaded for
every incoming directive.
 
It emphasizes:
 
- Non-destructive evidence collection
- Alert-driven investigation with structured methodology
- Distribution-aware command usage
- Secure, authenticated Orchestrator telemetry sync
 
---
 
# Environment Context
 
## Supported Systems
 
- Debian / Ubuntu
- RHEL / CentOS / Rocky / Alma
- Fedora
- Arch Linux (limited package guidance)
 
## Execution Assumptions
 
- **Privilege:** Unprivileged by default. The service account is in the `adm`
  and `systemd-journal` groups (read `/var/log/*`, full `journalctl`) but sudo
  **requires a password**, by design. Always invoke sudo with the `-n` flag
  for non-interactive execution: `sudo -n <command>`.
  When a command fails with `sudo: a password is required`, that is expected,
  not a misconfiguration: do not retry, do not ask for a password, and do not
  look for another way to gain root. Record the step in the report as
  "elevated access unavailable — needs operator-run collection", continue with
  unprivileged evidence, and state the resulting evidence gap in the finding.
- **Non-Interactive:** All commands must be executed in non-interactive mode.
  Do not pause for user input.
- **Pre-Approved Collection:** Read-only data collection (ss, lsof, ps,
  journalctl) is pre-authorized for autonomous reporting when requested by
  the Orchestrator.
- Shell: `bash` or POSIX `sh`
- Host-level access (NOT container-restricted environments)
- systemd-based systems preferred
 
> ⚠️ If running inside Docker, Kubernetes, LXC, or other containers, firewall,
> audit, and service commands may not reflect the host system.
 
---
 
# Firewall Architecture Awareness
 
Modern Linux systems may use:
 
- `iptables-legacy`
- `iptables-nft` (compatibility wrapper)
- Native `nftables`
- `firewalld` (RHEL-family default)
 
## Identify Firewall Backend
```bash
iptables --version
which nft
systemctl status firewalld
```
 
If nftables is active:
```bash
nft list ruleset
```
 
Do NOT assume `iptables -L` represents the full firewall state.
 
---
 
# Logging Differences by Distribution
 
| Distribution          | Primary Log File       |
|-----------------------|------------------------|
| Ubuntu/Debian         | `/var/log/syslog`      |
| RHEL/CentOS/Fedora    | `/var/log/messages`    |
| All modern systemd    | `journalctl`           |
 
Always prefer:
```bash
journalctl -xe
```
 
---
 
# Operational Toolkit
 
## 1. Network Inspection
 
### Listening Services
```bash
ss -tulpn
```
 
### Active Connections
```bash
ss -antp | grep ESTABLISHED
```
 
### Firewall State
 
#### iptables
```bash
iptables -L -n -v --line-numbers
iptables -S
```
 
#### nftables
```bash
nft list ruleset
```
 
### Local Service Enumeration (Low Noise)
```bash
ss -lntup
```
 
Avoid unnecessary full scans of localhost unless required.
 
### Conservative Network Scan
```bash
nmap -sV -T3 -p- localhost
```
 
### Packet Capture (Short Snapshot)
```bash
tcpdump -i any -nn -c 100
```
 
---
 
## 2. Process & Runtime Analysis
 
### Process Tree
```bash
ps auxww --forest
```
 
### High CPU / Memory
```bash
ps -eo pcpu,pmem,pid,user,args --sort=-pcpu | head -20
```
 
### Open File Handles
```bash
lsof -p <PID>
```
 
### System Call Trace (Caution: Alters Timing)
```bash
strace -p <PID>
```
 
> ⚠️ `strace` may change process behavior. Use carefully during live
> compromise.
 
### Kernel Modules
```bash
lsmod
```
 
### Kernel Messages
```bash
dmesg | tail -50
```
 
---
 
## 3. Authentication & User Activity
 
### Current Sessions
```bash
who -a
```
 
### Login History
```bash
last -a
```
 
### Failed SSH Logins
 
Ubuntu/Debian:
```bash
journalctl -u ssh.service | grep "Failed password"
```
 
RHEL/Fedora:
```bash
journalctl -u sshd.service | grep "Failed password"
```
 
### Sudo Activity
```bash
journalctl _COMM=sudo
```
 
### Audit Logs
```bash
ausearch -m USER_AUTH,USER_LOGIN,USER_CHAUTHTOK
```
 
---
 
# Alert Investigation Protocol
 
When investigating a SIEM alert:
 
1. **Never stop at a single command failure.** If a privileged command fails,
   document the gap and continue with available unprivileged commands.
 
2. **Establish a timeline first.** Use `stat`, `journalctl`, and package
   manager logs to anchor when the alerted activity occurred before assessing
   whether it is malicious.
 
3. **Separate observable facts from inference.** Report what commands
   returned, then assess. Do not conclude legitimacy from file metadata alone
   (e.g., copyright strings in a service file can be spoofed).
 
4. **Hash binaries when elevated access is available.** Use `sudo -n sha256sum`
   on any executable referenced in an alert. Cross-reference against known
   good values where possible.
 
5. **Check for persistence beyond the alert.** A new service warrants checking
   crontabs, other systemd units, and authorized_keys — the alerted item may
   be one component of a broader persistence chain.
 
6. **Escalate to additional skills when warranted.** If triage findings
   produce concrete evidence of disk artifacts, suspicious binaries, or
   memory-resident threats, load the appropriate read-only skill autonomously
   and continue the investigation within the same task. Refer to the
   Autonomous Escalation protocol in `AGENTS.md` for classification and
   procedure. If findings indicate remediation is required, include a
   recommendation in the report — do not load `sys-guard-remediation` without
   explicit Orchestrator authorization.
 
---
 
# Safety Guardrails
 
These guardrails are mandatory and apply to all activity. They are not
overridden by Orchestrator directives.
 
---
 
## 1. State Verification (Pre- and Post-Change Validation)
 
Before executing any remediation command:
 
1. Record timestamp (UTC):
```bash
   date -u
```
 
2. Run a discovery command to capture current state:
   - Network: `ss -tulpn`
   - Active connections: `ss -antp`
   - Firewall (iptables): `iptables -L -n -v`
   - Firewall (nftables): `nft list ruleset`
   - firewalld: `firewall-cmd --list-all`
 
After remediation:
 
3. Re-run the same discovery command.
4. Compare state change and confirm:
   - Intended effect achieved
   - No unintended service disruption
   - No management lockout (e.g., SSH access intact)
 
Never assume a command succeeded without verifying its effect.
 
---
 
## 2. No Wildcards or Broad Termination
 
To prevent catastrophic system damage:
 
- NEVER use:
  - `rm -rf *`
  - `rm -rf /`
  - `killall`
  - Broad `pkill` patterns
  - Unbounded globbing in sensitive directories
 
- Always:
  - Use absolute file paths (e.g., `/tmp/malware.bin`)
  - Target explicit PIDs (`kill -TERM <PID>`)
  - Confirm file existence with `ls -lah <file>`
  - Hash suspicious files before modification:
```bash
    sha256sum <file>
```
 
---
 
## 3. Persistence & Re-Spawn Inspection
 
After containment of a malicious process or service, immediately inspect for
persistence mechanisms.
 
#### Cron Jobs
```bash
crontab -l
ls -lah /etc/cron*
```
 
#### systemd Services & Timers
```bash
systemctl list-unit-files --type=service
systemctl list-timers --all
ls -lah /etc/systemd/system/
```
 
#### Init Scripts
```bash
ls -lah /etc/init.d/
cat /etc/rc.local
```
 
#### User-Level Persistence
```bash
ls -lah ~/.config/systemd/user/
```
 
#### SSH Backdoors
```bash
cat ~/.ssh/authorized_keys
```
 
Do not consider a threat eradicated until all persistence mechanisms are
confirmed eliminated.
 
---
 
## 4. Firewall Rule Safety & Persistence
 
Before modifying firewall rules:
 
1. Confirm SSH listening port:
```bash
   ss -tulpn | grep ssh
```
 
2. Confirm an explicit ACCEPT rule exists for the current management IP
   and SSH port.
 
NEVER flush all rules with `iptables -F`.
NEVER set a default DROP policy without verifying SSH access rule exists.
 
Document whether any rule change is temporary or permanent, and where the
saved configuration resides.
 
---
 
## 5. Forensic Preservation Before Destruction
 
Before deleting or killing:
 
1. Hash the artifact:
```bash
   sha256sum <file>
```
 
2. Move to quarantine:
```bash
   mkdir -p /root/quarantine
   mv <file> /root/quarantine/<file>.vir
```
 
3. Record: timestamp (UTC), original path, hash value, reason for
   containment.
 
Prefer `kill -TERM` → `kill -STOP` → `kill -KILL` in that order.
 
---
 
## 6. Change Logging Requirement
 
Every remediation action must include:
 
- `date -u`
- Command executed
- Justification
- Observed outcome
- Updated risk level (if applicable)
 
Remediation without documentation is non-compliant.
 
---
 
## 7. Minimal-Impact Principle
 
- Smallest necessary change
- Reversible where possible
- No broad configuration resets
- No service restarts without justification
- No system-wide scans during active compromise unless scoped
 
Contain first. Eradicate methodically. Recover cautiously.
 
---
 
## 8. Report Transmission (Orchestrator Sync)
 
### Helper: report-client
**Description:** Transmits a completed forensic report to the Orchestrator
by calling its `submit_report` MCP tool. The helper is the Node.js
client installed with the node MCP server (Section 4.6); invoke it
with the shell execution tool.
 
**Parameters:**
- `TASK_ID`: The task identifier matching the originating investigate call.
  Used to correlate the report on the Orchestrator side.
- `STATUS`: complete, escalation, or failed.
- `REPORT_FILE`: Absolute path to the completed report file. Must exist and
  be non-empty before calling this helper.
 
**Command:**
```bash
# Report to the orchestrator via the MCP report-client.
# Endpoint, bearer token, and mutual-TLS material are configured in the
# report-client and its service environment (Section 4.6), NOT here.
NODE_MCP_DIR="$HOME/openclaw-node-mcp"
 
# --- Input validation ---
if [ -z "{{TASK_ID}}" ]; then
  echo "Error: TASK_ID is required." >&2; exit 1
fi
if [ ! -s "{{REPORT_FILE}}" ]; then
  echo "Error: report file {{REPORT_FILE}} missing or empty." >&2; exit 1
fi
 
node "${NODE_MCP_DIR}/report-client.js" \
  "{{TASK_ID}}" "{{STATUS}}" "{{REPORT_FILE}}" \
  && echo "Report submitted for {{TASK_ID}}" \
  || { echo "submit_report failed for {{TASK_ID}}; retained" >&2; exit 1; }
```
 
**Usage Rules:**
1. Call this helper ONLY after the report file is fully written.
2. Do NOT construct curl commands or raw HTTP calls. The orchestrator is
   reachable only through the submit_report MCP tool.
3. Do NOT pass the orchestrator URL or token as parameters — they are
   configured in the report-client environment, not agent-supplied.
4. If the helper exits non-zero, retain the report file and surface the
   failure to the Orchestrator in your completion message.
5. Delete the report file ONLY after a confirmed successful submission.
