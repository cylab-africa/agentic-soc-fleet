# Runbook: upgrade the fleet to `v0.2-10ec373`

Host-by-host procedure for this fleet's current state. `10ec373` is
`dfb44a7` plus the **queue-dispatch cutover**: `soc-alert-poll` queues
investigations for enrolled nodes instead of pushing them, with expiry,
duplicate merging, and one-investigation-at-a-time on each node. If you
already completed the `dfb44a7` runbook on a host, use
[Already on dfb44a7](#already-on-dfb44a7) instead.

| Host | From | Path in this runbook |
|---|---|---|
| Orchestrator | `v0.2-3e5a54e` | Part A |
| Ubuntu node `oc-ubuntu-server` (enrolled) | `v0.2-3e5a54e` | Part B |
| Windows node `oc-windows-11` (192.0.2.28) | `v0.1` | Part C (in place, not reinstall; see C.0) |

Do them **in order**: A creates the per-node remediation keys that B and C
install. Each step says who runs it:

- **operator (sudo)**: a person at the node account, typing the sudo password.
- **sysadmin**: a normal, non-elevated PowerShell as the Windows node account.
- **admin**: PowerShell started with *Run as administrator*, with the
  Administrator password typed at the UAC prompt. That session runs as the
  Administrator, so every path below names `C:\Users\sysadmin` explicitly.

No step stores a password. The full rationale for every step is in
[`upgrade-v0.1.1-to-v0.2.md`](upgrade-v0.1.1-to-v0.2.md); step numbers in
brackets (e.g. *[4i]*) point there.

**Bundle checksums** (`v0.2-upgrade-bundles/v0.2-10ec373/SHA256SUMS`). Every
hash check below compares against these values, not only against the
`SHA256SUMS` file that travelled with the bundle:

```
90a146f88e4db669824b9d76674fda5ddc8b449b19265fe095b0250d499999ce  orchestrator.tgz
808541b99d1920d3cc71bfada97db93f9d239d6f14dcdf6cbe660eb231b46a51  ubuntu-node.tgz
3d44c20258c14ee3fe476cfb7c0deb9d1fe35c1d22ddf56f6c3e96da9943e67c  windows-node.zip
```

Copy them from the build host:

```bash
cd ".../SOC/v0.2-upgrade-bundles/v0.2-10ec373"
scp orchestrator.tgz SHA256SUMS <ORCH_USER>@<ORCH_IP>:~/
scp ubuntu-node.tgz  SHA256SUMS <NODE_USER>@<UBUNTU_NODE_IP>:~/
scp windows-node.zip SHA256SUMS sysadmin@192.0.2.28:/Users/sysadmin/
```

---

## Part A — Orchestrator (`v0.2-3e5a54e` → `10ec373`)

What changes here: SQLite state (`fleet.db`) with a hash-chained ledger, which
imports the existing `bindings.json` once. The report-sink's ATT&CK mapping
becomes a direct model call, and `soc-alert-poll` wraps alert text as inert
data and **queues** investigations for enrolled nodes (the Ubuntu node, from
A.6 on) while still pushing to nodes not yet enrolled (the Windows node, until
C.9). New pieces: directive expiry and merging, `queue-status.js`, MCP pin
check, daily audit timer, per-node remediation keys, and a root-owned minting
tool.

**A.1 Pre-checks** (orchestrator user)

```bash
node -v                                                   # must be >= v22.5 (node:sqlite)
ls -l "$(readlink -f "$(command -v node)")"               # owner root (needed for A.9 minting)
systemctl is-active openclaw-report-sink openclaw-registration openclaw-poll   # all active
```

If `node` is not root-owned (for example nvm in your home), install a
system-wide Node.js ≥ 22.5 before A.9. Everything else works either way.

**A.2 Verify and unpack**

```bash
cd ~ && sha256sum orchestrator.tgz          # must equal 90a146f8…9999ce
rm -rf ~/v02-bundle && mkdir -p ~/v02-bundle && tar xzf orchestrator.tgz -C ~/v02-bundle
```

**A.3 Stop the v0.2 servers and back up** (a consistent copy of state before the
first SQLite start)

```bash
sudo systemctl stop openclaw-registration openclaw-poll
B=~/v02-3e5a54e-backup-$(date +%Y%m%d-%H%M); mkdir -p "$B"
cp ~/openclaw-report-sink/server.js "$B/"
cp ~/.openclaw/workspace/skills/soc-alert-poll/SKILL.md "$B/soc-alert-poll.SKILL.md"
cp ~/.openclaw/workspace/AGENTS.md "$B/orchestrator.AGENTS.md"
cp -a ~/.openclaw/workspace/state "$B/state"
cp -a ~/openclaw-v02 "$B/openclaw-v02"
sudo cp /etc/systemd/system/openclaw-report-sink.service "$B/"
jq 'keys' ~/.openclaw/workspace/state/bindings.json      # note the enrolled node(s)
```

**A.4 Report-sink** *[2]*

```bash
cp ~/v02-bundle/report-sink/server.js ~/openclaw-report-sink/server.js
grep -E 'ATTACK_MAP|DASHBOARD_PENDING_DIR' /etc/systemd/system/openclaw-report-sink.service
```

- `DASHBOARD_PENDING_DIR` should already be set from 3e5a54e. If not, add it
  as in *[2]*.
- **Only if `ATTACK_MAP_ENABLED=1`:** mapping no longer spawns OpenClaw. Add
  the following to `[Service]` with `sudo systemctl edit --full
  openclaw-report-sink`. You can delete the old `ATTACK_MAP_SKILL=` and
  `OPENCLAW_BIN=` lines; they are now ignored.

  ```ini
  Environment=ATTACK_MAP_API_URL=<LITELLM_GATEWAY_URL>/v1/chat/completions
  Environment=ATTACK_MAP_API_KEY_FILE=/etc/openclaw/mcp-tls/attack-map.apikey
  Environment=ATTACK_MAP_MODEL=gpt-6-luna
  ```

  ```bash
  sudo install -m 600 -o <ORCH_USER> /dev/null /etc/openclaw/mcp-tls/attack-map.apikey
  printf '%s' '<LITELLM_API_KEY>' | sudo tee /etc/openclaw/mcp-tls/attack-map.apikey >/dev/null
  ```

```bash
sudo systemctl daemon-reload && sudo systemctl restart openclaw-report-sink
journalctl -u openclaw-report-sink -n 5 --no-pager
# expect "report-sink on :8770"; if enabled, "ATT&CK mapping enabled (direct model call, gpt-6-luna, ...)"
```

**A.5** — moved after A.6: the new skill calls `enqueue-directive.js`, which
must be installed first.

**A.6 v0.2 code, then restart the servers** *[4a]*. The bundle's `package.json`
replaces the hand-made one; do not run `npm init`.

```bash
rm -rf ~/openclaw-v02 && cp -r ~/v02-bundle/openclaw-v02 ~/openclaw-v02
cd ~/openclaw-v02 && npm install && grep '"type"' package.json    # "type": "module"
sudo systemctl start openclaw-registration openclaw-poll
journalctl -u openclaw-registration -u openclaw-poll -n 20 --no-pager
# expect: "imported 1 binding(s) from bindings.json", "registration server on :8772 (state in SQLite)",
#         "poll server on :8773 (state in SQLite)"
node ~/openclaw-v02/registration/ledger-audit.js     # ledger: OK
jq 'keys' ~/.openclaw/workspace/state/bindings.json # same node(s) as in A.3 (regenerated from fleet.db)
```

The unit files from 3e5a54e are unchanged. If `imported` is missing and
`bindings.json` is empty, stop both services, restore `$B/state`, and stop here.
The queue schema migrates on this start as well.

**A.6b `soc-alert-poll` skill and `AGENTS.md`: the dispatch cutover** *[3]*.
Do this between scheduled polls; the next poll uses them.

```bash
cp ~/v02-bundle/skills/soc-alert-poll/SKILL.md ~/.openclaw/workspace/skills/soc-alert-poll/SKILL.md
cp ~/v02-bundle/workspace/AGENTS.md ~/.openclaw/workspace/AGENTS.md
node ~/openclaw-v02/registration/queue-status.js      # QUEUE (empty), last poll per enrolled node
```

From the next hourly poll, alerts for `oc-ubuntu-server` are queued (inflight
status `queued`, `transport: "poll"`). Alerts for `oc-windows-11` are still
pushed until it enrolls in C.9. Optional per-severity expiry limits go in
`/etc/openclaw/siem/siem.env`: `QUEUE_TTL_CRITICAL_H`, `QUEUE_TTL_HIGH_H`,
`QUEUE_TTL_MEDIUM_H`, `QUEUE_TTL_LOW_H` (defaults 72 / 48 / 24 / 12).

**A.7 Pin the report-sink's MCP tool descriptions** *[4g]*

```bash
sudo test -s /etc/openclaw/mcp-tls/report-ingest.token || {
  sudo install -m 600 -o <ORCH_USER> /dev/null /etc/openclaw/mcp-tls/report-ingest.token
  printf '%s' '<REPORT_INGEST_TOKEN>' | sudo tee /etc/openclaw/mcp-tls/report-ingest.token >/dev/null; }
mkdir -p ~/.openclaw/workspace/state/mcp-pins
P=(--url https://<ORCH_IP>:8770/mcp --token-file /etc/openclaw/mcp-tls/report-ingest.token
   --ca /etc/openclaw/mcp-tls/ca.crt --cert /etc/openclaw/mcp-tls/orchestrator.crt
   --key /etc/openclaw/mcp-tls/orchestrator.key
   --pin ~/.openclaw/workspace/state/mcp-pins/report-sink.json)
node ~/openclaw-v02/registration/pin-check.js "${P[@]}" --write   # pinned 1 tool(s)
node ~/openclaw-v02/registration/pin-check.js "${P[@]}"           # pin OK
```

`<ORCH_IP>` must be an address in the orchestrator certificate's SAN.

**A.8 Daily audit timer.** Create `openclaw-audit.service` and
`openclaw-audit.timer` exactly as in *[4h]*, then:

```bash
sudo systemctl daemon-reload && sudo systemctl enable --now openclaw-audit.timer
sudo systemctl start openclaw-audit.service && journalctl -u openclaw-audit -n 6 --no-pager
# expect "ledger: OK (...)" and "pin OK: 1 tool(s) unchanged"
```

**A.9 Remediation keys and the root-owned minting tool** *[4i]* (operator, sudo)

```bash
sudo install -d -o root -g root -m 755 /opt/openclaw-mint
sudo install -o root -g root -m 644 ~/v02-bundle/openclaw-v02/node-exec/{intent,approvals,mint-approval}.js /opt/openclaw-mint/
printf '{ "name": "openclaw-mint", "private": true, "type": "module" }\n' | sudo tee /opt/openclaw-mint/package.json >/dev/null
sudo install -d -o root -g root -m 700 /etc/openclaw/exec-keys
for h in oc-ubuntu-server oc-windows-11; do
  sudo sh -c "umask 077; openssl rand -hex 32 > /etc/openclaw/exec-keys/$h.key"
done
sudo ls -l /etc/openclaw/exec-keys          # two files, -rw------- root root
```

Use each node's real `host.name` for the key file name. Part A is done; the
v0.1 push path was never interrupted.

---

## Part B — Ubuntu node `oc-ubuntu-server` (`v0.2-3e5a54e` → `10ec373`)

What changes here: the v0.2 code (the poll client now runs one investigation
at a time and tells the agent when a directive waited in the queue),
`AGENTS.md`, and the triage skill (alert text
is data; sudo needs a password). The v0.1 `NOPASSWD: ALL` rule is removed, and
the root executor service is added. Enrollment and `/etc/openclaw/mcp-tls-v02`
are kept, so there is **no re-enrollment**.

Keep one SSH session open, as the node account, from B.1 until B.4 passes.

**B.1 Pre-checks** (operator)

```bash
id -nG "$USER" | tr ' ' '\n' | grep -qx sudo && echo "OK: in sudo group" || echo "STOP"
NB=$(readlink -f "$(command -v node)"); ls -l "$NB"; "$NB" -v   # root-owned, >= v22.5 (for B.5)
systemctl is-active openclaw-poll-client openclaw-node-mcp       # both active
```

If `node` is not a root-owned system install, install one now. The executor
installer (B.5) refuses anything else. Pass its path later with `--node-bin`.

**B.2 Verify, unpack, back up**

```bash
cd ~ && sha256sum ubuntu-node.tgz           # must equal 808541b9…6a51
rm -rf ~/v02-bundle && mkdir -p ~/v02-bundle && tar xzf ubuntu-node.tgz -C ~/v02-bundle
B=~/v02-3e5a54e-backup-$(date +%Y%m%d-%H%M); mkdir -p "$B"
cp ~/.openclaw/workspace/AGENTS.md "$B/"
cp ~/.openclaw/workspace/skills/sys-guard-triage/SKILL.md "$B/sys-guard-triage.SKILL.md"
cp -a ~/openclaw-v02 "$B/openclaw-v02"
```

**B.3 Code and workspace** *[5a]*

```bash
sudo systemctl stop openclaw-poll-client
rm -rf ~/openclaw-v02 && cp -r ~/v02-bundle/openclaw-v02 ~/openclaw-v02
mkdir -p ~/openclaw-v02/node-mcp && cp ~/openclaw-node-mcp/report-client.js ~/openclaw-v02/node-mcp/
cp ~/v02-bundle/workspace/AGENTS.md ~/.openclaw/workspace/AGENTS.md
cp ~/v02-bundle/skills/sys-guard-triage/SKILL.md ~/.openclaw/workspace/skills/sys-guard-triage/SKILL.md
sudo systemctl start openclaw-poll-client
journalctl -u openclaw-poll-client -n 5 --no-pager      # "poll ok as node-…"
```

The unit file from 3e5a54e is unchanged. Workspace edits apply on the next
agent session.

**B.4 Password-required sudo** *[5b]*. Remove the v0.1 rule, grant log read, and
optionally turn off credential caching:

```bash
sudo cat /etc/sudoers.d/"$USER"                  # expect only the NOPASSWD: ALL line
sudo usermod -aG adm,systemd-journal "$USER"
sudo rm /etc/sudoers.d/"$USER"
sudo visudo -c                                    # parsed OK
sudo -k; sudo -n true                             # "sudo: a password is required"
sudo true                                         # prompts, then succeeds

# recommended: no 15-minute sudo cache for the account the agent shares
echo "Defaults:$USER timestamp_timeout=0" > /tmp/openclaw-sudo-timeout
sudo visudo -cf /tmp/openclaw-sudo-timeout
sudo install -o root -g root -m 440 /tmp/openclaw-sudo-timeout /etc/sudoers.d/openclaw-sudo-timeout
rm /tmp/openclaw-sudo-timeout; sudo visudo -c
sudo reboot
```

After the reboot, as the node account:

```bash
id -nG | grep -wo -e adm -e systemd-journal       # both
tail -n1 /var/log/auth.log && journalctl -n1 --no-pager
loginctl show-user "$USER" -p Linger              # Linger=yes if the Gateway is a user unit;
                                                  # otherwise: sudo loginctl enable-linger "$USER"
openclaw gateway status
systemctl is-active openclaw-node-mcp openclaw-poll-client
```

**B.5 Remediation executor service** *[5f]*. Stage the bundle where only root
can write:

```bash
X=$(sudo mktemp -d)
sudo cp ~/ubuntu-node.tgz "$X/" && sudo sha256sum "$X/ubuntu-node.tgz"   # must equal 808541b9…6a51
sudo tar xzf "$X/ubuntu-node.tgz" -C "$X"
```

On the **orchestrator**, display the key with
`sudo cat /etc/openclaw/exec-keys/oc-ubuntu-server.key`. Then on the node,
paste it at the hidden prompt:

```bash
sudo "$X/deploy/install-node-exec.sh" --node-user "$USER" --src "$X/openclaw-v02/node-exec"
# add --node-bin /path/to/node if root's PATH finds no root-owned node
sudo rm -rf "$X"
ls -l /run/openclaw-exec.sock                 # srw-rw---- root <your group>
cat /etc/openclaw/exec/approval.key           # Permission denied
systemctl is-active openclaw-exec.socket      # active
```

**B.6 Verify end to end**

On the orchestrator:

```bash
node ~/openclaw-v02/registration/enqueue-directive.js \
  --hostname oc-ubuntu-server --directive "Connectivity test: report host uptime and listening ports."
echo '{"op":"block_ip","args":{"ip":"203.0.113.9","direction":"inbound"},"task_id":"task-exec-test-u1"}' > intent.json
sudo node /opt/openclaw-mint/mint-approval.js \
  --key-file /etc/openclaw/exec-keys/oc-ubuntu-server.key --intent intent.json | tee request.json
scp request.json <NODE_USER>@<UBUNTU_NODE_IP>:~/
```

On the node, as the node account:

```bash
journalctl -u openclaw-poll-client -f     # within 5 min: "dispatched directive", then "submitted report for …"
node ~/openclaw-v02/node-exec/exec-client.js --request ~/request.json   # dry-run: DRY-RUN block_ip …
node ~/openclaw-v02/node-exec/exec-client.js --request ~/request.json   # refused: replay … (exit 6)
```

Also confirm the cutover: after the next hourly poll that has alerts for this
host, `inflight.json` on the orchestrator has a `queued` entry with
`transport: "poll"`, `queue-status.js` shows it, and its report reaches the
spool and the dashboard. Once you have seen that, retire this node's push path
(Part D).

**Rollback (B):**

```bash
sudo systemctl disable --now openclaw-exec.socket openclaw-exec.service
sudo systemctl stop openclaw-poll-client
rm -rf ~/openclaw-v02 && cp -a "$B/openclaw-v02" ~/openclaw-v02
cp "$B/AGENTS.md" ~/.openclaw/workspace/AGENTS.md
cp "$B/sys-guard-triage.SKILL.md" ~/.openclaw/workspace/skills/sys-guard-triage/SKILL.md
sudo systemctl start openclaw-poll-client
```

Sudo stays password-required on rollback, by design.

---

## Part C — Windows node `oc-windows-11` (`v0.1` → `10ec373`)

### C.0 In place or reinstall?

**Upgrade in place. A fresh install is more work and gains nothing.**

- v0.2 on Windows is **purely additive**. The v0.1 `openclaw-node-mcp` server,
  its TLS material, the invoke token, and the report client stay exactly as
  they are. They remain this node's alert path until it enrolls (C.9); after
  that the orchestrator queues to it instead, and you retire them in Part D.
- A reinstall would have to re-create all of that, and v0.1's installer runs
  "from a checkout of this repository", which the node does not have. That
  means re-issuing the node certificate from the fleet CA, minting a new invoke
  token, and re-registering the node on the orchestrator (`mcp.servers`).
- The only v0.1 piece that must change is the scheduled tasks' logon type
  (C.3). That is a principal change, not a reinstall.

Reinstall only if the v0.1 install itself is broken: `openclaw mcp probe`
from the orchestrator fails even with the Gateway running.

### C.1 Pre-checks (sysadmin)

```powershell
openclaw --version
(Get-Command node).Source; node -v                     # note the path; >= v22.5 needed for C.11
(Get-Command openclaw.cmd).Source                      # note the path for C.10
openssl version                                        # needed for C.9 (see C.9 if missing)
Get-ScheduledTask | Where-Object TaskName -match 'OpenClaw|openclaw' |
  Select TaskName, State, @{n='LogonType';e={$_.Principal.LogonType}}, @{n='User';e={$_.Principal.UserId}}
```

Write down the `node` and `openclaw.cmd` paths. The admin session cannot
resolve sysadmin's per-user PATH.

If `node` is **not** under `C:\Program Files`, the executor (C.11) will refuse
it. Install a machine-wide Node.js ≥ 22.5 first (from nodejs.org, or with
`winget` after confirming the package id with `winget search OpenJS.NodeJS`).
The other tasks can keep using the current `node`.

### C.2 Verify and unpack (sysadmin)

```powershell
cd C:\Users\sysadmin
(Get-FileHash .\windows-node.zip -Algorithm SHA256).Hash.ToLower()    # must equal 3d44c202…e67c
Expand-Archive .\windows-node.zip -DestinationPath .\v02-bundle -Force
```

### C.3 Scheduled tasks to S4U: no stored password, survives logoff (admin) *[6a]*

This step fixes the Oct 22 outage (Gateway only ran while logged on). It
converts both the Gateway and the v0.1 node-MCP task.

```powershell
$U = "$env:COMPUTERNAME\sysadmin"
$p = New-ScheduledTaskPrincipal -UserId $U -LogonType S4U
Set-ScheduledTask -TaskName 'OpenClaw Gateway' -Principal $p `
  -Trigger @((New-ScheduledTaskTrigger -AtStartup), (New-ScheduledTaskTrigger -AtLogOn -User $U))
Set-ScheduledTask -TaskName 'openclaw-node-mcp' -Principal $p    # keeps its existing AtStartup trigger
Get-ScheduledTask 'OpenClaw Gateway','openclaw-node-mcp' | Select TaskName, @{n='LogonType';e={$_.Principal.LogonType}}
# both: S4U
Start-ScheduledTask 'OpenClaw Gateway'; Start-ScheduledTask 'openclaw-node-mcp'
```

- **`0x80070569` on start:** grant sysadmin **Log on as a batch job**
  (`secpol.msc` → Local Policies → User Rights Assignment) and start again.
- **Stored passwords removed:** if either task was registered with a password,
  that password is gone now.
- **Test:** sign sysadmin **out**. From the orchestrator, run
  `openclaw mcp probe --json`; it must still reach `oc-windows-11`. Sign back
  in.

### C.4 Firewall-log read access (admin) *[6c]*

```powershell
$D = 'C:\ProgramData\openclaw\fwlog'
New-Item -ItemType Directory -Force $D | Out-Null
icacls $D /grant "NT SERVICE\mpssvc:(OI)(CI)M" "sysadmin:(OI)(CI)R"
Set-NetFirewallProfile -Profile Domain,Private,Public -LogBlocked True -LogAllowed True `
  -LogMaxSize 32767 -LogFileName "$D\pfirewall.log"
Start-Sleep 60; Get-Item "$D\pfirewall.log" | Select Length, LastWriteTime     # exists and grows
```

If the file does not appear or stops growing, revert with
`-LogFileName '%systemroot%\system32\LogFiles\Firewall\pfirewall.log'`.

### C.5 Security-log read access (admin) *[6d]*

```powershell
wevtutil gl security | Select-String channelAccess      # must contain (A;;0x1;;;S-1-5-32-573)
Add-LocalGroupMember -Group 'Event Log Readers' -Member sysadmin
```

Applies at sysadmin's next logon, and for S4U tasks at their next start.
Restart both tasks after C.6.

### C.6 Workspace policy and skill (sysadmin) *[6e]*

```powershell
$ws = "$env:USERPROFILE\.openclaw\workspace"
Copy-Item "$ws\AGENTS.md" "$ws\AGENTS.md.v01.bak"
Copy-Item "$ws\skills\sys-guard-triage\SKILL.md" "$ws\skills\sys-guard-triage\SKILL.md.v01.bak"
Copy-Item .\v02-bundle\workspace\AGENTS.md "$ws\AGENTS.md" -Force
Copy-Item .\v02-bundle\skills\sys-guard-triage\SKILL.md "$ws\skills\sys-guard-triage\SKILL.md" -Force
```

Then (admin): `schtasks /end /tn "OpenClaw Gateway"`, followed by
`Start-ScheduledTask 'OpenClaw Gateway'; Start-ScheduledTask 'openclaw-node-mcp'`,
so the Event Log Readers membership takes effect.

### C.7 v0.2 code (sysadmin) *[6f]*

```powershell
$V = 'C:\Users\sysadmin\openclaw-v02'
if (Test-Path $V) { Remove-Item $V -Recurse -Force }
Copy-Item .\v02-bundle\openclaw-v02 $V -Recurse
New-Item -ItemType Directory -Force "$V\node-mcp" | Out-Null
Copy-Item C:\Users\sysadmin\openclaw-node-mcp\report-client.js "$V\node-mcp\"
```

### C.8 v0.2 TLS directory (admin) *[6g]*

```powershell
$T = 'C:\ProgramData\openclaw\mcp-tls-v02'
New-Item -ItemType Directory -Force $T | Out-Null
icacls $T /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" "sysadmin:(OI)(CI)F"
Copy-Item C:\ProgramData\openclaw\mcp-tls\report-ingest.token $T\
```

### C.9 Enroll once (sysadmin) *[6h–6i]*

Copy `/etc/openclaw/enrollment.secret` from the orchestrator to
`C:\ProgramData\openclaw\enrollment.secret` over a trusted channel.

```powershell
openssl version     # if missing: $env:PATH += ';C:\Program Files\Git\usr\bin' (Git for Windows), or install OpenSSL
node C:\Users\sysadmin\openclaw-v02\registration\register-node.js `
  --url https://<ORCH_IP>:8772/register `
  --secret-file C:\ProgramData\openclaw\enrollment.secret `
  --tls-dir C:\ProgramData\openclaw\mcp-tls-v02 `
  --ca C:\ProgramData\openclaw\mcp-tls\ca.crt
Remove-Item C:\ProgramData\openclaw\enrollment.secret
```

Expect `registered as node-…; installed ca.crt + node.crt`. On the orchestrator,
`jq 'map_values(.hostname)' ~/.openclaw/workspace/state/bindings.json` now
lists both nodes. **From the next hourly poll, alerts for `oc-windows-11` are
queued, not pushed**, so finish C.10 (the poll client) promptly. Until it runs,
queued directives wait, and expire if C.10 slips past their TTL.

### C.10 Poll client task: S4U, no stored password (admin) *[6j]*

Use the paths you wrote down in C.1:

```powershell
$V    = 'C:\Users\sysadmin\openclaw-v02'
$T    = 'C:\ProgramData\openclaw\mcp-tls-v02'
$node = '<node path from C.1>'
$oc   = '<openclaw.cmd path from C.1>'
@"
`$env:OPENCLAW_BIN   = '$oc'
`$env:TASK_SPOOL_DIR = 'C:\ProgramData\openclaw\spool'
& '$node' '$V\registration\poll-client.js' --url https://<ORCH_IP>:8773/poll --tls-dir '$T' --interval 300
"@ | Set-Content -Encoding UTF8 "$V\start-poll-client.ps1"

$a = New-ScheduledTaskAction -Execute 'powershell.exe' `
       -Argument "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$V\start-poll-client.ps1`""
$t = New-ScheduledTaskTrigger -AtStartup
$s = New-ScheduledTaskSettingsSet -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -StartWhenAvailable
$p = New-ScheduledTaskPrincipal -UserId "$env:COMPUTERNAME\sysadmin" -LogonType S4U
Register-ScheduledTask -TaskName openclaw-poll-client -Action $a -Trigger $t -Settings $s -Principal $p
Start-ScheduledTask -TaskName openclaw-poll-client
```

On the orchestrator, `journalctl -u openclaw-poll -f` shows `oc-windows-11`'s
node id polling within 5 minutes.

### C.11 Remediation executor service (admin) *[6k]*

```powershell
$X = Join-Path $env:TEMP "openclaw-exec-$(Get-Random)"; New-Item -ItemType Directory $X | Out-Null
Copy-Item C:\Users\sysadmin\windows-node.zip $X\
(Get-FileHash "$X\windows-node.zip" -Algorithm SHA256).Hash.ToLower()    # must equal 3d44c202…e67c
Expand-Archive "$X\windows-node.zip" -DestinationPath "$X\b"
```

On the **orchestrator**, display the key with
`sudo cat /etc/openclaw/exec-keys/oc-windows-11.key`. Then, back in the admin
session, paste it at the hidden prompt:

```powershell
powershell -ExecutionPolicy Bypass -File "$X\b\deploy\install-node-exec-windows.ps1" -NodeUser sysadmin `
  -Source "$X\b\openclaw-v02\node-exec" -NodeExe 'C:\Program Files\nodejs\node.exe'
Remove-Item $X -Recurse -Force
# expect: task 'OpenClaw Exec' state Running; listening on 127.0.0.1:8774
```

As sysadmin, `Get-Content C:\ProgramData\openclaw\exec\approval.key` must fail
with *Access is denied*.

### C.12 Verify end to end

On the orchestrator:

```bash
node ~/openclaw-v02/registration/enqueue-directive.js \
  --hostname oc-windows-11 --directive "Connectivity test: report host uptime and listening ports."
echo '{"op":"block_ip","args":{"ip":"203.0.113.9","direction":"inbound"},"task_id":"task-exec-test-w1"}' > intent.json
sudo node /opt/openclaw-mint/mint-approval.js \
  --key-file /etc/openclaw/exec-keys/oc-windows-11.key --intent intent.json | tee request.json
scp request.json sysadmin@192.0.2.28:/Users/sysadmin/
```

On the node (sysadmin):

```powershell
node C:\Users\sysadmin\openclaw-v02\node-exec\exec-client.js --request C:\Users\sysadmin\request.json
# dry-run: DRY-RUN block_ip … [["netsh","advfirewall","firewall","add","rule",…]]
node C:\Users\sysadmin\openclaw-v02\node-exec\exec-client.js --request C:\Users\sysadmin\request.json
# refused: replay … (exit 6)
```

Then check, over the next day:

- the directive's report reaches the spool and the dashboard within one poll
  interval;
- SIEM-driven investigations of `oc-windows-11` arrive through the queue
  (`transport: "poll"` in `inflight.json`), the first alert-driven reports
  from this node since Oct 22;
- reports now include firewall-log flows and 4624 logon events;
- after a reboot with nobody logged on, the Gateway, node-MCP, poll-client and
  exec tasks are all `Running`.

**Rollback (C):** v0.1 is untouched, so rollback removes only what C added.

```powershell
# admin
Unregister-ScheduledTask -TaskName 'OpenClaw Exec' -Confirm:$false
Unregister-ScheduledTask -TaskName openclaw-poll-client -Confirm:$false
# sysadmin
$ws = "$env:USERPROFILE\.openclaw\workspace"
Copy-Item "$ws\AGENTS.md.v01.bak" "$ws\AGENTS.md" -Force
Copy-Item "$ws\skills\sys-guard-triage\SKILL.md.v01.bak" "$ws\skills\sys-guard-triage\SKILL.md" -Force
```

Keep the S4U tasks (C.3) and the log access (C.4–C.5) even on rollback. They
fix v0.1 problems and store nothing. After unregistering the poll client, the
orchestrator still queues to this node (it is enrolled) and those directives
would expire. To return it to push, remove its binding as well, which needs a
re-enroll later; ask before doing this.

---

## Part D — Retire the v0.1 push path (per node, after it polls)

Once a node is enrolled and a **SIEM-driven** investigation for it has arrived
through the queue (B.6 / C.12), its inbound `:8771` server is unused. *[Retire
the v0.1 push path]*

```bash
# oc-ubuntu-server (operator)
sudo systemctl disable --now openclaw-node-mcp
sudo ufw status numbered | grep 8771
sudo ufw delete allow from <FLEET_SUBNET_CIDR> to any port 8771 proto tcp   # same spec as the rule shown
```

```powershell
# oc-windows-11 (admin)
Disable-ScheduledTask -TaskName 'openclaw-node-mcp'; Stop-ScheduledTask -TaskName 'openclaw-node-mcp'
Disable-NetFirewallRule -DisplayName 'OpenClaw node MCP 8771'
```

Keep `report-client.js`: the poll client submits through its copy in
`openclaw-v02\node-mcp\`. The node's `mcp.servers` entry can stay, because an
enrolled node always takes the queue path.

---

## Already on dfb44a7

Only the queue cutover is new. On each host, verify the new bundle first
(checksums above), then:

**Orchestrator**

```bash
rm -rf ~/v02-bundle && mkdir -p ~/v02-bundle && tar xzf orchestrator.tgz -C ~/v02-bundle
B=~/v02-dfb44a7-backup-$(date +%Y%m%d-%H%M); mkdir -p "$B"
sudo systemctl stop openclaw-registration openclaw-poll
cp -a ~/.openclaw/workspace/state "$B/state"; cp -a ~/openclaw-v02 "$B/openclaw-v02"
cp ~/.openclaw/workspace/AGENTS.md "$B/orchestrator.AGENTS.md"
cp ~/.openclaw/workspace/skills/soc-alert-poll/SKILL.md "$B/soc-alert-poll.SKILL.md"
rm -rf ~/openclaw-v02 && cp -r ~/v02-bundle/openclaw-v02 ~/openclaw-v02 && (cd ~/openclaw-v02 && npm install)
sudo systemctl start openclaw-registration openclaw-poll
journalctl -u openclaw-poll -n 5 --no-pager                  # poll server on :8773 (state in SQLite)
```

Then A.6b. The root-owned minting copy in `/opt/openclaw-mint` is unchanged.

**Ubuntu node:** B.2's verify/unpack/backup, then B.3. Nothing else changed.

**Windows node:** C.2, then C.7, then (admin)
`Stop-ScheduledTask openclaw-poll-client; Start-ScheduledTask openclaw-poll-client`.
