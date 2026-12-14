# Linux and macOS node (v0.2, Node.js)

Every fleet component on a Linux or macOS node runs on Node.js (22.5 or later,
root-owned). The installers copy these files, flat, to `/opt/agentic-fleet/`,
as the Windows installer copies [`transport/windows/`](../windows/README.md) to
`%ProgramFiles%\agentic-fleet\`. Each file has the same name as its Windows
counterpart; only the extension differs.

| File | Role | Windows (`transport/windows/`) |
|---|---|---|
| `host-id.js` | The machine ID (Elastic's `host.id`) and current name, sent at enrollment and on each poll, so cases are routed by identity after a rename or a new DHCP lease | `Get-FleetHostId`, `Get-FleetHostName` in `AgenticFleet.psm1` |
| `register-node.js` | Enrollment with the orchestrator's address and the enrollment secret ([protocol](../registration/README.md)) | `register-node.ps1` |
| `poll-client.js` | Poll loop (`agentic-fleet-poll-client.service`, LaunchDaemon `agentic-fleet.poll-client`) | `poll-client.ps1` |
| `investigate-node.js` | Bounded read-only investigation loop, one process per directive | `investigate-node.ps1` |
| `model.js` | Model backends with tool calling | `model.psm1` |
| `check-model.js` | Checks that the model answers with a tool call (the installers run it) | built into the Windows installer |
| `tools-linux.js`, `tools-macos.js`, `tools-common.js` | The read-only collection tools (13 Linux, 10 macOS) | `tools-windows.psm1` |
| `report-client.js` | Submits a finished report to the orchestrator's report sink | `report-client.psm1` |
| `exec-core.js`, `intent.js`, `gate.js`, `approvals.js` | Remediation executor core | `exec-core.psm1` |
| `exec-service.js` | Executor service (`agentic-fleet-exec.socket`/`.service`, LaunchDaemon `agentic-fleet.exec`) | `exec-service.ps1` |
| `exec-client.js` | Client for the executor | `exec-client.ps1` |
| `loop-spec.json`, `policy.json` | Prompts and control tools; remediation policy (shared with Windows) | the same files |
| `fleet-footprint.json` | What the fleet's installers create on the orchestrator and on each node OS: the deployment context the node loops and the AI investigator give their models (also installed as `/etc/agentic-fleet/fleet-footprint.json` on the orchestrator). Keep it in step with the installers | the same file |
| `mint-approval.js` | Runs on the orchestrator, not on nodes: mints approvals (installed in `/opt/agentic-fleet-mint`) | |

## Remediation executor

Governed execution for privileged remediation on a node: the investigation
loop never performs a state-changing action (its tools are read-only). Instead an action
is expressed as a **structured intent**, adjudicated by a deterministic **gate**
outside the model, and run only by a separate **privileged executor** that
verifies a **digest-bound, single-use approval**. This is the
"separation of duties" the governed-execution study argues for; a prompt cannot
enforce approval, so enforcement lives here, not in Markdown policy.

> Status: installed on every node by its installer, **dry-run** (`EXEC_LIVE=0`)
> until an operator re-runs the installer with `--exec-live` (`-ExecLive` on
> Windows). An operator mints a request on the orchestrator and hands it to the
> node's executor (see Invocation); requests are not delivered over the poll
> path. The Windows executor is the PowerShell port in `transport/windows/`.

## Pieces

| File | Role |
|---|---|
| `policy.json` | **Single source of truth** for both adjudication and execution: the closed op vocabulary, per-op `verdict` (allow/ask/deny), and typed arg schema. Root-owned on the node. |
| `intent.js` | Structured-intent schema validation, canonical serialisation, and the sha256 digest an approval binds to. |
| `gate.js` | Deterministic `adjudicate(intent, policy) → ALLOW/ASK/DENY`. Invalid intent ⇒ DENY (fail closed). |
| `approvals.js` | HMAC approval minting (authoriser side) and `verifyAndConsume` (executor side): verifies the HMAC binds to this exact intent's digest and consumes the digest exactly once in SQLite. |
| `exec-core.js` | The only code path to an OS action: re-adjudicates, verifies + consumes the approval, then runs the mapped `argv` with `execFileSync` (no shell). Holds the per-platform command map. |
| `pf-anchor.conf` | macOS only: the pf rules `block_ip` loads into anchor `com.apple/agentic-fleet`. |
| `exec-service.js` | Privileged executor **service** (root on Linux and macOS). One JSON request per connection on a local endpoint; refuses to start if its code, policy, key or Node binary is writable by a non-root user. |
| `exec-client.js` | Client an administrator uses to hand a request to the service. Holds no key. |
| `mint-approval.js` | Orchestrator side: adds a nonce and mints `{intent, approval}`. Run from a root-owned copy with root-only keys, so minting needs the operator's sudo password. |
| `executor.js` | One-shot CLI over `exec-core.js` for an already-elevated operator and for tests. |

## Flow

1. An operator decides a remediation is warranted, writes a structured intent
   (`op`, typed `args`, `task_id`), and mints an approval on the orchestrator
   with that node's key: `HMAC(key, digest(intent))`, with a nonce added.
2. The node executor receives the intent + approval and:
   - **adjudicates** against `policy.json` — DENY and ASK never auto-execute
     (ASK needs a human and is refused in the non-interactive executor);
   - **verifies** the approval is HMAC-bound to this intent's digest — a swapped
     arg changes the digest and fails here;
   - **consumes** the digest once — a replayed approval is rejected;
   - **executes** the mapped argv, or dry-runs when the executor is not live
     (`EXEC_LIVE`/`--live`; `--execute` for the CLI) or the op has no command
     mapping.
3. Every decision is written to the `exec_log` table.

## Privilege separation (deployment)

The node's poll client and investigation loop run as root (Linux, macOS) or
SYSTEM (Windows) but can only read: the model calls typed, read-only tools,
never a shell. The executor is a separate service the OS starts privileged.
No password is stored; the split is between who can **reach** the executor
(administrators on the node) and who can **authorise** an action (whoever can
read the node's key on the orchestrator, which takes the operator's sudo
password).

| | Ubuntu | macOS | Windows |
|---|---|---|---|
| Executor | `agentic-fleet-exec.service`, root, socket-activated by `agentic-fleet-exec.socket` | LaunchDaemon `agentic-fleet.exec`, root, at boot | Scheduled task `Agentic Fleet Exec`, SYSTEM, at startup |
| Endpoint | `/run/agentic-fleet-exec.sock`, `root:sudo` 0660 (administrators) | `/var/run/agentic-fleet/exec.sock`, `root:admin` 0660, in a root-only directory | `127.0.0.1:8774` (loopback only) |
| Code + policy | `/opt/agentic-fleet` (root-owned) | `/opt/agentic-fleet` (root-owned, with `pf-anchor.conf`) | `%ProgramFiles%\agentic-fleet` (admin-writable only) |
| Key | `/etc/agentic-fleet/exec/approval.key` (root 0600) → `LoadCredential` | `/etc/agentic-fleet/exec/approval.key` (root 0600) | `%ProgramData%\agentic-fleet\exec\approval.key` (SYSTEM + Administrators) |
| Approvals DB / `exec_log` | `/var/lib/agentic-fleet-exec/remediation.db` | `/var/db/agentic-fleet-exec/remediation.db` | `%ProgramData%\agentic-fleet\exec\remediation.db` |
| Confinement | `CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_KILL`, `NoNewPrivileges`, `ProtectSystem=full`, `ProtectHome=read-only`, `PrivateTmp` | root-only code, key and Node.js (checked at every start) | Program Files / ProgramData ACLs |
| Installer | `deploy/install-node-linux.sh` (part of the node install; `--exec-live`, `--exec-dry-run`) | `deploy/install-node-macos.sh` (part of the node install; `--exec-live`, `--exec-dry-run`) | `deploy/install-node-windows.ps1` (part of the node install; `-ExecLive`, `-ExecDryRun`); the Windows executor is the PowerShell port in `transport/windows/` |

The endpoint is not the security boundary: every request needs an approval
HMAC'd with this node's key, which only the service and the orchestrator hold.
Each node generates its key at enrollment and registers it with the
orchestrator; there the keys are root-only (`/etc/agentic-fleet/exec-keys/`,
filled by the root-owned `agentic-fleet-exec-keys.path` importer, never by the
network-facing registration service) and the minting tool is a root-owned copy
(`/opt/agentic-fleet-mint`). Minting runs as root: an administrator's `sudo`
command, or the root minting service for an analyst who holds the Elastic role
`agentic-fleet-remediator` and requests it in the SIEM AI Assistant. No model,
on the orchestrator or a node, can authorise a remediation.

The rule that makes this hold: **nothing the privileged side executes or
trusts may be writable by a non-administrator.** That covers the code, the
policy, the key, and the Node binary itself. A per-user Node install (nvm,
Homebrew) would let a user replace what root runs, so the installers refuse
it. The service re-checks ownership on Linux and macOS at every start.
Installers stage from a freshly unpacked, hash-checked bundle in a directory
only root/Administrator can write.

On the node the key is root-only (SYSTEM and Administrators on Windows).
Nothing is copied by hand: the node installer generates it and registers it
during enrollment.

## Invocation

The node installers set up the executor; nothing here is needed to install it.
These are the commands for a manual test of the executor (as in
[06-verification.md](../../docs/06-verification.md#remediation-executor-dry-run))
or for an administrator remediating without the SIEM AI Assistant:

```bash
# orchestrator (operator, sudo password)
sudo node /opt/agentic-fleet-mint/mint-approval.js \
  --key-file /etc/agentic-fleet/exec-keys/<NODE_HOSTNAME>.key --intent intent.json | tee request.json

# Linux node, as a member of the sudo group
node /opt/agentic-fleet/exec-client.js --request request.json   # [--endpoint /run/agentic-fleet-exec.sock]
# macOS node, as an administrator (admin group)
/opt/agentic-fleet/runtime/node-v*/bin/node /opt/agentic-fleet/exec-client.js --request request.json
# Windows node, in PowerShell
& "$env:ProgramFiles\agentic-fleet\exec-client.ps1" -Request .\request.json
```

Exit codes: `0` ok/dry-run, `2` usage, `3` DENY, `4` ASK, `5` bad approval,
`6` replay, `7` execution error, `8` service unreachable (client only).

## Command mappings

`exec-core.js` maps each op to an `argv` per platform (Linux; macOS; Windows):
`block_ip` (iptables `INPUT -s` / `OUTPUT -d`; pf; `netsh advfirewall firewall
add rule`), `kill_process` (`kill -TERM`; `/bin/kill -TERM`; `taskkill /PID`),
and `disable_service` (`systemctl disable --now`; `launchctl disable` +
`launchctl bootout` of `system/<label>`, LaunchDaemons only; `sc.exe config …
start= disabled` + `sc.exe stop`).

On macOS, `block_ip` adds the address to table `agentic_fleet_in` or
`agentic_fleet_out` in anchor `com.apple/agentic-fleet`, loads
`pf-anchor.conf` (two `block drop quick` rules that reference the tables) into
that anchor, and enables pf with `pfctl -E` (which takes a reference instead of
switching pf on and off for everyone). The stock `/etc/pf.conf` evaluates
`com.apple/*` anchors, so `/etc/pf.conf` is not edited. As with the Linux
iptables rules, blocks last until reboot; `sudo pfctl -a com.apple/agentic-fleet
-F all` clears them.
`quarantine_*` stays unmapped pending a vetted quarantine directory. An unmapped op stays dry-run even when live, so
the module never ships a live destructive command that is not yet reviewed.
