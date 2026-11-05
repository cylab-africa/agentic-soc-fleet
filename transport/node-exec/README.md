# Remediation governance (v0.2, recs #1–#3)

Governed execution for privileged remediation on a node: the agent that
investigates never performs a state-changing action itself. Instead an action
is expressed as a **structured intent**, adjudicated by a deterministic **gate**
outside the model, and run only by a separate **privileged executor** that
verifies a **digest-bound, single-use approval**. This is the
"separation of duties" the governed-execution study argues for; a prompt cannot
enforce approval, so enforcement lives here, not in Markdown policy.

> Status: enforcement core and the privileged executor **service** are landed
> and tested; the service installs **dry-run** (`EXEC_LIVE=0`). Nothing
> dispatches to it yet: delivering orchestrator-minted requests over the poll
> path is the next integration step.

## Pieces

| File | Role |
|---|---|
| `policy.json` | **Single source of truth** for both adjudication and execution: the closed op vocabulary, per-op `verdict` (allow/ask/deny), and typed arg schema. Keep it outside the agent's writable area. |
| `intent.js` | Structured-intent schema validation, canonical serialisation, and the sha256 digest an approval binds to. |
| `gate.js` | Deterministic `adjudicate(intent, policy) → ALLOW/ASK/DENY`. Invalid intent ⇒ DENY (fail closed). |
| `approvals.js` | HMAC approval minting (authoriser side) and `verifyAndConsume` (executor side): verifies the HMAC binds to this exact intent's digest and consumes the digest exactly once in SQLite. |
| `exec-core.js` | The only code path to an OS action: re-adjudicates, verifies + consumes the approval, then runs the mapped `argv` with `execFileSync` (no shell). Holds the per-platform command map. |
| `exec-service.js` | Privileged executor **service** (root on Linux, SYSTEM on Windows). One JSON request per connection on a local endpoint; refuses to start if its code, policy, key or Node binary is writable by a non-root user. |
| `exec-client.js` | Unprivileged client the agent's account uses to hand a request to the service. Holds no key. |
| `mint-approval.js` | Orchestrator side: adds a nonce and mints `{intent, approval}`. Run from a root-owned copy with root-only keys, so minting needs the operator's sudo password. |
| `executor.js` | One-shot CLI over `exec-core.js` for an already-elevated operator and for tests. |

## Flow

1. The orchestrator (holding the shared remediation key) decides a remediation
   is warranted, builds a structured intent (`op`, typed `args`, `task_id`,
   `nonce`), and mints an approval = `HMAC(key, digest(intent))`.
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

The node account (`<NODE_USER>`) is shared by the operator and the agent. The
operator elevates by typing the sudo password (Ubuntu) or the Administrator
password at the UAC prompt (Windows). The agent cannot, and no password is
stored. So the split is not a second account: it is a **service the OS starts
privileged**, which the agent can only send requests to.

| | Ubuntu | Windows |
|---|---|---|
| Executor | `openclaw-exec.service`, root, socket-activated by `openclaw-exec.socket` | Scheduled task `OpenClaw Exec`, SYSTEM, at startup |
| Endpoint | `/run/openclaw-exec.sock`, `root:<NODE_USER group>` 0660 | `127.0.0.1:8774` (loopback only) |
| Code + policy | `/opt/openclaw-exec` (root-owned) | `%ProgramFiles%\openclaw-exec` (admin-writable only) |
| Key | `/etc/openclaw/exec/approval.key` (root 0600) → `LoadCredential` | `%ProgramData%\openclaw\exec\approval.key` (SYSTEM + Administrators) |
| Approvals DB / `exec_log` | `/var/lib/openclaw-exec/remediation.db` | `%ProgramData%\openclaw\exec\remediation.db` |
| Confinement | `CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_KILL`, `NoNewPrivileges`, `ProtectSystem=full`, `ProtectHome=read-only`, `PrivateTmp` | Program Files / ProgramData ACLs |
| Installer | `deploy/install-node-exec.sh` (run with `sudo`) | `deploy/install-node-exec-windows.ps1` (Run as administrator) |

The endpoint is not the security boundary: every request needs an approval
HMAC'd with this node's key, which only the service and the orchestrator hold.
On the orchestrator the keys are root-only (`/etc/openclaw/exec-keys/`) and the
minting tool is a root-owned copy (`/opt/openclaw-mint`). Minting therefore
takes the operator's sudo password, so neither agent can authorise a
remediation, even though both run as accounts that can use sudo with a password.

The rule that makes this hold: **nothing the privileged side executes or
trusts may be writable by the node account.** That covers the code, the
policy, the key, and the Node binary itself. A per-user Node install (nvm,
user profile) would let the agent replace what root runs, so both installers
refuse it. The service re-checks ownership on Linux at every start.
Installers stage from a freshly unpacked, hash-checked bundle in a directory
only root/Administrator can write.

Keys reach a node through the installer's hidden prompt. The operator displays
the key on the orchestrator with `sudo cat`, so it is never written where the
node account can read it.

## Invocation

```bash
# orchestrator (operator, sudo password)
sudo node /opt/openclaw-mint/mint-approval.js \
  --key-file /etc/openclaw/exec-keys/<NODE_HOSTNAME>.key --intent intent.json | tee request.json

# node, as <NODE_USER> (what the agent can do)
node ~/openclaw-v02/node-exec/exec-client.js --request request.json   # [--endpoint /run/openclaw-exec.sock | 8774]
```

Exit codes: `0` ok/dry-run, `2` usage, `3` DENY, `4` ASK, `5` bad approval,
`6` replay, `7` execution error, `8` service unreachable (client only).

## Command mappings

`exec-core.js` maps each op to an `argv` per platform: `block_ip` (iptables
`INPUT -s` / `OUTPUT -d`; `netsh advfirewall firewall add rule`),
`kill_process` (`kill -TERM`; `taskkill /PID`), and `disable_service`
(`systemctl disable --now`; `sc.exe config … start= disabled` + `sc.exe stop`).
`quarantine_*` stays unmapped pending a vetted quarantine directory. An unmapped op stays dry-run even when live, so
the module never ships a live destructive command that is not yet reviewed.
