# Remediation governance (v0.2, recs #1–#3)

Governed execution for privileged remediation on a node: the agent that
investigates never performs a state-changing action itself. Instead an action
is expressed as a **structured intent**, adjudicated by a deterministic **gate**
outside the model, and run only by a separate **privileged executor** that
verifies a **digest-bound, single-use approval**. This is the
"separation of duties" the governed-execution study argues for; a prompt cannot
enforce approval, so enforcement lives here, not in Markdown policy.

> Status: enforcement core, landed and tested. It is **not yet wired** into the
> poll path — the poll server delivers investigate directives only, and
> remediation dispatch (orchestrator mints the intent + approval, node runs the
> executor) is the next integration step. Deploying the module changes nothing
> until that wiring exists; execution is also dry-run unless `--execute` is
> passed and a command mapping exists for the op.

## Pieces

| File | Role |
|---|---|
| `policy.json` | **Single source of truth** for both adjudication and execution: the closed op vocabulary, per-op `verdict` (allow/ask/deny), and typed arg schema. Keep it outside the agent's writable area. |
| `intent.js` | Structured-intent schema validation, canonical serialisation, and the sha256 digest an approval binds to. |
| `gate.js` | Deterministic `adjudicate(intent, policy) → ALLOW/ASK/DENY`. Invalid intent ⇒ DENY (fail closed). |
| `approvals.js` | HMAC approval minting (authoriser side) and `verifyAndConsume` (executor side): verifies the HMAC binds to this exact intent's digest and consumes the digest exactly once in SQLite. |
| `executor.js` | The only component that runs an OS action. Re-adjudicates, verifies + consumes the approval, then executes the mapped `argv` with `execFileSync` (no shell). |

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
   - **executes** the mapped argv, or dry-runs when `--execute` is absent or the
     op has no command mapping.
3. Every decision is written to the `exec_log` table.

## Privilege separation (deployment)

Run the executor under a **separate, privileged identity** from the
investigator agent, which should run **unprivileged and read-only**:

- Investigator: an account with only the read grants triage needs (log read,
  the `pfirewall.log` read grant on Windows), no write/admin rights.
- Executor: a minimal privileged account (or a sudoers entry scoped to the
  mapped commands) that can run only the specific actions `policy.json` allows.

Both read the **same `policy.json`**, so the gate's allow-list and what the
executor can run cannot drift apart (the boundary-mismatch failure the study
calls out). Keep `policy.json`, the remediation key, and the approvals DB owned
by the executor identity and not writable by the investigator.

## Invocation

```bash
node executor.js --intent intent.json --approval <hex> \
  --key-file /etc/openclaw/remediation.key [--execute] \
  [--policy policy.json] [--db /var/lib/openclaw/remediation.db]
```

Exit codes: `0` ok/dry-run, `2` usage, `3` DENY, `4` ASK, `5` bad approval,
`6` replay, `7` execution error.

## Command mappings

`executor.js` maps each op to an `argv` per platform (Linux mappings for
`block_ip`, `kill_process`, `disable_service` are included; `quarantine_*` and
all Windows mappings are deliberately unmapped pending a vetted quarantine
directory and review). An unmapped op stays dry-run even with `--execute`, so
the module never ships a live destructive command that is not yet reviewed.
