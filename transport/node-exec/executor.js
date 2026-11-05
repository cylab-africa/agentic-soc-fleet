// Privileged remediation executor (v0.2, recs #1–#3).
//
// The ONLY component that performs a remediation OS action. It runs as a
// separate, privileged identity from the (unprivileged, read-only) investigator
// agent, and accepts only a structured intent — never shell text. For each
// intent it: (1) re-adjudicates against the same policy file the gate uses;
// (2) verifies the approval is HMAC-bound to this exact intent's digest;
// (3) consumes the approval exactly once (replay is rejected); and only then
// (4) executes the mapped argv with execFileSync — no shell, args already typed
// and validated. DENY and ASK never auto-execute; ASK is refused in this
// non-interactive path (the conservative reading).
//
// Execution is DRY-RUN unless --execute is passed AND a command mapping exists
// for the op, so deploying this module never ships live destructive commands
// that are not yet part of a wired flow.
//
// Exit codes: 0 ok/dry-run; 2 usage; 3 DENY; 4 ASK (needs human); 5 bad
// approval; 6 replay; 7 execution error.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFileSync } from 'node:child_process';
import { loadPolicy, adjudicate } from './gate.js';
import { openApprovals, verifyAndConsume, logExec } from './approvals.js';

function arg(name, def) {
  const i = process.argv.indexOf(`--${name}`);
  return i !== -1 && process.argv[i + 1] ? process.argv[i + 1] : def;
}
const has = (name) => process.argv.includes(`--${name}`);

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const POLICY_PATH = arg('policy', process.env.REMEDIATION_POLICY
  || path.join(__dirname, 'policy.json'));
const DB_PATH     = arg('db', process.env.REMEDIATION_DB
  || (process.env.ProgramData ? `${process.env.ProgramData}\\openclaw\\remediation.db`
                              : '/var/lib/openclaw/remediation.db'));
const KEY_FILE    = arg('key-file', process.env.REMEDIATION_KEY_FILE);
const INTENT_FILE = arg('intent', null);
const APPROVAL    = arg('approval', null);
const EXECUTE     = has('execute');

function die(code, msg) { console.error(msg); process.exit(code); }

if (!INTENT_FILE || !APPROVAL || !KEY_FILE)
  die(2, 'usage: executor.js --intent <file> --approval <hex> --key-file <file> [--execute] [--policy p] [--db p]');

const key = fs.readFileSync(KEY_FILE);                       // Buffer
const policy = loadPolicy(POLICY_PATH);
let intent;
try { intent = JSON.parse(fs.readFileSync(INTENT_FILE, 'utf8')); }
catch (e) { die(2, `intent unreadable: ${e.message}`); }

const db = openApprovals(DB_PATH);

// 1. Deterministic adjudication (outside the model).
const verdict = adjudicate(intent, policy);
if (verdict.verdict === 'DENY') {
  logExec(db, { task_id: intent.task_id, op: intent.op, verdict: 'DENY', outcome: 'refused', detail: verdict.reason });
  die(3, `DENY: ${verdict.reason}`);
}
if (verdict.verdict === 'ASK') {
  logExec(db, { task_id: intent.task_id, op: intent.op, verdict: 'ASK', outcome: 'refused', detail: 'non-interactive' });
  die(4, `ASK: ${intent.op} requires human approval; not auto-executed in the non-interactive executor.`);
}

// 2 + 3. Verify approval binds to THIS intent, and consume it exactly once.
const res = verifyAndConsume(db, key, intent, APPROVAL);
if (res === 'bad-approval') {
  logExec(db, { task_id: intent.task_id, op: intent.op, verdict: 'ALLOW', outcome: 'refused', detail: 'approval not bound to this intent' });
  die(5, 'bad approval: not HMAC-bound to this exact intent (swapped bytes or wrong key).');
}
if (res === 'replay') {
  logExec(db, { task_id: intent.task_id, op: intent.op, verdict: 'ALLOW', outcome: 'refused', detail: 'approval already consumed' });
  die(6, 'replay: this approval was already consumed (single-use).');
}

// 4. Execute (or dry-run). The command map is intentionally minimal and
//    platform-specific; an op with no mapping stays dry-run even with --execute.
function commandFor(op, a) {
  if (process.platform !== 'win32') {
    switch (op) {
      case 'block_ip': {
        const chains = a.direction === 'outbound' ? ['OUTPUT'] : a.direction === 'both' ? ['INPUT', 'OUTPUT'] : ['INPUT'];
        return chains.map(c => ['iptables', '-I', c, '-s', a.ip, '-j', 'DROP']);
      }
      case 'kill_process':   return [['kill', '-TERM', String(a.pid)]];
      case 'disable_service':return [['systemctl', 'disable', '--now', a.name]];
      // quarantine_file_unix intentionally unmapped here pending a vetted quarantine dir.
    }
  }
  return null;   // no mapping -> dry-run
}

const cmds = commandFor(intent.op, intent.args || {});
if (!EXECUTE || !cmds) {
  logExec(db, { task_id: intent.task_id, op: intent.op, verdict: 'ALLOW',
    outcome: cmds ? 'dry-run' : 'dry-run(no-map)', detail: JSON.stringify(cmds || intent.args) });
  console.log(`DRY-RUN ${intent.op} (${EXECUTE ? 'no command map' : 'add --execute to run'}): ${JSON.stringify(cmds || intent.args)}`);
  process.exit(0);
}
try {
  for (const [bin, ...a] of cmds) execFileSync(bin, a, { stdio: ['ignore', 'pipe', 'pipe'] });
  logExec(db, { task_id: intent.task_id, op: intent.op, verdict: 'ALLOW', outcome: 'executed', detail: JSON.stringify(cmds) });
  console.log(`executed ${intent.op}`);
} catch (e) {
  logExec(db, { task_id: intent.task_id, op: intent.op, verdict: 'ALLOW', outcome: 'exec-error', detail: e.message });
  die(7, `execution error: ${e.message}`);
}
