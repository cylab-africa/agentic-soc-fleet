// One-shot remediation executor CLI (design recs #1–#3).
//
// Same enforcement as the executor service (exec-core.js), for manual and test
// use by an operator who is already elevated. In a deployment the agent never
// runs this: it talks to the root/SYSTEM executor service through
// exec-client.js, because the agent's account cannot elevate on its own.
//
// Exit codes: 0 ok/dry-run; 2 usage; 3 DENY; 4 ASK (needs human); 5 bad
// approval; 6 replay; 7 execution error.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadPolicy } from './gate.js';
import { openApprovals, readKey } from './approvals.js';
import { handle, CODES } from './exec-core.js';

function arg(name, def) {
  const i = process.argv.indexOf(`--${name}`);
  return i !== -1 && process.argv[i + 1] ? process.argv[i + 1] : def;
}
const has = (name) => process.argv.includes(`--${name}`);

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const POLICY_PATH = arg('policy', process.env.REMEDIATION_POLICY || path.join(__dirname, 'policy.json'));
const DB_PATH     = arg('db', process.env.REMEDIATION_DB
  || (process.env.ProgramData ? `${process.env.ProgramData}\\agentic-fleet\\exec\\remediation.db`
                              : '/var/lib/agentic-fleet-exec/remediation.db'));
const KEY_FILE    = arg('key-file', process.env.REMEDIATION_KEY_FILE);
const INTENT_FILE = arg('intent', null);
const APPROVAL    = arg('approval', null);

function die(code, msg) { console.error(msg); process.exit(code); }

if (!INTENT_FILE || !APPROVAL || !KEY_FILE)
  die(CODES.USAGE, 'usage: executor.js --intent <file> --approval <hex> --key-file <file> [--execute] [--policy p] [--db p]');

let intent;
try { intent = JSON.parse(fs.readFileSync(INTENT_FILE, 'utf8')); }
catch (e) { die(CODES.USAGE, `intent unreadable: ${e.message}`); }

const r = await handle({ intent, approval: APPROVAL }, {
  policy: loadPolicy(POLICY_PATH), key: readKey(KEY_FILE),
  db: openApprovals(DB_PATH), live: has('execute'), caller: 'cli',
  stateDir: arg('state-dir', process.env.EXEC_STATE_DIR || path.dirname(DB_PATH)),
});
(r.code === 0 ? console.log : console.error)(r.message);
process.exit(r.code);
