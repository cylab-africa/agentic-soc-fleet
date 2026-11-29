// Mint a digest-bound, single-use remediation approval (orchestrator side).
//
// Usage:
//   node mint-approval.js --key-file /etc/agentic-fleet/exec-keys/<hostname>.key \
//        --intent intent.json [--out request.json]
//
// intent.json: {"op":"block_ip","args":{"ip":"203.0.113.9","direction":"inbound"},
//               "task_id":"task-..."}   (a random nonce is added if absent)
//
// Writes {"intent":{...},"approval":"<hex>"} — the exact request the node's
// exec-client.js forwards to the executor service. The approval is bound to the
// intent's bytes: change any field and the executor refuses it.

import fs from 'node:fs';
import crypto from 'node:crypto';
import { readKey, mintApproval } from './approvals.js';

function arg(name, def) {
  const i = process.argv.indexOf(`--${name}`);
  return i !== -1 && process.argv[i + 1] ? process.argv[i + 1] : def;
}
const KEY_FILE = arg('key-file'), INTENT = arg('intent'), OUT = arg('out');
if (!KEY_FILE || !INTENT) {
  console.error('usage: mint-approval.js --key-file <file> --intent <file> [--out <file>]');
  process.exit(2);
}
const intent = JSON.parse(fs.readFileSync(INTENT, 'utf8'));
if (!intent.nonce) intent.nonce = crypto.randomBytes(8).toString('hex');
const req = { intent, approval: mintApproval(readKey(KEY_FILE), intent) };
const text = JSON.stringify(req) + '\n';
if (OUT) fs.writeFileSync(OUT, text, { mode: 0o600 }); else process.stdout.write(text);
