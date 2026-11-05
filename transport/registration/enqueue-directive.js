// v0.2 directive enqueue helper — orchestrator side.
//
// Queues an investigate directive for a node_uid (or hostname), to be delivered
// on that node's next poll. This is the v0.2 stand-in for the v0.1 push
// dispatch: soc-alert-poll will enqueue here instead of calling a node's
// inbound investigate tool. Also useful for testing the polling path.
//
// Usage:
//   node enqueue-directive.js (--uid node-xxxx | --hostname NAME) \
//        (--directive "text" | --file path) [--queue path] [--bindings path]

import fs from 'node:fs';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import { openState, findBindingByHostname, enqueueDirective, pendingForNode, ledgerAppend }
  from '../common/state.js';

function arg(name, def) {
  const i = process.argv.indexOf(`--${name}`);
  return i !== -1 && process.argv[i + 1] ? process.argv[i + 1] : def;
}

const UID      = arg('uid', null);
const HOSTNAME = arg('hostname', null);
const FILE     = arg('file', null);
const DIRECT   = arg('directive', FILE ? fs.readFileSync(FILE, 'utf8') : null);

if ((!UID && !HOSTNAME) || !DIRECT) {
  console.error('usage: enqueue-directive.js (--uid <id> | --hostname <name>) (--directive "text" | --file path)');
  process.exit(2);
}

const db = openState();   // STATE_DB or ~/.openclaw/workspace/state/fleet.db
let uid = UID;
if (!uid) {
  uid = findBindingByHostname(db, HOSTNAME);
  if (!uid) { console.error(`no registered node with hostname ${HOSTNAME}`); process.exit(1); }
}

const id = randomUUID();
enqueueDirective(db, uid, id, DIRECT);
ledgerAppend(db, { event: 'enqueue', node_uid: uid, task_id: id });
console.log(`enqueued ${id} for ${uid} (${pendingForNode(db, uid).length} pending)`);
