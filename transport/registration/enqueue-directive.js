// v0.2 directive enqueue helper — orchestrator side.
//
// Queues an investigate directive for an enrolled node, delivered on that
// node's next poll. The case dispatcher (transport/case-dispatch) queues through
// the same state functions; operators can use this for manual tasks.
//
// Usage:
//   node enqueue-directive.js (--uid node-xxxx | --hostname NAME)
//        (--directive "text" | --file path)
//        [--id TASK_ID] [--ttl-hours N] [--dedup-key KEY] [--json]
//
//   --id         task id (default: random UUID); reports come back under it
//   --ttl-hours  undelivered directive expires after N hours (default
//                QUEUE_DEFAULT_TTL_HOURS or 24)
//   --dedup-key  merge into a pending, not-yet-delivered directive for the same
//                node with the same key instead of queueing another one. The
//                key is stored hashed (sha256), so callers may pass any string;
//                the case dispatcher uses sha256 of the case id
//   --json       print {"id","node_uid","merged","expires_at","depth"} only
//
// Exit codes: 0 queued or merged; 1 no enrolled node with that hostname; 2 usage.

import fs from 'node:fs';
import { randomUUID, createHash } from 'node:crypto';
import { openState, findBindingByHostname, enqueueDirective, queueDepth, ledgerAppend }
  from '../common/state.js';

function arg(name, def) {
  const i = process.argv.indexOf(`--${name}`);
  return i !== -1 && process.argv[i + 1] ? process.argv[i + 1] : def;
}

const UID      = arg('uid', null);
const HOSTNAME = arg('hostname', null);
const FILE     = arg('file', null);
const DIRECT   = arg('directive', FILE ? fs.readFileSync(FILE, 'utf8') : null);
const TASK_ID  = arg('id', null);
const TTL      = arg('ttl-hours', null);
const DEDUP_RAW = arg('dedup-key', null);
const DEDUP    = DEDUP_RAW ? 'sha256:' + createHash('sha256').update(DEDUP_RAW).digest('hex').slice(0, 32) : null;
const JSON_OUT = process.argv.includes('--json');

if ((!UID && !HOSTNAME) || !DIRECT) {
  console.error('usage: enqueue-directive.js (--uid <id> | --hostname <name>) (--directive "text" | --file path) ' +
                '[--id TASK_ID] [--ttl-hours N] [--dedup-key KEY] [--json]');
  process.exit(2);
}
if (TTL !== null && !(Number(TTL) > 0)) { console.error('--ttl-hours must be a positive number'); process.exit(2); }
if (TASK_ID !== null && !/^[A-Za-z0-9._:-]{1,128}$/.test(TASK_ID)) { console.error('--id: use [A-Za-z0-9._:-], max 128'); process.exit(2); }

const db = openState();   // STATE_DB or /var/lib/agentic-fleet/state/fleet.db
let uid = UID;
if (!uid) {
  uid = findBindingByHostname(db, HOSTNAME);
  if (!uid) { console.error(`no enrolled node with hostname ${HOSTNAME}`); process.exit(1); }
}

const r = enqueueDirective(db, uid, TASK_ID || randomUUID(), DIRECT,
  { ttlHours: TTL === null ? undefined : Number(TTL), dedupKey: DEDUP });
ledgerAppend(db, { event: r.merged ? 'merge' : 'enqueue', node_uid: uid, task_id: r.id,
                   data: { expires_at: r.expires_at, dedup_key: DEDUP || undefined,
                           requested_id: r.merged ? TASK_ID || undefined : undefined } });
const depth = queueDepth(db, uid);
if (JSON_OUT) console.log(JSON.stringify({ id: r.id, node_uid: uid, merged: r.merged, expires_at: r.expires_at, depth }));
else console.log(`${r.merged ? 'merged into' : 'enqueued'} ${r.id} for ${uid}; expires ${r.expires_at}; ${depth} queued for this node`);
