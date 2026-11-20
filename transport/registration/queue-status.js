// v0.2 queue status — orchestrator side, read-only.
//
// Shows each enrolled node's queue (waiting / delivered-unacked, age, expiry,
// merged count) and recent expiries. Runs the same expiry pass as the poll
// server first, so the view is current even if that server is stopped.
//
// Usage: node queue-status.js [--expired N] [--json]

import { openState, getBindings, expireStale } from '../common/state.js';

const i = process.argv.indexOf('--expired');
const N = i !== -1 ? Number(process.argv[i + 1]) || 20 : 20;
const db = openState();
expireStale(db);

const b = getBindings(db);
const name = (uid) => (b[uid] && b[uid].hostname) || uid;
const q = db.prepare(`SELECT id, node_uid, enqueued_at, delivered_at, expires_at, merged FROM queue
                      ORDER BY node_uid, enqueued_at`).all();
const ex = db.prepare(`SELECT id, node_uid, enqueued_at, expires_at, expired_at FROM expired
                       ORDER BY expired_at DESC LIMIT ?`).all(N);

if (process.argv.includes('--json')) {
  console.log(JSON.stringify({ queue: q.map(r => ({ ...r, hostname: name(r.node_uid) })),
                               expired: ex.map(r => ({ ...r, hostname: name(r.node_uid) })) }, null, 2));
  process.exit(0);
}
const age = (t) => t ? `${((Date.now() - Date.parse(t)) / 3600e3).toFixed(1)}h` : '-';
console.log('QUEUE');
if (!q.length) console.log('  (empty)');
for (const r of q)
  console.log(`  ${name(r.node_uid).padEnd(20)} ${r.id.padEnd(44)} ${r.delivered_at ? 'in-flight' : 'waiting  '} ` +
              `age ${age(r.enqueued_at).padStart(6)}  expires ${r.delivered_at ? '(node owns it)' : r.expires_at}` +
              `${r.merged ? `  merged+${r.merged}` : ''}`);
for (const [uid, v] of Object.entries(b))
  console.log(`  last poll: ${v.hostname.padEnd(20)} ${v.last_seen || 'never'} (${age(v.last_seen)} ago)`);
console.log(`EXPIRED (last ${N})`);
if (!ex.length) console.log('  (none)');
for (const r of ex)
  console.log(`  ${name(r.node_uid).padEnd(20)} ${r.id.padEnd(44)} queued ${r.enqueued_at}  expired ${r.expired_at}`);
