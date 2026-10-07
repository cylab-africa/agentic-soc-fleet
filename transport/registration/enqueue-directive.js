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

function arg(name, def) {
  const i = process.argv.indexOf(`--${name}`);
  return i !== -1 && process.argv[i + 1] ? process.argv[i + 1] : def;
}

const UID      = arg('uid', null);
const HOSTNAME = arg('hostname', null);
const FILE     = arg('file', null);
const DIRECT   = arg('directive', FILE ? fs.readFileSync(FILE, 'utf8') : null);
const QUEUE    = arg('queue', process.env.POLL_QUEUE
  || (process.env.HOME ? `${process.env.HOME}/.openclaw/workspace/state/queue.json` : '/var/lib/openclaw/queue.json'));
const BINDINGS = arg('bindings', process.env.POLL_BINDINGS
  || (process.env.HOME ? `${process.env.HOME}/.openclaw/workspace/state/bindings.json` : '/var/lib/openclaw/bindings.json'));

if ((!UID && !HOSTNAME) || !DIRECT) {
  console.error('usage: enqueue-directive.js (--uid <id> | --hostname <name>) (--directive "text" | --file path)');
  process.exit(2);
}

function loadJson(p) { try { return JSON.parse(fs.readFileSync(p, 'utf8')); } catch { return {}; } }
function saveJson(p, obj) {
  fs.mkdirSync(path.dirname(p), { recursive: true });
  const tmp = `${p}.tmp`; fs.writeFileSync(tmp, JSON.stringify(obj, null, 2)); fs.renameSync(tmp, p);
}

let uid = UID;
if (!uid) {
  const bindings = loadJson(BINDINGS);
  uid = Object.keys(bindings).find(k => bindings[k].hostname === HOSTNAME);
  if (!uid) { console.error(`no registered node with hostname ${HOSTNAME}`); process.exit(1); }
}

const queue = loadJson(QUEUE);
if (!Array.isArray(queue[uid])) queue[uid] = [];
const id = randomUUID();
queue[uid].push({ id, directive: DIRECT, enqueued_at: new Date().toISOString() });
saveJson(QUEUE, queue);
console.log(`enqueued ${id} for ${uid} (${queue[uid].length} pending)`);
