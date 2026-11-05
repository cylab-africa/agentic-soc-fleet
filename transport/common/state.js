// Shared SQLite state for the orchestrator (v0.2).
//
// Replaces the JSON read-modify-write files (bindings.json, queue.json) whose
// concurrent writers silently lost records — the registration and poll servers
// both write bindings, and the poll server and enqueue helper both write the
// queue. SQLite in WAL mode with a busy timeout serialises writers safely.
//
// It also provides an append-only, hash-chained ledger: every dispatch,
// delivery, ack, and submission is recorded with a hash over the previous
// entry, so tampering or a dropped row is detectable (see ledgerVerify). This
// is the durable audit trail; task-keyed tables only hold current state.
//
// Uses the built-in node:sqlite (Node >= 22.5), so no native build is needed on
// the hosts. Import fails loudly on older Node.

import { DatabaseSync } from 'node:sqlite';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export function defaultDbPath() {
  return process.env.STATE_DB
    || (process.env.HOME ? `${process.env.HOME}/.openclaw/workspace/state/fleet.db`
                         : '/var/lib/openclaw/fleet.db');
}

export function openState(dbPath = defaultDbPath()) {
  fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  const db = new DatabaseSync(dbPath);
  // busy_timeout must be set first so that switching to WAL (and every later
  // write) waits for a concurrent connection instead of failing with SQLITE_BUSY.
  db.exec('PRAGMA busy_timeout=5000');
  db.exec('PRAGMA journal_mode=WAL');
  db.exec('PRAGMA synchronous=NORMAL');
  db.exec('PRAGMA foreign_keys=ON');
  db.exec(`
    CREATE TABLE IF NOT EXISTS bindings (
      node_uid TEXT PRIMARY KEY, hostname TEXT, macs TEXT, ips TEXT,
      cert_fingerprint TEXT, registered_at TEXT, last_seen TEXT);
    CREATE TABLE IF NOT EXISTS queue (
      id TEXT PRIMARY KEY, node_uid TEXT, directive TEXT,
      enqueued_at TEXT, delivered_at TEXT);
    CREATE INDEX IF NOT EXISTS queue_node ON queue(node_uid);
    CREATE TABLE IF NOT EXISTS ledger (
      seq INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, event TEXT NOT NULL,
      node_uid TEXT, task_id TEXT, data TEXT, prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
  `);
  db._stateDir = path.dirname(dbPath);
  importLegacyJson(db);
  return db;
}

// One-time migration from the pre-SQLite JSON files (bindings.json,
// queue.json) in the same state dir. Runs only while the tables are empty, so
// it is idempotent; the JSON files are left in place.
function importLegacyJson(db) {
  const dir = db._stateDir;
  const read = (f) => { try { return JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8')); } catch { return null; } };
  if (db.prepare('SELECT COUNT(*) n FROM bindings').get().n === 0) {
    const b = read('bindings.json');
    if (b && typeof b === 'object') {
      let n = 0;
      for (const [uid, v] of Object.entries(b)) {
        if (!v || !v.hostname) continue;
        upsertBinding(db, uid, {
          hostname: v.hostname,
          macs: (v.macs || []).map(m => String(m).toUpperCase().replace(/:/g, '-')),
          ips: v.ips || [],
          cert_fingerprint: String(v.cert_fingerprint || '').replace(/:/g, '').toLowerCase(),
          registered_at: v.registered_at || null, last_seen: v.last_seen || null,
        }, { noExport: true });
        n++;
      }
      if (n) { ledgerAppend(db, { event: 'import-bindings', data: { count: n } }); console.log(`imported ${n} binding(s) from bindings.json`); }
    }
  }
  if (db.prepare('SELECT COUNT(*) n FROM queue').get().n === 0) {
    const q = read('queue.json');
    if (q && typeof q === 'object') {
      const ins = db.prepare('INSERT OR IGNORE INTO queue(id,node_uid,directive,enqueued_at,delivered_at) VALUES(?,?,?,?,?)');
      let n = 0;
      for (const [uid, items] of Object.entries(q))
        for (const d of Array.isArray(items) ? items : [])
          if (d && d.id) n += ins.run(String(d.id), uid, d.directive || '', d.enqueued_at || null, d.delivered_at || null).changes;
      if (n) { ledgerAppend(db, { event: 'import-queue', data: { count: n } }); console.log(`imported ${n} queued directive(s) from queue.json`); }
    }
  }
  exportBindingsJson(db);
}

// Read-only snapshot for consumers that are shell skills (soc-alert-poll reads
// bindings.json with jq). Regenerated in full from the DB after every change
// and written atomically, so concurrent writers cannot lose an update in it —
// the DB is the source of truth and the file is always a complete copy.
export function exportBindingsJson(db) {
  if (!db._stateDir) return;
  const p = path.join(db._stateDir, 'bindings.json');
  const tmp = `${p}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(getBindings(db), null, 2));
  fs.renameSync(tmp, p);
}

// --- append-only hash-chained ledger ------------------------------------
// The hash covers the stored column values (not a re-serialised object), so
// verification never depends on JSON key ordering.
function ledgerHash(prev, ts, event, node_uid, task_id, dataStr) {
  return crypto.createHash('sha256')
    .update([prev, ts, event, node_uid || '', task_id || '', dataStr || ''].join('\u0000'))
    .digest('hex');
}

export function ledgerAppend(db, { event, node_uid = null, task_id = null, data = null }) {
  const ts = new Date().toISOString();
  const dataStr = data == null ? null : JSON.stringify(data);
  const prevRow = db.prepare('SELECT hash FROM ledger ORDER BY seq DESC LIMIT 1').get();
  const prev = prevRow ? prevRow.hash : 'GENESIS';
  const hash = ledgerHash(prev, ts, event, node_uid, task_id, dataStr);
  db.prepare(`INSERT INTO ledger(ts,event,node_uid,task_id,data,prev_hash,hash)
              VALUES(?,?,?,?,?,?,?)`).run(ts, event, node_uid, task_id, dataStr, prev, hash);
  return hash;
}

// Walk the chain; returns { ok, count, broken_seq? }. A mismatch means a row
// was altered or removed out of band.
export function ledgerVerify(db) {
  const rows = db.prepare('SELECT * FROM ledger ORDER BY seq ASC').all();
  let prev = 'GENESIS';
  for (const r of rows) {
    const h = ledgerHash(prev, r.ts, r.event, r.node_uid, r.task_id, r.data);
    if (r.prev_hash !== prev || r.hash !== h) return { ok: false, count: rows.length, broken_seq: r.seq };
    prev = r.hash;
  }
  return { ok: true, count: rows.length };
}

// --- bindings -------------------------------------------------------------
export function getBindings(db) {
  const out = {};
  for (const r of db.prepare('SELECT * FROM bindings').all()) {
    out[r.node_uid] = {
      hostname: r.hostname,
      macs: JSON.parse(r.macs || '[]'),
      ips: JSON.parse(r.ips || '[]'),
      cert_fingerprint: r.cert_fingerprint,
      registered_at: r.registered_at,
      last_seen: r.last_seen,
    };
  }
  return out;
}

export function findBindingByHostname(db, hostname) {
  const r = db.prepare('SELECT node_uid FROM bindings WHERE hostname=?').get(hostname);
  return r ? r.node_uid : null;
}

export function findBindingByFingerprint(db, fpNorm) {
  // cert_fingerprint is stored normalised (lower-case, no colons) by callers.
  const r = db.prepare('SELECT node_uid FROM bindings WHERE cert_fingerprint=?').get(fpNorm);
  return r ? r.node_uid : null;
}

export function upsertBinding(db, uid, b, opts = {}) {
  db.prepare(`
    INSERT INTO bindings(node_uid,hostname,macs,ips,cert_fingerprint,registered_at,last_seen)
    VALUES(@uid,@hostname,@macs,@ips,@fp,@registered_at,@last_seen)
    ON CONFLICT(node_uid) DO UPDATE SET
      hostname=@hostname, macs=@macs, ips=@ips, cert_fingerprint=@fp, last_seen=@last_seen
  `).run({
    uid, hostname: b.hostname,
    macs: JSON.stringify(b.macs || []), ips: JSON.stringify(b.ips || []),
    fp: b.cert_fingerprint, registered_at: b.registered_at, last_seen: b.last_seen,
  });
  if (!opts.noExport) exportBindingsJson(db);
}

export function touchBinding(db, uid, { ips, macs, last_seen }) {
  const cur = db.prepare('SELECT macs FROM bindings WHERE node_uid=?').get(uid);
  if (!cur) return;
  const mergedMacs = macs
    ? [...new Set([...JSON.parse(cur.macs || '[]'), ...macs])]
    : JSON.parse(cur.macs || '[]');
  db.prepare('UPDATE bindings SET ips=?, macs=?, last_seen=? WHERE node_uid=?')
    .run(JSON.stringify(ips || []), JSON.stringify(mergedMacs), last_seen, uid);
  exportBindingsJson(db);
}

// --- directive queue ------------------------------------------------------
export function enqueueDirective(db, uid, id, directive) {
  db.prepare('INSERT INTO queue(id,node_uid,directive,enqueued_at) VALUES(?,?,?,?)')
    .run(id, uid, directive, new Date().toISOString());
}

export function pendingForNode(db, uid) {
  return db.prepare('SELECT id, directive FROM queue WHERE node_uid=? ORDER BY enqueued_at ASC')
    .all(uid);
}

export function markDelivered(db, uid) {
  db.prepare('UPDATE queue SET delivered_at=? WHERE node_uid=? AND delivered_at IS NULL')
    .run(new Date().toISOString(), uid);
}

export function ackDirectives(db, uid, ids) {
  if (!Array.isArray(ids) || !ids.length) return 0;
  const del = db.prepare('DELETE FROM queue WHERE node_uid=? AND id=?');
  let n = 0;
  for (const id of ids) n += del.run(uid, String(id)).changes;
  return n;
}
