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
  return process.env.STATE_DB || '/var/lib/agentic-fleet/state/fleet.db';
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
    CREATE TABLE IF NOT EXISTS expired (
      id TEXT PRIMARY KEY, node_uid TEXT, directive TEXT, dedup_key TEXT,
      enqueued_at TEXT, expires_at TEXT, expired_at TEXT);
    CREATE TABLE IF NOT EXISTS ledger (
      seq INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, event TEXT NOT NULL,
      node_uid TEXT, task_id TEXT, data TEXT, prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
  `);
  migrateQueue(db);
  db._stateDir = path.dirname(dbPath);
  importLegacyJson(db);
  return db;
}

// Add the queue columns introduced after the first SQLite release (expiry and
// duplicate merging). ALTER TABLE ADD COLUMN is idempotent here because we only
// add a column that is missing.
function migrateQueue(db) {
  const cols = new Set(db.prepare('PRAGMA table_info(queue)').all().map(c => c.name));
  if (!cols.has('expires_at')) db.exec('ALTER TABLE queue ADD COLUMN expires_at TEXT');
  if (!cols.has('dedup_key'))  db.exec('ALTER TABLE queue ADD COLUMN dedup_key TEXT');
  if (!cols.has('merged'))     db.exec('ALTER TABLE queue ADD COLUMN merged INTEGER DEFAULT 0');
  db.exec('CREATE INDEX IF NOT EXISTS queue_dedup ON queue(node_uid, dedup_key)');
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
        });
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
}

export function touchBinding(db, uid, { ips, macs, last_seen }) {
  const cur = db.prepare('SELECT macs FROM bindings WHERE node_uid=?').get(uid);
  if (!cur) return;
  const mergedMacs = macs
    ? [...new Set([...JSON.parse(cur.macs || '[]'), ...macs])]
    : JSON.parse(cur.macs || '[]');
  db.prepare('UPDATE bindings SET ips=?, macs=?, last_seen=? WHERE node_uid=?')
    .run(JSON.stringify(ips || []), JSON.stringify(mergedMacs), last_seen, uid);
}

// --- directive queue ------------------------------------------------------
// A directive stays queued until the node acks it, or until it EXPIRES: an
// undelivered directive past its expires_at is moved to the `expired` table
// and ledgered, so an alert for a host that stays offline is surfaced as
// expired instead of running days late or waiting forever. A directive
// already delivered to the node never expires here — the node owns it then,
// with its own report deadline.

export const DEFAULT_TTL_HOURS = Number(process.env.QUEUE_DEFAULT_TTL_HOURS || 24);
const SEP = '\n\n--- ADDITIONAL ALERTS MERGED INTO THIS TASK';

// Enqueue, or merge into a pending duplicate. A duplicate is an UNDELIVERED
// directive for the same node with the same dedup_key (e.g. same node + same
// rule set): the new directive text is appended to it and its expiry extended,
// so a recurring alert produces one investigation, not a backlog. Once the
// node has received a directive, a new alert is queued separately — it may
// carry evidence the running investigation has not seen.
// Returns { id, merged }.
export function enqueueDirective(db, uid, id, directive, opts = {}) {
  const now = new Date();
  const ttl = Number.isFinite(opts.ttlHours) && opts.ttlHours > 0 ? opts.ttlHours : DEFAULT_TTL_HOURS;
  const expires = new Date(now.getTime() + ttl * 3600e3).toISOString();
  const key = opts.dedupKey || null;
  if (key) {
    const dup = db.prepare(`SELECT id, expires_at FROM queue
                            WHERE node_uid=? AND dedup_key=? AND delivered_at IS NULL
                            ORDER BY enqueued_at ASC LIMIT 1`).get(uid, key);
    if (dup) {
      db.prepare(`UPDATE queue SET directive = directive || ?, merged = merged + 1,
                  expires_at = CASE WHEN expires_at IS NULL OR expires_at < ? THEN ? ELSE expires_at END
                  WHERE id=?`)
        .run(`${SEP} (${now.toISOString()}) ---\n${directive}`, expires, expires, dup.id);
      return { id: dup.id, merged: true, expires_at: expires > (dup.expires_at || '') ? expires : dup.expires_at };
    }
  }
  db.prepare('INSERT INTO queue(id,node_uid,directive,enqueued_at,expires_at,dedup_key) VALUES(?,?,?,?,?,?)')
    .run(id, uid, directive, now.toISOString(), expires, key);
  return { id, merged: false, expires_at: expires };
}

// Move undelivered directives past their expiry to `expired`. Returns the rows
// expired by this call. Rows imported from the pre-expiry schema (expires_at
// NULL) get an expiry of enqueued_at + default TTL.
export function expireStale(db, now = new Date()) {
  const iso = now.toISOString();
  db.prepare(`UPDATE queue SET expires_at = strftime('%Y-%m-%dT%H:%M:%fZ', enqueued_at, ?)
              WHERE expires_at IS NULL AND enqueued_at IS NOT NULL`)
    .run(`+${DEFAULT_TTL_HOURS} hours`);
  const rows = db.prepare(`SELECT * FROM queue WHERE delivered_at IS NULL
                           AND expires_at IS NOT NULL AND expires_at < ?`).all(iso);
  if (!rows.length) return [];
  const ins = db.prepare(`INSERT OR REPLACE INTO expired(id,node_uid,directive,dedup_key,enqueued_at,expires_at,expired_at)
                          VALUES(?,?,?,?,?,?,?)`);
  const del = db.prepare('DELETE FROM queue WHERE id=?');
  for (const r of rows) {
    ins.run(r.id, r.node_uid, r.directive, r.dedup_key, r.enqueued_at, r.expires_at, iso);
    del.run(r.id);
    ledgerAppend(db, { event: 'expire', node_uid: r.node_uid, task_id: r.id,
                       data: { enqueued_at: r.enqueued_at, expires_at: r.expires_at } });
  }
  return rows;
}

// What to hand a polling node. Directives already delivered but not yet acked
// are always re-sent (the node de-duplicates by id; resending covers a lost
// response). New directives are released oldest-first, at most `slots` of them
// — the node's free capacity — and marked delivered. slots === undefined means
// an older client that does not report capacity: release everything.
export function pendingForNode(db, uid, slots) {
  const inflight = db.prepare(`SELECT id, directive, enqueued_at, expires_at FROM queue
                               WHERE node_uid=? AND delivered_at IS NOT NULL ORDER BY enqueued_at ASC`).all(uid);
  const lim = slots === undefined ? -1 : Math.max(0, Math.floor(slots));
  const fresh = lim === 0 ? [] : db.prepare(`SELECT id, directive, enqueued_at, expires_at FROM queue
                               WHERE node_uid=? AND delivered_at IS NULL ORDER BY enqueued_at ASC LIMIT ?`).all(uid, lim);
  if (fresh.length) markDelivered(db, uid, fresh.map(r => r.id));
  return { inflight, fresh, waiting: queueDepth(db, uid) - inflight.length - fresh.length };
}

export function queueDepth(db, uid) {
  return db.prepare('SELECT COUNT(*) n FROM queue WHERE node_uid=?').get(uid).n;
}

export function markDelivered(db, uid, ids) {
  const now = new Date().toISOString();
  const st = db.prepare('UPDATE queue SET delivered_at=? WHERE node_uid=? AND id=? AND delivered_at IS NULL');
  for (const id of ids) st.run(now, uid, String(id));
}

export function ackDirectives(db, uid, ids) {
  if (!Array.isArray(ids) || !ids.length) return 0;
  const del = db.prepare('DELETE FROM queue WHERE node_uid=? AND id=?');
  let n = 0;
  for (const id of ids) n += del.run(uid, String(id)).changes;
  return n;
}

// ------------------------------------------------------------------- case tasks
// Tasks linked to a Kibana case: written by the case dispatcher and by operator
// directives sent from a case in the SIEM AI Assistant. The report-sink posts
// the node's finding to the case through the case-tasks.json snapshot.
export function ensureCaseTables(db) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS case_dispatch (
      case_id TEXT NOT NULL, alert_id TEXT NOT NULL, task_id TEXT, dispatched_at TEXT,
      PRIMARY KEY (case_id, alert_id));
    CREATE TABLE IF NOT EXISTS case_tasks (
      task_id TEXT PRIMARY KEY, case_id TEXT, node TEXT, rules TEXT, severity TEXT,
      alerts INTEGER DEFAULT 0, first_dispatched_at TEXT, last_dispatched_at TEXT,
      expiry_reported INTEGER DEFAULT 0);
  `);
}

// Snapshot for the report-sink (task -> case, rules, severity), written
// atomically (temporary file, then rename). caseUrl(id) builds the Kibana link.
export function exportCaseTasks(db, caseUrl) {
  const rows = db.prepare(`SELECT * FROM case_tasks
                           WHERE last_dispatched_at >= ? ORDER BY last_dispatched_at DESC`)
    .all(new Date(Date.now() - 30 * 86400e3).toISOString());
  const out = {};
  for (const r of rows) out[r.task_id] = { case_id: r.case_id, case_url: caseUrl(r.case_id),
    node: r.node, rules: JSON.parse(r.rules || '[]'), severity: r.severity };
  const p = path.join(db._stateDir, 'case-tasks.json');
  const tmp = `${p}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(out, null, 2));
  fs.renameSync(tmp, p);
}
