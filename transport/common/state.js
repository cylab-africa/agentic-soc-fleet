// Shared SQLite state for the orchestrator.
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
  migrateBindings(db);
  ensureRemediationTable(db);
  ensureRelayUsageTable(db);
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

// Host identity columns (rename- and DHCP-safe routing):
//   host_id           the machine ID the node reported at enrollment, which
//                     Elastic reports as host.id; pinned, so a node cannot take
//                     another's identity on a poll (only re-enrollment changes it)
//   host_id_reported  the last machine ID a poll reported, when it differs
//   current_hostname  the name the node reported on its latest poll
//   names             every name the node has had (JSON list), enrolled first
//   installs          the node's last installer runs, as it reports them (JSON list)
//   node_version      the version of the code the node runs, from its latest poll
//                     (JSON: {version, built})
function migrateBindings(db) {
  const cols = new Set(db.prepare('PRAGMA table_info(bindings)').all().map(c => c.name));
  if (!cols.has('host_id'))          db.exec('ALTER TABLE bindings ADD COLUMN host_id TEXT');
  if (!cols.has('host_id_reported')) db.exec('ALTER TABLE bindings ADD COLUMN host_id_reported TEXT');
  if (!cols.has('current_hostname')) db.exec('ALTER TABLE bindings ADD COLUMN current_hostname TEXT');
  if (!cols.has('names'))            db.exec('ALTER TABLE bindings ADD COLUMN names TEXT');
  if (!cols.has('installs'))         db.exec('ALTER TABLE bindings ADD COLUMN installs TEXT');
  if (!cols.has('node_version'))     db.exec('ALTER TABLE bindings ADD COLUMN node_version TEXT');
  // The node's remediation executor as its poll client last reported it (JSON:
  // live, contained, contained_since, confirmed, auto_released_at, ...)
  if (!cols.has('exec_status'))      db.exec('ALTER TABLE bindings ADD COLUMN exec_status TEXT');
  db.exec('CREATE INDEX IF NOT EXISTS bindings_host_id ON bindings(host_id)');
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
      host_id: r.host_id || null,
      host_id_reported: r.host_id_reported || null,
      current_hostname: r.current_hostname || r.hostname,
      names: namesOf(r),
    };
  }
  return out;
}

// --- host identity --------------------------------------------------------
// Machine IDs are compared without case, dashes or braces: Linux machine-id is
// 32 hex digits, Windows MachineGuid and the macOS hardware UUID have dashes.
export function normHostId(v) {
  const s = String(v ?? '').toLowerCase().replace(/[{}\s-]/g, '');
  return /^[0-9a-f]{16,64}$/.test(s) ? s : null;
}
const normName = (n) => String(n ?? '').trim().toLowerCase().replace(/\.$/, '');
const shortName = (n) => normName(n).split('.')[0];

function namesOf(r) {
  let list = [];
  try { list = JSON.parse(r.names || '[]'); } catch { list = []; }
  return [...new Set([r.hostname, r.current_hostname, ...(Array.isArray(list) ? list : [])]
    .filter(x => typeof x === 'string' && x))];
}

// Resolve a SIEM host to an enrolled node, by stable identity first:
//   1. override: HOST_NODE_OVERRIDES maps the host to a node ID or enrolled name
//   2. host IDs (the alerts' host.id): exactly one node has that machine ID
//   3. names (the case's host tag, the alerts' host.name): every name the node
//      has had, without case; the short name only when it is unambiguous. A
//      name match is refused when the alerts carry a host.id and the node's
//      machine ID is known and different (the name was reused by another host).
// Returns { uid, name, by } or { error }.
export function resolveNode(db, { override = null, hostIds = [], names = [] } = {}) {
  const rows = db.prepare('SELECT * FROM bindings').all();
  const label = (r) => r.current_hostname || r.hostname;
  if (override) {
    const r = rows.find(x => x.node_uid === override) || rows.find(x => normName(x.hostname) === normName(override));
    return r ? { uid: r.node_uid, name: label(r), by: 'override' }
             : { error: `HOST_NODE_OVERRIDES names ${override}, which is not an enrolled node` };
  }
  const ids = [...new Set(hostIds.map(normHostId).filter(Boolean))];
  if (ids.length > 1) return { error: `the alerts carry ${ids.length} different host.id values` };
  if (ids.length === 1) {
    const hits = rows.filter(r => normHostId(r.host_id) === ids[0]);
    if (hits.length === 1) return { uid: hits[0].node_uid, name: label(hits[0]), by: 'host.id' };
    if (hits.length > 1)
      return { error: `host.id ${ids[0]} is reported by ${hits.length} nodes (${hits.map(label).join(', ')}): ` +
                      'a cloned machine ID; regenerate it on the clones and re-enroll them' };
  }
  const want = [...new Set(names.map(normName).filter(Boolean))];
  if (!want.length) return { error: 'no host name or host.id to match' };
  const byName = (match) => rows.filter(r => namesOf(r).some(n => want.some(w => match(n, w))));
  let hits = byName((n, w) => normName(n) === w);
  if (!hits.length) {
    hits = byName((n, w) => shortName(n) === shortName(w));
    if (hits.length > 1) return { error: `the short name matches ${hits.length} nodes (${hits.map(label).join(', ')})` };
  }
  if (hits.length > 1) return { error: `the name matches ${hits.length} nodes (${hits.map(label).join(', ')})` };
  if (!hits.length) return { error: 'not an enrolled node' };
  const r = hits[0];
  if (ids.length === 1 && normHostId(r.host_id) && normHostId(r.host_id) !== ids[0])
    return { error: `the name matches node ${label(r)} (${r.node_uid}), but the alerts' host.id ${ids[0]} is not ` +
                    'that node\'s machine ID: the name may have been reused by another host' };
  return { uid: r.node_uid, name: label(r), by: 'name' };
}

export function findBindingByHostId(db, hostId) {
  const id = normHostId(hostId);
  if (!id) return null;
  const hits = db.prepare('SELECT node_uid, host_id FROM bindings WHERE host_id IS NOT NULL').all()
    .filter(r => normHostId(r.host_id) === id);
  return hits.length === 1 ? hits[0].node_uid : null;
}

// The node enrolled under, or now known as, this exact name (null if none or several)
export function findBindingByHostname(db, hostname) {
  const r = db.prepare('SELECT node_uid FROM bindings WHERE hostname=?').get(hostname);
  if (r) return r.node_uid;
  const hits = db.prepare('SELECT node_uid FROM bindings WHERE current_hostname=?').all(hostname);
  return hits.length === 1 ? hits[0].node_uid : null;
}

export function findBindingByFingerprint(db, fpNorm) {
  // cert_fingerprint is stored normalised (lower-case, no colons) by callers.
  const r = db.prepare('SELECT node_uid FROM bindings WHERE cert_fingerprint=?').get(fpNorm);
  return r ? r.node_uid : null;
}

// At enrollment (or re-enrollment, which proves the enrollment secret again):
// sets the enrolled name and, when given, the pinned machine ID.
export function upsertBinding(db, uid, b, opts = {}) {
  const prev = db.prepare('SELECT * FROM bindings WHERE node_uid=?').get(uid);
  const names = [...new Set([...(prev ? namesOf(prev) : []), b.hostname].filter(Boolean))];
  const hostId = b.host_id !== undefined ? normHostId(b.host_id) : (prev ? prev.host_id : null);
  db.prepare(`
    INSERT INTO bindings(node_uid,hostname,macs,ips,cert_fingerprint,registered_at,last_seen,
                         host_id,host_id_reported,current_hostname,names)
    VALUES(@uid,@hostname,@macs,@ips,@fp,@registered_at,@last_seen,@host_id,NULL,@hostname,@names)
    ON CONFLICT(node_uid) DO UPDATE SET
      hostname=@hostname, macs=@macs, ips=@ips, cert_fingerprint=@fp, last_seen=@last_seen,
      host_id=@host_id, host_id_reported=NULL, current_hostname=@hostname, names=@names
  `).run({
    uid, hostname: b.hostname,
    macs: JSON.stringify(b.macs || []), ips: JSON.stringify(b.ips || []),
    fp: b.cert_fingerprint, registered_at: b.registered_at, last_seen: b.last_seen,
    host_id: hostId, names: JSON.stringify(names),
  });
}

// The installer runs a node reports, checked: at most 5, exact fields only.
function cleanInstalls(list) {
  const ts = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/;
  return (Array.isArray(list) ? list : []).slice(-5)
    .filter(i => i && ts.test(i.started) && ['install', 'upgrade', 'uninstall'].includes(i.action))
    .map(i => ({ started: i.started, finished: ts.test(i.finished) ? i.finished : null, action: i.action,
                 version: typeof i.version === 'string' && /^[\w.+-]{1,60}$/.test(i.version) ? i.version : null }));
}

// On each poll. Returns the identity changes for the caller to ledger:
//   { renamed: {from, to} }       the host now has another name (followed)
//   { host_id_set: id }           first machine ID from a node enrolled before
//                                 nodes sent one (adopted: the node holds the
//                                 enrolled certificate)
//   { host_id_mismatch: {pinned, reported} }  a different machine ID than the
//                                 pinned one, first time it is seen (NOT adopted)
//   { installs: [...] }           installer runs the node had not reported before
// {version, built} as a node reports it (its VERSION file), or null
export function cleanVersion(v) {
  if (!v || typeof v !== 'object') return null;
  const version = typeof v.version === 'string' && /^[\w.+-]{1,60}$/.test(v.version) ? v.version : null;
  const built = typeof v.built === 'string' && /^[\w :.-]{1,40}$/.test(v.built) ? v.built : null;
  return version ? { version, built } : null;
}

export function touchBinding(db, uid, { ips, macs, last_seen, hostname, host_id, installs, version }) {
  const cur = db.prepare('SELECT * FROM bindings WHERE node_uid=?').get(uid);
  if (!cur) return {};
  const out = {};
  const mergedMacs = macs
    ? [...new Set([...JSON.parse(cur.macs || '[]'), ...macs])]
    : JSON.parse(cur.macs || '[]');
  let current = cur.current_hostname || cur.hostname;
  let names = namesOf(cur);
  if (typeof hostname === 'string' && /^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$/.test(hostname)
      && normName(hostname) !== normName(current)) {
    out.renamed = { from: current, to: hostname };
    current = hostname;
    names = [...new Set([...names, hostname])].slice(-20);   // macOS may take a name per network
  }
  let pinned = cur.host_id, reported = cur.host_id_reported;
  const id = host_id === undefined ? null : normHostId(host_id);
  if (id && !normHostId(pinned)) { pinned = id; reported = null; out.host_id_set = id; }
  else if (id && normHostId(pinned) !== id) {
    if (normHostId(reported) !== id) out.host_id_mismatch = { pinned, reported: id };
    reported = id;
  } else if (id) reported = null;
  db.prepare(`UPDATE bindings SET ips=?, macs=?, last_seen=?, current_hostname=?, names=?,
              host_id=?, host_id_reported=? WHERE node_uid=?`)
    .run(JSON.stringify(ips || []), JSON.stringify(mergedMacs), last_seen, current,
         JSON.stringify(names), pinned, reported, uid);
  const ver = cleanVersion(version);
  if (ver && JSON.stringify(ver) !== cur.node_version)
    db.prepare('UPDATE bindings SET node_version=? WHERE node_uid=?').run(JSON.stringify(ver), uid);
  const runs = cleanInstalls(installs);
  if (runs.length) {
    let before = [];
    try { before = JSON.parse(cur.installs || '[]'); } catch { /* rewritten below */ }
    const text = JSON.stringify(runs);
    if (text !== JSON.stringify(before)) {
      db.prepare('UPDATE bindings SET installs=? WHERE node_uid=?').run(text, uid);
      const seen = new Set(before.map(i => i && i.started));
      const fresh = runs.filter(i => !seen.has(i.started));
      if (fresh.length) out.installs = fresh;
    }
  }
  return out;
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
  if (!/^[A-Za-z0-9._:-]{1,128}$/.test(String(id ?? '')))
    throw new Error(`invalid task id ${JSON.stringify(String(id).slice(0, 64))}: use [A-Za-z0-9._:-], at most 128 characters`);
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
  // A task id is globally unique: never queue a new directive under an id that
  // any directive task has already used (still queued, expired, or recorded in
  // the ledger). Reuse would let one task's report be written under another's
  // spool file and case mapping.
  const taken = db.prepare(`SELECT 1 FROM queue WHERE id=?
    UNION SELECT 1 FROM expired WHERE id=?
    UNION SELECT 1 FROM ledger WHERE task_id=? AND event IN ('enqueue','merge') LIMIT 1`).get(id, id, id);
  if (taken) throw new Error(`task id ${id} is already in use`);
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
// Model relay use per node and UTC day, so a node's daily budget survives a
// poll-server restart. A re-enrolled host keeps its node_uid, and so its use.
export const RELAY_USAGE_KEEP_DAYS = 90;
export function ensureRelayUsageTable(db) {
  db.exec(`CREATE TABLE IF NOT EXISTS relay_usage (
    node_uid TEXT NOT NULL, day TEXT NOT NULL, calls INTEGER NOT NULL DEFAULT 0,
    tokens INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (node_uid, day))`);
}
export function getRelayUsage(db, uid, day) {
  const r = db.prepare('SELECT calls, tokens FROM relay_usage WHERE node_uid=? AND day=?').get(uid, day);
  return { calls: r?.calls || 0, tokens: r?.tokens || 0 };
}
// Take `tokens` from a node's daily budget before its model call, in one write
// transaction, so calls at the same moment cannot both use the last of it.
// Returns { ok, used }; nothing is taken when it would pass `limit`. What was
// taken stays counted if the server stops before adjustRelayUsage.
export function reserveRelayUsage(db, uid, day, tokens, limit) {
  db.exec('BEGIN IMMEDIATE');
  try {
    const used = getRelayUsage(db, uid, day).tokens, ok = used + tokens <= limit;
    if (ok) {
      db.prepare(`INSERT INTO relay_usage (node_uid, day, calls, tokens) VALUES (?, ?, 1, ?)
                  ON CONFLICT(node_uid, day) DO UPDATE SET calls = calls + 1, tokens = tokens + excluded.tokens`).run(uid, day, tokens);
      const oldest = new Date(Date.parse(`${day}T00:00:00Z`) - RELAY_USAGE_KEEP_DAYS * 86400e3).toISOString().slice(0, 10);
      db.prepare('DELETE FROM relay_usage WHERE day < ?').run(oldest);
    }
    db.exec('COMMIT');
    return { ok, used };
  } catch (e) { try { db.exec('ROLLBACK'); } catch { /* already ended */ } throw e; }
}
// Correct a reservation once the real count is known (delta may be negative).
export function adjustRelayUsage(db, uid, day, delta) {
  db.prepare('UPDATE relay_usage SET tokens = MAX(0, tokens + ?) WHERE node_uid=? AND day=?').run(delta, uid, day);
}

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

// ------------------------------------------------------------------- remediation
// Remediation requests from the SIEM AI Assistant: queued by the enqueue step
// with an approval the root minting service made for an authorized analyst,
// handed to the node on its next poll (separately from investigation
// directives, so containment never waits behind an investigation), and closed
// with the result the node's executor returned.
//   status: queued -> delivered -> done | expired
export const REMEDIATION_TTL_HOURS = Number(process.env.REMEDIATION_TTL_HOURS || 24);

export function ensureRemediationTable(db) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS remediation (
      id TEXT PRIMARY KEY, node_uid TEXT NOT NULL, op TEXT NOT NULL, args TEXT,
      request TEXT NOT NULL, requested_by TEXT, reason TEXT, case_id TEXT,
      created_at TEXT NOT NULL, expires_at TEXT, delivered_at TEXT,
      result TEXT, result_at TEXT, status TEXT NOT NULL DEFAULT 'queued');
    CREATE INDEX IF NOT EXISTS remediation_node ON remediation(node_uid, status);
  `);
}

export function enqueueRemediation(db, { id, node_uid, op, args, request, requested_by, reason, case_id = null }) {
  const now = new Date();
  const expires = new Date(now.getTime() + REMEDIATION_TTL_HOURS * 3600e3).toISOString();
  db.prepare(`INSERT INTO remediation(id,node_uid,op,args,request,requested_by,reason,case_id,created_at,expires_at,status)
              VALUES(?,?,?,?,?,?,?,?,?,?,'queued')`)
    .run(id, node_uid, op, JSON.stringify(args || {}), JSON.stringify(request), requested_by || null,
         reason || null, case_id, now.toISOString(), expires);
  ledgerAppend(db, { event: 'remediation-request', node_uid, task_id: id,
                     data: { op, args: args || {}, requested_by, reason, case_id } });
  return { id, expires_at: expires };
}

// Undelivered requests past their expiry stop being handed out.
export function expireRemediations(db, now = new Date()) {
  const iso = now.toISOString();
  const rows = db.prepare(`SELECT id, node_uid, op FROM remediation
                           WHERE status='queued' AND expires_at IS NOT NULL AND expires_at < ?`).all(iso);
  for (const r of rows) {
    db.prepare(`UPDATE remediation SET status='expired', result_at=? WHERE id=?`).run(iso, r.id);
    ledgerAppend(db, { event: 'remediation-expire', node_uid: r.node_uid, task_id: r.id, data: { op: r.op } });
  }
  return rows;
}

// Requests for a polling node that have no result yet (re-sent until the node
// reports one: it does not run a request twice, and its executor refuses a
// reused approval anyway).
export function pendingRemediations(db, uid) {
  expireRemediations(db);
  const rows = db.prepare(`SELECT id, request, status FROM remediation
                           WHERE node_uid=? AND status IN ('queued','delivered') ORDER BY created_at ASC`).all(uid);
  const now = new Date().toISOString();
  for (const r of rows.filter(x => x.status === 'queued')) {
    db.prepare(`UPDATE remediation SET status='delivered', delivered_at=? WHERE id=?`).run(now, r.id);
    ledgerAppend(db, { event: 'remediation-deliver', node_uid: uid, task_id: r.id });
  }
  return rows.map(r => ({ id: r.id, request: JSON.parse(r.request) }));
}

// Results the node reports: [{id, code, verdict, outcome, message}]. Only the
// node a request was for can close it. Returns the ids recorded (or already
// recorded), which the node then forgets.
export function recordRemediationResults(db, uid, results) {
  const done = [];
  for (const r of Array.isArray(results) ? results : []) {
    if (!r || typeof r.id !== 'string') continue;
    const row = db.prepare('SELECT node_uid, status FROM remediation WHERE id=?').get(r.id);
    if (!row || row.node_uid !== uid) continue;
    if (row.status !== 'done') {
      const result = { code: Number(r.code), verdict: String(r.verdict || ''), outcome: String(r.outcome || ''),
                       message: String(r.message || '').slice(0, 4000) };
      db.prepare(`UPDATE remediation SET status='done', result=?, result_at=? WHERE id=?`)
        .run(JSON.stringify(result), new Date().toISOString(), r.id);
      ledgerAppend(db, { event: 'remediation-result', node_uid: uid, task_id: r.id,
                         data: { code: result.code, outcome: result.outcome } });
    }
    done.push(r.id);
  }
  return done;
}

// What the node's poll client says about its executor (no secrets).
export function setExecStatus(db, uid, status) {
  if (!status || typeof status !== 'object') return;
  const keep = {};
  for (const k of ['live', 'contained', 'contained_since', 'confirmed', 'auto_released_at', 'released_at', 'updated_at'])
    if (k in status) keep[k] = status[k];
  // What the executor runs (policy version 3 and later), each checked: the
  // SIEM AI Assistant offers a node only the actions it reports
  if (status.disabled === true) keep.disabled = true;
  if (Number.isInteger(status.policy_version) && status.policy_version >= 1 && status.policy_version <= 99)
    keep.policy_version = status.policy_version;
  if (['linux', 'darwin', 'win32'].includes(status.platform)) keep.platform = status.platform;
  if (['orchestrator', 'dry-run'].includes(status.exec_mode)) keep.exec_mode = status.exec_mode;
  if (Array.isArray(status.actions))
    keep.actions = [...new Set(status.actions.filter(a => typeof a === 'string' && /^[a-z_]{1,40}$/.test(a)))].slice(0, 64);
  const prev = db.prepare('SELECT exec_status FROM bindings WHERE node_uid=?').get(uid);
  const was = prev && prev.exec_status ? JSON.parse(prev.exec_status) : {};
  if (keep.auto_released_at && keep.auto_released_at !== was.auto_released_at)
    ledgerAppend(db, { event: 'containment-auto-release', node_uid: uid, data: { at: keep.auto_released_at } });
  db.prepare('UPDATE bindings SET exec_status=? WHERE node_uid=?').run(JSON.stringify(keep), uid);
}
