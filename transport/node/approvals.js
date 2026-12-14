// Digest-bound, single-use approvals (design rec #3).
//
// An approval is an HMAC over the canonical digest of the exact intent, minted
// by the authoriser (the orchestrator, which holds the shared remediation key).
// The executor recomputes the digest from the bytes it is about to run,
// verifies the HMAC, and consumes the digest exactly once — recorded here, at
// the executor, not through a path that can fail silently. A swapped intent
// (different bytes) fails the HMAC; a replayed approval fails the single-use
// check.

import { DatabaseSync } from 'node:sqlite';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { digest } from './intent.js';

export function openApprovals(dbPath) {
  fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  const db = new DatabaseSync(dbPath);
  db.exec('PRAGMA busy_timeout=5000');
  db.exec('PRAGMA journal_mode=WAL');
  db.exec(`CREATE TABLE IF NOT EXISTS approvals (
             digest TEXT PRIMARY KEY, task_id TEXT, op TEXT, consumed_at TEXT);
           CREATE TABLE IF NOT EXISTS exec_log (
             seq INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, task_id TEXT,
             op TEXT, verdict TEXT, outcome TEXT, detail TEXT);`);
  return db;
}

// Read the shared remediation key. The file holds hex text (openssl rand -hex
// 32); surrounding whitespace is ignored so a copy with or without a trailing
// newline yields the same key on the orchestrator and the node.
export function readKey(file) {
  const k = fs.readFileSync(file, 'utf8').trim();
  if (!/^[0-9a-fA-F]{64,}$/.test(k)) throw new Error(`remediation key in ${file} must be >= 64 hex chars`);
  return Buffer.from(k.toLowerCase());
}

export function mintApproval(key, intent) {
  return crypto.createHmac('sha256', key).update(digest(intent)).digest('hex');
}

function hmacOk(key, intent, token) {
  const expected = Buffer.from(mintApproval(key, intent), 'hex');
  let got;
  try { got = Buffer.from(String(token || ''), 'hex'); } catch { return false; }
  return expected.length === got.length && crypto.timingSafeEqual(expected, got);
}

// Verify the approval and consume the digest atomically. Returns one of
// 'ok' | 'bad-approval' | 'replay'. A 'replay' means this exact intent was
// already consumed — the single-use guarantee.
export function verifyAndConsume(db, key, intent, token) {
  if (!hmacOk(key, intent, token)) return 'bad-approval';
  const d = digest(intent);
  const r = db.prepare(
    'INSERT OR IGNORE INTO approvals(digest,task_id,op,consumed_at) VALUES(?,?,?,?)'
  ).run(d, intent.task_id, intent.op, new Date().toISOString());
  return r.changes === 1 ? 'ok' : 'replay';
}

export function logExec(db, { task_id, op, verdict, outcome, detail }) {
  db.prepare('INSERT INTO exec_log(ts,task_id,op,verdict,outcome,detail) VALUES(?,?,?,?,?,?)')
    .run(new Date().toISOString(), task_id || null, op || null, verdict || null,
         outcome || null, detail || null);
}
