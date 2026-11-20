// v0.2 polling client — node side (mutual TLS).
//
// Replaces the v0.1 inbound investigate server: the node makes an OUTBOUND
// mutual-TLS connection to the orchestrator's poll port on a schedule, reports
// its current adapter IP(s)/MAC(s), receives queued directives, runs each
// locally, and acknowledges each one so it is not redelivered. See
// docs/design/v0.2-node-fetch.md.
//
// Report submission is the POLL CLIENT's responsibility, not the agent's. The
// agent only writes its report to <spool>/<task>.txt (and an optional one-word
// <task>.status); the poll client submits it via report-client and acks the
// directive ONLY after a confirmed submit. This removes the failure class where
// an agent finished but could not transmit (lost tool access / turn limit): the
// report file is enough, and an un-submitted directive is simply retried on the
// next poll. A directive that produces no report by a deadline is escalated so
// a silent failure still surfaces.
//
// Usage:
//   node poll-client.js --url https://orch:8773/poll --tls-dir /etc/openclaw/mcp-tls \
//     [--interval 300] [--once] [--state path] [--spool DIR]

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import https from 'node:https';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { resolveOpenclawBin, resolveLauncher } from '../common/launcher.js';

function arg(name, def) {
  const i = process.argv.indexOf(`--${name}`);
  return i !== -1 && process.argv[i + 1] ? process.argv[i + 1] : def;
}

const URL_      = arg('url', process.env.POLL_URL);
const TLS_DIR   = arg('tls-dir', process.env.MCP_TLS_DIR || '/etc/openclaw/mcp-tls');
const ONCE      = process.argv.includes('--once');
const INTERVAL  = Number(arg('interval', process.env.POLL_INTERVAL || 300)) * 1000;
const WIN       = process.platform === 'win32';
const PROGDATA  = process.env.ProgramData || 'C:\\ProgramData';
const SPOOL     = arg('spool', process.env.TASK_SPOOL_DIR || (WIN ? path.join(PROGDATA, 'openclaw', 'spool') : '/tmp'));
const STATE     = arg('state', path.join(SPOOL, 'poll-state.json'));
const DEADLINE  = Number(process.env.POLL_REPORT_DEADLINE_MS || 1800000);   // 30 min: no report -> escalate
// Investigations run one at a time by default. Parallel `openclaw agent` turns
// on the same agent collide (the "session writer claim changed" failure), and
// a node returning from an outage would otherwise start its whole backlog at
// once. The orchestrator keeps the rest queued until a slot frees.
const MAX_CONCURRENT = Math.max(1, Number(process.env.POLL_MAX_CONCURRENT || 1));
const STALE_MS  = Number(process.env.POLL_STALE_NOTICE_MS || 900000);       // 15 min: tell the agent it is late
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPORT_CLIENT = path.join(__dirname, '..', 'node-mcp', 'report-client.js');
const OPENCLAW_BIN  = resolveOpenclawBin(process.env.OPENCLAW_BIN || '<OPENCLAW_BINARY_PATH>');

if (!URL_) { console.error('error: --url (or POLL_URL) is required'); process.exit(2); }

// State: dispatched directives we have not yet confirmed as submitted.
//   { dispatched: { <id>: { file, status_file, dispatched_at } } }
function loadState() { try { return JSON.parse(fs.readFileSync(STATE, 'utf8')); } catch { return { dispatched: {} }; } }
function saveState(s) { fs.mkdirSync(path.dirname(STATE), { recursive: true }); fs.writeFileSync(STATE, JSON.stringify(s, null, 2)); }

function currentNet() {
  const ips = [], macs = new Set();
  for (const a of Object.values(os.networkInterfaces()).flat()) {
    if (!a || a.internal) continue;
    if (a.address) ips.push(a.address);
    if (a.mac && a.mac !== '00:00:00:00:00:00') macs.add(a.mac);
  }
  return { ips: [...new Set(ips)], macs: [...macs] };
}

// Spawn the local OpenClaw agent to run one directive. The agent WRITES its
// report to the file and does not transmit — the poll client submits it.
function runDirective(d, rec) {
  try {
    fs.mkdirSync(SPOOL, { recursive: true });
    const logFd = fs.openSync(path.join(SPOOL, `${d.id}.spawn.log`), 'a');
    const { cmd, pre } = resolveLauncher(OPENCLAW_BIN);
    const p = spawn(cmd, [...pre, 'agent', '--agent', 'main', '-m',
      `ORCHESTRATOR DIRECTIVE (task ${d.id}):\n${queueContext(d)}${d.directive}\n\n` +
      `Write your completed report to ${rec.file} and the single word ` +
      `complete, escalation, or failed to ${rec.status_file}. Do NOT transmit ` +
      `the report yourself; the poll client submits it.`],
      { detached: true, stdio: ['ignore', logFd, logFd] });
    p.on('error', (err) => console.error(`failed to spawn agent for ${d.id}:`, err.message));
    p.unref();
    return true;
  } catch (e) { console.error(`run error for ${d.id}:`, e.message); return false; }
}

// Trusted context the poll client adds from the queue metadata (never from the
// directive text): when the directive was queued, and a warning when it is
// being run late, e.g. after the node was offline.
function queueContext(d) {
  const q = Date.parse(d.enqueued_at || '');
  if (!Number.isFinite(q)) return '';
  const ageMs = Date.now() - q;
  let line = `QUEUE CONTEXT (from the poll client): this directive was queued at ${d.enqueued_at}`;
  if (ageMs < STALE_MS) return line + '.\n\n';
  const h = (ageMs / 3600e3).toFixed(1);
  return line + ` and is being run ${h} hour(s) later, probably because this node was offline or busy. ` +
    `The alerted activity may have ended and short-lived evidence (process lists, connections, ` +
    `rotated or size-capped logs) may be gone. Establish first whether the activity is still present, ` +
    `use historical sources (journal, event logs, file timestamps) for the alert window, and state ` +
    `explicitly in the report which conclusions are limited by the delay.\n\n`;
}

// Directives started and still producing a report (they hold an agent slot).
// Finished ones waiting only for report submission do not.
function running(st) {
  return Object.values(st.dispatched).filter(r => !fs.existsSync(r.file)).length;
}

// Submit a report file via report-client (synchronous; idempotent on task_id).
function submitReport(id, status, file) {
  const r = spawnSync(process.execPath, [REPORT_CLIENT, id, status, file, TLS_DIR],
    { stdio: ['ignore', 'inherit', 'inherit'] });
  return r.status === 0;
}

function readStatus(statusFile) {
  try {
    const s = fs.readFileSync(statusFile, 'utf8').trim().toLowerCase();
    if (['complete', 'escalation', 'failed'].includes(s)) return s;
  } catch { /* none */ }
  return 'complete';
}

// For each dispatched directive, try to submit its report. Returns the set of
// ids now confirmed submitted (to ack) and prunes them from state.
function reconcile(st) {
  const acked = [];
  for (const [id, rec] of Object.entries(st.dispatched)) {
    if (fs.existsSync(rec.file)) {
      if (submitReport(id, readStatus(rec.status_file), rec.file)) {
        console.log(`submitted report for ${id} (${readStatus(rec.status_file)})`);
        acked.push(id); delete st.dispatched[id];
      } else {
        console.error(`report-client failed for ${id}; will retry next poll`);
      }
    } else if (Date.now() - (rec.dispatched_at || 0) > DEADLINE) {
      // Agent produced no report by the deadline: escalate so it is not lost.
      const msg = `ESCALATION: node produced no report for task ${id} within the deadline. ` +
                  `The directive ran but no report file was written; manual investigation required.`;
      try { fs.writeFileSync(rec.file, msg); } catch { /* ignore */ }
      if (submitReport(id, 'escalation', rec.file)) {
        console.error(`escalated missing report for ${id}`);
        acked.push(id); delete st.dispatched[id];
      }
    }
  }
  return acked;
}

function pollOnce() {
  return new Promise((resolve) => {
    const st = loadState();
    if (!st.dispatched) st.dispatched = {};
    const acked = reconcile(st);        // submit finished reports, build ack list
    saveState(st);
    const { ips, macs } = currentNet();
    const slots = Math.max(0, MAX_CONCURRENT - running(st));
    const body = JSON.stringify({ ips, macs, ack: acked, slots });
    const u = new URL(URL_);
    const opts = {
      method: 'POST', hostname: u.hostname, port: u.port || 443, path: u.pathname,
      key:  fs.readFileSync(path.join(TLS_DIR, 'node.key')),
      cert: fs.readFileSync(path.join(TLS_DIR, 'node.crt')),
      ca:   fs.readFileSync(path.join(TLS_DIR, 'ca.crt')),
      headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) },
    };
    const req = https.request(opts, (res) => {
      let data = ''; res.on('data', c => data += c);
      res.on('end', () => {
        if (res.statusCode !== 200) { console.error(`poll failed: HTTP ${res.statusCode} ${data}`); return resolve(false); }
        let r; try { r = JSON.parse(data); } catch { console.error('malformed poll response'); return resolve(false); }
        let free = slots;
        for (const d of r.directives || []) {
          if (st.dispatched[d.id]) continue;   // already running / awaiting submit
          if (free <= 0) continue;             // server re-sends it next poll (stays delivered, unacked)
          free--;
          const rec = {
            file: path.join(SPOOL, `${d.id}.txt`),
            status_file: path.join(SPOOL, `${d.id}.status`),
            dispatched_at: Date.now(),
          };
          if (runDirective(d, rec)) { st.dispatched[d.id] = rec; console.log(`dispatched directive ${d.id}`); }
        }
        saveState(st);
        console.log(`poll ok as ${r.node_uid}: ${(r.directives || []).length} directive(s), ${r.waiting ?? 0} waiting, ${acked.length} acked, next in ${r.poll_interval || INTERVAL / 1000}s`);
        resolve(true);
      });
    });
    req.on('error', (e) => { console.error('poll request error:', e.message); resolve(false); });
    req.write(body); req.end();
  });
}

async function main() {
  if (ONCE) { await pollOnce(); return; }
  for (;;) { await pollOnce(); await new Promise(r => setTimeout(r, INTERVAL)); }
}
main();
