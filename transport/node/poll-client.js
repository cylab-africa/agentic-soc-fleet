// v0.2 polling client — node side (mutual TLS).
//
// Replaces the v0.1 inbound investigate server: the node makes an OUTBOUND
// mutual-TLS connection to the orchestrator's poll port on a schedule, reports
// its current adapter IP(s)/MAC(s), receives queued directives, runs each
// locally, and acknowledges each one so it is not redelivered. See
// docs/design/v0.2-node-fetch.md.
//
// Each directive runs in its own process: the bounded, read-only
// investigation loop (transport/node/investigate-node.js), which replaced
// the OpenClaw agent in v0.2 (docs/design/v0.2-node-loop.md). The loop only
// writes its report to <spool>/<task>.txt and a one-word <task>.status; the
// poll client submits it via report-client and acks the directive ONLY after a
// confirmed submit, so a report that cannot be sent is retried on the next
// poll. A directive whose process exits without a report, or that produces
// none by the deadline, is escalated so a silent failure still surfaces.
// Windows nodes run the PowerShell port (transport/windows/).
//
// Usage:
//   node poll-client.js --url https://orch:8773/poll --tls-dir /etc/agentic-fleet/mcp-tls \
//     [--interval 300] [--once] [--state path] [--spool DIR]

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import https from 'node:https';
import crypto from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { machineId, currentHostname } from './host-id.js';
import { installTimes } from './install-times.js';

function arg(name, def) {
  const i = process.argv.indexOf(`--${name}`);
  return i !== -1 && process.argv[i + 1] ? process.argv[i + 1] : def;
}

const URL_      = arg('url', process.env.POLL_URL);
const TLS_DIR   = arg('tls-dir', process.env.MCP_TLS_DIR || '/etc/agentic-fleet/mcp-tls');
const ONCE      = process.argv.includes('--once');
const INTERVAL  = Number(arg('interval', process.env.POLL_INTERVAL || 300)) * 1000;
const WIN       = process.platform === 'win32';
const PROGDATA  = process.env.ProgramData || 'C:\\ProgramData';
// Not /tmp: directives and reports must not sit in a world-writable directory.
const SPOOL     = arg('spool', process.env.TASK_SPOOL_DIR || (WIN ? path.join(PROGDATA, 'agentic-fleet', 'spool') : '/var/lib/agentic-fleet/spool'));
const STATE     = arg('state', path.join(SPOOL, 'poll-state.json'));
const DEADLINE  = Number(process.env.POLL_REPORT_DEADLINE_MS || 1800000);   // 30 min: no report -> escalate
// Investigations run one at a time by default, so a node returning from an
// outage does not start its whole backlog at once and each model call gets the
// host's attention. The orchestrator keeps the rest queued until a slot frees.
const MAX_CONCURRENT = Math.max(1, Number(process.env.POLL_MAX_CONCURRENT || 1));
const STALE_MS  = Number(process.env.POLL_STALE_NOTICE_MS || 900000);       // 15 min: tell the agent it is late
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPORT_CLIENT = path.join(__dirname, 'report-client.js');
const LOOP = path.join(__dirname, 'investigate-node.js');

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

// Task IDs can hold ':' (op-<node>-<UTC>-...): map each to a safe file stem.
function spoolStem(id) {
  return id.replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 80) + '-' +
    crypto.createHash('sha256').update(id).digest('hex').slice(0, 8);
}

// Start the investigation loop for one directive. The directive goes to the
// loop in a job file (mode 600), never on the command line.
function runDirective(d, rec) {
  try {
    fs.mkdirSync(SPOOL, { recursive: true, mode: 0o700 });
    const job = { id: d.id, directive: d.directive, enqueued_at: d.enqueued_at, queue_context: queueContext(d).trim(),
                  report_file: rec.file, status_file: rec.status_file };
    fs.writeFileSync(rec.job_file, JSON.stringify(job), { mode: 0o600 });
    const logFd = fs.openSync(rec.log_file, 'a', 0o600);
    const p = spawn(process.execPath, [LOOP, '--job', rec.job_file], { detached: true, stdio: ['ignore', logFd, logFd] });
    p.on('error', (err) => console.error(`failed to start the investigation for ${d.id}:`, err.message));
    p.unref();
    fs.closeSync(logFd);
    rec.pid = p.pid;
    return true;
  } catch (e) { console.error(`run error for ${d.id}:`, e.message); return false; }
}

function alive(pid) { try { process.kill(pid, 0); return true; } catch (e) { return e.code === 'EPERM'; } }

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
  return Object.values(st.dispatched).filter(r => !fs.existsSync(r.file) && (!r.pid || alive(r.pid))).length;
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
    } else if ((rec.pid && !alive(rec.pid)) || Date.now() - (rec.dispatched_at || 0) > DEADLINE) {
      // No report: the process exited without one, or the deadline passed.
      // Escalate so it is not lost, with the end of the loop's log.
      const why = rec.pid && !alive(rec.pid) ? 'the investigation process exited without writing a report' : 'no report within the deadline';
      if (rec.pid && alive(rec.pid)) { try { process.kill(rec.pid, 'SIGTERM'); } catch { /* gone */ } }
      let tail = '';
      try { const t = fs.readFileSync(rec.log_file, 'utf8'); tail = t.trim() ? `\n\n--- loop log (last 2000 characters) ---\n${t.slice(-2000)}` : ''; } catch { /* none */ }
      const msg = `ESCALATION: node produced no report for task ${id} (${why}). ` +
                  `The directive ran but no report file was written; manual investigation required.${tail}`;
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
    // hostname and host_id let the orchestrator follow a rename: cases are routed
    // by host_id (the SIEM's host.id) before names
    const body = JSON.stringify({ ips, macs, hostname: currentHostname(), host_id: machineId(), ack: acked, slots,
                                  installs: installTimes() });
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
          const stem = spoolStem(d.id);
          const rec = {
            file: path.join(SPOOL, `${stem}.txt`), status_file: path.join(SPOOL, `${stem}.status`),
            job_file: path.join(SPOOL, `${stem}.job.json`), log_file: path.join(SPOOL, `${stem}.log`),
            dispatched_at: Date.now(), pid: 0,
          };
          for (const f of [rec.file, rec.status_file]) { try { fs.rmSync(f, { force: true }); } catch { /* */ } }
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
