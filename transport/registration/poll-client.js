// v0.2 polling client — node side (mutual TLS).
//
// Replaces the v0.1 inbound investigate server: instead of accepting pushed
// directives on a listening port, the node makes an OUTBOUND mutual-TLS
// connection to the orchestrator's poll port on a schedule, reports its current
// adapter IP(s)/MAC(s), receives queued directives, runs each locally (spawning
// the OpenClaw agent exactly as v0.1 did, which reports back via report-client),
// and acknowledges each directive so it is not redelivered. Idempotent
// directive ids make at-least-once delivery safe. See
// docs/design/v0.2-node-fetch.md.
//
// Usage:
//   node poll-client.js --url https://orch:8773/poll --tls-dir /etc/openclaw/mcp-tls \
//     [--interval 300] [--once] [--state path] [--spool DIR]

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import https from 'node:https';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { resolveOpenclawBin, resolveLauncher } from '../common/launcher.js';

function arg(name, def) {
  const i = process.argv.indexOf(`--${name}`);
  if (i !== -1 && (name === 'once')) return true;
  return i !== -1 && process.argv[i + 1] ? process.argv[i + 1] : def;
}

const URL_     = arg('url', process.env.POLL_URL);
const TLS_DIR  = arg('tls-dir', process.env.MCP_TLS_DIR || '/etc/openclaw/mcp-tls');
const ONCE     = process.argv.includes('--once');
const INTERVAL = Number(arg('interval', process.env.POLL_INTERVAL || 300)) * 1000;
const WIN      = process.platform === 'win32';
const PROGDATA = process.env.ProgramData || 'C:\\ProgramData';
const SPOOL    = arg('spool', process.env.TASK_SPOOL_DIR || (WIN ? path.join(PROGDATA, 'openclaw', 'spool') : '/tmp'));
const STATE    = arg('state', path.join(SPOOL, 'poll-state.json'));
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPORT_CLIENT = path.join(__dirname, '..', 'node-mcp', 'report-client.js');
const OPENCLAW_BIN  = resolveOpenclawBin(process.env.OPENCLAW_BIN || '<OPENCLAW_BINARY_PATH>');

if (!URL_) { console.error('error: --url (or POLL_URL) is required'); process.exit(2); }

function loadState() { try { return JSON.parse(fs.readFileSync(STATE, 'utf8')); } catch { return { started: [] }; } }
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

// Spawn the local OpenClaw agent to run one directive; the agent reports back
// via report-client (same mechanism as v0.1). Returns true if spawn started.
function runDirective(d) {
  try {
    fs.mkdirSync(SPOOL, { recursive: true });
    const logFd = fs.openSync(path.join(SPOOL, `${d.id}.spawn.log`), 'a');
    const { cmd, pre } = resolveLauncher(OPENCLAW_BIN);
    const p = spawn(cmd, [...pre, 'agent', '--agent', 'main', '-m',
      `ORCHESTRATOR DIRECTIVE (task ${d.id}):\n${d.directive}\n\n` +
      `When your report is complete, run: node ${REPORT_CLIENT} ` +
      `${d.id} complete ${path.join(SPOOL, `${d.id}.txt`)} ${TLS_DIR}`],
      { detached: true, stdio: ['ignore', logFd, logFd] });
    p.on('error', (err) => console.error(`failed to spawn agent for ${d.id}:`, err.message));
    p.unref();
    return true;
  } catch (e) { console.error(`run error for ${d.id}:`, e.message); return false; }
}

function pollOnce() {
  return new Promise((resolve) => {
    const st = loadState();
    const { ips, macs } = currentNet();
    const body = JSON.stringify({ ips, macs, ack: st.started });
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
        // The acks we just sent were accepted by a 200; clear them.
        const started = [];
        for (const d of r.directives || []) {
          if (st.started.includes(d.id)) { started.push(d.id); continue; }   // already running; re-ack
          if (runDirective(d)) { started.push(d.id); console.log(`dispatched directive ${d.id}`); }
        }
        saveState({ started });
        console.log(`poll ok as ${r.node_uid}: ${(r.directives || []).length} directive(s), next in ${r.poll_interval || INTERVAL / 1000}s`);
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
