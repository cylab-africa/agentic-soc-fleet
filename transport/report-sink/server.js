import express from 'express';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import https from 'node:https';
import { spawn } from 'node:child_process';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport }
  from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { z } from 'zod';

const TOKEN = process.env.REPORT_INGEST_TOKEN;
const SPOOL = process.env.REPORT_SPOOL || '/var/lib/openclaw/reports';
fs.mkdirSync(SPOOL, { recursive: true });

// --- Optional dashboard shipping ------------------------------------------
// When a scoped Elasticsearch write key is configured, each report is also
// indexed into a dedicated index for Kibana dashboards. The spool file remains
// the source of truth; indexing failures are logged and never fail the submit.
// Disabled (and silent) unless BOTH the URL and a readable key file are set.
const DASH_URL   = process.env.DASHBOARD_ES_URL;                 // e.g. https://elastic:9200
const DASH_INDEX = process.env.DASHBOARD_INDEX || 'agentic-soc-reports';
// The orchestrator records each dispatch's alert rules + severity in inflight.
// The sink joins that back onto the report by node_task_id so the dashboards
// can show which rule and severity a finding came from. Same host, same user.
const INFLIGHT = process.env.REPORT_INFLIGHT
  || (process.env.HOME ? `${process.env.HOME}/.openclaw/workspace/state/inflight.json` : null);
let   DASH_KEY   = null;
try {
  if (process.env.DASHBOARD_INGEST_APIKEY_FILE)
    DASH_KEY = fs.readFileSync(process.env.DASHBOARD_INGEST_APIKEY_FILE, 'utf8').trim();
} catch (e) { console.error('dashboard key unreadable, shipping disabled:', e.message); }
const DASH_ON = Boolean(DASH_URL && DASH_KEY);
console.log(DASH_ON
  ? `dashboard shipping enabled -> ${DASH_URL}/${DASH_INDEX}`
  : 'dashboard shipping disabled (set DASHBOARD_ES_URL + DASHBOARD_INGEST_APIKEY_FILE to enable)');

// self-signed Elastic in this deployment; matches the -k convention used for
// the SIEM elsewhere. Trust the Elastic HTTP CA instead in production.
const DASH_AGENT = new https.Agent({ rejectUnauthorized: false });

// --- Optional MITRE ATT&CK mapping ----------------------------------------
// When enabled, each report is mapped to ATT&CK tactics/techniques by an
// orchestrator agent turn (the `attack-map` skill) BEFORE it is shipped to the
// dashboards. This is the orchestrator reasoning over free-text findings, so it
// is an LLM step, not a lookup. It only runs when dashboard shipping is on
// (the mapping has nowhere to go otherwise) and ATTACK_MAP_ENABLED is set.
// Fail-open: any spawn error, timeout, or unparseable output logs and the
// report still ships, just without ATT&CK fields.
const ATTACK_MAP_ON   = DASH_ON
  && ['1', 'true', 'yes'].includes(String(process.env.ATTACK_MAP_ENABLED || '').toLowerCase());
const OPENCLAW_BIN    = process.env.OPENCLAW_BIN || 'openclaw';
const ATTACK_SKILL    = process.env.ATTACK_MAP_SKILL || 'attack-map';
const ATTACK_TIMEOUT  = Number(process.env.ATTACK_MAP_TIMEOUT_MS || 120000);
console.log(ATTACK_MAP_ON
  ? `ATT&CK mapping enabled (skill ${ATTACK_SKILL}, ${ATTACK_TIMEOUT}ms budget)`
  : 'ATT&CK mapping disabled (set ATTACK_MAP_ENABLED=1 with dashboard shipping to enable)');

const TID = /^T\d{4}(?:\.\d{3})?$/;   // ATT&CK Enterprise technique / sub-technique
const MID = /^M\d{4}$/;               // ATT&CK mitigation

// Flatten the skill's JSON into dashboard-filterable keyword arrays, dropping
// anything malformed. Returns null when nothing valid survives.
function sanitizeAttack(j) {
  if (!j || typeof j !== 'object') return null;
  const ids = [], names = [], tactics = new Set(), mitigations = [];
  for (const t of Array.isArray(j.techniques) ? j.techniques : []) {
    if (!t || !TID.test(String(t.id || ''))) continue;
    ids.push(t.id);
    if (t.name) names.push(String(t.name));
    for (const ta of Array.isArray(t.tactics) ? t.tactics : []) tactics.add(String(ta));
  }
  for (const m of Array.isArray(j.mitigations) ? j.mitigations : []) {
    if (!m || !MID.test(String(m.id || ''))) continue;
    mitigations.push(m.name ? `${m.id} ${m.name}` : String(m.id));
  }
  if (!ids.length && !mitigations.length) return null;
  const out = { techniques: ids, technique_names: names,
                tactics: [...tactics], mitigations };
  if (j.attack_version) out.version = String(j.attack_version);
  return out;
}

// Run the attack-map skill over one report via a bounded agent turn. Resolves
// to the sanitized ATT&CK object, or null on any failure (never rejects).
function mapAttack(rec) {
  return new Promise((resolve) => {
    let outFile, settled = false;
    const done = (v) => { if (!settled) { settled = true; resolve(v); } };
    try {
      outFile = path.join(os.tmpdir(), `attack-${rec.task_id}.json`);
      try { fs.rmSync(outFile, { force: true }); } catch { /* ignore */ }
      const directive =
        `ATT&CK MAPPING (task ${rec.task_id}): a security node produced the ` +
        `investigation report below. Load the ${ATTACK_SKILL} skill and map its ` +
        `findings and response steps to MITRE ATT&CK. Write ONLY the JSON object ` +
        `that skill specifies to ${outFile} and output nothing else.\n\n` +
        `----- REPORT -----\n${rec.findings}`;
      const p = spawn(OPENCLAW_BIN, ['agent', '--agent', 'main', '-m', directive],
                      { stdio: 'ignore' });
      const timer = setTimeout(() => { try { p.kill('SIGKILL'); } catch { /* */ }
        console.error(`attack-map timed out for ${rec.task_id}`); done(null); }, ATTACK_TIMEOUT);
      p.on('error', (e) => { clearTimeout(timer);
        console.error(`attack-map spawn error for ${rec.task_id}:`, e.message); done(null); });
      p.on('exit', () => {
        clearTimeout(timer);
        let attack = null;
        try { attack = sanitizeAttack(JSON.parse(fs.readFileSync(outFile, 'utf8'))); }
        catch (e) { console.error(`attack-map output unusable for ${rec.task_id}:`, e.message); }
        try { fs.rmSync(outFile, { force: true }); } catch { /* ignore */ }
        done(attack);
      });
    } catch (e) { console.error(`attack-map error for ${rec.task_id}:`, e.message); done(null); }
  });
}

function reportOrigin(taskId) {
  if (taskId.startsWith('siem-poll-')) return 'poll';
  if (/remediat/i.test(taskId))        return 'remediation';
  return 'manual';
}

// Look up the dispatch's alert rules + severity by node_task_id. Best-effort:
// a manual dispatch or a missing/unreadable inflight file yields no fields.
function dispatchMeta(taskId) {
  if (!INFLIGHT) return {};
  try {
    const m = JSON.parse(fs.readFileSync(INFLIGHT, 'utf8'));
    for (const v of Object.values(m)) {
      if (v && v.node_task_id === taskId) {
        const out = {};
        if (Array.isArray(v.rules) && v.rules.length) out.rule_names = v.rules;
        if (v.severity) out.severity = v.severity;
        return out;
      }
    }
  } catch (e) { /* inflight absent/unreadable — ship without rule/severity */ }
  return {};
}

// Failed ships are persisted here (the full, already-enriched document) and
// retried on the next shipToDashboard, so a report completed while the SIEM is
// offline is not lost and keeps its ATT&CK / rule / severity fields. PUTs are
// idempotent on task_id, so replaying is safe.
const PENDING_DIR = process.env.DASHBOARD_PENDING_DIR
  || path.join(path.dirname(SPOOL), 'dashboard-pending');
const FLUSH_MAX = Number(process.env.DASHBOARD_FLUSH_MAX || 50);   // backlog docs retried per ship

// A failure is retryable if the SIEM was unreachable or transiently refused
// (network error, 5xx, 429, 408). A 4xx such as a malformed document will
// never succeed on replay, so it is dropped rather than retried forever.
function putDoc(taskId, doc, onResult) {
  const u = new URL(`${DASH_URL}/${DASH_INDEX}/_doc/${encodeURIComponent(taskId)}`);
  const req = https.request(u, {
    method: 'PUT', agent: DASH_AGENT,
    headers: { 'Content-Type': 'application/json',
               'Authorization': `ApiKey ${DASH_KEY}`,
               'Content-Length': Buffer.byteLength(doc) },
  }, (r) => {
    if (r.statusCode >= 200 && r.statusCode < 300) { r.resume(); onResult(true); }
    else {
      let b = ''; r.on('data', c => b += c);
      r.on('end', () => {
        const retryable = r.statusCode >= 500 || r.statusCode === 429 || r.statusCode === 408;
        console.error(`dashboard index failed for ${taskId}: HTTP ${r.statusCode} ${b}`);
        onResult(false, retryable);
      });
    }
  });
  req.on('error', (e) => { console.error(`dashboard index error for ${taskId}:`, e.message); onResult(false, true); });
  req.write(doc); req.end();
}

function pendingPath(taskId) { return path.join(PENDING_DIR, `${encodeURIComponent(taskId)}.json`); }
function enqueuePending(taskId, doc) {
  try { fs.mkdirSync(PENDING_DIR, { recursive: true }); fs.writeFileSync(pendingPath(taskId), doc); }
  catch (e) { console.error(`could not persist pending report ${taskId}:`, e.message); }
}
function dropPending(taskId) { try { fs.rmSync(pendingPath(taskId), { force: true }); } catch { /* ignore */ } }

// Retry the persisted backlog. Called at the top of every shipToDashboard, so a
// report that lands after the SIEM recovers drains everything queued during the
// outage. Bounded per call to avoid a thundering herd on a large backlog.
function flushPending() {
  let files;
  try { files = fs.readdirSync(PENDING_DIR).filter(f => f.endsWith('.json')); }
  catch { return; }   // no pending dir yet
  for (const f of files.slice(0, FLUSH_MAX)) {
    const taskId = decodeURIComponent(f.slice(0, -5));
    let doc; try { doc = fs.readFileSync(path.join(PENDING_DIR, f), 'utf8'); } catch { continue; }
    putDoc(taskId, doc, (ok, retryable) => {
      if (ok) { dropPending(taskId); console.log(`dashboard backfill ok: ${taskId}`); }
      else if (!retryable) { dropPending(taskId); console.error(`dashboard backfill dropped (permanent): ${taskId}`); }
      // retryable failure: leave the file for the next flush
    });
  }
}

function shipToDashboard(rec, attack) {
  if (!DASH_ON) return;
  const doc = JSON.stringify({
    '@timestamp': rec.received,
    task_id:  rec.task_id,
    node_id:  rec.node_id,
    status:   rec.status,
    origin:   reportOrigin(rec.task_id),
    ...dispatchMeta(rec.task_id),   // rule_names, severity (when available)
    ...(attack ? { attack } : {}),  // MITRE ATT&CK tactics/techniques (when mapped)
    findings: rec.findings,
    findings_preview: rec.findings.replace(/\s+/g, ' ').slice(0, 300),
    ingest:   'report-sink',
  });
  flushPending();   // retry anything that failed while the SIEM was offline
  // idempotent: task_id is the document id, so a re-submit updates in place.
  putDoc(rec.task_id, doc, (ok, retryable) => {
    if (ok) dropPending(rec.task_id);            // in case a prior attempt had queued it
    else if (retryable) enqueuePending(rec.task_id, doc);
    else console.error(`dashboard index dropped (permanent): ${rec.task_id}`);
  });
}

function createMcpServer() {
  const mcp = new McpServer({ name: 'report-sink', version: '1.0.0' });

  mcp.tool(
    'submit_report',
    'Submit a completed investigation report to the orchestrator.',
    {
      task_id:   z.string(),
      node_id:   z.string(),
      status:    z.string(),   // complete | escalation | failed
      findings:  z.string(),   // the report body
    },
    async ({ task_id, node_id, status, findings }) => {
      const rec = { task_id, node_id, status, findings,
                    received: new Date().toISOString() };
      fs.writeFileSync(`${SPOOL}/${task_id}.json`,
                       JSON.stringify(rec, null, 2));
      // Ack the node immediately; enrich + ship off the response path so the
      // ATT&CK agent turn never blocks the node's submit. Spool is the source
      // of truth and is already written.
      if (ATTACK_MAP_ON) {
        mapAttack(rec).then((attack) => {
          console.log(attack
            ? `attack-map: ${rec.task_id} -> ${attack.techniques.length} technique(s), ${attack.tactics.length} tactic(s)`
            : `attack-map: ${rec.task_id} -> no techniques (shipping without attack fields)`);
          shipToDashboard(rec, attack);
        });
      } else {
        shipToDashboard(rec, null);   // best-effort; spool remains the source of truth
      }
      return { content: [{ type: 'text',
               text: `stored ${task_id}` }] };
    }
  );

  return mcp;
}

const app = express();
app.use(express.json());
app.use((req, res, next) => {
  const auth = req.header('authorization') || '';
  if (auth !== `Bearer ${TOKEN}`) return res.sendStatus(401);
  next();
});
app.all('/mcp', async (req, res) => {
  try {
    const mcp = createMcpServer();
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
    res.on('close', () => { transport.close(); mcp.close(); });
    await mcp.connect(transport);
    await transport.handleRequest(req, res, req.body);
  } catch (err) {
    console.error('MCP request error:', err);
    if (!res.headersSent) {
      res.status(500).json({ jsonrpc: '2.0',
        error: { code: -32603, message: 'Internal server error' }, id: null });
    }
  }
});
// Exported for tests; the dashboard retry/backfill logic is unit-testable
// without the TLS/MCP server (which the guard below skips under REPORT_SINK_NO_LISTEN).
export { shipToDashboard, flushPending, enqueuePending, putDoc };

if (process.env.REPORT_SINK_NO_LISTEN !== '1') {
  const TLS = process.env.REPORT_TLS_DIR || '/etc/openclaw/mcp-tls';
  https.createServer({
    key:  fs.readFileSync(path.join(TLS, 'orchestrator.key')),
    cert: fs.readFileSync(path.join(TLS, 'orchestrator.crt')),
    ca:   fs.readFileSync(path.join(TLS, 'ca.crt')),
    requestCert: true, rejectUnauthorized: true,
  }, app).listen(8770, () => console.log('report-sink on :8770'));
}
