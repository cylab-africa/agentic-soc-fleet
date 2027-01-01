// Bounded, read-only investigation of one directive on a Linux or macOS node.
//
// Started by the poll client (transport/node/poll-client.js), one
// process per directive. Replaces the OpenClaw agent: the model chooses from
// a closed set of typed, read-only collection tools (tools-linux.js or
// tools-macos.js); this script runs them with a timeout, records each result
// under a query ID (Q1, Q2...), keeps the model's case file between steps, and
// ends with a finding whose evidence must cite query IDs that ran and
// returned data. The model never gets a shell.
//
// Same behavior and report format as the Windows loop
// (transport/windows/investigate-node.ps1); both read their
// instructions and control tools from loop-spec.json.
//
// Usage: node investigate-node.js --job <job.json>
//   job.json: {id, directive, queue_context, report_file, status_file}
// Settings: /etc/agentic-fleet/node.env (KEY=VALUE; FLEET_NODE_ENV overrides
// the path), then the environment. Secrets: /etc/agentic-fleet/secrets
// (FLEET_SECRETS_DIR). Writes the status file first, then the report.

import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { modelSettings, callModel } from './model.js';
import { checkArgs } from './tools-common.js';
import { toCsv, rawCsv, digestCsv } from './result-digest.js';
import { installTimes, installLines } from './install-times.js';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const started = Date.now();
const argJob = process.argv.indexOf('--job');
if (argJob === -1 || !process.argv[argJob + 1]) { console.error('usage: investigate-node.js --job <job.json>'); process.exit(2); }
const job = JSON.parse(fs.readFileSync(process.argv[argJob + 1], 'utf8'));
const taskId = String(job.id);
let hostName = process.env.NODE_ID || os.hostname();

function writeResult(status, text) {
  fs.writeFileSync(job.status_file, status, { mode: 0o600 });
  const tmp = `${job.report_file}.tmp`;
  fs.writeFileSync(tmp, text, { mode: 0o600 });
  fs.renameSync(tmp, job.report_file);
}
const log = (msg) => console.log(`${new Date().toISOString().replace(/\.\d+Z$/, 'Z')} task ${taskId}: ${msg}`);

// Any unexpected error still produces a report, so the analyst sees why.
process.on('uncaughtException', (e) => {
  const why = e && e.message ? e.message : String(e);
  console.error(`task ${taskId}: internal error: ${e && e.stack ? e.stack : why}`);
  try { writeResult('failed', `FAILED: the node investigation on ${hostName} for task ${taskId} stopped on an internal error: ${why}`); } catch { /* */ }
  process.exit(1);
});
process.on('unhandledRejection', (e) => { throw e; });

// ------------------------------------------------------------------ settings

const DEFAULTS = {
  NODE_HOSTNAME: '', LLM_BACKEND: 'ollama', LLM_URL: '', LLM_MODEL: '', LLM_CA_CERT: '', LLM_TIMEOUT: 0,
  LLM_MAX_TOKENS: 16000, OLLAMA_NUM_CTX: 32768, NODE_MAX_STEPS: 8, NODE_MAX_TOOL_CALLS: 24, NODE_CALLS_PER_STEP: 4,
  NODE_TOOL_TIMEOUT: 60, NODE_DEADLINE_MIN: 25, NODE_RESULT_CHARS: 12000, NODE_RECENT_CHARS: 40000, NODE_MAX_ROWS: 200,
  NODE_DEPLOYMENT_CONTEXT: 'on',
};
function readEnvFile(p) {
  const out = {};
  let t; try { t = fs.readFileSync(p, 'utf8'); } catch { return out; }
  for (const line of t.split('\n')) {
    const m = /^\s*([A-Z][A-Z0-9_]*)\s*=\s*(.*?)\s*$/.exec(line);
    if (m) out[m[1]] = m[2].replace(/^(['"])(.*)\1$/, '$2');
  }
  return out;
}
const cfg = { ...DEFAULTS, ...readEnvFile(process.env.FLEET_NODE_ENV || '/etc/agentic-fleet/node.env') };
for (const k of Object.keys(DEFAULTS)) if (process.env[k] !== undefined && k !== 'NODE_HOSTNAME') cfg[k] = process.env[k];
// The SIEM host name; report-client.js sends NODE_ID, so prefer the same.
hostName = cfg.NODE_HOSTNAME || process.env.NODE_ID || hostName;
const SECRETS = process.env.FLEET_SECRETS_DIR || '/etc/agentic-fleet/secrets';
const readSecret = (n) => { try { return fs.readFileSync(path.join(SECRETS, n), 'utf8').trim() || null; } catch { return null; } };

const platform = process.platform;
const toolsFile = process.env.FLEET_TOOLS_MODULE || path.join(HERE, platform === 'darwin' ? 'tools-macos.js' : 'tools-linux.js');
let spec, model, T;
try {
  if (platform !== 'linux' && platform !== 'darwin' && !process.env.FLEET_TOOLS_MODULE) throw new Error(`unsupported platform ${platform}`);
  spec = JSON.parse(fs.readFileSync(path.join(HERE, 'loop-spec.json'), 'utf8'));
  model = modelSettings(cfg, readSecret, { tlsDir: process.env.MCP_TLS_DIR || path.join(path.dirname(SECRETS), 'mcp-tls') });
  T = await import(toolsFile);
} catch (e) {
  log(`cannot start: ${e.message}`);
  writeResult('failed', `FAILED: node ${hostName} could not run the investigation for task ${taskId}: ${e.message}\n` +
    'Check the model settings in /etc/agentic-fleet/node.env and the secrets folder on this node.');
  process.exit(1);
}

const clamp = (v, lo, hi) => Math.max(lo, Math.min(hi, Number(v) || 0));
const maxSteps = clamp(cfg.NODE_MAX_STEPS, 2, 20);
const maxCalls = clamp(cfg.NODE_MAX_TOOL_CALLS, 1, 80);
const perStep = clamp(cfg.NODE_CALLS_PER_STEP, 1, 8);
const toolTimeoutMs = Math.max(5, Number(cfg.NODE_TOOL_TIMEOUT) || 60) * 1000;
const deadline = started + Math.max(2, Number(cfg.NODE_DEADLINE_MIN) || 25) * 60000;
const resultChars = Math.max(1000, Number(cfg.NODE_RESULT_CHARS) || 12000);
// NODE_DEPLOYMENT_CONTEXT=off leaves the description of this host's own fleet
// software out of the prompt (for example to measure what it changes).
const deploymentContext = !/^(0|off|false|no)$/i.test(String(cfg.NODE_DEPLOYMENT_CONTEXT ?? 'on').trim());
// NODE_FIRST_ROUND=off skips the fixed opening queries (loop-spec first_round)
// that otherwise run in code before the first model call.
const firstRound = !/^(0|off|false|no)$/i.test(String(cfg.NODE_FIRST_ROUND ?? 'on').trim());
let firstRoundNote = '';
const recentChars = Math.max(4000, Number(cfg.NODE_RECENT_CHARS) || 40000);
const maxRows = clamp(cfg.NODE_MAX_ROWS || 200, 10, 1000);
const FAILED_HINT = 'A failed query is not evidence of absence. Retry it narrower, or say the point could not be checked.';

const collectDecl = Object.entries(T.TOOLS).map(([name, t]) => ({ name, description: t.description, parameters: t.parameters }));
const controlDecl = spec.control_tools;
// os.release() on macOS is the Darwin kernel version (25.6.0 on macOS 26.x),
// so the product version comes from sw_vers.
const platformName = platform === 'darwin' ? (() => {
  try {
    const v = execFileSync('sw_vers', ['-productVersion'], { encoding: 'utf8', timeout: 5000 }).trim();
    return `macOS ${v} (Darwin ${os.release()})`;
  } catch { return `macOS (Darwin ${os.release()})`; }
})() : (() => {
  const m = /^PRETTY_NAME="?([^"\n]*)/m.exec((() => { try { return fs.readFileSync('/etc/os-release', 'utf8'); } catch { return ''; } })());
  return m ? m[1] : `Linux ${os.release()}`;
})();

// One pass, so text inserted for one placeholder is never expanded again.
const fill = (tpl, values) => tpl.replace(/\{(\w+)\}/g, (m, k) => (k in values ? String(values[k]) : m));
// What this host's own fleet software is, from the footprint list installed
// with this code and this node's settings and certificate, so the model does
// not report the fleet's own services as unexplained persistence.
function selfContext() {
  if (!deploymentContext) return '';
  let orchestrator = 'at an unknown address', enrolledAt = 'an unknown time', items = [];
  try {
    const u = new URL(cfg.POLL_URL || process.env.POLL_URL || '');
    orchestrator = `${u.hostname} (poll on tcp ${u.port || 443})`;
  } catch { /* settings without a poll URL */ }
  try {
    const tls = cfg.MCP_TLS_DIR || process.env.MCP_TLS_DIR || '/etc/agentic-fleet/mcp-tls';
    const cert = new crypto.X509Certificate(fs.readFileSync(path.join(tls, 'node.crt')));
    enrolledAt = new Date(cert.validFrom).toISOString().replace(/\.\d+Z$/, 'Z');
  } catch { /* not enrolled yet, or the certificate is unreadable */ }
  try {
    const fp = JSON.parse(fs.readFileSync(path.join(HERE, 'fleet-footprint.json'), 'utf8'));
    items = (fp.nodes || {})[platform === 'darwin' ? 'macos' : 'linux'] || [];
  } catch { /* an older bundle without the footprint list */ }
  const footprint = items.length ? items.map(x => `- ${x}`).join('\n')
    : `- its code in ${HERE}, its settings in /etc/agentic-fleet, and its poll client service`;
  const installs = installLines(installTimes()).join('\n') || '- not recorded (installed before the installer kept these times)';
  return fill((spec.self_context || ['{footprint}']).join('\n'), { orchestrator, enrolled_at: enrolledAt, footprint, installs });
}
const system = fill(spec.system_prompt.join('\n'), { host: hostName, platform: platformName, calls_per_step: perStep,
                                                     self_context: selfContext() });

// ------------------------------------------------------------------ tool running

// Where a digested result's full CSV is kept: next to the job file, root or
// SYSTEM only, removed with the job's other files.
function saveFull(q, rows) {
  try {
    const file = path.join(path.dirname(process.argv[argJob + 1]), `${job.id || 'job'}-${q.id}.csv`);
    fs.writeFileSync(file, rawCsv(rows) + '\n', { mode: 0o600 });   // full, untruncated evidence
    return file;
  } catch { return null; }
}

const evidence = [];
let caseFile = {};
let toolCalls = 0, tokens = 0, cacheRead = 0, cacheWrite = 0;

// A query the investigation already ran, by tool and arguments (key order
// ignored). A repeat is not run again: it would spend a call on a result the
// model already has (or, for a failed query, the same failure).
const canon = (v) => (Array.isArray(v) ? `[${v.map(canon).join(',')}]`
  : v && typeof v === 'object' ? `{${Object.keys(v).sort().map(k => `${JSON.stringify(k)}:${canon(v[k])}`).join(',')}}`
  : JSON.stringify(v ?? null));
const ran = new Map();
const repeats = [];
const queryKey = (tool, args) => `${tool} ${canon(args ?? {})}`;
// The same query apart from its row limit. When an earlier run returned all
// of its rows, a different limit is a repeat too.
const ranComplete = new Map();
const filterKey = (tool, args) => {
  const { limit, ...filters } = (args && typeof args === 'object' && !Array.isArray(args)) ? args : {};
  return `${tool} ${canon(filters)}`;
};
const earlierRun = (tool, args) => ran.get(queryKey(tool, args)) || ranComplete.get(filterKey(tool, args));

async function addEvidence(step, tool, args) {
  const q = { id: `Q${evidence.length + 1}`, step, tool, args: JSON.stringify(args ?? {}), rows: 0, error: null, text: '',
              complete: false };
  toolCalls++;
  try {
    const a = checkArgs(T.TOOLS[tool], args, { maxRows, pathRe: T.PATH_RE });
    let timer;
    const rowsAll = await Promise.race([
      T.collect(tool, a),
      new Promise((_, rej) => { timer = setTimeout(() => rej(new Error(`timed out after ${toolTimeoutMs / 1000} seconds`)), toolTimeoutMs); }),
    ]).finally(() => clearTimeout(timer));
    const all = Array.isArray(rowsAll) ? rowsAll : [];
    const more = all.length > a.limit;
    const rows = all.slice(0, a.limit);
    q.rows = rows.length;
    let body = rows.length ? toCsv(rows) : '(no rows)';
    const cut = body.length > resultChars;
    if (cut) body = digestCsv(rows, resultChars, saveFull(q, rows));
    if (more) body += '\n(more rows exist: narrow the filters or the time window)';
    q.text = `${q.id} ${tool} ${q.args} -> ${q.rows} row${q.rows === 1 ? '' : 's'}\n${body}`;
    // Every matching row fit and was shown, so the same filters with any
    // other limit cannot return anything new.
    q.complete = !more && !cut;
  } catch (e) {
    const msg = String(e && e.message ? e.message : e).replace(/\s+/g, ' ').slice(0, 300);
    q.error = msg;
    q.text = `${q.id} ${tool} ${q.args} -> QUERY FAILED: ${msg}. ${FAILED_HINT}`;
  }
  evidence.push(q);
  ran.set(queryKey(tool, args), q);
  if (q.complete) ranComplete.set(filterKey(tool, args), q);
  log(`${q.id} ${tool} -> ${q.error ? `failed: ${q.error}` : `${q.rows} rows`}`);
}

const outcome = (e) => (e.error ? `FAILED: ${e.error}` : `${e.rows} row${e.rows === 1 ? '' : 's'}`);

function stepPrompt(step, mode, nudge) {
  const queries = evidence.map(e => `${e.id} ${e.tool} ${e.args} -> ${outcome(e)}`).join('\n') || 'none yet';
  const recent = []; let used = 0;
  for (let i = evidence.length - 1; i >= 0; i--) {
    const e = evidence[i];
    if (e.step < step - 2 || used + e.text.length > recentChars) break;
    recent.unshift(e.text); used += e.text.length;
  }
  // {cache_break} splits the prompt into its stable start (host, directive,
  // queue context) and the step's state, so the start can be cached.
  return fill(spec.step_prompt.join('\n'), {
    cache_break: CACHE_BREAK, first_round: firstRoundNote, host: hostName, step, max_steps: maxSteps, tool_calls: toolCalls, max_tool_calls: maxCalls,
    minutes_left: Math.max(0, Math.floor((deadline - Date.now()) / 60000)), now: new Date().toISOString().replace(/\.\d+Z$/, 'Z'),
    directive: String(job.directive ?? ''), queue_context: String(job.queue_context ?? ''),
    case_file: Object.keys(caseFile).length ? JSON.stringify(caseFile) : 'empty',
    queries, latest: recent.join('\n\n') || 'none yet', nudge, instruction: fill(spec.instructions[mode], { calls_per_step: perStep }) })
    .split(CACHE_BREAK).map((x, i, all) => (i < all.length - 1 ? x + '\n' : x));
}
const CACHE_BREAK = '\u0000cache-break\u0000';

// ------------------------------------------------------------------ the loop

// The first evidence round: queries almost every investigation starts with,
// run before the first model call so the model starts from their results.
if (firstRound) {
  const ids = [];
  for (const f of spec.first_round || []) {
    if (!T.TOOLS[f.tool] || toolCalls >= maxCalls) continue;
    await addEvidence(0, f.tool, f.args || {});
    ids.push(evidence[evidence.length - 1].id);
  }
  if (ids.length) firstRoundNote = fill(spec.first_round_note || '{ids} were run before step 1.', { ids: ids.join(', ') });
}

let final = null, endReason = 'the step limit was reached';
let mode = 'normal', nudge = '', empty = 0, step = 0;
const modelTimeout = model.timeout;
log(`investigating with ${model.backend}/${model.model}`);
while (step < maxSteps || mode === 'finish') {
  step++;
  if ((mode === 'normal' || mode === 'query') &&
      (step >= maxSteps || toolCalls >= maxCalls || empty >= 2 || Date.now() + 180000 > deadline)) {
    mode = 'final';
    // Used only if the model then gives no assessment
    endReason = empty >= 2 ? 'the model stopped calling tools' : toolCalls >= maxCalls ? 'the query limit was reached'
      : step >= maxSteps ? 'the step limit was reached' : 'the time limit was near';
  }
  const offered = { normal: [...collectDecl, ...controlDecl], query: [...collectDecl, ...controlDecl.filter(t => t.name === 'finish_investigation')],
                    final: controlDecl, finish: controlDecl.filter(t => t.name === 'finish_investigation') }[mode];
  const prompt = stepPrompt(step, mode, nudge);
  nudge = '';
  // No model call may outlast the investigation's deadline.
  model.timeout = Math.floor(Math.max(60, Math.min(modelTimeout, (deadline - Date.now()) / 1000)));
  let reply = null, modelError = '';
  for (let attempt = 1; attempt <= 2 && !reply; attempt++) {
    try { reply = await callModel(model, system, prompt, offered, true); }
    catch (e) {
      log(`step ${step} model call failed (attempt ${attempt}): ${e.message}`);
      if (attempt === 2) modelError = e.message; else await new Promise(r => setTimeout(r, 10000));
    }
  }
  if (!reply) { endReason = `the model failed: ${modelError}`; break; }
  tokens += reply.tokens; cacheRead += reply.cacheRead || 0; cacheWrite += reply.cacheWrite || 0;
  if (!reply.calls.length) {
    empty++; nudge = spec.nudges.no_calls;
    if (mode === 'final') mode = 'finish'; else if (mode === 'finish') break;
    continue;
  }
  empty = 0;
  const offeredNames = offered.map(t => t.name);
  const unknown = [], repeated = []; let queried = 0, updated = false;
  for (const c of reply.calls) {
    if (!offeredNames.includes(c.name)) { unknown.push(c.name); continue; }
    if (c.name === 'update_case_file') {
      caseFile = {};
      for (const k of ['timeline', 'indicators', 'open_questions', 'notes']) if (c.args && k in c.args) caseFile[k] = c.args[k];
      updated = true;
    } else if (c.name === 'finish_investigation') {
      final = c.args || {};
    } else if (earlierRun(c.name, c.args)) {
      const e = earlierRun(c.name, c.args);
      if (!repeated.includes(e)) repeated.push(e);
      repeats.push(e.id);
      log(`step ${step}: ${c.name} repeats ${e.id}; not run again`);
    } else if (queried < perStep && toolCalls < maxCalls) {
      await addEvidence(step, c.name, c.args);
      queried++;
    }
  }
  if (unknown.length) nudge = fill(spec.nudges.unknown_tool, { names: unknown.join(', ') });
  if (repeated.length) {
    nudge += fill(spec.nudges.repeated_query, { queries: repeated.map(e => `${e.tool} ${e.args} = ${e.id}`).join('; '),
                                                results: repeated.map(e => e.text).join('\n\n') });
  }
  if (final) { endReason = 'finished'; break; }
  if (mode === 'final' || mode === 'finish') { if (mode === 'finish') break; mode = 'finish'; continue; }
  mode = updated && queried === 0 ? 'query' : 'normal';
  if (Date.now() > deadline) { endReason = 'the time limit was reached'; mode = 'finish'; }
}

// ------------------------------------------------------------------ the report

const valid = new Set(evidence.filter(e => !e.error).map(e => e.id));
const warnings = [];
if (repeats.length) {
  warnings.push(`${repeats.length} repeated quer${repeats.length === 1 ? 'y was' : 'ies were'} not run again (same as ${[...new Set(repeats)].join(', ')}).`);
}
// Query IDs (Q1, Q2, ...) cited in a field. Models sometimes write prose there
// ("Q3: logons from ..."), so only the IDs are taken; the rest of the text is
// ignored. An ID that did not run or failed is removed and reported.
function cited(ids, where) {
  const good = [], bad = [];
  let text = false;
  for (const i of Array.isArray(ids) ? ids : [ids]) {
    const str = String(i ?? '');
    if (str.trim()) text = true;
    for (const m of str.toUpperCase().matchAll(/\bQ(\d{1,4})\b/g)) {
      const s = `Q${Number(m[1])}`;
      if (valid.has(s)) { if (!good.includes(s)) good.push(s); } else if (!bad.includes(s)) bad.push(s);
    }
  }
  if (bad.length) warnings.push(`${where} cited ${bad.join(', ')}, which did not run or failed; removed.`);
  else if (text && !good.length) warnings.push(`${where} cites no query by its ID.`);
  return good;
}
// The items of a list field. Some models send an array argument as a
// JSON-encoded string, sometimes with stray characters after it; it is
// decoded, not printed raw (and not dropped, for lists of objects).
const arr = (v) => {
  if (typeof v === 'string') {
    const t = v.trim();
    if (t.startsWith('[')) {
      for (const s of [t, t.slice(0, t.lastIndexOf(']') + 1)]) {
        try { const p = JSON.parse(s); if (Array.isArray(p)) return p; } catch { /* next candidate */ }
      }
    }
  }
  return Array.isArray(v) ? v : v == null || v === '' ? [] : [v];
};
const isObj = (v) => v && typeof v === 'object' && !Array.isArray(v);

const L = [`Node investigation report: ${hostName}`, `Task: ${taskId}`];
let status = 'complete';
if (final) {
  const verdict = final.verdict || 'inconclusive', conf = final.confidence || 'low';
  status = final.status === 'escalation' ? 'escalation' : 'complete';
  L.push(`Verdict: ${verdict} (confidence ${conf})`, `Status: ${status}`, '', 'Summary', String(final.summary ?? ''), '', 'Findings');
  let n = 0;
  for (const f of arr(final.findings)) {
    if (!isObj(f)) continue;
    n++;
    const c = cited(f.evidence, `Finding ${n}`);
    L.push(`- ${f.statement ?? ''}${c.length ? ` [${c.join(', ')}]` : ' [no valid evidence cited]'}`);
  }
  if (!n) L.push('- none recorded');
} else {
  status = endReason.startsWith('the model failed') && !evidence.length ? 'failed' : 'escalation';
  L.push('Verdict: none (the investigation ended without a final assessment)', `Status: ${status}`, '', 'Summary',
         `The node investigation ended because ${endReason}, before the model gave a final assessment. ` +
         'The case file and queries below are what it collected; an analyst needs to review them.');
}
// An entry that cites no query says so, as findings do, instead of printing [].
const citeTag = (c) => (c.length ? ` [${c.join(', ')}]` : ' [no query cited]');
// Timeline in time order: entries whose time does not parse go last, in the
// order the model gave them.
const tl = arr(caseFile.timeline).filter(isObj).map((t, i) => ({ t, i, ms: Date.parse(t.time) }))
  .sort((a, b) => (Number.isNaN(a.ms) - Number.isNaN(b.ms)) || (a.ms - b.ms) || (a.i - b.i)).map(x => x.t);
if (tl.length) { L.push('', 'Timeline (case file)'); tl.forEach((t, i) => L.push(`- ${t.time ?? ''} ${t.event ?? ''}${citeTag(cited(t.evidence, `Timeline entry ${i + 1}`))}`)); }
const ind = arr(caseFile.indicators).filter(isObj);
if (ind.length) { L.push('', 'Indicators (case file)'); ind.forEach((t, i) => L.push(`- ${t.type ?? ''}: ${t.value ?? ''}${citeTag(cited(t.evidence, `Indicator ${i + 1}`))}`)); }
for (const [items, title] of [[final && final.not_determined, 'Could not determine'],
                              [final && final.recommended_actions, 'Recommended actions (for the analyst; nothing was changed on this host)'],
                              [caseFile.open_questions, 'Open questions (case file)']]) {
  const xs = arr(items);
  if (xs.length) { L.push('', title); for (const x of xs) L.push(`- ${typeof x === 'string' ? x : JSON.stringify(x)}`); }
}
if (caseFile.notes) L.push('', 'Notes (case file)', String(caseFile.notes));
L.push('', 'Queries', ...(evidence.length ? evidence.map(e => `${e.id} ${e.tool} ${e.args} -> ${outcome(e)}`) : ['none']));
const failed = evidence.filter(e => e.error);
if (failed.length) warnings.push(`${failed.length} quer${failed.length === 1 ? 'y' : 'ies'} failed (${failed.map(e => e.id).join(', ')}): what they would have shown was not checked.`);
if (warnings.length) L.push('', 'Check', ...warnings.map(w => `- ${w}`));
const secs = Math.round((Date.now() - started) / 1000);
L.push('', `Engine: AI Fleet node loop (Node.js ${process.version}, ${platformName}, uid ${process.getuid()}); model ${model.backend}/${model.model}; ` +
  (deploymentContext ? '' : 'deployment context off (NODE_DEPLOYMENT_CONTEXT); ') +
  `${step} step(s), ${evidence.length} quer${evidence.length === 1 ? 'y' : 'ies'}, about ${tokens} tokens (cache read ${cacheRead}, written ${cacheWrite}), ${secs} s; ended: ${endReason}. ` +
  'Read-only collection; nothing on this host was changed.');

writeResult(status, L.join('\n'));
log(`report written (${status}, ${endReason}, ${evidence.length} queries, ${secs} s)`);
process.exit(0);
