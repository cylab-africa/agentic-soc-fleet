#!/usr/bin/env node
// Local end-to-end check of the model relay (Linux and macOS). Runs the real
// poll server and relay, report sink, poll client, investigation loop and
// report client on this computer, over mutual TLS with throwaway certificates.
//
//   node relay-check.mjs                  a stand-in model; needs no key, sends nothing out
//   node relay-check.mjs --deepseek       two investigations with DeepSeek (costs a little)
//
// Options: --out DIR (results; default ./relay-check-results), --deps DIR (a
// node_modules folder with this package's dependencies; default transport/node_modules),
// --model NAME (DeepSeek model; default deepseek-flash).
//
// The DeepSeek key comes from DEEPSEEK_API_KEY or a hidden prompt, never the
// command line. Only the relay gets it, in a temporary file (mode 600) that is
// deleted at the end. In that mode the host is invented (invented-host.mjs),
// placeholders are on, and every request passes a check here first: one that
// holds this computer's user, name or addresses is stopped. DeepSeek does see
// this computer's OS version, which the loop puts in its prompt.
//
// The servers listen on 127.0.0.1 only. Everything lives in one temporary
// folder, removed at the end; a run that was cut off is cleaned up by the next.

import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { openState, upsertBinding, enqueueDirective, ledgerAppend, queueDepth } from '../../common/state.js';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const T = path.resolve(HERE, '..', '..');
const args = process.argv.slice(2);
const opt = (name, def) => { const i = args.indexOf(`--${name}`); return i === -1 ? def : args[i + 1]; };
const REAL = args.includes('--deepseek');
const MODEL = opt('model', 'deepseek-flash');
const OUT = path.resolve(opt('out', 'relay-check-results'));
const MAX_CALLS = 45, MAX_TOKENS = 700000;      // for a DeepSeek run, both investigations together
const D = path.join(fs.realpathSync(os.tmpdir()), `agentic-relay-check-${process.getuid()}`);
const MARK = path.join(D, '.relay-check');
const stop = (msg) => { console.error(msg); process.exit(2); };
if (args.some(a => /^sk-/.test(a))) stop('Do not put the key on the command line: it stays in the shell history. Replace that key, and use the hidden prompt.');

let deps = opt('deps', path.join(T, 'node_modules'));
if (!fs.existsSync(path.join(deps, 'express')) || !fs.existsSync(path.join(deps, '@modelcontextprotocol')))
  stop(`The transport packages are not in ${deps}.\nRun "npm install" in ${T}, or pass --deps <node_modules folder>.`);
deps = path.resolve(deps);

const children = new Set();
let db = null, KEY = '';
// The poll client starts investigations detached, so they outlive it. Left
// running, one from a cut-off run would write its report into the next run's
// folder. Only programs run from this script's own folder are ended.
function endLeftovers() {
  for (const pid of spawnSync('pgrep', ['-f', `${D}/code/`], { encoding: 'utf8' }).stdout.split(/\s+/).filter(Boolean).map(Number))
    if (pid !== process.pid) { try { process.kill(pid, 'SIGKILL'); } catch { /* gone */ } }
}
function cleanUp() {
  for (const c of children) { try { c.kill('SIGKILL'); } catch { /* gone */ } }
  endLeftovers();
  try { db?.close(); } catch { /* */ }
  try { if (fs.existsSync(MARK)) fs.rmSync(D, { recursive: true, force: true }); } catch { /* */ }
}
for (const s of ['SIGINT', 'SIGTERM', 'SIGHUP']) process.on(s, () => { cleanUp(); console.error('\nstopped and cleaned up'); process.exit(130); });

function askHidden(q) {
  if (!process.stdin.isTTY) stop('No DEEPSEEK_API_KEY, and no terminal to ask for it. Run this in your own terminal.');
  return new Promise((resolve) => {
    let v = '';
    process.stdout.write(q);
    process.stdin.setRawMode(true); process.stdin.resume(); process.stdin.setEncoding('utf8');
    const on = (chunk) => {
      for (const ch of chunk) {
        if (ch === '\u0003') { process.stdin.setRawMode(false); cleanUp(); console.log(); process.exit(130); }
        if (ch === '\r' || ch === '\n') {
          process.stdin.setRawMode(false); process.stdin.pause(); process.stdin.off('data', on); console.log();
          return resolve(v.trim());
        }
        if (ch === '\u007f') v = v.slice(0, -1); else if (ch >= ' ') v += ch;
      }
    };
    process.stdin.on('data', on);
  });
}

// ------------------------------------------------------------------ results
const results = [];
async function check(name, fn) {
  const t = Date.now();
  let ok = false, detail = '';
  try { detail = (await fn()) || ''; ok = true; } catch (e) { detail = String(e?.message || e); }
  results.push({ name, ok, detail, seconds: Math.round((Date.now() - t) / 1000) });
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? `\n      ${detail}` : ''}`);
}
const need = (cond, msg) => { if (!cond) throw new Error(msg); };
const sleep = (ms) => new Promise(r => setTimeout(r, ms));

// ------------------------------------------------------------------ the pieces
const ssl = (...a) => execFileSync('openssl', a, { stdio: 'pipe' });
const nodes = {};
function certificate(dir, base, cn, ca = 'ca') {
  fs.mkdirSync(dir, { recursive: true });
  const b = path.join(dir, base);
  ssl('req', '-newkey', 'rsa:2048', '-nodes', '-keyout', `${b}.key`, '-out', `${b}.csr`, '-subj', `/CN=${cn}`);
  fs.writeFileSync(`${b}.ext`, 'subjectAltName=DNS:localhost,IP:127.0.0.1\n');
  ssl('x509', '-req', '-in', `${b}.csr`, '-CA', path.join(D, `${ca}.crt`), '-CAkey', path.join(D, `${ca}.key`),
      '-set_serial', String(crypto.randomInt(1, 2 ** 40)), '-days', '1', '-extfile', `${b}.ext`, '-out', `${b}.crt`);
  fs.copyFileSync(path.join(D, 'ca.crt'), path.join(dir, 'ca.crt'));
  return new crypto.X509Certificate(fs.readFileSync(`${b}.crt`)).fingerprint256.replace(/:/g, '').toLowerCase();
}
function addNode(name, { enrolled = true, ca = 'ca' } = {}) {
  const dir = path.join(D, 'nodes', name), tls = path.join(dir, 'mcp-tls');
  const fp = certificate(tls, 'node', name, ca);
  fs.mkdirSync(path.join(dir, 'secrets'), { recursive: true });
  fs.writeFileSync(path.join(tls, 'report-ingest.token'), 'relay-check-token');
  nodes[name] = { name, dir, tls, uid: `node-${name}` };
  if (enrolled) bind(name, fp);
  return nodes[name];
}
const bind = (name, fp) => upsertBinding(db, `node-${name}`, { hostname: name, cert_fingerprint: fp,
  registered_at: new Date().toISOString(), last_seen: new Date().toISOString() });

// The servers are the real ones. This preload only binds them to 127.0.0.1,
// prints the port, and ends them when this script ends, however it ends.
const PRELOAD = 'data:text/javascript,' + encodeURIComponent(`import net from 'node:net';
const listen = net.Server.prototype.listen;
net.Server.prototype.listen = function (p, ...a) {
  this.once('listening', () => console.log('LISTENING ' + this.address().address + ' ' + this.address().port));
  return listen.call(this, p, '127.0.0.1', ...a); };
process.stdin.on('end', () => process.exit(0)).resume();`);
let serverLog = '';
function server(file, env) {
  const p = spawn(process.execPath, ['--import', PRELOAD, path.join(D, 'code', file)],
    { env: { PATH: process.env.PATH, ...env }, stdio: ['pipe', 'pipe', 'pipe'] });
  children.add(p); p.on('exit', () => children.delete(p));
  return new Promise((resolve, reject) => {
    let mine = '';
    const on = (c) => { mine += c; serverLog += c; const m = mine.match(/LISTENING 127\.0\.0\.1 (\d+)/); if (m) resolve(Number(m[1])); };
    p.stdout.on('data', on); p.stderr.on('data', on);
    p.on('exit', (code) => reject(new Error(`${file} stopped (${code}): ${mine.slice(-800)}`)));
    setTimeout(() => reject(new Error(`${file} did not start: ${mine.slice(-800)}`)), 30000).unref();
  });
}
let pollPort, sinkPort, modelPort;
function nodeEnv(n, extra = {}) {
  fs.writeFileSync(path.join(n.dir, 'node.env'), `NODE_HOSTNAME=${n.name}\nNODE_ID=${n.name}\nLLM_BACKEND=fleet\n` +
    `POLL_URL=https://localhost:${pollPort}/poll\nMCP_TLS_DIR=${n.tls}\nNODE_DEADLINE_MIN=12\nREMEDIATION_ENABLED=false\n`);
  return { PATH: process.env.PATH, NODE_ID: n.name, FLEET_NODE_ENV: path.join(n.dir, 'node.env'), FLEET_SECRETS_DIR: path.join(n.dir, 'secrets'),
           MCP_TLS_DIR: n.tls, POLL_URL: `https://localhost:${pollPort}/poll`, REPORT_URL: `https://localhost:${sinkPort}/mcp`,
           TASK_SPOOL_DIR: path.join(n.dir, 'spool'), REMEDIATION_ENABLED: 'false', ...extra };
}
const invented = (scenario) => ({ FLEET_TOOLS_MODULE: path.join(D, 'code', 'tests', 'relay-check', 'invented-host.mjs'), INVENTED_SCENARIO: scenario });
function run(cmd, env) {
  return new Promise((resolve) => {
    const p = spawn(process.execPath, cmd, { env, stdio: ['ignore', 'pipe', 'pipe'] });
    children.add(p);
    let out = ''; p.stdout.on('data', c => { out += c; }); p.stderr.on('data', c => { out += c; });
    p.on('close', (code) => { children.delete(p); resolve({ code, out }); });
  });
}
// The whole way: queued on the orchestrator, fetched by the real poll client,
// investigated by the real loop, submitted by the real report client, acked.
async function investigate(n, id, directive, extra = {}, minutes = 5) {
  enqueueDirective(db, n.uid, id, directive);
  ledgerAppend(db, { event: 'enqueue', node_uid: n.uid, task_id: id });
  const env = nodeEnv(n, extra), poll = () => run([path.join(D, 'code', 'node', 'poll-client.js'), '--once'], env);
  const t = Date.now(), first = await poll();
  need(/dispatched directive/.test(first.out), `the node did not fetch the task: ${first.out.slice(-400)}`);
  const spool = path.join(n.dir, 'spool'), done = () => fs.readdirSync(spool).find(f => f.startsWith(id) && f.endsWith('.txt'));
  while (!done()) { need(Date.now() - t < minutes * 60000, `no report after ${minutes} minutes`); await sleep(500); }
  const second = await poll();
  const file = path.join(D, 'data', 'reports', `${id}.json`);
  need(fs.existsSync(file), `the report did not reach the orchestrator: ${second.out.slice(-400)}`);
  need(queueDepth(db, n.uid) === 0, 'the task is still in the queue after its report');
  const rec = JSON.parse(fs.readFileSync(file, 'utf8'));
  need(rec.node_uid === n.uid && rec.node_id === n.name, `the report is filed under ${rec.node_id}`);
  return { ...rec, seconds: Math.round((Date.now() - t) / 1000) };
}
const replies = [];
function askModel(n, body, { noCert = false } = {}) {
  const data = JSON.stringify(body);
  return new Promise((resolve) => {
    const r = https.request({ host: 'localhost', port: pollPort, path: '/model', method: 'POST', ca: fs.readFileSync(path.join(D, 'ca.crt')), agent: false,
      ...(noCert ? {} : { cert: fs.readFileSync(path.join(n.tls, 'node.crt')), key: fs.readFileSync(path.join(n.tls, 'node.key')) }),
      headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(data) } },
      (res) => { let b = ''; res.on('data', c => { b += c; }); res.on('end', () => { replies.push(b + JSON.stringify(res.headers)); resolve({ status: res.statusCode, body: b }); }); });
    r.on('error', (e) => resolve({ status: 0, body: e.code || e.message })); r.end(data);
  });
}
const PING = (word) => ({ system: 's', user: `[[${word}]]`, tools: [{ name: 'ping', description: 'p', parameters: { type: 'object', properties: {} } }], force: false });
const relayEnv = (o) => { const f = path.join(D, 'etc', 'model-relay.env'), t = `${f}.new`;
  fs.writeFileSync(t, Object.entries(o).map(([k, v]) => `${k}=${v}\n`).join('')); fs.renameSync(t, f); };
const section = (text, title) => text.split(`\n${title}\n`)[1]?.split('\n\n')[0] || '';

// Files under the test folder that hold the key, apart from the relay's own.
function keyIn(dir) {
  const hits = [];
  for (const f of fs.readdirSync(dir, { recursive: true, withFileTypes: true })) {
    if (!f.isFile()) continue;
    const p = path.join(f.parentPath ?? f.path, f.name);
    if (p === path.join(D, 'etc', 'model-relay.key') || p.startsWith(path.join(D, 'code') + path.sep)) continue;
    if (fs.readFileSync(p).includes(KEY)) hits.push(path.relative(D, p));
  }
  return hits;
}
async function keyStaysPut() {
  await check('the key is nowhere on the nodes, in the logs, the replies or the reports', async () => {
    const hits = keyIn(D);
    need(!hits.length, `found in ${hits.join(', ')}`);
    need(!serverLog.includes(KEY), 'found in the orchestrator log');
    need(!replies.some(r => r.includes(KEY)), 'found in a reply to a node');
    const secrets = Object.values(nodes).flatMap(n => fs.readdirSync(path.join(n.dir, 'secrets')));
    need(!secrets.length, `the nodes hold secrets: ${secrets.join(', ')}`);
    return `not found (${Object.keys(nodes).length} nodes searched)`;
  });
}

// ------------------------------------------------------------------ the stand-in model
// Speaks the same API as DeepSeek. A [[word]] in the directive picks its behavior.
const seen = [];                       // { mode, text, auth, choice }
const held = [];
function standIn(req, res) {
  let b = ''; req.on('data', c => { b += c; });
  req.on('end', () => {
    const q = JSON.parse(b), text = q.messages.map(m => m.content).join('\n');
    const mode = (text.match(/\[\[(\w+)\]\]/) || [])[1] || 'good';
    const before = seen.filter(s => s.mode === mode && s.choice !== 'required').length;
    seen.push({ mode, text, auth: req.headers.authorization, choice: q.tool_choice });
    const send = (code, body) => { res.writeHead(code, { 'Content-Type': 'application/json' }); res.end(typeof body === 'string' ? body : JSON.stringify(body)); };
    const say = (content, calls = []) => send(200, { choices: [{ message: { content, tool_calls: calls.map(([name, a], i) => ({ id: `c${i}`, type: 'function', function: { name, arguments: JSON.stringify(a) } })) } }],
                                                     usage: { prompt_tokens: 100, completion_tokens: 10 } });
    // DeepSeek refuses a forced tool call while it thinks; the relay must ask again
    if (q.tool_choice === 'required') return send(400, { error: { message: 'tool_choice is not supported in thinking mode' } });
    if (mode === 'down') return send(500, { error: { message: 'boom' } });
    if (mode === 'slow') return undefined;             // never answers; the relay gives up
    if (mode === 'notjson') return send(200, '<html>oops</html>');
    if (mode === 'chatter') return say('I think everything is fine.');
    if (mode === 'rogue') return say('', [['run_shell', { command: 'touch /tmp/should-not-exist' }]]);
    if (mode === 'hold') { held.push(() => say('ok')); return undefined; }
    if (mode === 'quick') return say('ok');
    if (mode === 'recover' && before === 0) return send(503, { error: { message: 'busy' } });
    const finish = (summary, evidence) => say('', [['finish_investigation', { verdict: 'benign', confidence: 'high', status: 'complete', summary, findings: [{ statement: 'A stand-in finding.', evidence }] }]]);
    if (mode === 'masked') {
      const ip = (text.match(/ESTABLISHED[^\n]*?(IP_\d+)[^\n]*?22[^\n]*?(IP_\d+)/) || text.match(/(IP_\d+)[^\n]*?(IP_\d+)/) || [])[2] || 'IP_1';
      if (!/Q4 network_connections/.test(text)) return say('', [['network_connections', { remote_address: ip }]]);
      return finish(`HOST_1 has a session with ${ip}.`, ['Q4']);
    }
    if (!/Q4 /.test(text)) return say('', [['list_processes', { limit: 5 }], ['file_info', { path: '/etc/hosts' }], ['update_case_file', { notes: 'stand-in note' }]]);
    return finish('A stand-in summary.', ['Q4', 'Q5']);
  });
}

// ------------------------------------------------------------------ the gate to DeepSeek
const calls = [];
let blocked = 0;
const mine = () => [os.userInfo().username, os.hostname(), os.hostname().split('.')[0], os.homedir(),
  ...Object.values(os.networkInterfaces()).flat().filter(a => a && !a.internal).map(a => a.address)].filter(x => x && x.length >= 4);
// For testing this script itself: a port on this computer in DeepSeek's place
const UPSTREAM = /^\d+$/.test(process.env.RELAY_CHECK_PORT || '') ? `http://127.0.0.1:${process.env.RELAY_CHECK_PORT}` : 'https://api.deepseek.com/v1';
function gate(req, res) {
  let b = ''; req.on('data', c => { b += c; });
  req.on('end', () => {
    const refuse = (code, message) => { blocked++; res.writeHead(code, { 'Content-Type': 'application/json' }); res.end(JSON.stringify({ error: { message } })); };
    const low = b.toLowerCase();
    if (mine().some(x => low.includes(x.toLowerCase()))) return refuse(403, 'stopped by relay-check: the request names this computer or its user');
    if (calls.length >= MAX_CALLS || calls.reduce((n, c) => n + c.tokens, 0) >= MAX_TOKENS) return refuse(403, 'stopped by relay-check: the limit for this test is used up');
    const c = { status: 0, ms: 0, tokens: 0, cached: 0, bytes: b.length, unmasked: /web01|db01|10\.44\.0\./.test(b), choice: JSON.parse(b).tool_choice };
    calls.push(c);
    const t = Date.now(), u = new URL(`${UPSTREAM}/chat/completions`);
    const up = (u.protocol === 'https:' ? https : http).request(u, { method: 'POST', headers: { 'Content-Type': 'application/json',
      Authorization: req.headers.authorization, 'Content-Length': Buffer.byteLength(b) } }, (r) => {
      let d = ''; r.on('data', x => { d += x; });
      r.on('end', () => {
        c.status = r.statusCode; c.ms = Date.now() - t;
        try { const g = JSON.parse(d).usage || {}; c.tokens = g.total_tokens || (g.prompt_tokens || 0) + (g.completion_tokens || 0); c.cached = g.prompt_cache_hit_tokens || g.prompt_tokens_details?.cached_tokens || 0; } catch { /* */ }
        res.writeHead(r.statusCode, { 'Content-Type': 'application/json' }); res.end(d);
        process.stdout.write(`      DeepSeek call ${calls.length}: HTTP ${c.status}, ${Math.round(c.ms / 1000)} s, ${c.tokens} tokens\n`);
      });
    });
    res.on('close', () => up.destroy());
    up.on('error', (e) => { if (!res.headersSent) refuse(502, `cannot reach DeepSeek: ${e.code || e.message}`); });
    up.end(b);
  });
}

// ------------------------------------------------------------------ the checks
async function withStandIn() {
  const settings = { LLM_BACKEND: 'deepseek', LLM_URL: `http://127.0.0.1:${modelPort}/v1`, LLM_MODEL: 'stand-in', LLM_TIMEOUT: 4 };
  relayEnv({ ...settings, LLM_PLACEHOLDERS: 'false' });
  for (const n of ['mac', 'web01', 'n1', 'n2', 'n3', 'n4', 'n5', 'n6']) addNode(n);
  addNode('stranger', { enrolled: false });
  addNode('forged', { enrolled: false, ca: 'other-ca' });
  console.log('Running. About a minute.\n');

  // Failures first and together, on their own nodes, with the invented host
  const failing = { n1: 'down', n2: 'slow', n3: 'notjson', n4: 'chatter', n5: 'rogue', n6: 'recover' };
  const runs = Object.fromEntries(Object.entries(failing).map(([n, mode]) =>
    [mode, investigate(nodes[n], `task-${mode}`, `Look at this host. [[${mode}]]`, invented('harmless')).catch(e => ({ error: e.message }))]));

  await check('a full investigation of this computer: task, model, read-only checks, report', async () => {
    const r = await investigate(nodes.mac, 'task-full', 'Look at this host.');
    need(r.status === 'complete' && /ended: finished/.test(r.findings), r.findings.slice(0, 400));
    need(/A stand-in finding\. \[Q4, Q5\]/.test(r.findings), `the finding lost its evidence: ${section(r.findings, 'Findings')}`);
    need(/model fleet\/orchestrator/.test(r.findings), 'the report does not name the relay as its model');
    return `${r.seconds} s; ${r.findings.match(/Q\d+ \w+ /g).length} queries. Its results stayed on this computer`;
  });
  await check('the relay, and only the relay, used the key', async () => {
    need(seen.length && seen.every(s => s.auth === `Bearer ${KEY}`), 'a request reached the model without the key');
    return `${seen.length} model requests so far, all with it`;
  });
  await check('a refused forced tool call is repeated as an optional one', async () => {
    const forced = seen.filter(s => s.choice === 'required').length;
    need(forced > 0 && seen.some(s => s.choice === 'auto'), `forced ${forced} times`);
    return `asked with force ${forced} time(s), then without`;
  });
  const ended = async (mode, re) => {
    const r = await runs[mode];
    need(!r.error, r.error);
    need(['escalation', 'failed'].includes(r.status), `status ${r.status}`);
    need(re.test(r.findings), section(r.findings, 'Summary'));
    return `"${r.status}" after ${r.seconds} s: ${section(r.findings, 'Summary').slice(0, 170)}`;
  };
  await check('the model is down: the analyst gets a report that says so', () => ended('down', /the model failed: .*the model provider returned HTTP 500/));
  await check('the model never answers: the relay gives up, and the node reports it', () => ended('slow', /the model failed: .*no reply from the model within 4 s/));
  await check('the model sends no JSON: the node reports it', () => ended('notjson', /the model failed: .*non-JSON/));
  await check('the model only chats: the node ends without a verdict', () => ended('chatter', /ended because the model stopped calling tools, before/));
  await check('the model asks for a command that does not exist: nothing is run', async () => {
    const d = await ended('rogue', /ended because the step limit was reached, before/);
    const r = await runs.rogue;
    need(!/run_shell/.test(section(r.findings, 'Queries')) && !fs.existsSync('/tmp/should-not-exist'), 'it was run');
    return d;
  });
  await check('one failed call: the node tries again and finishes', async () => {
    const r = await runs.recover;
    need(!r.error, r.error);
    need(r.status === 'complete' && /ended: finished/.test(r.findings), r.findings.slice(0, 400));
    need(seen.filter(s => s.mode === 'recover' && s.choice !== 'required').length === 3 && r.seconds >= 10, 'the failed call never happened');
    return `${r.seconds} s, with the 10 second wait before the second try`;
  });

  await check('a node without a valid, current certificate cannot use the model', async () => {
    const n = seen.length, got = {};
    got.stranger = await askModel(nodes.stranger, PING('quick'));
    got.forged = await askModel(nodes.forged, PING('quick'));
    got['no certificate'] = await askModel(nodes.n1, PING('quick'), { noCert: true });
    const old = { tls: path.join(D, 'nodes', 'n6-old') };
    fs.cpSync(nodes.n6.tls, old.tls, { recursive: true });
    bind('n6', certificate(nodes.n6.tls, 'node', 'n6'));
    got.replaced = await askModel(old, PING('quick'));
    need(got.stranger.status === 403 && got.replaced.status === 403 && got.forged.status === 0 && got['no certificate'].status === 0,
         JSON.stringify(got));
    need(seen.length === n, 'the model was asked anyway');
    const renewed = await askModel(nodes.n6, PING('quick'));
    need(renewed.status === 200, `the new certificate got ${renewed.status}`);
    return 'not enrolled: 403. Replaced: 403. Another CA, or none: no connection. The model was never asked';
  });
  await check('two calls at a time per node, and other nodes carry on', async () => {
    const n = held.length;
    const two = [askModel(nodes.n1, PING('hold')), askModel(nodes.n1, PING('hold'))];
    for (let i = 0; held.length < n + 2; i++) { need(i < 50, 'the two calls did not arrive'); await sleep(50); }
    const third = await askModel(nodes.n1, PING('quick')), other = await askModel(nodes.n2, PING('quick'));
    held.splice(0).forEach(f => f());
    const done = await Promise.all(two), again = await askModel(nodes.n1, PING('quick'));
    need(third.status === 429, `the third got ${third.status}`);
    need(other.status === 200 && again.status === 200 && done.every(d => d.status === 200), JSON.stringify([other, again, done].flat().map(x => x.status)));
    return 'third: 429. Another node at that moment: 200. The first node afterwards: 200';
  });
  await check('a bad request is refused before the model is asked', async () => {
    const n = seen.length;
    const bad = await askModel(nodes.n1, { system: 5 }), big = await askModel(nodes.n1, { ...PING('quick'), user: 'x'.repeat(5e6) });
    need(bad.status === 400 && big.status === 413 && seen.length === n, `${bad.status} ${big.status}`);
    return 'malformed: 400. Too large: 413';
  });
  await check('placeholders: the model sees stand-ins, the report has the real values', async () => {
    relayEnv(settings);       // on by default
    const from = seen.length;
    const r = await investigate(nodes.web01, 'task-masked', 'Look at web01 and at 10.44.0.55. [[masked]]', invented('compromised'));
    const texts = seen.slice(from).map(s => s.text).join('\n');
    need(r.status === 'complete', r.findings.slice(0, 400));
    const leak = texts.match(/.{0,60}(web01|10\.44\.0\.\d+).{0,30}/);
    need(!leak, `the model saw: ${leak?.[0]}`);
    need(/HOST_\d/.test(texts) && /IP_\d/.test(texts), 'no stand-ins were sent');
    need(texts.includes('203.0.113.77'), 'the public address should reach the model as it is');
    need(!/\b(IP|HOST)_\d/.test(r.findings), 'the report still has stand-ins');
    need(/web01 has a session with 10\.44\.0\.\d+/.test(r.findings), section(r.findings, 'Summary'));
    need(/Q4 network_connections \{"remote_address":"10\.44\.0\.\d+"\} -> [1-9]/.test(r.findings), 'the query did not get the real address back');
    return `sent as HOST_n and IP_n. User names are not hidden (known): ${texts.includes('jsmith') ? 'the invented one was sent' : 'not seen'}`;
  });
  await check('with the relay off, a node is told so', async () => {
    const f = path.join(D, 'etc', 'model-relay.env');
    fs.renameSync(f, `${f}.off`);
    const r = await askModel(nodes.n1, PING('quick'));
    fs.renameSync(`${f}.off`, f);
    need(r.status === 503 && /relays no model/.test(r.body), `${r.status} ${r.body}`);
    return '503';
  });
  await check('no node learns where the model provider is, not even from an error', async () => {
    const all = (await Promise.all(Object.values(runs))).map(r => r.findings || '').concat(replies).join('\n');
    const m = all.match(new RegExp(`.{0,40}127\\.0\\.0\\.1:${modelPort}.{0,30}`));
    need(!m, `a node was told: ${m?.[0]}`);
    need(!all.includes('boom') && /failed: .*boom/.test(serverLog) && serverLog.includes(`127.0.0.1:${modelPort}`), 'the details should be in the orchestrator log, and only there');
    return 'the details are in the orchestrator log only';
  });
  await keyStaysPut();
}

const TASKS = {
  compromised: 'An alert says that a program on web01 made an outbound connection to 203.0.113.77 about 90 minutes ago, soon after an SSH login from 10.44.0.55. Find out what the program is, how it got there and whether it is still running.',
  harmless: 'An alert says that a background program on db01 holds a long connection to 10.44.0.9 on port 8443. Find out what the program is and whether this is expected.',
};
async function withDeepSeek() {
  relayEnv({ LLM_BACKEND: 'deepseek', LLM_URL: `http://127.0.0.1:${modelPort}/v1`, LLM_MODEL: MODEL, LLM_TIMEOUT: 240, LLM_PLACEHOLDERS: 'true' });
  addNode('web01'); addNode('db01');
  console.log(`Two investigations of an invented host with ${MODEL}. A few minutes.\n`);
  const runs = { compromised: investigate(nodes.web01, 'ds-compromised', TASKS.compromised, invented('compromised'), 14).catch(e => ({ error: e.message })),
                 harmless: investigate(nodes.db01, 'ds-harmless', TASKS.harmless, invented('harmless'), 14).catch(e => ({ error: e.message })) };
  const reports = {};
  for (const [name, p] of Object.entries(runs)) {
    await check(`DeepSeek investigates the ${name} host through the relay`, async () => {
      const r = await p;
      need(!r.error, r.error);
      reports[name] = r.findings;
      need(/ended: finished/.test(r.findings), section(r.findings, 'Summary'));
      need(/\[Q\d/.test(section(r.findings, 'Findings')), 'no finding cites evidence');
      need(!/\b(IP|HOST)_\d/.test(r.findings), 'the report still has stand-ins');
      return `${r.seconds} s. ${r.findings.match(/^Verdict: .*/m)[0]} (for you to judge, not part of the check)`;
    });
  }
  await check('DeepSeek saw stand-ins, and nothing about this computer or its user', async () => {
    need(!blocked, `${blocked} request(s) were stopped at the gate`);
    need(calls.length && !calls.some(c => c.unmasked), 'a request held an unmasked name or internal address');
    return `${calls.length} requests checked`;
  });
  await keyStaysPut();
  const ok = calls.filter(c => c.status === 200), ms = ok.map(c => c.ms).sort((a, b) => a - b);
  const usage = { model: MODEL, calls: calls.length, refused_forced_calls: calls.filter(c => c.status === 400).length,
                  other_errors: calls.filter(c => ![200, 400].includes(c.status)).map(c => c.status), tokens: calls.reduce((n, c) => n + c.tokens, 0),
                  cached_tokens: calls.reduce((n, c) => n + c.cached, 0), median_seconds: ms.length ? ms[ms.length >> 1] / 1000 : null, slowest_seconds: ms.length ? ms.at(-1) / 1000 : null };
  console.log(`\n${usage.calls} calls, ${usage.tokens} tokens (${usage.cached_tokens} from cache), median ${usage.median_seconds} s, slowest ${usage.slowest_seconds} s`);
  return { usage, reports };
}

// ------------------------------------------------------------------ main
async function main() {
  if (fs.existsSync(D)) {
    if (!fs.existsSync(MARK)) stop(`${D} exists and is not from this script. Look at it, and remove it if you don't need it.`);
    const pid = Number(fs.readFileSync(MARK, 'utf8'));
    let alive = false; try { process.kill(pid, 0); alive = true; } catch { /* gone */ }
    if (alive) stop(`Another run is under way (process ${pid}).`);
    endLeftovers();
    fs.rmSync(D, { recursive: true, force: true });
    console.log('Removed what an earlier run left behind.');
  }
  KEY = REAL ? (process.env.DEEPSEEK_API_KEY || '').trim() || await askHidden('DeepSeek API key (not shown): ') : `stand-in-${crypto.randomBytes(16).toString('hex')}`;
  if (KEY.length < 12) stop('That does not look like a key.');
  fs.mkdirSync(D, { mode: 0o700 });
  fs.writeFileSync(MARK, String(process.pid));
  fs.mkdirSync(path.join(D, 'etc'));
  fs.cpSync(T, path.join(D, 'code'), { recursive: true, filter: (f) => path.basename(f) !== 'node_modules' });
  fs.symlinkSync(deps, path.join(D, 'code', 'node_modules'));
  for (const ca of ['ca', 'other-ca'])
    ssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', `/CN=relay-check ${ca}`, '-keyout', path.join(D, `${ca}.key`), '-out', path.join(D, `${ca}.crt`));
  certificate(path.join(D, 'orch'), 'orchestrator', 'localhost');
  const STATE_DB = path.join(D, 'state', 'fleet.db');
  db = openState(STATE_DB);
  const model = http.createServer(REAL ? gate : standIn);
  await new Promise(r => model.listen(0, '127.0.0.1', r));
  modelPort = model.address().port;
  fs.writeFileSync(path.join(D, 'etc', 'model-relay.key'), KEY + '\n', { mode: 0o600 });
  [pollPort, sinkPort] = await Promise.all([
    server('registration/poll-server.js', { POLL_PORT: '0', POLL_TLS_DIR: path.join(D, 'orch'), STATE_DB, REMEDIATION_ENABLED: 'false', REMEDIATION_DIR: path.join(D, 'etc'),
      MODEL_RELAY_FILE: path.join(D, 'etc', 'model-relay.env'), MODEL_RELAY_KEY_FILE: path.join(D, 'etc', 'model-relay.key') }),
    server('report-sink/server.js', { REPORT_PORT: '0', REPORT_TLS_DIR: path.join(D, 'orch'), REPORT_SPOOL: path.join(D, 'data', 'reports'), REPORT_INGEST_TOKEN: 'relay-check-token', STATE_DB, CASE_TASKS: path.join(D, 'state', 'case-tasks.json') }),
  ]);
  const extra = REAL ? await withDeepSeek() : (await withStandIn(), {});

  const passed = results.filter(r => r.ok).length;
  const summary = JSON.stringify({ mode: REAL ? 'deepseek' : 'stand-in', at: new Date().toISOString(), node: process.version, platform: process.platform,
                                   passed, failed: results.length - passed, results, usage: extra.usage }, null, 2);
  const files = { [`summary-${REAL ? 'deepseek' : 'stand-in'}.json`]: summary,
                  ...Object.fromEntries(Object.entries(extra.reports || {}).map(([n, t]) => [`report-${n}.txt`, t])) };
  if (Object.values(files).some(t => t.includes(KEY))) throw new Error('the key is in the results, so they were not saved');
  fs.mkdirSync(OUT, { recursive: true });
  for (const [n, t] of Object.entries(files)) fs.writeFileSync(path.join(OUT, n), t + '\n');
  console.log(`\n${passed} of ${results.length} passed. Results: ${OUT}`);
  return passed === results.length ? 0 : 1;
}
let code = 1;
try { code = await main(); } catch (e) { console.error(`\nThe check could not run: ${e.message}`); }
cleanUp();
console.log(fs.existsSync(D) ? `Could not remove ${D}` : 'Everything it made was removed, apart from the results.');
process.exit(code);
