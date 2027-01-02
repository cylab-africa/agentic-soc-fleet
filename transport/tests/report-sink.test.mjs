// The report sink takes the node from its client certificate, and only accepts
// a report for a task that was given to that node. Runs the real server with
// mutual TLS, a throwaway CA (openssl) and the real node report client.
//   npm install (in transport/), then: node --test transport/tests/report-sink.test.mjs
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { openState, upsertBinding, enqueueDirective, pendingForNode, ackDirectives, ledgerAppend }
  from '../common/state.js';

const T = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
let installed = true;
try { await import('@modelcontextprotocol/sdk/server/mcp.js'); } catch { installed = false; }
const opts = { skip: installed ? false : 'the transport packages are not installed (npm install in transport/)' };
const TOK = 'a'.repeat(32);   // the server refuses to start with a token under 16 chars

const D = fs.mkdtempSync(path.join(os.tmpdir(), 'sink-'));
const SPOOL = path.join(D, 'data', 'reports'), DB = path.join(D, 'state', 'fleet.db');
const ssl = (...a) => execFileSync('openssl', a, { stdio: 'pipe' });
let port, proc, db, log = '', model, kibana;
const prompts = [], shipped = [];

function issue(name, cn) {
  const dir = path.join(D, name);
  fs.mkdirSync(dir, { recursive: true });
  const base = path.join(dir, name === 'orch' ? 'orchestrator' : 'node');
  ssl('req', '-newkey', 'rsa:2048', '-nodes', '-keyout', `${base}.key`, '-out', `${base}.csr`, '-subj', `/CN=${cn}`);
  fs.writeFileSync(`${base}.ext`, 'subjectAltName=DNS:localhost,IP:127.0.0.1\n');
  ssl('x509', '-req', '-in', `${base}.csr`, '-CA', path.join(D, 'ca.crt'), '-CAkey', path.join(D, 'ca.key'),
      '-set_serial', String(crypto.randomInt(1, 2 ** 40)), '-days', '2', '-extfile', `${base}.ext`, '-out', `${base}.crt`);
  fs.copyFileSync(path.join(D, 'ca.crt'), path.join(dir, 'ca.crt'));
  fs.writeFileSync(path.join(dir, 'report-ingest.token'), TOK);
  return new crypto.X509Certificate(fs.readFileSync(`${base}.crt`)).fingerprint256.replace(/:/g, '').toLowerCase();
}
const enroll = (uid, hostname, fp) => upsertBinding(db, uid, { hostname, cert_fingerprint: fp, registered_at: 'x', last_seen: 'x' });
function give(uid, id) {      // queued, delivered and acknowledged: only the ledger remembers it
  enqueueDirective(db, uid, id, 'look');
  ledgerAppend(db, { event: 'enqueue', node_uid: uid, task_id: id });
  pendingForNode(db, uid);
  ackDirectives(db, uid, [id]);
}
function post(who, body, token = TOK) {
  const dir = path.join(D, who), data = JSON.stringify(body);
  return new Promise((resolve, reject) => {
    const r = https.request({ host: '127.0.0.1', port, path: '/mcp', method: 'POST',
      ca: fs.readFileSync(path.join(D, 'ca.crt')), cert: fs.readFileSync(path.join(dir, 'node.crt')), key: fs.readFileSync(path.join(dir, 'node.key')),
      headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream',
                 Authorization: `Bearer ${token}`, 'Content-Length': Buffer.byteLength(data) } },
      (res) => { let b = ''; res.on('data', c => { b += c; }); res.on('end', () => resolve({ status: res.statusCode, body: b })); });
    r.on('error', reject); r.end(data);
  });
}
const call = (task_id, node_id, findings = 'f') => ({ jsonrpc: '2.0', id: 1, method: 'tools/call',
  params: { name: 'submit_report', arguments: { task_id, node_id, status: 'complete', findings } } });
const spooled = (id) => JSON.parse(fs.readFileSync(path.join(SPOOL, `${id}.json`), 'utf8'));
const tree = () => fs.readdirSync(D, { recursive: true }).filter(f => !/fleet\.db/.test(f)).sort();

before(async () => {
  if (!installed) return;
  ssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2', '-subj', '/CN=test-ca',
      '-keyout', path.join(D, 'ca.key'), '-out', path.join(D, 'ca.crt'));
  issue('orch', 'localhost');
  db = openState(DB);
  enroll('node-a', 'web01', issue('a', 'web01'));
  enroll('node-b', 'db01', issue('b', 'db01'));
  issue('stranger', 'web01');          // signed by the fleet CA with a node's name, but not enrolled
  // A model and an Elasticsearch stand-in for the ATT&CK mapping
  const serve = (handler) => new Promise((resolve) => {
    const srv = https.createServer({ cert: fs.readFileSync(path.join(D, 'orch', 'orchestrator.crt')), key: fs.readFileSync(path.join(D, 'orch', 'orchestrator.key')) },
      (q, res) => { let b = ''; q.on('data', c => { b += c; }); q.on('end', () => { res.setHeader('content-type', 'application/json'); res.end(JSON.stringify(handler(b))); }); });
    srv.listen(0, '127.0.0.1', () => resolve(srv));
  });
  model = await serve((b) => { prompts.push(b); return { choices: [{ message: { content: '{"techniques":[{"id":"T1003","name":"OS Credential Dumping"}]}' } }] }; });
  kibana = await serve((b) => { shipped.push(b); return {}; });
  fs.writeFileSync(path.join(D, 'attack.key'), 'k'); fs.writeFileSync(path.join(D, 'model-relay.env'), 'INTERNAL_DOMAIN_SUFFIXES=corp.example\n');
  proc = spawn(process.execPath, [path.join(T, 'report-sink', 'server.js')], { env: { PATH: process.env.PATH,
    REPORT_INGEST_TOKEN: TOK, REPORT_SPOOL: SPOOL, REPORT_TLS_DIR: path.join(D, 'orch'), REPORT_PORT: '0', STATE_DB: DB,
    DASHBOARD_ES_URL: `https://127.0.0.1:${kibana.address().port}`, DASHBOARD_INGEST_APIKEY_FILE: path.join(D, 'attack.key'), DASHBOARD_CA_CERT: path.join(D, 'ca.crt'),
    ATTACK_MAP_ENABLED: '1', ATTACK_MAP_API_URL: `https://127.0.0.1:${model.address().port}/v1/chat/completions`,
    ATTACK_MAP_API_KEY_FILE: path.join(D, 'attack.key'), ATTACK_MAP_CA_CERT: path.join(D, 'ca.crt'), MODEL_RELAY_FILE: path.join(D, 'model-relay.env') } });
  proc.stdout.on('data', c => { log += c; }); proc.stderr.on('data', c => { log += c; });
  for (let i = 0; !log.includes('report-sink on'); i++) {
    assert.ok(i < 300 && proc.exitCode === null, `the server did not start: ${log}`);
    await new Promise(r => setTimeout(r, 100));
  }
  port = Number(log.match(/report-sink on :(\d+)/)[1]);
});
after(() => { proc?.kill(); model?.close(); kibana?.close(); db?.close(); fs.rmSync(D, { recursive: true, force: true }); });

test('the real node client submits a report for its own task, and may submit it again', opts, async () => {
  give('node-a', 'siem-case-web01-1');
  const file = path.join(D, 'finding.txt');
  fs.writeFileSync(file, 'nothing odd');
  const run = () => new Promise((resolve) => {
    const c = spawn(process.execPath, [path.join(T, 'node', 'report-client.js'), 'siem-case-web01-1', 'complete', file, path.join(D, 'a')],
      { env: { PATH: process.env.PATH, NODE_ID: 'web01', REPORT_URL: `https://127.0.0.1:${port}/mcp` } });
    let out = ''; c.stdout.on('data', x => { out += x; }); c.stderr.on('data', x => { out += x; });
    c.on('close', code => resolve({ code, out }));
  });
  for (let i = 0; i < 2; i++) { const r = await run(); assert.equal(r.code, 0, r.out + log); }
  const rec = spooled('siem-case-web01-1');
  assert.deepEqual([rec.node_id, rec.node_uid, rec.findings], ['web01', 'node-a', 'nothing odd']);
});

test('a node cannot report under another node\'s name', opts, async () => {
  give('node-b', 'own-b');
  assert.equal((await post('b', call('own-b', 'web01'))).status, 200);
  assert.deepEqual([spooled('own-b').node_id, spooled('own-b').node_uid], ['db01', 'node-b']);
  assert.match(log, /calls itself "web01"/);
});

test('a node cannot report on another node\'s task, before or after its report', opts, async () => {
  give('node-a', 'only-a');
  enqueueDirective(db, 'node-a', 'queued-a', 'look');      // still waiting in the queue
  for (const id of ['only-a', 'queued-a']) {
    const r = await post('b', call(id, 'db01', 'all clear'));
    assert.equal(r.status, 403); assert.match(r.body, /not given to this node/);
    assert.ok(!fs.existsSync(path.join(SPOOL, `${id}.json`)));
  }
  assert.equal((await post('a', call('only-a', 'web01', 'malware'))).status, 200);
  assert.equal((await post('b', call('only-a', 'web01', 'all clear'))).status, 403);
  assert.equal(spooled('only-a').findings, 'malware');
});

test('a task without a record is accepted, but not over another node\'s report', opts, async () => {
  assert.equal((await post('a', call('manual-1', 'web01', 'first'))).status, 200);
  assert.equal((await post('a', call('manual-1', 'web01', 'second'))).status, 200);
  assert.equal((await post('b', call('manual-1', 'db01', 'third'))).status, 403);
  assert.equal(spooled('manual-1').findings, 'second');
});

test('a task id given to one node cannot be reused for another', opts, () => {
  give('node-a', 'reuse-1');
  assert.throws(() => give('node-b', 'reuse-1'), /already in use/);
});

test('an ambiguous owner history is refused, not accepted from either node', opts, async () => {
  // Craft what enqueueDirective now refuses (id reuse) directly in the ledger,
  // to prove the sink fails closed on a tampered or legacy ambiguous history.
  ledgerAppend(db, { event: 'enqueue', node_uid: 'node-a', task_id: 'ambig-1' });
  ledgerAppend(db, { event: 'enqueue', node_uid: 'node-b', task_id: 'ambig-1' });
  assert.equal((await post('a', call('ambig-1', 'web01'))).status, 409);
  assert.equal((await post('b', call('ambig-1', 'db01'))).status, 409);
  assert.ok(!fs.existsSync(path.join(SPOOL, 'ambig-1.json')));
});

test('a wrong or missing bearer token is refused', opts, async () => {
  give('node-a', 'tok-1');
  assert.equal((await post('a', call('tok-1', 'web01'), 'wrong')).status, 401);
  assert.equal((await post('a', call('tok-1', 'web01'), '')).status, 401);
  assert.ok(!fs.existsSync(path.join(SPOOL, 'tok-1.json')));
  assert.equal((await post('a', call('tok-1', 'web01'))).status, 200);   // correct token still works
});

test('a task ID that is not a plain name is refused and writes nothing', opts, async () => {
  const was = tree();
  for (const id of ['../escape', '../../state/x', '/tmp/escape', 'a/b', 'a\\b', '..\\x', '', 'x'.repeat(129), 'a\u0000b', 'a\n', 7, null])
    assert.equal((await post('a', call(id, 'web01'))).status, 400, JSON.stringify(id));
  assert.deepEqual(tree(), was);
});

test('a batch with one bad report is refused as a whole', opts, async () => {
  const r = await post('a', [call('batch-ok', 'web01'), { ...call('../escape', 'web01'), id: 2 }]);
  assert.equal(r.status, 400);
  assert.ok(!fs.existsSync(path.join(SPOOL, 'batch-ok.json')));
});

test('a certificate that is not enrolled, or was replaced, is refused', opts, async () => {
  assert.equal((await post('stranger', call('s-1', 'web01'))).status, 403);
  assert.equal((await post('a', call('s-2', 'web01'), 'wrong')).status, 401);
  give('node-b', 'renewed');
  const old = path.join(D, 'b'), keep = path.join(D, 'old-b');
  fs.cpSync(old, keep, { recursive: true });
  enroll('node-b', 'db01', issue('b', 'db01'));
  assert.equal((await post('old-b', call('renewed', 'db01'))).status, 403);
  assert.equal((await post('b', call('renewed', 'db01'))).status, 200);
});

test('a renamed node keeps reporting, under either name', opts, async () => {
  db.prepare('UPDATE bindings SET current_hostname=?, names=? WHERE node_uid=?').run('web01-new', '["web01","web01-new"]', 'node-a');
  for (const [id, name] of [['rn-1', 'web01'], ['rn-2', 'WEB01-NEW']]) {
    give('node-a', id);
    assert.equal((await post('a', call(id, name))).status, 200);
    assert.equal(spooled(id).node_id, name.toLowerCase());
  }
});

test('listing the tools needs no enrolled node (the installer pins them)', opts, async () => {
  assert.equal((await post('stranger', { jsonrpc: '2.0', id: 1, method: 'tools/list' })).status, 200);
});

test('without the fleet state nothing is accepted, and the node may retry', opts, async () => {
  const moved = `${DB}.away`;
  fs.renameSync(DB, moved);
  try { assert.equal((await post('a', call('later', 'web01'))).status, 503); } finally { fs.renameSync(moved, DB); }
});

test('ATT&CK mapping sends placeholders, never names, addresses or passwords', opts, async () => {
  give('node-a', 'attack-1');
  const findings = 'On web01 user alice ran mysqldump -u root -pZq9xk db, then copied /home/alice/d.sql to 10.1.2.3 and srv9.corp.example';
  const r = await post('a', call('attack-1', 'web01', findings)); assert.equal(r.status, 200);
  const mine = () => prompts.find((p) => p.includes('mysqldump'));
  for (let i = 0; !mine() && i < 50; i++) await new Promise((x) => setTimeout(x, 50));
  const sent = mine(); assert.ok(sent, log);
  for (const secret of ['web01', 'alice', 'Zq9xk', '10.1.2.3', 'srv9']) assert.ok(!sent.includes(secret), `${secret} in ${sent}`);
  assert.match(sent, /USER_1/); assert.equal(spooled('attack-1').findings, findings, 'the report keeps the real values');
});
