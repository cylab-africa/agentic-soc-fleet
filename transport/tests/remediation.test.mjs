// Remediation and host containment, end to end without root or a network:
// the policy and intent types, containment planning and rules (Linux, pf),
// the lockout check, the executor (dry-run), the orchestrator's minting and
// enqueue steps, the fleet-state queue and the node poll client's handling.
//
//   node --test transport/tests/
//
// Nothing here changes the host: containment is planned and checked with the
// 'test-none' platform, and the executor runs dry.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const T = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const C = await import(`${T}/node/contain.js`);
const { handle } = await import(`${T}/node/exec-core.js`);
const { openApprovals, mintApproval } = await import(`${T}/node/approvals.js`);
const { validateIntent } = await import(`${T}/node/intent.js`);
const { mint, remediationOn: mintOn } = await import(`${T}/registration/remediate-mint.js`);
const { enqueue, remediationOn: enqueueOn } = await import(`${T}/registration/remediate-enqueue.js`);
const S = await import(`${T}/common/state.js`);
const PC = await import(`${T}/node/poll-client.js`);
const policy = JSON.parse(fs.readFileSync(`${T}/node/policy.json`, 'utf8'));

const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'agentic-rem-'));
const env = { POLL_URL: 'https://orch.example.org:8773/poll', REPORT_URL: 'https://orch.example.org:8770/mcp',
              LLM_BACKEND: 'litellm', LLM_URL: 'https://llm.example.org' };
const lookup = async (h) => ({ 'orch.example.org': [{ address: '10.0.0.2', family: 4 }],
  'llm.example.org': [{ address: '203.0.113.7', family: 4 }, { address: '2001:db8::7', family: 6 }],
  'elastic.example.org': [{ address: '10.0.0.3', family: 4 }] })[h] || [];
const valid = (op, args) => validateIntent({ op, task_id: 't', nonce: '12345678', args }, policy).ok;

test('policy: version 3, mapped actions allowed, isolate_host gone', () => {
  assert.equal(policy.version, 3);
  for (const op of ['contain_host', 'release_host', 'block_ip', 'kill_process', 'disable_service', 'quarantine_file'])
    assert.equal(policy.ops[op].verdict, 'allow', op);
  assert.equal(valid('isolate_host', {}), false);
  assert.equal(valid('quarantine_file_unix', { path: '/tmp/x' }), false, 'v2 ops are gone');
});

test('endpoints argument type', () => {
  for (const [v, want] of [['elastic.example.org:9200,elastic.example.org:8220', true], ['', true], ['[2001:db8::1]:443', true],
                           ['10.0.0.3:0', false], ['host:99999', false], ['a b:1', false], ['x:1;rm -rf /', false],
                           [Array(33).fill('h:1').join(','), false]])
    assert.equal(valid('contain_host', { allow: v }), want, JSON.stringify(v).slice(0, 60));
});

test('containment plan', async () => {
  const plan = await C.planContainment('elastic.example.org:9200,elastic.example.org:8220,nosuch.example:1', env,
                                       { resolvers: ['10.0.0.53'], lookup });
  assert.equal(plan.endpoints.map(e => `${e.ip}:${e.port}`).join(' '),
               '10.0.0.2:8773 10.0.0.2:8770 203.0.113.7:443 2001:db8::7:443 10.0.0.3:9200 10.0.0.3:8220');
  assert.deepEqual(plan.confirm, { ip: '10.0.0.2', port: 8773 });
  assert.deepEqual(plan.unresolved, ['nosuch.example:1']);
  await assert.rejects(C.planContainment('', { POLL_URL: 'https://gone.example:8773/poll' }, { resolvers: [], lookup }));
});

test('containment rules: Linux and pf', async () => {
  const plan = await C.planContainment('elastic.example.org:9200', env, { resolvers: ['10.0.0.53'], lookup });
  const lin = C.applyCommandsLinux(plan).map(a => a.join(' '));
  assert.ok(lin.includes('iptables -w -A AGENTIC_FLEET_CONTAIN_OUT -d 10.0.0.2 -p tcp --dport 8773 -j ACCEPT'));
  assert.ok(lin.includes('ip6tables -w -A AGENTIC_FLEET_CONTAIN_OUT -d 2001:db8::7 -p tcp --dport 443 -j ACCEPT'));
  assert.ok(lin.includes('iptables -w -A AGENTIC_FLEET_CONTAIN_OUT -d 10.0.0.53 -p udp --dport 53 -j ACCEPT'));
  assert.ok(lin.includes('iptables -w -A AGENTIC_FLEET_CONTAIN_OUT -j DROP'));
  assert.ok(lin.includes('iptables -w -I OUTPUT 1 -j AGENTIC_FLEET_CONTAIN_OUT'));
  assert.ok(lin.includes('ip6tables -w -I FORWARD 1 -j AGENTIC_FLEET_CONTAIN_FWD'));
  assert.ok(!lin.some(l => l.includes('ESTABLISHED')), 'existing connections must not survive containment');
  const pf = C.pfRules(plan);
  assert.ok(pf.includes('pass out quick inet proto tcp from any to 10.0.0.2 port 8773 keep state'));
  assert.ok(pf.includes('pass out quick inet6 proto tcp from any to 2001:db8::7 port 443 keep state'));
  assert.ok(pf.trim().endsWith('block drop quick all'));
});

test('lockout: confirmed when reachable, auto-released after 10 minutes unreachable', async () => {
  const d = tmp();
  const plan = await C.planContainment('', env, { resolvers: [], lookup });
  const base = { contained: true, since: new Date(Date.now() - 11 * 60000).toISOString(), task_id: 't1', plan, confirmed: false };
  const check = (probe) => C.checkContainment({ stateDir: `${d}/state`, statusFile: `${d}/status.json`, live: true,
                                                platform: 'test-none', probe, log: () => {} });
  C.writeState(`${d}/state`, base);
  assert.equal((await check(async () => true)).confirmed, true);
  C.writeState(`${d}/state`, base);
  const r = await check(async () => false);
  assert.equal(r.contained, false);
  assert.ok(r.auto_released_at);
  assert.ok(JSON.parse(fs.readFileSync(`${d}/status.json`)).auto_released_at);
  C.writeState(`${d}/state`, { ...base, since: new Date().toISOString() });
  const r2 = await check(async () => false);
  assert.equal(r2.contained, true);
  assert.ok(!r2.confirmed);
  // once confirmed, an unreachable orchestrator never releases the host
  C.writeState(`${d}/state`, { ...base, confirmed: true });
  assert.equal((await check(async () => false)).contained, true);
});

test('executor: dry-run, replay, ask, tampering', async () => {
  const d = tmp();
  const kb = Buffer.from(crypto.randomBytes(32).toString('hex'));
  const db = openApprovals(`${d}/remediation.db`);
  const req = (intent) => ({ intent, approval: mintApproval(kb, intent) });
  const ctx = { policy, key: kb, db, live: false, stateDir: `${d}/state`, statusFile: `${d}/status.json`,
                nodeEnv: { POLL_URL: 'https://10.0.0.2:8773/poll', REPORT_URL: 'https://10.0.0.2:8770/mcp', LLM_URL: 'http://localhost:11434' },
                resolvers: ['10.0.0.53'], platform: 'linux' };
  const ci = { op: 'contain_host', task_id: 'rem-1', nonce: 'n0000001', args: { allow: '10.0.0.3:9200' } };
  let out = await handle(req(ci), ctx);
  assert.equal(out.code, 0); assert.equal(out.outcome, 'dry-run');
  assert.ok(out.message.includes('10.0.0.3:9200') && out.message.includes('10.0.0.2:8773'));
  assert.equal((await handle(req(ci), ctx)).code, 6, 'replay');
  out = await handle(req({ op: 'release_host', task_id: 'rem-2', nonce: 'n0000002', args: {} }), ctx);
  assert.equal(out.outcome, 'dry-run');
  out = await handle(req({ op: 'block_ip', task_id: 'rem-3', nonce: 'n0000003', args: { ip: '198.51.100.7', direction: 'inbound' } }), ctx);
  assert.equal(out.outcome, 'dry-run', out.message);
  assert.match(out.message, /would run: iptables -I INPUT -s 198\.51\.100\.7/);
  out = await handle(req({ op: 'block_ip', task_id: 'rem-3b', nonce: 'n0000013', args: { ip: '10.0.0.2', direction: 'both' } }), ctx);
  assert.equal(out.code, 3, 'the orchestrator address is protected, even with a valid approval');
  assert.match(out.message, /must stay reachable/);
  const askPolicy = { ...policy, ops: { ...policy.ops, quarantine_file: { ...policy.ops.quarantine_file, verdict: 'ask' } } };
  out = await handle(req({ op: 'quarantine_file', task_id: 'rem-4', nonce: 'n0000004', args: { path: '/tmp/x' } }), { ...ctx, policy: askPolicy });
  assert.equal(out.code, 4, 'ask is refused');
  const t = req({ op: 'block_ip', task_id: 'rem-5', nonce: 'n0000005', args: { ip: '203.0.113.9', direction: 'inbound' } });
  t.intent.args.ip = '203.0.113.10';
  assert.equal((await handle(t, ctx)).code, 5, 'tampered intent');
});

// ---------------------------------------------------------------- orchestrator
const keyHex = crypto.randomBytes(32).toString('hex');
function keyDir() {
  const d = tmp();
  fs.writeFileSync(path.join(d, 'web01.key'), keyHex + '\n', { mode: 0o600 });
  return d;
}
const request = (o = {}) => ({ id: 'rem-20261203T101500Z-ab12cd34', node_uid: 'node-abc', hostname: 'web01',
                               op: 'block_ip', args: { ip: '203.0.113.9', direction: 'both' },
                               reason: 'Confirmed C2 traffic', requested_by: 'analyst1', ...o });

test('mint: approval binds the exact intent; policy and arguments are enforced', () => {
  const kd = keyDir();
  const r = mint(request(), { policy, keyDir: kd, containAllow: 'elastic.example.org:9200' });
  assert.ok(r.entry, r.error);
  assert.equal(r.entry.request.approval, mintApproval(Buffer.from(keyHex), r.entry.request.intent));
  assert.equal(r.entry.request.intent.task_id, r.entry.id);
  // contain_host takes the allowlist from the orchestrator settings, never from the request
  const c = mint(request({ op: 'contain_host', args: { allow: '198.51.100.1:22' } }), { policy, keyDir: kd, containAllow: 'elastic.example.org:9200' });
  assert.deepEqual(c.entry.args, { allow: 'elastic.example.org:9200' });
  const askPolicy = { ...policy, ops: { ...policy.ops, quarantine_file: { ...policy.ops.quarantine_file, verdict: 'ask' } } };
  assert.match(mint(request({ op: 'quarantine_file', args: { path: '/tmp/x' } }), { policy: askPolicy, keyDir: kd }).error, /not allowed/);
  for (const [o, why] of [[{ op: 'quarantine_file_unix', args: { path: '/tmp/x' } }, /unknown action/],
                          [{ op: 'isolate_host', args: {} }, /unknown action/],
                          [{ args: { ip: '203.0.113.9; reboot', direction: 'both' } }, /bad arg ip/],
                          [{ args: { ip: '203.0.113.9', direction: 'both', extra: 1 } }, /unexpected arg/],
                          [{ hostname: '../etc/passwd' }, /bad host name/],
                          [{ hostname: 'db02' }, /no remediation key/],
                          [{ id: 'rem-../../x' }, /bad request id/],
                          [{ reason: '' }, /reason/],
                          [{ requested_by: '' }, /analyst/]])
    assert.match(mint(request(o), { policy, keyDir: kd }).error || '', why, JSON.stringify(o));
});

test('enqueue, delivery, result, expiry (fleet state)', () => {
  const d = tmp();
  const db = S.openState(path.join(d, 'fleet.db'));
  S.upsertBinding(db, 'node-abc', { hostname: 'web01', ips: [], macs: [], cert_fingerprint: 'x', registered_at: new Date().toISOString(), last_seen: null });
  S.upsertBinding(db, 'node-def', { hostname: 'db02', ips: [], macs: [], cert_fingerprint: 'y', registered_at: new Date().toISOString(), last_seen: null });
  const e = mint(request(), { policy, keyDir: keyDir() }).entry;
  assert.match(enqueue(db, { ...e, hostname: 'db02' }).error, /enrolled as web01/);
  assert.match(enqueue(db, { ...e, node_uid: 'node-zzz' }).error, /not enrolled/);
  assert.ok(enqueue(db, e).queued);
  assert.equal(enqueue(db, e).duplicate, true);
  assert.deepEqual(S.pendingRemediations(db, 'node-def'), [], 'other nodes do not receive it');
  const p = S.pendingRemediations(db, 'node-abc');
  assert.equal(p.length, 1); assert.equal(p[0].id, e.id);
  assert.equal(S.pendingRemediations(db, 'node-abc').length, 1, 're-sent until a result arrives');
  assert.deepEqual(S.recordRemediationResults(db, 'node-def', [{ id: e.id, code: 0 }]), [], 'only its node can close it');
  assert.deepEqual(S.recordRemediationResults(db, 'node-abc', [{ id: e.id, code: 0, outcome: 'dry-run', message: 'would run' }]), [e.id]);
  assert.equal(S.pendingRemediations(db, 'node-abc').length, 0);
  const row = db.prepare('SELECT status, result FROM remediation WHERE id=?').get(e.id);
  assert.equal(row.status, 'done'); assert.equal(JSON.parse(row.result).outcome, 'dry-run');
  // expiry
  const e2 = mint(request({ id: 'rem-20261203T101600Z-ab12cd35' }), { policy, keyDir: keyDir() }).entry;
  enqueue(db, e2);
  assert.equal(S.expireRemediations(db, new Date(Date.now() + 25 * 3600e3)).length, 1);
  assert.equal(S.pendingRemediations(db, 'node-abc').length, 0);
  // executor status and the auto-release ledger event
  S.setExecStatus(db, 'node-abc', { live: false, contained: false, auto_released_at: '2026-12-03T10:00:00Z', secret: 'no' });
  const b = db.prepare('SELECT exec_status FROM bindings WHERE node_uid=?').get('node-abc');
  assert.deepEqual(JSON.parse(b.exec_status), { live: false, contained: false, auto_released_at: '2026-12-03T10:00:00Z' });
  assert.ok(db.prepare("SELECT 1 FROM ledger WHERE event='containment-auto-release'").get());
  assert.equal(S.ledgerVerify(db).ok, true);
});

// ---------------------------------------------------------------- node poll client
test('poll client: runs each remediation once and reports until recorded', async () => {
  const st = { dispatched: {}, remediation: {}, remediation_done: {} };
  const calls = [];
  const exec = async (r) => { calls.push(r.intent.task_id); return { code: 0, verdict: 'allow', outcome: 'dry-run', message: 'ok' }; };
  const list = [{ id: 'rem-1', request: { intent: { op: 'kill_process', task_id: 'rem-1' }, approval: 'x' } }];
  assert.equal(await PC.runRemediations(st, list, exec, () => {}), 1);
  assert.equal(await PC.runRemediations(st, list, exec, () => {}), 0, 'not run again while unreported');
  assert.equal(st.remediation['rem-1'].outcome, 'dry-run');
  PC.forgetRecorded(st, ['rem-1']);
  assert.equal(st.remediation['rem-1'], undefined);
  assert.equal(await PC.runRemediations(st, list, exec, () => {}), 0, 'not run again once recorded');
  assert.deepEqual(calls, ['rem-1']);
  PC.forgetRecorded(st, [], Date.now() + 8 * 86400e3);
  assert.deepEqual(st.remediation_done, {}, 'finished ids are forgotten after a week');
});

test('poll client: an unreachable executor is reported as an error result', async () => {
  const r = await PC.execRequest({ intent: {}, approval: '' }, { socket: path.join(tmp(), 'none.sock'), timeoutMs: 2000 });
  assert.equal(r.code, 7);
  assert.match(r.message, /not reachable/);
});

// ---------------------------------------------------------------- read-only mode (REMEDIATION_ENABLED=false)
test('read-only node: remediations are refused, never passed to an executor', async () => {
  const st = { dispatched: {}, remediation: {}, remediation_done: {} };
  let called = 0;
  const exec = async () => { called++; return { code: 0, verdict: 'ALLOW', outcome: 'executed', message: '' }; };
  const list = [{ id: 'rem-9', request: { intent: { op: 'contain_host', task_id: 'rem-9' }, approval: 'x' } }];
  assert.equal(await PC.runRemediations(st, list, exec, () => {}, false), 1);
  assert.equal(called, 0, 'the executor is never contacted');
  assert.equal(st.remediation['rem-9'].outcome, 'refused');
  assert.match(st.remediation['rem-9'].message, /investigation-only/);
});

test('read-only switch: node, minting and queueing services read REMEDIATION_ENABLED', () => {
  const d = tmp();
  const nodeEnv = path.join(d, 'node.env'), remEnv = path.join(d, 'remediation.env');
  fs.writeFileSync(nodeEnv, 'NODE_ID=ws-1\nREMEDIATION_ENABLED=false\n');
  fs.writeFileSync(remEnv, 'REMEDIATION_ENABLED=false\nCONTAIN_ALLOW=\n');
  assert.equal(PC.remediationEnabled({}, nodeEnv), false, 'from node.env');
  assert.equal(PC.remediationEnabled({ REMEDIATION_ENABLED: 'true' }, nodeEnv), true, 'the environment wins');
  assert.equal(PC.remediationEnabled({}, path.join(d, 'missing.env')), true, 'on by default');
  for (const on of [mintOn, enqueueOn]) {
    assert.equal(on({}, remEnv), false);
    assert.equal(on({}, path.join(d, 'missing.env')), true);
    assert.equal(on({ REMEDIATION_ENABLED: 'off' }, path.join(d, 'missing.env')), false);
  }
});
