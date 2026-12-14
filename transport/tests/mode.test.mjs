// Live or dry-run is set on the orchestrator: the minting service signs the
// fleet's mode into each intent, and a node's executor runs live only if it
// follows the orchestrator (EXEC_MODE=orchestrator) and the intent says live.
//   node --test transport/tests/*.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { FakeHost } from './fakehost.mjs';

const T = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const { handle } = await import(`${T}/node/exec-core.js`);
const { openApprovals, mintApproval } = await import(`${T}/node/approvals.js`);
const { validateIntent } = await import(`${T}/node/intent.js`);
const { mint, fleetLive } = await import(`${T}/registration/remediate-mint.js`);
const policy = JSON.parse(fs.readFileSync(`${T}/node/policy.json`, 'utf8'));
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'agentic-mode-'));

let n = 0;
function setup(followsOrchestrator) {
  const d = tmp();
  const key = Buffer.from(crypto.randomBytes(32).toString('hex'));
  const h = new FakeHost('linux');
  const ctx = { policy, key, db: openApprovals(`${d}/remediation.db`), live: followsOrchestrator,
                stateDir: h.stateDir, platform: 'linux', sys: h.sys() };
  const send = (mode, op = 'disable_local_account', args = { user: 'bob' }) => {
    n++;
    const intent = { op, args, task_id: `rem-20261214T120000Z-${String(n).padStart(8, '0')}`, nonce: `nonce${n}xyz`,
                     ...(mode === undefined ? {} : { mode }) };
    return { intent, approval: mintApproval(key, intent) };
  };
  return { h, ctx, send };
}
const locked = (h) => /^bob:!/m.test(h.text('/etc/shadow'));

test('a host that follows the orchestrator runs live only when the intent says live', async () => {
  const { h, ctx, send } = setup(true);
  let r = await handle(send('dry-run'), ctx);
  assert.equal(r.outcome, 'dry-run', r.message);
  assert.equal(locked(h), false);
  r = await handle(send(undefined), ctx);
  assert.equal(r.outcome, 'dry-run', 'no mode (an older orchestrator) is dry-run');
  r = await handle(send('live'), ctx);
  assert.equal(r.outcome, 'executed', r.message);
  assert.equal(locked(h), true);
});

test('a host pinned to dry-run never changes, even when the orchestrator says live', async () => {
  const { h, ctx, send } = setup(false);
  const r = await handle(send('live'), ctx);
  assert.equal(r.outcome, 'dry-run');
  assert.equal(locked(h), false);
});

test('the mode is signed: changing it in transit breaks the approval', async () => {
  const { h, ctx, send } = setup(true);
  const req = send('dry-run');
  req.intent.mode = 'live';
  const r = await handle(req, ctx);
  assert.equal(r.code, 5, 'bad approval');
  assert.equal(locked(h), false);
  const bad = send('dry-run');
  bad.intent.mode = 'yes'; bad.approval = mintApproval(ctx.key, bad.intent);
  assert.equal((await handle(bad, ctx)).code, 3, 'an unknown mode is refused');
});

test('mint: the fleet setting and the analyst\'s dry-run choice decide the signed mode', () => {
  const d = tmp();
  fs.writeFileSync(path.join(d, 'web01.key'), 'a'.repeat(64));
  const req = { id: 'rem-20261214T120000Z-abcdef12', node_uid: 'n1', hostname: 'web01', op: 'disable_local_account',
                args: { user: 'bob' }, reason: 'Account created by the intruder', requested_by: 'kim' };
  const m = (o, live) => mint({ ...req, ...o }, { policy, keyDir: d, live }).entry.request.intent.mode;
  assert.equal(m({}, true), 'live');
  assert.equal(m({}, false), 'dry-run');
  assert.equal(m({ dry_run: true }, true), 'dry-run');
  assert.ok(validateIntent(mint(req, { policy, keyDir: d, live: true }).entry.request.intent, policy).ok);
  // settings.json: only {"live": true} is live; missing or unreadable is dry-run
  const f = path.join(d, 'settings.json');
  assert.equal(fleetLive(f), false);
  fs.writeFileSync(f, '{"live": "true"}');
  assert.equal(fleetLive(f), false);
  fs.writeFileSync(f, '{"live": true, "changed_by": "admin"}');
  assert.equal(fleetLive(f), true);
});

test('remediation turned off in the Settings tab: settings read the same in every service', async () => {
  const { fleetEnabled } = await import(`${T}/registration/remediate-mint.js`);
  const { readSettings, cachedSettings } = await import(`${T}/common/remediation-settings.js`);
  const d = tmp();
  const f = path.join(d, 'settings.json');
  assert.deepEqual(readSettings(f), { enabled: true, live: false }, 'missing: on and dry-run');
  assert.equal(fleetEnabled(f), true);
  fs.writeFileSync(f, '{"enabled": false, "live": true}');
  assert.deepEqual(readSettings(f), { enabled: false, live: true });
  assert.equal(fleetEnabled(f), false);
  assert.equal(cachedSettings(f, 0)().enabled, false);
  fs.writeFileSync(f, 'not json');
  assert.deepEqual(readSettings(f), { enabled: true, live: false }, 'unreadable: on and dry-run');
});

test('fleet state keeps what the executor reports, and the node version', async () => {
  const S = await import(`${T}/common/state.js`);
  const db = S.openState(path.join(tmp(), 'fleet.db'));
  S.upsertBinding(db, 'n1', { hostname: 'web01', ips: [], macs: [], cert_fingerprint: 'x', registered_at: new Date().toISOString(), last_seen: null });
  // What a policy version 3 executor reports survives, checked; junk does not
  S.setExecStatus(db, 'n1', { live: false, contained: false, policy_version: 3, platform: 'darwin', exec_mode: 'orchestrator',
                              actions: ['contain_host', 'block_ip', 'bad op!', 42], secret: 'no' });
  let st = JSON.parse(db.prepare('SELECT exec_status FROM bindings WHERE node_uid=?').get('n1').exec_status);
  assert.deepEqual(st, { live: false, contained: false, policy_version: 3, platform: 'darwin', exec_mode: 'orchestrator',
                         actions: ['contain_host', 'block_ip'] });
  S.setExecStatus(db, 'n1', { policy_version: '3', platform: 'beos', exec_mode: 'live' });
  st = JSON.parse(db.prepare('SELECT exec_status FROM bindings WHERE node_uid=?').get('n1').exec_status);
  assert.deepEqual(st, {}, 'ill-typed values are dropped');
  // The version a poll reports
  S.touchBinding(db, 'n1', { last_seen: new Date().toISOString(), version: { version: 'v0.3-b1248aa', built: '2026-12-14 10:45 UTC' } });
  assert.deepEqual(JSON.parse(db.prepare('SELECT node_version FROM bindings WHERE node_uid=?').get('n1').node_version),
                   { version: 'v0.3-b1248aa', built: '2026-12-14 10:45 UTC' });
  S.touchBinding(db, 'n1', { last_seen: new Date().toISOString(), version: { version: 'v0.3; rm -rf /' } });
  assert.equal(JSON.parse(db.prepare('SELECT node_version FROM bindings WHERE node_uid=?').get('n1').node_version).version,
               'v0.3-b1248aa', 'a bad version is ignored');
  // The poll client reads its own VERSION file
  const { codeVersion } = await import(`${T}/node/poll-client.js`);
  const f = path.join(tmp(), 'VERSION');
  fs.writeFileSync(f, 'v0.3-b1248aa\nbuilt 2026-12-14 10:45 UTC\n');
  assert.deepEqual(codeVersion(f), { version: 'v0.3-b1248aa', built: '2026-12-14 10:45 UTC' });
  assert.equal(codeVersion(path.join(tmp(), 'none')), null);
});

test('status: a host that follows the orchestrator never reports itself live', async () => {
  const C = await import(`${T}/node/contain.js`);
  const d = tmp();
  const f = path.join(d, 'status.json');
  C.setStatusExtra({ exec_mode: 'orchestrator', policy_version: 3 });
  C.writeStatus(f, { live: true, st: {} });
  const s = JSON.parse(fs.readFileSync(f, 'utf8'));
  assert.equal(s.live, false);
  assert.equal(s.exec_mode, 'orchestrator');
  C.setStatusExtra({});
});
