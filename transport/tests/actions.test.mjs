// Remediation catalogue (policy version 3) on Linux and macOS: commands,
// argument validation, protected objects, the prior-state record and a round
// trip through each undo, re-runs in the target state, and dry-run output.
//   node --test transport/tests/*.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { FakeHost } from './fakehost.mjs';

const T = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const { runAction, ACTIONS, keyFingerprint, supportedActions, inNet, loadEvidence } = await import(`${T}/node/actions.js`);
const { validateIntent, checkType } = await import(`${T}/node/intent.js`);
const { commandFor } = await import(`${T}/node/exec-core.js`);
const { mint } = await import(`${T}/registration/remediate-mint.js`);
const policy = JSON.parse(fs.readFileSync(`${T}/node/policy.json`, 'utf8'));

let seq = 0;
const nextId = () => `rem-20261214T120000Z-${String(++seq).padStart(8, '0')}`;
async function go(h, op, args, { live = true, id = nextId() } = {}) {
  const intent = { op, args, task_id: id, nonce: '1234567890' };
  const v = validateIntent(intent, policy);
  if (!v.ok) return { outcome: 'invalid', message: v.error, id };
  const r = await runAction(intent, { policy, live, sys: h.sys() });
  return { ...r, id };
}
const lineSha = (l) => crypto.createHash('sha256').update(l).digest('hex');

// ---------------------------------------------------------------- the catalogue itself
test('policy v3: every state change has an undo that points back, and every op lists platforms', () => {
  assert.equal(policy.version, 3);
  for (const [op, s] of Object.entries(policy.ops)) {
    assert.ok(['allow', 'ask', 'deny'].includes(s.verdict), op);
    assert.ok(Object.hasOwn(s, 'undo'), `${op} has an undo field`);
    assert.ok(Array.isArray(s.platforms) && s.platforms.length, `${op} lists platforms`);
    assert.ok(s.describe && s.preview, `${op} has describe and preview`);
    if (s.undo) assert.ok(policy.ops[s.undo], `${op}'s undo ${s.undo} exists`);
    for (const t of Object.values(s.args)) assert.ok(t.startsWith('enum:') || checkType(t, undefined) === false, `${op}: type ${t} is known`);
  }
  // irreversible ones say so
  for (const op of ['kill_process', 'end_user_sessions', 'restore_security_agent']) {
    assert.equal(policy.ops[op].undo, null);
    assert.match(policy.ops[op].describe, /undone|inverse/i);
  }
  assert.equal(policy.ops.quarantine_file.verdict, 'allow');
  assert.ok(!Object.values(policy.ops).some(s => s.verdict === 'ask'), 'nothing is left as ask');
});

test('every action runs on its stated platforms (or stays dry-run(no-map) elsewhere)', async () => {
  for (const [op, s] of Object.entries(policy.ops)) {
    if (op === 'contain_host' || op === 'release_host') continue;
    for (const plat of ['linux', 'darwin']) {
      const runs = (ACTIONS[op]?.platforms || []).includes(plat);
      assert.equal(runs, s.platforms.includes(plat), `${op} on ${plat}: policy and code agree`);
    }
  }
  const h = new FakeHost('linux');
  const r = await go(h, 'disable_launch_item', { label: 'com.evil.agent' });
  assert.equal(r.outcome, 'dry-run(no-map)');
  assert.deepEqual(supportedActions(policy, 'linux').includes('disable_launch_item'), false);
  assert.ok(supportedActions(policy, 'darwin').includes('disable_launch_item'));
});

// ---------------------------------------------------------------- argument validation
test('arguments: injection-shaped values are refused for every typed argument', () => {
  const bad = ['a;b', '$(id)', '`id`', 'a b"', "a'b", '../x', 'a\nb', 'a\rb', 'аdmin' /* Cyrillic a */, '-rf', '', 'x'.repeat(300)];
  const cases = { username: 'alice', token: 'evil.service', domain: 'evil.example', label: 'com.evil.agent', ipnet: '203.0.113.9',
                  timestamp: '2026-12-14T11:50:00Z', fingerprint: 'SHA256:' + 'A'.repeat(43), sha256: 'a'.repeat(64), evidence: 'rem-20261214T1-abcdef12' };
  for (const [type, good] of Object.entries(cases)) {
    assert.equal(checkType(type, good), true, `${type} accepts ${good}`);
    for (const b of bad) assert.equal(checkType(type, b), false, `${type} refuses ${JSON.stringify(b)}`);
  }
  for (const p of ['/tmp/x\nrm', '/etc/../etc/shadow', '/a/./b', 'C:\\Windows\\..\\x', 'C:\\a\\b?.exe', '/a//b', 'relative/x'])
    assert.equal(checkType('filepath', p), false, `filepath refuses ${JSON.stringify(p)}`);
  for (const ip of ['10.0.0.0/0', '::/0', '1.2.3.4/33', '1.2.3', 'fe80::1%eth0', '1.2.3.4/abc'])
    assert.equal(checkType('ipnet', ip), false, `ipnet refuses ${ip}`);
  for (const ip of ['2001:db8::7', '203.0.113.0/24', '2001:db8::/48']) assert.equal(checkType('ipnet', ip), true, ip);
  assert.equal(checkType('taskname', '\\Microsoft\\Windows\\Evil'), true);
  assert.equal(checkType('taskname', 'evil.timer'), true);
  assert.equal(checkType('taskname', '\\..\\Evil'), false);
  // unknown op, missing or extra argument, wrong JSON type: fail closed
  const i = (op, args) => validateIntent({ op, args, task_id: 'rem-1', nonce: '12345678' }, policy).ok;
  assert.equal(i('rm_rf', {}), false);
  assert.equal(i('kill_process', { pid: 4242 }), false, 'start_time is required');
  assert.equal(i('kill_process', { pid: '4242', start_time: '2026-12-14T11:50:00Z' }), false);
  assert.equal(i('kill_process', { pid: 4242, start_time: '2026-12-14T11:50:00Z', tree: 'yes' }), false);
  assert.equal(i('kill_process', { pid: 4242, start_time: '2026-12-14T11:50:00Z', tree: true }), true, 'optional args may be given');
  assert.equal(i('block_ip', { ip: '1.2.3.4', direction: 'both', shell: 'x' }), false);
  assert.equal(i('__proto__', {}), false);
});

test('compatibility: a version 3 request to a version 2 node is refused', () => {
  const v2 = { version: 2, ops: { kill_process: { verdict: 'allow', args: { pid: 'int' } }, block_ip: { verdict: 'allow', args: { ip: 'ipv4', direction: 'enum:inbound,outbound,both' } } } };
  const i = (intent) => validateIntent({ ...intent, task_id: 'rem-1', nonce: '12345678' }, v2);
  assert.equal(i({ op: 'disable_local_account', args: { user: 'alice' } }).ok, false, 'unknown op');
  assert.equal(i({ op: 'kill_process', args: { pid: 4242, start_time: '2026-12-14T11:50:00Z' } }).ok, false, 'new argument');
  assert.equal(i({ op: 'block_ip', args: { ip: '2001:db8::7', direction: 'both' } }).ok, false, 'IPv6 on v2');
});

// ---------------------------------------------------------------- commands
test('commands: fixed argv per platform, values passed as separate arguments', () => {
  assert.deepEqual(commandFor('block_ip', { ip: '203.0.113.9', direction: 'inbound' }, 'linux'),
    [['iptables', '-I', 'INPUT', '-s', '203.0.113.9', '-m', 'comment', '--comment', 'agentic-fleet-block', '-j', 'DROP']]);
  assert.equal(commandFor('block_ip', { ip: '2001:db8::/48', direction: 'outbound' }, 'linux')[0][0], 'ip6tables');
  assert.deepEqual(commandFor('block_ip', { ip: '203.0.113.9', direction: 'both' }, 'darwin').slice(0, 2).map(c => c[4]),
    ['agentic_fleet_in', 'agentic_fleet_out']);
  assert.equal(commandFor('disable_launch_item', { label: 'x' }, 'linux'), null);
  for (const plat of ['linux', 'darwin']) for (const [op, s] of Object.entries(policy.ops))
    if (s.platforms.includes(plat)) assert.ok(s.preview[plat], `${op} has a ${plat} preview`);
});

// ---------------------------------------------------------------- block_ip / unblock_ip
for (const plat of ['linux', 'darwin']) {
  test(`${plat}: block_ip refuses protected addresses, blocks, re-runs, survives a reboot, unblocks`, async () => {
    const h = new FakeHost(plat);
    for (const ip of ['10.0.0.2', '10.0.0.0/24', '203.0.113.7', '10.0.0.53'])
      assert.equal((await go(h, 'block_ip', { ip, direction: 'both' })).outcome, 'refused', `${ip} is protected`);
    const r0 = await go(h, 'block_ip', { ip: '10.0.0.3', direction: 'both', protect: 'elastic.example.org:9200' });
    assert.equal(r0.outcome, 'refused', 'the containment allowlist (protect) is honored');
    assert.match(r0.message, /containment allowlist/);
    const dry = await go(h, 'block_ip', { ip: '198.51.100.0/24', direction: 'both' }, { live: false });
    assert.equal(dry.outcome, 'dry-run');
    assert.match(dry.message, /would run/);
    assert.equal(h.fw.size, 0, 'a dry run changes nothing');
    const r = await go(h, 'block_ip', { ip: '198.51.100.0/24', direction: 'both' });
    assert.equal(r.outcome, 'executed', r.message);
    assert.equal(h.fw.size, 2);
    assert.equal((await go(h, 'block_ip', { ip: '198.51.100.0/24', direction: 'both' })).outcome, 'no-change');
    // a reboot clears the rules; the executor puts them back
    h.fw.clear();
    const { reapplyBlocks } = await import(`${T}/node/actions.js`);
    assert.equal(reapplyBlocks(h.sys(), { pfRules: '/x' }), 2);
    const u = await go(h, 'unblock_ip', { evidence_id: r.id });
    assert.equal(u.outcome, 'executed', u.message);
    assert.equal(h.fw.size, 0);
    assert.equal((await go(h, 'unblock_ip', { evidence_id: r.id })).outcome, 'no-change');
    assert.equal(reapplyBlocks(h.sys(), {}), 0, 'an unblocked address is not re-applied');
  });
}

test('block_ip: IPv6 and CIDR coverage', () => {
  assert.equal(inNet('10.0.0.2', '10.0.0.0/24'), true);
  assert.equal(inNet('10.0.1.2', '10.0.0.0/24'), false);
  assert.equal(inNet('2001:db8::7', '2001:db8::/48'), true);
  assert.equal(inNet('10.0.0.2', '2001:db8::/48'), false);
});

// ---------------------------------------------------------------- kill_process
test('linux: kill_process checks identity, refuses a reused PID, protects fleet and sshd, kills a tree', async () => {
  const h = new FakeHost('linux');
  const start = new Date(h.procs.get(4242).start).toISOString();
  const reused = await go(h, 'kill_process', { pid: 4242, start_time: '2026-12-14T09:00:00Z' });
  assert.equal(reused.outcome, 'refused');
  assert.match(reused.message, /reused/);
  const hash = await go(h, 'kill_process', { pid: 4242, start_time: start, exe_sha256: 'f'.repeat(64) });
  assert.equal(hash.outcome, 'refused');
  assert.match((await go(h, 'kill_process', { pid: 77, start_time: new Date(h.procs.get(77).start).toISOString() })).message, /sshd is protected/);
  assert.match((await go(h, 'kill_process', { pid: 88, start_time: new Date(h.procs.get(88).start).toISOString() })).message, /AI Fleet/);
  const dry = await go(h, 'kill_process', { pid: 4242, start_time: start, tree: true }, { live: false });
  assert.match(dry.message, /kill -TERM 4243.*kill -TERM 4242/);
  h.procs.get(4242).stubborn = true;
  const sha = crypto.createHash('sha256').update('MINERBINARY').digest('hex');
  const r = await go(h, 'kill_process', { pid: 4242, start_time: start, exe_sha256: sha, tree: true });
  assert.equal(r.outcome, 'executed', r.message);
  assert.ok(h.calls.includes('kill -KILL 4242'), 'escalates to KILL after the grace period');
  assert.ok(!h.procs.has(4242) && !h.procs.has(4243));
  assert.equal((await go(h, 'kill_process', { pid: 4242, start_time: start })).outcome, 'no-change', 'gone: nothing to do');
});

test('macOS: kill_process checks the start time from ps', async () => {
  const h = new FakeHost('darwin');
  const start = new Date(h.procs.get(4242).start).toISOString();
  assert.equal((await go(h, 'kill_process', { pid: 4242, start_time: '2026-12-14T09:00:00Z' })).outcome, 'refused');
  const r = await go(h, 'kill_process', { pid: 4242, start_time: start });
  assert.equal(r.outcome, 'executed', r.message);
});

// ---------------------------------------------------------------- services
test('linux: disable_service records the start type; enable_service restores it; protected units refused', async () => {
  const h = new FakeHost('linux');
  for (const n of ['sshd', 'agentic-fleet-exec', 'elastic-agent', 'auditd'])
    assert.equal((await go(h, 'disable_service', { name: n })).outcome, 'refused', n);
  const r = await go(h, 'disable_service', { name: 'evil' });
  assert.equal(r.outcome, 'executed', r.message);
  assert.deepEqual(h.units['evil.service'], { enabled: 'disabled', active: 'inactive' });
  const rec = loadEvidence(h.sys(), r.id);
  assert.equal(rec.prior.enabled, 'enabled');
  assert.equal(rec.undo, 'enable_service');
  assert.equal((await go(h, 'disable_service', { name: 'evil' })).outcome, 'no-change');
  const u = await go(h, 'enable_service', { evidence_id: r.id });
  assert.equal(u.outcome, 'executed', u.message);
  assert.deepEqual(h.units['evil.service'], { enabled: 'enabled', active: 'active' });
  assert.equal((await go(h, 'enable_service', { evidence_id: r.id })).outcome, 'no-change', 'a second undo changes nothing');
  assert.equal((await go(h, 'enable_local_account', { evidence_id: r.id })).outcome, 'refused', 'an undo must match its record');
  assert.equal((await go(h, 'enable_service', { evidence_id: 'rem-20261214T1-nothere1' })).outcome, 'refused');
});

test('macOS: disable_service in the system domain, and gui/user domains need a uid', async () => {
  const h = new FakeHost('darwin');
  assert.equal((await go(h, 'disable_service', { name: 'com.evil.agent', domain: 'gui' })).outcome, 'refused');
  const r = await go(h, 'disable_service', { name: 'com.evil.agent' });
  assert.equal(r.outcome, 'executed', r.message);
  assert.deepEqual([h.launchd['system/com.evil.agent'].disabled, h.launchd['system/com.evil.agent'].loaded], [true, false]);
  const u = await go(h, 'enable_service', { evidence_id: r.id });
  assert.equal(u.outcome, 'executed', u.message);
  assert.deepEqual([h.launchd['system/com.evil.agent'].disabled, h.launchd['system/com.evil.agent'].loaded], [false, true]);
});

// ---------------------------------------------------------------- files
test('linux: quarantine_file keeps hash and metadata, refuses system and fleet paths, restore_file puts it back', async () => {
  const h = new FakeHost('linux');
  for (const p of ['/usr/bin/sudo', '/opt/agentic-fleet/poll-client.js', '/etc/agentic-fleet/node.env', '/var/lib/agentic-fleet-exec/x'])
    assert.equal((await go(h, 'quarantine_file', { path: p })).outcome, 'refused', p);
  h.put('/var/www/html/link.php', '', { link: '/etc/passwd' });
  assert.match((await go(h, 'quarantine_file', { path: '/var/www/html/link.php' })).message, /symbolic link/);
  const before = { ...h.files.get('/var/www/html/shell.php') };
  const r = await go(h, 'quarantine_file', { path: '/var/www/html/shell.php' });
  assert.equal(r.outcome, 'executed', r.message);
  assert.ok(!h.files.has('/var/www/html/shell.php'));
  const q = [...h.files.keys()].find(k => k.includes('/quarantine/'));
  assert.equal(h.files.get(q).mode, 0o400, 'no execute permission in quarantine');
  const rec = loadEvidence(h.sys(), r.id);
  assert.equal(rec.file.uid, 33);
  assert.equal(rec.file.mode, 0o755);
  assert.match(rec.file.sha256, /^[0-9a-f]{64}$/);
  assert.equal((await go(h, 'quarantine_file', { path: '/var/www/html/shell.php' })).outcome, 'no-change');
  const u = await go(h, 'restore_file', { evidence_id: r.id });
  assert.equal(u.outcome, 'executed', u.message);
  const after = h.files.get('/var/www/html/shell.php');
  assert.deepEqual([after.uid, after.gid, after.mode, after.mtime], [before.uid, before.gid, before.mode, before.mtime]);
  // nothing is overwritten
  const r2 = await go(h, 'quarantine_file', { path: '/var/www/html/shell.php' });
  h.put('/var/www/html/shell.php', 'new');
  assert.match((await go(h, 'restore_file', { evidence_id: r2.id })).message, /exists now/);
});

// ---------------------------------------------------------------- accounts
test('linux: disable_local_account locks and expires; protects root, uid 0 and the last admin; undo restores', async () => {
  const h = new FakeHost('linux', { env: { PROTECTED_ACCOUNTS: 'svc' } });
  assert.equal((await go(h, 'disable_local_account', { user: 'root' })).outcome, 'refused');
  assert.equal((await go(h, 'disable_local_account', { user: 'svc' })).outcome, 'refused');
  assert.equal((await go(h, 'disable_local_account', { user: 'nobody9' })).outcome, 'refused');
  const r = await go(h, 'disable_local_account', { user: 'bob' });
  assert.equal(r.outcome, 'executed', r.message);
  assert.match(h.text('/etc/shadow'), /^bob:!\$6\$h:20000:0:99999:7::0:$/m);
  assert.equal((await go(h, 'disable_local_account', { user: 'bob' })).outcome, 'no-change');
  const last = await go(h, 'disable_local_account', { user: 'alice' });
  assert.equal(last.outcome, 'refused', 'alice is now the last enabled administrator');
  assert.match(last.message, /last enabled administrator/);
  const u = await go(h, 'enable_local_account', { evidence_id: r.id });
  assert.equal(u.outcome, 'executed', u.message);
  assert.match(h.text('/etc/shadow'), /^bob:\$6\$h:20000:0:99999:7:::$/m);
});

test('macOS: disable_local_account with pwpolicy, last-admin check, undo', async () => {
  const h = new FakeHost('darwin');
  const r = await go(h, 'disable_local_account', { user: 'bob' });
  assert.equal(r.outcome, 'executed', r.message);
  assert.equal(h.mac.users.bob.disabled, true);
  assert.equal((await go(h, 'disable_local_account', { user: 'alice' })).outcome, 'refused', 'last enabled admin (root is not counted on macOS)');
  assert.equal((await go(h, 'enable_local_account', { evidence_id: r.id })).outcome, 'executed');
  assert.equal(h.mac.users.bob.disabled, false);
});

for (const plat of ['linux', 'darwin']) {
  test(`${plat}: remove_group_member and add_group_member round trip; last admin protected`, async () => {
    const h = new FakeHost(plat);
    const group = plat === 'darwin' ? 'admin' : 'sudo';
    assert.equal((await go(h, 'remove_group_member', { user: 'bob', group: 'Administrators' })).outcome, 'refused');
    const r = await go(h, 'remove_group_member', { user: 'bob', group });
    assert.equal(r.outcome, 'executed', r.message);
    assert.equal((await go(h, 'remove_group_member', { user: 'bob', group })).outcome, 'no-change');
    if (plat === 'linux') assert.equal((await go(h, 'remove_group_member', { user: 'alice', group })).outcome, 'refused');
    const u = await go(h, 'add_group_member', { evidence_id: r.id });
    assert.equal(u.outcome, 'executed', u.message);
    const members = plat === 'darwin' ? h.mac.admin : h.text('/etc/group').match(/^sudo:x:27:(.*)$/m)[1].split(',');
    assert.ok(members.includes('bob'));
  });

  test(`${plat}: require_password_change and cancel_password_change`, async () => {
    const h = new FakeHost(plat);
    assert.equal((await go(h, 'require_password_change', { user: 'root' })).outcome, 'refused');
    const r = await go(h, 'require_password_change', { user: 'alice' });
    assert.equal(r.outcome, 'executed', r.message);
    assert.equal((await go(h, 'require_password_change', { user: 'alice' })).outcome, 'no-change');
    assert.equal((await go(h, 'cancel_password_change', { evidence_id: r.id })).outcome, 'executed');
    if (plat === 'linux') assert.match(h.text('/etc/shadow'), /^alice:\$6\$h:20000:/m);
    else assert.equal(h.mac.users.alice.npr, '0');
  });

  test(`${plat}: revoke_ssh_key comments out one key by fingerprint; restore_ssh_key uncomments it`, async () => {
    const h = new FakeHost(plat);
    const file = plat === 'darwin' ? '/Users/alice/.ssh/authorized_keys' : '/home/alice/.ssh/authorized_keys';
    const fp = keyFingerprint(h.text(file).split('\n')[0]);
    assert.match(fp, /^SHA256:[A-Za-z0-9+/]{43}$/);
    assert.equal((await go(h, 'revoke_ssh_key', { user: 'alice', fingerprint: 'SHA256:' + 'B'.repeat(43) })).outcome, 'refused');
    const before = h.text(file);
    const r = await go(h, 'revoke_ssh_key', { user: 'alice', fingerprint: fp });
    assert.equal(r.outcome, 'executed', r.message);
    assert.match(h.text(file), /^#agentic-fleet-revoked:rem-[^#]+# ssh-ed25519/m);
    assert.equal(h.files.get(file).mode, 0o600, 'owner and mode kept');
    assert.ok([...h.files.keys()].some(k => k.endsWith('authorized_keys.before')), 'a copy is kept');
    assert.equal((await go(h, 'revoke_ssh_key', { user: 'alice', fingerprint: fp })).outcome, 'no-change');
    assert.equal((await go(h, 'restore_ssh_key', { evidence_id: r.id })).outcome, 'executed');
    assert.equal(h.text(file), before);
  });

  test(`${plat}: cron entry disabled by line hash and enabled again`, async () => {
    const h = new FakeHost(plat);
    const file = plat === 'darwin' ? '/usr/lib/cron/tabs/alice' : '/var/spool/cron/crontabs/alice';
    const line = h.text(file).split('\n')[0];
    const r = await go(h, 'disable_scheduled_task', { kind: 'cron', line_sha256: lineSha(line) });
    assert.equal(r.outcome, 'executed', r.message);
    assert.ok(h.text(file).startsWith('#agentic-fleet-disabled:'));
    assert.equal((await go(h, 'disable_scheduled_task', { kind: 'cron', line_sha256: lineSha(line) })).outcome, 'no-change');
    assert.equal((await go(h, 'enable_scheduled_task', { evidence_id: r.id })).outcome, 'executed');
    assert.equal(h.text(file).split('\n')[0], line);
    assert.equal((await go(h, 'disable_scheduled_task', { kind: 'cron', line_sha256: 'a'.repeat(64) })).outcome, 'refused');
  });

  test(`${plat}: block_domain uses a marked hosts block; protected names refused; unblock removes it`, async () => {
    const h = new FakeHost(plat);
    assert.equal((await go(h, 'block_domain', { domain: 'example.org' })).outcome, 'refused', 'covers the orchestrator');
    assert.equal((await go(h, 'block_domain', { domain: 'elastic.example.org', protect: 'elastic.example.org:9200' })).outcome, 'refused');
    const before = h.text('/etc/hosts');
    const r = await go(h, 'block_domain', { domain: 'evil.example' });
    assert.equal(r.outcome, 'executed', r.message);
    assert.match(h.text('/etc/hosts'), /# BEGIN agentic-fleet[^\n]*\n0\.0\.0\.0 evil\.example # agentic-fleet:rem-[^\n]+\n:: evil\.example[^\n]+\n# END agentic-fleet/);
    assert.equal((await go(h, 'block_domain', { domain: 'evil.example' })).outcome, 'no-change');
    assert.equal((await go(h, 'unblock_domain', { evidence_id: r.id })).outcome, 'executed');
    assert.equal(h.text('/etc/hosts'), before);
  });

  test(`${plat}: end_user_sessions signs the user out and refuses protected accounts`, async () => {
    const h = new FakeHost(plat);
    assert.equal((await go(h, 'end_user_sessions', { user: 'root' })).outcome, 'refused');
    const r = await go(h, 'end_user_sessions', { user: 'alice' });
    assert.equal(r.outcome, 'executed', r.message);
    assert.equal((await go(h, 'end_user_sessions', { user: 'alice' })).outcome, 'no-change');
  });

  test(`${plat}: restore_security_agent only for SECURITY_AGENTS, and reports the state after`, async () => {
    const h = new FakeHost(plat);
    assert.equal((await go(h, 'restore_security_agent', { name: 'evil' })).outcome, 'refused');
    const name = plat === 'darwin' ? 'co.elastic.elastic-agent' : 'auditd';
    const r = await go(h, 'restore_security_agent', { name });
    assert.equal(r.outcome, 'executed', r.message);
    assert.equal((await go(h, 'restore_security_agent', { name })).outcome, 'no-change');
  });
}

test('linux: systemd timer disabled and enabled as recorded', async () => {
  const h = new FakeHost('linux');
  const r = await go(h, 'disable_scheduled_task', { kind: 'systemd_timer', name: 'evil.timer' });
  assert.equal(r.outcome, 'executed', r.message);
  assert.equal(h.units['evil.timer'].enabled, 'disabled');
  assert.equal((await go(h, 'enable_scheduled_task', { evidence_id: r.id })).outcome, 'executed');
  assert.deepEqual(h.units['evil.timer'], { enabled: 'enabled', active: 'active' });
});

test('macOS: disable_launch_item moves the plist aside; enable_launch_item puts it back and loads it', async () => {
  const h = new FakeHost('darwin');
  assert.equal((await go(h, 'disable_launch_item', { label: 'agentic-fleet.exec' })).outcome, 'refused');
  const p = '/Library/LaunchDaemons/com.evil.agent.plist';
  const r = await go(h, 'disable_launch_item', { label: 'com.evil.agent' });
  assert.equal(r.outcome, 'executed', r.message);
  assert.ok(!h.files.has(p));
  assert.equal(h.launchd['system/com.evil.agent'].loaded, false);
  assert.equal((await go(h, 'disable_launch_item', { label: 'com.evil.agent' })).outcome, 'no-change');
  assert.equal((await go(h, 'enable_launch_item', { evidence_id: r.id })).outcome, 'executed');
  assert.ok(h.files.has(p));
  assert.equal(h.launchd['system/com.evil.agent'].loaded, true);
});

test('linux: restore_audit_policy re-applies the baseline; revert_audit_policy puts back what was there', async () => {
  const h = new FakeHost('linux');
  assert.equal((await go(h, 'restore_audit_policy', {})).outcome, 'refused', 'no baseline yet');
  h.put('/var/lib/agentic-fleet-exec/baseline/audit.rules', '-w /etc/passwd -p wa -k identity\n-w /etc/shadow -p wa -k identity\n');
  h.audit = [];                                    // an attacker cleared the rules
  const r = await go(h, 'restore_audit_policy', {});
  assert.equal(r.outcome, 'executed', r.message);
  assert.equal(h.audit.length, 2);
  assert.equal((await go(h, 'restore_audit_policy', {})).outcome, 'no-change');
  assert.equal((await go(h, 'revert_audit_policy', { evidence_id: r.id })).outcome, 'executed');
  assert.equal(h.audit.length, 0);
  assert.equal((await go(new FakeHost('darwin'), 'restore_audit_policy', {})).outcome, 'dry-run(no-map)');
});

// ---------------------------------------------------------------- the orchestrator side
test('mint: protect is set from the containment allowlist, never from the request', () => {
  const dir = fs.mkdtempSync(path.join((process.env.TMPDIR || '/tmp'), 'rem-mint-'));
  fs.writeFileSync(path.join(dir, 'ws-1.key'), 'a'.repeat(64));
  const req = { id: 'rem-20261214T120000Z-abcdef12', node_uid: 'n1', hostname: 'ws-1', op: 'block_ip', reason: 'C2 address',
                requested_by: 'kim', args: { ip: '203.0.113.9', direction: 'both', protect: '' } };
  const r = mint(req, { policy, keyDir: dir, containAllow: 'elastic.example.org:9200' });
  assert.ok(!r.error, r.error);
  assert.equal(r.entry.request.intent.args.protect, 'elastic.example.org:9200');
  const k = mint({ ...req, op: 'kill_process', args: { pid: 4242, start_time: '2026-12-14T11:50:00Z', protect: 'x:1' } }, { policy, keyDir: dir });
  assert.match(k.error, /unexpected arg: protect/);
  const k2 = mint({ ...req, op: 'kill_process', args: { pid: 4242, start_time: '2026-12-14T11:50:00Z' } }, { policy, keyDir: dir });
  assert.ok(!k2.error, k2.error);
  assert.equal(k2.entry.request.intent.args.protect, undefined);
});
