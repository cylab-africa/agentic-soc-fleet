// v0.4: node model calls through the orchestrator (model relay).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { checkRequest, makeRelay, relaySettings, readEnv, Placeholders } from '../registration/model-relay.js';
import http from 'node:http';
import { openState, getRelayUsage, reserveRelayUsage, adjustRelayUsage } from '../common/state.js';
import { callModel, modelSettings, netError } from '../node/model.js';

const tool = { name: 'ping', description: 'p', parameters: { type: 'object', properties: {} } };
const ok = { system: 's', user: ['stable', 'step'], tools: [tool], force: true };

test('requests are checked before any model call', () => {
  assert.equal(checkRequest(ok), null);
  assert.match(checkRequest({ ...ok, system: 5 }), /system/);
  assert.match(checkRequest({ ...ok, user: [1] }), /user/);
  assert.match(checkRequest({ ...ok, tools: [{ name: 'bad name!', description: 'x', parameters: {} }] }), /name/);
  assert.match(checkRequest({ ...ok, tools: Array(101).fill(tool) }), /at most 100/);
  assert.match(checkRequest({ ...ok, force: 'yes' }), /force/);
});

test('no relay configured: 503, and the model is never called', async () => {
  let called = 0;
  const relay = makeRelay({ settings: () => null, call: async () => { called++; }, log: () => {} });
  const r = await relay('n1', 'web01', ok);
  assert.equal(r.status, 503);
  assert.equal(called, 0);
});

test('a relayed call returns only the result, never the settings or key', async () => {
  const S = { backend: 'litellm', model: 'claude-x', key: 'SECRET-KEY', url: 'https://gw.example.org' };
  const relay = makeRelay({ settings: () => S, log: () => {},
    call: async (s, system, user, tools, force) => {
      assert.deepEqual(user, ['stable', 'step'], 'parts are passed on, so the orchestrator can cache');
      assert.equal(force, true);
      return { calls: [{ name: 'ping', args: {} }], text: '', tokens: 12, cacheRead: 10, cacheWrite: 0 };
    } });
  const r = await relay('n1', 'web01', ok);
  assert.equal(r.status, 200);
  assert.deepEqual(r.json.calls, [{ name: 'ping', args: {} }]);
  assert.equal(r.json.cacheRead, 10);
  assert.ok(!JSON.stringify(r.json).includes('SECRET-KEY'));
  assert.ok(!JSON.stringify(r.json).includes('gw.example.org'));
});

test('at most two calls at a time per node; provider errors become 502', async () => {
  let release;
  const gate = new Promise(r => { release = r; });
  const relay = makeRelay({ settings: () => ({ backend: 'x', model: 'm' }), log: () => {},
    call: async () => { await gate; return { calls: [], text: 't', tokens: 1 }; } });
  const a = relay('n1', 'h', ok), b = relay('n1', 'h', ok);
  const c = await relay('n1', 'h', ok);
  assert.equal(c.status, 429);
  const other = relay('n2', 'h2', ok);     // another node is not limited by n1
  release();
  assert.equal((await a).status, 200); assert.equal((await b).status, 200); assert.equal((await other).status, 200);
  const failing = makeRelay({ settings: () => ({ backend: 'x', model: 'm' }), log: () => {},
    call: async () => { throw new Error('model endpoint returned HTTP 500: boom'); } });
  const f = await failing('n1', 'h', ok);
  assert.equal(f.status, 502);
  assert.match(f.json.error, /the model call failed/);
  assert.doesNotMatch(f.json.error, /boom/, 'the provider\'s own words stay on the orchestrator');
});

test('per-node call-rate limit returns 429 with Retry-After; other nodes and the next window are unaffected', async () => {
  let t = 1_000_000_000_000;
  const relay = makeRelay({ settings: () => ({ backend: 'x', model: 'm' }), log: () => {}, callsPerMin: 3, now: () => t,
    call: async () => ({ calls: [], text: '', tokens: 1 }) });
  for (let i = 0; i < 3; i++) assert.equal((await relay('n1', 'h', ok)).status, 200);
  const r = await relay('n1', 'h', ok);
  assert.equal(r.status, 429);
  assert.equal(r.headers['Retry-After'], '60');
  assert.equal((await relay('n2', 'h', ok)).status, 200, 'another node is not rate-limited by n1');
  t += 61_000;
  assert.equal((await relay('n1', 'h', ok)).status, 200, 'the 60s window rolled over');
});

test('per-node daily token budget, counted from the replies actual usage', async () => {
  let t = 1_700_000_000_000;
  const relay = makeRelay({ settings: () => ({ backend: 'x', model: 'm' }), log: () => {}, tokensPerDay: 100, now: () => t,
    call: async () => ({ calls: [], text: '', tokens: 60 }) });
  assert.equal((await relay('n1', 'h', ok)).status, 200);   // 0 -> 60 used
  assert.equal((await relay('n1', 'h', ok)).status, 200);   // 60 -> 120 used
  const r = await relay('n1', 'h', ok);                     // 120 >= 100: refused
  assert.equal(r.status, 429);
  assert.match(r.json.error, /daily token budget/);
});

test('a prompt-character rate caps how much a node can push per minute', async () => {
  let t = 1_800_000_000_000;
  const relay = makeRelay({ settings: () => ({ backend: 'x', model: 'm' }), log: () => {}, promptCharsPerMin: 20, now: () => t,
    call: async () => ({ calls: [], text: '', tokens: 1 }) });
  assert.equal((await relay('n1', 'h', { ...ok, system: '', user: ['x'.repeat(15)] })).status, 200);
  const r = await relay('n1', 'h', { ...ok, system: '', user: ['x'.repeat(15)] });   // 30 > 20
  assert.equal(r.status, 429);
  assert.match(r.json.error, /prompt-character/);
});

test('placeholder-map state is rebuilt when it grows too large or the node is unenrolled', async () => {
  let t = 4_000_000_000_000, live = ['n1'], captured = [];
  const S = { backend: 'x', model: 'm', placeholders: true, internalRanges: ['10.0.0.0/8'], internalSuffixes: [] };
  const relay = makeRelay({ settings: () => S, log: () => {}, now: () => t, activeUids: () => live, idleMs: 1e12, maxMapTokens: 3,
    call: async (s, system, user) => { captured.push(user); return { calls: [], text: '', tokens: 1 }; } });
  await relay('n1', 'h', { ...ok, user: ['10.0.0.1 10.0.0.2'] });   // IP_1, IP_2 (size 2)
  await relay('n1', 'h', { ...ok, user: ['10.0.0.3 10.0.0.4'] });   // reuse -> IP_3, IP_4 (size 4 > 3)
  await relay('n1', 'h', { ...ok, user: ['10.0.0.9'] });            // over cap: rebuilt -> IP_1
  assert.match(captured.at(-1)[0], /\bIP_1\b/, 'the oversized map was rebuilt');
  live = [];                                                        // n1 removed from the fleet
  await relay('n1', 'h', { ...ok, user: ['10.0.0.9'] });            // sweep drops its state -> fresh map
  assert.match(captured.at(-1)[0], /\bIP_1\b/);
});

test('relay settings come from model-relay.env and the relay key file', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'relay-'));
  const env = path.join(dir, 'model-relay.env'), key = path.join(dir, 'model-relay.key');
  assert.equal(relaySettings(env, key), null, 'no file: no relay');
  fs.writeFileSync(env, 'LLM_BACKEND=litellm\nLLM_URL=https://gw.example.org\nLLM_MODEL=us.anthropic.claude-haiku-5-5\n');
  fs.writeFileSync(key, 'k-123\n');
  const S = relaySettings(env, key);
  assert.equal(S.key, 'k-123');
  assert.equal(S.cache, true, 'the relay caches for Claude models');
  fs.writeFileSync(env, 'LLM_BACKEND=fleet\n');
  assert.equal(relaySettings(env, key), null, 'a relay never relays to itself');
  assert.equal(readEnv(path.join(dir, 'missing')), null);
});

test('a node on the fleet backend needs no key and uses its own certificate', () => {
  const S = modelSettings({ LLM_BACKEND: 'fleet', POLL_URL: 'https://orch.example.org:8773/poll' },
                         () => 'should-not-be-read', { tlsDir: '/etc/agentic-fleet/mcp-tls' });
  assert.equal(S.url, 'https://orch.example.org:8773/model');
  assert.equal(S.key, null);
  assert.equal(S.clientCert, '/etc/agentic-fleet/mcp-tls/node.crt');
  assert.equal(S.ca, '/etc/agentic-fleet/mcp-tls/ca.crt');
  assert.throws(() => modelSettings({ LLM_BACKEND: 'fleet' }, () => null), /POLL_URL/);
});

test('placeholders: the provider sees tokens, the node gets real values', async () => {
  let seen;
  const S = { backend: 'litellm', model: 'm', placeholders: true, internalRanges: ['10.0.0.0/8'], internalSuffixes: ['corp.example'] };
  const relay = makeRelay({ settings: () => S, log: () => {}, fleetNames: () => ['db7'],
    call: async (s, system, user) => {
      seen = JSON.stringify([system, user]);
      return { calls: [{ name: 'ping', args: { host: 'HOST_1', ip: 'IP_1' } }], text: 'HOST_2 is quiet', tokens: 1 };
    } });
  const r = await relay('n1', 'web01', { ...ok, user: ['web01 saw 10.1.2.3', 'and db7 and 8.8.8.8'] });
  for (const secret of ['web01', '10.1.2.3', 'db7']) assert.ok(!seen.includes(secret), secret);
  assert.ok(seen.includes('8.8.8.8'), 'public addresses stay');
  assert.deepEqual(r.json.calls[0].args, { host: 'web01', ip: '10.1.2.3' });
  assert.equal(r.json.text, 'db7 is quiet');
});

test('user names and passwords in a node\'s results do not reach the provider', async () => {
  let seen;
  const S = { backend: 'litellm', model: 'm', placeholders: true, internalRanges: [], internalSuffixes: [] };
  const relay = makeRelay({ settings: () => S, log: () => {}, fleetNames: () => [],
    call: async (s, system, user) => { seen = [system, ...user].join('\n'); return { calls: [{ name: 'ping', args: { path: '/home/USER_1/x' } }], text: 'USER_1 ran it', tokens: 1 }; } });
  const user = ['Case', '"user","command"\n"alice","mysqldump -u root -pZq9xk db"\n"root","init"'];
  const r = await relay('n1', 'web01', { ...ok, user });
  assert.ok(!/alice|Zq9xk/.test(seen), seen);
  assert.match(seen, /"USER_1","mysqldump -u USER_\d+ -p\[REDACTED\] db"/); assert.match(seen, /"USER_\d+","init"/); assert.ok(!/"root"/.test(seen));
  assert.deepEqual(r.json.calls[0].args, { path: '/home/alice/x' }); assert.equal(r.json.text, 'alice ran it');
  S.placeholders = false;
  await relay('n1', 'web01', { ...ok, user }); assert.match(seen, /alice/, 'off: sent as it is');
});

test('placeholders are on unless model-relay.env turns them off', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'relay-')), env = path.join(dir, 'e'), key = path.join(dir, 'k');
  fs.writeFileSync(key, 'k');
  for (const [line, on] of [['', true], ['LLM_PLACEHOLDERS=', true], ['LLM_PLACEHOLDERS=true', true], ['LLM_PLACEHOLDERS=false', false], ['LLM_PLACEHOLDERS=off', false]]) {
    fs.writeFileSync(env, `LLM_BACKEND=litellm\nLLM_URL=https://gw.example.org\nLLM_MODEL=m\n${line}\n`);
    assert.equal(relaySettings(env, key).placeholders, on, line);
  }
  fs.rmSync(dir, { recursive: true });
});

test('placeholders without ranges use the private ranges', () => {
  const ph = new Placeholders();
  assert.equal(ph.mask('192.168.1.5 and 172.20.0.1 and 172.40.0.1'), 'IP_1 and IP_2 and 172.40.0.1');
});

test('subnet-preserving mode: same /24 shares a prefix, round-trips, default is unchanged', () => {
  const ph = new Placeholders([], [], { subnet: true });
  // Two hosts in 10.0.5.x share IP_1_*, a host in 10.0.9.x is IP_2_*; the real
  // network prefix is hidden but the model can see the block structure.
  const masked = ph.mask('scan 10.0.5.10 and 10.0.5.20 then 10.0.9.3');
  assert.equal(masked, 'scan IP_1_10 and IP_1_20 then IP_2_3');
  // The real values never appear in what the provider sees.
  assert.doesNotMatch(masked, /10\.0\./);
  // Unmasking restores the real addresses exactly.
  assert.equal(ph.unmask(masked), 'scan 10.0.5.10 and 10.0.5.20 then 10.0.9.3');
  assert.equal(ph.unmask({ cmd: 'nmap IP_1_10', list: ['IP_2_3'] }).cmd, 'nmap 10.0.5.10');

  // Default (flat) mode is untouched.
  const flat = new Placeholders();
  assert.equal(flat.mask('10.0.5.10 and 10.0.5.20'), 'IP_1 and IP_2');
});

test('a node learns what kind of failure it was, never the provider\'s address or words', async () => {
  let answer;
  const srv = http.createServer((q, s) => { q.resume(); q.on('end', () => answer(s)); });
  await new Promise(r => srv.listen(0, '127.0.0.1', r));
  const port = srv.address().port, lines = [];
  const relay = (over = {}) => makeRelay({ log: (l) => lines.push(l),
    settings: () => ({ ...modelSettings({ LLM_BACKEND: 'deepseek', LLM_URL: `http://127.0.0.1:${port}/v1`, LLM_MODEL: 'm' }, () => 'SECRET-KEY'), timeout: 1, ...over }) });
  const cases = [
    [/returned HTTP 401/, (s) => { s.writeHead(401); s.end('{"error":"key SECR***KEY of org-private, see https://provider.example"}'); }],
    [/returned non-JSON/, (s) => s.end('<html>provider.example</html>')],
    [/no reply from the model within 1 s/, () => {}],
    [/could not be reached \(ECONNRESET\)/, (s) => s.socket.destroy()],
  ];
  try {
    for (const [want, how] of cases) {
      answer = how;
      const r = await relay()('n1', 'web01', { ...ok, force: false });
      assert.equal(r.status, 502);
      assert.match(r.json.error, want);
      assert.match(r.json.error, /journalctl -u agentic-fleet-poll/);
      assert.doesNotMatch(r.json.error, /127\.0\.0\.1|SECR|org-private|provider\.example/);
    }
  } finally { srv.closeAllConnections(); srv.close(); }
  assert.match(lines.join('\n'), /org-private/, 'the orchestrator log has the details');
  assert.match(lines.join('\n'), new RegExp(`127\\.0\\.0\\.1:${port}.*no reply`));
  const bad = await makeRelay({ log: (l) => lines.push(l), settings: () => { throw new Error('LLM_URL uses plain HTTP to gw.internal.example'); } })('n1', 'h', ok);
  assert.equal(bad.status, 503);
  assert.doesNotMatch(bad.json.error, /gw\.internal/);
  assert.match(lines.at(-1), /gw\.internal/);
});

test('a failed connection says why, also when Node.js gives an empty message', async () => {
  const inner = ['::1', '127.0.0.1'].map(a => Object.assign(new Error(`connect ECONNREFUSED ${a}:9`), { code: 'ECONNREFUSED' }));
  assert.equal(netError(Object.assign(new AggregateError(inner, ''), { code: 'ECONNREFUSED' })), 'connect ECONNREFUSED ::1:9; connect ECONNREFUSED 127.0.0.1:9');
  assert.equal(netError(Object.assign(new Error('socket hang up'), { code: 'ECONNRESET' })), 'socket hang up (ECONNRESET)');
  assert.equal(netError(new Error('plain')), 'plain');
  const S = modelSettings({ LLM_BACKEND: 'ollama', LLM_URL: 'http://localhost:1', LLM_MODEL: 'm' }, () => null);
  await assert.rejects(callModel(S, 's', 'u', []), /request to http:\/\/localhost:1\/api\/chat failed: .*ECONNREFUSED/);
});

const store = (db) => ({ reserve: (u, d, n, l) => reserveRelayUsage(db, u, d, n, l), adjust: (u, d, n) => adjustRelayUsage(db, u, d, n) });

test('the daily token budget survives a restart, and a new day starts at zero', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'relay-use-')), file = path.join(dir, 'fleet.db');
  let t = Date.parse('2026-12-29T10:00:00Z'), called = 0;
  const start = () => {                  // a poll server start: a new relay on the same database file
    const db = openState(file);
    return { db, relay: makeRelay({ settings: () => ({ backend: 'x', model: 'm' }), log: () => {}, tokensPerDay: 100, now: () => t,
      usageStore: store(db),
      call: async () => { called++; return { calls: [], text: '', tokens: 60 }; } }) };
  };
  let s = start();
  assert.equal((await s.relay('n1', 'h', ok)).status, 200);
  assert.equal((await s.relay('n1', 'h', ok)).status, 200);
  s.db.close(); s = start();
  const r = await s.relay('n1', 'h', ok);
  assert.equal(r.status, 429); assert.match(r.json.error, /daily token budget/); assert.equal(called, 2, 'no call was made');
  assert.equal((await s.relay('n2', 'h', ok)).status, 200, 'another node has its own count');
  assert.deepEqual(getRelayUsage(s.db, 'n1', '2026-12-29'), { calls: 2, tokens: 120 });
  t += 86400e3;
  assert.equal((await s.relay('n1', 'h', ok)).status, 200, 'the next day');
  s.db.close(); fs.rmSync(dir, { recursive: true });
});

test('two calls at once cannot both use the last of the daily budget', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'relay-use-')), file = path.join(dir, 'fleet.db');
  const a = openState(file), b = openState(file);          // two servers on one file, the harder case
  let release, called = 0; const gate = new Promise((r) => { release = r; });
  const now = () => Date.parse('2026-12-29T10:00:00Z');
  const relay = (db) => makeRelay({ settings: () => ({ backend: 'x', model: 'm', max_tokens: 60 }), log: () => {}, tokensPerDay: 100, now, usageStore: store(db),
    call: async () => { called++; await gate; return { calls: [], text: '', tokens: 20 }; } });
  const ra = relay(a), rb = relay(b);
  const first = ra('n1', 'h', ok);
  for (const other of [ra, rb]) assert.equal((await other('n1', 'h', ok)).status, 429, 'the first call holds most of the budget');
  assert.equal(called, 1);
  release(); assert.equal((await first).status, 200);
  assert.deepEqual(getRelayUsage(a, 'n1', '2026-12-29'), { calls: 1, tokens: 20 }, 'corrected to what it really used');
  assert.equal((await rb('n1', 'h', ok)).status, 200, 'and the rest is free again');
  a.close(); b.close(); fs.rmSync(dir, { recursive: true });
});

test('a stop during a call keeps its cost; failures give it back only when nothing was billed', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'relay-use-')), db = openState(path.join(dir, 'fleet.db'));
  const used = (n) => getRelayUsage(db, n, '2026-12-29').tokens, now = () => Date.parse('2026-12-29T10:00:00Z');
  const run = (uid, call) => makeRelay({ settings: () => ({ backend: 'x', model: 'm', max_tokens: 50 }), log: () => {}, now, usageStore: store(db), call })(uid, 'h', ok);
  run('stopped', () => new Promise(() => {}));             // never comes back
  assert.ok(used('stopped') >= 50);
  const fail = (safe) => async () => { throw Object.assign(new Error('x'), { safe }); };
  await run('refused', fail('the model provider returned HTTP 401')); assert.equal(used('refused'), 0);
  await run('late', fail('no reply from the model within 300 s')); assert.ok(used('late') >= 50);
  await run('uncounted', async () => ({ calls: [], text: '', tokens: 0 })); assert.ok(used('uncounted') >= 50);
  db.close(); fs.rmSync(dir, { recursive: true });
});

test('no call without working usage records; a reply is never lost, and its cost is settled first', async () => {
  const lines = [], calls = []; let broken = false; const taken = [];
  const bad = () => { if (broken) throw new Error('disk I/O error'); };
  const relay = makeRelay({ settings: () => ({ backend: 'x', model: 'm', max_tokens: 50 }), log: (l) => lines.push(l),
    usageStore: { reserve: () => { bad(); return { ok: true, used: 0 }; }, adjust: (u, d, n) => { bad(); taken.push(n); } },
    call: async () => { calls.push(1); broken = calls.length === 1; return { calls: [], text: 'hi', tokens: 1 }; } });
  assert.equal((await relay('n1', 'h', ok)).json.text, 'hi', 'the disk failed during the call');
  assert.match(lines.join('\n'), /cannot record the usage/); assert.equal(taken.length, 0);
  const r = await relay('n1', 'h', ok);
  assert.equal(r.status, 503); assert.doesNotMatch(r.json.error, /disk/); assert.equal(calls.length, 1, 'no call was made');
  broken = false;
  assert.equal((await relay('n1', 'h', ok)).status, 200); assert.equal(taken.length, 2, 'the held correction, then this call\'s');
});
