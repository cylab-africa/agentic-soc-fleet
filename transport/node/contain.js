// Host containment for Linux and macOS nodes (contain_host / release_host).
//
// Containment blocks all network traffic except what keeps the node managed
// and observable: the orchestrator (poll and report), the endpoints the
// orchestrator put in the approved intent (Elasticsearch and Fleet Server, so
// SIEM telemetry keeps flowing), this node's model endpoint (so node
// investigations keep working), its DNS resolvers, DHCP, and loopback. Names
// are resolved once, when containment starts, and the rules allow those
// addresses only.
//
//   Linux   iptables and ip6tables chains AGENTIC_FLEET_CONTAIN_{IN,OUT,FWD},
//           jumped to first from INPUT, OUTPUT and FORWARD; everything else
//           is dropped, existing connections included (no conntrack accept).
//   macOS   pf anchor com.apple/agentic-fleet-contain (no /etc/pf.conf edit),
//           then the state table is flushed so existing connections end.
//
// The executor re-applies containment at start-up (it survives a reboot) and
// checks that the orchestrator is reachable. If it is never reachable within
// AUTO_RELEASE_MINUTES of containment starting (a self-lockout, for example a
// wrong allowlist), the node releases itself, so a release can still reach it.

import dns from 'node:dns';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

export const AUTO_RELEASE_MINUTES = Number(process.env.EXEC_CONTAIN_AUTO_RELEASE_MIN || 10);
export const PF_CONTAIN_ANCHOR = 'com.apple/agentic-fleet-contain';
const CHAINS = { in: 'AGENTIC_FLEET_CONTAIN_IN', out: 'AGENTIC_FLEET_CONTAIN_OUT', fwd: 'AGENTIC_FLEET_CONTAIN_FWD' };
const BASE = { in: 'INPUT', out: 'OUTPUT', fwd: 'FORWARD' };

// ------------------------------------------------------------------ settings

// KEY=VALUE lines of the node's settings file (node.env).
export function readNodeEnv(file = process.env.FLEET_NODE_ENV || '/etc/agentic-fleet/node.env') {
  const out = {};
  let t = '';
  try { t = fs.readFileSync(file, 'utf8'); } catch { return out; }
  for (const line of t.split('\n')) {
    const m = /^\s*([A-Z][A-Z0-9_]*)\s*=\s*(.*?)\s*$/.exec(line);
    if (m) out[m[1]] = m[2].replace(/^(['"])(.*)\1$/, '$2');
  }
  return out;
}

// "host:port,host:port" (the intent's allow argument) -> [{host, port}].
// Hosts may be names, IPv4 addresses or [IPv6] addresses.
export function parseEndpoints(s) {
  const out = [];
  for (const item of String(s || '').split(',').map(x => x.trim()).filter(Boolean)) {
    const m = /^\[([0-9A-Fa-f:.]+)\]:(\d{1,5})$/.exec(item) || /^([A-Za-z0-9.-]+):(\d{1,5})$/.exec(item);
    if (!m) throw new Error(`bad endpoint ${item}`);
    out.push({ host: m[1], port: Number(m[2]) });
  }
  return out;
}

function urlEndpoint(u, defPort) {
  try {
    const x = new URL(u);
    return { host: x.hostname.replace(/^\[|\]$/g, ''), port: Number(x.port) || defPort };
  } catch { return null; }
}

// The endpoints this node itself must keep reaching, from its own settings.
export function nodeEndpoints(env) {
  const out = [];
  const poll = urlEndpoint(env.POLL_URL, 8773), report = urlEndpoint(env.REPORT_URL, 8770);
  if (poll) out.push({ ...poll, why: 'orchestrator poll' });
  if (report) out.push({ ...report, why: 'orchestrator report' });
  const backend = String(env.LLM_BACKEND || 'ollama').toLowerCase();
  const model = urlEndpoint(env.LLM_URL || (backend === 'ollama' ? 'http://localhost:11434' : ''), 443);
  if (model && !isLoopback(model.host)) out.push({ ...model, why: 'model endpoint' });
  return out;
}

const isLoopback = (h) => h === 'localhost' || h === '::1' || /^127\./.test(h);

// DNS resolvers the host uses (their addresses are allowed on port 53).
export function readResolvers(platform = process.platform) {
  const out = new Set();
  const fromResolv = (file) => {
    try {
      for (const m of fs.readFileSync(file, 'utf8').matchAll(/^\s*nameserver\s+([0-9A-Fa-f:.]+)/gm)) out.add(m[1]);
    } catch { /* missing */ }
  };
  if (platform === 'darwin') {
    try {
      const t = execFileSync('/usr/sbin/scutil', ['--dns'], { encoding: 'utf8', timeout: 5000 });
      for (const m of t.matchAll(/nameserver\[\d+\]\s*:\s*([0-9A-Fa-f:.]+)/g)) out.add(m[1]);
    } catch { /* fall back to resolv.conf */ }
    fromResolv('/etc/resolv.conf');
  } else {
    fromResolv('/etc/resolv.conf');
    // systemd-resolved's stub (127.0.0.53) forwards to the real upstreams
    fromResolv('/run/systemd/resolve/resolv.conf');
  }
  return [...out].filter(ip => net.isIP(ip) && !isLoopback(ip));
}

// ------------------------------------------------------------------ the plan

// Resolve every endpoint once, now. Returns the plan the rules are built from:
// {endpoints: [{ip, family, port, why}], resolvers: [ip], confirm: {ip, port}}.
export async function planContainment(allow, env, { resolvers, lookup = dns.promises.lookup } = {}) {
  const wanted = [...nodeEndpoints(env), ...parseEndpoints(allow).map(e => ({ ...e, why: 'approved allowlist' }))];
  const endpoints = [], seen = new Set(), unresolved = [];
  for (const e of wanted) {
    let addrs = [];
    if (net.isIP(e.host)) addrs = [{ address: e.host, family: net.isIP(e.host) }];
    else {
      try { addrs = await lookup(e.host, { all: true }); } catch { addrs = []; }
    }
    if (!addrs.length) { unresolved.push(`${e.host}:${e.port}`); continue; }
    for (const a of addrs) {
      const k = `${a.address}|${e.port}`;
      if (seen.has(k) || isLoopback(a.address)) continue;
      seen.add(k);
      endpoints.push({ ip: a.address, family: a.family === 6 || net.isIPv6(a.address) ? 6 : 4, port: e.port, why: e.why });
    }
  }
  const poll = endpoints.find(e => e.why === 'orchestrator poll');
  if (!poll) throw new Error('the orchestrator address (POLL_URL in node.env) could not be resolved; containment would cut this node off');
  return { endpoints, resolvers: resolvers ?? readResolvers(), unresolved, confirm: { ip: poll.ip, port: poll.port } };
}

// ------------------------------------------------------------------ commands

// Linux: argv lists that build the chains from scratch (idempotent: any old
// containment chains are removed first by releaseCommandsLinux).
export function applyCommandsLinux(plan) {
  const cmds = [];
  for (const [tool, fam] of [['iptables', 4], ['ip6tables', 6]]) {
    const t = (...a) => cmds.push([tool, '-w', ...a]);
    for (const c of Object.values(CHAINS)) t('-N', c);
    t('-A', CHAINS.in, '-i', 'lo', '-j', 'ACCEPT');
    t('-A', CHAINS.out, '-o', 'lo', '-j', 'ACCEPT');
    for (const e of plan.endpoints.filter(x => x.family === fam)) {
      t('-A', CHAINS.out, '-d', e.ip, '-p', 'tcp', '--dport', String(e.port), '-j', 'ACCEPT');
      t('-A', CHAINS.in, '-s', e.ip, '-p', 'tcp', '--sport', String(e.port), '-j', 'ACCEPT');
    }
    for (const r of plan.resolvers.filter(x => net.isIP(x) === fam)) {
      for (const proto of ['udp', 'tcp']) {
        t('-A', CHAINS.out, '-d', r, '-p', proto, '--dport', '53', '-j', 'ACCEPT');
        t('-A', CHAINS.in, '-s', r, '-p', proto, '--sport', '53', '-j', 'ACCEPT');
      }
    }
    if (fam === 4) {
      t('-A', CHAINS.out, '-p', 'udp', '--sport', '68', '--dport', '67', '-j', 'ACCEPT');
      t('-A', CHAINS.in, '-p', 'udp', '--sport', '67', '--dport', '68', '-j', 'ACCEPT');
    } else {
      // Neighbor discovery and router advertisements keep IPv6 addressing working
      for (const ty of ['133', '134', '135', '136', '137']) {
        t('-A', CHAINS.out, '-p', 'ipv6-icmp', '--icmpv6-type', ty, '-j', 'ACCEPT');
        t('-A', CHAINS.in, '-p', 'ipv6-icmp', '--icmpv6-type', ty, '-j', 'ACCEPT');
      }
      t('-A', CHAINS.out, '-p', 'udp', '--sport', '546', '--dport', '547', '-j', 'ACCEPT');
      t('-A', CHAINS.in, '-p', 'udp', '--sport', '547', '--dport', '546', '-j', 'ACCEPT');
    }
    for (const c of Object.values(CHAINS)) t('-A', c, '-j', 'DROP');
    for (const [k, c] of Object.entries(CHAINS)) t('-I', BASE[k], '1', '-j', c);
  }
  return cmds;
}

// Linux: remove the jumps and chains. Each command may fail (nothing to
// remove), so they run with failures ignored.
export function releaseCommandsLinux() {
  const cmds = [];
  for (const tool of ['iptables', 'ip6tables']) {
    for (const [k, c] of Object.entries(CHAINS)) cmds.push([tool, '-w', '-D', BASE[k], '-j', c]);
    for (const c of Object.values(CHAINS)) cmds.push([tool, '-w', '-F', c], [tool, '-w', '-X', c]);
  }
  return cmds;
}

// macOS: the pf rules for the containment anchor.
export function pfRules(plan) {
  const L = ['# Agentic Security Fleet host containment (generated; see transport/node/contain.js)',
             'pass quick on lo0 all'];
  for (const e of plan.endpoints) {
    L.push(`pass out quick ${e.family === 6 ? 'inet6' : 'inet'} proto tcp from any to ${e.ip} port ${e.port} keep state`);
  }
  for (const r of plan.resolvers) {
    L.push(`pass out quick ${net.isIPv6(r) ? 'inet6' : 'inet'} proto { udp tcp } from any to ${r} port 53 keep state`);
  }
  L.push('pass out quick inet proto udp from any port 68 to any port 67 keep state',
         'pass quick inet6 proto ipv6-icmp all icmp6-type { routersol routeradv neighbrsol neighbradv redir }',
         'pass out quick inet6 proto udp from any port 546 to any port 547 keep state',
         'block drop quick all');
  return L.join('\n') + '\n';
}

export function applyCommandsMac(rulesFile) {
  return [['/sbin/pfctl', '-a', PF_CONTAIN_ANCHOR, '-f', rulesFile], ['/sbin/pfctl', '-E'], ['/sbin/pfctl', '-F', 'states']];
}
export function releaseCommandsMac() {
  return [['/sbin/pfctl', '-a', PF_CONTAIN_ANCHOR, '-F', 'all']];
}

// ------------------------------------------------------------------ apply / release

function run(cmds, { ignoreErrors = false } = {}) {
  for (const [bin, ...a] of cmds) {
    try { execFileSync(bin, a, { stdio: ['ignore', 'pipe', 'pipe'], timeout: 30000 }); }
    catch (e) { if (!ignoreErrors) throw new Error(`${bin} ${a.join(' ')}: ${String(e.stderr || e.message).trim().slice(0, 300)}`); }
  }
}

export function applyContainment(plan, { platform = process.platform, stateDir }) {
  if (platform === 'darwin') {
    const rules = path.join(stateDir, 'pf-contain.conf');
    fs.writeFileSync(rules, pfRules(plan), { mode: 0o600 });
    run(applyCommandsMac(rules));
  } else {
    run(releaseCommandsLinux(), { ignoreErrors: true });
    run(applyCommandsLinux(plan));
  }
}

export function releaseContainment({ platform = process.platform } = {}) {
  if (platform === 'darwin') run(releaseCommandsMac(), { ignoreErrors: true });
  else run(releaseCommandsLinux(), { ignoreErrors: true });
}

// ------------------------------------------------------------------ state

export function readState(stateDir) {
  try { return JSON.parse(fs.readFileSync(path.join(stateDir, 'containment.json'), 'utf8')); } catch { return { contained: false }; }
}

export function writeState(stateDir, st) {
  const f = path.join(stateDir, 'containment.json');
  fs.mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  fs.writeFileSync(`${f}.tmp`, JSON.stringify(st, null, 2), { mode: 0o600 });
  fs.renameSync(`${f}.tmp`, f);
}

// A short, readable status for the poll client to report (no secrets).
// Added to every status: the policy version, platform and actions this node
// runs (set once by the executor service at start-up)
let STATUS_EXTRA = {};
export function setStatusExtra(extra) { STATUS_EXTRA = { ...extra }; }

export function writeStatus(file, { live, st }) {
  if (!file) return;
  const s = { live: Boolean(live), contained: Boolean(st.contained), contained_since: st.since || null,
              confirmed: Boolean(st.confirmed), auto_released_at: st.auto_released_at || null,
              released_at: st.released_at || null, updated_at: new Date().toISOString(), ...STATUS_EXTRA };
  // An executor that follows the orchestrator is not live by itself: each
  // approval says. Older assistants read only "live", so it is false here and
  // the new ones use exec_mode with the fleet setting.
  if (STATUS_EXTRA.exec_mode) s.live = false;
  try {
    fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o755 });
    fs.writeFileSync(`${file}.tmp`, JSON.stringify(s) + '\n', { mode: 0o644 });
    fs.renameSync(`${file}.tmp`, file);
  } catch (e) { console.error(`cannot write the executor status file ${file}: ${e.message}`); }
}

export function reachable({ ip, port }, timeoutMs = 5000) {
  return new Promise((resolve) => {
    const s = net.connect({ host: ip, port, timeout: timeoutMs });
    const done = (ok) => { s.destroy(); resolve(ok); };
    s.once('connect', () => done(true));
    s.once('timeout', () => done(false));
    s.once('error', () => done(false));
  });
}

// Confirm the orchestrator is reachable after containment, or release after
// AUTO_RELEASE_MINUTES without ever reaching it. Call every minute.
export async function checkContainment({ stateDir, statusFile, live, platform = process.platform, now = Date.now(),
                                         probe = reachable, log = console.log }) {
  const st = readState(stateDir);
  if (!st.contained || st.confirmed || !st.plan) return st;
  if (await probe(st.plan.confirm)) {
    st.confirmed = true; st.confirmed_at = new Date(now).toISOString();
    writeState(stateDir, st); writeStatus(statusFile, { live, st });
    log(`containment confirmed: the orchestrator ${st.plan.confirm.ip}:${st.plan.confirm.port} is reachable`);
    return st;
  }
  if (now - Date.parse(st.since) >= AUTO_RELEASE_MINUTES * 60000) {
    releaseContainment({ platform });
    const out = { contained: false, auto_released_at: new Date(now).toISOString(), task_id: st.task_id,
                  reason: `the orchestrator was not reachable within ${AUTO_RELEASE_MINUTES} minutes of containment` };
    writeState(stateDir, out); writeStatus(statusFile, { live, st: out });
    log(`containment released automatically: ${out.reason}`);
    return out;
  }
  return st;
}
