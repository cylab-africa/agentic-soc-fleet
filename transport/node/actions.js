// Host remediation actions for Linux and macOS nodes (policy version 3).
// Windows nodes run the same catalogue in transport/windows/actions.psm1.
//
// exec-core.js calls runAction() only after the policy gate and the single-use
// approval check. Each action:
//   1. refuses protected objects (accounts, services and processes, addresses,
//      files): enforced here, whatever the approval says;
//   2. reads the prior state and records it, with a copy of every file it
//      will change (sha256, owner, mode, timestamps), in a root-only evidence
//      directory <state>/evidence/<evidence id>/ (the evidence id is the
//      request's id, which its undo action names);
//   3. succeeds without changing anything when the target state already holds;
//   4. runs fixed argv (no shell) or edits a file itself, only when live;
//   5. re-reads the state and reports what changed, what already held and
//      what failed.
// Nothing is deleted: services and accounts are disabled, files and plists are
// moved aside, configuration lines are commented out.
//
// All system access goes through `sys` (realSys() below), so tests can run
// every action against a fake system on any platform.

import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { readNodeEnv, nodeEndpoints, parseEndpoints, readResolvers, readState } from './contain.js';

export const GRACE_MS = Number(process.env.EXEC_KILL_GRACE_MS || 5000);
export const START_TOLERANCE_S = 2;
export const MAX_QUARANTINE_BYTES = 1024 * 1024 * 1024;
const PF_ANCHOR = 'com.apple/agentic-fleet';

// ------------------------------------------------------------------ protected objects

// Always protected, whatever the node settings say.
export const BUILTIN = {
  accounts: ['root', 'Administrator', 'SYSTEM', 'LocalService', 'NetworkService', '_elastic', 'elastic-agent'],
  // Fleet units, the executor, the Elastic Agent and Elastic Defend (any case)
  services: ['agentic-fleet-poll-client', 'agentic-fleet-exec', 'agentic-fleet.poll-client', 'agentic-fleet.exec',
             'elastic-agent', 'elasticagent', 'elastic-endpoint', 'elasticendpoint', 'co.elastic.elastic-agent',
             'co.elastic.endpoint', 'endpoint-security', 'init', 'launchd', 'systemd', 'systemd-journald'],
  // Fleet code and state, and system binary directories
  paths: ['/opt/agentic-fleet', '/opt/agentic-fleet-mint', '/etc/agentic-fleet', '/var/lib/agentic-fleet',
          '/var/lib/agentic-fleet-exec', '/var/db/agentic-fleet-exec', '/Library/Logs/agentic-fleet',
          '/bin', '/sbin', '/usr/bin', '/usr/sbin', '/usr/lib', '/usr/libexec', '/usr/share', '/lib', '/lib32',
          '/lib64', '/libx32', '/boot', '/System', '/Library/Apple', '/opt/Elastic', '/Library/Elastic',
          '/proc', '/sys', '/dev', '/run'],
  admin_groups: { linux: ['sudo', 'wheel', 'admin'], darwin: ['admin'] },
};
const DEFAULT_PROTECTED_SERVICES = { linux: ['sshd', 'ssh'], darwin: ['com.openssh.sshd', 'sshd'] };
const DEFAULT_SECURITY_AGENTS = { linux: ['elastic-agent', 'auditd'], darwin: ['co.elastic.elastic-agent'] };

const list = (s) => String(s || '').split(',').map(x => x.trim()).filter(Boolean);
const lc = (s) => String(s).toLowerCase();
const noSuffix = (n) => lc(n).replace(/\.(service|timer|socket|plist)$/, '');

export function protectedSets(env, platform) {
  return {
    accounts: new Set([...BUILTIN.accounts, ...list(env.PROTECTED_ACCOUNTS)].map(lc)),
    services: new Set([...BUILTIN.services, ...(env.PROTECTED_SERVICES !== undefined ? list(env.PROTECTED_SERVICES)
                                                : DEFAULT_PROTECTED_SERVICES[platform] || [])].map(noSuffix)),
    paths: [...BUILTIN.paths, ...list(env.PROTECTED_PATHS)],
    agents: new Set((env.SECURITY_AGENTS !== undefined ? list(env.SECURITY_AGENTS)
                                                       : DEFAULT_SECURITY_AGENTS[platform] || []).map(noSuffix)),
  };
}

export function isProtectedPath(p, prot) {
  const n = path.posix.normalize(p);
  return prot.paths.some(d => n === d || n.startsWith(d.endsWith('/') ? d : d + '/'));
}

// Addresses that must stay reachable: the orchestrator, the node's model
// endpoint and DNS servers (from the node settings), the containment
// allowlist the orchestrator adds as `protect`, and the addresses of a current
// containment. Names are resolved here.
export async function protectedAddresses(protect, env, sys) {
  const out = [];
  const add = (ip, why) => { if (net.isIP(ip)) out.push({ ip, why }); };
  const wanted = [...nodeEndpoints(env), ...parseEndpoints(protect || '').map(e => ({ ...e, why: 'containment allowlist' }))];
  for (const e of wanted) {
    if (net.isIP(e.host)) add(e.host, e.why);
    else for (const a of await sys.lookup(e.host)) add(a, `${e.why} (${e.host})`);
  }
  for (const r of sys.resolvers()) add(r, 'DNS server');
  const st = sys.containState();
  for (const ep of st?.plan?.endpoints || []) add(ep.ip, `contained-host allowlist (${ep.why})`);
  return out;
}

export function protectedNames(protect, env) {
  return [...nodeEndpoints(env), ...parseEndpoints(protect || '')].map(e => lc(e.host)).filter(h => !net.isIP(h))
    .concat(['localhost']);
}

// Does a block of `cidr` cover `ip`?
export function inNet(ip, cidr) {
  const [base, len] = cidr.split('/');
  const fam = net.isIP(base);
  if (fam !== net.isIP(ip)) return false;
  const bits = len === undefined ? (fam === 4 ? 32 : 128) : Number(len);
  const bl = new net.BlockList();
  bl.addSubnet(base, bits, fam === 4 ? 'ipv4' : 'ipv6');
  return bl.check(ip, fam === 4 ? 'ipv4' : 'ipv6');
}

// ------------------------------------------------------------------ the real system

const run = (bin, args, opts = {}) => {
  try {
    const stdout = execFileSync(bin, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: opts.timeout || 30000 });
    return { code: 0, stdout, stderr: '' };
  } catch (e) {
    return { code: typeof e.status === 'number' ? e.status : 127, stdout: String(e.stdout || ''), stderr: String(e.stderr || e.message || '') };
  }
};

export function realSys({ platform = process.platform, stateDir, env } = {}) {
  return {
    platform, stateDir,
    env: env || readNodeEnv(),
    exec: (argv) => run(argv[0], argv.slice(1)),
    read: (p) => fs.readFileSync(p, 'utf8'),
    readlink: (p) => fs.readlinkSync(p),
    readBytes: (p) => fs.readFileSync(p),
    exists: (p) => fs.existsSync(p),
    lstat: (p) => { try { return fs.lstatSync(p); } catch { return null; } },
    readdir: (p) => { try { return fs.readdirSync(p); } catch { return []; } },
    // Write through a temp file and rename, keeping owner and mode
    write: (p, data, { mode, uid, gid } = {}) => {
      const tmp = `${p}.agentic-fleet-tmp`;
      fs.writeFileSync(tmp, data, { mode: mode ?? 0o600 });
      if (uid !== undefined) fs.chownSync(tmp, uid, gid);
      if (mode !== undefined) fs.chmodSync(tmp, mode);
      fs.renameSync(tmp, p);
    },
    mkdir: (p, mode = 0o700) => fs.mkdirSync(p, { recursive: true, mode }),
    move: (from, to) => {
      try { fs.renameSync(from, to); }
      catch (e) {
        if (e.code !== 'EXDEV') throw e;
        fs.copyFileSync(from, to, fs.constants.COPYFILE_EXCL);
        if (sha256File(fs, from) !== sha256File(fs, to)) throw new Error(`copy of ${from} does not match`);
        fs.unlinkSync(from);
      }
    },
    copy: (from, to) => fs.copyFileSync(from, to, fs.constants.COPYFILE_EXCL),
    setMeta: (p, m) => {
      fs.chownSync(p, m.uid, m.gid);
      fs.chmodSync(p, m.mode & 0o7777);
      fs.utimesSync(p, new Date(m.atime), new Date(m.mtime));
    },
    chmod: (p, mode) => fs.chmodSync(p, mode),
    sha256: (p) => sha256File(fs, p),
    lookup: async (host) => { try { return (await (await import('node:dns')).promises.lookup(host, { all: true })).map(a => a.address); } catch { return []; } },
    resolvers: () => readResolvers(platform),
    containState: () => (stateDir ? readState(stateDir) : {}),
    now: () => Date.now(),
    sleep: (ms) => new Promise(r => setTimeout(r, ms)),
    pid: process.pid,
    ppid: process.ppid,
  };
}

function sha256File(f, p) {
  return crypto.createHash('sha256').update(f.readFileSync(p)).digest('hex');
}

function meta(sys, p) {
  const st = sys.lstat(p);
  if (!st) return null;
  return { path: p, sha256: st.isFile() ? sys.sha256(p) : null, size: st.size, uid: st.uid, gid: st.gid,
           mode: st.mode & 0o7777, atime: new Date(st.atimeMs).toISOString(), mtime: new Date(st.mtimeMs).toISOString(),
           ctime: new Date(st.ctimeMs).toISOString() };
}

// ------------------------------------------------------------------ evidence

export const evidenceDir = (sys, id) => path.join(sys.stateDir, 'evidence', id);

function saveEvidence(sys, id, record) {
  const d = evidenceDir(sys, id);
  sys.mkdir(path.join(sys.stateDir, 'evidence'), 0o700);
  sys.mkdir(d, 0o700);
  sys.write(path.join(d, 'record.json'), JSON.stringify(record, null, 2) + '\n', { mode: 0o600 });
}

// A copy of a file about to change, beside the record
function keepCopy(sys, id, p, name) {
  const d = evidenceDir(sys, id);
  sys.mkdir(d, 0o700);
  const dest = path.join(d, name);
  if (!sys.exists(dest)) { sys.copy(p, dest); sys.chmod(dest, 0o400); }
  return { ...meta(sys, p), copy: dest };
}

export function loadEvidence(sys, id) {
  try { return JSON.parse(sys.read(path.join(evidenceDir(sys, id), 'record.json'))); }
  catch { return null; }
}

function markUndone(sys, id, rec, by) {
  saveEvidence(sys, id, { ...rec, undone_at: new Date(sys.now()).toISOString(), undone_by: by });
}

// ------------------------------------------------------------------ helpers

class Refusal extends Error {}
const refuse = (msg) => { throw new Refusal(msg); };
const ok = (r) => r.code === 0;

function mustRun(sys, argv, report) {
  const r = sys.exec(argv);
  if (!ok(r)) {
    report.failed.push(`${argv.join(' ')}: exit ${r.code} ${String(r.stderr || r.stdout).trim().slice(0, 300)}`);
    return false;
  }
  return true;
}

// /etc/passwd, /etc/group, /etc/shadow on Linux
function passwd(sys) {
  const out = {};
  for (const l of sys.read('/etc/passwd').split('\n')) {
    const f = l.split(':');
    if (f.length >= 7) out[f[0]] = { uid: +f[2], gid: +f[3], home: f[5], shell: f[6] };
  }
  return out;
}
function groups(sys) {
  const out = {};
  for (const l of sys.read('/etc/group').split('\n')) {
    const f = l.split(':');
    if (f.length >= 4) out[f[0]] = { gid: +f[2], members: f[3] ? f[3].split(',').filter(Boolean) : [] };
  }
  return out;
}
function shadow(sys, user) {
  for (const l of sys.read('/etc/shadow').split('\n')) {
    const f = l.split(':');
    if (f[0] === user) return { locked: f[1].startsWith('!') || f[1].startsWith('*'), lastchg: f[2], expire: f[7] };
  }
  return null;
}
const expired = (sh, now) => sh && sh.expire !== '' && sh.expire !== undefined && Number(sh.expire) * 86400000 <= now;

function macUser(sys, user) {
  const r = sys.exec(['/usr/bin/dscl', '.', '-read', `/Users/${user}`, 'UniqueID', 'NFSHomeDirectory']);
  if (!ok(r)) return null;
  const uid = /UniqueID:\s*(-?\d+)/.exec(r.stdout), home = /NFSHomeDirectory:\s*(\S.*)/.exec(r.stdout);
  return { uid: uid ? +uid[1] : null, home: home ? home[1].trim() : null };
}
function macGroupMembers(sys, group) {
  const r = sys.exec(['/usr/bin/dscl', '.', '-read', `/Groups/${group}`, 'GroupMembership']);
  if (!ok(r)) return null;
  return (/GroupMembership:\s*(.*)/.exec(r.stdout)?.[1] || '').trim().split(/\s+/).filter(Boolean);
}
function macDisabled(sys, user) {
  const r = sys.exec(['/usr/bin/pwpolicy', '-u', user, 'authentication-allowed']);
  return /not allowed/i.test(r.stdout + r.stderr);
}

// Enabled administrators of the host, by name
function enabledAdmins(sys) {
  if (sys.platform === 'darwin') {
    return (macGroupMembers(sys, 'admin') || []).filter(u => u !== 'root' && !macDisabled(sys, u));
  }
  const pw = passwd(sys), gr = groups(sys), now = sys.now();
  const names = new Set();
  for (const g of BUILTIN.admin_groups.linux) {
    if (!gr[g]) continue;
    gr[g].members.forEach(u => names.add(u));
    for (const [u, p] of Object.entries(pw)) if (p.gid === gr[g].gid) names.add(u);
  }
  names.add('root');
  return [...names].filter(u => { const sh = shadow(sys, u); return sh && !sh.locked && !expired(sh, now); });
}

function checkAccount(sys, user, prot, { lastAdmin = true } = {}) {
  if (prot.accounts.has(lc(user))) refuse(`${user} is a protected account`);
  if (sys.platform === 'linux') {
    const p = passwd(sys)[user];
    if (!p) refuse(`no local account ${user}`);
    if (p.uid === 0) refuse(`${user} has user ID 0 (a root account) and is protected`);
  } else {
    const m = macUser(sys, user);
    if (!m || m.uid === null) refuse(`no local account ${user}`);
    if (m.uid === 0) refuse(`${user} has user ID 0 and is protected`);
  }
  if (lastAdmin) {
    const admins = enabledAdmins(sys);
    if (admins.includes(user) && admins.length <= 1) refuse(`${user} is the host's last enabled administrator`);
  }
}

// ------------------------------------------------------------------ processes

// {pid, ppid, start (ms), exe, name, cmdline} or null
export function procInfo(sys, pid) {
  if (sys.platform === 'linux') {
    let stat;
    try { stat = sys.read(`/proc/${pid}/stat`); } catch { return null; }
    const close = stat.lastIndexOf(')');
    const name = stat.slice(stat.indexOf('(') + 1, close);
    const f = stat.slice(close + 2).split(' ');
    const ppid = +f[1], ticks = +f[19];
    const btime = +/btime\s+(\d+)/.exec(sys.read('/proc/stat'))[1];
    const hz = Number(sys.env.EXEC_CLK_TCK || 100);
    let exe = null, cmdline = '';
    try { exe = sys.readlink(`/proc/${pid}/exe`); } catch { /* kernel thread or gone */ }
    try { cmdline = sys.read(`/proc/${pid}/cmdline`).split('\0').join(' ').trim(); } catch { /* */ }
    return { pid, ppid, start: (btime + ticks / hz) * 1000, exe, name, cmdline };
  }
  const r = sys.exec(['/bin/ps', '-o', 'ppid=,lstart=,comm=', '-p', String(pid)]);
  if (!ok(r) || !r.stdout.trim()) return null;
  const m = /^\s*(\d+)\s+(\w{3}\s+\w{3}\s+\d+\s+[\d:]+\s+\d{4})\s+(.*)$/.exec(r.stdout.split('\n')[0]);
  if (!m) return null;
  const a = sys.exec(['/bin/ps', '-o', 'args=', '-p', String(pid)]);
  return { pid, ppid: +m[1], start: Date.parse(m[2]), exe: m[3].trim(), name: path.basename(m[3].trim()), cmdline: a.stdout.trim() };
}

function children(sys, pid) {
  if (sys.platform === 'linux') {
    const out = [];
    for (const d of sys.readdir('/proc')) {
      if (!/^\d+$/.test(d)) continue;
      try {
        const s = sys.read(`/proc/${d}/stat`);
        if (+s.slice(s.lastIndexOf(')') + 2).split(' ')[1] === pid) out.push(+d);
      } catch { /* gone */ }
    }
    return out;
  }
  const r = sys.exec(['/usr/bin/pgrep', '-P', String(pid)]);
  return r.stdout.split('\n').map(Number).filter(n => n > 0);
}

function descendants(sys, pid, seen = new Set()) {
  const out = [];
  for (const c of children(sys, pid)) if (!seen.has(c)) { seen.add(c); out.push(...descendants(sys, c, seen), c); }
  return out;
}

function protectedProcess(sys, info, prot) {
  if (info.pid === 1 || info.pid === sys.pid || info.pid === sys.ppid) return 'it is init, the executor or its parent';
  if (/\/opt\/agentic-fleet(-mint)?\//.test(info.cmdline) || /agentic-fleet/.test(info.exe || '')) return 'it is part of the AI Fleet';
  for (const n of [info.name, path.basename(info.exe || '')]) {
    if (n && prot.services.has(noSuffix(n))) return `${n} is protected`;
  }
  if (/elastic-(agent|endpoint)|ElasticEndpoint|endpoint-security/i.test(`${info.exe} ${info.name}`)) return 'it is the Elastic Agent or Elastic Defend';
  return null;
}

// ------------------------------------------------------------------ files

function fileMeta(sys, p) {
  const st = sys.lstat(p);
  if (!st) return null;
  return { st, m: meta(sys, p) };
}

// Commented-out line marker; the evidence id lets the undo find its own lines
const marker = (kind, id) => `#agentic-fleet-${kind}:${id}# `;

// OpenSSH authorized_keys: the SHA256 fingerprint of a line's key, or null
export function keyFingerprint(line) {
  const t = line.trim();
  if (!t || t.startsWith('#')) return null;
  const m = /(?:^|\s)((?:ssh|ecdsa|sk)-[A-Za-z0-9@.-]+)\s+([A-Za-z0-9+/]+={0,3})(?:\s|$)/.exec(t);
  if (!m) return null;
  try {
    const blob = Buffer.from(m[2], 'base64');
    if (!blob.length) return null;
    return 'SHA256:' + crypto.createHash('sha256').update(blob).digest('base64').replace(/=+$/, '');
  } catch { return null; }
}

const lineSha = (l) => crypto.createHash('sha256').update(l).digest('hex');

// Edit a text file line by line, keeping its owner, mode and a copy first
function editFile(sys, id, p, name, fn, report) {
  const before = sys.read(p);
  const lines = before.split('\n');
  const changed = fn(lines);
  if (!changed) return false;
  const fm = fileMeta(sys, p);
  keepCopy(sys, id, p, name);
  sys.write(p, lines.join('\n'), { mode: fm.st.mode & 0o7777, uid: fm.st.uid, gid: fm.st.gid });
  report.changed.push(`edited ${p}`);
  return true;
}

function cronFiles(sys) {
  const out = ['/etc/crontab'];
  const dirs = sys.platform === 'darwin' ? ['/usr/lib/cron/tabs'] : ['/etc/cron.d', '/var/spool/cron/crontabs', '/var/spool/cron'];
  for (const d of dirs) for (const f of sys.readdir(d)) {
    const p = path.posix.join(d, f);
    const st = sys.lstat(p);
    if (st && st.isFile()) out.push(p);
  }
  return out.filter(p => sys.exists(p));
}

const HOSTS = '/etc/hosts';
const BLOCK_BEGIN = '# BEGIN agentic-fleet blocked domains (block_domain; unblock_domain removes)';
const BLOCK_END = '# END agentic-fleet blocked domains';

// ------------------------------------------------------------------ the catalogue

function svcTarget(a) {
  const dom = a.domain || 'system';
  if (dom === 'system') return { domain: 'system', target: `system/${a.name}` };
  if (a.uid === undefined) refuse(`domain ${dom} needs uid`);
  return { domain: `${dom}/${a.uid}`, target: `${dom}/${a.uid}/${a.name}` };
}

function svcState(sys, a) {
  if (sys.platform === 'darwin') {
    const { domain, target } = svcTarget(a);
    const dis = sys.exec(['/bin/launchctl', 'print-disabled', domain]).stdout;
    const re = new RegExp(`"${a.name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}"\\s*=>\\s*(\\w+)`);
    const d = re.exec(dis)?.[1];
    const pr = sys.exec(['/bin/launchctl', 'print', target]);
    return { platform: 'darwin', domain, target, disabled: d === 'disabled' || d === 'true', loaded: ok(pr),
             plist: /\n\s*path = (\/[^\n]+)/.exec(pr.stdout)?.[1] || null };
  }
  const en = sys.exec(['systemctl', 'is-enabled', '--', a.name]);
  const ac = sys.exec(['systemctl', 'is-active', '--', a.name]);
  return { platform: 'linux', unit: a.name, enabled: en.stdout.trim() || 'unknown', active: ac.stdout.trim() || 'unknown' };
}

// Each action: { platforms, run(a, ctx) -> {report, record?} }. ctx: { sys,
// prot, live, id, intent, protect }. report: { changed, already, failed,
// prior, commands }.
export const ACTIONS = {
  block_ip: {
    platforms: ['linux', 'darwin'],
    commands(a, platform) {
      const v6 = net.isIPv6(a.ip.split('/')[0]);
      const dirs = a.direction === 'both' ? ['inbound', 'outbound'] : [a.direction];
      if (platform === 'darwin') {
        return [...dirs.map(d => ['/sbin/pfctl', '-a', PF_ANCHOR, '-t', d === 'inbound' ? 'agentic_fleet_in' : 'agentic_fleet_out', '-T', 'add', a.ip]),
                ['/sbin/pfctl', '-a', PF_ANCHOR, '-f', '<rules>'], ['/sbin/pfctl', '-E']];
      }
      const bin = v6 ? 'ip6tables' : 'iptables';
      return dirs.map(d => d === 'inbound'
        ? [bin, '-I', 'INPUT', '-s', a.ip, '-m', 'comment', '--comment', 'agentic-fleet-block', '-j', 'DROP']
        : [bin, '-I', 'OUTPUT', '-d', a.ip, '-m', 'comment', '--comment', 'agentic-fleet-block', '-j', 'DROP']);
    },
    async run(a, ctx) {
      const { sys, report } = ctx;
      const prot = await protectedAddresses(a.protect, sys.env, sys);
      const hit = prot.find(p => inNet(p.ip, a.ip));
      if (hit) refuse(`${a.ip} covers ${hit.ip}, which must stay reachable (${hit.why})`);
      const cmds = this.commands(a, sys.platform);
      report.commands = cmds;
      const isAdd = (c) => c.includes('-I') || c.includes('add');
      const present = new Map(cmds.filter(isAdd).map(c => [c, blockPresent(sys, c)]));
      report.prior = { rules_present: [...present.values()] };
      if ([...present.values()].every(Boolean)) { report.already.push(`${a.ip} is already blocked (${a.direction})`); return { record: null }; }
      if (!ctx.live) return { record: null };
      for (const c of cmds) {
        if (isAdd(c) && present.get(c)) { report.already.push(c.join(' ')); continue; }
        mustRun(sys, c.map(x => x === '<rules>' ? ctx.pfRules : x), report);
      }
      const after = cmds.filter(c => c.includes('-I') || c.includes('add')).map(c => blockPresent(sys, c));
      if (after.every(Boolean)) report.changed.push(`blocked ${a.ip} (${a.direction})`);
      else report.failed.push(`the rules for ${a.ip} are not all in place`);
      addBlock(sys, { id: ctx.id, ip: a.ip, direction: a.direction });
      return { record: { ip: a.ip, direction: a.direction, commands: cmds } };
    },
  },
  unblock_ip: {
    platforms: ['linux', 'darwin'],
    async run(a, ctx) {
      const { sys, report, rec } = ctx;
      const cmds = ACTIONS.block_ip.commands(rec.args, sys.platform)
        .filter(c => c.includes('-I') || c.includes('add'))
        .map(c => c.map(x => (x === '-I' ? '-D' : x === 'add' ? 'delete' : x)));
      report.commands = cmds;
      const present = cmds.map(c => blockPresent(sys, c.map(x => (x === '-D' ? '-I' : x === 'delete' ? 'add' : x))));
      report.prior = { rules_present: present };
      if (!present.some(Boolean)) { report.already.push(`${rec.args.ip} is not blocked`); removeBlock(sys, a.evidence_id); return {}; }
      if (!ctx.live) return {};
      for (const [i, c] of cmds.entries()) if (present[i]) mustRun(sys, c, report);
      removeBlock(sys, a.evidence_id);
      report.changed.push(`unblocked ${rec.args.ip}`);
      return {};
    },
  },

  kill_process: {
    platforms: ['linux', 'darwin'],
    async run(a, ctx) {
      const { sys, prot, report } = ctx;
      const info = procInfo(sys, a.pid);
      if (!info) { report.already.push(`process ${a.pid} is not running`); return { record: null }; }
      const want = Date.parse(a.start_time);
      if (Math.abs(info.start - want) > START_TOLERANCE_S * 1000)
        refuse(`process ${a.pid} started at ${new Date(info.start).toISOString()}, not ${a.start_time}: the process ID was probably reused`);
      if (a.exe_sha256) {
        let h = null;
        try { h = sys.sha256(sys.platform === 'linux' ? `/proc/${a.pid}/exe` : info.exe); } catch { /* */ }
        if (!h || h.toLowerCase() !== a.exe_sha256.toLowerCase()) refuse(`process ${a.pid}'s executable does not have sha256 ${a.exe_sha256}`);
      }
      const targets = [...(a.tree ? descendants(sys, a.pid) : []), a.pid];
      const infos = targets.map(p => (p === a.pid ? info : procInfo(sys, p))).filter(Boolean);
      for (const i of infos) { const why = protectedProcess(sys, i, prot); if (why) refuse(`process ${i.pid} (${i.name}): ${why}`); }
      report.prior = { processes: infos.map(i => ({ pid: i.pid, ppid: i.ppid, name: i.name, exe: i.exe, start: new Date(i.start).toISOString(), cmdline: i.cmdline.slice(0, 500) })) };
      const kill = sys.platform === 'darwin' ? '/bin/kill' : 'kill';
      report.commands = [...infos.map(i => [kill, '-TERM', String(i.pid)]), ...infos.map(i => [kill, '-KILL', String(i.pid), '(after 5 s if running)'])];
      if (!ctx.live) return { record: null };
      for (const i of infos) sys.exec([kill, '-TERM', String(i.pid)]);
      const alive = (i) => { const n = procInfo(sys, i.pid); return n && Math.abs(n.start - i.start) < 1000; };
      const until = sys.now() + GRACE_MS;
      while (infos.some(alive) && sys.now() < until) await sys.sleep(250);
      for (const i of infos.filter(alive)) { sys.exec([kill, '-KILL', String(i.pid)]); report.changed.push(`sent KILL to ${i.pid} after the grace period`); }
      await sys.sleep(200);
      for (const i of infos) (alive(i) ? report.failed : report.changed).push(`${alive(i) ? 'still running' : 'stopped'}: ${i.pid} (${i.name})`);
      return { record: { processes: report.prior.processes } };
    },
  },

  disable_service: {
    platforms: ['linux', 'darwin'],
    async run(a, ctx) {
      const { sys, prot, report } = ctx;
      if (prot.services.has(noSuffix(a.name)) || prot.agents.has(noSuffix(a.name))) refuse(`${a.name} is a protected service`);
      if (sys.platform === 'linux' && (a.domain || a.uid !== undefined)) refuse('domain and uid apply to macOS only');
      const st = svcState(sys, a);
      report.prior = st;
      if (sys.platform === 'darwin') {
        if (!st.loaded && !st.plist && !st.disabled) refuse(`no launchd job ${st.target}`);
        report.commands = [['/bin/launchctl', 'disable', st.target], ['/bin/launchctl', 'bootout', st.target]];
        if (st.disabled && !st.loaded) { report.already.push(`${st.target} is already disabled and not loaded`); return { record: null }; }
        if (!ctx.live) return { record: null };
        if (!st.disabled) mustRun(sys, report.commands[0], report);
        if (st.loaded) mustRun(sys, report.commands[1], report);
      } else {
        if (/not-found|^$/.test(st.enabled) && st.active !== 'active') refuse(`no unit ${a.name}`);
        report.commands = [['systemctl', 'disable', '--now', '--', a.name]];
        if (st.enabled !== 'enabled' && st.active !== 'active') { report.already.push(`${a.name} is already ${st.enabled} and ${st.active}`); return { record: null }; }
        if (!ctx.live) return { record: null };
        mustRun(sys, report.commands[0], report);
      }
      const after = svcState(sys, a);
      report.after = after;
      report.changed.push(`${a.name}: ${JSON.stringify(st)} -> ${JSON.stringify(after)}`);
      return { record: { prior: st } };
    },
  },
  enable_service: {
    platforms: ['linux', 'darwin'],
    async run(a, ctx) {
      const { sys, report, rec } = ctx;
      const p = rec.prior, args = rec.args;
      const now = svcState(sys, args);
      report.prior = now;
      const cmds = [];
      if (sys.platform === 'darwin') {
        if (!p.disabled && now.disabled) cmds.push(['/bin/launchctl', 'enable', p.target]);
        if (p.loaded && !now.loaded && p.plist) cmds.push(['/bin/launchctl', 'bootstrap', p.domain, p.plist]);
      } else {
        if (p.enabled === 'enabled' && now.enabled !== 'enabled') cmds.push(['systemctl', 'enable', '--', p.unit]);
        if (p.active === 'active' && now.active !== 'active') cmds.push(['systemctl', 'start', '--', p.unit]);
      }
      report.commands = cmds;
      if (!cmds.length) { report.already.push('the service is already in its recorded state'); return {}; }
      if (!ctx.live) return {};
      for (const c of cmds) mustRun(sys, c, report);
      report.after = svcState(sys, args);
      report.changed.push(`restored ${args.name}`);
      return {};
    },
  },

  quarantine_file: {
    platforms: ['linux', 'darwin'],
    async run(a, ctx) {
      const { sys, prot, report, id } = ctx;
      if (!a.path.startsWith('/')) refuse(`${a.path} is not a path on this platform`);
      if (isProtectedPath(a.path, prot)) refuse(`${a.path} is in a protected directory`);
      const st = sys.lstat(a.path);
      if (!st) {
        report.already.push(`${a.path} is not there (already moved or removed)`);
        return { record: null };
      }
      if (st.isSymbolicLink()) refuse(`${a.path} is a symbolic link; quarantine the file it points to`);
      if (!st.isFile()) refuse(`${a.path} is not a regular file`);
      if (st.size > MAX_QUARANTINE_BYTES) refuse(`${a.path} is larger than 1 GiB`);
      const m = meta(sys, a.path);
      report.prior = m;
      const dest = path.join(sys.stateDir, 'quarantine', id, path.basename(a.path) + '.quarantined');
      report.commands = [['move', a.path, dest], ['chmod', '0400', dest]];
      if (!ctx.live) return { record: null };
      sys.mkdir(path.join(sys.stateDir, 'quarantine'), 0o700);
      sys.mkdir(path.dirname(dest), 0o700);
      sys.move(a.path, dest);
      sys.chmod(dest, 0o400);
      const got = sys.sha256(dest);
      if (got !== m.sha256) report.failed.push(`the quarantined copy's sha256 ${got} does not match ${m.sha256}`);
      else report.changed.push(`moved ${a.path} to quarantine (sha256 ${m.sha256})`);
      if (sys.exists(a.path)) report.failed.push(`${a.path} still exists`);
      return { record: { file: m, quarantined: dest } };
    },
  },
  restore_file: {
    platforms: ['linux', 'darwin'],
    async run(a, ctx) {
      const { sys, report, rec } = ctx;
      const f = rec.file;
      report.prior = { quarantined: rec.quarantined, original: f };
      report.commands = [['move', rec.quarantined, f.path], ['restore owner, mode and times', f.path]];
      if (!sys.exists(rec.quarantined)) {
        if (sys.exists(f.path) && sys.sha256(f.path) === f.sha256) { report.already.push(`${f.path} is already back`); return {}; }
        refuse(`the quarantined copy ${rec.quarantined} is missing`);
      }
      if (sys.lstat(f.path)) refuse(`${f.path} exists now; move it away first (nothing is overwritten)`);
      if (!ctx.live) return {};
      sys.move(rec.quarantined, f.path);
      sys.setMeta(f.path, f);
      const got = sys.sha256(f.path);
      (got === f.sha256 ? report.changed : report.failed).push(`restored ${f.path} (sha256 ${got})`);
      return {};
    },
  },

  disable_local_account: {
    platforms: ['linux', 'darwin'],
    async run(a, ctx) {
      const { sys, prot, report } = ctx;
      checkAccount(sys, a.user, prot);
      if (sys.platform === 'darwin') {
        const disabled = macDisabled(sys, a.user);
        report.prior = { disabled };
        report.commands = [['/usr/bin/pwpolicy', '-u', a.user, 'disableuser']];
        if (disabled) { report.already.push(`${a.user} is already disabled`); return { record: null }; }
        if (!ctx.live) return { record: null };
        mustRun(sys, report.commands[0], report);
        (macDisabled(sys, a.user) ? report.changed : report.failed).push(`${a.user} disabled`);
        return { record: { user: a.user, prior: report.prior } };
      }
      const sh = shadow(sys, a.user);
      report.prior = { locked: sh.locked, expire: sh.expire };
      report.commands = [['usermod', '-L', '--', a.user], ['chage', '-E', '0', '--', a.user]];
      if (sh.locked && sh.expire === '0') { report.already.push(`${a.user} is already locked and expired`); return { record: null }; }
      if (!ctx.live) return { record: null };
      if (!sh.locked) mustRun(sys, report.commands[0], report);
      if (sh.expire !== '0') mustRun(sys, report.commands[1], report);
      const now = shadow(sys, a.user);
      (now.locked && now.expire === '0' ? report.changed : report.failed).push(`${a.user}: locked ${now.locked}, expire ${now.expire}`);
      return { record: { user: a.user, prior: report.prior } };
    },
  },
  enable_local_account: {
    platforms: ['linux', 'darwin'],
    async run(a, ctx) {
      const { sys, report, rec } = ctx;
      const user = rec.user, p = rec.prior;
      if (sys.platform === 'darwin') {
        report.commands = p.disabled ? [] : [['/usr/bin/pwpolicy', '-u', user, 'enableuser']];
        const disabled = macDisabled(sys, user);
        if (!disabled || !report.commands.length) { report.already.push(`${user} is already in its recorded state`); return {}; }
        if (!ctx.live) return {};
        mustRun(sys, report.commands[0], report);
        report.changed.push(`${user} enabled`);
        return {};
      }
      const sh = shadow(sys, user);
      report.prior = { locked: sh.locked, expire: sh.expire };
      const cmds = [];
      if (!p.locked && sh.locked) cmds.push(['usermod', '-U', '--', user]);
      if (sh.expire !== p.expire) cmds.push(['chage', '-E', p.expire === '' ? '-1' : p.expire, '--', user]);
      report.commands = cmds;
      if (!cmds.length) { report.already.push(`${user} is already in its recorded state`); return {}; }
      if (!ctx.live) return {};
      for (const c of cmds) mustRun(sys, c, report);
      report.changed.push(`${user} restored: ${JSON.stringify(shadow(sys, user))}`);
      return {};
    },
  },

  end_user_sessions: {
    platforms: ['linux', 'darwin'],
    async run(a, ctx) {
      const { sys, prot, report } = ctx;
      checkAccount(sys, a.user, prot, { lastAdmin: false });
      if (sys.platform === 'darwin') {
        const uid = macUser(sys, a.user).uid;
        const gui = ok(sys.exec(['/bin/launchctl', 'print', `gui/${uid}`]));
        const procs = sys.exec(['/usr/bin/pgrep', '-U', String(uid)]).stdout.split('\n').filter(Boolean).length;
        report.prior = { gui_session: gui, processes: procs };
        report.commands = [['/bin/launchctl', 'bootout', `gui/${uid}`], ['/bin/launchctl', 'bootout', `user/${uid}`]];
        if (!gui && !procs) { report.already.push(`${a.user} has no sessions or processes`); return { record: null }; }
        if (!ctx.live) return { record: null };
        for (const c of report.commands) sys.exec(c);
        const left = sys.exec(['/usr/bin/pgrep', '-U', String(uid)]).stdout.split('\n').filter(Boolean).length;
        (left ? report.failed : report.changed).push(`${a.user}: ${left} processes left`);
        return { record: { user: a.user, prior: report.prior } };
      }
      const ls = sys.exec(['loginctl', 'list-sessions', '--no-legend']).stdout.split('\n')
        .filter(l => l.trim().split(/\s+/)[2] === a.user);
      const procs = sys.exec(['pgrep', '-u', a.user]).stdout.split('\n').filter(Boolean).length;
      report.prior = { sessions: ls.map(l => l.trim()), processes: procs };
      report.commands = [['loginctl', 'terminate-user', '--', a.user]];
      if (!ls.length && !procs) { report.already.push(`${a.user} has no sessions or processes`); return { record: null }; }
      if (!ctx.live) return { record: null };
      mustRun(sys, report.commands[0], report);
      await sys.sleep(500);
      const left = sys.exec(['pgrep', '-u', a.user]).stdout.split('\n').filter(Boolean).length;
      (left ? report.failed : report.changed).push(`${a.user}: ${ls.length} sessions ended, ${left} processes left`);
      return { record: { user: a.user, prior: report.prior } };
    },
  },

  remove_group_member: {
    platforms: ['linux', 'darwin'],
    async run(a, ctx) {
      const { sys, prot, report } = ctx;
      const allowed = BUILTIN.admin_groups[sys.platform] || [];
      if (!allowed.includes(a.group)) refuse(`${a.group} is not an administrators group on this platform (${allowed.join(', ')})`);
      checkAccount(sys, a.user, prot);
      let member;
      if (sys.platform === 'darwin') {
        const m = macGroupMembers(sys, a.group);
        if (!m) refuse(`no group ${a.group}`);
        member = m.includes(a.user);
        report.commands = [['/usr/sbin/dseditgroup', '-o', 'edit', '-d', a.user, '-t', 'user', a.group]];
      } else {
        const g = groups(sys)[a.group];
        if (!g) refuse(`no group ${a.group}`);
        if (passwd(sys)[a.user]?.gid === g.gid) refuse(`${a.group} is ${a.user}'s primary group; it cannot be removed this way`);
        member = g.members.includes(a.user);
        report.commands = [['gpasswd', '-d', a.user, a.group]];
      }
      report.prior = { member };
      if (!member) { report.already.push(`${a.user} is not in ${a.group}`); return { record: null }; }
      if (!ctx.live) return { record: null };
      mustRun(sys, report.commands[0], report);
      const now = sys.platform === 'darwin' ? macGroupMembers(sys, a.group).includes(a.user) : groups(sys)[a.group].members.includes(a.user);
      (now ? report.failed : report.changed).push(`${a.user} ${now ? 'is still' : 'removed from'} ${a.group}`);
      return { record: { user: a.user, group: a.group } };
    },
  },
  add_group_member: {
    platforms: ['linux', 'darwin'],
    async run(a, ctx) {
      const { sys, report, rec } = ctx;
      const member = sys.platform === 'darwin' ? (macGroupMembers(sys, rec.group) || []).includes(rec.user)
                                               : (groups(sys)[rec.group]?.members || []).includes(rec.user);
      report.prior = { member };
      report.commands = [sys.platform === 'darwin' ? ['/usr/sbin/dseditgroup', '-o', 'edit', '-a', rec.user, '-t', 'user', rec.group]
                                                   : ['gpasswd', '-a', rec.user, rec.group]];
      if (member) { report.already.push(`${rec.user} is already in ${rec.group}`); return {}; }
      if (!ctx.live) return {};
      mustRun(sys, report.commands[0], report);
      report.changed.push(`${rec.user} added back to ${rec.group}`);
      return {};
    },
  },

  require_password_change: {
    platforms: ['linux', 'darwin'],
    async run(a, ctx) {
      const { sys, prot, report } = ctx;
      checkAccount(sys, a.user, prot, { lastAdmin: false });
      if (sys.platform === 'darwin') {
        const pol = sys.exec(['/usr/bin/pwpolicy', '-u', a.user, '-getpolicy']).stdout;
        const cur = /newPasswordRequired=(\d)/.exec(pol)?.[1] || '0';
        report.prior = { newPasswordRequired: cur };
        report.commands = [['/usr/bin/pwpolicy', '-u', a.user, '-setpolicy', 'newPasswordRequired=1']];
        if (cur === '1') { report.already.push(`${a.user} already has to change their password`); return { record: null }; }
        if (!ctx.live) return { record: null };
        mustRun(sys, report.commands[0], report);
        report.changed.push(`${a.user} must change their password at next sign-in`);
        return { record: { user: a.user, prior: report.prior } };
      }
      const sh = shadow(sys, a.user);
      report.prior = { lastchg: sh.lastchg };
      report.commands = [['chage', '-d', '0', '--', a.user]];
      if (sh.lastchg === '0') { report.already.push(`${a.user} already has to change their password`); return { record: null }; }
      if (!ctx.live) return { record: null };
      mustRun(sys, report.commands[0], report);
      (shadow(sys, a.user).lastchg === '0' ? report.changed : report.failed).push(`${a.user} must change their password at next sign-in`);
      return { record: { user: a.user, prior: report.prior } };
    },
  },
  cancel_password_change: {
    platforms: ['linux', 'darwin'],
    async run(a, ctx) {
      const { sys, report, rec } = ctx;
      if (sys.platform === 'darwin') {
        report.commands = [['/usr/bin/pwpolicy', '-u', rec.user, '-setpolicy', `newPasswordRequired=${rec.prior.newPasswordRequired}`]];
        const cur = /newPasswordRequired=(\d)/.exec(sys.exec(['/usr/bin/pwpolicy', '-u', rec.user, '-getpolicy']).stdout)?.[1] || '0';
        if (cur === rec.prior.newPasswordRequired) { report.already.push('already in its recorded state'); return {}; }
      } else {
        report.commands = [['chage', '-d', rec.prior.lastchg === '' ? '-1' : rec.prior.lastchg, '--', rec.user]];
        if (shadow(sys, rec.user).lastchg === rec.prior.lastchg) { report.already.push('already in its recorded state'); return {}; }
      }
      if (!ctx.live) return {};
      mustRun(sys, report.commands[0], report);
      report.changed.push(`${rec.user}'s password-change state restored`);
      return {};
    },
  },

  revoke_ssh_key: {
    platforms: ['linux', 'darwin'],
    async run(a, ctx) {
      const { sys, prot, report, id } = ctx;
      checkAccount(sys, a.user, prot, { lastAdmin: false });
      const home = sys.platform === 'darwin' ? macUser(sys, a.user).home : passwd(sys)[a.user].home;
      const files = ['authorized_keys', 'authorized_keys2'].map(f => path.posix.join(home, '.ssh', f)).filter(p => sys.lstat(p)?.isFile());
      const hits = [];
      for (const f of files) sys.read(f).split('\n').forEach((l, i) => { if (keyFingerprint(l) === a.fingerprint) hits.push({ f, i }); });
      report.prior = { files, matches: hits.map(h => `${h.f}:${h.i + 1}`) };
      report.commands = hits.map(h => ['comment out', `${h.f}:${h.i + 1}`]);
      if (!hits.length) {
        const revoked = files.some(f => sys.read(f).split('\n').some(l => l.startsWith('#agentic-fleet-revoked:') && keyFingerprint(l.replace(/^#agentic-fleet-revoked:[^#]*# /, '')) === a.fingerprint));
        if (revoked) { report.already.push(`the key ${a.fingerprint} is already revoked`); return { record: null }; }
        refuse(`no authorized_keys entry of ${a.user} has the fingerprint ${a.fingerprint}`);
      }
      if (!ctx.live) return { record: null };
      const copies = [];
      for (const f of [...new Set(hits.map(h => h.f))]) {
        const before = meta(sys, f);
        editFile(sys, id, f, path.basename(f) + '.before', (lines) => {
          let n = 0;
          lines.forEach((l, i) => { if (keyFingerprint(l) === a.fingerprint) { lines[i] = marker('revoked', id) + l; n++; } });
          return n > 0;
        }, report);
        copies.push(before);
      }
      return { record: { user: a.user, fingerprint: a.fingerprint, files: copies } };
    },
  },
  restore_ssh_key: {
    platforms: ['linux', 'darwin'],
    async run(a, ctx) {
      const { sys, report, rec, id } = ctx;
      const mk = marker('revoked', a.evidence_id);
      const files = rec.files.map(f => f.path).filter(p => sys.exists(p));
      const n = files.reduce((s, f) => s + sys.read(f).split('\n').filter(l => l.startsWith(mk)).length, 0);
      report.prior = { revoked_lines: n };
      report.commands = files.map(f => ['uncomment', f]);
      if (!n) { report.already.push('no line revoked by that request remains commented out'); return {}; }
      if (!ctx.live) return {};
      for (const f of files) editFile(sys, id, f, path.basename(f) + '.before-restore',
        (lines) => { let c = 0; lines.forEach((l, i) => { if (l.startsWith(mk)) { lines[i] = l.slice(mk.length); c++; } }); return c > 0; }, report);
      return {};
    },
  },

  disable_scheduled_task: {
    platforms: ['linux', 'darwin'],
    async run(a, ctx) {
      const { sys, prot, report, id } = ctx;
      if (a.kind === 'windows_task') refuse('windows_task applies to Windows nodes only');
      if (a.kind === 'systemd_timer') {
        if (sys.platform !== 'linux') refuse('systemd timers exist on Linux only');
        if (!a.name || !a.name.endsWith('.timer')) refuse('name must be a systemd timer (ending .timer)');
        if (prot.services.has(noSuffix(a.name))) refuse(`${a.name} is protected`);
        const r = await ACTIONS.disable_service.run.call(ACTIONS.disable_service, { name: a.name }, ctx);
        return { record: r.record ? { kind: 'systemd_timer', prior: r.record.prior, name: a.name } : null };
      }
      if (!a.line_sha256) refuse('a cron entry is matched by line_sha256');
      const want = a.line_sha256.toLowerCase();
      const hits = [];
      for (const f of cronFiles(sys)) sys.read(f).split('\n').forEach((l, i) => { if (lineSha(l) === want) hits.push({ f, i }); });
      const disabled = cronFiles(sys).some(f => sys.read(f).split('\n').some(l => l.startsWith('#agentic-fleet-disabled:') && lineSha(l.replace(/^#agentic-fleet-disabled:[^#]*# /, '')) === want));
      report.prior = { matches: hits.map(h => `${h.f}:${h.i + 1}`) };
      report.commands = hits.map(h => ['comment out', `${h.f}:${h.i + 1}`]);
      if (!hits.length) {
        if (disabled) { report.already.push('the cron entry is already disabled'); return { record: null }; }
        refuse(`no cron entry has the line sha256 ${a.line_sha256}`);
      }
      if (hits.length > 1) refuse(`${hits.length} cron entries have that line; disable them one file at a time`);
      if (!ctx.live) return { record: null };
      const before = meta(sys, hits[0].f);
      editFile(sys, id, hits[0].f, 'cron.before', (lines) => { lines[hits[0].i] = marker('disabled', id) + lines[hits[0].i]; return true; }, report);
      return { record: { kind: 'cron', file: before, line: hits[0].i + 1 } };
    },
  },
  enable_scheduled_task: {
    platforms: ['linux', 'darwin'],
    async run(a, ctx) {
      const { sys, report, rec, id } = ctx;
      if (rec.kind === 'systemd_timer') return ACTIONS.enable_service.run({ evidence_id: a.evidence_id }, { ...ctx, rec: { args: { name: rec.name }, prior: rec.prior } });
      const mk = marker('disabled', a.evidence_id), f = rec.file.path;
      const n = sys.exists(f) ? sys.read(f).split('\n').filter(l => l.startsWith(mk)).length : 0;
      report.commands = [['uncomment', f]];
      if (!n) { report.already.push('the cron entry is not disabled'); return {}; }
      if (!ctx.live) return {};
      editFile(sys, id, f, 'cron.before-restore', (lines) => { lines.forEach((l, i) => { if (l.startsWith(mk)) lines[i] = l.slice(mk.length); }); return true; }, report);
      return {};
    },
  },

  disable_launch_item: {
    platforms: ['darwin'],
    async run(a, ctx) {
      const { sys, prot, report, id } = ctx;
      if (prot.services.has(noSuffix(a.label)) || /^(com\.apple\.|agentic-fleet\.|co\.elastic\.)/.test(a.label)) refuse(`${a.label} is protected`);
      const dirs = ['/Library/LaunchDaemons', '/Library/LaunchAgents',
                    ...sys.readdir('/Users').map(u => `/Users/${u}/Library/LaunchAgents`)];
      const found = dirs.map(d => path.posix.join(d, `${a.label}.plist`)).filter(p => sys.lstat(p)?.isFile());
      const aside = loadAside(sys, a.label);
      if (!found.length) {
        if (aside) { report.already.push(`${a.label} is already disabled`); return { record: null }; }
        refuse(`no launch item ${a.label}.plist in /Library/Launch{Daemons,Agents} or a user's LaunchAgents`);
      }
      if (found.length > 1) refuse(`${a.label} exists in ${found.length} places: ${found.join(', ')}`);
      const p = found[0], daemon = p.startsWith('/Library/LaunchDaemons/');
      const owner = sys.lstat(p).uid;
      const domain = daemon ? 'system' : p.startsWith('/Users/') ? `gui/${owner}` : null;
      const loaded = domain ? ok(sys.exec(['/bin/launchctl', 'print', `${domain}/${a.label}`])) : false;
      report.prior = { plist: meta(sys, p), domain, loaded };
      const dest = path.join(evidenceDir(sys, id), `${a.label}.plist`);
      report.commands = [...(loaded ? [['/bin/launchctl', 'bootout', `${domain}/${a.label}`]] : []), ['move', p, dest]];
      if (!ctx.live) return { record: null };
      if (loaded) mustRun(sys, report.commands[0], report);
      sys.mkdir(evidenceDir(sys, id), 0o700);
      sys.move(p, dest);
      report.changed.push(`moved ${p} aside`);
      return { record: { label: a.label, plist: report.prior.plist, domain, loaded, moved_to: dest } };
    },
  },
  enable_launch_item: {
    platforms: ['darwin'],
    async run(a, ctx) {
      const { sys, report, rec } = ctx;
      const p = rec.plist.path;
      report.commands = [['move', rec.moved_to, p], ...(rec.loaded ? [['/bin/launchctl', 'bootstrap', rec.domain, p]] : [])];
      if (!sys.exists(rec.moved_to)) {
        if (sys.exists(p)) { report.already.push(`${p} is already back`); return {}; }
        refuse(`the moved plist ${rec.moved_to} is missing`);
      }
      if (sys.lstat(p)) refuse(`${p} exists now; nothing is overwritten`);
      if (!ctx.live) return {};
      sys.move(rec.moved_to, p);
      sys.setMeta(p, rec.plist);
      if (rec.loaded) mustRun(sys, report.commands[1], report);
      report.changed.push(`restored ${p}`);
      return {};
    },
  },

  restore_security_agent: {
    platforms: ['linux', 'darwin'],
    async run(a, ctx) {
      const { sys, prot, report } = ctx;
      if (!prot.agents.has(noSuffix(a.name))) refuse(`${a.name} is not in this node's SECURITY_AGENTS list`);
      if (sys.platform === 'darwin') {
        const st = svcState(sys, { name: a.name });
        report.prior = st;
        report.commands = [['/bin/launchctl', 'enable', `system/${a.name}`], ['/bin/launchctl', 'kickstart', `system/${a.name}`]];
        if (!st.disabled && st.loaded) { report.already.push(`${a.name} is enabled and loaded`); return { record: null }; }
        if (!ctx.live) return { record: null };
        for (const c of report.commands) mustRun(sys, c, report);
        report.after = svcState(sys, { name: a.name });
        (report.after.loaded ? report.changed : report.failed).push(`${a.name}: disabled ${report.after.disabled}, loaded ${report.after.loaded}`);
      } else {
        const st = svcState(sys, { name: a.name });
        report.prior = st;
        report.commands = [['systemctl', 'unmask', '--', a.name], ['systemctl', 'enable', '--now', '--', a.name]];
        if (st.enabled === 'enabled' && st.active === 'active') { report.already.push(`${a.name} is enabled and running`); return { record: null }; }
        if (!ctx.live) return { record: null };
        for (const c of report.commands) mustRun(sys, c, report);
        report.after = svcState(sys, { name: a.name });
        (report.after.active === 'active' ? report.changed : report.failed).push(`${a.name}: ${report.after.enabled}, ${report.after.active}`);
      }
      return { record: { prior: report.prior } };
    },
  },

  restore_audit_policy: {
    platforms: ['linux'],
    async run(a, ctx) {
      const { sys, report, id } = ctx;
      const baseline = path.join(sys.stateDir, 'baseline', 'audit.rules');
      if (!sys.exists(baseline)) refuse('no audit baseline was captured at install (re-run the node installer with auditd installed)');
      const cur = sys.exec(['auditctl', '-l']);
      if (!ok(cur)) refuse(`auditctl is not available: ${cur.stderr.trim().slice(0, 200)}`);
      const norm = (t) => t.split('\n').map(l => l.trim()).filter(l => l && l !== 'No rules').join('\n');
      report.prior = { rules: norm(cur.stdout).split('\n').length };
      const saved = path.join(evidenceDir(sys, id), 'audit.before.rules');
      report.commands = [['auditctl', '-l', `> ${saved}`], ['auditctl', '-D'], ['auditctl', '-R', baseline]];
      if (norm(cur.stdout) === norm(sys.read(baseline))) { report.already.push('the audit rules already match the baseline'); return { record: null }; }
      if (!ctx.live) return { record: null };
      sys.mkdir(evidenceDir(sys, id), 0o700);
      sys.write(saved, norm(cur.stdout) + '\n', { mode: 0o600 });
      mustRun(sys, ['auditctl', '-D'], report) && mustRun(sys, ['auditctl', '-R', baseline], report);
      const after = norm(sys.exec(['auditctl', '-l']).stdout);
      (after === norm(sys.read(baseline)) ? report.changed : report.failed).push('audit rules re-applied from the baseline');
      return { record: { saved } };
    },
  },
  revert_audit_policy: {
    platforms: ['linux'],
    async run(a, ctx) {
      const { sys, report, rec } = ctx;
      report.commands = [['auditctl', '-D'], ['auditctl', '-R', rec.saved]];
      if (!sys.exists(rec.saved)) refuse(`the saved audit rules ${rec.saved} are missing`);
      if (!ctx.live) return {};
      mustRun(sys, report.commands[0], report) && mustRun(sys, report.commands[1], report);
      report.changed.push('audit rules put back as they were before restore_audit_policy');
      return {};
    },
  },

  block_domain: {
    platforms: ['linux', 'darwin'],
    async run(a, ctx) {
      const { sys, report, id } = ctx;
      const d = lc(a.domain);
      const names = protectedNames(a.protect, sys.env);
      const hit = names.find(n => n === d || n.endsWith('.' + d));
      if (hit) refuse(`${a.domain} covers ${hit}, which must stay reachable`);
      const text = sys.read(HOSTS);
      const present = text.split('\n').some(l => l.trim().split(/\s+/)[1] === d && /# agentic-fleet:/.test(l));
      report.prior = { hosts: meta(sys, HOSTS), blocked: present };
      report.commands = [['edit', HOSTS, `0.0.0.0 ${d}`, `:: ${d}`], ...flushDns(sys.platform)];
      if (present) { report.already.push(`${d} is already blocked in ${HOSTS}`); return { record: null }; }
      if (!ctx.live) return { record: null };
      const before = meta(sys, HOSTS);
      editFile(sys, id, HOSTS, 'hosts.before', (lines) => {
        while (lines.length && lines[lines.length - 1] === '') lines.pop();
        let end = lines.indexOf(BLOCK_END);
        if (end === -1) { lines.push(BLOCK_BEGIN, BLOCK_END); end = lines.length - 1; }
        lines.splice(end, 0, `0.0.0.0 ${d} # agentic-fleet:${id}`, `:: ${d} # agentic-fleet:${id}`);
        lines.push('');
        return true;
      }, report);
      for (const c of flushDns(sys.platform)) sys.exec(c);
      return { record: { domain: d, hosts: before } };
    },
  },
  unblock_domain: {
    platforms: ['linux', 'darwin'],
    async run(a, ctx) {
      const { sys, report, id } = ctx;
      const tag = `# agentic-fleet:${a.evidence_id}`;
      const n = sys.read(HOSTS).split('\n').filter(l => l.endsWith(tag)).length;
      report.commands = [['edit', HOSTS, `remove the lines tagged ${a.evidence_id}`], ...flushDns(sys.platform)];
      if (!n) { report.already.push('the domain is not blocked'); return {}; }
      if (!ctx.live) return {};
      editFile(sys, id, HOSTS, 'hosts.before-unblock', (lines) => {
        for (let i = lines.length - 1; i >= 0; i--) if (lines[i].endsWith(tag)) lines.splice(i, 1);
        const b = lines.indexOf(BLOCK_BEGIN);
        if (b !== -1 && lines[b + 1] === BLOCK_END) lines.splice(b, 2);
        return true;
      }, report);
      for (const c of flushDns(sys.platform)) sys.exec(c);
      return {};
    },
  },

  disable_autorun_entry: { platforms: [] },
  restore_autorun_entry: { platforms: [] },
};

function flushDns(platform) {
  return platform === 'darwin' ? [['/usr/bin/dscacheutil', '-flushcache'], ['/usr/bin/killall', '-HUP', 'mDNSResponder']]
                               : [['resolvectl', 'flush-caches']];
}

// ------------------------------------------------------------------ block_ip persistence

function blockPresent(sys, cmd) {
  if (cmd[0] === '/sbin/pfctl') {
    const table = cmd[cmd.indexOf('-t') + 1], ip = cmd[cmd.length - 1];
    return ok(sys.exec(['/sbin/pfctl', '-a', PF_ANCHOR, '-t', table, '-T', 'test', ip]));
  }
  return ok(sys.exec(cmd.map(x => (x === '-I' || x === '-D' ? '-C' : x))));
}

const blocksFile = (sys) => path.join(sys.stateDir, 'blocks.json');
export function readBlocks(sys) { try { return JSON.parse(sys.read(blocksFile(sys))); } catch { return []; } }
function addBlock(sys, b) {
  const all = readBlocks(sys).filter(x => x.id !== b.id);
  all.push(b);
  sys.write(blocksFile(sys), JSON.stringify(all, null, 2), { mode: 0o600 });
}
function removeBlock(sys, id) {
  const all = readBlocks(sys);
  if (all.some(x => x.id === id)) sys.write(blocksFile(sys), JSON.stringify(all.filter(x => x.id !== id), null, 2), { mode: 0o600 });
}

// At executor start-up: put back the blocks a reboot removed (iptables rules
// and pf tables do not survive one).
export function reapplyBlocks(sys, { pfRules } = {}) {
  let n = 0;
  for (const b of readBlocks(sys)) {
    for (const c of ACTIONS.block_ip.commands(b, sys.platform)) {
      const isAdd = c.includes('-I') || c.includes('add');
      if (isAdd && blockPresent(sys, c)) continue;
      const r = sys.exec(c.map(x => (x === '<rules>' ? pfRules : x)));
      if (isAdd && ok(r)) n++;
    }
  }
  return n;
}

function loadAside(sys, label) {
  for (const id of sys.readdir(path.join(sys.stateDir, 'evidence'))) {
    const r = loadEvidence(sys, id);
    if (r && r.op === 'disable_launch_item' && r.label === label && !r.undone_at) return r;
  }
  return null;
}

// ------------------------------------------------------------------ entry point

// The ops this node can run, for exec_status (the assistant offers only these)
export function supportedActions(policy, platform = process.platform) {
  return Object.entries(policy.ops || {})
    .filter(([op, s]) => String(s.verdict).toLowerCase() === 'allow' &&
            (op === 'contain_host' || op === 'release_host' || (ACTIONS[op]?.platforms || []).includes(platform)))
    .map(([op]) => op);
}

// Runs one approved, policy-checked intent. Returns { outcome, message,
// report } with outcome executed | no-change | dry-run | dry-run(no-map) |
// refused | exec-error | partial.
export async function runAction(intent, ctx) {
  const { policy, live = false } = ctx;
  const sys = ctx.sys || realSys({ platform: ctx.platform, stateDir: ctx.stateDir, env: ctx.env });
  if (!ctx.sys && ctx.resolvers) sys.resolvers = () => ctx.resolvers;
  const op = intent.op, a = intent.args || {}, id = intent.task_id;
  const spec = policy.ops[op] || {};
  const act = ACTIONS[op];
  const report = { changed: [], already: [], failed: [], prior: null, commands: [] };
  if (!act || !(act.platforms || []).includes(sys.platform))
    return { outcome: 'dry-run(no-map)', message: `DRY-RUN ${op}: not available on ${sys.platform}`, report };
  if (!sys.stateDir) return { outcome: 'dry-run(no-map)', message: `DRY-RUN ${op}: the executor has no state directory`, report };
  const prot = protectedSets(sys.env, sys.platform);
  let rec = null;
  if (a.evidence_id) {
    rec = loadEvidence(sys, a.evidence_id);
    if (!rec) return { outcome: 'refused', message: `REFUSED ${op}: no evidence record ${a.evidence_id} on this node`, report };
    if (policy.ops[rec.op]?.undo !== op)
      return { outcome: 'refused', message: `REFUSED ${op}: evidence ${a.evidence_id} records ${rec.op}, which ${op} does not undo`, report };
    if (rec.undone_at) {
      report.already.push(`already undone at ${rec.undone_at} by ${rec.undone_by}`);
      return { outcome: 'no-change', message: summary(op, id, report, live), report };
    }
  }
  try {
    const r = await act.run.call(act, a, { sys, prot, live, id, intent, report, rec, pfRules: ctx.pfRules });
    if (live && r.record) saveEvidence(sys, id, { op, args: a, task_id: id, at: new Date(sys.now()).toISOString(),
                                                    undo: spec.undo || null, ...r.record, report: { ...report } });
    if (live && rec && report.changed.length && !report.failed.length) markUndone(sys, a.evidence_id, rec, id);
    const outcome = !live ? 'dry-run' : report.failed.length ? (report.changed.length ? 'partial' : 'exec-error')
                  : report.changed.length ? 'executed' : 'no-change';
    return { outcome, message: summary(op, id, report, live, r.record ? id : null), report };
  } catch (e) {
    if (e instanceof Refusal) return { outcome: 'refused', message: `REFUSED ${op}: ${e.message}`, report };
    return { outcome: 'exec-error', message: `execution error in ${op}: ${e.message}`, report };
  }
}

function summary(op, id, report, live, evidence) {
  const parts = [`${live ? '' : 'DRY-RUN '}${op}`];
  if (report.changed.length) parts.push(`changed: ${report.changed.join('; ')}`);
  if (report.already.length) parts.push(`already in place: ${report.already.join('; ')}`);
  if (report.failed.length) parts.push(`failed: ${report.failed.join('; ')}`);
  if (!live && report.commands.length) parts.push(`would run: ${report.commands.map(c => c.join(' ')).join(' && ')}`);
  if (report.prior) parts.push(`prior state: ${JSON.stringify(report.prior).slice(0, 1500)}`);
  if (evidence) parts.push(`evidence ${evidence} (its undo names this id)`);
  return parts.join('. ');
}
