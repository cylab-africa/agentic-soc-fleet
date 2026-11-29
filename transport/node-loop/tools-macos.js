// Read-only collection tools for macOS nodes. Sources: ps, lsof, the unified
// log (log show), launchd property lists (plutil), codesign, dscl, stat and
// the file system, each run with fixed arguments and no shell. Nothing here
// changes the host. Running as root shows every user's processes, sockets
// and files; as a regular user some tools see only that user's.

import fs from 'node:fs';
import os from 'node:os';
import { S_TIME, S_LIMIT, run, utc, readText, sha256File, globRe, recentFiles } from './tools-common.js';

export const PATH_RE = /^\/[^\0]{0,4095}$/;
const NAME_RE = /^[A-Za-z0-9._-]{1,64}$/;

export const TOOLS = {
  host_overview: {
    description: 'Host basics: macOS version and build, kernel, uptime and boot time, addresses, logged-in users, time zone, and the state of SIP, Gatekeeper, FileVault and the application firewall.',
    parameters: { type: 'object', properties: {} },
  },
  list_processes: {
    description: 'Running processes (ps) with PID, parent PID, user, executable, command line and start time (UTC). Filter by name (wildcards allowed), PID, parent PID, user or command-line text.',
    parameters: { type: 'object', properties: {
      name: { type: 'string' }, pid: { type: 'integer' }, parent_pid: { type: 'integer' }, user: { type: 'string' },
      command_line_contains: { type: 'string' }, limit: S_LIMIT } },
  },
  process_detail: {
    description: 'One process: command line, executable with SHA-256 and code signature (authority, team ID), working directory, user, parent chain, children and its network sockets.',
    parameters: { type: 'object', properties: { pid: { type: 'integer' } }, required: ['pid'] },
  },
  network_connections: {
    description: 'Current TCP and (optionally) UDP sockets (lsof) with the owning process. Filter by state, remote address, ports or PID. Other users\' sockets need root.',
    parameters: { type: 'object', properties: {
      state: { type: 'string', enum: ['any', 'LISTEN', 'ESTABLISHED', 'TIME_WAIT', 'CLOSE_WAIT', 'SYN_SENT'] },
      remote_address: { type: 'string' }, local_port: { type: 'integer' }, remote_port: { type: 'integer' },
      pid: { type: 'integer' }, include_udp: { type: 'boolean' }, limit: S_LIMIT } },
  },
  query_unified_log: {
    description: 'Unified log entries (log show) in a time window for one process name or subsystem, filtered by a text substring, newest first. Keep windows short: the unified log is large.',
    parameters: { type: 'object', properties: {
      process: { type: 'string', description: 'Process name, e.g. sshd, sudo, loginwindow' },
      subsystem: { type: 'string', description: 'e.g. com.apple.securityd' },
      contains: { type: 'string' }, start: S_TIME, end: S_TIME, limit: S_LIMIT } },
  },
  logon_activity: {
    description: 'SSH logins accepted and failed, invalid users, sudo commands and Screen Sharing authentications from the unified log, grouped by event, user, source address and method, with count, first_seen and last_seen.',
    parameters: { type: 'object', properties: { start: S_TIME, end: S_TIME, user: { type: 'string' }, source_ip: { type: 'string' }, limit: S_LIMIT } },
  },
  persistence_check: {
    description: 'Auto-start and access locations: LaunchDaemons and LaunchAgents outside /System (program, arguments, RunAtLoad, code signature), cron tabs, SSH authorized_keys and shell start-up files with suspicious lines.',
    parameters: { type: 'object', properties: { category: { type: 'string', enum: ['all', 'launchd', 'cron', 'ssh_keys', 'shell_init'] }, limit: S_LIMIT } },
  },
  file_info: {
    description: 'One path: type, size, mode, owner, modified/changed/accessed/birth times (UTC), SHA-256, code signature (authority, team ID, identifier) and the quarantine attribute (download origin).',
    parameters: { type: 'object', properties: { path: { type: 'string' } }, required: ['path'] },
  },
  recent_files: {
    description: 'Files under a directory created or changed in a time window (recursive, newest first). Use to find dropped files, e.g. in /tmp, /private/var/tmp, ~/Library or /Users/Shared.',
    parameters: { type: 'object', properties: {
      directory: { type: 'string' }, start: S_TIME, end: S_TIME, pattern: { type: 'string' }, limit: S_LIMIT }, required: ['directory'] },
  },
  local_accounts: {
    description: 'Local user accounts (UID 0 and UID 500 or above) with shell and home, and the members of the admin group.',
    parameters: { type: 'object', properties: {} },
  },
};

const MONTHS = { Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5, Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11 };
// ps lstart, "Fri Nov 29 08:00:00 2026", in the zone run() sets (UTC).
function lstart(s) {
  const m = /^\w{3}\s+(\w{3})\s+(\d+)\s+(\d\d):(\d\d):(\d\d)\s+(\d{4})$/.exec(s.trim());
  return m ? new Date(Date.UTC(+m[6], MONTHS[m[1]], +m[2], +m[3], +m[4], +m[5])) : null;
}

async function processTable() {
  const a = await run('ps', ['-axww', '-o', 'pid=,ppid=,user=,lstart=,comm=']);
  const b = await run('ps', ['-axww', '-o', 'pid=,args=']);
  const args = new Map();
  for (const l of b.stdout.split('\n')) { const m = /^\s*(\d+)\s(.*)$/.exec(l); if (m) args.set(Number(m[1]), m[2]); }
  const rows = [];
  for (const l of a.stdout.split('\n')) {
    const m = /^\s*(\d+)\s+(\d+)\s+(\S+)\s+(\w{3}\s+\w{3}\s+\d+\s+[\d:]+\s+\d{4})\s+(.*)$/.exec(l);
    if (!m) continue;
    const exe = m[5].trim();
    rows.push({ pid: +m[1], parent_pid: +m[2], user: m[3], name: exe.split('/').pop(), started_utc: utc(lstart(m[4])),
                exe, command_line: args.get(+m[1]) || '' });
  }
  return rows;
}

const signCache = new Map();
async function signature(path) {
  if (!path || !path.startsWith('/')) return '';
  if (signCache.has(path)) return signCache.get(path);
  let s = '';
  try {
    const r = await run('codesign', ['-dv', '--verbose=2', path], { timeout: 15000 });
    const t = r.stderr;
    if (/not signed at all/.test(t)) s = 'unsigned';
    else if (r.code !== 0) s = `check failed: ${t.trim().split('\n').pop()}`;
    else {
      const auth = (/^Authority=(.*)$/m.exec(t) || [])[1] || (/Signature=adhoc/.test(t) ? 'ad hoc' : '');
      const team = (/^TeamIdentifier=(.*)$/m.exec(t) || [])[1] || '';
      s = `${auth}${team && team !== 'not set' ? ` (team ${team})` : ''}`;
    }
  } catch (e) { s = `unavailable: ${e.message}`; }
  signCache.set(path, s);
  return s;
}

async function lsofSockets(extra = []) {
  const r = await run('lsof', ['-nP', '-iTCP', '-iUDP', '-FpcPnTut', ...extra], { timeout: 50000 });
  const rows = []; let cur = {};
  for (const l of r.stdout.split('\n')) {
    if (!l) continue;
    const k = l[0], v = l.slice(1);
    if (k === 'p') cur = { pid: +v }; else if (k === 'c') cur.process = v; else if (k === 'u') cur.uid = v;
    else if (k === 't') cur.family = v === 'IPv6' ? '6' : '';
    else if (k === 'P') { cur.proto = v.toLowerCase(); cur.state = ''; }
    else if (k === 'T' && v.startsWith('ST=')) { cur.state = v.slice(3); if (rows.length && rows[rows.length - 1]._ref === cur) rows[rows.length - 1].state = cur.state; }
    else if (k === 'n') {
      const [local, remote = ''] = v.split('->');
      const row = { proto: (cur.proto || '') + (cur.family || ''), local, remote, state: '', pid: cur.pid, process: cur.process || '', _ref: cur };
      rows.push(row);
    }
  }
  return rows.map(({ _ref, ...x }) => x);
}
const hostPort = (s) => { const i = s.lastIndexOf(':'); return [s.slice(0, i).replace(/^\[|\]$/g, ''), Number(s.slice(i + 1))]; };

async function logShow(a, predicate) {
  const f = (d) => utc(d).replace('T', ' ').replace('Z', '+0000');
  const args = ['show', '--style', 'ndjson', '--info', '--start', f(a.start), '--end', f(a.end)];
  if (predicate) args.push('--predicate', predicate);
  const r = await run('log', args, { timeout: 55000, maxBuffer: 64 * 1024 * 1024 });
  if (r.code !== 0 && !r.stdout) throw new Error(r.stderr.trim().split('\n')[0] || `log show exited ${r.code}`);
  const out = [];
  for (const l of r.stdout.split('\n')) {
    if (!l.startsWith('{')) continue;
    let e; try { e = JSON.parse(l); } catch { continue; }
    if (!e.eventMessage && e.eventMessage !== '') continue;
    out.push({ time: new Date(String(e.timestamp).replace(' ', 'T').replace(/(\.\d{3})\d*/, '$1').replace(/([+-]\d\d)(\d\d)$/, '$1:$2')),
               process: (e.processImagePath || '').split('/').pop(), pid: e.processID, subsystem: e.subsystem || '',
               type: e.messageType || '', message: String(e.eventMessage) });
  }
  return out.reverse();
}

const IMPL = {
  async host_overview() {
    const out = async (cmd, args) => { try { const r = await run(cmd, args, { timeout: 15000 }); return (r.stdout || r.stderr).trim(); } catch { return 'unavailable'; } };
    const sw = await out('sw_vers', []);
    const boot = /sec = (\d+)/.exec(await out('sysctl', ['-n', 'kern.boottime']));
    const rows = {
      host: os.hostname(), os: sw.replace(/:\s+/g, ': ').replace(/\s*\n\s*/g, ', '), kernel: os.release(),
      boot_time_utc: boot ? utc(new Date(+boot[1] * 1000)) : '', uptime_hours: (os.uptime() / 3600).toFixed(1),
      time_zone: Intl.DateTimeFormat().resolvedOptions().timeZone,
      addresses: Object.values(os.networkInterfaces()).flat().filter(x => x && !x.internal).map(x => x.address).join(' '),
      logged_in: (await out('who', [])).split('\n').filter(Boolean).map(l => l.split(/\s+/).slice(0, 2).join('@')).join(' '),
      sip: await out('csrutil', ['status']), gatekeeper: await out('spctl', ['--status']), filevault: await out('fdesetup', ['status']),
      firewall: await out('/usr/libexec/ApplicationFirewall/socketfilterfw', ['--getglobalstate']),
      running_as: `uid ${process.getuid()}`,
    };
    return Object.entries(rows).map(([field, value]) => ({ field, value: String(value) }));
  },

  async list_processes(a) {
    const re = a.name ? globRe(a.name) : null;
    return (await processTable()).filter(p =>
      (a.pid == null || p.pid === a.pid) && (a.parent_pid == null || p.parent_pid === a.parent_pid) &&
      (!re || re.test(p.name)) && (!a.user || p.user === a.user) &&
      (!a.command_line_contains || p.command_line.toLowerCase().includes(a.command_line_contains.toLowerCase())))
      .sort((x, y) => y.started_utc.localeCompare(x.started_utc));
  },

  async process_detail(a) {
    const table = await processTable();
    const byPid = new Map(table.map(p => [p.pid, p]));
    const p = byPid.get(a.pid);
    if (!p) return [{ field: 'error', value: `no running process with PID ${a.pid}` }];
    const out = { ...p };
    const chain = []; let cur = p;
    for (let i = 0; i < 10 && cur.parent_pid > 0; i++) { const pp = byPid.get(cur.parent_pid); if (!pp) { chain.push(`${cur.parent_pid}(exited)`); break; } chain.push(`${pp.pid}:${pp.name}`); cur = pp; }
    out.parent_chain = chain.join(' <- ');
    out.children = table.filter(c => c.parent_pid === p.pid).map(c => `${c.pid}:${c.name}`).join(' ');
    try { out.exe_sha256 = sha256File(p.exe); } catch (e) { out.exe_sha256 = `unavailable: ${e.code || e.message}`; }
    out.signature = await signature(p.exe);
    try {
      const r = await run('lsof', ['-nP', '-a', '-p', String(a.pid), '-d', 'cwd', '-Fn']);
      out.cwd = (r.stdout.split('\n').find(l => l.startsWith('n')) || 'n(unavailable)').slice(1);
    } catch { out.cwd = 'unavailable'; }
    try { out.sockets = (await lsofSockets(['-a', '-p', String(a.pid)])).map(s => `${s.proto} ${s.local}${s.remote ? '->' + s.remote : ''} ${s.state}`).join('; '); }
    catch { out.sockets = 'unavailable'; }
    return Object.entries(out).map(([field, value]) => ({ field, value: String(value) }));
  },

  async network_connections(a) {
    let rows = await lsofSockets(a.pid != null ? ['-a', '-p', String(a.pid)] : []);
    if (!a.include_udp) rows = rows.filter(r => r.proto.startsWith('tcp'));
    if (a.state && a.state !== 'any') rows = rows.filter(r => r.state === a.state);
    if (a.remote_address) rows = rows.filter(r => r.remote && hostPort(r.remote)[0] === a.remote_address);
    if (a.local_port != null) rows = rows.filter(r => hostPort(r.local)[1] === a.local_port);
    if (a.remote_port != null) rows = rows.filter(r => r.remote && hostPort(r.remote)[1] === a.remote_port);
    return rows;
  },

  async query_unified_log(a) {
    const preds = [];
    if (a.process) { if (!NAME_RE.test(a.process)) throw new Error("argument 'process' must be a process name (letters, digits, '.', '_', '-')"); preds.push(`process == "${a.process}"`); }
    if (a.subsystem) { if (!NAME_RE.test(a.subsystem)) throw new Error("argument 'subsystem' must be a subsystem name (letters, digits, '.', '_', '-')"); preds.push(`subsystem == "${a.subsystem}"`); }
    if (!preds.length) throw new Error('give a process or subsystem: the whole unified log is too large to scan');
    let rows = await logShow(a, preds.join(' AND '));
    if (a.contains) rows = rows.filter(e => e.message.toLowerCase().includes(a.contains.toLowerCase()));
    return rows.map(e => ({ time_utc: utc(e.time), process: e.process, pid: e.pid, subsystem: e.subsystem, type: e.type, message: e.message }));
  },

  async logon_activity(a) {
    const evs = await logShow(a, 'process == "sshd" OR process == "sshd-session" OR process == "sudo" OR process == "screensharingd"');
    const groups = new Map();
    const add = (time, event, user, ip, method, detail) => {
      if (a.user && user !== a.user) return;
      if (a.source_ip && ip !== a.source_ip) return;
      const k = [event, user, ip, method].join('|');
      const g = groups.get(k) || { event, user, source_ip: ip, method, detail, count: 0, first_seen: time, last_seen: time };
      g.count++; if (time < g.first_seen) g.first_seen = time; if (time > g.last_seen) g.last_seen = time;
      groups.set(k, g);
    };
    for (const e of evs) {
      const m = e.message; let x;
      if ((x = /Accepted (\S+) for (\S+) from (\S+) port \d+/.exec(m))) add(e.time, 'ssh_accepted', x[2], x[3], x[1], '');
      else if ((x = /Failed (\S+) for (invalid user )?(\S+) from (\S+) port \d+/.exec(m))) add(e.time, x[2] ? 'ssh_failed_invalid_user' : 'ssh_failed', x[3], x[4], x[1], '');
      else if ((x = /Invalid user (\S*) from (\S+)/.exec(m))) add(e.time, 'ssh_invalid_user', x[1], x[2], '', '');
      else if (e.process === 'sudo' && (x = /^\s*(\S+) : (.*?)COMMAND=(.*)$/.exec(m))) add(e.time, /incorrect password|NOT in sudoers/i.test(x[2]) ? 'sudo_denied' : 'sudo', x[1], '', '', x[3].slice(0, 200));
      else if ((x = /Authentication: (SUCCEEDED|FAILED) :: User Name: (.*?) :: Viewer Address: (\S+)/.exec(m))) add(e.time, `screen_sharing_${x[1].toLowerCase()}`, x[2], x[3], '', '');
    }
    return [...groups.values()].sort((p, q) => q.count - p.count).map(g => ({ ...g, first_seen: utc(g.first_seen), last_seen: utc(g.last_seen) }));
  },

  async persistence_check(a) {
    const cat = a.category || 'all';
    const want = (c) => cat === 'all' || cat === c;
    const homes = ['/var/root', ...fs.readdirSync('/Users').filter(n => n !== 'Shared' && !n.startsWith('.')).map(n => `/Users/${n}`)];
    const rows = [];
    const row = async (category, location, name, detail, file, program) => {
      let modified = ''; if (file) { try { modified = utc(fs.lstatSync(file).mtime); } catch { /* */ } }
      rows.push({ category, location, name, detail: String(detail).slice(0, 400), signature: program ? await signature(program) : '', modified_utc: modified });
    };
    const ls = (d) => { try { return fs.readdirSync(d); } catch { return []; } };
    if (want('launchd')) {
      const dirs = ['/Library/LaunchDaemons', '/Library/LaunchAgents', ...homes.map(h => `${h}/Library/LaunchAgents`)];
      for (const d of dirs) {
        for (const n of ls(d)) {
          if (!n.endsWith('.plist')) continue;
          const f = `${d}/${n}`;
          let p = {};
          try { p = JSON.parse((await run('plutil', ['-convert', 'json', '-o', '-', f])).stdout || '{}'); } catch { p = {}; }
          const argv = Array.isArray(p.ProgramArguments) ? p.ProgramArguments : [];
          const prog = p.Program || argv[0] || '';
          await row('launchd', d, p.Label || n, `${[prog, ...argv.slice(prog === argv[0] ? 1 : 0)].join(' ')}${p.RunAtLoad ? ' [RunAtLoad]' : ''}${p.KeepAlive ? ' [KeepAlive]' : ''}`, f, prog);
        }
      }
    }
    if (want('cron')) {
      for (const sp of ['/usr/lib/cron/tabs', '/var/at/tabs']) {
        let names; try { names = fs.readdirSync(sp); } catch (e) { if (e.code === 'EACCES') await row('cron', sp, '(unreadable)', 'per-user crontabs need root', ''); continue; }
        for (const n of names) { const f = `${sp}/${n}`; for (const l of (readText(f, 65536) || '').split('\n')) if (l.trim() && !l.trim().startsWith('#')) await row('cron', `${sp} (user ${n})`, n, l.trim(), f); }
      }
      const ct = readText('/etc/crontab'); if (ct) for (const l of ct.split('\n')) if (l.trim() && !l.trim().startsWith('#')) await row('cron', '/etc/crontab', 'crontab', l.trim(), '/etc/crontab');
    }
    if (want('ssh_keys')) {
      for (const h of homes) for (const f of [`${h}/.ssh/authorized_keys`, `${h}/.ssh/authorized_keys2`]) {
        const t = readText(f, 262144); if (t === null) continue;
        for (const l of t.split('\n')) { const s = l.trim(); if (s && !s.startsWith('#')) { const m = /((?:ssh|ecdsa|sk)-[\w@.-]+)\s+\S+\s*(.*)$/.exec(s); await row('ssh_keys', f, m ? m[1] : 'key', `comment=${m ? m[2] || '-' : '?'}`, f); } }
      }
    }
    if (want('shell_init')) {
      const sus = /(curl|wget)\s+\S*https?:|\/dev\/tcp\/|\bnc\b.*-e|base64\s+(-d|-D|--decode)|python[0-9.]*\s+-c|osascript\s+-e|DYLD_INSERT_LIBRARIES|alias\s+(sudo|ssh|ls)=/;
      const files = ['/etc/zshrc', '/etc/zprofile', '/etc/profile', '/etc/bashrc'];
      for (const h of homes) for (const n of ['.zshrc', '.zprofile', '.zshenv', '.bash_profile', '.bashrc', '.profile']) files.push(`${h}/${n}`);
      for (const f of files) {
        const t = readText(f, 262144); if (t === null) continue;
        const hits = t.split('\n').filter(l => sus.test(l)).slice(0, 3).map(l => l.trim());
        await row('shell_init', f.replace(/\/[^/]+$/, ''), f.split('/').pop(), hits.length ? `suspicious: ${hits.join(' | ')}` : 'no suspicious lines', f);
      }
    }
    return rows;
  },

  async file_info(a) {
    let ls;
    try { ls = fs.lstatSync(a.path); } catch (e) { return [{ field: 'exists', value: e.code === 'EACCES' ? 'unknown (permission denied)' : 'false' }]; }
    const out = { exists: 'true', path: a.path };
    let st = ls;
    if (ls.isSymbolicLink()) { try { out.symlink_target = fs.readlinkSync(a.path); st = fs.statSync(a.path); } catch { /* broken */ } }
    out.type = st.isDirectory() ? 'directory' : st.isFile() ? 'file' : 'other';
    out.size = st.size;
    out.mode = (st.mode & 0o7777).toString(8) + ((st.mode & 0o4000) ? ' setuid' : '') + ((st.mode & 0o002) ? ' world-writable' : '');
    out.owner = `${st.uid}:${st.gid}`;
    out.modified_utc = utc(st.mtime); out.changed_utc = utc(st.ctime); out.accessed_utc = utc(st.atime); out.birth_utc = utc(st.birthtime);
    if (st.isFile()) { try { out.sha256 = sha256File(a.path); } catch (e) { out.sha256 = `unavailable: ${e.code || e.message}`; } }
    if (st.isFile() || /\.app\/?$/.test(a.path)) out.signature = await signature(a.path);
    try { const r = await run('xattr', ['-p', 'com.apple.quarantine', a.path]); out.quarantine = r.code === 0 ? r.stdout.trim() : 'none'; } catch { /* */ }
    return Object.entries(out).map(([field, value]) => ({ field, value: String(value) }));
  },

  async recent_files(a) { return recentFiles(a); },

  async local_accounts() {
    const r = await run('dscl', ['.', '-list', '/Users', 'UniqueID']);
    const rows = [];
    for (const l of r.stdout.split('\n')) {
      const m = /^(\S+)\s+(-?\d+)$/.exec(l.trim()); if (!m) continue;
      const uid = +m[2]; if (uid !== 0 && uid < 500) continue;
      let shell = '', home = '';
      try { const d = (await run('dscl', ['.', '-read', `/Users/${m[1]}`, 'UserShell', 'NFSHomeDirectory'])).stdout; shell = (/UserShell: (.*)/.exec(d) || [])[1] || ''; home = (/NFSHomeDirectory: (.*)/.exec(d) || [])[1] || ''; } catch { /* */ }
      rows.push({ kind: uid === 0 ? 'user (UID 0)' : 'user', name: m[1], uid, shell, home });
    }
    try { const g = (await run('dscl', ['.', '-read', '/Groups/admin', 'GroupMembership'])).stdout; rows.push({ kind: 'group admin', name: g.replace(/^GroupMembership:\s*/, '').trim(), uid: '', shell: '', home: '' }); } catch { /* */ }
    return rows;
  },
};

export async function collect(name, args) { return IMPL[name](args); }
