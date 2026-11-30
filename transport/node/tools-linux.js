// Read-only collection tools for Linux nodes (Ubuntu first; most work on any
// systemd distribution). Sources: /proc, the systemd journal, /var/log, the
// file system, and a few programs run with fixed arguments and no shell
// (journalctl, who, systemctl is-active, resolvectl, dpkg -S). Nothing here
// changes the host. Some sources need root or the adm and systemd-journal
// groups; a tool says so instead of returning nothing.

import fs from 'node:fs';
import os from 'node:os';
import crypto from 'node:crypto';
import { S_TIME, S_LIMIT, run, utc, readText, sha256File, globRe, users, recentFiles } from './tools-common.js';

export const PATH_RE = /^\/[^\0]{0,4095}$/;

export const TOOLS = {
  host_overview: {
    description: 'Host basics: distribution, kernel, uptime and boot time, addresses, logged-in users, time zone, and whether auditd, ufw and common security agents are running.',
    parameters: { type: 'object', properties: {} },
  },
  list_processes: {
    description: 'Running processes from /proc with PID, parent PID, user, name, executable, command line and start time (UTC). Filter by name (wildcards allowed), PID, parent PID, user or command-line text. exe_deleted=yes means the binary was deleted after it started.',
    parameters: { type: 'object', properties: {
      name: { type: 'string' }, pid: { type: 'integer' }, parent_pid: { type: 'integer' }, user: { type: 'string' },
      command_line_contains: { type: 'string' }, limit: S_LIMIT } },
  },
  process_detail: {
    description: 'One process: command line, executable (and whether it was deleted), working directory, user, parent chain, children, executable SHA-256, its sockets, and libraries mapped from unusual places (/tmp, /dev/shm, /home, /var/tmp).',
    parameters: { type: 'object', properties: { pid: { type: 'integer' } }, required: ['pid'] },
  },
  network_connections: {
    description: 'Current TCP and (optionally) UDP sockets from /proc/net with the owning process. Filter by state, remote address, ports or PID. Owners of other users\' sockets need root.',
    parameters: { type: 'object', properties: {
      state: { type: 'string', enum: ['any', 'LISTEN', 'ESTABLISHED', 'TIME_WAIT', 'CLOSE_WAIT', 'SYN_SENT', 'SYN_RECV'] },
      remote_address: { type: 'string' }, local_port: { type: 'integer' }, remote_port: { type: 'integer' },
      pid: { type: 'integer' }, include_udp: { type: 'boolean' }, limit: S_LIMIT } },
  },
  dns_cache: {
    description: 'Names cached by systemd-resolved (resolvectl show-cache; needs root and systemd 254 or later), filtered by a name substring.',
    parameters: { type: 'object', properties: { name_contains: { type: 'string' }, limit: S_LIMIT } },
  },
  query_journal: {
    description: 'Systemd journal entries in a time window, filtered by unit (e.g. ssh.service), syslog identifier (e.g. sudo, sshd, cron), maximum priority (0 emerg to 7 debug) and a text substring, newest first.',
    parameters: { type: 'object', properties: {
      unit: { type: 'string' }, identifier: { type: 'string' }, priority: { type: 'integer' },
      contains: { type: 'string', description: 'Case-insensitive substring of the message' },
      start: S_TIME, end: S_TIME, limit: S_LIMIT } },
  },
  logon_activity: {
    description: 'Authentication activity from the journal (auth and authpriv): SSH logins accepted and failed, invalid users, sudo commands and failures, su and local sessions, grouped by event, user, source address and method, with count, first_seen and last_seen.',
    parameters: { type: 'object', properties: { start: S_TIME, end: S_TIME, user: { type: 'string' }, source_ip: { type: 'string' }, limit: S_LIMIT } },
  },
  persistence_check: {
    description: 'Auto-start and access locations: systemd units and timers added under /etc and in users\' ~/.config/systemd, cron (system and per-user), SSH authorized_keys (fingerprint, comment, options), shell start-up files with suspicious lines, /etc/ld.so.preload, rc.local, udev RUN rules and modules-load entries.',
    parameters: { type: 'object', properties: {
      category: { type: 'string', enum: ['all', 'systemd', 'cron', 'ssh_keys', 'shell_init', 'other'] }, limit: S_LIMIT } },
  },
  file_info: {
    description: 'One path: type (ELF, script, text, symlink target), size, mode with setuid/setgid, owner, modified/changed/accessed/birth times (UTC), SHA-256, file capabilities, and the package that owns it (dpkg or rpm).',
    parameters: { type: 'object', properties: { path: { type: 'string', description: 'Absolute path, e.g. /tmp/x' } }, required: ['path'] },
  },
  recent_files: {
    description: 'Files under a directory created or changed in a time window (recursive, newest first). Use to find dropped files, e.g. in /tmp, /var/tmp, /dev/shm or a home directory.',
    parameters: { type: 'object', properties: {
      directory: { type: 'string', description: 'Absolute directory path' }, start: S_TIME, end: S_TIME,
      pattern: { type: 'string', description: 'File name wildcard, e.g. *.sh' }, limit: S_LIMIT }, required: ['directory'] },
  },
  firewall_log: {
    description: 'Kernel firewall log lines written by ufw ([UFW BLOCK], [UFW ALLOW], [UFW AUDIT]) in a window, filtered by address, port or action. Says when none are logged.',
    parameters: { type: 'object', properties: {
      remote_address: { type: 'string' }, port: { type: 'integer' }, action: { type: 'string', enum: ['any', 'BLOCK', 'ALLOW', 'AUDIT'] },
      start: S_TIME, end: S_TIME, limit: S_LIMIT } },
  },
  local_accounts: {
    description: 'Local accounts that can log in or have UID 0, members of the sudo, admin, wheel and docker groups, and (as root) password age and lock state.',
    parameters: { type: 'object', properties: {} },
  },
  package_changes: {
    description: 'Packages installed, upgraded or removed in a window (dpkg log), to tell software installs and updates apart from intrusions.',
    parameters: { type: 'object', properties: { start: S_TIME, end: S_TIME, name_contains: { type: 'string' }, limit: S_LIMIT } },
  },
};

// ------------------------------------------------------------------ /proc

let CLK = null, BOOT = null;
async function clock() {
  if (CLK === null) {
    try { CLK = Number((await run('getconf', ['CLK_TCK'])).stdout.trim()) || 100; } catch { CLK = 100; }
    const m = /^btime (\d+)/m.exec(readText('/proc/stat') || '');
    BOOT = m ? Number(m[1]) : Math.floor(Date.now() / 1000 - os.uptime());
  }
}

function readProc(pid, U) {
  const stat = readText(`/proc/${pid}/stat`);
  if (!stat) return null;
  const r = stat.lastIndexOf(')');
  const comm = stat.slice(stat.indexOf('(') + 1, r);
  const f = stat.slice(r + 2).split(' ');
  const status = readText(`/proc/${pid}/status`) || '';
  const uid = Number((/^Uid:\s+(\d+)/m.exec(status) || [])[1]);
  let exe = '', deleted = '';
  try { exe = fs.readlinkSync(`/proc/${pid}/exe`); if (exe.endsWith(' (deleted)')) { exe = exe.slice(0, -10); deleted = 'yes'; } } catch { exe = ''; }
  const cmd = (readText(`/proc/${pid}/cmdline`) || '').replace(/\0+$/, '').split('\0').join(' ');
  return { pid: Number(pid), parent_pid: Number(f[1]), user: U.get(uid)?.name ?? String(uid), name: comm,
           started_utc: utc(new Date((BOOT + Number(f[19]) / CLK) * 1000)), exe, exe_deleted: deleted, command_line: cmd };
}

function allPids() { return fs.readdirSync('/proc').filter(d => /^\d+$/.test(d)); }

// socket inode -> pid
function socketOwners() {
  const map = new Map();
  for (const pid of allPids()) {
    let fds; try { fds = fs.readdirSync(`/proc/${pid}/fd`); } catch { continue; }
    for (const fd of fds) {
      try { const l = fs.readlinkSync(`/proc/${pid}/fd/${fd}`); const m = /^socket:\[(\d+)\]$/.exec(l); if (m) map.set(m[1], Number(pid)); } catch { /* gone */ }
    }
  }
  return map;
}

const TCP_STATES = { '01': 'ESTABLISHED', '02': 'SYN_SENT', '03': 'SYN_RECV', '04': 'FIN_WAIT1', '05': 'FIN_WAIT2', '06': 'TIME_WAIT',
                     '07': 'CLOSE', '08': 'CLOSE_WAIT', '09': 'LAST_ACK', '0A': 'LISTEN', '0B': 'CLOSING' };
function hexAddr(h) {
  const [a, p] = h.split(':');
  const port = parseInt(p, 16);
  if (a.length === 8) return [[3, 2, 1, 0].map(i => parseInt(a.substr(i * 2, 2), 16)).join('.'), port];
  const words = [];
  for (let g = 0; g < 4; g++) { const w = a.substr(g * 8, 8); words.push(w.substr(6, 2) + w.substr(4, 2), w.substr(2, 2) + w.substr(0, 2)); }
  let ip = words.map(w => w.replace(/^0+(?=.)/, '').toLowerCase()).join(':');
  const v4 = /^0:0:0:0:0:ffff:([0-9a-f]+):([0-9a-f]+)$/.exec(ip);
  if (v4) { const n = (parseInt(v4[1], 16) << 16) | parseInt(v4[2], 16); ip = [24, 16, 8, 0].map(s => (n >>> s) & 255).join('.'); }
  else ip = ip.replace(/(^|:)0(:0)+(:|$)/, '::');
  return [ip, port];
}
function sockets(includeUdp) {
  const rows = [];
  for (const proto of includeUdp ? ['tcp', 'tcp6', 'udp', 'udp6'] : ['tcp', 'tcp6']) {
    const lines = (readText(`/proc/net/${proto}`) || '').trim().split('\n').slice(1);
    for (const l of lines) {
      const f = l.trim().split(/\s+/);
      if (f.length < 10) continue;
      const [la, lp] = hexAddr(f[1]); const [ra, rp] = hexAddr(f[2]);
      rows.push({ proto: proto.replace('6', ''), local_address: la, local_port: lp, remote_address: ra, remote_port: rp,
                  state: proto.startsWith('tcp') ? (TCP_STATES[f[3]] || f[3]) : '', uid: Number(f[7]), inode: f[9] });
    }
  }
  return rows;
}

// ------------------------------------------------------------------ journal

async function journal(args, scan) {
  const r = await run('journalctl', ['--no-pager', '-r', '-o', 'json', '-n', String(scan), ...args], { timeout: 50000 });
  if (r.code !== 0 && !r.stdout) {
    const msg = r.stderr.trim().split('\n')[0] || `journalctl exited ${r.code}`;
    throw new Error(/permission|not seeing messages/i.test(msg) ? `${msg} (run the node as root or add it to the systemd-journal group)` : msg);
  }
  const out = [];
  for (const line of r.stdout.split('\n')) {
    if (!line.trim()) continue;
    let e; try { e = JSON.parse(line); } catch { continue; }
    let msg = e.MESSAGE;
    if (Array.isArray(msg)) msg = Buffer.from(msg).toString('utf8');
    out.push({ time: new Date(Number(e.__REALTIME_TIMESTAMP) / 1000), unit: e._SYSTEMD_UNIT || '', ident: e.SYSLOG_IDENTIFIER || e._COMM || '',
               pid: e._PID || '', priority: e.PRIORITY ?? '', message: String(msg ?? '') });
  }
  if (!out.length && /not seeing messages|No journal files/i.test(r.stderr)) {
    throw new Error(`${r.stderr.trim().split('\n')[0]} (run the node as root or add it to the systemd-journal group)`);
  }
  return out;
}
const window = (a) => [`--since=@${Math.floor(a.start.getTime() / 1000)}`, `--until=@${Math.ceil(a.end.getTime() / 1000)}`];

// ------------------------------------------------------------------ tools

const IMPL = {
  async host_overview() {
    await clock();
    const osr = Object.fromEntries((readText('/etc/os-release') || '').split('\n').map(l => l.split('=')).filter(x => x.length === 2).map(([k, v]) => [k, v.replace(/^"|"$/g, '')]));
    const addrs = Object.values(os.networkInterfaces()).flat().filter(a => a && !a.internal).map(a => a.address);
    let who = ''; try { who = (await run('who', [])).stdout.trim().split('\n').filter(Boolean).map(l => l.split(/\s+/).slice(0, 2).join('@')).join(' '); } catch { who = 'unavailable'; }
    const active = async (u) => { try { return (await run('systemctl', ['is-active', u])).stdout.trim(); } catch { return 'unknown'; } };
    const agents = [];
    for (const u of ['elastic-agent', 'auditd', 'ufw', 'osqueryd', 'falco', 'clamav-daemon', 'sshd', 'ssh']) agents.push(`${u}=${await active(u)}`);
    const tz = (() => { try { return fs.readlinkSync('/etc/localtime').replace(/^.*zoneinfo\//, ''); } catch { return Intl.DateTimeFormat().resolvedOptions().timeZone; } })();
    const rows = { host: os.hostname(), os: osr.PRETTY_NAME || os.type(), kernel: os.release(), boot_time_utc: utc(new Date(BOOT * 1000)),
                   uptime_hours: (os.uptime() / 3600).toFixed(1), time_zone: tz, addresses: addrs.join(' '), logged_in: who,
                   services: agents.join(' '), running_as: `uid ${process.getuid()}` };
    return Object.entries(rows).map(([field, value]) => ({ field, value: String(value) }));
  },

  async list_processes(a) {
    await clock();
    const U = users();
    const re = a.name ? globRe(a.name) : null;
    const rows = [];
    for (const pid of allPids()) {
      if (a.pid != null && Number(pid) !== a.pid) continue;
      const p = readProc(pid, U);
      if (!p) continue;
      if (a.parent_pid != null && p.parent_pid !== a.parent_pid) continue;
      if (re && !re.test(p.name) && !re.test(p.exe.split('/').pop() || '')) continue;
      if (a.user && p.user !== a.user) continue;
      if (a.command_line_contains && !p.command_line.toLowerCase().includes(a.command_line_contains.toLowerCase())) continue;
      rows.push(p);
    }
    return rows.sort((x, y) => y.started_utc.localeCompare(x.started_utc));
  },

  async process_detail(a) {
    await clock();
    const U = users();
    const p = readProc(a.pid, U);
    if (!p) return [{ field: 'error', value: `no running process with PID ${a.pid}` }];
    const out = { ...p };
    try { out.cwd = fs.readlinkSync(`/proc/${a.pid}/cwd`); } catch { out.cwd = 'unavailable (needs root)'; }
    const chain = []; let cur = p;
    for (let i = 0; i < 10 && cur.parent_pid > 0; i++) {
      const pp = readProc(cur.parent_pid, U);
      if (!pp) { chain.push(`${cur.parent_pid}(exited)`); break; }
      chain.push(`${pp.pid}:${pp.name}`); cur = pp;
    }
    out.parent_chain = chain.join(' <- ');
    out.children = allPids().map(x => readProc(x, U)).filter(c => c && c.parent_pid === p.pid).map(c => `${c.pid}:${c.name}`).join(' ');
    try { out.exe_sha256 = crypto.createHash('sha256').update(fs.readFileSync(`/proc/${a.pid}/exe`)).digest('hex'); } catch (e) { out.exe_sha256 = `unavailable: ${e.code || e.message}`; }
    const inodes = new Set();
    try { for (const fd of fs.readdirSync(`/proc/${a.pid}/fd`)) { try { const m = /^socket:\[(\d+)\]$/.exec(fs.readlinkSync(`/proc/${a.pid}/fd/${fd}`)); if (m) inodes.add(m[1]); } catch { /* */ } } } catch { out.sockets = 'unavailable (needs root)'; }
    if (!out.sockets) out.sockets = sockets(true).filter(s => inodes.has(s.inode)).map(s => `${s.proto} ${s.local_address}:${s.local_port}->${s.remote_address}:${s.remote_port} ${s.state}`).join('; ');
    const maps = readText(`/proc/${a.pid}/maps`);
    out.unusual_mappings = maps === null ? 'unavailable (needs root)'
      : [...new Set(maps.split('\n').map(l => l.split(/\s+/).slice(5).join(' ')).filter(f => /^(\/tmp|\/dev\/shm|\/home|\/var\/tmp|\/run\/user)\//.test(f) || /\(deleted\)$/.test(f)))].slice(0, 30).join('; ');
    return Object.entries(out).map(([field, value]) => ({ field, value: String(value) }));
  },

  async network_connections(a) {
    const U = users();
    const owners = socketOwners();
    const names = new Map();
    const nameOf = (pid) => { if (!names.has(pid)) names.set(pid, (readText(`/proc/${pid}/comm`) || '').trim()); return names.get(pid); };
    let rows = sockets(!!a.include_udp);
    if (a.state && a.state !== 'any') rows = rows.filter(r => r.state === a.state);
    if (a.remote_address) rows = rows.filter(r => r.remote_address === a.remote_address);
    if (a.local_port != null) rows = rows.filter(r => r.local_port === a.local_port);
    if (a.remote_port != null) rows = rows.filter(r => r.remote_port === a.remote_port);
    rows = rows.map(r => { const pid = owners.get(r.inode); return {
      proto: r.proto, local: `${r.local_address}:${r.local_port}`, remote: `${r.remote_address}:${r.remote_port}`, state: r.state,
      pid: pid ?? '', process: pid ? nameOf(pid) : (process.getuid() === 0 ? '' : '(needs root)'), user: U.get(r.uid)?.name ?? r.uid }; });
    if (a.pid != null) rows = rows.filter(r => r.pid === a.pid);
    return rows;
  },

  async dns_cache(a) {
    const r = await run('resolvectl', ['show-cache']);
    if (r.code !== 0) throw new Error((r.stderr.trim().split('\n')[0] || 'resolvectl show-cache failed') + ' (needs root and systemd 254 or later)');
    return r.stdout.split('\n').map(l => l.trim()).filter(l => l && !/^(Scope|Link|Global|-+)/.test(l))
      .filter(l => !a.name_contains || l.toLowerCase().includes(a.name_contains.toLowerCase())).map(entry => ({ entry }));
  },

  async query_journal(a) {
    const args = [...window(a)];
    if (a.unit) args.push('-u', a.unit);
    if (a.identifier) args.push('-t', a.identifier);
    if (a.priority != null) args.push('-p', String(Math.min(7, a.priority)));
    const scan = a.contains ? 20000 : a.limit;
    let rows = await journal(args, scan);
    if (a.contains) rows = rows.filter(e => e.message.toLowerCase().includes(a.contains.toLowerCase()));
    return rows.map(e => ({ time_utc: utc(e.time), unit: e.unit, identifier: e.ident, pid: e.pid, priority: e.priority, message: e.message }));
  },

  async logon_activity(a) {
    const evs = await journal([...window(a), 'SYSLOG_FACILITY=4', 'SYSLOG_FACILITY=10'], 50000);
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
      if ((x = /^Accepted (\S+) for (\S+) from (\S+) port \d+/.exec(m))) add(e.time, 'ssh_accepted', x[2], x[3], x[1], '');
      else if ((x = /^Failed (\S+) for (invalid user )?(\S+) from (\S+) port \d+/.exec(m))) add(e.time, x[2] ? 'ssh_failed_invalid_user' : 'ssh_failed', x[3], x[4], x[1], '');
      else if ((x = /^Invalid user (\S*) from (\S+)/.exec(m))) add(e.time, 'ssh_invalid_user', x[1], x[2], '', '');
      else if (e.ident === 'sudo' && (x = /^\s*(\S+) : (.*?)COMMAND=(.*)$/.exec(m))) add(e.time, /incorrect password|NOT in sudoers|authentication failure/i.test(x[2]) ? 'sudo_denied' : 'sudo', x[1], '', '', x[3].slice(0, 200));
      else if ((x = /session opened for user (\S+?)(\(uid=\d+\))? by (\S*?)(\(uid=\d+\))?$/.exec(m)) && /^su/.test(e.ident)) add(e.time, 'su', `${x[3] || '?'} as ${x[1]}`, '', '', '');
      else if (e.ident === 'systemd-logind' && (x = /^New session \S+ of user (\S+)\.$/.exec(m))) add(e.time, 'session', x[1], '', '', '');
    }
    return [...groups.values()].sort((p, q) => q.count - p.count).map(g => ({ ...g, first_seen: utc(g.first_seen), last_seen: utc(g.last_seen) }));
  },

  async persistence_check(a) {
    const cat = a.category || 'all';
    const want = (c) => cat === 'all' || cat === c;
    const U = users();
    const homes = [...new Set([...U.values()].filter(u => u.uid === 0 || u.uid >= 1000).map(u => u.home).filter(h => h && h !== '/' && h !== '/nonexistent'))];
    const rows = [];
    const row = (category, location, name, detail, file) => {
      let modified = '';
      if (file) { try { modified = utc(fs.lstatSync(file).mtime); } catch { /* */ } }
      rows.push({ category, location, name, detail: String(detail).slice(0, 400), modified_utc: modified });
    };
    const ls = (d) => { try { return fs.readdirSync(d); } catch { return []; } };
    const execLines = (f) => (readText(f, 65536) || '').split('\n').filter(l => /^\s*(ExecStart|ExecStartPre|ExecStartPost|OnCalendar|OnBootSec|OnUnitActiveSec)=/.test(l)).map(l => l.trim()).join(' | ');
    if (want('systemd')) {
      const walk = (d, depth = 0) => {
        for (const n of ls(d)) {
          const p = `${d}/${n}`;
          let st; try { st = fs.lstatSync(p); } catch { continue; }
          if (st.isDirectory()) { if (depth < 2) walk(p, depth + 1); continue; }
          if (!/\.(service|timer|socket|path)$/.test(n)) continue;
          if (st.isSymbolicLink()) {
            let t = ''; try { t = fs.readlinkSync(p); } catch { /* */ }
            if (/\.wants$/.test(d)) row('systemd', d, n, `enabled -> ${t}`, p);
            continue;
          }
          row('systemd', d, n, execLines(p), p);
        }
      };
      walk('/etc/systemd/system');
      for (const h of homes) walk(`${h}/.config/systemd/user`);
    }
    if (want('cron')) {
      const cronFile = (f, loc) => { for (const l of (readText(f, 65536) || '').split('\n')) { if (l.trim() && !l.trim().startsWith('#') && !/^\s*[A-Z_]+=/.test(l)) row('cron', loc, f.split('/').pop(), l.trim(), f); } };
      cronFile('/etc/crontab', '/etc/crontab');
      for (const n of ls('/etc/cron.d')) cronFile(`/etc/cron.d/${n}`, '/etc/cron.d');
      for (const d of ['hourly', 'daily', 'weekly', 'monthly']) for (const n of ls(`/etc/cron.${d}`)) row('cron', `/etc/cron.${d}`, n, 'script', `/etc/cron.${d}/${n}`);
      for (const sp of ['/var/spool/cron/crontabs', '/var/spool/cron']) {
        let names; try { names = fs.readdirSync(sp); } catch (e) { if (e.code === 'EACCES') row('cron', sp, '(unreadable)', 'per-user crontabs need root', ''); continue; }
        for (const n of names) { const f = `${sp}/${n}`; try { if (fs.statSync(f).isFile()) cronFile(f, `${sp} (user ${n})`); } catch { /* */ } }
      }
      for (const n of ls('/var/spool/cron/atjobs')) row('cron', '/var/spool/cron/atjobs', n, 'at job', `/var/spool/cron/atjobs/${n}`);
    }
    if (want('ssh_keys')) {
      for (const h of homes) {
        for (const f of [`${h}/.ssh/authorized_keys`, `${h}/.ssh/authorized_keys2`]) {
          const t = readText(f, 262144);
          if (t === null) continue;
          for (const l of t.split('\n')) {
            const s = l.trim(); if (!s || s.startsWith('#')) continue;
            const m = /^(.*?)\s*((?:ssh|ecdsa|sk)-[\w@.-]+)\s+([A-Za-z0-9+/=]+)\s*(.*)$/.exec(s);
            if (!m) { row('ssh_keys', f, 'unparsed line', s.slice(0, 120), f); continue; }
            const fp = 'SHA256:' + crypto.createHash('sha256').update(Buffer.from(m[3], 'base64')).digest('base64').replace(/=+$/, '');
            row('ssh_keys', f, `${m[2]} ${fp}`, `comment=${m[4] || '-'}${m[1] ? ` options=${m[1]}` : ''}`, f);
          }
        }
      }
    }
    if (want('shell_init')) {
      const sus = /(curl|wget)\s+\S*https?:|\/dev\/tcp\/|\bnc\b.*-e|base64\s+(-d|--decode)|python[0-9.]*\s+-c|bash\s+-i|LD_PRELOAD|alias\s+(sudo|ssh|ls)=/;
      const files = ['/etc/profile', '/etc/bash.bashrc', '/etc/environment', '/etc/zsh/zshrc', ...ls('/etc/profile.d').map(n => `/etc/profile.d/${n}`)];
      for (const h of homes) for (const n of ['.bashrc', '.profile', '.bash_profile', '.bash_login', '.bash_logout', '.zshrc', '.zprofile']) files.push(`${h}/${n}`);
      for (const f of files) {
        const t = readText(f, 262144); if (t === null) continue;
        const hits = t.split('\n').filter(l => sus.test(l)).slice(0, 3).map(l => l.trim());
        row('shell_init', f.replace(/\/[^/]+$/, ''), f.split('/').pop(), hits.length ? `suspicious: ${hits.join(' | ')}` : 'no suspicious lines', f);
      }
    }
    if (want('other')) {
      const pre = readText('/etc/ld.so.preload');
      if (pre !== null) row('other', '/etc/ld.so.preload', 'ld.so.preload', pre.trim() || '(empty)', '/etc/ld.so.preload');
      const rc = readText('/etc/rc.local');
      if (rc !== null) row('other', '/etc/rc.local', 'rc.local', rc.split('\n').filter(l => l.trim() && !l.startsWith('#')).join(' | ').slice(0, 400), '/etc/rc.local');
      for (const n of ls('/etc/udev/rules.d')) { const f = `/etc/udev/rules.d/${n}`; const r = (readText(f, 65536) || '').split('\n').filter(l => /RUN\+?=/.test(l)); if (r.length) row('other', '/etc/udev/rules.d', n, r.join(' | '), f); }
      for (const n of ls('/etc/modules-load.d')) { const f = `/etc/modules-load.d/${n}`; row('other', '/etc/modules-load.d', n, (readText(f, 65536) || '').split('\n').filter(l => l.trim() && !l.startsWith('#')).join(' '), f); }
    }
    return rows;
  },

  async file_info(a) {
    let ls;
    try { ls = fs.lstatSync(a.path); } catch (e) { return [{ field: 'exists', value: e.code === 'EACCES' ? 'unknown (permission denied)' : 'false' }]; }
    const U = users();
    const out = { exists: 'true', path: a.path };
    let st = ls;
    if (ls.isSymbolicLink()) { try { out.symlink_target = fs.readlinkSync(a.path); st = fs.statSync(a.path); } catch { out.symlink_target += ' (broken)'; } }
    out.type = st.isDirectory() ? 'directory' : st.isFile() ? 'file' : 'other';
    out.size = st.size;
    out.mode = (st.mode & 0o7777).toString(8) + ((st.mode & 0o4000) ? ' setuid' : '') + ((st.mode & 0o2000) ? ' setgid' : '') + ((st.mode & 0o002) ? ' world-writable' : '');
    out.owner = `${U.get(st.uid)?.name ?? st.uid}:${st.gid}`;
    out.modified_utc = utc(st.mtime); out.changed_utc = utc(st.ctime); out.accessed_utc = utc(st.atime);
    if (st.birthtimeMs) out.birth_utc = utc(st.birthtime);
    if (st.isFile()) {
      try {
        const fd = fs.openSync(a.path, 'r'); const head = Buffer.alloc(256); const n = fs.readSync(fd, head, 0, 256, 0); fs.closeSync(fd);
        const h = head.subarray(0, n);
        out.content = h.subarray(0, 4).toString('latin1') === '\x7fELF' ? 'ELF executable'
          : h.subarray(0, 2).toString() === '#!' ? `script: ${h.toString('utf8').split('\n')[0].slice(0, 100)}`
          : h.includes(0) ? 'binary data' : 'text';
        out.sha256 = sha256File(a.path);
      } catch (e) { out.sha256 = `unavailable: ${e.code || e.message}`; }
      try { const r = await run('getcap', [a.path]); out.capabilities = r.stdout.trim().replace(a.path, '').trim() || 'none'; } catch { /* getcap not installed */ }
    }
    try {
      const r = await run('dpkg', ['-S', a.path], { timeout: 15000 });
      out.package = r.code === 0 ? r.stdout.trim().split(':')[0] : 'not owned by any package';
    } catch {
      try { const r = await run('rpm', ['-qf', a.path], { timeout: 15000 }); out.package = r.code === 0 ? r.stdout.trim() : 'not owned by any package'; } catch { /* neither */ }
    }
    return Object.entries(out).map(([field, value]) => ({ field, value: String(value) }));
  },

  async recent_files(a) { return recentFiles(a); },

  async firewall_log(a) {
    let evs = [];
    try { evs = await journal([...window(a), '-k'], 50000); }
    catch (e) { evs = []; if (!readText('/var/log/ufw.log')) throw e; }
    const lines = evs.map(e => ({ time: e.time, message: e.message }));
    if (!lines.length) {
      const t = readText('/var/log/ufw.log', 16 * 1024 * 1024) || '';
      for (const l of t.split('\n')) { const m = /^(\S+)\s/.exec(l); const d = m ? new Date(m[1]) : null; if (d && !Number.isNaN(d.getTime()) && d >= a.start && d <= a.end) lines.push({ time: d, message: l }); }
    }
    const act = a.action || 'any';
    const rows = [];
    let any = false;
    for (const { time, message } of lines) {
      const m = /\[UFW (BLOCK|ALLOW|AUDIT)[^\]]*\]/.exec(message); if (!m) continue;
      any = true;
      if (act !== 'any' && m[1] !== act) continue;
      const kv = Object.fromEntries([...message.matchAll(/\b([A-Z]+)=(\S*)/g)].map(x => [x[1], x[2]]));
      if (a.remote_address && kv.SRC !== a.remote_address && kv.DST !== a.remote_address) continue;
      if (a.port != null && kv.SPT !== String(a.port) && kv.DPT !== String(a.port)) continue;
      rows.push({ time_utc: utc(time), action: m[1], protocol: kv.PROTO || '', src: `${kv.SRC || ''}:${kv.SPT || ''}`, dst: `${kv.DST || ''}:${kv.DPT || ''}`, interface: kv.IN || kv.OUT || '' });
    }
    if (!any) return [{ time_utc: '', action: '', protocol: '', src: '', dst: '', interface: 'no ufw log lines in this window (logging off, ufw not used, or nothing matched)' }];
    return rows;
  },

  async local_accounts() {
    const U = users();
    const shadow = new Map();
    for (const l of (readText('/etc/shadow') || '').split('\n')) { const f = l.split(':'); if (f.length > 2) shadow.set(f[0], f); }
    const rows = [];
    for (const u of U.values()) {
      if (u.uid !== 0 && /(nologin|false|sync|halt|shutdown)$/.test(u.shell)) continue;
      const s = shadow.get(u.name);
      rows.push({ kind: u.uid === 0 ? 'user (UID 0)' : 'user', name: u.name, uid: u.uid, shell: u.shell, home: u.home,
                  password: s ? (s[1].startsWith('!') || s[1].startsWith('*') ? 'locked/none' : 'set') : (shadow.size ? 'no entry' : '(needs root)'),
                  password_changed: s && s[2] ? utc(new Date(Number(s[2]) * 86400e3)).slice(0, 10) : '' });
    }
    for (const l of (readText('/etc/group') || '').split('\n')) {
      const f = l.split(':');
      if (f.length >= 4 && ['sudo', 'admin', 'wheel', 'docker', 'lxd', 'adm'].includes(f[0])) {
        rows.push({ kind: `group ${f[0]}`, name: f[3] || '(no members)', uid: '', shell: '', home: '', password: '', password_changed: '' });
      }
    }
    return rows;
  },

  async package_changes(a) {
    const rows = [];
    for (const f of ['/var/log/dpkg.log.1', '/var/log/dpkg.log']) {
      for (const l of (readText(f, 32 * 1024 * 1024) || '').split('\n')) {
        const m = /^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) (install|upgrade|remove|purge) (\S+) (\S+) (\S+)$/.exec(l);
        if (!m) continue;
        const t = new Date(m[1].replace(' ', 'T'));   // dpkg logs host-local time
        if (t < a.start || t > a.end) continue;
        if (a.name_contains && !m[3].toLowerCase().includes(a.name_contains.toLowerCase())) continue;
        rows.push({ time_utc: utc(t), action: m[2], package: m[3], from_version: m[4], to_version: m[5] });
      }
    }
    if (!rows.length && !fs.existsSync('/var/log/dpkg.log')) throw new Error('no dpkg log on this host (not a Debian or Ubuntu system)');
    return rows.reverse();
  },
};

export async function collect(name, args) { return IMPL[name](args); }
export const _test = { hexAddr };   // unit tests only
