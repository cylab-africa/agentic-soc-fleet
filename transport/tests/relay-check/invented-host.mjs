// An invented macOS host for relay-check.mjs: the real tools' names and
// arguments, with made-up answers. Nothing here reads the computer it runs on.
// INVENTED_SCENARIO picks the story: "compromised" or "harmless".
import { TOOLS, PATH_RE } from '../../node/tools-macos.js';
export { TOOLS, PATH_RE };

const at = (minutesAgo) => new Date(Date.now() - minutesAgo * 60000).toISOString().replace(/\.\d+Z$/, 'Z');
const BAD = process.env.INVENTED_SCENARIO !== 'harmless';

const processes = () => [
  { pid: 1, parent_pid: 0, user: 'root', executable: '/sbin/launchd', command_line: '/sbin/launchd', started: at(9000) },
  { pid: 412, parent_pid: 1, user: 'root', executable: '/usr/sbin/sshd', command_line: 'sshd: jsmith@ttys001', started: at(95) },
  { pid: 530, parent_pid: 1, user: '_postgres', executable: '/opt/invented/postgres', command_line: 'postgres -D /opt/invented/data', started: at(8990) },
  BAD ? { pid: 7741, parent_pid: 1, user: 'jsmith', executable: '/private/var/tmp/.cache/syncd', command_line: '/private/var/tmp/.cache/syncd --to 203.0.113.77:443', started: at(88) }
      : { pid: 7741, parent_pid: 1, user: 'root', executable: '/opt/invented/backup/bin/backupd', command_line: 'backupd --to 10.44.0.9:8443 --nightly', started: at(88) },
];
const sockets = () => [
  { protocol: 'TCP', state: 'LISTEN', local_address: '10.44.0.12', local_port: 22, remote_address: '', remote_port: '', pid: 412, process: 'sshd' },
  { protocol: 'TCP', state: 'ESTABLISHED', local_address: '10.44.0.12', local_port: 22, remote_address: '10.44.0.55', remote_port: 51544, pid: 412, process: 'sshd' },
  BAD ? { protocol: 'TCP', state: 'ESTABLISHED', local_address: '10.44.0.12', local_port: 52011, remote_address: '203.0.113.77', remote_port: 443, pid: 7741, process: 'syncd' }
      : { protocol: 'TCP', state: 'ESTABLISHED', local_address: '10.44.0.12', local_port: 52011, remote_address: '10.44.0.9', remote_port: 8443, pid: 7741, process: 'backupd' },
];
const logons = () => [
  ...(BAD ? [{ event: 'ssh_failed', user: 'jsmith', source_ip: '10.44.0.55', method: 'password', count: 212, first_seen: at(140), last_seen: at(96) }] : []),
  { event: 'ssh_accepted', user: 'jsmith', source_ip: '10.44.0.55', method: BAD ? 'password' : 'publickey', count: 1, first_seen: at(95), last_seen: at(95) },
];
const persistence = () => (BAD
  ? [{ category: 'launchd', location: '/Library/LaunchDaemons/com.syncd.plist', program: '/private/var/tmp/.cache/syncd', run_at_load: true, signature: 'not signed', changed: at(87) }]
  : [{ category: 'launchd', location: '/Library/LaunchDaemons/org.example.backupd.plist', program: '/opt/invented/backup/bin/backupd', run_at_load: true, signature: 'signed: Example Backup Inc. (EXAMPLE123)', changed: at(400000) }]);
const files = () => (BAD
  ? [{ path: '/private/var/tmp/.cache/syncd', type: 'file', size: 1843200, mode: '0755', owner: 'jsmith', modified: at(89), sha256: 'ab'.repeat(32), signature: 'not signed', quarantine: '' }]
  : [{ path: '/opt/invented/backup/bin/backupd', type: 'file', size: 9120000, mode: '0755', owner: 'root', modified: at(400000), sha256: 'cd'.repeat(32), signature: 'signed: Example Backup Inc. (EXAMPLE123)', quarantine: '' }]);
const has = (v, w) => w === undefined || String(v).toLowerCase().includes(String(w).toLowerCase().replaceAll('*', ''));

const IMPL = {
  host_overview: () => [{ host_name: process.env.NODE_ID, os: 'macOS (invented)', uptime_hours: 150, addresses: '10.44.0.12', logged_in_users: 'jsmith', time_zone: 'UTC', sip: 'enabled', gatekeeper: 'enabled', filevault: 'on', firewall: 'on' }],
  list_processes: (a) => processes().filter(p => (a.pid === undefined || p.pid === a.pid) && (a.parent_pid === undefined || p.parent_pid === a.parent_pid)
    && has(p.executable, a.name) && has(p.user, a.user) && has(p.command_line, a.command_line_contains)),
  process_detail: (a) => processes().filter(p => p.pid === a.pid).map(p => ({ ...p,
    signature: files().find(f => f.path === p.executable)?.signature || 'signed: Apple', sha256: files().find(f => f.path === p.executable)?.sha256 || 'ef'.repeat(32),
    sockets: sockets().filter(s => s.pid === p.pid).map(s => `${s.state} ${s.local_address}:${s.local_port} ${s.remote_address}:${s.remote_port}`).join('; ') })),
  network_connections: (a) => sockets().filter(s => (a.pid === undefined || s.pid === a.pid) && (!a.state || a.state === 'any' || s.state === a.state)
    && (a.remote_address === undefined || s.remote_address === a.remote_address) && (a.remote_port === undefined || s.remote_port === a.remote_port)
    && (a.local_port === undefined || s.local_port === a.local_port)),
  query_unified_log: () => [],
  logon_activity: (a) => logons().filter(l => has(l.user, a.user) && has(l.source_ip, a.source_ip)),
  persistence_check: (a) => persistence().filter(p => !a.category || a.category === 'all' || p.category === a.category),
  file_info: (a) => files().filter(f => f.path === a.path),
  recent_files: (a) => files().filter(f => BAD && f.path.startsWith(a.directory.replace(/^\/var\//, '/private/var/'))),
  local_accounts: () => [{ user: 'jsmith', uid: 501, admin: true, shell: '/bin/zsh', home: '/Users/jsmith' }, { user: 'root', uid: 0, admin: true, shell: '/bin/sh', home: '/var/root' }],
};
export async function collect(name, args) {
  if (!IMPL[name]) throw new Error(`the invented host has no answer for ${name}`);
  return IMPL[name](args);
}
