// Privileged remediation executor service (design rec #2: privilege split).
//
// The node account (<NODE_USER>) is shared by the operator and the agent: the
// operator elevates by typing the sudo / Administrator password; the agent
// cannot, and the password is never stored. This service is how a governed
// action reaches root/SYSTEM without either a stored password or a second
// account: the OS service manager starts it privileged (systemd as root on
// Linux, Task Scheduler as SYSTEM on Windows), and the agent can only hand it a
// request through a local endpoint. Every request goes through exec-core:
// policy gate, digest-bound HMAC approval, single-use consumption, then argv.
//
// Endpoint:
//   Linux    systemd socket activation (fd 3; /run/agentic-fleet-exec.sock, mode
//            0660, group = <NODE_USER>'s group), or --listen <path>.
//   macOS    Unix socket (default /var/run/agentic-fleet/exec.sock, in a root-owned
//            0755 directory the service creates), started by
//            the LaunchDaemon agentic-fleet.exec; EXEC_SOCKET_GID and
//            EXEC_SOCKET_MODE set its group and mode (the installer uses the
//            admin group, 0660).
//   Windows  TCP on 127.0.0.1 (--listen <port>, default 8774). Loopback only.
// The endpoint is not the security boundary: any request needs an approval
// minted with the remediation key, which only this service and the
// orchestrator hold.
//
// Protocol: one JSON line {intent, approval} per connection; one JSON line
// {code, verdict, outcome, message} back. Requests over 64 KiB or slower than
// 10 s are dropped.
//
// Config (flags override env):
//   --policy   EXEC_POLICY    default <this dir>/policy.json
//   --key-file EXEC_KEY_FILE  default $CREDENTIALS_DIRECTORY/approval-key
//   --db       EXEC_DB        default /var/lib/agentic-fleet-exec/remediation.db
//                             (Windows: %ProgramData%\agentic-fleet\exec\remediation.db;
//                             macOS: /var/db/agentic-fleet-exec/remediation.db)
//   --listen   EXEC_LISTEN    socket path or loopback port
//   --live     EXEC_MODE=orchestrator  run each request live or dry-run as the
//                             orchestrator signed it (EXEC_MODE=dry-run pins this host)
//   EXEC_STATUS_FILE          a world-readable status the poll client reports
//                             (live or dry-run, contained or not); default
//                             /run/agentic-fleet-exec/status.json (macOS:
//                             /var/run/agentic-fleet/exec-status.json)
//
// Containment (contain_host) is kept in the state directory beside the
// database, re-applied at start-up so it survives a reboot, and checked every
// minute: the node releases itself if the orchestrator is never reachable
// within 10 minutes of containment starting (see contain.js).
//
// At start-up on Linux and macOS the service refuses to run if its code, policy, key, or
// the Node binary can be modified by a non-root user — otherwise the agent
// could rewrite what root executes. EXEC_SKIP_OWNERSHIP_CHECK=1 disables this
// for tests only.

import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadPolicy } from './gate.js';
import { openApprovals, readKey } from './approvals.js';
import { handle, CODES, PF_RULES } from './exec-core.js';
import { applyContainment, checkContainment, readState, setStatusExtra, writeStatus } from './contain.js';
import { realSys, reapplyBlocks, supportedActions } from './actions.js';

const MAX_BYTES = 64 * 1024;
const TIMEOUT_MS = 10000;
const WIN = process.platform === 'win32';
const MAC = process.platform === 'darwin';
const __dirname = path.dirname(fileURLToPath(import.meta.url));

function arg(name, env, def) {
  const i = process.argv.indexOf(`--${name}`);
  if (i !== -1 && process.argv[i + 1]) return process.argv[i + 1];
  return process.env[env] || def;
}
const POLICY = arg('policy', 'EXEC_POLICY', path.join(__dirname, 'policy.json'));
const KEY_FILE = arg('key-file', 'EXEC_KEY_FILE',
  process.env.CREDENTIALS_DIRECTORY ? path.join(process.env.CREDENTIALS_DIRECTORY, 'approval-key') : null);
const DB = arg('db', 'EXEC_DB', WIN ? path.join(process.env.ProgramData || 'C:\\ProgramData', 'agentic-fleet', 'exec', 'remediation.db')
                                    : MAC ? '/var/db/agentic-fleet-exec/remediation.db'
                                    : '/var/lib/agentic-fleet-exec/remediation.db');
const LISTEN = arg('listen', 'EXEC_LISTEN', WIN ? '8774' : MAC ? '/var/run/agentic-fleet/exec.sock' : null);
// EXEC_MODE=orchestrator (the installer's default): each request runs live or
// dry-run as the orchestrator signed it. EXEC_MODE=dry-run pins this host to
// dry-run (the node installer's --exec-dry-run). Without EXEC_MODE (a unit
// written by an older installer) EXEC_LIVE=1 means orchestrator, else dry-run.
export const EXEC_MODE = process.argv.includes('--live') ? 'orchestrator'
  : ['orchestrator', 'dry-run'].includes(process.env.EXEC_MODE) ? process.env.EXEC_MODE
  : process.env.EXEC_LIVE === '1' ? 'orchestrator' : 'dry-run';
const LIVE = EXEC_MODE === 'orchestrator';
const STATE_DIR = path.dirname(DB);
const STATUS_FILE = process.env.EXEC_STATUS_FILE ||
  (WIN ? null : MAC ? '/var/run/agentic-fleet/exec-status.json' : '/run/agentic-fleet-exec/status.json');

function fatal(msg) { console.error(`agentic-fleet-exec: ${msg}`); process.exit(1); }

// Linux: every path root executes or trusts must be root-owned and not writable
// by group/other, all the way up to /.
function assertRootOnly(p) {
  let cur = fs.realpathSync(p);
  for (;;) {
    const st = fs.statSync(cur);
    if (st.uid !== 0) fatal(`${cur} is not owned by root; refusing to run privileged code an unprivileged user can change`);
    // Group-writable is fine when the group holds only root and system accounts:
    // wheel (gid 0), and on macOS daemon (gid 1), which owns /private/var/run.
    const groupOk = st.gid === 0 || (MAC && st.gid === 1);
    const unsafe = (st.mode & 0o002) || ((st.mode & 0o020) && !groupOk);
    if (unsafe && !(st.isDirectory() && (st.mode & 0o1000)))
      fatal(`${cur} is group/other-writable; refusing to start`);
    const up = path.dirname(cur);
    if (up === cur) break;
    cur = up;
  }
}

if (!KEY_FILE) fatal('no key: set --key-file / EXEC_KEY_FILE or LoadCredential=approval-key');
if (!WIN && process.env.EXEC_SKIP_OWNERSHIP_CHECK !== '1') {
  if (process.getuid() !== 0) fatal(`must run as root (${MAC ? 'LaunchDaemon agentic-fleet.exec' : 'systemd unit agentic-fleet-exec.service'})`);
  const trusted = [process.execPath, __dirname, POLICY, KEY_FILE];
  if (MAC) trusted.push(PF_RULES);
  for (const p of trusted) assertRootOnly(p);
}

const policy = loadPolicy(POLICY);
const key = readKey(KEY_FILE);
const db = openApprovals(DB);

// The status the poll client reports tells the orchestrator what this node runs
setStatusExtra({ policy_version: policy.version || 1, platform: process.platform, exec_mode: EXEC_MODE,
                 actions: supportedActions(policy, process.platform) });

// Containment survives a restart or reboot: re-apply what was contained, then
// keep checking until the orchestrator is confirmed reachable. Blocked
// addresses (block_ip) are put back too: iptables rules and pf tables do not
// survive a reboot.
if (!WIN && LIVE) {
  try {
    const n = reapplyBlocks(realSys({ stateDir: STATE_DIR }), { pfRules: PF_RULES });
    if (n) console.log(`block_ip: ${n} rules re-applied`);
  } catch (e) { console.error(`could not re-apply blocked addresses: ${e.message}`); }
}
if (!WIN) {
  const st = readState(STATE_DIR);
  if (st.contained && st.plan) {
    try { applyContainment(st.plan, { stateDir: STATE_DIR }); console.log(`containment re-applied (contained since ${st.since})`); }
    catch (e) { console.error(`could not re-apply containment: ${e.message}`); }
  }
  writeStatus(STATUS_FILE, { live: LIVE, st });
  const tick = () => checkContainment({ stateDir: STATE_DIR, statusFile: STATUS_FILE, live: LIVE })
    .catch((e) => console.error(`containment check failed: ${e.message}`));
  setInterval(tick, 60000).unref();
  tick();
}

const server = net.createServer((sock) => {
  let buf = '';
  let done = false;
  const reply = (r) => {
    if (done) return;
    done = true;
    sock.end(JSON.stringify(r) + '\n');
  };
  sock.setTimeout(TIMEOUT_MS, () => { reply({ code: CODES.USAGE, outcome: 'refused', message: 'timeout' }); sock.destroy(); });
  sock.on('error', () => {});
  sock.on('data', (chunk) => {
    if (done) return;
    buf += chunk.toString('utf8');
    if (buf.length > MAX_BYTES) { reply({ code: CODES.USAGE, outcome: 'refused', message: 'request too large' }); return; }
    const nl = buf.indexOf('\n');
    if (nl === -1) return;
    let req;
    try { req = JSON.parse(buf.slice(0, nl)); }
    catch { reply({ code: CODES.USAGE, outcome: 'refused', message: 'request is not JSON' }); return; }
    done = true;            // one request per connection; the reply comes when handle() settles
    sock.setTimeout(90000, () => sock.destroy());   // containment can take longer than reading a request
    handle(req, { policy, key, db, live: LIVE, caller: 'service', stateDir: STATE_DIR, statusFile: STATUS_FILE })
      .catch((e) => ({ code: CODES.EXEC_ERROR, outcome: 'error', message: e.message }))
      .then((r) => {
        console.log(`${new Date().toISOString()} ${req?.intent?.task_id || '-'} ${req?.intent?.op || '-'} -> ${r.outcome} (${r.code})`);
        sock.end(JSON.stringify(r) + '\n');
      });
  });
});

server.on('error', (e) => fatal(`listen failed: ${e.message}`));

const activated = !WIN && process.env.LISTEN_FDS && Number(process.env.LISTEN_PID) === process.pid;
const mode = LIVE ? 'follows the orchestrator (live or dry-run per request)' : 'dry-run (pinned on this host)';
if (activated) {
  server.listen({ fd: 3 }, () => console.log(`agentic-fleet-exec listening on systemd socket (${mode})`));
} else if (LISTEN && /^\d+$/.test(LISTEN)) {
  server.listen({ host: '127.0.0.1', port: Number(LISTEN) }, () => console.log(`agentic-fleet-exec listening on 127.0.0.1:${LISTEN} (${mode})`));
} else if (LISTEN) {
  // The socket's directory must be root-only to write, so nobody can replace
  // the socket (macOS clears /var/run at boot, so it is created here).
  if (!WIN && process.env.EXEC_SKIP_OWNERSHIP_CHECK !== '1') {
    fs.mkdirSync(path.dirname(LISTEN), { recursive: true, mode: 0o755 });
    assertRootOnly(path.dirname(LISTEN));
  }
  try { fs.unlinkSync(LISTEN); } catch {}
  // Create the socket with no access, then open it to the configured group.
  const oldMask = process.umask(0o177);
  server.listen(LISTEN, () => {
    process.umask(oldMask);
    try {
      if (process.env.EXEC_SOCKET_GID) fs.chownSync(LISTEN, process.getuid(), Number(process.env.EXEC_SOCKET_GID));
      if (process.env.EXEC_SOCKET_MODE) fs.chmodSync(LISTEN, parseInt(process.env.EXEC_SOCKET_MODE, 8));
    } catch (e) { fatal(`cannot set the socket's group or mode: ${e.message}`); }
    console.log(`agentic-fleet-exec listening on ${LISTEN} (${mode})`);
  });
} else {
  fatal('no endpoint: expected systemd socket activation or --listen');
}
