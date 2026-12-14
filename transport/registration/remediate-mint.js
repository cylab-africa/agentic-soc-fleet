// Mint remediation approvals for requests from the SIEM AI Assistant
// (orchestrator, root). Started by agentic-fleet-remediate-mint.path when a
// request file appears; handles every request, then exits.
//
//   REMEDIATION_DIR/requests/<id>.json   written by the assistant (service
//                                        account) after it checked the analyst
//                                        holds agentic-fleet:remediate
//   REMEDIATION_DIR/outbox/<id>.json     {intent, approval} and the request,
//                                        for the enqueue step (service account)
//   REMEDIATION_DIR/results/<id>.json    a refusal, with the reason
//
// Only this root service reads the node remediation keys
// (/etc/agentic-fleet/exec-keys, root only). It never opens the fleet
// database and never uses a path from a request: the node's key file is named
// from the request's host name only after it passes the same check the key
// importer applies. Each request is checked against the policy (only "allow"
// actions are minted) and its arguments against the policy's types; the
// containment allowlist comes from CONTAIN_ALLOW in remediation.env, never
// from the request. The node's executor checks the policy and the approval
// again, uses the approval once, and runs nothing unless it is live.

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { mintApproval, readKey } from '../node/approvals.js';
import { validateIntent } from '../node/intent.js';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const DIR = process.env.REMEDIATION_DIR || '/var/lib/agentic-fleet/remediation';
const KEYS = process.env.EXEC_KEY_DIR || '/etc/agentic-fleet/exec-keys';
const POLICY = process.env.REMEDIATION_POLICY || path.join(HERE, '..', 'node', 'policy.json');
const REM_ENV = process.env.REMEDIATION_ENV_FILE || '/etc/agentic-fleet/remediation.env';
// The fleet's remediation settings, set by administrators in the SIEM AI
// Assistant's Settings tab: {"enabled", "live", "changed_by", "changed_at"}
// (as transport/common/remediation-settings.js; read here directly so the
// root-owned minting tool stays self-contained). Missing or unreadable means
// enabled and dry-run.
const SETTINGS = process.env.REMEDIATION_SETTINGS || path.join(DIR, 'settings.json');
const MAX_PER_RUN = Number(process.env.REMEDIATION_MAX_PER_RUN || 50);

const ID_RE = /^rem-[A-Za-z0-9-]{8,64}$/;
const HOST_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$/;      // as import-exec-keys.sh
const NODE_UID_RE = /^[A-Za-z0-9._:-]{1,128}$/;

function envValue(file, key) {
  try {
    for (const line of fs.readFileSync(file, 'utf8').split('\n')) {
      const m = /^\s*([A-Z][A-Z0-9_]*)\s*=\s*(.*?)\s*$/.exec(line);
      if (m && m[1] === key) return m[2].replace(/^(['"])(.*)\1$/, '$2');
    }
  } catch { /* missing */ }
  return '';
}

function writeJson(dir, name, obj, mode = 0o640) {
  const tmp = path.join(dir, `.${name}.tmp`);
  fs.writeFileSync(tmp, JSON.stringify(obj) + '\n', { mode });
  fs.renameSync(tmp, path.join(dir, name));
}

const refuse = (id, error) => {
  if (ID_RE.test(String(id || ''))) writeJson(path.join(DIR, 'results'), `${id}.json`,
    { id, ok: false, stage: 'mint', error, at: new Date().toISOString() });
  console.error(`refused ${id || '(no id)'}: ${error}`);
};

// One request -> an outbox entry, or a refusal. Throws only on a bug.
function fleetSettings(file) {
  try { return JSON.parse(fs.readFileSync(file, 'utf8')) || {}; } catch { return {}; }
}
export function fleetLive(file = SETTINGS) { return fleetSettings(file).live === true; }
export function fleetEnabled(file = SETTINGS) { return fleetSettings(file).enabled !== false; }

export function mint(req, { policy, keyDir = KEYS, containAllow = '', live = false }) {
  const id = String(req?.id || '');
  if (!ID_RE.test(id)) return { error: 'bad request id' };
  if (!NODE_UID_RE.test(String(req.node_uid || ''))) return { error: 'bad node id' };
  if (!HOST_RE.test(String(req.hostname || ''))) return { error: 'bad host name' };
  const reason = String(req.reason || '').trim();
  if (!reason || reason.length > 2000) return { error: 'a reason of up to 2000 characters is required' };
  const by = String(req.requested_by || '').trim();
  if (!by || by.length > 256) return { error: 'the requesting analyst is missing' };
  const op = String(req.op || '');
  const spec = policy.ops?.[op];
  if (!spec) return { error: `unknown action ${op}` };
  if (String(spec.verdict).toLowerCase() !== 'allow') return { error: `${op} is not allowed from the SIEM AI Assistant (policy: ${spec.verdict})` };
  const args = op === 'contain_host' ? { allow: containAllow } : (req.args && typeof req.args === 'object' ? { ...req.args } : {});
  // The containment allowlist protects these addresses and names from block_ip
  // and block_domain. It comes from this orchestrator's settings, never from
  // the request, and the approval binds it like every other argument.
  // (A protect argument on any other op is left in place, so validation refuses it.)
  if (spec.args && Object.hasOwn(spec.args, 'protect')) args.protect = containAllow || '';
  // Live only when the fleet is live and the analyst did not ask for a dry run.
  // Signed with the rest of the intent, so nothing in transit can change it.
  const mode = live && req.dry_run !== true ? 'live' : 'dry-run';
  const intent = { op, args, task_id: id, nonce: crypto.randomBytes(8).toString('hex'), mode };
  const v = validateIntent(intent, policy);
  if (!v.ok) return { error: v.error };
  const keyFile = path.join(keyDir, `${req.hostname}.key`);
  if (!fs.existsSync(keyFile)) return { error: `no remediation key for ${req.hostname} (it is received at enrollment; re-enroll the node)` };
  const approval = mintApproval(readKey(keyFile), intent);
  return { entry: { id, node_uid: req.node_uid, hostname: req.hostname, op, args, mode, request: { intent, approval },
                    requested_by: by, reason, case_id: req.case_id ? String(req.case_id).slice(0, 128) : null,
                    minted_at: new Date().toISOString() } };
}

// REMEDIATION_ENABLED=false (the orchestrator installer's --no-remediation):
// read-only mode. Nothing is minted; every request is refused.
export function remediationOn(env = process.env, file = REM_ENV) {
  const v = env.REMEDIATION_ENABLED ?? (envValue(file, 'REMEDIATION_ENABLED') || 'true');
  return !/^(false|0|no|off)$/i.test(String(v).trim());
}

function main() {
  const policy = JSON.parse(fs.readFileSync(POLICY, 'utf8'));
  const containAllow = process.env.CONTAIN_ALLOW ?? envValue(REM_ENV, 'CONTAIN_ALLOW');
  const on = remediationOn() && fleetEnabled();
  const reqDir = path.join(DIR, 'requests');
  let names = [];
  try { names = fs.readdirSync(reqDir).filter(n => n.endsWith('.json') && !n.startsWith('.')).sort(); }
  catch (e) { console.error(`cannot read ${reqDir}: ${e.message}`); process.exit(1); }
  for (const name of names.slice(0, MAX_PER_RUN)) {
    const file = path.join(reqDir, name);
    let req = null;
    try {
      const st = fs.lstatSync(file);
      if (!st.isFile() || st.size > 64 * 1024) throw new Error('not a plain file under 64 KiB');
      req = JSON.parse(fs.readFileSync(file, 'utf8'));
      if (`${req.id}.json` !== name) throw new Error('the file name does not match the request id');
      const r = on ? mint(req, { policy, containAllow, live: fleetLive() })
        : { error: remediationOn() ? 'remediation is turned off in the SIEM AI Assistant\'s Settings tab'
                                   : 'remediation is turned off on this orchestrator (REMEDIATION_ENABLED=false, read-only mode)' };
      if (r.error) refuse(req.id, r.error);
      else {
        writeJson(path.join(DIR, 'outbox'), `${r.entry.id}.json`, r.entry);
        console.log(`minted ${r.entry.id}: ${r.entry.op} (${r.entry.mode}) for ${r.entry.hostname}, requested by ${r.entry.requested_by}`);
      }
    } catch (e) {
      refuse(req?.id || name.replace(/\.json$/, ''), `unreadable request: ${e.message}`);
    } finally {
      try { fs.unlinkSync(file); } catch { /* already gone */ }
    }
  }
  // Partial writes the assistant never renamed
  for (const n of fs.readdirSync(reqDir)) {
    if (n.startsWith('.') && n.endsWith('.tmp')) {
      try { if (Date.now() - fs.statSync(path.join(reqDir, n)).mtimeMs > 600000) fs.unlinkSync(path.join(reqDir, n)); } catch { /* */ }
    }
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main();
