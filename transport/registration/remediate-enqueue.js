// Queue minted remediation requests for their nodes (orchestrator, service
// account). Started by agentic-fleet-remediate-enqueue.path when the root
// minting service (remediate-mint.js) writes to the outbox.
//
// Each outbox entry must be a plain file owned by root (the minting service),
// for a node that is enrolled under the host name the approval was minted
// for. It is queued in the fleet state (table remediation), recorded in the
// hash-chained ledger with the requesting analyst, and acknowledged in
// results/<id>.json, which the SIEM AI Assistant shows. The poll server hands
// it to the node on its next poll.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { openState, getBindings, enqueueRemediation } from '../common/state.js';
import { readSettings, settingsFile } from '../common/remediation-settings.js';

const DIR = process.env.REMEDIATION_DIR || '/var/lib/agentic-fleet/remediation';
const REQUIRE_ROOT_OWNER = process.env.REMEDIATION_SKIP_OWNER_CHECK !== '1';
const REM_ENV = process.env.REMEDIATION_ENV_FILE || '/etc/agentic-fleet/remediation.env';

// REMEDIATION_ENABLED=false in remediation.env: read-only mode, nothing is queued.
export function remediationOn(env = process.env, file = REM_ENV) {
  let v = env.REMEDIATION_ENABLED;
  if (v === undefined) {
    try { v = (/^\s*REMEDIATION_ENABLED\s*=\s*(.*?)\s*$/m.exec(fs.readFileSync(file, 'utf8')) || [])[1]; }
    catch { /* no file: the default */ }
  }
  return !/^(false|0|no|off)$/i.test(String(v ?? 'true').replace(/^['"]|['"]$/g, '').trim());
}

function writeJson(dir, name, obj) {
  const tmp = path.join(dir, `.${name}.tmp`);
  fs.writeFileSync(tmp, JSON.stringify(obj) + '\n', { mode: 0o640 });
  fs.renameSync(tmp, path.join(dir, name));
}

export function enqueue(db, e) {
  const b = getBindings(db)[e.node_uid];
  if (!b) return { error: `node ${e.node_uid} is not enrolled` };
  if (String(b.hostname || '').toLowerCase() !== String(e.hostname || '').toLowerCase())
    return { error: `the approval was minted for ${e.hostname}, but node ${e.node_uid} is enrolled as ${b.hostname}` };
  if (!e.request?.intent || typeof e.request.approval !== 'string') return { error: 'the outbox entry has no approval' };
  if (db.prepare('SELECT 1 FROM remediation WHERE id=?').get(e.id)) return { duplicate: true };
  const r = enqueueRemediation(db, { id: e.id, node_uid: e.node_uid, op: e.op, args: e.args, request: e.request,
                                     requested_by: e.requested_by, reason: e.reason, case_id: e.case_id });
  return { queued: r };
}

function main() {
  const out = path.join(DIR, 'outbox'), results = path.join(DIR, 'results');
  const names = fs.readdirSync(out).filter(n => n.endsWith('.json') && !n.startsWith('.')).sort();
  if (!names.length) return;
  const db = openState();
  for (const name of names) {
    const file = path.join(out, name);
    const id = name.replace(/\.json$/, '');
    let res;
    try {
      const st = fs.lstatSync(file);
      if (!st.isFile()) throw new Error('not a plain file');
      if (REQUIRE_ROOT_OWNER && st.uid !== 0) throw new Error('not written by the minting service (owner is not root)');
      const e = JSON.parse(fs.readFileSync(file, 'utf8'));
      if (e.id !== id) throw new Error('the file name does not match the request id');
      // Off in the Settings tab: nothing minted before that is queued
      const r = !remediationOn() ? { error: 'remediation is turned off on this orchestrator (REMEDIATION_ENABLED=false, read-only mode)' }
        : !readSettings(settingsFile(DIR)).enabled ? { error: 'remediation is turned off in the SIEM AI Assistant\'s Settings tab' }
        : enqueue(db, e);
      res = r.error ? { id, ok: false, stage: 'enqueue', error: r.error }
          : { id, ok: true, queued_at: new Date().toISOString(), expires_at: r.queued?.expires_at || null };
      console.log(r.error ? `refused ${id}: ${r.error}` : `queued ${id}: ${e.op} for ${e.hostname} (${e.requested_by})`);
    } catch (err) {
      res = { id, ok: false, stage: 'enqueue', error: err.message };
      console.error(`refused ${id}: ${err.message}`);
    }
    if (/^rem-[A-Za-z0-9-]{8,64}$/.test(id)) writeJson(results, `${id}.json`, { ...res, at: new Date().toISOString() });
    try { fs.unlinkSync(file); } catch { /* already gone */ }
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main();
