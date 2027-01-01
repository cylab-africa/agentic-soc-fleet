// Polling server — orchestrator side (mutual TLS).
//
// Steady-state channel: a registered node connects with its issued client
// certificate, reports its current adapter IP(s)/MAC(s), acknowledges
// directives it has taken, and receives any still-queued directives for its
// node_uid. Identity comes from the client certificate (mapped to node_uid via
// the binding table's cert fingerprint), and routing IPs come from what the
// node reports, not the TCP source address, so NAT does not confuse routing.
// See docs/design/v0.2-node-fetch.md.
//
// Remediation rides the same channel, separately from investigation
// directives: approved requests (each with a single-use approval the root
// minting service made for an authorized analyst) are returned on every poll
// until the node reports their result, regardless of investigation slots, and
// the node's report of its executor (live or dry-run, contained or not) is
// kept on its binding.
//
// Model relay (/model, v0.4): nodes whose LLM_BACKEND is "fleet" make their
// model calls here, identified by the same client certificate, and the
// orchestrator calls the provider with a key no node holds. See model-relay.js.

import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
import https from 'node:https';
import { cachedSettings } from '../common/remediation-settings.js';
import { makeRelay } from './model-relay.js';
import { openState, findBindingByFingerprint, getBindings, touchBinding,
         pendingForNode, ackDirectives, expireStale, ledgerAppend,
         pendingRemediations, recordRemediationResults, setExecStatus,
         reserveRelayUsage, adjustRelayUsage }
  from '../common/state.js';

const PORT      = Number(process.env.POLL_PORT || 8773);
const TLS_DIR   = process.env.POLL_TLS_DIR || '/etc/agentic-fleet/mcp-tls';
const INTERVAL  = Number(process.env.POLL_INTERVAL_HINT || 300);   // advisory, seconds
const EXPIRE_EVERY_MS = Number(process.env.QUEUE_EXPIRE_CHECK_MS || 60000);
const REMEDIATION_ON = !/^(false|0|no|off)$/i.test(String(process.env.REMEDIATION_ENABLED ?? 'true').trim());
// Administrators can also turn remediation off in the SIEM AI Assistant's
// Settings tab (settings.json, re-read every few seconds)
const remediationSettings = cachedSettings();
const db = openState();   // STATE_DB or /var/lib/agentic-fleet/state/fleet.db

// Expire undelivered directives past their TTL on a timer, not only on poll:
// the node whose directives are expiring is, by definition, not polling.
function runExpiry() {
  try {
    for (const r of expireStale(db))
      console.log(`expired ${r.id} for ${r.node_uid} (queued ${r.enqueued_at}, expired ${r.expires_at})`);
  } catch (e) { console.error('expiry check failed:', e.message); }
}
runExpiry();
setInterval(runExpiry, EXPIRE_EVERY_MS).unref();

const norm = (fp) => String(fp || '').replace(/:/g, '').toLowerCase();

const app = express();

// The node a request comes from, by its client certificate, or null after
// answering 401 or 403.
function nodeOf(req, res) {
  const peer = req.socket.getPeerCertificate();
  if (!peer || !peer.fingerprint256) { res.status(401).json({ error: 'client certificate required' }); return null; }
  const uid = findBindingByFingerprint(db, norm(peer.fingerprint256));
  if (!uid) { res.status(403).json({ error: 'certificate not bound to a known node (re-enroll)' }); return null; }
  return uid;
}

const relay = makeRelay({ fleetNames: () => Object.values(getBindings(db)).map(b => b.hostname).filter(Boolean),
                          activeUids: () => Object.keys(getBindings(db)),
                          usageStore: { reserve: (uid, day, n, limit) => reserveRelayUsage(db, uid, day, n, limit),
                                        adjust: (uid, day, delta) => adjustRelayUsage(db, uid, day, delta) } });
app.post('/model', express.json({ limit: '4mb' }), async (req, res) => {
  const uid = nodeOf(req, res);
  if (!uid) return;
  const hostname = (getBindings(db)[uid] || {}).hostname;
  const r = await relay(uid, hostname, req.body);
  if (r.headers) for (const [k, v] of Object.entries(r.headers)) res.set(k, v);
  res.status(r.status).json(r.json);
});

app.post('/poll', express.json({ limit: '64kb' }), (req, res) => {
  const uid = nodeOf(req, res);
  if (!uid) return;

  const { ips, macs, ack, hostname: reportedName, host_id, installs, version } = req.body || {};
  const now = new Date().toISOString();
  // Authoritative current IP set (DHCP-safe); merge any new MACs; follow a
  // rename; adopt the machine ID of a node enrolled before nodes sent one.
  const changed = touchBinding(db, uid, {
    ips: Array.isArray(ips) ? [...new Set(ips.filter(x => typeof x === 'string'))] : undefined,
    macs: Array.isArray(macs) ? macs.filter(x => typeof x === 'string').map(m => m.toUpperCase().replace(/:/g, '-')) : undefined,
    last_seen: now,
    hostname: typeof reportedName === 'string' ? reportedName : undefined,
    host_id: typeof host_id === 'string' ? host_id : undefined,
    installs,
    version,
  });
  if (changed.renamed) {
    ledgerAppend(db, { event: 'rename', node_uid: uid, data: changed.renamed });
    console.log(`node ${uid} renamed: ${changed.renamed.from} -> ${changed.renamed.to}`);
  }
  if (changed.installs) ledgerAppend(db, { event: 'node-install', node_uid: uid, data: { runs: changed.installs } });
  if (changed.host_id_set) ledgerAppend(db, { event: 'host-id', node_uid: uid, data: { host_id: changed.host_id_set } });
  if (changed.host_id_mismatch) {
    ledgerAppend(db, { event: 'host-id-mismatch', node_uid: uid, data: changed.host_id_mismatch });
    console.warn(`node ${uid} reports machine ID ${changed.host_id_mismatch.reported}, not its enrolled ` +
                 `${changed.host_id_mismatch.pinned}: kept the enrolled one (re-enroll the node if its machine ID really changed)`);
  }

  // At-least-once: a directive stays queued until the node acks it by id.
  const ackList = Array.isArray(ack) ? ack.map(String) : [];
  const acked = ackDirectives(db, uid, ackList);
  if (acked) ledgerAppend(db, { event: 'ack', node_uid: uid, data: { ids: ackList } });
  // Capacity-limited release: a node reports `slots` (how many more directives
  // it will start now). Older clients omit it and get everything, as before.
  runExpiry();
  const slots = Number.isInteger(req.body?.slots) ? req.body.slots : undefined;
  const { inflight, fresh, waiting } = pendingForNode(db, uid, slots);
  for (const d of fresh) ledgerAppend(db, { event: 'deliver', node_uid: uid, task_id: d.id });

  // Remediation: record results first, so a finished request is not re-sent
  const recorded = recordRemediationResults(db, uid, req.body?.remediation_results);
  if (req.body?.exec_status) setExecStatus(db, uid, req.body.exec_status);
  // Read-only deployments (REMEDIATION_ENABLED=false) hand nodes no remediation;
  // results of earlier ones are still recorded
  const remediations = REMEDIATION_ON && remediationSettings().enabled ? pendingRemediations(db, uid) : [];

  const hostname = (getBindings(db)[uid] || {}).hostname;
  console.log(`poll ${uid} (${hostname}) ack=${ackList.length} slots=${slots ?? 'all'} -> ` +
              `${fresh.length} new, ${inflight.length} in flight, ${waiting} waiting` +
              (remediations.length || recorded.length ? `; remediation ${remediations.length} out, ${recorded.length} results` : ''));
  res.json({
    node_uid: uid,
    poll_interval: INTERVAL,
    waiting,
    directives: [...inflight, ...fresh].map(d => ({
      id: d.id, directive: d.directive, enqueued_at: d.enqueued_at, expires_at: d.expires_at })),
    remediations,
    remediation_recorded: recorded,
  });
});

const server = https.createServer({
  key:  fs.readFileSync(path.join(TLS_DIR, 'orchestrator.key')),
  cert: fs.readFileSync(path.join(TLS_DIR, 'orchestrator.crt')),
  ca:   fs.readFileSync(path.join(TLS_DIR, 'ca.crt')),
  requestCert: true,            // mutual TLS: node must present its issued cert
  rejectUnauthorized: true,     // and it must chain to the fleet CA
}, app);
// A relayed model call can take as long as the provider's timeout
server.requestTimeout = Math.max(300, Number(process.env.MODEL_RELAY_TIMEOUT || 900)) * 1000;
server.listen(PORT, () => console.log(`poll server on :${PORT} (state in SQLite)`));
