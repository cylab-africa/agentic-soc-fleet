// v0.2 polling server — orchestrator side (mutual TLS).
//
// Steady-state channel: a registered node connects with its issued client
// certificate, reports its current adapter IP(s)/MAC(s), acknowledges
// directives it has taken, and receives any still-queued directives for its
// node_uid. Identity comes from the client certificate (mapped to node_uid via
// the binding table's cert fingerprint), and routing IPs come from what the
// node reports, not the TCP source address, so NAT does not confuse routing.
// See docs/design/v0.2-node-fetch.md.

import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
import https from 'node:https';
import { openState, findBindingByFingerprint, getBindings, touchBinding,
         pendingForNode, ackDirectives, markDelivered, ledgerAppend }
  from '../common/state.js';

const PORT      = Number(process.env.POLL_PORT || 8773);
const TLS_DIR   = process.env.POLL_TLS_DIR || '/etc/openclaw/mcp-tls';
const INTERVAL  = Number(process.env.POLL_INTERVAL_HINT || 300);   // advisory, seconds
const db = openState();   // STATE_DB or ~/.openclaw/workspace/state/fleet.db

const norm = (fp) => String(fp || '').replace(/:/g, '').toLowerCase();

const app = express();
app.use(express.json({ limit: '64kb' }));

app.post('/poll', (req, res) => {
  const peer = req.socket.getPeerCertificate();
  if (!peer || !peer.fingerprint256) return res.status(401).json({ error: 'client certificate required' });

  const uid = findBindingByFingerprint(db, norm(peer.fingerprint256));
  if (!uid) return res.status(403).json({ error: 'certificate not bound to a known node (re-enroll)' });

  const { ips, macs, ack } = req.body || {};
  const now = new Date().toISOString();
  // Authoritative current IP set (DHCP-safe); merge any new MACs.
  touchBinding(db, uid, {
    ips: Array.isArray(ips) ? [...new Set(ips.filter(x => typeof x === 'string'))] : undefined,
    macs: Array.isArray(macs) ? macs.filter(x => typeof x === 'string').map(m => m.toUpperCase().replace(/:/g, '-')) : undefined,
    last_seen: now,
  });

  // At-least-once: a directive stays queued until the node acks it by id.
  const ackList = Array.isArray(ack) ? ack.map(String) : [];
  const acked = ackDirectives(db, uid, ackList);
  if (acked) ledgerAppend(db, { event: 'ack', node_uid: uid, data: { ids: ackList } });
  const pending = pendingForNode(db, uid);
  if (pending.length) markDelivered(db, uid);

  const hostname = (getBindings(db)[uid] || {}).hostname;
  console.log(`poll ${uid} (${hostname}) ack=${ackList.length} -> ${pending.length} pending`);
  res.json({
    node_uid: uid,
    poll_interval: INTERVAL,
    directives: pending.map(d => ({ id: d.id, directive: d.directive })),
  });
});

https.createServer({
  key:  fs.readFileSync(path.join(TLS_DIR, 'orchestrator.key')),
  cert: fs.readFileSync(path.join(TLS_DIR, 'orchestrator.crt')),
  ca:   fs.readFileSync(path.join(TLS_DIR, 'ca.crt')),
  requestCert: true,            // mutual TLS: node must present its issued cert
  rejectUnauthorized: true,     // and it must chain to the fleet CA
}, app).listen(PORT, () => console.log(`poll server on :${PORT} (state in SQLite)`));
