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

const PORT      = Number(process.env.POLL_PORT || 8773);
const TLS_DIR   = process.env.POLL_TLS_DIR || '/etc/openclaw/mcp-tls';
const BINDINGS  = process.env.POLL_BINDINGS
  || (process.env.HOME ? `${process.env.HOME}/.openclaw/workspace/state/bindings.json`
                       : '/var/lib/openclaw/bindings.json');
const QUEUE     = process.env.POLL_QUEUE
  || (process.env.HOME ? `${process.env.HOME}/.openclaw/workspace/state/queue.json`
                       : '/var/lib/openclaw/queue.json');
const INTERVAL  = Number(process.env.POLL_INTERVAL_HINT || 300);   // advisory, seconds

const norm = (fp) => String(fp || '').replace(/:/g, '').toLowerCase();

function loadJson(p) { try { return JSON.parse(fs.readFileSync(p, 'utf8')); } catch { return {}; } }
function saveJson(p, obj) {
  fs.mkdirSync(path.dirname(p), { recursive: true });
  const tmp = `${p}.tmp`; fs.writeFileSync(tmp, JSON.stringify(obj, null, 2)); fs.renameSync(tmp, p);
}

const app = express();
app.use(express.json({ limit: '64kb' }));

app.post('/poll', (req, res) => {
  const peer = req.socket.getPeerCertificate();
  if (!peer || !peer.fingerprint256) return res.status(401).json({ error: 'client certificate required' });

  const bindings = loadJson(BINDINGS);
  const fp = norm(peer.fingerprint256);
  const uid = Object.keys(bindings).find(k => norm(bindings[k].cert_fingerprint) === fp);
  if (!uid) return res.status(403).json({ error: 'certificate not bound to a known node (re-enroll)' });

  const { ips, macs, ack } = req.body || {};
  const now = new Date().toISOString();
  const b = bindings[uid];
  if (Array.isArray(ips))  b.ips  = [...new Set(ips.filter(x => typeof x === 'string'))];           // authoritative current set (DHCP-safe)
  if (Array.isArray(macs)) b.macs = [...new Set([...(b.macs || []), ...macs.filter(x => typeof x === 'string')])];
  b.last_seen = now;
  saveJson(BINDINGS, bindings);

  // At-least-once: a directive stays queued until the node acks it by id.
  const queue = loadJson(QUEUE);
  let pending = Array.isArray(queue[uid]) ? queue[uid] : [];
  if (Array.isArray(ack) && ack.length) {
    const acked = new Set(ack.map(String));
    pending = pending.filter(d => !acked.has(String(d.id)));
    queue[uid] = pending; saveJson(QUEUE, queue);
  }
  for (const d of pending) if (!d.delivered_at) d.delivered_at = now;
  if (pending.length) { queue[uid] = pending; saveJson(QUEUE, queue); }

  console.log(`poll ${uid} (${b.hostname}) ips=${(b.ips||[]).length} ack=${(ack||[]).length} -> ${pending.length} pending`);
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
}, app).listen(PORT, () => console.log(`poll server on :${PORT} (bindings ${BINDINGS}, queue ${QUEUE})`));
