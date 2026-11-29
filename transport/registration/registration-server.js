// v0.2 registration (enrollment) server — orchestrator side.
//
// Server-TLS port (default 8772): a node without a client certificate yet
// authenticates with the operator-provided enrollment secret, submits a CSR it
// generated locally (its private key never leaves the node), and receives the
// fleet CA certificate plus a fleet-CA-signed client certificate (3-year
// default). The orchestrator records the hostname->UID binding and the node's
// reported MACs. Steady-state comms move to the mutual-TLS polling port
// (implemented separately). See docs/design/v0.2-node-fetch.md.
//
// This service holds the fleet CA private key in order to sign client certs;
// run it on a host trusted to do so and keep REG_CA_KEY at mode 600.

import express from 'express';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import https from 'node:https';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { openState, getBindings, upsertBinding, findBindingByHostname, ledgerAppend }
  from '../common/state.js';

const PORT       = Number(process.env.REG_PORT || 8772);
const TLS_DIR    = process.env.REG_TLS_DIR || '/etc/agentic-fleet/mcp-tls';
const CA_CERT    = process.env.REG_CA_CERT || '/etc/agentic-fleet/ca/ca.crt';
const CA_KEY     = process.env.REG_CA_KEY  || '/etc/agentic-fleet/ca/ca.key';
const CERT_DAYS  = Number(process.env.REG_CERT_DAYS || 1095);        // 3 years
const db = openState();   // STATE_DB or /var/lib/agentic-fleet/state/fleet.db

// Enrollment secret (shared, operator-set). Read from a permission-restricted
// file so it never appears in the unit file or the process list.
let SECRET = null;
try {
  if (process.env.REG_ENROLLMENT_SECRET_FILE)
    SECRET = fs.readFileSync(process.env.REG_ENROLLMENT_SECRET_FILE, 'utf8').trim();
} catch (e) { console.error('enrollment secret unreadable:', e.message); }
if (!SECRET) { console.error('FATAL: set REG_ENROLLMENT_SECRET_FILE to a readable secret file'); process.exit(1); }
for (const p of [CA_CERT, CA_KEY]) {
  if (!fs.existsSync(p)) { console.error(`FATAL: fleet CA material not found: ${p}`); process.exit(1); }
}

function constantTimeEquals(a, b) {
  const ab = Buffer.from(a), bb = Buffer.from(b);
  if (ab.length !== bb.length) return false;
  return crypto.timingSafeEqual(ab, bb);
}

const normFp = (fp) => String(fp || '').replace(/:/g, '').toLowerCase();

// Sign a node-supplied CSR with the fleet CA. Returns the PEM certificate.
// SANs come from the server's view (hostname + any IPs the node reported),
// never from the CSR, so a node cannot assert an identity it was not granted.
function signCsr(csrPem, hostname, ips) {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'reg-'));
  try {
    const csr  = path.join(work, 'node.csr');
    const crt  = path.join(work, 'node.crt');
    const ext  = path.join(work, 'node.ext');
    fs.writeFileSync(csr, csrPem);
    const alt = ['DNS.1 = ' + hostname];
    let i = 1;
    for (const ip of ips) alt.push(`IP.${i++} = ${ip}`);
    fs.writeFileSync(ext,
      'basicConstraints     = CA:FALSE\n' +
      'keyUsage             = critical, digitalSignature, keyEncipherment\n' +
      'extendedKeyUsage     = serverAuth, clientAuth\n' +
      'subjectAltName       = @alt_names\n\n' +
      '[alt_names]\n' + alt.join('\n') + '\n');
    execFileSync('openssl', ['x509', '-req', '-in', csr,
      '-CA', CA_CERT, '-CAkey', CA_KEY, '-CAcreateserial',
      '-out', crt, '-days', String(CERT_DAYS), '-sha256', '-extfile', ext],
      { stdio: ['ignore', 'ignore', 'pipe'] });
    return fs.readFileSync(crt, 'utf8');
  } finally {
    fs.rmSync(work, { recursive: true, force: true });
  }
}

function fingerprint(certPem) {
  const der = crypto.X509Certificate
    ? new crypto.X509Certificate(certPem).fingerprint256
    : null;
  return der || 'unknown';
}

const app = express();
app.use(express.json({ limit: '64kb' }));

app.post('/register', (req, res) => {
  const { enrollment_secret, hostname, macs, csr_pem } = req.body || {};
  if (!enrollment_secret || !constantTimeEquals(enrollment_secret, SECRET))
    return res.status(401).json({ error: 'invalid enrollment secret' });
  if (!hostname || typeof hostname !== 'string' || !/^[A-Za-z0-9._-]{1,253}$/.test(hostname))
    return res.status(400).json({ error: 'invalid hostname' });
  if (!csr_pem || !/-----BEGIN CERTIFICATE REQUEST-----/.test(csr_pem))
    return res.status(400).json({ error: 'missing or malformed csr_pem' });
  // Normalise MACs to the SIEM format (uppercase, hyphen-separated) so they
  // match what the orchestrator's routable-poll filter looks for.
  const macList = Array.isArray(macs)
    ? macs.filter(m => /^[0-9A-Fa-f:.-]{11,17}$/.test(String(m)))
          .map(m => m.toUpperCase().replace(/:/g, '-')) : [];
  // Trust the TCP source IP only as a hint; the node self-reports authoritative
  // IPs on each poll (NAT-safe). Record what we can see here for the SAN.
  const srcIp = (req.socket.remoteAddress || '').replace(/^::ffff:/, '');
  const ips = srcIp && /^\d+\.\d+\.\d+\.\d+$/.test(srcIp) ? [srcIp] : [];

  let cert;
  try { cert = signCsr(csr_pem, hostname, ips); }
  catch (e) { console.error(`sign failed for ${hostname}:`, e.message); return res.status(500).json({ error: 'certificate issuance failed' }); }

  const bindings = getBindings(db);
  // Re-enrollment: a hostname already bound keeps its UID and is re-issued.
  let uid = findBindingByHostname(db, hostname);
  const now = new Date().toISOString();
  if (!uid) uid = `node-${randomUUID().replace(/-/g, '').slice(0, 12)}`;
  const prev = bindings[uid] || {};
  const rec = {
    hostname,
    macs: [...new Set([...(prev.macs || []), ...macList])],
    ips:  [...new Set([...(prev.ips || []), ...ips])],
    cert_fingerprint: normFp(fingerprint(cert)),
    registered_at: prev.registered_at || now,
    last_seen: now,
  };
  upsertBinding(db, uid, rec);
  ledgerAppend(db, { event: prev.hostname ? 're-enroll' : 'enroll', node_uid: uid,
    data: { hostname, macs: rec.macs, cert_fingerprint: rec.cert_fingerprint } });
  console.log(`registered ${hostname} -> ${uid} (macs=${macList.length}, cert ${rec.cert_fingerprint.slice(0,24)}...)`);

  res.json({
    node_uid: uid,
    ca_cert: fs.readFileSync(CA_CERT, 'utf8'),
    client_cert: cert,
    cert_days: CERT_DAYS,
  });
});

https.createServer({
  key:  fs.readFileSync(path.join(TLS_DIR, 'orchestrator.key')),
  cert: fs.readFileSync(path.join(TLS_DIR, 'orchestrator.crt')),
  // Node has no client certificate yet at enrollment: server TLS only.
  requestCert: false,
}, app).listen(PORT, () => console.log(`registration server on :${PORT} (state in SQLite)`));
