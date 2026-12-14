// Registration (enrollment) server — orchestrator side.
//
// A node enrolls with only two things from the operator: the orchestrator's
// address and the enrollment secret (as a Wazuh agent does with its manager).
// Everything else it needs comes from this server.
//
// The secret authenticates both ends and is never sent:
//
//   1. POST /enroll/hello {hostname, client_nonce}
//      <- {server_nonce, ca_cert, server_cert_sha256, proof}
//      proof = HMAC-SHA256(secret, "agentic-fleet-enroll-v1|server|" + hostname
//              + "|" + client_nonce + "|" + server_nonce + "|" + sha256(CA DER)
//              + "|" + sha256(this server's TLS certificate DER))
//      The node, which has no fleet CA yet, accepts any certificate for this
//      one request, then checks the proof with its secret. Only a server that
//      knows the secret can produce it, and it names the certificate the node
//      saw on the connection, so a relay with its own certificate fails. The
//      node now trusts the fleet CA.
//
//   2. POST /register (TLS verified against that CA, host name checked)
//      {hostname, server_nonce, macs, csr_pem, exec_key, proof}
//      proof = HMAC-SHA256(secret, "agentic-fleet-enroll-v1|client|" + hostname
//              + "|" + client_nonce + "|" + server_nonce + "|" + sha256(csr_pem)
//              + "|" + sha256(exec_key))
//      <- {node_uid, ca_cert, client_cert, cert_days, report_ingest_token,
//          model_defaults}
//
// The node's private key and remediation key are generated on the node. The
// remediation key is written to REG_EXEC_KEY_INCOMING; a root-owned path unit
// moves it to /etc/agentic-fleet/exec-keys/<hostname>.key for mint-approval.js.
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
import { openState, getBindings, upsertBinding, findBindingByHostname, findBindingByHostId, normHostId, ledgerAppend }
  from '../common/state.js';

const PORT        = Number(process.env.REG_PORT || 8772);
const TLS_DIR     = process.env.REG_TLS_DIR || '/etc/agentic-fleet/mcp-tls';
const CA_CERT     = process.env.REG_CA_CERT || '/etc/agentic-fleet/ca/ca.crt';
const CA_KEY      = process.env.REG_CA_KEY  || '/etc/agentic-fleet/ca/ca.key';
const CERT_DAYS   = Number(process.env.REG_CERT_DAYS || 1095);        // 3 years
const TOKEN_FILE  = process.env.REG_REPORT_TOKEN_FILE || path.join(TLS_DIR, 'report-ingest.token');
const EXEC_IN     = process.env.REG_EXEC_KEY_INCOMING || '/var/lib/agentic-fleet/exec-keys-incoming';
const MODEL_FILE  = process.env.REG_NODE_MODEL_FILE || '/etc/agentic-fleet/node-model.env';
const NONCE_TTL_MS = 5 * 60 * 1000;
const MAX_PENDING  = 1000;
const LABEL = 'agentic-fleet-enroll-v1';
const db = openState();   // STATE_DB or /var/lib/agentic-fleet/state/fleet.db

// Enrollment secret (shared, operator-set). Read from a permission-restricted
// file so it never appears in the unit file or the process list.
let SECRET = null;
try {
  if (process.env.REG_ENROLLMENT_SECRET_FILE)
    SECRET = fs.readFileSync(process.env.REG_ENROLLMENT_SECRET_FILE, 'utf8').trim();
} catch (e) { console.error('enrollment secret unreadable:', e.message); }
if (!SECRET) { console.error('FATAL: set REG_ENROLLMENT_SECRET_FILE to a readable secret file'); process.exit(1); }
// The hello reply is an HMAC of the secret over values an observer can see,
// so the secret must be too long to guess offline (the installer writes 64
// random hex characters).
if (SECRET.length < 32) {
  console.error('FATAL: the enrollment secret is shorter than 32 characters. Create a new one: openssl rand -hex 32');
  process.exit(1);
}
for (const p of [CA_CERT, CA_KEY]) {
  if (!fs.existsSync(p)) { console.error(`FATAL: fleet CA material not found: ${p}`); process.exit(1); }
}

// The certificate this process serves: the hello proof names it, so it is
// read once, with the key, at start (a new certificate takes a restart).
const SERVER_CERT = fs.readFileSync(path.join(TLS_DIR, 'orchestrator.crt'));
const SERVER_KEY  = fs.readFileSync(path.join(TLS_DIR, 'orchestrator.key'));

const sha256 = (data) => crypto.createHash('sha256').update(data).digest('hex');
// Administrators can replace the secret in the SIEM AI Assistant: re-read it
// (at most once a second), so a new one applies to the next enrollment without
// a restart. A missing, unreadable or too-short file keeps the last good one.
let secretAt = Date.now();
function currentSecret(file = process.env.REG_ENROLLMENT_SECRET_FILE, now = Date.now()) {
  if (!file || now - secretAt < 1000) return SECRET;
  secretAt = now;
  try {
    const s = fs.readFileSync(file, 'utf8').trim();
    if (s.length >= 32) {
      if (s !== SECRET) console.log('enrollment secret changed: new enrollments need the new one');
      SECRET = s;
    } else console.error('the enrollment secret file holds fewer than 32 characters; keeping the previous secret');
  } catch (e) { console.error(`enrollment secret unreadable (${e.message}); keeping the previous secret`); }
  return SECRET;
}
const hmac = (msg) => crypto.createHmac('sha256', currentSecret()).update(msg).digest('hex');
const normFp = (fp) => String(fp || '').replace(/:/g, '').toLowerCase();

function hexEquals(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || !/^[0-9a-f]{64}$/.test(a) || a.length !== b.length) return false;
  return crypto.timingSafeEqual(Buffer.from(a, 'hex'), Buffer.from(b, 'hex'));
}

// Model settings offered to nodes as installer defaults (written by
// deploy/setup-ollama-tls.sh, or by hand). Only these keys; never an API key.
function modelDefaults() {
  let text;
  try { text = fs.readFileSync(MODEL_FILE, 'utf8'); } catch { return null; }
  const out = {};
  for (const line of text.split('\n')) {
    const m = line.match(/^(LLM_BACKEND|LLM_URL|LLM_MODEL|LLM_CA_CERT)=(.*)$/);
    if (m) out[m[1]] = m[2].trim().replace(/^["']|["']$/g, '');
  }
  return Object.keys(out).length ? out : null;
}

// Sign a node-supplied CSR with the fleet CA. Returns the PEM certificate.
// The SAN is the enrolled hostname, set by the server, never taken from the
// CSR, so a node cannot assert an identity it was not granted.
function signCsr(csrPem, hostname) {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'reg-'));
  try {
    const csr  = path.join(work, 'node.csr');
    const crt  = path.join(work, 'node.crt');
    const ext  = path.join(work, 'node.ext');
    fs.writeFileSync(csr, csrPem);
    const alt = ['DNS.1 = ' + hostname];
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

// The node's remediation key, for the root-owned importer. Written to a new
// file, then renamed, so the importer never reads a partial key.
function dropExecKey(hostname, key) {
  fs.mkdirSync(EXEC_IN, { recursive: true, mode: 0o700 });
  const tmp = path.join(EXEC_IN, `.${hostname}.${process.pid}.tmp`);
  fs.writeFileSync(tmp, key + '\n', { mode: 0o600 });
  fs.renameSync(tmp, path.join(EXEC_IN, `${hostname}.key`));
}

// Pending hellos: server_nonce -> {hostname, client_nonce, expires}. Each is
// used once, whatever the outcome.
const pending = new Map();
function prune() {
  const now = Date.now();
  for (const [k, v] of pending) if (v.expires < now) pending.delete(k);
  while (pending.size >= MAX_PENDING) pending.delete(pending.keys().next().value);
}

const validHost = (h) => typeof h === 'string' && /^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$/.test(h);
const validNonce = (n) => typeof n === 'string' && /^[0-9a-f]{64}$/.test(n);

const app = express();
app.use(express.json({ limit: '64kb' }));

app.post('/enroll/hello', (req, res) => {
  const { hostname, client_nonce } = req.body || {};
  if (!validHost(hostname)) return res.status(400).json({ error: 'invalid hostname' });
  if (!validNonce(client_nonce)) return res.status(400).json({ error: 'client_nonce must be 64 hex characters' });
  prune();
  const server_nonce = crypto.randomBytes(32).toString('hex');
  pending.set(server_nonce, { hostname, client_nonce, expires: Date.now() + NONCE_TTL_MS });
  const caPem = fs.readFileSync(CA_CERT, 'utf8');
  const caSha = sha256(new crypto.X509Certificate(caPem).raw);
  const serverSha = sha256(new crypto.X509Certificate(SERVER_CERT).raw);
  const proof = hmac([LABEL, 'server', hostname, client_nonce, server_nonce, caSha, serverSha].join('|'));
  res.json({ server_nonce, ca_cert: caPem, server_cert_sha256: serverSha, proof });
});

app.post('/register', (req, res) => {
  const { hostname, server_nonce, macs, csr_pem, exec_key, proof, host_id } = req.body || {};
  const hello = validNonce(server_nonce) ? pending.get(server_nonce) : null;
  if (hello) pending.delete(server_nonce);
  const srcIp = (req.socket.remoteAddress || '').replace(/^::ffff:/, '');
  if (!hello || hello.expires < Date.now() || hello.hostname !== hostname) {
    console.error(`enrollment refused from ${srcIp}: unknown or expired hello`);
    return res.status(401).json({ error: 'unknown or expired enrollment session; start again' });
  }
  if (typeof csr_pem !== 'string' || !/-----BEGIN CERTIFICATE REQUEST-----/.test(csr_pem))
    return res.status(400).json({ error: 'missing or malformed csr_pem' });
  if (typeof exec_key !== 'string' || !/^[0-9a-f]{64}$/.test(exec_key))
    return res.status(400).json({ error: 'exec_key must be 64 lower-case hex characters' });
  const want = hmac([LABEL, 'client', hostname, hello.client_nonce, server_nonce,
                     sha256(csr_pem), sha256(exec_key)].join('|'));
  if (!hexEquals(proof, want)) {
    console.error(`enrollment refused for ${hostname} from ${srcIp} (behind a proxy or VPN, its address): wrong enrollment secret`);
    ledgerAppend(db, { event: 'enroll-refused', node_uid: null, data: { hostname, src_ip: srcIp } });
    return res.status(401).json({ error: 'invalid enrollment secret' });
  }
  let token;
  try { token = fs.readFileSync(TOKEN_FILE, 'utf8').trim(); }
  catch (e) { console.error('report-ingest token unreadable:', e.message); return res.status(500).json({ error: 'the orchestrator has no report-ingest token' }); }

  // Normalise MACs to the SIEM format (uppercase, hyphen-separated) so they
  // match what the orchestrator's routable-poll filter looks for.
  const macList = Array.isArray(macs)
    ? macs.filter(m => /^[0-9A-Fa-f:.-]{11,17}$/.test(String(m)))
          .map(m => m.toUpperCase().replace(/:/g, '-')) : [];
  // The TCP source address is not recorded: behind NAT, a proxy or a VPN it is
  // the gateway's, not the node's. The node reports its own addresses on each
  // poll, and nothing checks an IP in a node certificate (nodes are identified
  // by certificate fingerprint), so the certificate names the hostname only.
  let cert;
  try { cert = signCsr(csr_pem, hostname); }
  catch (e) { console.error(`sign failed for ${hostname}:`, e.message); return res.status(500).json({ error: 'certificate issuance failed' }); }
  try { dropExecKey(hostname, exec_key); }
  catch (e) { console.error(`remediation key for ${hostname} not saved:`, e.message); return res.status(500).json({ error: 'remediation key could not be saved' }); }

  const bindings = getBindings(db);
  // Re-enrollment keeps the node's UID: matched by machine ID first (a renamed
  // host re-enrolling under its new name stays the same node), then by name.
  const hostId = normHostId(host_id);
  let uid = (hostId && findBindingByHostId(db, hostId)) || findBindingByHostname(db, hostname);
  const now = new Date().toISOString();
  if (!uid) uid = `node-${randomUUID().replace(/-/g, '').slice(0, 12)}`;
  const prev = bindings[uid] || {};
  const rec = {
    hostname,
    macs: [...new Set([...(prev.macs || []), ...macList])],
    ips:  prev.ips || [],
    cert_fingerprint: normFp(new crypto.X509Certificate(cert).fingerprint256),
    ...(hostId ? { host_id: hostId } : {}),
    registered_at: prev.registered_at || now,
    last_seen: now,
  };
  upsertBinding(db, uid, rec);
  ledgerAppend(db, { event: prev.hostname ? 're-enroll' : 'enroll', node_uid: uid,
    data: { hostname, ...(prev.hostname && prev.hostname !== hostname ? { previous_hostname: prev.hostname } : {}),
            host_id: hostId, macs: rec.macs, cert_fingerprint: rec.cert_fingerprint,
            exec_key_sha256: sha256(exec_key) } });
  console.log(`registered ${hostname} -> ${uid} (macs=${macList.length}, cert ${rec.cert_fingerprint.slice(0,24)}..., remediation key received)`);

  res.json({
    node_uid: uid,
    ca_cert: fs.readFileSync(CA_CERT, 'utf8'),
    client_cert: cert,
    cert_days: CERT_DAYS,
    report_ingest_token: token,
    model_defaults: modelDefaults(),
  });
});

https.createServer({
  key:  SERVER_KEY,
  cert: SERVER_CERT,
  // Node has no client certificate yet at enrollment: server TLS only.
  requestCert: false,
}, app).listen(PORT, () => console.log(`registration server on :${PORT} (state in SQLite)`));
