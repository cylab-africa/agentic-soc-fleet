// Registration (enrollment) client — node side (Linux, macOS).
//
// The operator gives the node only the orchestrator's address and the
// enrollment secret. The secret authenticates both ends and is never sent
// (protocol in registration-server.js):
//
//   1. hello: the node sends a random nonce; the server answers with the fleet
//      CA and an HMAC proof over both nonces, the CA and the certificate the
//      node saw on this connection. A wrong proof, or a certificate that is
//      not the one the proof names or is not issued by that CA, stops here.
//   2. register: over TLS verified against that CA (host name checked), the
//      node sends its CSR and its remediation key with its own HMAC proof.
//
// Generated here and never sent anywhere else: node.key (TLS client key).
// Received and installed: ca.crt, node.crt, report-ingest.token (TLS dir),
// model defaults (--defaults-file). The remediation key (--exec-key-file) is
// generated here and registered with the orchestrator for approval minting.
//
// Usage:
//   node register-node.js --url https://orch:8772 --secret-file <f> \
//     --tls-dir /etc/agentic-fleet/tls --exec-key-file <f> \
//     [--defaults-file <f>] [--hostname NAME]

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import https from 'node:https';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { machineId } from './host-id.js';
import { netError } from './model.js';

function arg(name, def) {
  const i = process.argv.indexOf(`--${name}`);
  return i !== -1 && process.argv[i + 1] ? process.argv[i + 1] : def;
}

const BASE       = arg('url', process.env.REG_URL);
const TLS_DIR    = arg('tls-dir', process.env.MCP_TLS_DIR || '/etc/agentic-fleet/mcp-tls');
const HOSTNAME   = arg('hostname', os.hostname());
const SECRETFILE = arg('secret-file', process.env.REG_ENROLLMENT_SECRET_FILE);
const EXEC_KEY   = arg('exec-key-file', null);
const DEFAULTS   = arg('defaults-file', null);
const LABEL = 'agentic-fleet-enroll-v1';

const fail = (msg) => { console.error(`error: ${msg}`); process.exit(1); };
if (!BASE)       { console.error('error: --url https://<orchestrator>:8772 is required'); process.exit(2); }
if (!SECRETFILE) { console.error('error: --secret-file is required'); process.exit(2); }
if (!EXEC_KEY)   { console.error('error: --exec-key-file is required'); process.exit(2); }
if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$/.test(HOSTNAME)) fail(`invalid host name '${HOSTNAME}'`);

const base = new URL(BASE.replace(/\/register\/?$/, ''));
if (base.protocol !== 'https:') fail('the registration URL must use https://');
const HOST = base.hostname.replace(/^\[|\]$/g, '');   // URL keeps IPv6 brackets
const secret = fs.readFileSync(SECRETFILE, 'utf8').trim();
if (!secret) fail('the enrollment secret is empty');

const sha256 = (data) => crypto.createHash('sha256').update(data).digest('hex');
const hmac = (msg) => crypto.createHmac('sha256', secret).update(msg).digest('hex');
const hexEquals = (a, b) => typeof a === 'string' && /^[0-9a-f]{64}$/.test(a)
  && crypto.timingSafeEqual(Buffer.from(a, 'hex'), Buffer.from(b, 'hex'));

// One JSON POST. tls: {ca} to verify, or {capture: true} to accept any
// certificate and return it (hello only).
function post(pathname, payload, tls) {
  return new Promise((resolve, reject) => {
    const body = JSON.stringify(payload);
    const opts = {
      method: 'POST', hostname: HOST, port: base.port || 8772, path: pathname,
      headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) },
      agent: false,
    };
    if (tls.capture) opts.rejectUnauthorized = false;
    else { opts.ca = tls.ca; opts.rejectUnauthorized = true; }
    const req = https.request(opts, (res) => {
      const peer = tls.capture ? res.socket.getPeerCertificate() : null;
      let data = '';
      res.on('data', (c) => { data += c; });
      res.on('end', () => {
        let json = null; try { json = JSON.parse(data); } catch { /* reported below */ }
        resolve({ status: res.statusCode, json, text: data, peerRaw: peer && peer.raw });
      });
    });
    req.setTimeout(60000, () => req.destroy(new Error('timed out after 60 s')));
    req.on('error', reject);
    req.write(body); req.end();
  });
}

// 1. Key and CSR, made here. The private key stays on this host.
fs.mkdirSync(TLS_DIR, { recursive: true });
const keyPath = path.join(TLS_DIR, 'node.key');
const csrPath = path.join(os.tmpdir(), `node-${process.pid}.csr`);
let csrPem;
try {
  if (!fs.existsSync(keyPath)) {
    execFileSync('openssl', ['genpkey', '-algorithm', 'RSA',
      '-pkeyopt', 'rsa_keygen_bits:2048', '-out', keyPath], { stdio: ['ignore', 'ignore', 'pipe'] });
    fs.chmodSync(keyPath, 0o600);
  }
  execFileSync('openssl', ['req', '-new', '-key', keyPath, '-out', csrPath,
    '-subj', `/CN=${HOSTNAME}`], { stdio: ['ignore', 'ignore', 'pipe'] });
  csrPem = fs.readFileSync(csrPath, 'utf8');
} finally {
  fs.rmSync(csrPath, { force: true });
}
const macs = [...new Set(Object.values(os.networkInterfaces()).flat()
  .filter(a => a && !a.internal && a.mac && a.mac !== '00:00:00:00:00:00')
  .map(a => a.mac))];

try {
  // 2. Hello: learn the fleet CA and check that the server knows the secret.
  const clientNonce = crypto.randomBytes(32).toString('hex');
  const h = await post('/enroll/hello', { hostname: HOSTNAME, client_nonce: clientNonce }, { capture: true });
  if (h.status !== 200 || !h.json) fail(`enrollment hello failed: HTTP ${h.status} ${h.text.slice(0, 200)}`);
  const { server_nonce: serverNonce, ca_cert: caPem, proof } = h.json;
  if (!/^[0-9a-f]{64}$/.test(serverNonce || '') || !caPem || !h.peerRaw) fail('incomplete hello response');
  const ca = new crypto.X509Certificate(caPem);
  const seenSha = sha256(h.peerRaw);
  const want = hmac([LABEL, 'server', HOSTNAME, clientNonce, serverNonce, sha256(ca.raw), seenSha].join('|'));
  if (!hexEquals(proof, want)) {
    fail('the server did not prove it knows the enrollment secret. Either the secret is wrong, or this ' +
         'is not your orchestrator (something between this node and it answered). Nothing was sent.');
  }
  const leaf = new crypto.X509Certificate(h.peerRaw);
  if (!ca.ca || !leaf.checkIssued(ca) || !leaf.verify(ca.publicKey))
    fail('the orchestrator certificate is not issued by the fleet CA it sent');
  const named = /^[\d.]+$/.test(HOST) || HOST.includes(':') ? leaf.checkIP(HOST) : leaf.checkHost(HOST);
  if (!named) fail(`the orchestrator certificate does not list '${HOST}'. Use a name or address it lists: ${leaf.subjectAltName}`);

  // 3. Register over TLS verified against the fleet CA.
  const execKey = crypto.randomBytes(32).toString('hex');
  const r = await post('/register', {
    hostname: HOSTNAME, server_nonce: serverNonce, macs, host_id: machineId(), csr_pem: csrPem, exec_key: execKey,
    proof: hmac([LABEL, 'client', HOSTNAME, clientNonce, serverNonce, sha256(csrPem), sha256(execKey)].join('|')),
  }, { ca: caPem });
  if (r.status !== 200 || !r.json) fail(`registration failed: HTTP ${r.status} ${r.text.slice(0, 200)}`);
  const res = r.json;
  if (!res.client_cert || !res.node_uid || !res.report_ingest_token) fail('incomplete registration response');
  const issued = new crypto.X509Certificate(res.client_cert);
  const ours = crypto.createPublicKey(crypto.createPrivateKey(fs.readFileSync(keyPath)));
  if (!issued.publicKey.equals(ours)) fail('the issued certificate does not match this node\'s key; nothing was installed');

  // 4. Install. Secrets are written root-only.
  const put = (file, data, mode) => { fs.writeFileSync(file, data, { mode }); fs.chmodSync(file, mode); };
  put(path.join(TLS_DIR, 'ca.crt'), caPem, 0o644);
  put(path.join(TLS_DIR, 'node.crt'), res.client_cert, 0o644);
  put(path.join(TLS_DIR, 'report-ingest.token'), res.report_ingest_token, 0o600);
  fs.mkdirSync(path.dirname(EXEC_KEY), { recursive: true, mode: 0o700 });
  put(EXEC_KEY, execKey + '\n', 0o600);
  if (DEFAULTS) put(DEFAULTS, JSON.stringify(res.model_defaults || {}, null, 2) + '\n', 0o600);
  console.log(`registered as ${res.node_uid}: fleet CA, node certificate (about ${res.cert_days} days), ` +
              `report-ingest token and remediation key installed`);
} catch (e) {
  fail(`enrollment request failed: ${netError(e)}`);
}
