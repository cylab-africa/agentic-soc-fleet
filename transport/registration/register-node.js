// v0.2 registration (enrollment) client — node side.
//
// Generates the node's keypair + CSR locally (the private key never leaves the
// host), authenticates to the orchestrator's registration port with the
// operator-provided enrollment secret, and installs the returned fleet CA and
// fleet-CA-signed client certificate into the node's TLS directory. After this
// the node holds node.key (local), node.crt (issued), and ca.crt, and moves to
// the mutual-TLS polling port. See docs/design/v0.2-node-fetch.md.
//
// Server verification at first contact (no CA yet, so one of these is required):
//   --ca <ca.crt>        verify the registration server against a pre-seeded CA
//   --pin sha256:<hex>   pin the server certificate's SHA-256 fingerprint
// Refuses to proceed if neither is given — it never trusts the server blindly.
//
// Usage:
//   node register-node.js --url https://orch:8772/register \
//     --secret-file /etc/agentic-fleet/enrollment.secret \
//     --tls-dir /etc/agentic-fleet/mcp-tls [--hostname NAME] \
//     ( --ca /path/ca.crt | --pin sha256:AA:BB:... )

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import https from 'node:https';
import { execFileSync } from 'node:child_process';

function arg(name, def) {
  const i = process.argv.indexOf(`--${name}`);
  return i !== -1 && process.argv[i + 1] ? process.argv[i + 1] : def;
}

const URL_       = arg('url', process.env.REG_URL);
const TLS_DIR    = arg('tls-dir', process.env.MCP_TLS_DIR || '/etc/agentic-fleet/mcp-tls');
const HOSTNAME   = arg('hostname', os.hostname());
const SECRETFILE = arg('secret-file', process.env.REG_ENROLLMENT_SECRET_FILE);
const CA_PATH    = arg('ca', null);
const PIN        = arg('pin', null);

if (!URL_)        { console.error('error: --url (or REG_URL) is required'); process.exit(2); }
if (!SECRETFILE)  { console.error('error: --secret-file (or REG_ENROLLMENT_SECRET_FILE) is required'); process.exit(2); }
if (!CA_PATH && !PIN) { console.error('error: pass --ca <ca.crt> or --pin sha256:<hex> to verify the registration server'); process.exit(2); }

const secret = fs.readFileSync(SECRETFILE, 'utf8').trim();

// 1. Generate the node keypair + CSR locally. Private key stays on this host.
fs.mkdirSync(TLS_DIR, { recursive: true });
const keyPath = path.join(TLS_DIR, 'node.key');
const csrPath = path.join(os.tmpdir(), `node-${process.pid}.csr`);
try {
  if (!fs.existsSync(keyPath)) {
    execFileSync('openssl', ['genpkey', '-algorithm', 'RSA',
      '-pkeyopt', 'rsa_keygen_bits:2048', '-out', keyPath], { stdio: ['ignore','ignore','pipe'] });
    try { fs.chmodSync(keyPath, 0o600); } catch { /* best-effort on non-POSIX */ }
  }
  execFileSync('openssl', ['req', '-new', '-key', keyPath, '-out', csrPath,
    '-subj', `/CN=${HOSTNAME}`], { stdio: ['ignore','ignore','pipe'] });
  const csrPem = fs.readFileSync(csrPath, 'utf8');

  // 2. Collect MAC addresses from active, non-internal adapters.
  const macs = [...new Set(Object.values(os.networkInterfaces()).flat()
    .filter(a => a && !a.internal && a.mac && a.mac !== '00:00:00:00:00:00')
    .map(a => a.mac))];

  // 3. POST the enrollment request, verifying the server by CA or by pin.
  const u = new URL(URL_);
  const body = JSON.stringify({ enrollment_secret: secret, hostname: HOSTNAME, macs, csr_pem: csrPem });
  const opts = {
    method: 'POST',
    hostname: u.hostname, port: u.port || 443, path: u.pathname,
    headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) },
  };
  if (CA_PATH) { opts.ca = fs.readFileSync(CA_PATH); opts.rejectUnauthorized = true; }
  else         { opts.rejectUnauthorized = false; }   // pin-checked below instead

  const req = https.request(opts, (res) => {
    // Pin verification: compare the presented leaf fingerprint before trusting.
    if (PIN) {
      const want = PIN.replace(/^sha256:/i, '').replace(/:/g, '').toLowerCase();
      const got  = (res.socket.getPeerCertificate().fingerprint256 || '').replace(/:/g, '').toLowerCase();
      if (!got || got !== want) {
        console.error(`error: server certificate pin mismatch (got ${got || 'none'})`);
        res.destroy(); process.exit(1);
      }
    }
    let data = '';
    res.on('data', c => data += c);
    res.on('end', () => {
      if (res.statusCode !== 200) { console.error(`registration failed: HTTP ${res.statusCode} ${data}`); process.exit(1); }
      let r; try { r = JSON.parse(data); } catch { console.error('malformed response'); process.exit(1); }
      if (!r.ca_cert || !r.client_cert || !r.node_uid) { console.error('incomplete response'); process.exit(1); }
      // 4. Install the CA and issued client certificate.
      fs.writeFileSync(path.join(TLS_DIR, 'ca.crt'), r.ca_cert);
      fs.writeFileSync(path.join(TLS_DIR, 'node.crt'), r.client_cert);
      console.log(`registered as ${r.node_uid}; installed ca.crt + node.crt in ${TLS_DIR} (cert valid ~${r.cert_days} days). Keep node.key private; move to the polling port next.`);
    });
  });
  req.on('error', (e) => { console.error('registration request error:', e.message); process.exit(1); });
  req.write(body); req.end();
} finally {
  try { fs.rmSync(csrPath, { force: true }); } catch { /* ignore */ }
}
