// MCP tool-description pin check (design rec #6).
//
// Calls tools/list on an MCP endpoint and compares the advertised tool
// name/description/inputSchema hashes against a pinned manifest. --write
// records the current hashes as the pin (do this once, at registration, after
// reviewing the descriptions); without it, any drift is reported and the exit
// code is non-zero, so a scheduled run surfaces a rug-pull. Read-only to the
// MCP server.
//
// Usage:
//   node pin-check.js --url https://host:port/mcp --token-file <f> --pin <manifest.json> \
//     [--ca ca.crt --cert c.crt --key k.key] [--write]

import fs from 'node:fs';
import https from 'node:https';
import { buildManifest, compareManifest } from '../common/mcp-pin.js';

function arg(name, def) {
  const i = process.argv.indexOf(`--${name}`);
  return i !== -1 && process.argv[i + 1] ? process.argv[i + 1] : def;
}
const URL_  = arg('url', process.env.MCP_URL);
const TOKENF = arg('token-file', process.env.MCP_TOKEN_FILE);
const PIN   = arg('pin', null);
const WRITE = process.argv.includes('--write');
const CA = arg('ca', null), CERT = arg('cert', null), KEY = arg('key', null);

if (!URL_ || !PIN) { console.error('usage: pin-check.js --url <mcp> --pin <manifest.json> [--token-file f] [--ca/--cert/--key] [--write]'); process.exit(2); }

function listTools() {
  return new Promise((resolve, reject) => {
    const body = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' });
    const u = new URL(URL_);
    const opts = { method: 'POST', hostname: u.hostname, port: u.port, path: u.pathname,
      headers: { 'Content-Type': 'application/json', 'Accept': 'application/json, text/event-stream',
                 'Content-Length': Buffer.byteLength(body) } };
    if (TOKENF) opts.headers.Authorization = `Bearer ${fs.readFileSync(TOKENF, 'utf8').trim()}`;
    if (CA) opts.ca = fs.readFileSync(CA);
    if (CERT) opts.cert = fs.readFileSync(CERT);
    if (KEY) opts.key = fs.readFileSync(KEY);
    const req = https.request(opts, (r) => {
      let d = ''; r.on('data', c => d += c);
      r.on('end', () => {
        // tolerate an SSE "data: {...}" framing or a plain JSON body
        const line = d.split('\n').find(l => l.startsWith('data:')) || d;
        try { resolve(JSON.parse(line.replace(/^data:\s*/, '')).result.tools); }
        catch (e) { reject(new Error(`unparseable tools/list: ${e.message}`)); }
      });
    });
    req.on('error', reject); req.write(body); req.end();
  });
}

const current = buildManifest(await listTools());
if (WRITE) {
  fs.writeFileSync(PIN, JSON.stringify(current, null, 2));
  console.log(`pinned ${Object.keys(current).length} tool(s) -> ${PIN}`);
  process.exit(0);
}
let pinned; try { pinned = JSON.parse(fs.readFileSync(PIN, 'utf8')); }
catch (e) { console.error(`pin manifest unreadable (${e.message}); run once with --write to create it`); process.exit(2); }
const cmp = compareManifest(pinned, current);
if (cmp.ok) { console.log(`pin OK: ${Object.keys(pinned).length} tool(s) unchanged`); process.exit(0); }
console.error(`PIN DRIFT: added=${cmp.added} removed=${cmp.removed} changed=${cmp.changed}`);
console.error('A tool description/schema changed since it was pinned — review before trusting this server.');
process.exit(1);
