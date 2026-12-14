// Unprivileged client for the remediation executor service (design rec #2).
//
// Runs as <NODE_USER> (the agent's identity). It holds no key and cannot
// execute anything itself: it forwards an {intent, approval} minted by the
// orchestrator to the root/SYSTEM executor service and reports the verdict.
//
// Usage:
//   node exec-client.js --request <file>          # {"intent":{...},"approval":"<hex>"}
//   node exec-client.js --intent <file> --approval <hex>
//   [--endpoint <socket path | port>]  default /run/agentic-fleet-exec.sock (macOS: /var/run/agentic-fleet/exec.sock; Windows: 8774)
//
// Exit code is the service's code: 0 ok/dry-run; 2 usage; 3 DENY; 4 ASK;
// 5 bad approval; 6 replay; 7 execution error; 8 service unreachable.

import fs from 'node:fs';
import net from 'node:net';

function arg(name, def) {
  const i = process.argv.indexOf(`--${name}`);
  return i !== -1 && process.argv[i + 1] ? process.argv[i + 1] : def;
}
const ENDPOINT = arg('endpoint', process.env.EXEC_ENDPOINT || (process.platform === 'win32' ? '8774'
  : process.platform === 'darwin' ? '/var/run/agentic-fleet/exec.sock' : '/run/agentic-fleet-exec.sock'));

let req;
try {
  if (arg('request')) req = JSON.parse(fs.readFileSync(arg('request'), 'utf8'));
  else if (arg('intent') && arg('approval'))
    req = { intent: JSON.parse(fs.readFileSync(arg('intent'), 'utf8')), approval: arg('approval') };
  else throw new Error('usage: exec-client.js --request <file> | --intent <file> --approval <hex> [--endpoint e]');
} catch (e) { console.error(e.message); process.exit(2); }

const sock = /^\d+$/.test(ENDPOINT)
  ? net.connect({ host: '127.0.0.1', port: Number(ENDPOINT) })
  : net.connect(ENDPOINT);
let out = '';
sock.setTimeout(60000, () => { console.error('executor service timed out'); process.exit(8); });
sock.on('connect', () => sock.write(JSON.stringify(req) + '\n'));
sock.on('data', (d) => { out += d; });
sock.on('error', (e) => { console.error(`executor service unreachable at ${ENDPOINT}: ${e.message}`); process.exit(8); });
sock.on('end', () => {
  let r;
  try { r = JSON.parse(out.trim()); } catch { console.error(`bad response: ${out}`); process.exit(8); }
  (r.code === 0 ? console.log : console.error)(`${r.outcome}: ${r.message}`);
  process.exit(Number.isInteger(r.code) ? r.code : 8);
});
