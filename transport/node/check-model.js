// Check that this node's model answers with a tool call, using the same
// settings and code as the investigation loop. Used by the node installers;
// operators can run it after changing the model settings:
//   sudo node /opt/agentic-fleet/check-model.js
// Exit codes: 0 tool call received, 1 settings or connection error,
// 3 the model replied without a tool call.

import fs from 'node:fs';
import path from 'node:path';
import { modelSettings, callModel } from './model.js';

function readEnvFile(p) {
  const out = {};
  let t; try { t = fs.readFileSync(p, 'utf8'); } catch { return out; }
  for (const line of t.split('\n')) {
    const m = /^\s*([A-Z][A-Z0-9_]*)\s*=\s*(.*?)\s*$/.exec(line);
    if (m) out[m[1]] = m[2].replace(/^(['"])(.*)\1$/, '$2');
  }
  return out;
}

const cfg = readEnvFile(process.env.FLEET_NODE_ENV || '/etc/agentic-fleet/node.env');
const SECRETS = process.env.FLEET_SECRETS_DIR || '/etc/agentic-fleet/secrets';
const readSecret = (n) => { try { return fs.readFileSync(path.join(SECRETS, n), 'utf8').trim() || null; } catch { return null; } };
try {
  const S = modelSettings(cfg, readSecret, { tlsDir: process.env.MCP_TLS_DIR || path.join(path.dirname(SECRETS), 'mcp-tls') });
  S.timeout = Math.min(S.timeout, 180);
  const ping = { name: 'ping', description: 'Confirms that tool calling works.',
                 parameters: { type: 'object', properties: { ok: { type: 'boolean' } } } };
  const r = await callModel(S, 'Reply only by calling the ping tool.', 'Call ping with ok=true.', [ping]);
  if (r.calls.some(c => c.name === 'ping')) { console.log(`model ${S.backend}/${S.model} answered with a tool call`); process.exit(0); }
  console.log(`model ${S.backend}/${S.model} answered without a tool call; investigations need a model with tool calling`);
  process.exit(3);
} catch (e) {
  console.error(`model check failed: ${e.message}`);
  process.exit(1);
}
