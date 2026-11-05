// MCP tool-description pinning (v0.2, rec #6).
//
// MCP passes a server's tool names, descriptions, and input schemas into the
// client's model context, and nothing in the protocol stops a server from
// changing them after first use (a "rug-pull"). The v0.2 node-fetch poll path
// removes the inbound investigate MCP server entirely, but the orchestrator
// still speaks MCP to the report-sink (submit_report) and to any configured
// mcp.servers. Pin the hash of each advertised tool and alert on drift.

import crypto from 'node:crypto';

function canonical(v) {
  if (Array.isArray(v)) return '[' + v.map(canonical).join(',') + ']';
  if (v && typeof v === 'object')
    return '{' + Object.keys(v).sort().map(k => JSON.stringify(k) + ':' + canonical(v[k])).join(',') + '}';
  return JSON.stringify(v);
}

// Hash the trust-bearing fields of one tool definition.
export function toolHash(tool) {
  return crypto.createHash('sha256').update(canonical({
    name: tool.name,
    description: tool.description || '',
    inputSchema: tool.inputSchema || tool.input_schema || {},
  })).digest('hex');
}

// { toolName: hash } for a tools/list result (array of tools).
export function buildManifest(tools) {
  const m = {};
  for (const t of tools || []) m[t.name] = toolHash(t);
  return m;
}

// Compare a pinned manifest against the current one. ok=false on any drift.
export function compareManifest(pinned, current) {
  const added = [], removed = [], changed = [];
  for (const k of Object.keys(current)) if (!(k in pinned)) added.push(k);
  for (const k of Object.keys(pinned)) {
    if (!(k in current)) removed.push(k);
    else if (pinned[k] !== current[k]) changed.push(k);
  }
  return { ok: !added.length && !removed.length && !changed.length, added, removed, changed };
}
