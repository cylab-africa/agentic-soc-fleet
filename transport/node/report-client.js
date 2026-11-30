import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import https from 'node:https';

const [ , , taskId, status, file, tlsDirArg ] = process.argv;
const findings = fs.readFileSync(file, 'utf8');
const NODE_ID = process.env.NODE_ID || os.hostname();
// report-client is launched by the agent/gateway, which does not inherit the
// node-server service environment, so MCP_TLS_DIR may be unset here. Prefer an
// explicit TLS dir passed as argv (node-server knows it), then the env var,
// then a platform-aware default — never the bare Ubuntu path on Windows (that
// resolves to C:\etc\agentic-fleet\mcp-tls and the token read fails).
const DEFAULT_TLS_DIR = process.platform === 'win32'
  ? path.join(process.env.ProgramData || 'C:\\ProgramData', 'agentic-fleet', 'mcp-tls')
  : '/etc/agentic-fleet/mcp-tls';
const TLS_DIR = tlsDirArg || process.env.MCP_TLS_DIR || DEFAULT_TLS_DIR;
const REPORT_INGEST_TOKEN = fs.readFileSync(path.join(TLS_DIR, 'report-ingest.token'), 'utf8').trim();
// The report sink: REPORT_URL from the node's settings (v0.2 installers set
// it), else the address an older installer substituted into this file.
const REPORT_URL = new URL(process.env.REPORT_URL || 'https://<ORCHESTRATOR_IP>:8770/mcp');

const payload = JSON.stringify({
  jsonrpc: '2.0',
  id: 1,
  method: 'tools/call',
  params: {
    name: 'submit_report',
    arguments: { task_id: taskId, node_id: NODE_ID, status, findings },
  },
});

const req = https.request({
  hostname: REPORT_URL.hostname,
  port: Number(REPORT_URL.port) || 443,
  path: REPORT_URL.pathname,
  method: 'POST',
  headers: {
    'Content-Type': 'application/json',
    'Accept': 'application/json, text/event-stream',
    'Authorization': `Bearer ${REPORT_INGEST_TOKEN}`,
    'Content-Length': Buffer.byteLength(payload),
  },
  ca:   fs.readFileSync(path.join(TLS_DIR, 'ca.crt')),
  cert: fs.readFileSync(path.join(TLS_DIR, 'node.crt')),
  key:  fs.readFileSync(path.join(TLS_DIR, 'node.key')),
}, (res) => {
  let body = '';
  res.on('data', (chunk) => { body += chunk; });
  res.on('end', () => {
    if (res.statusCode >= 200 && res.statusCode < 300) {
      console.log(`Report submitted for ${taskId}`);
    } else {
      console.error(`submit_report failed for ${taskId}: HTTP ${res.statusCode} ${body}`);
      process.exit(1);
    }
  });
});
req.on('error', (err) => {
  console.error(`submit_report request error for ${taskId}:`, err);
  process.exit(1);
});
req.write(payload);
req.end();
