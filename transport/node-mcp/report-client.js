import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import https from 'node:https';

const [ , , taskId, status, file ] = process.argv;
const findings = fs.readFileSync(file, 'utf8');
const NODE_ID = process.env.NODE_ID || os.hostname();
// Default to the Ubuntu layout; the Windows installer overrides via MCP_TLS_DIR.
const TLS_DIR = process.env.MCP_TLS_DIR || '/etc/openclaw/mcp-tls';
const REPORT_INGEST_TOKEN = fs.readFileSync(path.join(TLS_DIR, 'report-ingest.token'), 'utf8').trim();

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
  hostname: '<ORCHESTRATOR_IP>',
  port: 8770,
  path: '/mcp',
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
