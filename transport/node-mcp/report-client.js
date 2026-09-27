import fs from 'node:fs';
import os from 'node:os';
import https from 'node:https';

const [ , , taskId, status, file ] = process.argv;
const findings = fs.readFileSync(file, 'utf8');
const NODE_ID = process.env.NODE_ID || os.hostname();
const REPORT_INGEST_TOKEN = fs.readFileSync('/etc/openclaw/mcp-tls/report-ingest.token', 'utf8').trim();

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
  ca:   fs.readFileSync('/etc/openclaw/mcp-tls/ca.crt'),
  cert: fs.readFileSync('/etc/openclaw/mcp-tls/node.crt'),
  key:  fs.readFileSync('/etc/openclaw/mcp-tls/node.key'),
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
