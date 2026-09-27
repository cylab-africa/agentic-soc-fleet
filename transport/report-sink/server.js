import express from 'express';
import fs from 'node:fs';
import https from 'node:https';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport }
  from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { z } from 'zod';

const TOKEN = process.env.REPORT_INGEST_TOKEN;
const SPOOL = process.env.REPORT_SPOOL || '/var/lib/openclaw/reports';
fs.mkdirSync(SPOOL, { recursive: true });

function createMcpServer() {
  const mcp = new McpServer({ name: 'report-sink', version: '1.0.0' });

  mcp.tool(
    'submit_report',
    'Submit a completed investigation report to the orchestrator.',
    {
      task_id:   z.string(),
      node_id:   z.string(),
      status:    z.string(),   // complete | escalation | failed
      findings:  z.string(),   // the report body
    },
    async ({ task_id, node_id, status, findings }) => {
      const rec = { task_id, node_id, status, findings,
                    received: new Date().toISOString() };
      fs.writeFileSync(`${SPOOL}/${task_id}.json`,
                       JSON.stringify(rec, null, 2));
      return { content: [{ type: 'text',
               text: `stored ${task_id}` }] };
    }
  );

  return mcp;
}

const app = express();
app.use(express.json());
app.use((req, res, next) => {
  const auth = req.header('authorization') || '';
  if (auth !== `Bearer ${TOKEN}`) return res.sendStatus(401);
  next();
});
app.all('/mcp', async (req, res) => {
  try {
    const mcp = createMcpServer();
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
    res.on('close', () => { transport.close(); mcp.close(); });
    await mcp.connect(transport);
    await transport.handleRequest(req, res, req.body);
  } catch (err) {
    console.error('MCP request error:', err);
    if (!res.headersSent) {
      res.status(500).json({ jsonrpc: '2.0',
        error: { code: -32603, message: 'Internal server error' }, id: null });
    }
  }
});
https.createServer({
  key:  fs.readFileSync('/etc/openclaw/mcp-tls/orchestrator.key'),
  cert: fs.readFileSync('/etc/openclaw/mcp-tls/orchestrator.crt'),
  ca:   fs.readFileSync('/etc/openclaw/mcp-tls/ca.crt'),
  requestCert: true, rejectUnauthorized: true,
}, app).listen(8770, () => console.log('report-sink on :8770'));
