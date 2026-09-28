import express from 'express';
import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import fs from 'node:fs'; import https from 'node:https';
import path from 'node:path';
import os from 'node:os';
import { fileURLToPath } from 'node:url';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport }
  from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { z } from 'zod';

const TOKEN = process.env.CLIENT_INVOKE_TOKEN;
const NODE_ID = process.env.NODE_ID || os.hostname();
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const OPENCLAW_BIN = '<OPENCLAW_BINARY_PATH>';
// Platform paths. Default to the Ubuntu layout; the Windows installer overrides
// both via the service environment (e.g. C:\ProgramData\openclaw\mcp-tls).
const TLS_DIR = process.env.MCP_TLS_DIR || '/etc/openclaw/mcp-tls';
const SPOOL_DIR = process.env.TASK_SPOOL_DIR || '/tmp';

function runInvestigation(taskId, directive) {
  // Forward the directive into the local OpenClaw agent session.
  // The agent loads sys-guard-triage, escalates autonomously, compiles
  // a report, then calls report-client.js (see below). Redirect the
  // agent's own stdout/stderr to a log file — without this, a task
  // that fails after being 'accepted' fails silently with no trace.
  const logFd = fs.openSync(path.join(SPOOL_DIR, `${taskId}.spawn.log`), 'a');
  const p = spawn(OPENCLAW_BIN, ['agent','--agent','main','-m',
    `ORCHESTRATOR DIRECTIVE (task ${taskId}):\n${directive}\n\n` +
    `When your report is complete, run: node ` +
    `${path.join(__dirname, 'report-client.js')} ` +
    `${taskId} complete ${path.join(SPOOL_DIR, `${taskId}.txt`)}`],
    { detached: true, stdio: ['ignore', logFd, logFd] });
  p.on('error', (err) => {
    console.error(`Failed to spawn openclaw agent for task ${taskId}:`, err);
  });
  p.unref();
}

function createMcpServer() {
  const mcp = new McpServer({ name: 'sys-guard-node', version: '1.0.0' });

  mcp.tool('investigate',
    'Run a defensive investigation described by the directive.',
    { directive: z.string() },
    async ({ directive }) => {
      const taskId = `task-${randomUUID().slice(0,8)}`;
      runInvestigation(taskId, directive);
      return { content: [{ type: 'text',
        text: JSON.stringify({ task_id: taskId, status: 'accepted' }) }] };
    });

  mcp.tool('remediate',
    'Execute authorized remediation. Gated — orchestrator must enable.',
    { task_id: z.string(), directive: z.string() },
    async ({ task_id, directive }) => {
      runInvestigation(task_id, 'AUTHORIZED REMEDIATION: ' + directive);
      return { content: [{ type:'text',
        text: JSON.stringify({ task_id, status:'accepted' }) }] };
    });

  return mcp;
}

const app = express();
app.use(express.json());
app.use((req,res,next)=>{
  if ((req.header('authorization')||'') !== `Bearer ${TOKEN}`)
    return res.sendStatus(401);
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
const server = https.createServer({
  key:  fs.readFileSync(path.join(TLS_DIR, 'node.key')),
  cert: fs.readFileSync(path.join(TLS_DIR, 'node.crt')),
  ca:   fs.readFileSync(path.join(TLS_DIR, 'ca.crt')),
  requestCert: true, rejectUnauthorized: false,
}, app);

server.on('tlsClientError', (err, tlsSocket) => {
  console.error('TLS client error:', err.message,
    'remote:', tlsSocket?.remoteAddress);
});

server.listen(8771, () => console.log('sys-guard-node on :8771'));
