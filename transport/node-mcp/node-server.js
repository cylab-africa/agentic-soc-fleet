import express from 'express';
import { spawn, execFileSync } from 'node:child_process';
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
let OPENCLAW_BIN = '<OPENCLAW_BINARY_PATH>';
if (OPENCLAW_BIN.startsWith('<')) {
  // Unsubstituted install placeholder (e.g. node-server.js was copied verbatim
  // rather than templated by the installer). Fall back to resolving `openclaw`
  // from PATH so the server still works instead of dying with spawn ENOENT.
  try {
    const list = process.platform === 'win32'
      ? execFileSync('where', ['openclaw'], { encoding: 'utf8' })
      : execFileSync('/bin/sh', ['-c', 'command -v openclaw'], { encoding: 'utf8' });
    const lines = list.split(/\r?\n/).map(s => s.trim()).filter(Boolean);
    // Prefer an executable form resolveLauncher() understands (.cmd/.bat/.exe).
    OPENCLAW_BIN = lines.find(l => /\.(cmd|bat|exe)$/i.test(l)) || lines[0];
    console.error(`OPENCLAW_BIN was not substituted at install; resolved from PATH: ${OPENCLAW_BIN}`);
  } catch (err) {
    console.error('OPENCLAW_BIN is unsubstituted and `openclaw` was not found on PATH:', err.message);
  }
}
// Platform paths. The Windows installer sets these via the service environment;
// defaults are platform-aware so the server still resolves sane paths if the
// env is missing (e.g. a verbatim-copied deployment on Windows).
const WIN = process.platform === 'win32';
const PROGRAMDATA = process.env.ProgramData || 'C:\\ProgramData';
const TLS_DIR = process.env.MCP_TLS_DIR
  || (WIN ? path.join(PROGRAMDATA, 'openclaw', 'mcp-tls') : '/etc/openclaw/mcp-tls');
const SPOOL_DIR = process.env.TASK_SPOOL_DIR
  || (WIN ? path.join(PROGRAMDATA, 'openclaw', 'spool') : '/tmp');

function resolveLauncher() {
  // Linux/macOS: OPENCLAW_BIN is a real binary; spawn it directly.
  // Windows: `Get-Command openclaw` resolves to one of the npm shims
  // (.cmd/.bat/.ps1), and Node refuses to spawn() any of those directly (throws
  // spawn EFTYPE/EINVAL since the CVE-2024-27980 fix). Running it through a
  // shell is not an option here because the directive is multi-line with shell
  // metacharacters. So we parse the shim for its Node CLI entry (.js) and spawn
  // THAT via this Node runtime: no shell, and the directive still passes as a
  // clean argv element.
  if (/\.(cmd|bat|ps1)$/i.test(OPENCLAW_BIN)) {
    try {
      const shim = fs.readFileSync(OPENCLAW_BIN, 'utf8');
      // The shim invokes `<base>/.../<entry>.(mjs|cjs|js)`, where <base> is
      // `%dp0%`/`%~dp0` (.cmd/.bat) or `$basedir` (.ps1). Collect JS entry
      // tokens and prefer the CLI entry (under bin/ or node_modules/), then
      // resolve relative to the shim's own directory.
      const cand = [...shim.matchAll(/[^"'\s()]+?\.(?:c|m)?js\b/gi)].map(x => x[0]);
      let rel = cand.find(c => /(^|[\\/])bin[\\/]/i.test(c) || /node_modules/i.test(c))
             || cand[0];
      if (rel) {
        rel = rel.replace(/^(\$basedir|%~?dp0%?)[\\/]*/i, '').replace(/^["'\\/]+/, '');
        const js = path.isAbsolute(rel)
          ? rel : path.join(path.dirname(OPENCLAW_BIN), rel);
        if (fs.existsSync(js)) return { cmd: process.execPath, pre: [js] };
      }
      console.error(`Could not resolve a Node CLI entry from shim ${OPENCLAW_BIN}; `
        + `spawning it directly will fail. Set OPENCLAW_BIN to the real .exe or CLI .js.`);
    } catch (err) {
      console.error(`Failed to read OpenClaw shim ${OPENCLAW_BIN}:`, err);
    }
  }
  return { cmd: OPENCLAW_BIN, pre: [] };
}

function runInvestigation(taskId, directive) {
  // Forward the directive into the local OpenClaw agent session.
  // The agent loads sys-guard-triage, escalates autonomously, compiles
  // a report, then calls report-client.js (see below). Redirect the
  // agent's own stdout/stderr to a log file — without this, a task
  // that fails after being 'accepted' fails silently with no trace.
  const logFd = fs.openSync(path.join(SPOOL_DIR, `${taskId}.spawn.log`), 'a');
  const { cmd, pre } = resolveLauncher();
  const p = spawn(cmd, [...pre, 'agent','--agent','main','-m',
    `ORCHESTRATOR DIRECTIVE (task ${taskId}):\n${directive}\n\n` +
    `When your report is complete, run: node ` +
    `${path.join(__dirname, 'report-client.js')} ` +
    `${taskId} complete ${path.join(SPOOL_DIR, `${taskId}.txt`)} ${TLS_DIR}`],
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
