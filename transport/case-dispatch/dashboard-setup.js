// One-time Elastic setup for the node-report dashboards (orchestrator
// installer). docs/10-report-dashboards.md describes the same steps by hand.
//
//   1. Installs the index template agentic-soc-reports (mappings for the
//      fields the report sink ships, including attack.*).
//   2. Invalidates earlier keys named agentic-soc-dashboard-ingest and creates
//      a new API key limited to writing agentic-soc-reports* (the role in
//      deploy/config/dashboard-ingest.role.json): no read of any SIEM index,
//      no cluster privileges.
//   3. Imports the "SIEM AI Reports" dashboard into Kibana: triage reports,
//      escalated investigations and node reports, with their saved searches and
//      data views (overwriting earlier copies of these objects only; the
//      triage and investigation searches are the investigator's own, same IDs).
//
// The key is printed to stdout in its encoded form; nothing else is printed
// there. Messages go to stderr.
//
// Input: one JSON object on stdin, so no credential appears on a command line
// or in the environment:
//   { "elastic_url", "kibana_url", "space" (optional), "ca" (optional path),
//     "insecure" (optional bool), "username", "password", "config_dir"
//     (the deploy/config folder), "new_key" (default true: false skips step 2
//     and prints nothing) }

import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import https from 'node:https';
import { randomBytes } from 'node:crypto';

const KEY_NAME = 'agentic-soc-dashboard-ingest';
const TEMPLATE = 'agentic-soc-reports';

const input = JSON.parse(fs.readFileSync(0, 'utf8'));
const ES = String(input.elastic_url || '').replace(/\/+$/, '');
const KB = String(input.kibana_url || '').replace(/\/+$/, '');
const CFG = String(input.config_dir || '');
if (!ES || !KB || !input.username || !input.password || !CFG) {
  console.error('dashboard-setup: elastic_url, kibana_url, username, password and config_dir are required');
  process.exit(2);
}
const AUTH = 'Basic ' + Buffer.from(`${input.username}:${input.password}`).toString('base64');
const agentOpts = {};
if (input.ca) agentOpts.ca = fs.readFileSync(input.ca);
if (input.insecure) agentOpts.rejectUnauthorized = false;
const AGENT = new https.Agent(agentOpts);
const SPACE_PREFIX = input.space ? `/s/${encodeURIComponent(input.space)}` : '';

function call(base, method, p, body, { raw, contentType } = {}) {
  const u = new URL(base + p);
  const data = raw ?? (body === undefined ? null : JSON.stringify(body));
  const mod = u.protocol === 'http:' ? http : https;
  return new Promise((resolve, reject) => {
    const req = mod.request(u, {
      method, agent: u.protocol === 'https:' ? AGENT : undefined, timeout: 60000,
      headers: { Authorization: AUTH, 'kbn-xsrf': 'true',
                 ...(data ? { 'Content-Type': contentType || 'application/json',
                              'Content-Length': Buffer.byteLength(data) } : {}) },
    }, (res) => {
      let buf = ''; res.setEncoding('utf8');
      res.on('data', c => buf += c);
      res.on('end', () => {
        if (res.statusCode < 200 || res.statusCode >= 300)
          return reject(new Error(`${method} ${u.pathname} -> HTTP ${res.statusCode}: ${buf.slice(0, 300)}`));
        try { resolve(buf ? JSON.parse(buf) : null); } catch { resolve(null); }
      });
    });
    req.on('timeout', () => req.destroy(new Error(`${method} ${u.pathname} timed out`)));
    req.on('error', reject);
    if (data) req.write(data);
    req.end();
  });
}

const readJson = (name) => JSON.parse(fs.readFileSync(path.join(CFG, name), 'utf8'));

async function main() {
  // 1. index template
  await call(ES, 'PUT', `/_index_template/${TEMPLATE}`, readJson('agentic-soc-reports.index-template.json'));
  console.error(`index template ${TEMPLATE}`);

  // 2. write-only ingest key
  let encoded = null;
  if (input.new_key !== false) {
    const old = await call(ES, 'DELETE', '/_security/api_key', { name: KEY_NAME });
    const key = await call(ES, 'POST', '/_security/api_key', {
      name: KEY_NAME,
      role_descriptors: { agentic_soc_dashboard_ingest: readJson('dashboard-ingest.role.json') },
      metadata: { application: 'agentic-soc-fleet', purpose: 'report-sink dashboard shipping' },
    });
    if (!key?.encoded) throw new Error('the API key request returned no key');
    encoded = key.encoded;
    console.error(`API key ${KEY_NAME} (write agentic-soc-reports* only); invalidated ` +
                  `${old?.invalidated_api_keys?.length || 0} old key(s)`);
  }

  // 3. Kibana saved objects (multipart upload of the NDJSON)
  const ndjson = fs.readFileSync(path.join(CFG, 'kibana-siem-ai-reports.dashboard.ndjson'), 'utf8');
  const boundary = `----agentic${randomBytes(12).toString('hex')}`;
  const form = `--${boundary}\r\nContent-Disposition: form-data; name="file"; ` +
               `filename="kibana-siem-ai-reports.dashboard.ndjson"\r\n` +
               `Content-Type: application/ndjson\r\n\r\n${ndjson}\r\n--${boundary}--\r\n`;
  const r = await call(KB, 'POST', `${SPACE_PREFIX}/api/saved_objects/_import?overwrite=true`, undefined,
                       { raw: form, contentType: `multipart/form-data; boundary=${boundary}` });
  if (!r?.success) throw new Error(`Kibana import reported errors: ${JSON.stringify(r?.errors || r).slice(0, 400)}`);
  console.error(`Kibana: imported ${r.successCount} object(s) (SIEM AI Reports dashboard, its saved searches and data views)` +
                (input.space ? ` into space ${input.space}` : ''));

  if (encoded) process.stdout.write(encoded + '\n');
}

main().catch((e) => { console.error(`dashboard-setup failed: ${e.message}`); process.exit(1); });
