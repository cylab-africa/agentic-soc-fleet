// One-time Elastic setup for the case dispatcher and report-sink (v0.2).
//
// Creates (or updates) the fleet's Kibana role and service user, invalidates
// that user's old API keys, and grants a new key. The key is printed to stdout
// in its encoded form; nothing else is printed there.
//
// Kibana records the key's owner as the author of every case comment, so the
// fleet's comments appear under its own user. List that user in the SIEM AI
// investigator's ANALYST_IGNORE_USERS so they are never read as analyst
// decisions.
//
// Input: one JSON object on stdin, so no credential appears on a command line
// or in the environment:
//   { "elastic_url", "kibana_url", "space" (optional), "ca" (optional path),
//     "insecure" (optional bool), "username", "password",
//     "user" (default svc-fleet-report-sink), "role" (default fleet_case_dispatch),
//     "key_name" (default fleet-case-dispatch) }
// The superuser password is used for these calls only and is never written.
// The service user gets a fresh random password that is used once, to grant
// the key, and discarded.
//
// Privileges: read on the Security alerts indices; Kibana Security Cases "all"
// (adding comments needs it; on a Basic license narrower sub-feature
// privileges were refused with HTTP 403 in the SIEM investigator's testing) and
// Security "read".

import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import { randomBytes } from 'node:crypto';

const input = JSON.parse(fs.readFileSync(0, 'utf8'));
const ES  = String(input.elastic_url || '').replace(/\/+$/, '');
const KB  = String(input.kibana_url || '').replace(/\/+$/, '');
const USER = input.user || 'svc-fleet-report-sink';
const ROLE = input.role || 'fleet_case_dispatch';
const KEY_NAME = input.key_name || 'fleet-case-dispatch';
const SPACES = input.space ? [input.space] : ['*'];
if (!ES || !KB || !input.username || !input.password) {
  console.error('elastic-setup: elastic_url, kibana_url, username and password are required');
  process.exit(2);
}
const AUTH = 'Basic ' + Buffer.from(`${input.username}:${input.password}`).toString('base64');
const agentOpts = {};
if (input.ca) agentOpts.ca = fs.readFileSync(input.ca);
if (input.insecure) agentOpts.rejectUnauthorized = false;
const AGENT = new https.Agent(agentOpts);

function call(base, method, p, body) {
  const u = new URL(base + p);
  const data = body === undefined ? null : JSON.stringify(body);
  const mod = u.protocol === 'http:' ? http : https;
  return new Promise((resolve, reject) => {
    const req = mod.request(u, {
      method, agent: u.protocol === 'https:' ? AGENT : undefined, timeout: 30000,
      headers: { Authorization: AUTH, 'kbn-xsrf': 'true',
                 ...(data ? { 'Content-Type': 'application/json',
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

// Feature IDs change between Kibana versions (securitySolutionCasesV3, siemV2
// on 8.19); pick the newest of each family the cluster reports.
function newest(ids, re) {
  return ids.filter(i => re.test(i))
    .sort((a, b) => Number((b.match(/V(\d+)$/) || [, 1])[1]) - Number((a.match(/V(\d+)$/) || [, 1])[1]))[0];
}

async function main() {
  const ids = ((await call(KB, 'GET', '/api/features')) || []).map(f => f.id);
  const cases = newest(ids, /^securitySolutionCases(V\d+)?$/);
  const siem  = newest(ids, /^siem(V\d+)?$/);
  if (!cases || !siem) throw new Error(`Kibana reports no Security Cases / Security feature (found: ${ids.join(', ')})`);
  await call(KB, 'PUT', `/api/security/role/${encodeURIComponent(ROLE)}`, {
    elasticsearch: { cluster: [], indices: [{
      names: ['.alerts-security.alerts-*', '.internal.alerts-security.alerts-*'],
      privileges: ['read'] }] },
    kibana: [{ base: [], feature: { [cases]: ['all'], [siem]: ['read'] }, spaces: SPACES }],
  });
  console.error(`role ${ROLE} (Kibana features ${cases}: all, ${siem}: read; spaces ${SPACES.join(',')})`);
  const password = randomBytes(32).toString('base64url');
  await call(ES, 'PUT', `/_security/user/${encodeURIComponent(USER)}`, {
    password, roles: [ROLE], full_name: 'Agentic SOC Fleet (case dispatch and report-sink)' });
  const old = await call(ES, 'DELETE', '/_security/api_key', { username: USER });
  console.error(`user ${USER}; invalidated ${old?.invalidated_api_keys?.length || 0} old key(s)`);
  const key = await call(ES, 'POST', '/_security/api_key/grant', {
    grant_type: 'password', username: USER, password, api_key: { name: KEY_NAME } });
  if (!key?.encoded) throw new Error('grant returned no key');
  process.stdout.write(key.encoded + '\n');
}

main().catch((e) => { console.error(`elastic-setup failed: ${e.message}`); process.exit(1); });
