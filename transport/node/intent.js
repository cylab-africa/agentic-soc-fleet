// Structured remediation intents (v0.2, recs #1–#3).
//
// Remediation is expressed as a closed-vocabulary structured intent, never a
// shell string, so adjudication and execution never parse shell syntax. This
// module validates an intent against the policy's arg schema and computes a
// canonical digest that approvals bind to.

import crypto from 'node:crypto';

// Deterministic serialisation (sorted keys), so the digest is stable regardless
// of property order in the received JSON.
export function canonical(v) {
  if (Array.isArray(v)) return '[' + v.map(canonical).join(',') + ']';
  if (v && typeof v === 'object')
    return '{' + Object.keys(v).sort().map(k => JSON.stringify(k) + ':' + canonical(v[k])).join(',') + '}';
  return JSON.stringify(v);
}

export function digest(intent) {
  return crypto.createHash('sha256').update(canonical(intent)).digest('hex');
}

// Argument validators keyed by the policy's type names. Each returns true/false.
const TYPES = {
  ipv4:   v => typeof v === 'string' && /^(\d{1,3}\.){3}\d{1,3}$/.test(v) &&
               v.split('.').every(o => +o >= 0 && +o <= 255),
  int:    v => Number.isInteger(v) && v >= 0,
  token:  v => typeof v === 'string' && /^[A-Za-z0-9._-]{1,64}$/.test(v),
  abspath:v => typeof v === 'string' && /^\/[^\0]{1,4096}$/.test(v) && !v.split('/').includes('..'),
  winpath:v => typeof v === 'string' && /^[A-Za-z]:\\[^\0]{1,4096}$/.test(v) && !/(^|\\)\.\.(\\|$)/.test(v),
  // "host:port,host:port" (up to 32; may be empty): a name, an IPv4 address
  // or an [IPv6] address, and a port 1-65535. Containment's allowlist.
  endpoints: v => typeof v === 'string' && v.length <= 4096 && (v === '' || v.split(',').length <= 32 &&
               v.split(',').every(e => {
                 const m = /^(\[[0-9A-Fa-f:.]{2,45}\]|[A-Za-z0-9][A-Za-z0-9.-]{0,252}):(\d{1,5})$/.exec(e);
                 return m && +m[2] >= 1 && +m[2] <= 65535;
               })),
};
// enum:a,b,c
function checkType(spec, val) {
  if (spec.startsWith('enum:')) return spec.slice(5).split(',').includes(val);
  const f = TYPES[spec];
  return f ? f(val) : false;
}

// Validate the intent's shape and args against the policy. Returns
// { ok, error? }. Unknown op or any missing/extra/ill-typed arg fails closed.
export function validateIntent(intent, policy) {
  if (!intent || typeof intent !== 'object') return { ok: false, error: 'intent not an object' };
  const { op, args } = intent;
  if (typeof op !== 'string' || !policy.ops[op]) return { ok: false, error: `unknown op: ${op}` };
  if (typeof intent.task_id !== 'string' || !intent.task_id) return { ok: false, error: 'missing task_id' };
  if (typeof intent.nonce !== 'string' || intent.nonce.length < 8) return { ok: false, error: 'missing/short nonce' };
  const schema = policy.ops[op].args || {};
  const a = args && typeof args === 'object' ? args : {};
  for (const k of Object.keys(a)) if (!(k in schema)) return { ok: false, error: `unexpected arg: ${k}` };
  for (const [k, spec] of Object.entries(schema)) {
    if (!(k in a)) return { ok: false, error: `missing arg: ${k}` };
    if (!checkType(spec, a[k])) return { ok: false, error: `bad arg ${k} (expected ${spec})` };
  }
  return { ok: true };
}
