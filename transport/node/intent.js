// Structured remediation intents (design recs #1–#3; argument types extended
// in policy version 3).
//
// Remediation is expressed as a closed-vocabulary structured intent, never a
// shell string, so adjudication and execution never parse shell syntax. This
// module validates an intent against the policy's arg schema and computes a
// canonical digest that approvals bind to. It is the only place arguments are
// validated (transport/windows/exec-core.psm1 mirrors it for Windows nodes,
// and the SIEM AI Assistant checks the same types before writing a request).

import crypto from 'node:crypto';
import net from 'node:net';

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

const str = (v, max = 4096) => typeof v === 'string' && v.length > 0 && v.length <= max;
// Printable ASCII only: no control characters (newlines included), no Unicode
// lookalikes, nothing a tool could read as more than one value.
const ascii = (v) => /^[\x20-\x7e]*$/.test(v);

function ipnet(v) {
  if (!str(v, 64) || !ascii(v)) return false;
  const [ip, len, ...rest] = v.split('/');
  if (rest.length) return false;
  const fam = net.isIP(ip);
  if (!fam || ip.includes('%')) return false;                    // no IPv6 zone ids
  if (fam === 4 && !/^(\d{1,3}\.){3}\d{1,3}$/.test(ip)) return false;
  if (len === undefined) return true;
  if (!/^\d{1,3}$/.test(len)) return false;
  return +len >= (fam === 4 ? 8 : 16) && +len <= (fam === 4 ? 32 : 128);   // no /0-style blanket blocks
}

// Argument validators keyed by the policy's type names. Each returns true/false.
// A type ending in "?" may be left out; when given it must validate.
export const TYPES = {
  ipv4:   v => typeof v === 'string' && /^(\d{1,3}\.){3}\d{1,3}$/.test(v) &&
               v.split('.').every(o => +o >= 0 && +o <= 255),
  // IPv4 or IPv6 address, or a CIDR range of either (prefix at least /8 or /16)
  ipnet,
  int:    v => Number.isInteger(v) && v >= 0,
  pid:    v => Number.isInteger(v) && v > 1 && v <= 4194304,
  bool:   v => v === true || v === false,
  // A name of a service, unit or similar: no leading dash or dot, so no tool
  // can read it as an option or a relative path
  token:  v => typeof v === 'string' && /^[A-Za-z0-9_][A-Za-z0-9._@-]{0,63}$/.test(v),
  // A local account (Linux, macOS, Windows): letters, digits, . _ -; 64 at most
  username: v => typeof v === 'string' && /^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$/.test(v) && !/^\.+$/.test(v),
  // UTC ISO 8601 as Elastic records process.start: 2026-12-10T08:39:14Z or with .fff
  timestamp: v => typeof v === 'string' && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,9})?Z$/.test(v) &&
                  !Number.isNaN(Date.parse(v)),
  sha256: v => typeof v === 'string' && /^[0-9a-fA-F]{64}$/.test(v),
  // OpenSSH key fingerprint: SHA256:<43 base64 characters>
  fingerprint: v => typeof v === 'string' && /^SHA256:[A-Za-z0-9+/]{43}$/.test(v),
  // A DNS name with at least two labels; ASCII only (punycode for IDNs)
  domain: v => typeof v === 'string' && v.length <= 253 &&
               /^(?=[A-Za-z0-9])([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z][A-Za-z0-9-]{0,61}[A-Za-z0-9]$/.test(v),
  // A launchd label (reverse-DNS style)
  label:  v => typeof v === 'string' && /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(v),
  // A scheduled task: a Windows task path (\Folder\Name) or a systemd timer
  taskname: v => typeof v === 'string' && v.length <= 256 && ascii(v) &&
                 /^(\\[A-Za-z0-9 ._()-]{1,128})+$|^[A-Za-z0-9_][A-Za-z0-9._@-]{0,120}\.timer$/.test(v) &&
                 !/(^|\\)\.\.?(\\|$)/.test(v),
  // A Windows registry value name or a startup-folder file name
  entryname: v => typeof v === 'string' && /^[A-Za-z0-9_][A-Za-z0-9 ._()@{}-]{0,254}$/.test(v) && !/\.\./.test(v),
  // An evidence record: the id of the request that made the change (rem-...)
  evidence: v => typeof v === 'string' && /^rem-[A-Za-z0-9-]{8,64}$/.test(v),
  abspath:v => typeof v === 'string' && /^\/[\x20-\x7e]{1,4095}$/.test(v) && !v.split('/').includes('..') &&
               !v.split('/').includes('.') && !v.includes('//'),
  winpath:v => typeof v === 'string' && /^[A-Za-z]:\\[\x20-\x7e]{1,4093}$/.test(v) && !/(^|\\)\.\.?(\\|$)/.test(v) &&
               !/[<>"|?*]/.test(v.slice(2)) && !v.includes('\\\\'),
  // A file on any platform: abspath (Linux, macOS) or winpath (Windows)
  filepath: v => TYPES.abspath(v) || TYPES.winpath(v),
  // "host:port,host:port" (up to 32; may be empty): a name, an IPv4 address
  // or an [IPv6] address, and a port 1-65535. Containment's allowlist, and the
  // protected endpoints the orchestrator adds to block_ip and block_domain.
  endpoints: v => typeof v === 'string' && v.length <= 4096 && (v === '' || v.split(',').length <= 32 &&
               v.split(',').every(e => {
                 const m = /^(\[[0-9A-Fa-f:.]{2,45}\]|[A-Za-z0-9][A-Za-z0-9.-]{0,252}):(\d{1,5})$/.exec(e);
                 return m && +m[2] >= 1 && +m[2] <= 65535;
               })),
};

// enum:a,b,c (optionally ending in ?)
export function checkType(spec, val) {
  const s = String(spec).replace(/\?$/, '');
  if (s.startsWith('enum:')) return typeof val === 'string' && s.slice(5).split(',').includes(val);
  const f = TYPES[s];
  return f ? f(val) : false;
}

export const isOptional = (spec) => String(spec).endsWith('?');

export const EXEC_MODES = ['live', 'dry-run'];

// Validate the intent's shape and args against the policy. Returns
// { ok, error? }. Unknown op or any missing/extra/ill-typed arg fails closed.
export function validateIntent(intent, policy) {
  if (!intent || typeof intent !== 'object') return { ok: false, error: 'intent not an object' };
  const { op, args } = intent;
  if (typeof op !== 'string' || !policy.ops || !Object.hasOwn(policy.ops, op))
    return { ok: false, error: `unknown op: ${op}` };
  if (typeof intent.task_id !== 'string' || !/^[A-Za-z0-9._:-]{1,128}$/.test(intent.task_id))
    return { ok: false, error: 'missing task_id' };
  if (typeof intent.nonce !== 'string' || intent.nonce.length < 8) return { ok: false, error: 'missing/short nonce' };
  // The orchestrator's execution mode, signed with the rest of the intent.
  // Missing (an older orchestrator) means dry-run.
  if (intent.mode !== undefined && !EXEC_MODES.includes(intent.mode)) return { ok: false, error: 'bad mode' };
  const schema = policy.ops[op].args || {};
  if (args !== undefined && (args === null || typeof args !== 'object' || Array.isArray(args)))
    return { ok: false, error: 'args must be an object' };
  const a = args || {};
  for (const k of Object.keys(a)) if (!Object.hasOwn(schema, k)) return { ok: false, error: `unexpected arg: ${k}` };
  for (const [k, spec] of Object.entries(schema)) {
    if (!Object.hasOwn(a, k)) {
      if (isOptional(spec)) continue;
      return { ok: false, error: `missing arg: ${k}` };
    }
    if (!checkType(spec, a[k])) return { ok: false, error: `bad arg ${k} (expected ${String(spec).replace(/\?$/, '')})` };
  }
  return { ok: true };
}
