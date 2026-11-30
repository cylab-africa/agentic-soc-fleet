// Shared pieces of the Linux and macOS collection tools: argument checks
// against each tool's declaration, command execution without a shell, and
// small file helpers. Every tool is read-only.

import fs from 'node:fs';
import crypto from 'node:crypto';
import { execFile } from 'node:child_process';

export const S_TIME = { type: 'string', description: 'UTC time, ISO 8601 (e.g. 2026-11-28T14:05:00Z)' };
export const S_LIMIT = { type: 'integer', description: 'Maximum rows (default 50, at most 200)' };

// Run a fixed program with an argument array (no shell, so nothing in an
// argument is ever interpreted). Resolves { code, stdout, stderr }; a missing
// program rejects with a clear message.
export function run(cmd, args, { timeout = 30000, maxBuffer = 32 * 1024 * 1024, env } = {}) {
  return new Promise((resolve, reject) => {
    execFile(cmd, args, { timeout, maxBuffer, encoding: 'utf8', env: env || { ...process.env, LC_ALL: 'C', TZ: 'UTC' } },
      (err, stdout, stderr) => {
        if (err && err.code === 'ENOENT') return reject(new Error(`${cmd} is not installed on this host`));
        if (err && err.killed) return reject(new Error(`${cmd} timed out`));
        if (err && typeof err.code !== 'number') return reject(new Error(`${cmd} failed: ${err.message}`));
        resolve({ code: err ? err.code : 0, stdout: stdout || '', stderr: stderr || '' });
      });
  });
}

export function utc(d) {
  if (d == null || d === '') return '';
  const t = d instanceof Date ? d : new Date(d);
  return Number.isNaN(t.getTime()) ? String(d) : t.toISOString().replace(/\.\d{3}Z$/, 'Z');
}

export function readText(path, max = 4 * 1024 * 1024) {
  try {
    const fd = fs.openSync(path, 'r');
    try {
      const st = fs.fstatSync(fd);
      const size = Math.min(st.size || max, max);
      const buf = Buffer.alloc(size);
      const n = fs.readSync(fd, buf, 0, size, Math.max(0, (st.size || 0) - size));
      return buf.subarray(0, n).toString('utf8');
    } finally { fs.closeSync(fd); }
  } catch { return null; }
}

export function sha256File(path, limit = 512 * 1024 * 1024) {
  const st = fs.statSync(path);
  if (!st.isFile()) return '';
  if (st.size > limit) return 'not computed (over 512 MB)';
  return crypto.createHash('sha256').update(fs.readFileSync(path)).digest('hex');
}

// Shell-style wildcard (* ?) to a case-insensitive RegExp.
export function globRe(g) {
  return new RegExp('^' + String(g).split('').map(c => c === '*' ? '.*' : c === '?' ? '.' : c.replace(/[\\^$.+()|{}[\]]/g, '\\$&')).join('') + '$', 'i');
}

export function users() {
  const map = new Map();
  for (const line of (readText('/etc/passwd') || '').split('\n')) {
    const f = line.split(':');
    if (f.length >= 7) map.set(Number(f[2]), { name: f[0], uid: Number(f[2]), gid: Number(f[3]), home: f[5], shell: f[6] });
  }
  return map;
}

function parseTime(s, name) {
  const t = new Date(/[zZ]|[+-]\d\d:?\d\d$/.test(s) ? s : s + 'Z');
  if (Number.isNaN(t.getTime())) throw new Error(`${name} is not an ISO 8601 time: '${s}'`);
  return t;
}

// Check a call's arguments against the tool's declaration and return a
// normalized copy. Unknown arguments and wrong types throw: the call does not
// run. pathRe validates arguments named path or directory.
export function checkArgs(tool, raw, { maxRows = 200, pathRe }) {
  const props = tool.parameters.properties || {};
  const input = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
  if ('_invalid' in input) throw new Error('arguments were not valid JSON');
  const out = {};
  for (const [k, v0] of Object.entries(input)) {
    if (!(k in props)) throw new Error(`unexpected argument '${k}'`);
    let v = v0;
    if (v == null || v === '') continue;
    const spec = props[k];
    if (spec.type === 'string') {
      v = String(v);
      if (v.length > 1024) throw new Error(`argument '${k}' is too long`);
      if (v.includes('\0')) throw new Error(`argument '${k}' contains a NUL character`);
      if (spec.enum) {
        const m = spec.enum.find(e => e.toLowerCase() === v.toLowerCase());
        if (!m) throw new Error(`argument '${k}' must be one of: ${spec.enum.join(', ')}`);
        v = m;
      }
    } else if (spec.type === 'integer') {
      const n = Number(v);
      if (!Number.isInteger(n) || n < 0) throw new Error(`argument '${k}' must be a non-negative integer`);
      v = n;
    } else if (spec.type === 'boolean') {
      if (typeof v !== 'boolean') {
        if (/^(true|1|yes)$/i.test(String(v))) v = true;
        else if (/^(false|0|no)$/i.test(String(v))) v = false;
        else throw new Error(`argument '${k}' must be true or false`);
      }
    } else if (spec.type === 'array') {
      const items = Array.isArray(v) ? v : [v];
      if (items.length > 20) throw new Error(`argument '${k}' takes at most 20 values`);
      v = items.map(i => { const s = String(i); if (s.length > 256 || s.includes('\0')) throw new Error(`argument '${k}' has an invalid value`); return s; });
    }
    out[k] = v;
  }
  for (const r of tool.parameters.required || []) if (!(r in out)) throw new Error(`missing argument '${r}'`);
  if ('start' in props) {
    out.end = 'end' in out ? parseTime(out.end, 'end') : new Date();
    out.start = 'start' in out ? parseTime(out.start, 'start') : new Date(out.end.getTime() - 24 * 3600e3);
    if (out.start >= out.end) throw new Error('start must be before end');
  }
  out.limit = Math.max(1, Math.min(out.limit ?? 50, maxRows));
  for (const p of ['path', 'directory']) {
    if (p in out && !(pathRe.test(out[p]) && !out[p].split('/').includes('..'))) {
      throw new Error(`argument '${p}' must be an absolute path such as /var/tmp, without '..'`);
    }
  }
  for (const p of ['remote_address', 'source_ip']) {
    if (p in out && !/^[0-9.]+$|^[0-9a-fA-F:]+$/.test(out[p])) throw new Error(`argument '${p}' must be an IP address`);
  }
  return out;
}

// Files under a directory changed in a window, newest first (shared by both
// platforms). Stops after 100,000 entries or depth 8.
export function recentFiles(a) {
  let st;
  try { st = fs.statSync(a.directory); } catch { throw new Error(`directory not found: ${a.directory}`); }
  if (!st.isDirectory()) throw new Error(`not a directory: ${a.directory}`);
  const re = a.pattern ? globRe(a.pattern) : null;
  const hits = [];
  let seen = 0;
  const walk = (dir, depth) => {
    let ents;
    try { ents = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const e of ents) {
      if (++seen > 100000) return;
      const p = dir === '/' ? `/${e.name}` : `${dir}/${e.name}`;
      if (e.isDirectory()) { if (depth < 8 && !p.startsWith('/proc') && !p.startsWith('/sys')) walk(p, depth + 1); continue; }
      if (!e.isFile() || (re && !re.test(e.name))) continue;
      let s; try { s = fs.lstatSync(p); } catch { continue; }
      const t = s.ctimeMs > s.mtimeMs ? s.ctimeMs : s.mtimeMs;
      if (t >= a.start.getTime() && t <= a.end.getTime()) hits.push({ p, s, t });
    }
  };
  walk(a.directory, 0);
  return hits.sort((x, y) => y.t - x.t).map(({ p, s }) => ({
    path: p, size: s.size, mode: (s.mode & 0o7777).toString(8), uid: s.uid,
    modified_utc: utc(s.mtime), changed_utc: utc(s.ctime) }));
}
