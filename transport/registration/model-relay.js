// Model relay: nodes make their model calls through the orchestrator, so no
// node holds a model provider's API key (v0.4).
//
// A node whose LLM_BACKEND is "fleet" posts each model step to the poll
// server's /model route over the same mutual-TLS channel it polls on: the
// node is identified by its client certificate, as on /poll, and a node
// removed from the fleet (or re-enrolled) can no longer use the model. The
// orchestrator calls the provider with the relay's settings and key
// (/etc/agentic-fleet/model-relay.env and secrets/model-relay.key, written by
// install-orchestrator.sh) and returns only the result: tool calls, text and
// token counts. The node never sees the key, the provider URL or any other
// node's traffic.
//
// Unless LLM_PLACEHOLDERS=false in model-relay.env, internal IP addresses
// (INTERNAL_IP_RANGES, or private ranges) and the fleet's host names (and
// names under INTERNAL_DOMAIN_SUFFIXES) go to the provider as tokens (IP_1,
// HOST_2) and come back as the real values in the reply and in tool-call
// arguments, as in the SIEM AI investigator. One mapping per node, kept while
// the node keeps calling, so a value keeps its token through an investigation.
//
// Request:  { system: string, user: string | string[], tools: [{name,
//             description, parameters}], force?: boolean }
// Response: { calls: [{name, args}], text, tokens, cacheRead, cacheWrite }

import fs from 'node:fs';
import net from 'node:net';
import { modelSettings, callModel } from '../node/model.js';

export const RELAY_FILE = process.env.MODEL_RELAY_FILE || '/etc/agentic-fleet/model-relay.env';
export const RELAY_KEY_FILE = process.env.MODEL_RELAY_KEY_FILE || '/etc/agentic-fleet/secrets/model-relay.key';
const MAX_SYSTEM = 200000;          // characters
const MAX_USER = 600000;
const MAX_TOOLS = 100;
const SEE_LOG = '; details are in the orchestrator\'s log (journalctl -u agentic-fleet-poll)';

export function readEnv(file) {
  let text;
  try { text = fs.readFileSync(file, 'utf8'); } catch { return null; }
  const out = {};
  for (const line of text.split('\n')) {
    const m = line.match(/^\s*([A-Z][A-Z0-9_]*)=(.*)$/);
    if (m) out[m[1]] = m[2].trim().replace(/^["']|["']$/g, '');
  }
  return out;
}

// The relay's model settings, or null when this orchestrator relays no model.
// Read on every request, so a changed model or key applies without a restart.
export function relaySettings(file = RELAY_FILE, keyFile = RELAY_KEY_FILE) {
  const cfg = readEnv(file);
  if (!cfg || !cfg.LLM_BACKEND || /^(fleet)$/i.test(cfg.LLM_BACKEND)) return null;
  const readSecret = () => { try { return fs.readFileSync(keyFile, 'utf8').trim() || null; } catch { return null; } };
  const S = modelSettings(cfg, readSecret);
  S.placeholders = /^(1|on|true|yes)$/i.test(String(cfg.LLM_PLACEHOLDERS || 'true').trim());
  S.internalRanges = String(cfg.INTERNAL_IP_RANGES || '').split(/[,\s]+/).filter(Boolean);
  S.internalSuffixes = String(cfg.INTERNAL_DOMAIN_SUFFIXES || '').split(/[,\s]+/).filter(Boolean)
    .map(s => s.toLowerCase().replace(/^\.+|\.+$/g, ''));
  return S;
}

// ------------------------------------------------------------------ placeholders

const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const IPV4 = /(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.]*\d)/g;
const IPV6 = /(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])/g;
// Matches both flat tokens (IP_1, HOST_2) and subnet-preserving IPv4 tokens
// (IP_1_5, where 1 is the masked /24 and 5 is the real host octet).
const TOKEN = /\bIP_\d+(?:_\d+)?\b|\bHOST_\d+\b/gi;

export class Placeholders {
  constructor(ranges = [], suffixes = [], opts = {}) {
    this.valueOf = new Map(); this.tokenOf = new Map(); this.n = { IP: 0, HOST: 0 };
    this.hosts = new Set(); this.hostCanon = new Map(); this.suffixes = suffixes; this.pattern = null;
    // Subnet-preserving mode (opt-in): IPv4 addresses in the same /24 keep a
    // shared token prefix (IP_<net>_<host>), so the model can still reason about
    // "same subnet" while the real network prefix stays hidden. Off by default,
    // so the fleet's flat IP_n behavior and its tests are unchanged.
    this.subnet = !!opts.subnet; this.net24 = new Map(); this.netSeq = 0;
    this.block = new net.BlockList();
    this.ranges = ranges.length > 0;
    for (const r of ranges) {
      const [addr, bits] = r.split('/');
      const type = net.isIPv6(addr) ? 'ipv6' : 'ipv4';
      if (net.isIP(addr)) this.block.addSubnet(addr, Number(bits ?? (type === 'ipv6' ? 128 : 32)), type);
    }
  }
  // Token for an in-scope IP: subnet-preserving for IPv4 when enabled, else flat.
  maskIp(value) {
    if (this.subnet && net.isIP(value) === 4) {
      const key = `IP:${value}`;
      if (this.tokenOf.has(key)) return this.tokenOf.get(key);
      const o = value.split('.');
      const net24 = o.slice(0, 3).join('.');
      if (!this.net24.has(net24)) this.net24.set(net24, ++this.netSeq);
      const tok = `IP_${this.net24.get(net24)}_${o[3]}`;
      this.tokenOf.set(key, tok); this.valueOf.set(tok, value);
      return tok;
    }
    return this.token('IP', value);
  }
  addHosts(names) {
    for (const n of names || []) {
      const s = String(n || '').trim();
      if (s.length >= 3 && !net.isIP(s)) {
        for (const name of [s, s.split('.')[0]]) {
          this.hosts.add(name);
          const key = name.toLowerCase();
          // Keep the spelling the host was registered with. Masking is
          // case-insensitive, so without this the first match (for example
          // "Kali" in "Kali Linux") would become every later unmask value and
          // a literal path like /home/kali/... would come back capitalized.
          if (!this.hostCanon.has(key)) this.hostCanon.set(key, name);
        }
        this.pattern = null;
      }
    }
  }
  token(kind, value) {
    const key = `${kind}:${kind === 'HOST' ? value.toLowerCase() : value}`;
    if (!this.tokenOf.has(key)) { this.n[kind]++; const tok = `${kind}_${this.n[kind]}`; this.tokenOf.set(key, tok); this.valueOf.set(tok, value); }
    return this.tokenOf.get(key);
  }
  internal(ip) {
    const type = net.isIP(ip) === 6 ? 'ipv6' : net.isIP(ip) === 4 ? 'ipv4' : null;
    if (!type) return false;
    if (this.ranges) return this.block.check(ip, type);
    if (type === 'ipv4') {
      const [a, b] = ip.split('.').map(Number);
      return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254);
    }
    return /^f[cd]/i.test(ip) || /^fe80/i.test(ip);
  }
  mask(text) {
    if (typeof text !== 'string' || !text) return text;
    text = text.replace(IPV4, m => (this.internal(m) ? this.maskIp(m) : m));
    text = text.replace(IPV6, m => (this.internal(m) ? this.maskIp(m) : m));
    if (this.pattern === null) {
      const alts = [...this.hosts].sort((a, b) => b.length - a.length).map(esc);
      if (this.suffixes.length) alts.unshift(`[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\\.[A-Za-z0-9-]+)*\\.(?:${this.suffixes.map(esc).join('|')})`);
      this.pattern = alts.length ? new RegExp(`(?<![\\w.@-])(?:${alts.join('|')})(?![\\w-]|\\.\\w)`, 'gi') : false;
    }
    return this.pattern ? text.replace(this.pattern, m => this.token('HOST', this.hostCanon.get(m.toLowerCase()) || m)) : text;
  }
  maskPrompt(p) { return Array.isArray(p) ? p.map(x => this.mask(x)) : this.mask(p); }
  unmask(v) {
    if (typeof v === 'string') return v.replace(TOKEN, m => this.valueOf.get(m.toUpperCase()) ?? m);
    if (Array.isArray(v)) return v.map(x => this.unmask(x));
    if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, this.unmask(x)]));
    return v;
  }
}

// What is wrong with a node's request, or null.
export function checkRequest(b) {
  if (!b || typeof b !== 'object') return 'the body must be a JSON object';
  if (typeof b.system !== 'string' || b.system.length > MAX_SYSTEM) return `system must be a string of at most ${MAX_SYSTEM} characters`;
  const parts = Array.isArray(b.user) ? b.user : [b.user];
  if (!parts.length || parts.length > 8 || parts.some(p => typeof p !== 'string')) return 'user must be a string or a list of up to 8 strings';
  if (parts.reduce((n, p) => n + p.length, 0) > MAX_USER) return `user must be at most ${MAX_USER} characters`;
  if (!Array.isArray(b.tools) || b.tools.length > MAX_TOOLS) return `tools must be a list of at most ${MAX_TOOLS}`;
  for (const t of b.tools) {
    if (!t || typeof t.name !== 'string' || !/^[A-Za-z0-9_.-]{1,64}$/.test(t.name)) return 'every tool needs a name';
    if (typeof t.description !== 'string' || typeof t.parameters !== 'object' || t.parameters === null) return `tool ${t.name} needs a description and parameters`;
  }
  if (b.force !== undefined && typeof b.force !== 'boolean') return 'force must be true or false';
  return null;
}

// Daily token counts in memory only (tests, or a relay without fleet.db).
export function memoryUsage() {
  const used = new Map();
  let current = '';
  return {
    reserve(uid, day, tokens, limit) {
      if (day !== current) { used.clear(); current = day; }
      const n = used.get(uid) || 0, ok = n + tokens <= limit;
      if (ok) used.set(uid, n + tokens);
      return { ok, used: n };
    },
    adjust(uid, day, delta) { if (day === current) used.set(uid, Math.max(0, (used.get(uid) || 0) + delta)); },
  };
}

// A handler for one node's request. deps: settings() -> settings or null;
// call(settings, system, user, tools, force) -> reply; log(line).
// fleetNames() -> every enrolled node's host name, for placeholders.
export function makeRelay({ settings = relaySettings, call = callModel, perNode = 2, log = console.log,
                            fleetNames = () => [], activeUids = null, idleMs = 3600000,
                            callsPerMin = Number(process.env.RELAY_CALLS_PER_MIN) || 30,
                            promptCharsPerMin = Number(process.env.RELAY_PROMPT_CHARS_PER_MIN) || 4_000_000,
                            tokensPerDay = Number(process.env.RELAY_TOKENS_PER_DAY) || 5_000_000,
                            maxMapTokens = Number(process.env.RELAY_MAX_MAP_TOKENS) || 5000,
                            maxNodes = 500, now = () => Date.now(),
                            usageStore = memoryUsage() } = {}) {   // the poll server passes one kept in fleet.db
  const busy = new Map();
  const maps = new Map();       // uid -> { ph, used }: one mapping per node while it keeps calling
  const usage = new Map();      // uid -> { calls:[ts], chars:[[ts,n]], used }
  const unsettled = new Map();  // uid -> [[day, delta]]: corrections the store has not taken yet
  const dayKey = (t) => new Date(t).toISOString().slice(0, 10);
  // Drop per-node state for nodes no longer enrolled (a removed or re-enrolled
  // node keeps nothing), expire idle placeholder maps, and bound how many nodes
  // are tracked (oldest-used evicted first) so uid churn cannot grow memory.
  function sweep(t) {
    if (activeUids) {
      const live = new Set(activeUids());
      for (const m of [maps, usage]) for (const k of [...m.keys()]) if (!live.has(k)) m.delete(k);
    }
    for (const [k, v] of maps) if (t - v.used > idleMs) maps.delete(k);
    while (usage.size > maxNodes) {
      let oldest = null, oldestT = Infinity;
      for (const [k, v] of usage) if ((v.used || 0) < oldestT) { oldestT = v.used || 0; oldest = k; }
      if (oldest == null) break;
      usage.delete(oldest); maps.delete(oldest);
    }
  }
  // Corrections go to the store at once. One it cannot take is kept and tried
  // again before the node's next call, which is refused while it still fails.
  function settle(uid) {
    const list = unsettled.get(uid);
    while (list?.length) { usageStore.adjust(uid, ...list[0]); list.shift(); }
    unsettled.delete(uid);
  }
  function correct(uid, day, delta) {
    if (!delta) return;
    unsettled.set(uid, [...(unsettled.get(uid) || []), [day, delta]]);
    try { settle(uid); } catch (e) { log(`model relay: cannot record the usage of ${uid}: ${e.message}`); }
  }
  return async function relay(uid, host, body) {
    let S;
    try { S = settings(); } catch (e) {
      log(`model relay misconfigured: ${e.message}`);
      return { status: 503, json: { error: `the model relay is misconfigured${SEE_LOG}` } };
    }
    if (!S) return { status: 503, json: { error: 'this orchestrator relays no model: set the node\'s own model (LLM_BACKEND) or enable the relay with install-orchestrator.sh' } };
    const problem = checkRequest(body);
    if (problem) return { status: 400, json: { error: problem } };
    const started = now();
    sweep(started);
    if ((busy.get(uid) || 0) >= perNode) return { status: 429, json: { error: `at most ${perNode} model calls at a time per node` }, headers: { 'Retry-After': '5' } };

    // Per-node rate and budget, so a compromised node cannot use the
    // orchestrator as an unbounded model proxy. Sliding 60s windows for call
    // and prompt-character rate; the per-day token budget is taken from the
    // usage store before the call and corrected after it.
    const today = dayKey(started);
    const u = usage.get(uid) || { calls: [], chars: [], used: started };
    u.used = started;
    const minAgo = started - 60000;
    u.calls = u.calls.filter((ts) => ts > minAgo);
    u.chars = u.chars.filter(([ts]) => ts > minAgo);
    usage.set(uid, u);
    const promptChars = (typeof body.system === 'string' ? body.system.length : 0)
      + (Array.isArray(body.user) ? body.user.join('').length : String(body.user || '').length);
    const charsInWindow = u.chars.reduce((s, [, n]) => s + n, 0);
    const toMidnight = Math.max(1, Math.ceil((Date.parse(dayKey(started) + 'T23:59:59.999Z') - started) / 1000));
    let over = null;
    if (u.calls.length >= callsPerMin) over = { error: `rate limit: at most ${callsPerMin} model calls a minute per node`, retry: 60 };
    else if (charsInWindow + promptChars > promptCharsPerMin) over = { error: 'rate limit: prompt-character budget a minute per node exceeded', retry: 60 };
    // The most this call can be expected to cost: its prompt and a full reply
    const reserved = Math.ceil(promptChars / 4) + (Number(S.max_tokens) || 0);
    if (!over) {
      try {
        settle(uid);
        const got = usageStore.reserve(uid, today, reserved, tokensPerDay);
        if (!got.ok) over = { error: `daily token budget (${tokensPerDay}) reached for this node (${got.used} used, this call may need ${reserved})`, retry: toMidnight };
      } catch (e) {
        // Without a working count the budget cannot be enforced, so make no call
        log(`model relay: the usage records of ${uid} do not work: ${e.message}`);
        return { status: 503, json: { error: `the model relay cannot use its usage records${SEE_LOG}` } };
      }
    }
    if (over) { log(`model ${uid} (${host}) throttled: ${over.error}`); return { status: 429, json: { error: over.error }, headers: { 'Retry-After': String(over.retry) } }; }

    busy.set(uid, (busy.get(uid) || 0) + 1);
    u.calls.push(started); u.chars.push([started, promptChars]);
    let ph = null;
    if (S.placeholders) {
      const m = maps.get(uid);
      // Rebuild the map when it is idle OR has grown past the cap, so a node
      // cannot grow it without bound by sending many unique addresses/names.
      if (!m || started - m.used > idleMs || m.ph.tokenOf.size > maxMapTokens) {
        ph = new Placeholders(S.internalRanges || [], S.internalSuffixes || []);
        ph.addHosts([host, ...fleetNames()]);
        maps.set(uid, { ph, used: started });
      } else { ph = m.ph; m.used = started; }
    }
    try {
      let r = await call(S, ph ? ph.mask(body.system) : body.system, ph ? ph.maskPrompt(body.user) : body.user,
                         body.tools, body.force !== false);
      if (ph) r = { ...r, text: ph.unmask(r.text), calls: r.calls.map(c => ({ ...c, args: ph.unmask(c.args) })) };
      // A reply that reports no count keeps the reservation as its cost
      if (Number(r.tokens) > 0) correct(uid, today, Number(r.tokens) - reserved);
      log(`model ${uid} (${host}) ${S.backend}/${S.model}: ${r.tokens} tokens (cache read ${r.cacheRead || 0}, ` +
          `written ${r.cacheWrite || 0}), ${r.calls.length} calls, ${Math.round((Date.now() - started) / 1000)} s`);
      return { status: 200, json: { calls: r.calls, text: r.text, tokens: r.tokens, cacheRead: r.cacheRead || 0,
                                    cacheWrite: r.cacheWrite || 0, model: S.model } };
    } catch (e) {
      // The full message, never the key (post() does not echo headers), goes to
      // the log here. It can hold the provider's address and account details,
      // so the node gets only what kind of failure it was.
      const msg = String(e && e.message ? e.message : e).replace(/\s+/g, ' ').slice(0, 400);
      log(`model ${uid} (${host}) failed: ${msg}`);
      // Refused or never reached: nothing to pay. After a time-out or an unusable
      // reply the provider may still charge, so the reservation stays.
      if (/returned HTTP|could not be reached/.test(String(e?.safe || ''))) correct(uid, today, -reserved);
      return { status: 502, json: { error: `${e?.safe || 'the model call failed'}${SEE_LOG}` } };
    } finally {
      busy.set(uid, busy.get(uid) - 1);
    }
  };
}
