// Placeholders for sensitive values in calls to a hosted model: internal IP
// addresses, host names and user names become tokens (IP_1, HOST_2, USER_3) and
// come back as the real values in the reply. Passwords in command lines are
// replaced for good. Shared by the model relay, the report sink's ATT&CK
// mapping and the pentest agent; siem_common.py does the same for the SIEM AI
// investigator and chat.

import net from 'node:net';

// Accounts that identify nobody, and words that are often read as a name.
// Generic English words that appear in ordinary text and must never be
// rewritten as a user name. Account names (root, administrator, admin, kali,
// postgres, ...) are NOT here: once one is recognized as an account in the
// data, it is masked like any other user name. A word that is part of the
// instructions is filtered out separately in learnUsers().
const GENERIC_WORDS = new Set(('the and for from not with was has are this that any name names '
  + 'user users username account accounts password login logon owner host hosts invalid anonymous '
  + 'authority builtin malicious benign suspicious inconclusive false_positive verdict summary severity '
  + 'confidence evidence finding findings report alert alerts event events process query true false '
  + 'yes none null unknown test default public shared all everyone service services local network '
  + 'localservice networkservice system list man mail news games sync backup proxy bin sys').split(' '));
const NAME = '([A-Za-z_][\\w.-]{1,62}[\\w])';
const USER_PATTERNS = [
  new RegExp(`(?:^|[\\s"'=:,(])/(?:home|Users)/${NAME}(?=[/\\s"',:;)]|$)`, 'gm'),                       // home folders
  /\b[A-Za-z]:\\{1,2}Users\\{1,2}([^\\/:*?"<>|\r\n,;]{3,64}?)(?=\\|["',;\r\n]|$)/gm,
  new RegExp(`(?<![\\w\\\\:.-])(?!HK(?:LM|CU|U|CR|CC)\\\\)[A-Z][A-Z0-9-]{1,14}\\\\{1,2}${NAME}(?![\\w\\\\.])`, 'g'),   // DOMAIN\name
  new RegExp(`\\b(?:user(?:[ _.]?name)?|ruser|logname|login|acct|account|owner|(?:target|subject)_?user(?:_?name)?)["']?\\s*[=:]\\s*[\\["']{0,2}${NAME}(?![\\w\\\\/])`, 'gi'),
  new RegExp(`\\b(?:for|by|of)\\s+(?:invalid\\s+|illegal\\s+)?user\\s+${NAME}`, 'gi'),                       // sshd, su, logind
  new RegExp(`\\b(?:password|publickey|keyboard-interactive(?:/pam)?)\\s+for\\s+${NAME}\\s+from\\b`, 'gi'),
  new RegExp(`\\b(?:uid|euid)=\\d+\\(${NAME}\\)`, 'g'),
  new RegExp(`^${NAME}:[^:\\s]*:\\d{4,}:\\d+:`, 'gm'),                                                     // passwd lines of people
  new RegExp(`(?<![\\w.@/-])${NAME}@(?:(?:\\d{1,3}\\.){3}\\d{1,3}|[A-Za-z][\\w-]*)(?=[:\\s"',]|$)`, 'gm'),      // name@host
];
const USER_COLUMN = /^(?:.*[._ ])?(?:user|username|user[._ ]name|account|owner|ruser)$/i;
const csvCells = (line) => [...line.matchAll(/"((?:[^"]|"")*)"(?:,|$)/g)].map((m) => m[1].replace(/""/g, '"'));

// User names mentioned in a tool result or log: table columns that hold them,
// and the usual forms in paths, logs and command output.
export function userNamesIn(text) {
  const s = String(text || ''), out = new Set();
  for (const re of USER_PATTERNS) for (const m of s.matchAll(re)) out.add(m[1].trim());
  let cols = null;
  for (const line of s.split('\n')) {
    if (!line.startsWith('"')) {
      cols = null;
      const d = /^ {2}([\w. ]+): (.+)$/.exec(line);                        // a digest: "  user: alice (12); bob (3)"
      if (d && USER_COLUMN.test(d[1])) for (const v of d[2].split('; ')) out.add(v.replace(/ \(\d+\)(?: \[\d+ distinct\])?$/, ''));
      continue;
    }
    const cells = csvCells(line);
    if (!cols) {
      const people = cells.some((c) => /^(?:shell|home|last_?logon|enabled|password_last_set)$/i.test(c));   // a list of accounts
      cols = cells.map((c, i) => (USER_COLUMN.test(c) || (people && /^name$/i.test(c)) ? i : -1)).filter((i) => i >= 0);
      continue;
    }
    for (const i of cols) if (cells[i]) out.add(cells[i]);
  }
  return [...out].map((n) => n.replace(/^.*\\/, '').trim()).filter((n) => /^[A-Za-z_][\w.@ -]{1,62}[\w.-]$/.test(n));
}

const VALUE = `("[^"\\r\\n]*"|'[^'\\r\\n]*'|[^\\s"';|&,)]+)`;
const PASSWORD_PATTERNS = [
  new RegExp(`((?<![\\w-])--?(?:password|passwd|passphrase|pass|pwd|secret|token|api[_-]?key)(?:=|\\s+))${VALUE}`, 'gi'),
  new RegExp(`((?<![\\w/])/(?:password|pass|pwd|p|rp):)${VALUE}`, 'gi'),
  new RegExp(`((?<![\\w-])[\\w.-]*(?:password|passwd|passphrase|secret|token|api_?key)["']?\\s*=\\s*)${VALUE}`, 'gi'),
  new RegExp(`(;\\s*pwd\\s*=\\s*)(?![/~.])${VALUE}`, 'gi'),
  new RegExp(`(["'](?:[\\w.-]*(?:password|passwd|passphrase|secret|token|api_?key))["']\\s*:\\s*)("[^"\\r\\n]*"|'[^'\\r\\n]*')`, 'gi'),
  /(\b[a-z][a-z0-9+.-]*:\/\/[^\s:/@"']{0,64}:)([^\s@/"']+)(?=@)/gi,                                         // scheme://user:password@host
  new RegExp(`(\\b(?:sshpass|nxc|netexec|crackmapexec|evil-winrm|psexec(?:64)?(?:\\.exe)?|plink(?:\\.exe)?|mysql|mysqldump)\\b[^\\r\\n;|]*?\\s-(?:p|pw)\\s*)${VALUE}`, 'gi'),
  new RegExp(`(\\bcurl\\b[^\\r\\n;|]*?\\s(?:-u|--user)[ =]?["']?[^\\s:"']{1,64}:)([^\\s"']+)`, 'gi'),
  new RegExp(`(\\bsmbclient\\b[^\\r\\n;|]*?\\s-U\\s*["']?[^\\s%"']{1,64}%)([^\\s"']+)`, 'gi'),
  new RegExp(`(\\bnet1?(?:\\.exe)?\\s+user\\s+(?!/)\\S+\\s+)(?!/)${VALUE}`, 'gi'),
  new RegExp(`(\\bConvertTo-SecureString\\s+(?:-String\\s+)?)("[^"\\r\\n]*"|'[^'\\r\\n]*')`, 'gi'),
  /(\bAuthorization["']?\s*[:=]\s*["']?(?:Basic|Bearer)\s+)([A-Za-z0-9+/=._~-]{6,})/gi,
];
// Not a password: a variable, a placeholder, a prompt for one, or plain data.
const NOT_SECRET = /^["']?(?:$|["']$|\$|%\w+%|<|\{|\*+|-|\[REDACTED|(?:true|false|null|none|yes|no|required|prompt|stdin|file|env|n\/a)["']?$)/i;

// Passwords in command lines and settings, replaced for good: the model never
// needs them, and a reply cannot carry one back into a report.
export function redactPasswords(text) {
  let s = String(text ?? '');
  for (const re of PASSWORD_PATTERNS) s = s.replace(re, (m, lead, value) => (NOT_SECRET.test(value) ? m : `${lead}[REDACTED]`));
  return s;
}

const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const IPV4 = /(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.]*\d)/g;
const IPV6 = /(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])/g;
// Matches both flat tokens (IP_1, HOST_2) and subnet-preserving IPv4 tokens
// (IP_1_5, where 1 is the masked /24 and 5 is the real host octet).
const TOKEN = /\bIP_\d+(?:_\d+)?\b|\b(?:HOST|USER)_\d+\b/gi;

export class Placeholders {
  constructor(ranges = [], suffixes = [], opts = {}) {
    this.valueOf = new Map(); this.tokenOf = new Map(); this.n = { IP: 0, HOST: 0, USER: 0 };
    this.users = new Set();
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
  // User names, in the spelling they were seen in: Linux account names and home
  // folders are case-sensitive, and a command must get back exactly what it had.
  addUsers(names) {
    for (const n of names || []) {
      const s = String(n || '').trim();
      if (s.length < 3 || s.length > 64 || net.isIP(s) || GENERIC_WORDS.has(s.toLowerCase()) || this.users.has(s)) continue;
      this.users.add(s); this.pattern = null;
    }
  }
  // Register the user names a prompt's data mentions. Words of the instructions
  // are never taken for names: an account called "verdict" must not rewrite them.
  learnUsers(text, instructions = '') {
    const found = userNamesIn(Array.isArray(text) ? text.join('\n') : text);
    if (!found.length) return;
    const words = new Set(String(instructions).toLowerCase().match(/[a-z](?:[\w.-]*\w)?/g) || []);
    this.addUsers(found.filter((n) => !words.has(n.toLowerCase())));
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
      const alts = [...this.hosts, ...this.users].sort((a, b) => b.length - a.length).map(esc);
      if (this.suffixes.length) alts.unshift(`[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\\.[A-Za-z0-9-]+)*\\.(?:${this.suffixes.map(esc).join('|')})`);
      this.pattern = alts.length ? new RegExp(`(?<![\\w.@-])(?:${alts.join('|')})(?![\\w-]|\\.\\w)`, 'gi') : false;
    }
    if (!this.pattern) return text;
    return text.replace(this.pattern, m => {
      const host = this.hostCanon.get(m.toLowerCase());
      if (host) return this.token('HOST', host);
      return this.token(this.users.has(m) || this.userSpelling(m) ? 'USER' : 'HOST', m);
    });
  }
  // The pattern ignores case: JSMITH is the user jsmith too (with its own token)
  userSpelling(m) { const l = m.toLowerCase(); for (const u of this.users) if (u.toLowerCase() === l) return true; return false; }
  maskPrompt(p) { return Array.isArray(p) ? p.map(x => this.mask(x)) : this.mask(p); }
  unmask(v) {
    if (typeof v === 'string') return v.replace(TOKEN, m => this.valueOf.get(m.toUpperCase()) ?? m);
    if (Array.isArray(v)) return v.map(x => this.unmask(x));
    if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, this.unmask(x)]));
    return v;
  }
}
