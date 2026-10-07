// Shared OpenClaw launcher resolution (v0.2).
//
// Mirrors the v0.1 node-server logic: Node cannot spawn() a Windows .cmd/.bat/
// .ps1 npm shim directly (spawn EFTYPE/EINVAL since CVE-2024-27980), so when
// OPENCLAW_BIN is a shim we parse it for its Node CLI entry and run that via
// the current Node runtime. Also self-heals an unsubstituted placeholder by
// resolving `openclaw` from PATH.

import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

// Resolve a usable openclaw binary path. Falls back to PATH when the value is
// an unsubstituted install placeholder (e.g. a verbatim-copied deployment).
export function resolveOpenclawBin(bin) {
  if (bin && !bin.startsWith('<')) return bin;
  try {
    const list = process.platform === 'win32'
      ? execFileSync('where', ['openclaw'], { encoding: 'utf8' })
      : execFileSync('/bin/sh', ['-c', 'command -v openclaw'], { encoding: 'utf8' });
    const lines = list.split(/\r?\n/).map(s => s.trim()).filter(Boolean);
    return lines.find(l => /\.(cmd|bat|exe)$/i.test(l)) || lines[0] || 'openclaw';
  } catch { return 'openclaw'; }
}

// Given an openclaw binary/shim path, return { cmd, pre } to spawn: on a
// .cmd/.bat/.ps1 shim this is { process.execPath, [cli.js] }; otherwise the
// binary itself with no prefix args.
export function resolveLauncher(OPENCLAW_BIN) {
  if (/\.(cmd|bat|ps1)$/i.test(OPENCLAW_BIN)) {
    try {
      const shim = fs.readFileSync(OPENCLAW_BIN, 'utf8');
      const cand = [...shim.matchAll(/[^"'\s()]+?\.(?:c|m)?js\b/gi)].map(x => x[0]);
      let rel = cand.find(c => /(^|[\\/])bin[\\/]/i.test(c) || /node_modules/i.test(c)) || cand[0];
      if (rel) {
        rel = rel.replace(/^(\$basedir|%~?dp0%?)[\\/]*/i, '').replace(/^["'\\/]+/, '');
        const js = path.isAbsolute(rel) ? rel : path.join(path.dirname(OPENCLAW_BIN), rel);
        if (fs.existsSync(js)) return { cmd: process.execPath, pre: [js] };
      }
      console.error(`Could not resolve a Node CLI entry from shim ${OPENCLAW_BIN}; spawning it directly will fail.`);
    } catch (err) {
      console.error(`Failed to read OpenClaw shim ${OPENCLAW_BIN}:`, err.message);
    }
  }
  return { cmd: OPENCLAW_BIN, pre: [] };
}
