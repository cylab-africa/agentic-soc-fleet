// The fleet's remediation settings, changed by administrators in the SIEM AI
// Assistant's Settings tab and read by the minting, queueing and poll
// services:
//   <REMEDIATION_DIR>/settings.json  {"enabled": true|false, "live": true|false,
//                                     "changed_by", "changed_at"}
//   enabled  remediation on (default) or off; off, nothing is minted, queued
//            or delivered. The orchestrator installer's --no-remediation
//            (REMEDIATION_ENABLED=false) is a harder off that this file
//            cannot undo.
//   live     approved actions run (true) or are only described (false, the
//            default); signed into each approval.
// A missing or unreadable file means enabled and dry-run.

import fs from 'node:fs';
import path from 'node:path';

export const DEFAULT_DIR = '/var/lib/agentic-fleet/remediation';

export function settingsFile(dir = process.env.REMEDIATION_DIR || DEFAULT_DIR) {
  return process.env.REMEDIATION_SETTINGS || path.join(dir, 'settings.json');
}

export function readSettings(file = settingsFile()) {
  let s = {};
  try { s = JSON.parse(fs.readFileSync(file, 'utf8')) || {}; } catch { /* defaults */ }
  return { enabled: s.enabled !== false, live: s.live === true };
}

// For long-running services: re-read at most every few seconds
export function cachedSettings(file = settingsFile(), ttlMs = 5000) {
  let at = 0, cur = null;
  return () => {
    const now = Date.now();
    if (!cur || now - at > ttlMs) { cur = readSettings(file); at = now; }
    return cur;
  };
}
