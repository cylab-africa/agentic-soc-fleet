// This host's stable identity for the orchestrator (v0.2).
//
// The machine ID is what Elastic Agent and the Beats report as `host.id`
// on every event, so the case dispatcher can route a SIEM case to the node it
// came from even after the host is renamed or gets a new DHCP lease:
//   Linux   /etc/machine-id (systemd; /var/lib/dbus/machine-id as fallback)
//   macOS   the hardware UUID (IOPlatformUUID)
// Windows nodes read HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid
// (AgenticFleet.psm1, Get-FleetHostId).
//
// A cloned VM keeps its template's machine ID unless it was regenerated; the
// orchestrator refuses to route by an ID that two nodes report.

import fs from 'node:fs';
import os from 'node:os';
import { execFileSync } from 'node:child_process';

let cached;

export function machineId() {
  if (cached !== undefined) return cached;
  cached = null;
  try {
    if (process.platform === 'linux') {
      for (const f of ['/etc/machine-id', '/var/lib/dbus/machine-id']) {
        try {
          const v = fs.readFileSync(f, 'utf8').trim();
          if (/^[0-9a-f]{32}$/i.test(v)) { cached = v.toLowerCase(); break; }
        } catch { /* next */ }
      }
    } else if (process.platform === 'darwin') {
      const out = execFileSync('/usr/sbin/ioreg', ['-rd1', '-c', 'IOPlatformExpertDevice'],
        { encoding: 'utf8', timeout: 5000, stdio: ['ignore', 'pipe', 'ignore'] });
      const m = out.match(/"IOPlatformUUID"\s*=\s*"([0-9A-Fa-f-]{36})"/);
      if (m) cached = m[1].toLowerCase();
    }
  } catch { cached = null; }
  return cached;
}

// The name the host has now (it may differ from the enrolled name after a rename).
export function currentHostname() { return os.hostname(); }
