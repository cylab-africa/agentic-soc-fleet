// When the fleet software was installed, upgraded or removed on this host, as
// its installers recorded it in install-times, next to the node's settings. One
// line each: <start> <end, or - while it runs> <install|upgrade|uninstall> <version>,
// times in UTC. The investigation loop tells the model, and the poll client tells
// the orchestrator, so the fleet's own upgrade is not taken for tampering.

import fs from 'node:fs';
import path from 'node:path';

const TS = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/;

export function installTimes(dir, max = 5) {
  const base = dir || path.dirname(process.env.FLEET_NODE_ENV || '/etc/agentic-fleet/node.env');
  let text;
  try { text = fs.readFileSync(path.join(base, 'install-times'), 'utf8'); } catch { return []; }
  const out = [];
  for (const line of text.split('\n')) {
    const [started, finished, action, version] = line.trim().split(/\s+/);
    if (!TS.test(started || '') || !['install', 'upgrade', 'uninstall'].includes(action)) continue;
    out.push({ started, finished: TS.test(finished || '') ? finished : null, action,
               version: /^[\w.+-]{1,60}$/.test(version || '') ? version : null });
  }
  return out.slice(-max);
}

// One line per run, for the model's prompt.
export function installLines(list) {
  return list.map(i => `- ${i.action} from ${i.started} to ${i.finished || '(not recorded as finished)'}` +
                       (i.version ? ` (${i.version})` : ''));
}
