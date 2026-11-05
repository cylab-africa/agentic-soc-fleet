// Independent ledger auditor (v0.2).
//
// Run on a schedule (cron / systemd timer). Verifies the append-only ledger's
// hash chain and reports a tally of events plus anything queued but not yet
// acked. Exit code is non-zero when the chain is broken, so a timer failure is
// visible. Read-only: it never writes state.

import { openState, ledgerVerify } from '../common/state.js';

const db = openState();
const v = ledgerVerify(db);

const events = db.prepare('SELECT event, COUNT(*) n FROM ledger GROUP BY event ORDER BY n DESC').all();
const pending = db.prepare('SELECT COUNT(*) n FROM queue').get().n;
const undelivered = db.prepare('SELECT COUNT(*) n FROM queue WHERE delivered_at IS NULL').get().n;
const nodes = db.prepare('SELECT COUNT(*) n FROM bindings').get().n;

console.log(`ledger: ${v.ok ? 'OK' : 'BROKEN at seq ' + v.broken_seq} (${v.count} entries)`);
console.log(`bindings: ${nodes} node(s); queue: ${pending} pending (${undelivered} undelivered)`);
console.log('events: ' + (events.map(e => `${e.event}=${e.n}`).join(' ') || '(none)'));

if (!v.ok) {
  console.error('AUDIT FAILURE: ledger hash chain is broken — the audit log was altered or truncated out of band.');
  process.exit(1);
}
