// v0.4: a node tool result too long for the prompt becomes a digest, not a cut.
import test from 'node:test';
import assert from 'node:assert/strict';
import { toCsv, rawCsv, digestCsv } from '../node/result-digest.js';

const rows = Array.from({ length: 300 }, (_, i) => ({
  time: `2026-12-14T10:00:${String(i % 60).padStart(2, '0')}Z`,
  process: i % 3 ? 'python3' : 'sh', user: 'root', cmd: 'x'.repeat(200),
}));

test('small results stay CSV', () => {
  assert.ok(toCsv(rows.slice(0, 2)).startsWith('"time","process","user","cmd"'));
});

test('digest counts every row and fits the budget', () => {
  const d = digestCsv(rows, 12000, '/var/lib/agentic-fleet/spool/t1-Q3.csv');
  assert.ok(d.length <= 12000, `length ${d.length}`);
  assert.ok(d.startsWith('(digest: 300 rows do not fit in 12000 characters; the full result is kept on this node as /var/lib/agentic-fleet/spool/t1-Q3.csv)'));
  assert.match(d, /process: python3 \(200\); sh \(100\)/);
  assert.match(d, /user: root \(300\)/);
  const shown = Number(d.match(/First (\d+) of 300 rows:/)[1]);
  assert.ok(shown > 10 && shown < 300, `shown ${shown}`);
});

test('digest without a saved file says so plainly', () => {
  assert.ok(digestCsv(rows, 5000, null).startsWith('(digest: 300 rows do not fit in 5000 characters)\n'));
});

test('rawCsv keeps the full value a cell longer than 600 chars (evidence, findings 7)', () => {
  const big = 'A'.repeat(1500) + '\nsecond line with, comma and "quote"';
  const out = rawCsv([{ time: 't', cmd: big }]);
  // toCsv (prompt form) truncates and strips newlines; rawCsv keeps everything.
  assert.ok(toCsv([{ time: 't', cmd: big }]).length < out.length);
  assert.ok(out.includes('A'.repeat(1500)), 'the full 1500-char value is kept');
  assert.ok(out.includes('""quote""'), 'embedded quotes are CSV-escaped, not dropped');
  assert.ok(out.includes('\nsecond line'), 'embedded newline is preserved inside the quoted field');
});
