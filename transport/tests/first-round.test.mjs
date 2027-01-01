// v0.4: the node loop's first evidence round (loop-spec first_round) names
// tools every platform has, and the step prompt shows which queries ran.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import * as linux from '../node/tools-linux.js';
import * as macos from '../node/tools-macos.js';

const spec = JSON.parse(fs.readFileSync(new URL('../node/loop-spec.json', import.meta.url), 'utf8'));
const winSrc = fs.readFileSync(new URL('../windows/tools-windows.psm1', import.meta.url), 'utf8');
const windows = new Set([...winSrc.matchAll(/^ {2}([a-z_]+) = @\{/gm)].map(m => m[1]));

test('first-round tools exist on Linux, macOS and Windows', () => {
  assert.ok(spec.first_round.length >= 3);
  for (const f of spec.first_round) {
    assert.ok(linux.TOOLS[f.tool], `${f.tool} on Linux`);
    assert.ok(macos.TOOLS[f.tool], `${f.tool} on macOS`);
    assert.ok(windows.has(f.tool), `${f.tool} on Windows`);
  }
});

test('the step prompt carries the first-round note in its stable start', () => {
  const sp = spec.step_prompt;
  assert.ok(sp.indexOf('{first_round}') > -1 && sp.indexOf('{first_round}') < sp.indexOf('{cache_break}'));
  assert.match(spec.first_round_note, /\{ids\}/);
});
