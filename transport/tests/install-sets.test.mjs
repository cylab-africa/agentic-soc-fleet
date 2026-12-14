// The installers and the bundle script copy code from explicit file lists. A
// module left off a list is missing on the host, and whatever imports it stops
// at start-up (a v0.3.0 orchestrator's poll server, for one). This test reads
// the lists from deploy/lib/fleet.sh and deploy/make-bundles.sh, lays the files
// out as they are installed, and checks that every relative import resolves.
//   node --test transport/tests/*.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const T = path.join(ROOT, 'transport');

// "$T/<dir>/"{a,b}.js, "$T/<dir>/"*.js and "$T/<dir>/<file>.js", each with its
// destination (the next quoted or $-path), from one script's text
function copies(text, destOf) {
  const out = [];
  const re = /"\$T\/([\w-]+)\/(?:"\{([\w,-]+)\}\.js|"\*\.js|([\w.-]+\.js)")((?:\s+\\\n)?(?:\s+"\$T\/[^"]+"[^\s]*)*)\s+"?([^"\s\\]+)/g;
  for (const m of text.matchAll(re)) {
    const [, dir, list, single, , dest] = m;
    const names = list ? list.split(',').map(n => `${n}.js`)
      : single ? [single]
      : fs.readdirSync(path.join(T, dir)).filter(f => f.endsWith('.js'));
    const to = destOf(dest);
    if (!to) continue;
    for (const n of names) out.push({ src: path.join(T, dir, n), dest: path.posix.join(to.dir, to.file || n) });
  }
  return out;
}

function checkClosure(files, label) {
  const have = new Set(files.map(f => f.dest));
  const missing = [];
  for (const f of files) {
    assert.ok(fs.existsSync(f.src), `${label}: ${f.src} is in the list but not in the repository`);
    const text = fs.readFileSync(f.src, 'utf8');
    for (const m of text.matchAll(/(?:from\s+|import\s*\(\s*)'(\.{1,2}\/[^']+)'/g)) {
      const want = path.posix.normalize(path.posix.join(path.posix.dirname(f.dest), m[1]));
      if (!have.has(want)) missing.push(`${f.dest} imports ${m[1]} (${want}), which is not installed`);
    }
  }
  assert.deepEqual(missing, [], `${label}:\n${missing.join('\n')}`);
}

test('orchestrator: every module the installer copies has its imports installed', () => {
  const text = fs.readFileSync(path.join(ROOT, 'deploy', 'lib', 'fleet.sh'), 'utf8');
  const orch = copies(text, (d) => {
    let m = /^\$V02_DIR\/([\w-]+)\/?$/.exec(d);
    if (m) return { dir: `orchestrator/${m[1]}` };
    m = /^\$RS_DIR\/([\w.-]+\.js)$/.exec(d);
    if (m) return { dir: 'report-sink', file: m[1] };
    return null;
  });
  assert.ok(orch.some(f => f.dest === 'orchestrator/registration/poll-server.js'), 'the poll server is in the list');
  assert.ok(orch.some(f => f.dest === 'orchestrator/common/remediation-settings.js'), 'shared modules are installed');
  checkClosure(orch.filter(f => f.dest.startsWith('orchestrator/')), 'orchestrator code');
  checkClosure(orch.filter(f => f.dest.startsWith('report-sink/')), 'report sink');
  const mint = copies(text, (d) => {
    const m = /^\/opt\/agentic-fleet-mint(\/[\w-]+)?\/?$/.exec(d);
    return m ? { dir: `mint${m[1] || ''}` } : null;
  });
  assert.ok(mint.some(f => f.dest === 'mint/registration/remediate-mint.js'), 'the minting service is in the list');
  checkClosure(mint, 'minting tool (/opt/agentic-fleet-mint)');
});

test('node bundles: every module a Linux or macOS node runs has its imports in the bundle', () => {
  const text = fs.readFileSync(path.join(ROOT, 'deploy', 'make-bundles.sh'), 'utf8');
  const m = /cp "\$T\/node\/"\{([\w,-]+)\}\.js/.exec(text);
  assert.ok(m, 'the node file list in make-bundles.sh');
  const files = m[1].split(',').map(n => ({ src: path.join(T, 'node', `${n}.js`), dest: `agentic-fleet/${n}.js` }));
  for (const n of ['poll-client', 'exec-service', 'actions', 'contain']) assert.ok(files.some(f => f.dest === `agentic-fleet/${n}.js`), n);
  checkClosure(files, 'node bundle');
});
