// Tool results for the node investigation loop: rows as CSV, and a digest
// for a result too long for the prompt. Used by investigate-node.js; the
// Windows loop (investigate-node.ps1) does the same in PowerShell.

export const cell = (v) => { let s = v == null ? '' : String(v); s = s.replace(/[\r\n]+/g, ' '); return s.length > 600 ? s.slice(0, 600) + '...' : s; };
export const csvField = (s) => `"${s.replace(/"/g, '""')}"`;
// For the prompt/digest: each value is collapsed to one line and capped at 600
// chars (cell). Do NOT use this to persist evidence.
export function toCsv(rows) {
  const cols = [...new Set(rows.flatMap(r => Object.keys(r)))];
  return [cols.map(csvField).join(','), ...rows.map(r => cols.map(c => csvField(cell(r[c]))).join(','))].join('\n');
}
// For evidence on the node: every value in full, newlines preserved inside the
// quoted field. This is what saveFull writes, so the "full result" the digest
// points to really is complete (findings 7).
export function rawCsv(rows) {
  const cols = [...new Set(rows.flatMap(r => Object.keys(r)))];
  return [cols.map(csvField).join(','),
          ...rows.map(r => cols.map(c => csvField(r[c] == null ? '' : String(r[c]))).join(','))].join('\n');
}

// A result too long for the prompt: instead of cutting it, the model gets the
// row count, the most frequent values of each column (counted over every
// row) and as many whole rows as fit, and the full result stays on this node.
export function digestCsv(rows, maxChars, savedAs) {
  const cols = [...new Set(rows.flatMap(r => Object.keys(r)))];
  const lines = [`(digest: ${rows.length} rows do not fit in ${maxChars} characters` +
                 (savedAs ? `; the full result is kept on this node as ${savedAs})` : ')'),
                 'Most frequent values per column (counts over all rows):'];
  for (const c of cols) {
    const count = new Map();
    for (const r of rows) {
      const v = String(cell(r[c]) ?? '').slice(0, 80);
      if (v !== '') count.set(v, (count.get(v) || 0) + 1);
    }
    if (!count.size) continue;
    const top = [...count.entries()].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1)).slice(0, 5);
    lines.push(`  ${c}: ${top.map(([v, n]) => `${v} (${n})`).join('; ')}` +
               (count.size > 5 ? ` [${count.size} distinct]` : ''));
  }
  let head = lines.join('\n');
  if (head.length > maxChars * 0.6) head = head.slice(0, Math.floor(maxChars * 0.6)) + '\n  ...';
  const header = cols.map(csvField).join(',');
  const shown = [header];
  let used = head.length + header.length + 40;
  for (const r of rows) {
    const line = cols.map(c => csvField(cell(r[c]))).join(',');
    if (used + line.length + 1 > maxChars) break;
    shown.push(line); used += line.length + 1;
  }
  return `${head}\nFirst ${shown.length - 1} of ${rows.length} rows:\n${shown.join('\n')}`;
}
