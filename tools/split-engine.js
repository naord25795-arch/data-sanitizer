#!/usr/bin/env node
'use strict';
// One-time move of release R8 (1.14.5): cuts the engine out of src/pwa/app/index.html into src/pwa/app/engine.js by
// line ranges, never by retyping. Kept for the record: it shows exactly which lines moved.
//   node tools/split-engine.js src/pwa/app/index.html          dry run: prints the ranges and the checks
//   node tools/split-engine.js src/pwa/app/index.html --write  writes engine.js beside it and rewrites index.html
// Each range is found by the exact text of its first and last line, so a range that moved fails instead of cutting the
// wrong lines. Before writing, it checks that the engine's lines plus the page's lines, put back in their places, give
// the original file again, byte for byte.
const fs = require('fs');
const path = require('path');

const file = process.argv[2];
const WRITE = process.argv.includes('--write');
if (!file) { console.error('usage: node tools/split-engine.js <index.html> [--write]'); process.exit(2); }
const src = fs.readFileSync(file, 'utf8');
const L = src.split('\n');

const find = (text, from = 0) => { const i = L.indexOf(text, from); if (i < 0) throw new Error('anchor not found: ' + text); if (L.indexOf(text, i + 1) >= 0 && text !== '}') throw new Error('anchor not unique: ' + text); return i; };
// [first line, last line], 0-based, inclusive.
const ranges = [];
{ // 1. Mapping state, up to the page's own line counter
  const a = find('// ---- Mapping state (deterministic) ----');
  const b = find('// Cumulative lines processed across all pastes in the current case.') - 1;
  ranges.push(['mapping state', a, b]);
}
{ // 2. The ignore list, the engine settings, the allowlist and the public domains, up to the licensing state
  const a = find('let cumulativeLines = 0;') + 1;
  const b = find('// ---- Licensing state ----') - 1;
  ranges.push(['settings, allowlist, public domains', a, b]);
}
{ // 3. Categories, reserved shapes, regex, the gate, every detector up to isInternalIp(), before the CSV helper of the page
  const a = find('// Category definitions: order = replacement precedence (most specific first)');
  const b = find('// Escape for building the "replace tokens back" nothing — not needed; we replace forward.') - 1;
  ranges.push(['categories to detectors', a, b]);
}
{ // 4. The core routine and sanitize(), to the closing brace of sanitize()
  const a = find('// ---- The core sanitize routine ----');
  const f = find('  }finally{ runSettings = prevRunSettings; }');
  if (L[f + 1] !== '}') throw new Error('sanitize() does not end right after its finally');
  ranges.push(['core routine and sanitize()', a, f + 1]);
}
{ // 5. cssForPrefix(): a prefix to its colour class; the engine uses it for custom regex tokens
  const a = find('// Map a token prefix back to a chip colour (used when importing a saved mapping).');
  if (!/^function cssForPrefix\(prefix\)\{$/.test(L[a + 1]) || L[a + 4] !== '}') throw new Error('cssForPrefix() is not where expected');
  ranges.push(['cssForPrefix()', a, a + 4]);
}
for (let i = 1; i < ranges.length; i++) if (ranges[i][1] <= ranges[i - 1][2]) throw new Error('ranges overlap or are out of order');

const HEADER = [
  '/* =========================================================================',
  '   Data Sanitizer engine (vanilla JS, client-side): detection, tokens, the mapping and sanitize().',
  '   Moved out of index.html with no change in behaviour in release R8 (1.14.5), by tools/split-engine.js.',
  '   It reads nothing from the page: the page passes its settings (buildEngineSettings() in index.html;',
  '   docs/ENGINE.md, "Engine settings"). index.html loads it with a plain <script> before its own script, so its',
  '   top-level names (mapping, counters, ignoreSet, sanitize…) are the page\'s globals. It also runs in plain Node',
  '   (tests/engine-node.js).',
  '   ========================================================================= */',
  '"use strict";',
  '',
];
const MARKER = '// ---- The engine: src/pwa/app/engine.js, loaded before this script (R8, 1.14.5). docs/ENGINE.md says where each part is. ----';
const engineLines = [];
ranges.forEach(([name, a, b], i) => { if (i === 4) engineLines.push(''); engineLines.push(...L.slice(a, b + 1)); });
const inRange = new Array(L.length).fill(-1);
ranges.forEach(([, a, b], k) => { for (let i = a; i <= b; i++) inRange[i] = k; });
const page = [];
for (let i = 0; i < L.length; i++) {
  if (inRange[i] === 0 && i === ranges[0][1]) page.push(MARKER);
  if (inRange[i] >= 0) continue;
  page.push(L[i]);
}
// The script tag: right before the page's main script, after config.js.
const cfg = page.indexOf('<script src="../config.js"></script>');
if (cfg < 0 || page[cfg + 1] !== '<script>') throw new Error('the main <script> is not right after config.js');
page.splice(cfg + 1, 0, '<script src="engine.js"></script>');

// Check: put the engine's lines back in their ranges and drop what was added; the original must come back.
{
  const back = [];
  const eng = engineLines.slice();
  let pi = 0;
  const pageNoAdds = page.filter(l => l !== MARKER && l !== '<script src="engine.js"></script>');
  const engNoSep = eng.filter((l, i) => !(i === ranges.slice(0, 4).reduce((n, [, a, b]) => n + b - a + 1, 0) && l === ''));
  let ei = 0;
  for (let i = 0; i < L.length; i++) back.push(inRange[i] >= 0 ? engNoSep[ei++] : pageNoAdds[pi++]);
  if (back.join('\n') !== src || ei !== engNoSep.length || pi !== pageNoAdds.length) throw new Error('round trip failed: the cut would lose or change lines');
}

const moved = ranges.reduce((n, [, a, b]) => n + b - a + 1, 0);
for (const [name, a, b] of ranges) console.log(`range ${String(a + 1).padStart(5)}-${String(b + 1).padEnd(5)} (${b - a + 1} lines)  ${name}`);
console.log(`moved ${moved} of ${L.length} lines; round trip: ok`);
if (WRITE) {
  const dir = path.dirname(file);
  fs.writeFileSync(path.join(dir, 'engine.js'), HEADER.concat(engineLines).join('\n') + '\n');
  fs.writeFileSync(file, page.join('\n'));
  console.log(`written: ${path.join(dir, 'engine.js')} (${HEADER.length + engineLines.length} lines) and ${file} (${page.length} lines)`);
}
