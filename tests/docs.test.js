#!/usr/bin/env node
'use strict';
// Checks that the reference docs in docs/ still describe the code. Plain Node, no browser.
//   node tests/docs.test.js
// Each failure names the doc to fix and what differs. Fix the doc in the same update as the code
// (docs/CHANGE_CHECKLIST.md). If the doc is right and the code is wrong, fix the code.
// Reads src/pwa/app/index.html (the page), src/pwa/app/engine.js (the engine, its own file since 1.14.5, release R8) and
// src/pwa/config.js. The pipeline comes from engine.js; names, constants, prefixes, storage keys and network calls are
// looked for in both files, element ids in the page. Not the extension: it is retired and frozen since 7 Nov 2026
// (src/extension/FROZEN.md).
const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..');
const read = p => fs.readFileSync(path.join(ROOT, p), 'utf8');
const exists = p => fs.existsSync(path.join(ROOT, p));
const PWA = read('src/pwa/app/index.html');
const ENGINE = read('src/pwa/app/engine.js');
const BOTH = PWA + '\n' + ENGINE;   // the app: the page and its engine
const CONFIG = read('src/pwa/config.js');
const DOC_NAMES = ['ENGINE.md', 'TOKENS.md', 'RULES.md', 'UI_AND_STORAGE.md', 'TESTS.md', 'CHANGE_CHECKLIST.md'];
const DOCS = {};
for (const d of DOC_NAMES) DOCS[d] = read('docs/' + d);
// The same docs without fenced code blocks: a fence's triple backticks would pair up wrongly.
const PROSE = {};
for (const d of DOC_NAMES) PROSE[d] = DOCS[d].replace(/```[\s\S]*?```/g, '');

const results = [];
const check = (name, problems) => results.push({ name, problems: problems.filter(Boolean) });
const esc = s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const uniq = a => [...new Set(a)];

// Code without line comments, so a word in a comment does not count as a call. Both files.
const CODE = BOTH.split('\n').filter(l => !/^\s*(\/\/|\*|\/\*)/.test(l)).map(l => l.replace(/(^|\s)\/\/\s.*$/, '$1')).join('\n');

// A markdown section: from a heading to the next heading of the same or higher level.
function section(doc, heading) {
  const lines = DOCS[doc].split('\n');
  const start = lines.findIndex(l => l.trim() === heading);
  if (start < 0) return null;
  const level = heading.match(/^#+/)[0].length;
  const out = [];
  for (let i = start + 1; i < lines.length; i++) {
    const m = lines[i].match(/^(#+)\s/);
    if (m && m[1].length <= level) break;
    out.push(lines[i]);
  }
  return out.join('\n');
}
// Rows of the first table in a block of text: arrays of trimmed cells, header row first.
function tableRows(text) {
  const rows = [];
  for (const l of (text || '').split('\n')) {
    if (!/^\s*\|/.test(l)) { if (rows.length) break; continue; }
    if (/^\s*\|\s*-{3}/.test(l)) continue;
    const cells = l.trim().replace(/^\|/, '').replace(/\|$/, '').split(/(?<!\\)\|/).map(c => c.trim());
    rows.push(cells);
  }
  return rows;
}
const ticks = cell => [...cell.matchAll(/`([^`]+)`/g)].map(m => m[1]);

// ---- 1. Pipeline order (ENGINE.md) ----------------------------------------------------------------
{
  const problems = [];
  // The passes are in sanitizePipeline() since 1.15.6 (R17: sanitize() runs the paste cleanup around them); before, in sanitize().
  const m0 = ENGINE.match(/\nfunction sanitizePipeline\(text(?:, settings)?\)\{/) || ENGINE.match(/\nfunction sanitize\(text(?:, settings)?\)\{/);
  const start = m0 ? m0.index + 1 : -1;
  const end = ENGINE.indexOf('\n}\n', start);
  const body = start < 0 ? '' : ENGINE.slice(start, end).split('\n')
    .filter(l => !/^\s*(\/\/|\*|\/\*)/.test(l)).map(l => l.replace(/(^|\s)\/\/\s.*$/, '$1')).join('\n');
  if (!body) problems.push('src/pwa/app/engine.js: function sanitizePipeline(text, settings){ not found');
  const rows = tableRows(section('ENGINE.md', '## Pipeline'));
  const codeCol = rows.length ? rows[0].indexOf('Code') : -1;
  if (codeCol < 0) problems.push('ENGINE.md: "## Pipeline" needs a table with a "Code" column');
  const listed = [];
  for (const r of rows.slice(1)) for (const id of ticks(r[codeCol] || '')) if (!/\(\)$/.test(id)) listed.push(id);
  let lastAt = -1, lastId = '';
  for (const id of listed) {
    const at = body.search(new RegExp('\\b' + esc(id) + '\\b'));
    if (at < 0) { problems.push(`ENGINE.md pipeline lists \`${id}\`, but sanitize() does not use it. Remove or rename the row`); continue; }
    if (at < lastAt) problems.push(`ENGINE.md pipeline: \`${id}\` is listed after \`${lastId}\`, but sanitize() runs it first. Reorder the rows`);
    else { lastAt = at; lastId = id; }
  }
  const used = uniq([
    ...[...body.matchAll(/\b((?:redact|apply|extract|sweep|claim|collect|link|parse)[A-Z]\w*)\(/g)].map(m => m[1]),
    ...[...body.matchAll(/\bpassFn\(([A-Za-z_]\w*)\)/g)].map(m => m[1]),
    ...[...body.matchAll(/\b(RE\.[A-Z_]+)\b/g)].map(m => m[1]),
    ...[...body.matchAll(/\bpass\(([A-Z][A-Z_]*_RE)\b/g)].map(m => m[1]),
  ]);
  for (const id of used) if (!listed.includes(id)) problems.push(`sanitize() uses \`${id}\`, but the ENGINE.md pipeline table does not list it. Add a row in run order`);
  check('ENGINE.md pipeline matches sanitize()', problems);
}

// ---- 2. Checkbox defaults (every doc) and option coverage (ENGINE.md) ---------------------------
{
  const problems = [];
  const inputTag = id => (PWA.match(new RegExp('<input[^>]*\\bid="' + esc(id) + '"[^>]*>')) || [])[0];
  for (const d of DOC_NAMES) {
    for (const line of PROSE[d].split('\n')) {
      if (!/^\s*\|/.test(line)) continue;
      const cells = line.trim().replace(/^\||\|$/g, '').split('|').map(c => c.trim());
      const ids = uniq(cells.flatMap(c => ticks(c)).filter(t => /^#[\w-]+$/.test(t)));
      const def = cells.find(c => c === 'on' || c === 'off');
      if (!def || ids.length !== 1) continue;
      const tag = inputTag(ids[0].slice(1));
      if (!tag) { problems.push(`${d}: ${ids[0]} has a default, but no <input> with that id exists`); continue; }
      const on = /\schecked\b/.test(tag);
      if ((def === 'on') !== on) problems.push(`${d}: ${ids[0]} is marked "${def}", but the page has it ${on ? 'checked (on)' : 'unchecked (off)'}`);
    }
  }
  const optIds = ((PWA.match(/const OPT_IDS = \[([^\]]*)\]/) || [])[1] || '').match(/opt\w+/g) || [];
  if (!optIds.length) problems.push('src/pwa/app/index.html: OPT_IDS not found');
  const optTable = section('ENGINE.md', '## Options') || '';
  for (const id of optIds) if (!optTable.includes('`#' + id + '`')) problems.push(`ENGINE.md options table is missing \`#${id}\` (it is in OPT_IDS)`);
  check('option and setting defaults match the page', problems);
}

// ---- 3. Every #id and function() named in the docs exists ----------------------------------------
{
  const problems = [];
  for (const d of DOC_NAMES) {
    for (const t of uniq(ticks(PROSE[d]))) {
      let m;
      if ((m = t.match(/^#([A-Za-z][\w-]*)$/)) && !PWA.includes(`id="${m[1]}"`)) problems.push(`${d}: \`${t}\` is not an id in src/pwa/app/index.html`);
      if ((m = t.match(/^([A-Za-z_$][\w$]*)\(\)$/)) && !new RegExp('function\\s+' + esc(m[1]) + '\\s*\\(').test(BOTH)) problems.push(`${d}: \`${t}\` is not a function in src/pwa/app/index.html or engine.js`);
      if ((m = t.match(/^[A-Z][A-Z0-9_]{2,}$/)) && !/_\d+$/.test(t) && !new RegExp('\\b' + esc(t) + '\\b').test(BOTH)) problems.push(`${d}: \`${t}\` does not appear in src/pwa/app/index.html or engine.js`);
      if ((m = t.match(/^((?:tests|tools|src|docs|releases)\/[\w.\-\/]+)$/)) && !exists(m[1])) problems.push(`${d}: \`${t}\` does not exist`);
    }
    for (const m of DOCS[d].matchAll(/\bdocs\/([A-Z_]+\.md)\b/g)) if (!exists('docs/' + m[1])) problems.push(`${d}: links docs/${m[1]}, which does not exist`);
  }
  check('names, ids and paths in the docs exist', uniq(problems));
}

// ---- 4. Constant values written in the docs ------------------------------------------------------
{
  const problems = [];
  for (const d of DOC_NAMES) {
    for (const m of PROSE[d].matchAll(/`([A-Z][A-Z0-9_]+)` = (\d+|'[^']*')/g)) {
      const [, name, val] = m;
      if (!new RegExp('\\b' + esc(name) + '\\s*=\\s*' + esc(val) + '(?![\\w.])').test(CODE)) problems.push(`${d}: says ${name} = ${val}, but the code has another value (or no such constant)`);
    }
  }
  check('constant values in the docs match the code', problems);
}

// ---- 5. Token prefixes (TOKENS.md) ---------------------------------------------------------------
{
  const problems = [];
  const block = (BOTH.match(/const CATEGORIES = \{([\s\S]*?)\n\};/) || [])[1] || '';
  const code = new Map();
  for (const m of block.matchAll(/\{\s*prefix:'([A-Z0-9_]+)',\s*label:'((?:[^'\\]|\\.)*)',\s*css:'(\w+)'/g)) {
    const e = code.get(m[1]) || { labels: new Set(), css: new Set() };
    e.labels.add(m[2].replace(/\\\\/g, '\\')); e.css.add(m[3]); code.set(m[1], e);
  }
  if (!code.size) problems.push('src/pwa/app/engine.js: CATEGORIES not found');
  const low = new Set(((BOTH.match(/const LOW_CONFIDENCE_PREFIXES = new Set\(\[([^\]]*)\]/) || [])[1] || '').match(/[A-Z_]+/g) || []);
  const rows = tableRows(section('TOKENS.md', '## Prefixes'));
  const head = rows[0] || [];
  const col = n => head.indexOf(n);
  const docPrefixes = new Set();
  for (const r of rows.slice(1)) {
    const p = (ticks(r[0])[0] || '');
    if (!p) continue;
    docPrefixes.add(p);
    const e = code.get(p);
    if (!e) { problems.push(`TOKENS.md lists \`${p}\`, but CATEGORIES has no such prefix`); continue; }
    const oneWay = e.css.has('secret'), docOneWay = /one-way/.test(r[col('Restore')] || '');
    if (oneWay !== docOneWay) problems.push(`TOKENS.md: \`${p}\` should be ${oneWay ? '"no (one-way)"' : '"yes"'} in the Restore column`);
    const conf = low.has(p) ? 'low' : 'high';
    if ((r[col('Confidence')] || '') !== conf) problems.push(`TOKENS.md: \`${p}\` default confidence is ${conf} in the code`);
    for (const l of e.labels) if (!(r[col('Categories (label in the Mappings table)')] || '').includes(l)) problems.push(`TOKENS.md: \`${p}\` row is missing the category label "${l}"`);
  }
  for (const p of code.keys()) if (!docPrefixes.has(p)) problems.push(`CATEGORIES has prefix ${p}, but the TOKENS.md prefix table does not list it`);
  check('TOKENS.md prefixes match CATEGORIES', problems);
}

// ---- 6. AI prompt header and attribution lines (TOKENS.md) ---------------------------------------
{
  const problems = [];
  const at = BOTH.indexOf("return 'The following logs");
  const span = at < 0 ? '' : BOTH.slice(at, BOTH.indexOf('+ body', at));
  // String literals in order; the APP_VERSION constant between them (since 1.14.2, in the separator line) reads as
  // <APP_VERSION>, the way TOKENS.md writes it.
  const header = [...span.matchAll(/'((?:[^'\\]|\\.)*)'|\bAPP_VERSION\b/g)]
    .map(m => m[1] === undefined ? '<APP_VERSION>' : m[1].replace(/\\n/g, '\n').replace(/\\'/g, "'")).join('');
  const block = ((section('TOKENS.md', '### AI prompt header') || '').match(/```text\n([\s\S]*?)```/) || [])[1] || '';
  const docHeader = block.split('<sanitized text>')[0];
  if (!header) problems.push('src/pwa/app/index.html: the prompt header in exportText() not found');
  else if (header !== docHeader) problems.push('TOKENS.md: the AI prompt header text differs from exportText(). Copy it exactly');
  for (const m of DOCS['TOKENS.md'].matchAll(/`(SIG_[A-Z]+)`, "([^"]+)"/g)) {
    const c = (BOTH.match(new RegExp('const ' + m[1] + "\\s*=\\s*'((?:[^'\\\\]|\\\\.)*)'")) || [])[1];
    if (c !== m[2]) problems.push(`TOKENS.md: ${m[1]} text differs from the code`);
  }
  if (!/`SIG_SANITIZED`/.test(DOCS['TOKENS.md']) || !/`SIG_RESTORED`/.test(DOCS['TOKENS.md'])) problems.push('TOKENS.md: SIG_SANITIZED and SIG_RESTORED must both be quoted');
  check('AI prompt header and attribution lines match the code', problems);
}

// ---- 7. Storage keys (UI_AND_STORAGE.md) ---------------------------------------------------------
{
  const problems = [];
  const codeKeys = new Set([...BOTH.matchAll(/['"](sanitizer_[a-z0-9_]+)['"]/g)].map(m => m[1]));
  const docKeys = new Set([...(section('UI_AND_STORAGE.md', '## Storage') || '').matchAll(/`(sanitizer_[a-z0-9_]+)`/g)].map(m => m[1]));
  for (const k of codeKeys) if (!docKeys.has(k)) problems.push(`the code uses storage key ${k}, but UI_AND_STORAGE.md "## Storage" does not list it`);
  for (const k of docKeys) if (!codeKeys.has(k)) problems.push(`UI_AND_STORAGE.md lists storage key ${k}, which the code no longer uses`);
  check('storage keys match the code', problems);
}

// ---- 8. Network calls (RULES.md) -----------------------------------------------------------------
{
  const problems = [];
  const net = section('RULES.md', '### 1. Nothing from the pasted text leaves the browser') || '';
  const counters = { 'fetch(': /\bfetch\(/g, 'sendBeacon(': /\bsendBeacon\(/g, 'XMLHttpRequest': /\bXMLHttpRequest\b/g, 'WebSocket': /\bWebSocket\b/g };
  for (const [name, re] of Object.entries(counters)) {
    const m = net.match(new RegExp('`' + esc(name) + '` (\\d+)'));
    const n = (CODE.match(re) || []).length;
    if (!m) problems.push(`RULES.md rule 1 must state the number of \`${name}\` call sites (now ${n})`);
    else if (+m[1] !== n) problems.push(`RULES.md rule 1 says \`${name}\` ${m[1]}, but src/pwa/app/index.html and engine.js have ${n}. A network change needs Naor's approval first`);
  }
  const hosts = [];
  const lsApi = (BOTH.match(/const LS_API = 'https:\/\/([^\/']+)/) || [])[1]; if (lsApi) hosts.push(lsApi);
  for (const m of CONFIG.matchAll(/\b(?:trial_webhook|feedback_webhook|host):\s*'https:\/\/([^\/']+)/g)) hosts.push(m[1]);
  for (const m of PWA.matchAll(/<script[^>]*\bsrc=['"]https:\/\/([^\/'"]+)/g)) hosts.push(m[1]);
  for (const h of uniq(hosts)) if (!net.includes('`' + h + '`')) problems.push(`the app calls ${h}, but RULES.md rule 1 does not list it`);
  check('network calls match RULES.md', problems);
}

// ---- 9. The field dictionary (ENGINE.md, since 1.15.0, release R12) ----------------------------------------
{
  const problems = [];
  let dict = null;
  try { dict = require('./engine-node').loadEngine(path.join(ROOT, 'src/pwa/app/engine.js')).get('FIELD_DICTIONARY'); }
  catch (e) { problems.push('src/pwa/app/engine.js: FIELD_DICTIONARY could not be read (' + e.message + ')'); }
  const sec = section('ENGINE.md', '## Field dictionary') || '';
  // The dictionary's table is the one whose header starts with "Type".
  const at = sec.indexOf('| Type |');
  const rows = at < 0 ? [] : tableRows(sec.slice(at)).slice(1);
  if (at < 0) problems.push('ENGINE.md: "## Field dictionary" needs a table with the columns Type, Read as, Keys');
  if (dict) {
    const doc = rows.map(r => ({ type: ticks(r[0])[0] || r[0], readers: r[1], keys: (r[2] || '').split(/,\s*/).filter(Boolean) }));
    if (doc.length !== dict.length) problems.push(`ENGINE.md field dictionary has ${doc.length} rows, FIELD_DICTIONARY has ${dict.length}`);
    dict.forEach(([type, readers, keys], i) => {
      const d = doc[i];
      if (!d) return;
      if (d.type !== type || d.readers !== readers) problems.push(`ENGINE.md field dictionary row ${i + 1}: \`${d.type}\` ${d.readers}, the code has \`${type}\` ${readers}`);
      const miss = keys.filter(k => !d.keys.includes(k)), extra = d.keys.filter(k => !keys.includes(k));
      if (miss.length) problems.push(`ENGINE.md field dictionary row ${i + 1} (\`${type}\` ${readers}) is missing: ${miss.join(', ')}`);
      if (extra.length) problems.push(`ENGINE.md field dictionary row ${i + 1} (\`${type}\` ${readers}) lists keys the code does not have: ${extra.join(', ')}`);
    });
    const letters = new Set(dict.flatMap(r => r[1].split('')));
    const legend = sec.slice(0, at < 0 ? sec.length : at);
    for (const L of letters) if (!new RegExp('\\|\\s*' + L + '\\s*\\|').test(legend)) problems.push(`ENGINE.md field dictionary: the reader letter ${L} is not explained`);
  }
  check('ENGINE.md field dictionary matches FIELD_DICTIONARY', problems);
}

// ---- 10. The token notes (TOKENS.md, since 1.15.2, release R13b) -----------------------------------------
// The intro line the page writes (TOKEN_NOTES_INTRO) and every phrase a note may hold (TOKEN_NOTE_PHRASES in the engine) are the copied
// output, so TOKENS.md quotes them exactly: the intro in the section's first text block, the phrases in its table (Key, Phrase).
{
  const problems = [];
  const sec = section('TOKENS.md', '### Token notes');
  if (!sec) problems.push('TOKENS.md: a "### Token notes" section is missing');
  const intro = (PWA.match(/\nconst TOKEN_NOTES_INTRO = '((?:[^'\\]|\\.)*)';/) || [])[1];
  const docIntro = ((sec || '').match(/```text\n([^\n]*)\n```/) || [])[1];
  if (!intro) problems.push('src/pwa/app/index.html: const TOKEN_NOTES_INTRO not found');
  else if (docIntro !== intro) problems.push('TOKENS.md: the Token notes intro line differs from TOKEN_NOTES_INTRO. Copy it exactly');
  let phrases = null;
  try { phrases = require('./engine-node').loadEngine(path.join(ROOT, 'src/pwa/app/engine.js')).get('TOKEN_NOTE_PHRASES'); }
  catch (e) { problems.push('src/pwa/app/engine.js: TOKEN_NOTE_PHRASES could not be read (' + e.message + ')'); }
  const at = (sec || '').indexOf('| Key |');
  const rows = at < 0 ? [] : tableRows(sec.slice(at)).slice(1);
  if (at < 0) problems.push('TOKENS.md: "### Token notes" needs a table with the columns Key, Phrase, When');
  if (phrases) {
    const doc = new Map();
    for (const r of rows) { const keys = ticks(r[0]), ps = (r[1] || '').split(/,\s*/); keys.forEach((k, i) => doc.set(k, keys.length > 1 ? ps[i] : r[1])); }
    for (const [k, v] of Object.entries(phrases)) { if (!doc.has(k)) problems.push(`TOKENS.md token notes: the phrase \`${k}\` ("${v}") is not in the table`); else if (doc.get(k) !== v) problems.push(`TOKENS.md token notes: \`${k}\` is "${doc.get(k)}", the code says "${v}"`); }
    for (const k of doc.keys()) if (!(k in phrases)) problems.push(`TOKENS.md token notes: \`${k}\` is not in TOKEN_NOTE_PHRASES`);
  }
  check('TOKENS.md token notes match TOKEN_NOTES_INTRO and TOKEN_NOTE_PHRASES', problems);
}

// ---- report ----------------------------------------------------------------------------------------
let ok = 0;
for (const r of results) {
  if (!r.problems.length) { ok++; console.log('PASS  ' + r.name); continue; }
  console.log('FAIL  ' + r.name);
  for (const p of r.problems) console.log('      - ' + p);
}
console.log(`TOTAL ${ok}/${results.length} docs checks passed`);
process.exit(ok === results.length ? 0 : 1);
