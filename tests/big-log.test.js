#!/usr/bin/env node
'use strict';
// Big logs (1.15.31; Naor, 10 Dec 2026: "data sanitizer cant handle a log with 320k characters"). docs/TESTS.md, "Big logs".
// Before 1.15.31 a long run with no break in it (spaces padding a results grid, a hex or base64 blob, a digit run, an escaped JSON
// value, a deep path) made some patterns read the run again from every character: 10,000 spaces took 139 s, 40,000 hex characters
// 10 s, so a 320,000-character log with one such run never finished. Every shape here is made at run time (synthetic only).
//   1. Node: each long-run shape at 320,000 and 1,000,000 characters, inside a time budget (a worker per run, stopped at the budget,
//      so an engine that hangs fails instead of hanging the test);
//   2. Node: the three shapes of the brief (a console results grid with long rows, a JSON export on three very long lines, a ticket
//      bundle) at 320,000 and 1,000,000 characters, inside the budget;
//   3. the page: each of the three at 320,000 characters pasted (Ctrl+V), copied (the clipboard holds the copy) and restored (no token
//      left), and opened as a file (the preview holds the sanitized copy); the case is listed in Cases; a 1,000,000-character paste and
//      file; a long-run shape pasted at 320,000. Each inside a time budget, with no page error.
//   node tests/big-log.test.js [build.html] [--node-only] [--engine path/to/engine.js]
const path = require('path');
const fs = require('fs');
const os = require('os');
const { Worker } = require('worker_threads');
const gen = require('./timing-gen');

const ROOT = path.resolve(__dirname, '..');
const args = process.argv.slice(2);
const NODE_ONLY = args.includes('--node-only');
const ENGINE = path.resolve(ROOT, (args[args.indexOf('--engine') + 1] && args.includes('--engine')) ? args[args.indexOf('--engine') + 1] : 'src/pwa/app/engine.js');
const FILE = path.resolve(ROOT, args.find((a, i) => !a.startsWith('--') && args[i - 1] !== '--engine') || 'src/pwa/app/index.html');

let pass = 0, fail = 0;
function check(label, ok, detail) {
  if (ok) { pass++; console.log('  ok   ' + label); }
  else { fail++; console.log('  FAIL ' + label + (detail !== undefined ? '  -> ' + JSON.stringify(detail).slice(0, 400) : '')); }
}

// ---- shapes --------------------------------------------------------------------------------------------------------
// A hex run from a seeded generator (no literal of the real-data guard's shapes).
function hexRun(n) { let s = '', x = 12345; while (s.length < n) { x = (x * 1103515245 + 12345) >>> 0; s += (x >>> 8).toString(16).padStart(6, '0'); } return s.slice(0, n); }
const rep = (unit, n) => unit.repeat(Math.ceil(n / unit.length)).slice(0, n);
// Long runs with no break: what a console grid, an encoded blob or an escaped export holds. Each took minutes on 1.15.30.
const RUNS = {
  'spaces padding a column': n => 'Account' + ' '.repeat(n - 16) + 'Device',
  'a hex blob': n => 'Data=' + hexRun(n - 5),
  'a run of one letter': n => rep('x', n),
  'a digit run': n => rep('1234567890', n),
  'an escaped JSON value': n => '{"a":"' + rep('\\"key\\":\\"val\\",', n - 8) + '"}',
  'a deep path': n => 'C:\\' + rep('dir7\\', n - 3),
  'a dotted run': n => rep('ab1.', n),
  'a line of dashes': n => rep('-', n),
  'capitalised words': n => rep('Ab Dana ', n),
  'bracketed tags': n => rep('[Ab] ', n),
  'customer code lines': n => rep('Customer: Fabrikam · code: cust-k7q2\n', n),   // review round 2 of 1.15.31
  'capitals after apostrophes and dashes': n => rep('A’', n / 2) + rep('A-', n / 2),   // independent review of 1.15.31
  'blank lines': n => 'a' + '\n'.repeat(n - 2) + 'b',
};
// The brief's three shapes, in the forms Naor pastes at work.
function consoleGrid(n, seed) {
  const sig = gen.paste('signin', Math.min(n, 400000), seed).split('\n');
  // Whole incident objects of a Sentinel export, about 2,500 characters a cell (a value is never cut in two).
  const objs = gen.paste('sentinel', Math.min(n, 400000), seed + 1).replace(/\n\s*/g, '').replace(/^\[|\]$/g, '').split(/(?<=\}),(?=\{)/);
  const cells = []; for (let k = 0, cur = ''; k < objs.length; k++) { cur += (cur ? ',' : '') + objs[k]; if (cur.length >= 2500 || k === objs.length - 1) { cells.push('[' + cur + ']'); cur = ''; } }
  const rows = ['TimeGenerated\tAccount\tDeviceName\tAdditionalFields\tRemoteIP']; let len = rows[0].length, i = 0, j = 0;
  while (len < n) {
    const r = sig.slice(i, i + 4).join(' | ') + '\t' + cells[j % cells.length] + '\t' + sig[(i + 5) % sig.length];
    i = (i + 4) % Math.max(1, sig.length - 6); j++;
    rows.push(r); len += r.length + 1;
  }
  return rows.join('\n').slice(0, n);
}
function jsonFewLines(n, seed) {
  let j = ''; let s = seed; while (j.length < n) j += gen.paste('sentinel', Math.min(n, 6e5), s++).replace(/\n\s*/g, '');
  const third = Math.floor(n / 3);
  return [j.slice(0, third), j.slice(third, 2 * third), j.slice(2 * third, n)].join('\n');
}
function ticketBundle(n, seed) {
  const head = '=== ZENDESK ALERT BUNDLE v1 · Bundle: cfc-zz12ab ===\nFamily: Identity sign-in risk | Platform: Microsoft Sentinel | Customer: Fabrikam · code: cust-q8w2\n';
  return (head + gen.paste('ticket', n, seed)).slice(0, n);
}
const SHAPES = { 'a console results grid': consoleGrid, 'a JSON export on three lines': jsonFewLines, 'a ticket bundle': ticketBundle };

// ---- 1, 2: Node, one worker per run ---------------------------------------------------------------------------------
const WORKER_SRC = `
const { parentPort, workerData } = require('worker_threads');
const { loadEngine } = require(workerData.loader);
const eng = loadEngine(workerData.engine); eng.reset();
const t0 = Date.now(); const out = eng.sanitize(workerData.text, {});
parentPort.postMessage({ ms: Date.now() - t0, outLen: out.length, rows: eng.get('mapping').size });`;
function runInWorker(text, budgetMs) {
  return new Promise(resolve => {
    const w = new Worker(WORKER_SRC, { eval: true, workerData: { text, engine: ENGINE, loader: path.join(__dirname, 'engine-node.js') } });
    const t0 = Date.now();
    const timer = setTimeout(() => { w.terminate(); resolve({ stopped: true, ms: Date.now() - t0 }); }, budgetMs);
    w.on('message', m => { clearTimeout(timer); w.terminate(); resolve(m); });
    w.on('error', e => { clearTimeout(timer); resolve({ error: String(e).slice(0, 200) }); });
  });
}
const sec = ms => (ms / 1000).toFixed(1) + ' s';
async function nodePart() {
  console.log('1. Long runs in the engine (Node), 320,000 characters in 6 s and 1,000,000 in 15 s each');
  for (const [name, make] of Object.entries(RUNS)) {
    for (const [n, budget] of [[320000, 6000], [1000000, 15000]]) {
      const r = await runInWorker(make(n), budget);
      check(`${name}, ${n.toLocaleString('en-US')} characters: sanitized in ${r.stopped ? 'more than ' + sec(budget) : r.ms != null ? sec(r.ms) : '-'}`, !r.stopped && !r.error && r.outLen > 0, r);
      if (r.stopped) break;   // the larger size would only take longer
    }
  }
  console.log('2. The brief\'s three shapes in the engine (Node), 320,000 characters in 8 s and 1,000,000 in 20 s each');
  for (const [name, make] of Object.entries(SHAPES)) {
    for (const [n, budget] of [[320000, 8000], [1000000, 20000]]) {
      const text = make(n, 31031);
      const r = await runInWorker(text, budget);
      check(`${name}, ${n.toLocaleString('en-US')} characters (${text.split('\n').length.toLocaleString('en-US')} lines, the longest ${Math.max(...text.split('\n').map(l => l.length)).toLocaleString('en-US')}): ${r.stopped ? 'stopped at ' + sec(budget) : sec(r.ms || 0)}, ${r.rows || 0} values`, !r.stopped && !r.error && r.rows > 0, r);
    }
  }
}

// ---- 3: the page -----------------------------------------------------------------------------------------------------
async function pagePart() {
  const { chromium } = require('playwright');
  const { serveBuild } = require('./harness');
  const srv = await serveBuild(FILE);
  const browser = await chromium.launch();
  const open = async () => {
    const ctx = await browser.newContext({ serviceWorkers: 'block', permissions: ['clipboard-read', 'clipboard-write'], viewport: { width: 1440, height: 900 }, acceptDownloads: true });
    const page = await ctx.newPage(); const errors = [];
    page.on('pageerror', e => errors.push(String(e).slice(0, 300)));
    await page.addInitScript(() => { try { for (const k of ['sanitizer_onboarded_v1', 'sanitizer_trial_end_note', 'sanitizer_install_prompt_seen_v1', 'sanitizer_tips_off', 'sanitizer_tip_select_v1']) localStorage.setItem(k, '1'); } catch (e) {} });
    await page.goto(srv.url); await page.waitForFunction(() => typeof sanitize === 'function' && typeof runSanitize === 'function');
    await page.evaluate(() => { try { _orgNudgeShown = true; } catch (e) {} });
    return { ctx, page, errors };
  };
  const pasteRun = async (page, text, budget) => {
    await page.evaluate(t => navigator.clipboard.writeText(t), text);
    await page.focus('#rawInput'); const t0 = Date.now();
    await page.keyboard.press('Control+V');
    const ok = await page.waitForFunction(() => outputArea.value.length > 0 && !running && !engineJob, null, { timeout: budget, polling: 250 }).then(() => true, () => false);
    return { ok, ms: Date.now() - t0 };
  };
  const fileRun = async (page, text, budget) => {
    const t0 = Date.now();
    await page.setInputFiles('#fileInput', { name: 'big.log', mimeType: 'text/plain', buffer: Buffer.from(text, 'utf8') });
    const ok = await page.waitForFunction(() => !!filePreview && !document.getElementById('filePreview').hidden && filePreview.out.length > 0, null, { timeout: budget, polling: 250 }).then(() => true, () => false);
    return { ok, ms: Date.now() - t0 };
  };
  const tokenRe = /\b(?:USER|HOST|IP_INT|IP_EXT|ORG|DOMAIN|GUID|NAME|SECRET|ID_REF|GEO|HASH)_\d{2,}\b/;

  console.log('3. The page: 320,000-character logs pasted, copied, restored and opened as a file (each step inside its budget)');
  for (const [name, make] of Object.entries(SHAPES)) {
    const text = make(320000, 41041);
    const { ctx, page, errors } = await open();
    try {
      const p = await pasteRun(page, text, 25000);
      check(`${name}, pasted: output in ${sec(p.ms)} (budget 25 s)`, p.ok, p);
      if (!p.ok) continue;
      const out = await page.evaluate(() => outputArea.value);
      check(`${name}, pasted: the whole log was sanitized (no free-plan cut, no value of the case left)`, !/FREE LIMIT/.test(out) && await page.evaluate(o => [...mapping.keys()].filter(k => k.length >= 6).every(k => !o.toLowerCase().includes(k)), out));
      // Copy, as Naor clicks it: the clipboard holds the header, the separator line and the whole output.
      await page.evaluate(() => navigator.clipboard.writeText('-'));
      const c0 = Date.now(); await page.click('#btnCopy');
      const copied = await page.waitForFunction(o => navigator.clipboard.readText().then(t => t.length > o.length && t.includes(o.slice(-2000))), out, { timeout: 10000, polling: 250 }).then(() => true, () => false);
      check(`${name}, Copy: the clipboard holds the whole ${out.length.toLocaleString('en-US')}-character output in ${sec(Date.now() - c0)} (budget 10 s)`, copied);
      // The case is saved and listed in Cases.
      const listed = await page.waitForFunction(() => document.querySelectorAll('#histList .hist-item').length > 0, null, { timeout: 8000 }).then(() => true, () => false);
      check(`${name}: the case is listed in Cases`, listed);
      // Restore: the output pasted back in Restore mode gives the real values back, no token left.
      await page.evaluate(() => document.querySelector('#modeSeg button[data-mode="restore"]').click());
      await page.evaluate(t => navigator.clipboard.writeText(t), out);
      await page.focus('#rawInput'); const r0 = Date.now();
      await page.keyboard.press('Control+A'); await page.keyboard.press('Control+V');
      const restored = await page.waitForFunction(() => outputArea.value.length > 0 && !running, null, { timeout: 20000, polling: 250 }).then(() => true, () => false);
      const back = await page.evaluate(() => outputArea.value);
      check(`${name}, Restore: back in ${sec(Date.now() - r0)} (budget 20 s), no token left, the length of the log`, restored && !tokenRe.test(back) && Math.abs(back.length - text.length) < text.length * 0.02, { restored, token: (back.match(tokenRe) || [])[0], len: back.length, want: text.length });
    } finally { check(`${name}, pasted: no page error`, errors.length === 0, errors); await ctx.close(); }
    { const { ctx, page, errors } = await open();
      try {
        const f = await fileRun(page, text, 25000);
        check(`${name}, opened as a file: the preview holds the sanitized copy in ${sec(f.ms)} (budget 25 s)`, f.ok && await page.evaluate(re => new RegExp(re).test(filePreview.out), tokenRe.source), f);
      } finally { check(`${name}, opened as a file: no page error`, errors.length === 0, errors); await ctx.close(); } }
  }

  console.log('4. The page: 1,000,000 characters pasted and opened as a file; a long run pasted at 320,000');
  { const text = consoleGrid(1000000, 51051);
    { const { ctx, page, errors } = await open();
      try { const p = await pasteRun(page, text, 60000); check(`a console results grid, 1,000,000 characters pasted: output in ${sec(p.ms)} (budget 60 s)`, p.ok, p); }
      finally { check('1,000,000 characters pasted: no page error', errors.length === 0, errors); await ctx.close(); } }
    { const { ctx, page, errors } = await open();
      try { const f = await fileRun(page, text, 60000); check(`a console results grid, 1,000,000 characters as a file: preview in ${sec(f.ms)} (budget 60 s)`, f.ok, f); }
      finally { check('1,000,000 characters as a file: no page error', errors.length === 0, errors); await ctx.close(); } } }
  for (const name of ['spaces padding a column', 'a hex blob', 'a digit run']) {
    const { ctx, page, errors } = await open();
    try { const p = await pasteRun(page, 'Ticket 4471 from jroe@contoso.example\n' + RUNS[name](320000), 25000);
      check(`${name}, 320,000 characters pasted: output in ${sec(p.ms)} (budget 25 s), the address masked`, p.ok && await page.evaluate(() => !/jroe@/.test(outputArea.value)), p); }
    finally { check(`${name}, pasted: no page error`, errors.length === 0, errors); await ctx.close(); }
  }
  await browser.close(); await srv.close();
}

(async () => {
  await nodePart();
  if (!NODE_ONLY) await pagePart();
  console.log(`\nTOTAL ${pass}/${pass + fail} passed`);
  process.exit(fail ? 1 : 0);
})().catch(e => { console.error(e); process.exit(1); });
