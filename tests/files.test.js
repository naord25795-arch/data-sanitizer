#!/usr/bin/env node
'use strict';
// Files in and out (release R11b of docs/ROADMAP.md, 1.14.10), in a real page:
//   1. files the page cannot read (binary, failed decoding) are refused, and nothing downloads;
//   2. Restore never passes raw text through: a paste or a file with no known token shows, copies and downloads nothing,
//      and offers "Sanitize it instead";
//   3. a large file is sanitized as before, shown in a read-only preview (counts, the leak scan with Locate, the coverage
//      per column), and downloads only on "Download sanitized file"; it gives the same output and mapping as a paste;
//   4. a small file's report over the panes: the coverage per column, "Mask this column", its own download;
//   5. download names: sanitized-<case name>-<time>.<ext>, never the original file name; REAL-DATA- for the files with
//      real values (Restore, mappings, the case file, the settings), which still open again.
// Synthetic data only (fictional names, documentation IPs, example domains).
//   node tests/files.test.js [build.html]
const fs = require('fs');
const { chromium } = require('playwright');
const { serveBuild } = require('./harness');

const file = process.argv.slice(2).find(a => !a.startsWith('--')) || 'src/pwa/app/index.html';
let URL = '';
const DAY = 86400000;

let pass = 0, fail = 0;
function check(label, ok, detail) {
  if (ok) { pass++; console.log('  ok   ' + label); }
  else { fail++; console.log('  FAIL ' + label + (detail !== undefined ? '  -> ' + JSON.stringify(detail).slice(0, 400) : '')); }
}

async function open(browser, init = {}, perms) {
  const ctx = await browser.newContext({ acceptDownloads: true, serviceWorkers: 'block' });
  if (perms) await ctx.grantPermissions(perms, { origin: URL.replace(/\/app\/.*$/, '') });
  await ctx.addInitScript(init => {
    try {
      const seed = Object.assign({ sanitizer_onboarded_v1: '1', sanitizer_trial_end_note: '1', sanitizer_install_prompt_seen_v1: '1', sanitizer_tips_off: '1', sanitizer_tip_select_v1: '1' }, init);
      for (const [k, v] of Object.entries(seed)) if (localStorage.getItem(k) === null) localStorage.setItem(k, v);
    } catch (e) {}
  }, init);
  const page = await ctx.newPage();
  const errors = [];
  page.on('pageerror', e => errors.push(String(e)));
  await page.setViewportSize({ width: 1400, height: 900 });
  await page.goto(URL);
  await page.waitForFunction(() => typeof sanitize === 'function');
  await page.evaluate(() => { _orgNudgeShown = true; });   // the empty-Watch-List nudge would cover the toasts checked below
  return { ctx, page, errors };
}
const EXPIRED_TRIAL = { sanitizer_trial_v1: JSON.stringify({ start: Date.now() - 30 * DAY }) };
const upload = (page, name, buffer, mimeType) => page.setInputFiles('#fileInput', { name, mimeType: mimeType || 'text/plain', buffer: Buffer.isBuffer(buffer) ? buffer : Buffer.from(buffer, 'utf8') });
async function nextDownload(page, ms = 6000) {
  try {
    const d = await page.waitForEvent('download', { timeout: ms });
    return { name: d.suggestedFilename(), text: fs.readFileSync(await d.path(), 'utf8') };
  } catch (e) { return null; }
}
const notice = page => page.$eval('#fileNotice', e => e.hidden ? '' : e.textContent);
const out = page => page.$eval('#outputArea', e => e.value);
async function paste(page, text) {
  await page.evaluate(t => { document.getElementById('rawInput').value = t; }, text);
  await page.click('#btnSanitize');
  await page.waitForFunction(() => document.getElementById('outputArea').value.trim().length > 0);
}
async function waitPreview(page) { await page.waitForFunction(() => !document.getElementById('filePreview').hidden, null, { timeout: 20000 }); }
async function waitCoverage(page) { await page.waitForFunction(() => !!document.querySelector('#fpCoverage table') || /No likely leak|Possible leaks/.test(document.getElementById('fpLeaks').textContent) && !/[.…] \d+%|Checking/.test(document.getElementById('fpLeaks').textContent), null, { timeout: 20000 }); }

// A large synthetic CSV (over HL_MAX_CHARS, 250000 characters): Caller holds accounts under a header the engine does not
// read; Computer holds hosts; Mail holds addresses.
const CALLERS = ['jroe', 'bcole', 'mvered', 'nbar', 'okatz', 'lshani', 'tmizrahi', 'ycohen'];
function bigCsv(rows, opts = {}) {
  const head = opts.mail ? 'Timestamp,Caller,Computer,Mail,Note' : 'Timestamp,Caller,Computer,Event,Note';
  const body = Array.from({ length: rows }, (_, i) => `2026-11-07T10:${String(i % 60).padStart(2, '0')}:00Z,${CALLERS[i % 8]}${i % 13},ws-fin-${String(i % 40).padStart(2, '0')},${opts.mail ? CALLERS[i % 8] + '.x@contoso.example' : 'Logon'},synthetic padding text for the large file test line ${i}`);
  return head + '\n' + body.join('\n');
}

async function refusals(browser) {
  console.log('1. Files the page cannot read');
  const { ctx, page, errors } = await open(browser, EXPIRED_TRIAL);
  const cases = [
    ['an xlsx (zip signature)', 'report.xlsx', Buffer.from([0x50, 0x4B, 0x03, 0x04, 0x14, 0x00, 0x06, 0x00, 0x08, 0x00, 0x00, 0x00]), /Excel workbook/],
    ['a PDF', 'report.pdf', Buffer.from('%PDF-1.7\n%\xE2\xE3\xCF\xD3\n1 0 obj', 'latin1'), /a PDF/],
    ['an image', 'shot.png', Buffer.from([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13]), /an image/],
    ['a binary with NUL bytes', 'dump.log', Buffer.concat([Buffer.from('header '), Buffer.from([0, 1, 2, 0, 0, 3, 0xFF, 0, 7])]), /binary file/],
    ['UTF-16 with no byte order mark', 'export.csv', Buffer.from('User,Computer\njroe,ws-fin-07\n', 'utf16le'), /not UTF-8/],
    ['an older code page (Windows-1252 accents)', 'names.csv', Buffer.from('Name,City\nH\xE9l\xE8ne Martin,Orl\xE9ans\nC\xE9line Dupont,S\xE8te\nJ\xE9r\xF4me Roe,N\xEEmes\n', 'latin1'), /not UTF-8/],
  ];
  const before = await page.evaluate(() => ({ used: dailyCount(), size: mapping.size }));
  for (const [what, name, buf, re] of cases) {
    await page.evaluate(() => { document.getElementById('rawInput').value = ''; document.getElementById('outputArea').value = ''; });
    const dl = nextDownload(page, 1200);
    await upload(page, name, buf, 'application/octet-stream');
    await page.waitForFunction(() => !document.getElementById('fileNotice').hidden, null, { timeout: 4000 }).catch(() => {});
    const n = await notice(page);
    check(`refused: ${what}, says what it is and to save it as CSV (UTF-8)`, re.test(n) && /Save it as CSV \(UTF-8\)/.test(n) && /nothing was downloaded/i.test(n), n);
    check(`refused: ${what}, nothing in the panes, no preview, no download`, !(await page.$eval('#rawInput', e => e.value)) && !(await out(page)) && await page.$eval('#filePreview', e => e.hidden) && (await dl) === null);
  }
  const after = await page.evaluate(() => ({ used: dailyCount(), size: mapping.size }));
  check('refused files: no log of the daily limit used, no token minted', JSON.stringify(before) === JSON.stringify(after), [before, after]);
  // Text the page can read: UTF-16 with a byte order mark, UTF-8 with one, and UTF-8 with one stray replacement character.
  for (const [what, buf] of [['UTF-16 with a byte order mark', Buffer.concat([Buffer.from([0xFF, 0xFE]), Buffer.from('Logon CONTOSO\\jroe on ws-fin-07\n', 'utf16le')])],
    ['UTF-8 with a byte order mark', Buffer.concat([Buffer.from([0xEF, 0xBB, 0xBF]), Buffer.from('Logon CONTOSO\\jroe on ws-fin-07\n')])],
    ['UTF-8 with one stray replacement character', Buffer.from('Logon CONTOSO\\jroe on ws-fin-07 �\n' + 'filler line of a normal synthetic log\n'.repeat(40))]]) {
    await page.evaluate(() => { document.getElementById('rawInput').value = ''; document.getElementById('outputArea').value = ''; });
    await upload(page, 'ok.log', buf);
    await page.waitForFunction(() => document.getElementById('outputArea').value.trim().length > 0, null, { timeout: 5000 }).catch(() => {});
    const o = await out(page);
    check(`read: ${what}, sanitized, no notice`, /DOMAIN_\d+\\USER_\d+ on HOST_\d+/.test(o) && !(await notice(page)), [o.slice(0, 80), await notice(page)]);
  }
  check('refusals: no page errors', errors.length === 0, errors);
  await ctx.close();
}

async function restoreGuard(browser) {
  console.log('2. Restore never passes raw text through');
  const RAW = 'Logon CONTOSO\\jroe on SRV-FIN-01 from 192.0.2.4\nmail dana.levi@contoso.example';
  {
    const { ctx, page, errors } = await open(browser, EXPIRED_TRIAL, ['clipboard-read', 'clipboard-write']);
    await paste(page, 'Logon CONTOSO\\adavis on SRV-HR-02');
    const tokenized = await out(page);
    await page.click('[data-mode="restore"]');
    await page.evaluate(t => { document.getElementById('rawInput').value = t; }, RAW);
    await page.click('#btnSanitize');
    await page.waitForTimeout(200);
    check('paste with no token: nothing shown as restored', (await out(page)) === '' && await page.$eval('#outRestored', e => e.hidden || !e.textContent.trim()));
    check('paste with no token: Copy and Export are off', await page.evaluate(() => document.getElementById('btnCopy').disabled && document.getElementById('btnExport').disabled));
    check('paste with no token: says it looks like a raw log, offers Sanitize it instead', /holds no tokens: it looks like a raw log/.test(await notice(page)) && !!(await page.$('#btnGuardSanitize')), await notice(page));
    const dl = nextDownload(page, 1000);
    await page.evaluate(() => document.getElementById('btnExport').click());
    check('paste with no token: Export downloads nothing', (await dl) === null);
    await page.click('#btnGuardSanitize');
    await page.waitForFunction(() => appMode === 'sanitize' && document.getElementById('outputArea').value.trim().length > 0);
    const o = await out(page);
    check('Sanitize it instead: switches to Sanitize and sanitizes the text there', !/jroe|SRV-FIN-01|dana\.levi/.test(o) && /DOMAIN_01\\USER_\d+/.test(o), o);
    check('Sanitize it instead: the Restore pane no longer holds the raw log', await page.evaluate(() => !_restoreStash || (!_restoreStash.raw && !_restoreStash.out)));
    check('Sanitize it instead: the notice is gone', !(await notice(page)));
    // Tokens of another case only.
    await page.click('[data-mode="restore"]');
    await page.evaluate(() => { document.getElementById('rawInput').value = 'USER_77 signed in on HOST_88'; });
    await page.click('#btnSanitize');
    await page.waitForTimeout(200);
    check('tokens of another case only: nothing restored, says so and names them', (await out(page)) === '' && /no tokens of this case \(2 token-shaped words .*USER_77, HOST_88/.test(await notice(page)), await notice(page));
    // A real reply restores, as before.
    await page.evaluate(t => { document.getElementById('rawInput').value = 'The AI says: ' + t; }, tokenized);
    await page.click('#btnSanitize');
    await page.waitForTimeout(200);
    check('a reply with tokens of this case restores as before, no notice', /The AI says: Logon CONTOSO\\adavis on SRV-HR-02/.test(await out(page)) && !(await notice(page)), await out(page));
    // ⌘/Ctrl+Shift+O with a raw log on the clipboard: nothing is restored and the clipboard is left as it was.
    await page.evaluate(t => navigator.clipboard.writeText(t), RAW);
    await page.evaluate(() => pasteRestoreCopy());
    await page.waitForTimeout(300);
    check('paste, restore and copy with a raw log: the clipboard keeps the raw log, nothing restored', (await page.evaluate(() => navigator.clipboard.readText())) === RAW && (await out(page)) === '' && /holds no tokens/.test(await notice(page)));
    check('guard (paste): no page errors', errors.length === 0, errors);
    await ctx.close();
  }
  // A file with no token, in Restore mode: small (the panes) and large (a download), with and without a mapping.
  {
    const { ctx, page, errors } = await open(browser, EXPIRED_TRIAL);
    await page.click('[data-mode="restore"]');
    const csv = 'Timestamp,Caller,Computer\n2026-11-07T10:00:00Z,jroe7,ws-fin-07\n2026-11-07T10:01:00Z,bcole3,ws-fin-08\n2026-11-07T10:02:00Z,dkatz1,ws-fin-09';
    let dl = nextDownload(page, 1500);
    await upload(page, 'export.csv', csv, 'text/csv');
    await page.waitForTimeout(400);
    check('small file, no mapping, no token: the guard names the file, nothing downloads', /This file holds no tokens/.test(await notice(page)) && (await out(page)) === '' && (await dl) === null, await notice(page));
    await page.click('#btnGuardSanitize');
    await page.waitForFunction(() => appMode === 'sanitize' && document.getElementById('outputArea').value.trim().length > 0);
    await page.waitForTimeout(300);
    check('small file, Sanitize it instead: sanitized as the file it was, with its report', !/ws-fin-07/.test(await out(page)) && await page.$eval('#fileReport', e => !e.hidden && /export\.csv/.test(e.textContent)));
    await page.click('[data-mode="restore"]');
    dl = nextDownload(page, 2500);
    await upload(page, 'big.csv', bigCsv(3000), 'text/csv');
    await page.waitForTimeout(800);
    check('large file, with a mapping, no token of it: nothing downloads, the guard says so', (await dl) === null && /This file holds no tokens/.test(await notice(page)), await notice(page));
    await page.click('#btnGuardSanitize');
    await waitPreview(page);
    check('large file, Sanitize it instead: the sanitized copy opens in the preview', await page.evaluate(() => appMode === 'sanitize' && !!filePreview && !/ws-fin-07/.test(filePreview.out)));
    check('guard (files): no page errors', errors.length === 0, errors);
    await ctx.close();
  }
}

async function preview(browser) {
  console.log('3. A large file: preview, then download');
  const BIG = bigCsv(3000, { mail: true });
  // Trial (new browser): no line limit, so the copy holds the whole file.
  const { ctx, page, errors } = await open(browser);
  await page.evaluate(() => { document.getElementById('optEmail').checked = false; });   // addresses leak, so the scan has finds
  const dl0 = nextDownload(page, 3500);
  await upload(page, 'contoso-ticket-4711.csv', BIG, 'text/csv');
  await waitPreview(page);
  check('the preview opens; nothing downloads by itself', (await dl0) === null && await page.$eval('#filePreview', e => !e.hidden));
  check('the preview names the file, its size and lines', /contoso-ticket-4711\.csv · \d+ KB · 3,001 lines/.test(await page.$eval('#fpMeta', e => e.textContent)), await page.$eval('#fpMeta', e => e.textContent));
  const win = await page.evaluate(() => ({ lines: document.querySelectorAll('#fpWindow .fp-line').length, range: document.getElementById('fpRange').textContent, html: document.getElementById('fpWindow').innerHTML.length }));
  check('a window of 200 lines, never the whole text as HTML', win.lines === 200 && /Lines 1–200 of 3,001/.test(win.range) && win.html < 60000, win);
  await page.click('#fpNext');
  check('Next shows the next 200 lines', /Lines 201–400 of 3,001/.test(await page.$eval('#fpRange', e => e.textContent)));
  await page.click('#fpPrev');
  await waitCoverage(page);
  await page.waitForFunction(() => /Possible leaks|No likely leak/.test(document.getElementById('fpLeaks').textContent));
  check('the counts by category', /\d+ HOST/.test(await page.$eval('#fpCounts', e => e.textContent)), await page.$eval('#fpCounts', e => e.textContent));
  const leaks = await page.$eval('#fpLeaks', e => e.textContent);
  check('the leak scan of the copy finds the readable addresses (email detector off)', /Possible leaks in the copy — \d+ emails?/.test(leaks), leaks.slice(0, 200));
  await page.click('#fpLeaks .fp-locate');
  const hit = await page.evaluate(() => { const m = document.querySelector('#fpWindow mark.fp-hit'); return m ? { text: m.textContent, line: m.closest('.fp-line').getAttribute('data-n') } : null; });
  check('Locate moves the window to the find and marks it', !!hit && /@contoso\.example$/.test(hit.text), hit);
  const cov = await page.$eval('#fpCoverage', e => e.textContent);
  check('the coverage per column flags Caller (accounts left readable) and Mail', /Caller0 of 3,000/.test(cov) && /look like accounts and stayed readable/.test(cov) && /Computer3,000 of 3,000/.test(cov), cov.slice(0, 300));
  check('most identifier-like values readable: the warning shows', await page.$eval('#fpWarn', e => !e.hidden && /still readable/.test(e.textContent)));
  // The first click warns, the second downloads.
  let dl = nextDownload(page, 1500);
  await page.click('#fpDownload');
  check('with the warning, the first click asks first and downloads nothing', (await dl) === null && /Download anyway/.test(await page.$eval('#fpDownload', e => e.textContent)));
  // Mask this column: Caller as USER.
  await page.click('#fpCoverage tr.fr-flag .fr-mask');
  await page.waitForFunction(() => /Caller3,000 of 3,000/.test(document.getElementById('fpCoverage').textContent), null, { timeout: 20000 });
  const masked = await page.evaluate(() => ({ caller: /jroe0|bcole1/.test(filePreview.out), cat: [...mapping.values()].filter(v => v.category === 'Masked column (USER)').length, btn: document.getElementById('fpDownload').textContent }));
  check('Mask this column: the values are tokens in the copy and in the mapping, the download asks no more', !masked.caller && masked.cat >= 100 && masked.btn === 'Download sanitized file', masked);
  dl = nextDownload(page, 6000);
  await page.click('#fpDownload');
  let d = await dl;
  if (!d) { dl = nextDownload(page, 6000); await page.click('#fpDownload'); d = await dl; }   // the mail column may still warn
  check('Download sanitized file: downloads, the preview closes', !!d && await page.$eval('#filePreview', e => e.hidden));
  check('the download: sanitized-<case name>-<time>.csv, never the file\'s own name', !!d && /^sanitized-[\p{L}\p{N}-]+-\d{4}-\d\d-\d\d-\d\d-\d\d-\d\d\.csv$/u.test(d.name) && !/contoso|4711|ticket/i.test(d.name), d && d.name);
  check('the download holds the copy, Caller and hosts masked', !!d && !/jroe0|ws-fin-07/.test(d.text) && d.text.split('\n').length === 3001);
  // A later paste of the case keeps the column's tokens (the sweep).
  const tok = await page.evaluate(() => mapping.get('jroe0').token);
  await paste(page, 'Escalated: jroe0 called again');
  check('a later paste keeps the masked column\'s token', (await out(page)).includes('Escalated: ' + tok + ' called again'), await out(page));
  // Close discards.
  await page.evaluate(() => { document.getElementById('optEmail').checked = true; });
  dl = nextDownload(page, 2000);
  await upload(page, 'other.csv', bigCsv(3000), 'text/csv');
  await waitPreview(page);
  await page.click('#fpCancel');
  check('Close: nothing downloads, says so', (await dl) === null && await page.$eval('#filePreview', e => e.hidden) && /nothing was downloaded/i.test(await page.$eval('#toast', e => e.textContent)));
  check('preview: no page errors', errors.length === 0, errors);
  await ctx.close();

  // The large-file path gives the same output and the same mapping as a paste of the same text.
  {
    const { ctx, page, errors } = await open(browser);
    const text = bigCsv(3000) + '\nDisplay Name: Dana Levi\nUser: CONTOSO\\dlevi signed in on SRV-APP-01 from 192.0.2.10';
    await upload(page, 'same.csv', text, 'text/csv');
    await waitPreview(page);
    const viaFile = await page.evaluate(() => ({ out: filePreview.out, map: JSON.stringify([...mapping.entries()].map(([k, v]) => [k, v.token]).sort()) }));
    await page.click('#fpCancel');
    await page.evaluate(() => { resetCase(); });
    await page.evaluate(t => { document.getElementById('rawInput').value = t; }, text);
    await page.evaluate(() => runSanitize());
    const viaPaste = await page.evaluate(() => ({ out: document.getElementById('outputArea').value, map: JSON.stringify([...mapping.entries()].map(([k, v]) => [k, v.token]).sort()) }));
    check('the large-file path: the same output as a paste of the same text', viaFile.out === viaPaste.out, [viaFile.out.slice(-120), viaPaste.out.slice(-120)]);
    check('the large-file path: the same mapping as a paste of the same text', viaFile.map === viaPaste.map);
    check('same as a paste: no page errors', errors.length === 0, errors);
    await ctx.close();
  }
}

async function smallReport(browser) {
  console.log('4. A small file: its report over the panes');
  const { ctx, page, errors } = await open(browser);
  const csv = 'Timestamp;Caller;Computer;Event\n' + Array.from({ length: 12 }, (_, i) => `2026-11-07 10:${String(i).padStart(2, '0')};${CALLERS[i % 8]}${i};ws-fin-${10 + i};Logon`).join('\n');
  await upload(page, 'fabrikam-case-99.csv', csv, 'text/csv');
  await page.waitForFunction(() => !document.getElementById('fileReport').hidden, null, { timeout: 5000 });
  const rep = await page.$eval('#fileReport', e => e.textContent);
  check('the report: the file, its lines and delimiter, the counts', /fabrikam-case-99\.csv · 13 lines · semicolon-separated/.test(rep) && /12 HOST/.test(rep), rep.slice(0, 200));
  check('the report: Caller flagged, Computer masked', /Caller0 of 12/.test(rep) && /stayed readable/.test(rep) && /Computer12 of 12/.test(rep), rep);
  await page.selectOption('#fileReport tr.fr-flag .fr-cat', 'USER');
  await page.click('#fileReport tr.fr-flag .fr-mask');
  await page.waitForTimeout(300);
  const o = await out(page);
  check('Mask this column: the output masks the column, the report updates', !/jroe0|bcole1/.test(o) && /;USER_\d+;HOST_\d+;Logon/.test(o) && /Caller12 of 12/.test(await page.$eval('#fileReport', e => e.textContent)), o.slice(0, 160));
  const dl = nextDownload(page);
  await page.click('#btnFileDownload');
  const d = await dl;
  check('Download sanitized file: sanitized-<case name>-<time>.csv with the output', !!d && /^sanitized-[\p{L}\p{N}-]+-\d{4}-[\d-]+\.csv$/u.test(d.name) && !/fabrikam/i.test(d.name) && d.text === o, d && d.name);
  await page.evaluate(() => { const r = document.getElementById('rawInput'); r.value += '\nanother line'; r.dispatchEvent(new Event('input')); });
  check('editing the input hides the report (it was the file\'s)', await page.$eval('#fileReport', e => e.hidden));
  // A file whose identifiers are all masked: no flag, no warning.
  await upload(page, 'signins.csv', 'UserPrincipalName,UserDisplayName,DeviceName\ndana.levi@contoso.example,Dana Levi,ws-fin-07\nomer.k@contoso.example,Omer Katz,ws-fin-08', 'text/csv');
  await page.waitForFunction(() => !document.getElementById('fileReport').hidden, null, { timeout: 5000 });
  check('a file fully masked: no flagged column, no warning', await page.evaluate(() => !document.querySelector('#fileReport tr.fr-flag') && !document.getElementById('fileReportWarn')));
  check('small file: no page errors', errors.length === 0, errors);
  await ctx.close();
}

async function names(browser) {
  console.log('5. Download names');
  // Pro (trial) with "Remember on this browser": the case's name.
  {
    const { ctx, page, errors } = await open(browser);
    await paste(page, 'Logon CONTOSO\\jroe on SRV-FIN-01, mail dana.levi@contoso.example');
    await page.waitForTimeout(1000);
    const caseName = await page.evaluate(async () => (await histGetAll())[0].name);
    const safe = caseName.normalize('NFC').replace(/[^\p{L}\p{N}]+/gu, '-').replace(/^-+|-+$/g, '');
    const get = async (sel, viaMenu) => { const dl = nextDownload(page); if (viaMenu) await page.evaluate(id => document.getElementById(id).click(), sel); else await page.click(sel); return dl; };
    let d = await get('#btnExport');
    check('Export (Sanitize): sanitized-<case name>-<time>.txt', !!d && d.name.startsWith('sanitized-' + safe + '-') && /\d{4}-\d\d-\d\d-\d\d-\d\d-\d\d\.txt$/.test(d.name), [d && d.name, safe]);
    d = await get('btnJson', true);
    check('Mapping JSON: REAL-DATA-mapping-<case name>-<time>.json', !!d && d.name.startsWith('REAL-DATA-mapping-' + safe + '-') && d.name.endsWith('.json'), d && d.name);
    check('Mapping JSON: the toast says it holds real values', /holds real values/.test(await page.$eval('#toast', e => e.textContent)));
    const mapJson = d && d.text;
    d = await get('btnCsv', true);
    check('Mapping CSV: REAL-DATA-mapping-<case name>-<time>.csv', !!d && d.name.startsWith('REAL-DATA-mapping-') && d.name.endsWith('.csv'), d && d.name);
    d = await get('btnSaveCase', true);
    check('Save case: REAL-DATA-case-<case name>-<time>.json', !!d && d.name.startsWith('REAL-DATA-case-' + safe + '-') && d.name.endsWith('.json'), d && d.name);
    const caseJson = d && d.text;
    d = await get('btnExportCfg', true);
    check('Export settings: REAL-DATA-settings-<time>.json, no case name', !!d && /^REAL-DATA-settings-\d{4}-\d\d-\d\d-\d\d-\d\d-\d\d\.json$/.test(d.name), d && d.name);
    check('the export menu says which files hold real values', (await page.$$eval('#exportMenu .real-tag', t => t.length)) === 3);
    await page.click('[data-mode="restore"]');
    const tokenized = await page.evaluate(() => _sanitizeStash.out);
    await page.evaluate(t => { document.getElementById('rawInput').value = t; }, tokenized);
    await page.click('#btnSanitize');
    await page.waitForTimeout(200);
    d = await get('#btnExport');
    check('Export (Restore): REAL-DATA-restored-<case name>-<time>.txt', !!d && d.name.startsWith('REAL-DATA-restored-' + safe + '-') && /SRV-FIN-01/.test(d.text), d && d.name);
    // They open again whatever their name.
    await page.click('[data-mode="sanitize"]');
    await page.evaluate(() => resetCase());
    await page.setInputFiles('#fileCase', { name: 'REAL-DATA-case-x.json', mimeType: 'application/json', buffer: Buffer.from(caseJson || '{}') });
    await page.waitForTimeout(300);
    check('a REAL-DATA- case file opens again', (await page.evaluate(() => mapping.size)) > 0);
    await page.evaluate(() => resetCase());
    await page.setInputFiles('#fileImport', { name: 'REAL-DATA-mapping-x.json', mimeType: 'application/json', buffer: Buffer.from(mapJson || '{}') });
    await page.waitForTimeout(300);
    check('a REAL-DATA- mapping imports again', (await page.evaluate(() => mapping.size)) > 0);
    check('names (Pro): no page errors', errors.length === 0, errors);
    await ctx.close();
  }
  // Free plan: no case, the time only.
  {
    const { ctx, page, errors } = await open(browser, EXPIRED_TRIAL);
    await paste(page, 'Logon CONTOSO\\jroe on SRV-FIN-01');
    const dl = nextDownload(page);
    await page.click('#btnExport');
    const d = await dl;
    check('free plan: sanitized-<time>.txt (no case)', !!d && /^sanitized-\d{4}-\d\d-\d\d-\d\d-\d\d-\d\d\.txt$/.test(d.name), d && d.name);
    const csv = 'User,Computer\njroe,ws-fin-07\nbcole,ws-fin-08';
    await upload(page, 'secret-customer-name.csv', csv, 'text/csv');
    await page.waitForFunction(() => !document.getElementById('fileReport').hidden, null, { timeout: 5000 });
    const dl2 = nextDownload(page);
    await page.click('#btnFileDownload');
    const d2 = await dl2;
    check('free plan, a file: sanitized-<time>.csv, never the file\'s own name', !!d2 && /^sanitized-\d{4}-[\d-]+\.csv$/.test(d2.name), d2 && d2.name);
    check('names (free): no page errors', errors.length === 0, errors);
    await ctx.close();
  }
  // Pro with "Remember on this browser" off: no case is saved, so the time only.
  {
    const { ctx, page, errors } = await open(browser);
    await page.evaluate(() => { document.getElementById('chkRemember').checked = false; document.getElementById('chkRemember').dispatchEvent(new Event('change')); });
    await paste(page, 'Logon CONTOSO\\jroe on SRV-FIN-01');
    const dl = nextDownload(page);
    await page.click('#btnExport');
    const d = await dl;
    check('Remember off: sanitized-<time>.txt (no case)', !!d && /^sanitized-\d{4}-\d\d-\d\d-\d\d-\d\d-\d\d\.txt$/.test(d.name), d && d.name);
    check('names (Remember off): no page errors', errors.length === 0, errors);
    await ctx.close();
  }
}

async function reviewRound1(browser) {
  console.log('6. From the independent review (round 1)');
  // Restore: token-shaped pieces of a raw log are no sign of an AI reply.
  {
    const { ctx, page, errors } = await open(browser, EXPIRED_TRIAL, ['clipboard-read', 'clipboard-write']);
    await paste(page, 'Logon CONTOSO\\jroe on SRV-FIN-01');   // the case holds USER_01, HOST_01, DOMAIN_01
    await page.click('[data-mode="restore"]');
    // Glued pieces (round 1). A lone token in any letter case counts as a token since round 2: an AI writes host_01 too.
    for (const raw of ['Backup job on SQL_HOST_01 by CONTOSO\\bcole failed', 'Wrote C:\\exports\\domain_01_export.csv for bcole', 'Share \\\\fs01\\USER_01x\\docs for bcole']) {
      await page.evaluate(t => { document.getElementById('rawInput').value = t; }, raw);
      await page.click('#btnSanitize');
      await page.waitForTimeout(150);
      check('guard: a raw log with a token-shaped piece (' + raw.split(' ').slice(0, 3).join(' ') + '…) is not restored', (await out(page)) === '' && /holds/.test(await notice(page)), [await out(page), await notice(page)]);
    }
    await page.evaluate(t => navigator.clipboard.writeText(t), 'Backup job on SQL_HOST_01 for bcole');
    await page.evaluate(() => pasteRestoreCopy());
    await page.waitForTimeout(300);
    check('guard: ⌘/Ctrl+Shift+O with a token-shaped piece leaves the clipboard as it was', (await page.evaluate(() => navigator.clipboard.readText())) === 'Backup job on SQL_HOST_01 for bcole');
    // Round 2: an AI reply that writes a token in lower case, with a plural s, or in a query restores.
    for (const reply of ['The account user_01 signed in on host_01.', 'Both HOST_01s were isolated.', 'DeviceLogonEvents | where DeviceName =~ "host_01"']) {
      await page.evaluate(t => { document.getElementById('rawInput').value = t; }, reply);
      await page.click('#btnSanitize');
      await page.waitForTimeout(150);
      check('a reply with a token in another letter case or a plural restores (' + reply.slice(0, 24) + '…)', /jroe|SRV-FIN-01/.test(await out(page)) && !(await notice(page)), [await out(page), await notice(page)]);
    }
    const big = Array.from({ length: 4000 }, (_, i) => i === 17 ? 'job on HOST_01 finished for jroe' : `2026-11-07 line ${i} CONTOSO\\bcole on ws-fin-${i % 50} synthetic padding for a large raw log`).join('\n');
    const dl = nextDownload(page, 2500);
    await upload(page, 'raw.log', big);
    await page.waitForTimeout(800);
    check('guard: a large raw file with one real token in 4,000 lines downloads nothing, "too few tokens"', (await dl) === null && /too few tokens of this case to be an AI reply \(1 in 4,000 lines\)/.test(await notice(page)), await notice(page));
    await page.evaluate(() => { const r = document.getElementById('rawInput'); r.value = 'HOST_01 is fine'; r.dispatchEvent(new Event('input')); });
    check('guard: editing the input hides the old notice', !(await notice(page)));
    check('guard (review): no page errors', errors.length === 0, errors);
    await ctx.close();
  }
  // Small files with CRLF line ends get their report, and the download keeps CRLF.
  {
    const { ctx, page, errors } = await open(browser);
    const csv = 'Timestamp,Caller,Computer\r\n' + Array.from({ length: 10 }, (_, i) => `2026-11-07 10:0${i},${CALLERS[i % 8]},ws-fin-${10 + i}`).join('\r\n') + '\r\n';
    await upload(page, 'crlf.csv', csv, 'text/csv');
    await page.waitForFunction(() => !document.getElementById('fileReport').hidden, null, { timeout: 5000 }).catch(() => {});
    check('CRLF file: the report shows and flags Caller (one-word accounts)', await page.evaluate(() => !document.getElementById('fileReport').hidden && !!document.querySelector('#fileReport tr.fr-flag')));
    const dl = nextDownload(page);
    await page.click('#btnFileDownload').catch(() => {});
    let d = await dl;
    if (!d) { const dl2 = nextDownload(page); await page.click('#btnFileDownload').catch(() => {}); d = await dl2; }
    check('CRLF file: the download keeps CRLF line ends', !!d && d.text.includes('\r\n') && !/[^\r]\n/.test(d.text), d && JSON.stringify(d.text.slice(0, 60)));
    // A stray quote must not make the coverage check swallow rows (it would report them as masked).
    await upload(page, 'stray.csv', 'Caller,Note\nzquill7,"started note\nbostran3,plain\ncvenm9,plain\ndhallo2,ends"\netols5,plain', 'text/csv');
    await page.waitForFunction(() => /stray\.csv/.test(document.getElementById('fileReport').textContent), null, { timeout: 5000 }).catch(() => {});
    check('a stray quote: the coverage reads every row (Caller 0 of 5, flagged)', /Caller0 of 5/.test(await page.$eval('#fileReport', e => e.textContent)) && await page.evaluate(() => !!document.querySelector('#fileReport tr.fr-flag')), await page.$eval('#fileReport', e => e.textContent.slice(0, 200)));
    check('CRLF (review): no page errors', errors.length === 0, errors);
    await ctx.close();
  }
  // Large files: plain-word accounts repeated over many rows are flagged; Download waits for the checks; correct exports
  // are not flagged; Esc closes the upgrade offer first; Locate past 2,000 characters.
  {
    const { ctx, page, errors } = await open(browser);
    const rows = Array.from({ length: 3000 }, (_, i) => `2026-11-07T10:${String(i % 60).padStart(2, '0')}:00Z,${CALLERS[i % 8]},ws-fin-${String(i % 40).padStart(2, '0')},powershell.exe,Israel,synthetic padding text for the large file test line ${i}`);
    await upload(page, 'big.csv', 'Timestamp,Initiator,DeviceName,FileName,Country,Note\n' + rows.join('\n'), 'text/csv');
    await waitPreview(page);
    await page.waitForFunction(() => !document.getElementById('fpDownload').disabled, null, { timeout: 20000 });
    check('preview: Download waits for the checks (disabled as the preview opens, enabled once they are done)', await page.evaluate(() => {
      const fp = filePreview; openFilePreview(fp.meta, fp.input, fp.out);
      const b = document.getElementById('fpDownload'); return b.disabled && /Checking/.test(b.textContent);
    }));
    await page.waitForFunction(() => !document.getElementById('fpDownload').disabled, null, { timeout: 20000 });
    const cov = await page.$eval('#fpCoverage', e => e.textContent);
    check('preview: 8 accounts repeated over 3,000 rows are flagged', /Initiator0 of 3,000/.test(cov) && /stayed readable \(jroe, bcole, mvered\)/.test(cov), cov.slice(0, 260));
    check('preview: a file name column and a country column are not flagged', await page.evaluate(() => [...document.querySelectorAll('#fpCoverage tr.fr-flag .fr-colname')].map(e => e.textContent).join() === 'Initiator'));
    await page.click('#fpCancel');
    const ah = 'Timestamp,DeviceName,AccountName,FileName,InitiatingProcessFileName,ProcessCommandLine\n' + Array.from({ length: 3000 }, (_, i) => `2026-11-07T10:00:00Z,ws-fin-${String(i % 40).padStart(2, '0')},${CALLERS[i % 8]}${i % 5},${['powershell.exe', 'cmd.exe', 'rundll32.exe'][i % 3]},explorer.exe,-NoP -W Hidden synthetic padding line ${i}`).join('\n');
    await upload(page, 'ah.csv', ah, 'text/csv');
    await waitPreview(page);
    await page.waitForFunction(() => !document.getElementById('fpDownload').disabled, null, { timeout: 20000 });
    check('a correctly sanitized Advanced Hunting export: no flag, no warning', await page.evaluate(() => !document.querySelector('#fpCoverage tr.fr-flag') && document.getElementById('fpWarn').hidden));
    await page.click('#fpCancel');
    const long = 'Id,Note\n' + Array.from({ length: 2000 }, (_, i) => i === 5 ? `${i},${'x'.repeat(3000)} contact ops.lead@contoso.example now` : `${i},${'padding '.repeat(20)}`).join('\n');
    await page.evaluate(() => { document.getElementById('optEmail').checked = false; });
    await upload(page, 'long.csv', long, 'text/csv');
    await waitPreview(page);
    await page.waitForFunction(() => !document.getElementById('fpDownload').disabled, null, { timeout: 20000 });
    await page.click('#fpLeaks .fp-locate');
    check('Locate marks a find past 2,000 characters on its line', await page.evaluate(() => { const m = document.querySelector('#fpWindow mark.fp-hit'); return !!m && /ops\.lead@contoso\.example/.test(m.textContent); }));
    await page.click('#fpCancel');
    await page.evaluate(() => { document.getElementById('optEmail').checked = true; });
    check('large files (review): no page errors', errors.length === 0, errors);
    await ctx.close();
  }
  {
    const { ctx, page, errors } = await open(browser, EXPIRED_TRIAL);
    await upload(page, 'big.csv', bigCsv(3000), 'text/csv');
    await waitPreview(page);
    await page.waitForFunction(() => !document.getElementById('upgradeModal').hidden, null, { timeout: 5000 }).catch(() => {});
    await page.keyboard.press('Escape');
    check('Esc with the upgrade offer over the preview closes the offer first', await page.evaluate(() => document.getElementById('upgradeModal').hidden && !document.getElementById('filePreview').hidden));
    await page.keyboard.press('Escape');
    check('a second Esc closes the preview', await page.$eval('#filePreview', e => e.hidden));
    check('Esc (review): no page errors', errors.length === 0, errors);
    await ctx.close();
  }
  // Refusals: no false refusal of text that starts like a signature word; a NUL past the first 64 KB is still found; a few
  // stray replacement characters in a long log are read.
  {
    const { ctx, page, errors } = await open(browser, EXPIRED_TRIAL);
    for (const [what, buf, refused] of [
      ['a text that starts with "SQLite"', Buffer.from('SQLite error on ws-fin-07 for CONTOSO\\jroe\n'), false],
      ['a text that starts with "GIF89"', Buffer.from('GIF89 banners were blocked on ws-fin-07 for CONTOSO\\jroe\n'), false],
      ['a NUL byte after 64 KB', Buffer.concat([Buffer.from('ok line for CONTOSO\\jroe on ws-fin-07\n'.repeat(2000)), Buffer.from([0, 1, 2, 0])]), true],
      ['five replacement characters in a 600 KB log', Buffer.from(('ok line for CONTOSO\\jroe on ws-fin-07 \uFFFD\n').repeat(5) + 'plain synthetic log line for padding only\n'.repeat(14500)), false]]) {
      await page.evaluate(() => { document.getElementById('rawInput').value = ''; document.getElementById('outputArea').value = ''; hideFileNotice(); });
      await upload(page, 'x.log', buf);
      await page.waitForTimeout(900);
      const n = await notice(page);
      check(`${what}: ${refused ? 'refused' : 'read'}`, refused ? /Save it as CSV/.test(n) : !/Save it as CSV/.test(n), n);
      if (!refused) await page.evaluate(() => { if (filePreview) closeFilePreview(true); });
    }
    check('refusals (review): no page errors', errors.length === 0, errors);
    await ctx.close();
  }
}

async function reviewRound2(browser) {
  console.log('7. From the independent review (round 2)');
  const { ctx, page, errors } = await open(browser);
  const dotted = ['j.roe', 'b.cole', 'm.vered', 'n.bar', 'o.katz'];
  await upload(page, 'callers.csv', 'Timestamp,Caller,Event\n' + Array.from({ length: 3000 }, (_, i) => `2026-11-07T10:00:00Z,${dotted[i % 5]},Logon synthetic padding text for the large file test ${i}`).join('\n'), 'text/csv');
  await waitPreview(page);
  await page.waitForFunction(() => !document.getElementById('fpDownload').disabled, null, { timeout: 20000 });
  check('five dotted accounts over 3,000 rows are flagged, with the warning', await page.evaluate(() => [...document.querySelectorAll('#fpCoverage tr.fr-flag .fr-colname')].map(e => e.textContent).join() === 'Caller' && !document.getElementById('fpWarn').hidden));
  await page.click('#fpCancel');
  const acts = ['ProcessCreated', 'LogonSuccess', 'LogonFailed', 'ConnectionSuccess', 'ConnectionFailed', 'FileCreated', 'FileModified', 'FileDeleted', 'RegistryValueSet', 'ImageLoaded', 'DnsQueryResponse', 'ProcessTerminated'];
  const procs = ['svchost', 'lsass', 'explorer', 'winlogon', 'csrss', 'services', 'spoolsv', 'dllhost', 'conhost', 'taskhostw', 'msedge', 'teams'];
  await upload(page, 'ah2.csv', 'Timestamp,DeviceName,ActionType,ProcessName,Note\n' + Array.from({ length: 3000 }, (_, i) => `2026-11-07T10:00:00Z,ws-fin-${String(i % 40).padStart(2, '0')},${acts[i % 12]},${procs[i % 12]},synthetic padding text for the large file test ${i}`).join('\n'), 'text/csv');
  await waitPreview(page);
  await page.waitForFunction(() => !document.getElementById('fpDownload').disabled, null, { timeout: 20000 });
  check('12 ActionType values and 12 process names: no flag, no warning', await page.evaluate(() => !document.querySelector('#fpCoverage tr.fr-flag') && document.getElementById('fpWarn').hidden), await page.$eval('#fpCoverage', e => e.textContent.slice(0, 200)));
  await page.click('#fpCancel');
  // Mixed line ends (CRLF rows, LF inside a quoted cell): the download keeps LF, it never turns the cell's break into CRLF.
  await upload(page, 'mixed.csv', 'Caller,Note\r\nzquill7,"two\nlines"\r\nbostran3,plain\r\n', 'text/csv');
  await page.waitForFunction(() => /mixed\.csv/.test(document.getElementById('fileReport').textContent), null, { timeout: 5000 }).catch(() => {});
  const dl = nextDownload(page);
  await page.click('#btnFileDownload');
  let d = await dl;
  if (!d) { const dl2 = nextDownload(page); await page.click('#btnFileDownload'); d = await dl2; }
  check('mixed line ends: CRLF between records, the cell keeps its LF (round 3)', !!d && d.text === 'Caller,Note\r\nzquill7,"two\nlines"\r\nbostran3,plain\r\n', d && JSON.stringify(d.text));
  // Round 3: codes are no identifiers; a token in another letter case inside a name, an address or a path does not pass the guard.
  await upload(page, 'codes.csv', 'Timestamp,Caller,Code,ErrorCode,Tag\n' + Array.from({ length: 30 }, (_, i) => `2026-11-07 10:${String(i).padStart(2, '0')},${['j.roe', 'a.moss'][i % 2]},0x3e7,0xC000006A,build_7`).join('\n'), 'text/csv');
  await page.waitForFunction(() => /codes\.csv/.test(document.getElementById('fileReport').textContent), null, { timeout: 5000 }).catch(() => {});
  check('a Code, an ErrorCode and a Tag column of one repeated code are not flagged; Caller is', await page.evaluate(() => [...document.querySelectorAll('#fileReport tr.fr-flag .fr-colname')].map(e => e.textContent).join() === 'Caller'), await page.$eval('#fileReport', e => e.textContent.slice(0, 300)));
  await paste(page, 'Logon CONTOSO\\jroe and CONTOSO\\bcole on SRV-FIN-01');   // USER_01, USER_02, HOST_01 (and earlier tokens)
  await page.click('[data-mode="restore"]');
  for (const raw of ['2026-11-07 10:00 login user_01@corp.example from host_01.corp.example 198.51.100.4', 'path C:\\Users\\user_01\\Desktop\\a.txt', 'srv-host_01 down', 'user_02.backup ok']) {
    await page.evaluate(t => { document.getElementById('rawInput').value = t; }, raw);
    await page.click('#btnSanitize');
    await page.waitForTimeout(150);
    check('guard: a lower-case token inside a name, an address or a path does not count (' + raw.slice(0, 22) + '…)', (await out(page)) === '' && /holds/.test(await notice(page)), [await out(page), await notice(page)]);
  }
  await page.evaluate(t => { document.getElementById('rawInput').value = t; }, 'Isolate HOST_01.DOMAIN_01 now.');
  await page.evaluate(() => { mapping.set('__split', { token: 'DOMAIN_01', prefix: 'DOMAIN', category: 'Domain', css: 'domain', displayOriginal: 'corp.example' }); });
  await page.click('#btnSanitize');
  await page.waitForTimeout(150);
  check('guard: a split host as the engine writes it (HOST_01.DOMAIN_01) counts', /^Isolate \S+\.corp\.example now\.$/.test(await out(page)) && !/HOST_01/.test(await out(page)) && !(await notice(page)), [await out(page), await notice(page)]);
  // R12 review finding 4: a large CSV with an Analyst column (many accounts, no header bar) must not send every account through
  // redactHeaderBarMailboxes(). Before the fix this 3,000-account file took ~34 s; the guard keeps it fast.
  const slowMs = await page.evaluate(() => {
    mapping = new Map(); counters = {}; ignoreSet = new Set();
    let csv = 'Time,Analyst,Computer,Event\n';
    for (let i = 0; i < 3000; i++) csv += '2026-11-07T10:00:00Z,jroe.fin' + i + ',ws-fin-' + (i % 90) + ',Logon\n';
    const a = performance.now(); sanitize(csv); return performance.now() - a;
  });
  check('a 3,000-account CSV with an Analyst column sanitizes without the header-bar blow-up (well under 8 s)', slowMs < 8000, slowMs + ' ms');
  check('round 2: no page errors', errors.length === 0, errors);
  await ctx.close();
}

(async () => {
  const served = await serveBuild(file);
  URL = served.url;
  const browser = await chromium.launch();
  const only = process.argv.find(a => /^--part=\d$/.test(a));
  const runs = { 1: refusals, 2: restoreGuard, 3: preview, 4: smallReport, 5: names, 6: reviewRound1, 7: reviewRound2 };
  try {
    for (const [n, fn] of Object.entries(runs)) {
      if (only && only !== '--part=' + n) continue;
      try { await fn(browser); } catch (e) { fail++; console.log('  FAIL part ' + n + ' crashed: ' + (e && e.stack || e)); }
    }
  } finally { await browser.close(); served.close(); }
  console.log(`TOTAL ${pass}/${pass + fail} passed`);
  process.exit(fail ? 1 : 0);
})();
