#!/usr/bin/env node
'use strict';
// Case numbers, automatic names, search and the date filter (1.15.21, Naor's brief of 30 Nov 2026), in a real page:
//   1. a case gets a running number when first saved (C-0001 …), shown in its row, kept after a reload, never given again after a delete;
//      cases saved before numbers existed are numbered once, oldest first;
//   2. a new case is named from its first output: a bundle's ticket number and bundle code, else the alert's name and first host token;
//      a renamed case keeps its name;
//   3. search narrows the list on a number (C-0042 or 42), a ticket number, a token, a real host value (showing the token, never the
//      value), Enter opens the first case found, Esc clears; Ctrl+K focuses the box;
//   4. the date filter (Today / This week / All);
//   5. with encrypted history and a locked tab only numbers and names are searched, and the list says so;
//   6. the AI prompt header carries "Case C-…" on its own line, its first sentence unchanged; nothing typed is stored or sent.
// Synthetic data only (fictional names, documentation IPs, example domains).
//   node tests/case-search.test.js [build.html]
const path = require('path');
const { chromium } = require('playwright');
const { serveBuild } = require('./harness');

const file = process.argv.slice(2).find(a => !a.startsWith('--')) || 'src/pwa/app/index.html';
let URL = '';
const DAY = 86400000;
const PASS = 'synthetic passphrase 7';
let pass = 0, fail = 0;
function check(label, ok, detail) {
  if (ok) { pass++; console.log('  ok   ' + label); }
  else { fail++; console.log('  FAIL ' + label + (detail !== undefined ? '  -> ' + JSON.stringify(detail).slice(0, 400) : '')); }
}
const TRIAL = () => ({ sanitizer_trial_v1: JSON.stringify({ start: Date.now() }) });
const BUNDLE = n => '=== ZENDESK ALERT BUNDLE v1 · Bundle: cfc-ab12c' + n + ' ===\nTicket: #10000' + n + ' · Suspicious sign-in\nHost: WS-QA-0' + n + '\nUser: CONTOSO\\dana.test' + n + '\nIP: 192.0.2.' + (10 + n);
const ALERT = 'Alert name: Suspicious PowerShell\nHost: SRV-ZETA-07\nUser: CONTOSO\\omer.quill';

async function open(browser, init = {}) {
  const ctx = await browser.newContext({ viewport: { width: 1400, height: 900 }, reducedMotion: 'reduce', serviceWorkers: 'block' });
  const requests = [];
  ctx.on('request', r => { if (!r.url().startsWith(new globalThis.URL(URL).origin)) requests.push(r.url()); });
  await ctx.addInitScript(init => {
    try {
      const seed = Object.assign({ sanitizer_onboarded_v1: '1', sanitizer_trial_end_note: '1', sanitizer_install_prompt_seen_v1: '1', sanitizer_tips_off: '1', sanitizer_tip_select_v1: '1', sanitizer_cases_collapsed_v1: '0' }, init);
      for (const [k, v] of Object.entries(seed)) if (localStorage.getItem(k) === null) localStorage.setItem(k, v);
    } catch (e) {}
  }, init);
  const page = await ctx.newPage();
  const errors = [];
  page.on('pageerror', e => errors.push(String(e)));
  page.on('dialog', async d => { try { await d.accept(d.type() === 'prompt' ? PASS : undefined); } catch (e) {} });
  await page.goto(URL);
  await ready(page);
  return { ctx, page, errors, requests };
}
async function ready(page) {
  await page.waitForFunction(() => typeof sanitize === 'function');
  await page.evaluate(() => { try { _orgNudgeShown = true; } catch (e) {} });
}
async function sanitizeText(page, text) {
  await page.evaluate(t => { document.getElementById('rawInput').value = t; }, text);
  await page.click('#btnSanitize');
  await page.waitForFunction(() => /_\d\d/.test(document.getElementById('outputArea').value));
}
const recs = page => page.evaluate(async () => (await histGetAll() || []).map(r => ({ id: r.id, name: r.name, num: r.num, createdAt: r.createdAt, enc: !!(r.data && r.data.__enc) })));
async function waitRecs(page, n, ms = 6000) {
  const end = Date.now() + ms;
  while (Date.now() < end) { if ((await recs(page)).length === n) return true; await page.waitForTimeout(100); }
  return false;
}
async function newCase(page) { await page.click('#btnNewCase'); await page.waitForTimeout(150); }
const rows = page => page.$$eval('#histList .hist-item', els => els.map(e => ({ id: e.getAttribute('data-id'), text: e.textContent, why: (e.querySelector('.hi-why') || {}).textContent || '' })));
async function search(page, q) { await page.fill('#caseSearch', q); await page.waitForTimeout(250); return rows(page); }

async function part1and2(browser) {
  console.log('1-2. Numbers and automatic names');
  const { ctx, page, errors } = await open(browser, TRIAL());
  await sanitizeText(page, BUNDLE(1)); await waitRecs(page, 1);
  await newCase(page); await sanitizeText(page, BUNDLE(2)); await waitRecs(page, 2);
  await newCase(page); await sanitizeText(page, ALERT); await waitRecs(page, 3);
  let r = (await recs(page)).sort((a, b) => a.num - b.num);
  check('numbers 1, 2, 3 in the order the cases were made', r.map(x => x.num).join() === '1,2,3', r);
  check('a bundle names its case by ticket number and bundle code', r[0].name === '#100001 · cfc-ab12c1' && r[1].name === '#100002 · cfc-ab12c2', r.map(x => x.name));
  check('an alert names its case by the alert and its first host token', /^Suspicious PowerShell · HOST_\d+$/.test(r[2].name), r[2].name);
  check('no real value in a name', !r.some(x => /SRV-ZETA|dana\.test|omer\.quill/i.test(x.name)), r.map(x => x.name));
  const shown = await rows(page);
  check('each row shows its number', ['C-0001', 'C-0002', 'C-0003'].every(n => shown.some(s => s.text.includes(n))), shown.map(s => s.text));
  // A renamed case keeps its name through the next save.
  await page.evaluate(async id => { await histUpdate(id, rec => Object.assign(rec, { name: 'Renamed by hand' })); }, r[2].id);
  await sanitizeText(page, ALERT + '\nUser: CONTOSO\\new.extra9'); await page.waitForTimeout(1100);
  check('a renamed case keeps its name and number', (await recs(page)).some(x => x.id === r[2].id && x.name === 'Renamed by hand' && x.num === 3));
  // Delete case 3: the next case is 4, never 3 again; numbers survive a reload.
  await page.evaluate(async id => { await deleteCase(id); }, r[2].id);
  await newCase(page); await sanitizeText(page, BUNDLE(5)); await waitRecs(page, 3);
  r = await recs(page);
  check('a number is never given again after a delete', r.some(x => x.num === 4) && !r.some(x => x.num === 3), r.map(x => x.num));
  await page.waitForTimeout(300); await page.reload(); await ready(page); await page.waitForTimeout(400);
  const after = await rows(page);
  check('numbers show after a reload', ['C-0001', 'C-0002', 'C-0004'].every(n => after.some(s => s.text.includes(n))), after.map(s => s.text));
  // Cases saved before numbers existed are numbered once, oldest first.
  await page.evaluate(async () => {
    const now = Date.now();
    for (const [id, t] of [['case-old-b', now - 3 * 86400000], ['case-old-a', now - 5 * 86400000]])
      await histPut({ id, name: 'Old ' + id.slice(-1), createdAt: t, updatedAt: t, stats: { total: 1 }, data: { kind: 'data-sanitizer-case', version: 1, mapping: [{ original_value: 'old-host-1', anonymized_token: 'HOST_01', category: 'Hostname' }], config: {} } });
    _casesNumbered = false; _casesNumbering = null; await renderHistory();
  });
  r = await recs(page);
  const a = r.find(x => x.id === 'case-old-a'), b = r.find(x => x.id === 'case-old-b');
  check('older cases are numbered once, oldest first, after the highest number', a && b && a.num === 5 && b.num === 6, r.map(x => [x.id, x.num]));
  check('no page error', !errors.length, errors);
  await ctx.close();
}

async function part3and4and6(browser) {
  console.log('3-4, 6. Search, the date filter, the AI prompt header');
  const { ctx, page, errors, requests } = await open(browser, TRIAL());
  await sanitizeText(page, BUNDLE(1)); await waitRecs(page, 1);
  await newCase(page); await sanitizeText(page, BUNDLE(2)); await waitRecs(page, 2);
  await newCase(page); await sanitizeText(page, ALERT); await waitRecs(page, 3);
  const r = (await recs(page)).sort((a, b) => a.num - b.num);
  let s = await search(page, 'C-0002');
  check('the number finds its case', s.length === 1 && s[0].id === r[1].id && /case C-0002/.test(s[0].why), s);
  s = await search(page, '2');
  check('"2" finds C-0002', s.length >= 1 && s[0].id === r[1].id, s);
  s = await search(page, '#100001');
  check('a ticket number finds its case and says so', s.length === 1 && s[0].id === r[0].id && /ticket #100001/.test(s[0].why), s);
  s = await search(page, 'srv-zeta-07');
  check('a real host value finds its case and shows the token, never the value', s.length === 1 && s[0].id === r[2].id && /^host HOST_\d+$/.test(s[0].why.trim()) && !/zeta/i.test(s[0].text), s);
  const tok = s[0].why.trim().split(' ')[1];
  s = await search(page, tok);
  check('a token finds its case', s.some(x => x.id === r[2].id), s);
  s = await search(page, 'no-such-value-xyz');
  check('no match: the list says so', !s.length && await page.$('#caseSearchNone') !== null);
  await page.fill('#caseSearch', 'C-0001'); await page.waitForTimeout(250);
  await page.press('#caseSearch', 'Enter'); await page.waitForTimeout(600);
  check('Enter opens the first case found', await page.evaluate(() => currentCaseId) === r[0].id);
  await page.press('#caseSearch', 'Escape'); await page.waitForTimeout(250);
  check('Esc clears the search', (await page.$eval('#caseSearch', e => e.value)) === '' && (await rows(page)).length === 3);
  await page.evaluate(() => { if (document.activeElement) document.activeElement.blur(); }); await page.keyboard.press('Control+K'); await page.waitForTimeout(150);
  check('Ctrl+K focuses the search box', await page.evaluate(() => document.activeElement && document.activeElement.id === 'caseSearch'));
  // The date filter: one case moved back two weeks.
  await page.evaluate(async id => { await histUpdate(id, rec => Object.assign(rec, { updatedAt: Date.now() - 14 * 86400000 })); await renderHistory(); }, r[1].id);
  await page.selectOption('#caseDateFilter', 'week'); await page.waitForTimeout(250);
  let shown = await rows(page);
  check('This week hides a case older than a week', shown.length === 2 && !shown.some(x => x.id === r[1].id), shown.map(x => x.id));
  await page.selectOption('#caseDateFilter', 'today'); await page.waitForTimeout(250);
  check('Today shows today\'s cases', (await rows(page)).length === 2);
  await page.selectOption('#caseDateFilter', 'all'); await page.waitForTimeout(250);
  check('All shows every case', (await rows(page)).length === 3);
  // The AI prompt header: the open case's number on its own line; the first sentence unchanged.
  const head = await page.evaluate(() => exportText());
  const num = await page.evaluate(() => caseNumLabel(caseNumById.get(currentCaseId)));
  check('the header names the case on its own line', head.includes('\n\nCase ' + num + '\n\n'), head.slice(0, 500));
  check('the header\'s first sentence is unchanged', head.startsWith('The following logs have been sanitized: real values were replaced with consistent placeholder tokens (e.g. HOST_01, USER_01, IP_INT_01, SECRET_01). Each token is a stable identifier'));
  await newCase(page);
  await page.evaluate(() => { document.getElementById('outputArea').value = 'HOST_01 seen'; });
  check('a case not saved yet has no case line', !(await page.evaluate(() => exportText())).includes('\nCase C-'));
  // Nothing typed is stored or sent.
  await search(page, 'srv-zeta-07');
  const dump = await page.evaluate(() => JSON.stringify(Object.assign({}, localStorage)) + JSON.stringify(Object.assign({}, sessionStorage)));
  check('the search text is never stored', !/srv-zeta-07/i.test(dump));
  check('no request leaves the page', !requests.some(u => /srv-zeta|caseSearch|case_search/i.test(u)), requests);
  check('no page error', !errors.length, errors);
  await ctx.close();
}

async function part5(browser) {
  console.log('5. Locked encrypted history');
  const { ctx, page, errors } = await open(browser, TRIAL());
  await sanitizeText(page, BUNDLE(1)); await waitRecs(page, 1);
  await page.click('#btnCasesSettings'); await page.check('#chkHistEncrypt');
  await page.waitForFunction(() => histEncCfg.enabled && histUnlocked);
  await page.click('#btnCasesSettings');
  const flag = await page.evaluate(() => localStorage.getItem('sanitizer_hist_enc_v1'));
  for (let i = 0; i < 12; i++) { await page.waitForTimeout(250); await page.reload(); await ready(page); if (await page.evaluate(f => localStorage.getItem('sanitizer_hist_enc_v1') === f, flag)) break; }
  check('locked after a reload', await page.evaluate(() => histEncCfg.enabled && !histUnlocked));
  let s = await search(page, 'C-0001');
  check('locked: the number still finds the case', s.length === 1);
  s = await search(page, 'ws-qa-01');
  check('locked: a value is not searched, and the list says to unlock', !s.length && await page.$('#caseSearchLocked') !== null);
  check('no page error', !errors.length, errors);
  await ctx.close();
}

async function part7(browser) {
  console.log('7. The independent review of 1.15.21');
  const { ctx, page, errors } = await open(browser, TRIAL());
  // A name never takes free text with a value the engine left readable, nor Restore's text.
  await sanitizeText(page, 'Alert name: Mass download by k.ito from sharepoint\nHost: SRV-ETA-03'); await waitRecs(page, 1);
  let r = await recs(page);
  check('r1 an alert name with a readable value gives no alert part', !/k\.ito/.test(r[0].name) && /^Case · /.test(r[0].name), r[0].name);
  await newCase(page); await sanitizeText(page, 'Ticket: #123456 · Phishing reported by the Vandelay CFO\nHost: SRV-ETA-04'); await waitRecs(page, 2);
  r = await recs(page);
  check('r1 a ticket subject with a readable name keeps the ticket number only', r.some(x => x.name === '#123456'), r.map(x => x.name));
  await newCase(page);
  await page.evaluate(t => { document.getElementById('rawInput').value = t; }, 'Alert name: Suspicious PowerShell\nHost: SRV-ETA-05');
  await page.click('#btnSanitize');
  await page.evaluate(() => { appMode = 'restore'; document.getElementById('outputArea').value = 'Alert name: Suspicious PowerShell on SRV-ETA-05'; });
  await waitRecs(page, 3);
  r = await recs(page);
  check('r1 a save in Restore mode never names the case from Restore\'s text', !r.some(x => /SRV-ETA/.test(x.name)), r.map(x => x.name));
  await page.evaluate(() => { appMode = 'sanitize'; });
  // A bare number finds the case of that number first, never a date in a name.
  let s = await search(page, '1');
  check('r4 "1" finds C-0001 only', s.length === 1 && /C-0001/.test(s[0].text), s.map(x => x.text));
  await page.fill('#caseSearch', ''); await page.waitForTimeout(200);
  // At 1100px and narrower, Ctrl+K puts the focus in the search box.
  await page.setViewportSize({ width: 900, height: 800 }); await page.waitForTimeout(300);
  await page.evaluate(() => { if (document.activeElement) document.activeElement.blur(); });
  await page.keyboard.press('Control+K'); await page.waitForTimeout(250);
  check('r3 narrow screen: Ctrl+K focuses the search box', await page.evaluate(() => document.activeElement && document.activeElement.id === 'caseSearch'));
  // The first list after the upgrade shows the numbers.
  await page.setViewportSize({ width: 1400, height: 900 });
  await page.evaluate(async () => { for (const c of await histGetAll()) { delete c.num; await histPut(c); } localStorage.removeItem('sanitizer_case_seq_v1'); });
  await page.waitForTimeout(300); await page.reload(); await ready(page); await page.waitForTimeout(800);
  const shown = await rows(page);
  check('r5 the first list after the upgrade shows the numbers', shown.length === 3 && ['C-0001', 'C-0002', 'C-0003'].every(n => shown.some(x => x.text.includes(n))), shown.map(x => x.text));
  // Round 2: words shaped like tokens or everyday words that are names never reach a name; a long number is searched in the mappings.
  await newCase(page); await sanitizeText(page, 'Alert name: Malware on NWT_FS_01 by Anna from Amazon\nHost: SRV-ETA-06\nPhone: 0501234567'); await waitRecs(page, 4);
  r = await recs(page);
  check('r2 a host shaped like a token, a first name and a company never reach a name', !r.some(x => /NWT_FS|Anna|Amazon/.test(x.name)), r.map(x => x.name));
  s = await search(page, '0501234567');
  check('r2 a long number is searched in the mappings', s.length === 1 && /PHONE_\d+/.test(s[0].why), s);
  s = await search(page, '1234');
  check('r2 a ticket number matches whole, never as the start of another', !s.some(x => /ticket/.test(x.why)), s.map(x => x.why));
  await page.fill('#caseSearch', ''); await page.waitForTimeout(200);
  check('no page error', !errors.length, errors);
  await ctx.close();
  // The free plan shows no search box.
  const f = await open(browser, { sanitizer_trial_v1: JSON.stringify({ start: Date.now() - 30 * DAY }) });
  await f.page.evaluate(() => renderHistory()); await f.page.waitForTimeout(300);
  check('free plan: no search box', await f.page.$eval('#caseSearchBar', e => e.hidden));
  await f.ctx.close();
}

(async () => {
  const served = await serveBuild(file);
  URL = served.url;
  const browser = await chromium.launch();
  try {
    for (const fn of [part1and2, part3and4and6, part5, part7]) {
      try { await fn(browser); } catch (e) { fail++; console.log('  FAIL crashed: ' + (e && e.stack || e).toString().split('\n').slice(0, 4).join(' | ')); }
    }
  } finally { await browser.close(); await served.close(); }
  console.log(`TOTAL ${pass}/${pass + fail} passed`);
  process.exit(fail ? 1 : 0);
})();
