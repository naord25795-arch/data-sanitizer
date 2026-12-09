#!/usr/bin/env node
'use strict';
// Release R18, "a quality meter from real use" (docs/ROADMAP.md, items 1 to 3), in a real page:
//   1. what is counted per paste: a value masked by hand (the selection menu), Mask everywhere, a re-tag, Keep original (the token card,
//      Unmask), a Report a miss (once per report), and the values the leak banner lists on the paste's first run; a re-run of the same
//      paste is not a new paste, a sample is not counted;
//   2. WHAT IS STORED (the release's most important test): the stored record holds the day and numbers only, by kind and by an engine
//      category; no value, no word of the paste, no token, no hash, no case id, under any action; a custom Watch List prefix (which can
//      be a customer's name) is stored as OTHER; a record written with anything else is cleaned when it is read;
//   3. where it is kept: under "Remember on this browser" only (off: in memory for the tab, the key removed), Clear history clears it
//      (with saved cases and without);
//   4. the header figure: misses per paste over the last 30 pastes, the trend against the 30 before, hidden at 1000px and narrower,
//      no overflow; a click opens the detail by kind, by category and by week; Esc and ✕ close it; N waits while it is open;
//   5. nothing is sent: no request carries the counts, diagnostics() has no field of them, the meter's code makes no call;
//   6. a cancelled re-run puts the action's count back; a large file is one paste, its preview's first scan its banner count.
//   7. independent review of 1.15.7: two tabs; Clear history or "Remember on this browser" off in one, the other does not write the
//      cleared counts back.
// Synthetic data only (fictional names, documentation IPs, example domains).
//   node tests/quality-meter.test.js [build.html] [--part=N]
const fs = require('fs');
const path = require('path');
const { chromium } = require('playwright');
const { serveBuild } = require('./harness');

const file = process.argv.slice(2).find(a => !a.startsWith('--')) || 'src/pwa/app/index.html';
let URL = '';
const KEY = 'sanitizer_quality_v1';

let pass = 0, fail = 0;
function check(label, ok, detail) {
  if (ok) { pass++; console.log('  ok   ' + label); }
  else { fail++; console.log('  FAIL ' + label + (detail !== undefined ? '  -> ' + JSON.stringify(detail).slice(0, 500) : '')); }
}
const TRIAL = () => ({ sanitizer_trial_v1: JSON.stringify({ start: Date.now() }) });

async function open(browser, init = {}, size = { width: 1400, height: 900 }) {
  const ctx = await browser.newContext({ viewport: size, serviceWorkers: 'block' });
  await ctx.addInitScript(init => {
    try {
      const seed = Object.assign({ sanitizer_onboarded_v1: '1', sanitizer_trial_end_note: '1', sanitizer_install_prompt_seen_v1: '1', sanitizer_tips_off: '1', sanitizer_tip_select_v1: '1' }, init);
      for (const [k, v] of Object.entries(seed)) if (localStorage.getItem(k) === null) localStorage.setItem(k, v);
    } catch (e) {}
  }, init);
  const page = await ctx.newPage();
  const errors = [], requests = [];
  page.on('pageerror', e => errors.push(String(e)));
  page.on('request', r => requests.push({ url: r.url(), body: r.postData() || '' }));
  page.__dialogs = []; page.__answer = true;
  page.on('dialog', async d => { page.__dialogs.push(d.message()); try { page.__answer ? await d.accept() : await d.dismiss(); } catch (e) {} });
  await page.goto(URL);
  await page.waitForFunction(() => typeof sanitize === 'function');
  await page.evaluate(() => { try { _orgNudgeShown = true; } catch (e) {} });
  return { ctx, page, errors, requests };
}
async function sanitizeText(page, text) {
  await page.evaluate(t => { document.getElementById('rawInput').value = t; }, text);
  await page.click('#btnSanitize');
  await page.waitForFunction(() => document.getElementById('outputArea').value.trim().length > 0);
  await page.waitForTimeout(50);
  return page.$eval('#outputArea', o => o.value);
}
const stored = page => page.evaluate(k => localStorage.getItem(k), KEY);
const meter = page => page.evaluate(() => ({ shown: !$('qualityMeter').hidden && $('qualityMeter').getBoundingClientRect().width > 0, value: $('qualityValue').textContent,
  trend: $('qualityTrend').textContent, n: qualityPastes.length, cur: qualityCurrent ? JSON.parse(JSON.stringify(qualityCurrent)) : null }));
const visible = (page, sel) => page.$eval(sel, e => { const r = e.getBoundingClientRect(); const s = getComputedStyle(e);
  return !e.hidden && r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none'; }).catch(() => false);
async function selectInOutput(page, text) {
  await page.evaluate(() => { if (diffMode) $('btnHighlight').click(); });
  await page.waitForTimeout(150);
  const ok = await page.evaluate(t => { const o = outputArea; const i = o.value.indexOf(t); if (i < 0) return false; o.hidden = false; o.focus(); o.setSelectionRange(i, i + t.length); return true; }, text);
  await page.waitForTimeout(120);
  const b = await page.$eval('#outputArea', e => { const r = e.getBoundingClientRect(); return { x: r.x + 40, y: r.y + 30 }; });
  await page.dispatchEvent('#outputArea', 'mouseup', { clientX: b.x, clientY: b.y });
  await page.waitForTimeout(80);
  return ok;
}

// The synthetic paste of this test and every value in it: none of them, nor any word of the paste, may reach the store. Internal IPs are
// made at run time from numbers, as tests/fixtures.test.js builds them (the repository's real-data guard).
const ip4 = (...n) => n.join('.');
const PASTE = [
  'Alert: Suspicious sign-in for Dana Brenner (dana.brenner@contoso.example)',
  'Host Name: ws-fin-07  IP: ' + ip4(10, 20, 30, 40),
  'User: CONTOSO\\jroe  Device: kestrelpad',
  'Note: the vendor Fabrikam Harbor confirmed; ticket SOC-48213; contact Omer Lavi.',
].join('\n');
const PASTE_VALUES = ['Dana', 'Brenner', 'dana.brenner', 'contoso', 'ws-fin-07', ip4(10, 20, 30, 40), 'jroe', 'kestrelpad', 'Fabrikam', 'Harbor', '48213', 'Omer', 'Lavi', 'Suspicious', 'vendor', 'confirmed'];
// What a stored record may hold: these words, engine prefixes, dates and numbers. Every string of the stored JSON is read.
const ALLOWED_WORDS = new Set(['v', 'p', 'd', 'k', 'c', 'mask', 'everywhere', 'retag', 'keep', 'report', 'banner', 'OTHER']);
function storeProblems(raw, prefixes, extraValues = []) {
  if (raw == null) return [];
  const probs = [];
  let o; try { o = JSON.parse(raw); } catch (e) { return ['not JSON']; }
  const walk = (x, where) => {
    if (typeof x === 'number') { if (!Number.isInteger(x) || x < 0) probs.push('number ' + x + ' at ' + where); return; }
    if (typeof x === 'string') { if (!/^\d{4}-\d{2}-\d{2}$/.test(x)) probs.push('string "' + x + '" at ' + where); return; }
    if (Array.isArray(x)) { x.forEach((y, i) => walk(y, where + '[' + i + ']')); return; }
    if (x && typeof x === 'object') { for (const [k, y] of Object.entries(x)) { if (!ALLOWED_WORDS.has(k) && !prefixes.includes(k)) probs.push('key "' + k + '" at ' + where); walk(y, where + '.' + k); } return; }
    probs.push('other value at ' + where);
  };
  walk(o, '$');
  const low = raw.toLowerCase();
  for (const v of PASTE_VALUES.concat(extraValues)) if (low.includes(v.toLowerCase())) probs.push('holds "' + v + '"');
  if (/[A-Z][A-Z0-9]*_\d{2}/.test(raw)) probs.push('holds a token');
  if (/case-|report-|anon-/.test(raw)) probs.push('holds an id');
  return probs;
}
const prefixesOf = page => page.evaluate(() => [...REPORT_KNOWN_PREFIXES]);

async function part1(browser) {
  console.log('1. What is counted per paste');
  const { ctx, page, errors } = await open(browser, TRIAL());
  check('before any paste the header figure is hidden', !(await meter(page)).shown);
  // A sample is not real use.
  const sampleOk = await page.evaluate(() => { const b = $('btnSample'); if (!b) return 'no sample button'; b.click(); return true; });
  await page.waitForTimeout(400);
  const sampleOut = await page.evaluate(() => { if (!outputArea.value.trim()) runSanitize(); return outputArea.value.trim().length; });
  check('a built-in sample, sanitized, is not counted', sampleOk === true && sampleOut > 0 && (await meter(page)).n === 0, { sampleOut, m: await meter(page) });

  let out = await sanitizeText(page, PASTE);
  let m = await meter(page);
  check('a paste is one record with the day; the figure shows', m.n === 1 && m.shown && /^\d{4}-\d{2}-\d{2}$/.test(m.cur.d), m);
  const banner0 = await page.evaluate(() => scanOutputLeaks().reduce((n, g) => n + g.count, 0));
  check('the banner\'s finds of the first run are counted (' + banner0 + ')', (m.cur.k.banner || 0) === banner0, { banner0, rec: m.cur });
  await sanitizeText(page, PASTE);
  check('sanitizing the same paste again is not a new paste', (await meter(page)).n === 1);

  // Mask everywhere from the banner (a likely miss); counted once, with the group's category.
  const ev = await page.evaluate(() => {
    const g = scanOutputLeaks().find(x => x.values && x.values.length && !/^(?:SECRET|CARD|SSN|IBAN)$/.test(x.prefix));
    if (!g) return { err: 'no banner group: ' + outputArea.value };
    redactLeakValue(g.values[0], g.prefix); return { prefix: g.prefix };
  });
  await page.waitForTimeout(300);
  let m2 = await meter(page);
  check('Mask everywhere: everywhere 1, by the group\'s category; its re-run is not a new paste', !ev.err && m2.n === 1 && m2.cur.k.everywhere === 1 && m2.cur.c.everywhere[ev.prefix] === 1, { ev, cur: m2.cur });

  // A value masked by hand from the selection menu, with a real click on its category.
  await selectInOutput(page, 'Fabrikam Harbor');
  await page.click('#selPopup button[data-prefix="ORG"]');
  await page.waitForTimeout(300);
  m = await meter(page);
  check('a value masked by hand from the selection menu: mask 1, by its category; its re-run is not a new paste', m.n === 1 && m.cur.k.mask === 1 && m.cur.c.mask.ORG === 1, m.cur);

  // A re-tag from the token menu, then Keep original from the token card (just this case and always), then Unmask.
  await page.evaluate(() => { tmToken = mapping.get('ws-fin-07').token; tmRetag('NAME'); });
  await page.waitForTimeout(200);
  m = await meter(page);
  check('a re-tag: retag 1, by the category chosen', m.cur.k.retag === 1 && m.cur.c.retag.NAME === 1, m.cur);
  await page.evaluate(() => { keepOriginalOnce(mapping.get('contoso\\jroe').token); });
  await page.evaluate(() => { const k = [...mapping.keys()].find(x => mapping.get(x).prefix === 'IP_INT' || mapping.get(x).prefix === 'IP'); if (k) keepOriginal(mapping.get(k).token); });
  await page.evaluate(() => { const k = [...mapping.keys()].find(x => mapping.get(x).prefix === 'NAME'); if (k){ tmToken = mapping.get(k).token; tmUnmask(); } });
  await page.waitForTimeout(200);
  m = await meter(page);
  check('Keep original (just this case, always) and Unmask: keep 3, by the token\'s category', m.cur.k.keep === 3 && Object.values(m.cur.c.keep).reduce((a, b) => a + b, 0) === 3, m.cur);

  // A report: counted once, also when its kind or look-alike changes (the same tray entry).
  await page.evaluate(() => { const info = mapping.get('dana.brenner@contoso.example'); const out = outputArea.value; openReportPanel({ kind: 'fp', token: info.token, pos: out.search(wholeValueRegex(info.token)) }); });
  await page.waitForTimeout(150);
  await page.evaluate(() => { rpState.seed++; rebuildReport(); rpState.kind = 'type'; rebuildReport(); closeReportPanel(); });
  m = await meter(page);
  check('Report a miss: report 1, once, also after Another look-alike and a change of kind', m.cur.k.report === 1, m.cur);
  check('the figure is the misses of the paste: mask, Mask everywhere, re-tag and Keep original (1 + 1 + 1 + 3 = 6), not the reports nor the banner',
    m.value === '6.0', m);

  // A new paste: a second record; the actions now count there.
  await sanitizeText(page, 'Logon of CONTOSO\\mhadad on ws-fin-09 from ' + ip4(10, 20, 30, 41));
  m = await meter(page);
  check('a new paste is a second record; the figure is the mean of both (6 + 0) / 2', m.n === 2 && m.value === '3.0' && !m.cur.k.mask, m);
  check('no page errors', errors.length === 0, errors);
  await ctx.close();
}

async function part2(browser) {
  console.log('2. What is stored: the day and numbers only');
  const { ctx, page, errors } = await open(browser, TRIAL());
  const prefixes = await prefixesOf(page);
  // The checker itself: a value, a word of the paste, a token, an id or a text field in a record is caught.
  const bad = ['{"v":1,"p":[{"d":"2026-11-11","k":{"mask":1},"c":{"mask":{"jroe":1}}}]}', '{"v":1,"p":[{"d":"2026-11-11","k":{},"c":{},"t":"x"}]}',
    '{"v":1,"p":[{"d":"2026-11-11","k":{"mask":1},"c":{"mask":{"HOST":1}},"h":"ws-fin-07"}]}', '{"v":1,"p":[{"d":"HOST_01","k":{},"c":{}}]}', '{"v":1,"p":[{"d":"2026-11-11","k":{"mask":-1},"c":{}}]}'];
  check('the store checker catches a value, a text field, a word of the paste, a token and a bad number', bad.every(x => storeProblems(x, prefixes).length > 0)
    && storeProblems('{"v":1,"p":[{"d":"2026-11-11","k":{"mask":1},"c":{"mask":{"HOST":1}}}]}', prefixes).length === 0, bad.map(x => storeProblems(x, prefixes)));
  const states = [];
  await sanitizeText(page, PASTE); states.push(['after a paste', await stored(page)]);
  await page.evaluate(() => { selText = 'Fabrikam'; manualSanitize('ORG'); }); await page.waitForTimeout(150); states.push(['after a hand mask', await stored(page)]);
  // A custom Watch List prefix can be a customer's name: never stored, OTHER in its place.
  await page.evaluate(() => { selText = 'Harbor'; manualSanitize('FABRIKAM'); }); await page.waitForTimeout(150); states.push(['after a custom prefix', await stored(page)]);
  await page.evaluate(() => { const g = scanOutputLeaks().find(x => x.values && x.values.length && !/^(?:SECRET|CARD|SSN|IBAN)$/.test(x.prefix)); if (g) redactLeakValue(g.values[0], g.prefix); });
  await page.waitForTimeout(150); states.push(['after Mask everywhere', await stored(page)]);
  await page.evaluate(() => { tmToken = mapping.get('ws-fin-07').token; tmRetag('ORG'); }); states.push(['after a re-tag', await stored(page)]);
  await page.evaluate(() => { keepOriginalOnce(mapping.get('contoso\\jroe').token); }); states.push(['after Keep original', await stored(page)]);
  await page.evaluate(() => { const info = [...mapping.values()].find(v => v.prefix === 'USER' || v.prefix === 'NAME'); const out = outputArea.value; openReportPanel({ kind: 'fp', token: info.token, pos: out.search(wholeValueRegex(info.token)) }); closeReportPanel(); });
  states.push(['after a report', await stored(page)]);
  await sanitizeText(page, 'Second paste: Kalanit Ozeri on lab-qx-31'); states.push(['after a second paste', await stored(page)]);
  const extra = ['Kalanit', 'Ozeri', 'lab-qx-31', 'FABRIKAM', 'Second'];
  for (const [when, raw] of states) check('the store holds the day and numbers only, ' + when, raw && storeProblems(raw, prefixes, extra).length === 0, { raw, probs: storeProblems(raw, prefixes, extra) });
  const last = JSON.parse(states[states.length - 1][1]);
  check('a custom Watch List prefix is stored as OTHER', last.p.some(r => r.c.mask && r.c.mask.OTHER === 1) && !/FABRIKAM/i.test(states[states.length - 1][1]), last);
  // Nothing else in localStorage holds a count of the meter (one key only).
  const keys = await page.evaluate(() => Object.keys(localStorage).filter(k => /quality|meter|miss/i.test(k)));
  check('one storage key, ' + KEY, keys.length === 1 && keys[0] === KEY, keys);

  // A record written with anything else (a value as a field, text, a token, a negative or broken number) is cleaned when it is read.
  const poisoned = JSON.stringify({ v: 1, p: [
    { d: '2026-11-02', k: { mask: 2, everywhere: -1, retag: 1.5, note: 4 }, c: { mask: { HOST: 2, 'Dana Brenner': 1 }, retag: { USER_01: 1 } }, text: 'jroe on ws-fin-07' },
    { d: 'yesterday', k: { mask: 1 } }, 'ws-fin-07', null,
    { d: new Date().toISOString().slice(0, 10), k: { keep: 1 }, c: { keep: { NAME: 1 } } },
  ] });
  const ctx2 = await browser.newContext({ viewport: { width: 1400, height: 900 }, serviceWorkers: 'block' });
  await ctx2.addInitScript(p => { try { if (!sessionStorage.getItem('seeded')) { sessionStorage.setItem('seeded', '1'); localStorage.setItem('sanitizer_quality_v1', p);
    for (const [k, v] of Object.entries({ sanitizer_onboarded_v1: '1', sanitizer_tips_off: '1', sanitizer_install_prompt_seen_v1: '1' })) localStorage.setItem(k, v); } } catch (e) {} }, poisoned);
  const p2 = await ctx2.newPage(); const e2 = []; p2.on('pageerror', e => e2.push(String(e)));
  await p2.goto(URL); await p2.waitForFunction(() => typeof sanitize === 'function');
  const read = await p2.evaluate(() => JSON.parse(JSON.stringify(qualityPastes)));
  check('a poisoned record is cleaned when read: bad records dropped, bad fields and bad numbers left out', read.length >= 1 && read.length <= 2
    && JSON.stringify(read).indexOf('Dana') < 0 && JSON.stringify(read).indexOf('ws-fin-07') < 0 && JSON.stringify(read).indexOf('USER_01') < 0
    && JSON.stringify(read).indexOf('note') < 0 && !read.some(r => r.k.everywhere != null || r.k.retag != null), read);
  await p2.evaluate(() => { rawInput.value = 'Logon of jroe on ws-fin-11'; runSanitize(); });
  const after = await p2.evaluate(k => localStorage.getItem(k), KEY);
  check('…and the next save writes clean records only', storeProblems(after, prefixes).length === 0, { after, probs: storeProblems(after, prefixes) });
  check('no page errors', errors.length === 0 && e2.length === 0, errors.concat(e2));
  await ctx2.close();
  await ctx.close();
}

async function part3(browser) {
  console.log('3. Where it is kept: "Remember on this browser", Clear history');
  const { ctx, page, errors } = await open(browser, TRIAL());
  await sanitizeText(page, PASTE);
  check('with "Remember on this browser" on (default), the counts are saved', !!(await stored(page)));
  await page.evaluate(() => { const c = $('chkRemember'); c.checked = false; c.dispatchEvent(new Event('change', { bubbles: true })); });
  check('turned off: the key is removed', (await stored(page)) === null);
  await page.evaluate(() => { selText = 'kestrelpad'; manualSanitize('HOST'); });
  await sanitizeText(page, 'Logon of CONTOSO\\mhadad on ws-fin-09');
  const m = await meter(page);
  check('off: the counts go on in this tab\'s memory, nothing is written', m.n === 2 && (await stored(page)) === null, { m, s: await stored(page) });
  await page.evaluate(() => { const c = $('chkRemember'); c.checked = true; c.dispatchEvent(new Event('change', { bubbles: true })); });
  const back = await stored(page);
  check('turned on again: the counts of this tab are saved', !!back && JSON.parse(back).p.length === 2, back);

  // Clear history with no saved case: a question about the counts alone, then the counts are gone.
  page.__dialogs = [];
  await page.evaluate(() => { $('casesSettings').hidden = false; });
  await page.evaluate(async () => { await histClearAll(); histPendingSaves.clear(); });
  page.__answer = false;
  await page.click('#btnHistClear'); await page.waitForTimeout(300);
  check('Clear history with no saved case asks about the counts; Cancel keeps them', page.__dialogs.some(d => /quality meter/.test(d)) && (await meter(page)).n === 2 && !!(await stored(page)), page.__dialogs);
  page.__answer = true;
  await page.click('#btnHistClear'); await page.waitForTimeout(300);
  check('…OK clears them: memory, storage and the figure', (await meter(page)).n === 0 && (await stored(page)) === null && !(await meter(page)).shown, await meter(page));

  // Clear history with saved cases: one question names both, and both go.
  await sanitizeText(page, PASTE);
  await page.waitForTimeout(1200);
  const cases = await page.evaluate(async () => { await flushAutosave(); return ((await histGetAll()) || []).length; });
  page.__dialogs = [];
  await page.click('#btnHistClear'); await page.waitForTimeout(500);
  const left = await page.evaluate(async () => ((await histGetAll()) || []).length);
  check('Clear history with saved cases: the question names the counts too, and both are cleared', cases >= 1 && page.__dialogs.some(d => /saved case/.test(d) && /quality meter/.test(d)) && left === 0 && (await meter(page)).n === 0 && (await stored(page)) === null,
    { cases, left, dialogs: page.__dialogs });
  check('no page errors', errors.length === 0, errors);
  await ctx.close();
}

async function part4(browser) {
  console.log('4. The header figure, its trend, and the detail');
  const { ctx, page, errors } = await open(browser, TRIAL(), { width: 1280, height: 800 });
  // 60 pastes: the 30 before with 2 misses each, the last 30 with 1 each: 1.0, down.
  const seed = (before, last) => page.evaluate(([before, last]) => {
    const today = qualityDay();
    qualityPastes = []; qualityByInput.clear(); qualityCurrent = null;
    for (let i = 0; i < 30; i++) qualityPastes.push({ d: today, k: before ? { mask: before } : {}, c: before ? { mask: { HOST: before } } : {} });
    for (let i = 0; i < 30; i++) qualityPastes.push({ d: today, k: last ? { keep: last, banner: 2 } : { banner: 2 }, c: last ? { keep: { NAME: last }, banner: { NAME: 2 } } : { banner: { NAME: 2 } } });
    renderQualityMeter(); return { v: $('qualityValue').textContent, t: $('qualityTrend').textContent, title: $('qualityMeter').title };
  }, [before, last]);
  let r = await seed(2, 1);
  check('misses per paste over the last 30 pastes: 1.0, trend down against 2.0 before', r.v === '1.0' && r.t === '↓' && /last 30 pastes/.test(r.title) && /2\.0 per paste/.test(r.title), r);
  r = await seed(1, 2);
  check('more misses now: trend up', r.v === '2.0' && r.t === '↑', r);
  r = await seed(1, 1);
  check('about the same: trend flat', r.v === '1.0' && r.t === '→', r);
  r = await page.evaluate(() => { qualityPastes = qualityPastes.slice(-35); renderQualityMeter(); return { v: $('qualityValue').textContent, t: $('qualityTrend').textContent }; });
  check('fewer than 10 earlier pastes: no trend arrow', r.v === '1.0' && r.t === '', r);
  // The header: visible, inside the header, no overflow, at 1280 and 1001px; hidden at 1000px and narrower.
  for (const w of [1280, 1100, 1001]) {
    await page.setViewportSize({ width: w, height: 800 });
    const h = await page.evaluate(() => { const b = $('qualityMeter').getBoundingClientRect(), hdr = document.querySelector('header.titlebar'), more = $('btnOverflow').getBoundingClientRect();
      return { shown: b.width > 0, inside: b.right <= innerWidth + 0.5 && more.right <= innerWidth + 0.5, overflow: hdr.scrollWidth > hdr.clientWidth + 1, oneLine: b.height < 30 }; });
    check('at ' + w + 'px: the figure is on screen, ⋯ too, no overflow, one line', h.shown && h.inside && !h.overflow && h.oneLine, h);
  }
  for (const w of [1000, 820, 600]) {
    await page.setViewportSize({ width: w, height: 800 });
    check('at ' + w + 'px: the figure hides, so the header keeps its room', !(await visible(page, '#qualityMeter')));
  }
  await page.setViewportSize({ width: 1280, height: 800 });
  // The detail: by kind, by category, by week.
  await page.evaluate(() => { const d = new Date(); d.setDate(d.getDate() - 14); qualityPastes.unshift({ d: qualityDay(d.getTime()), k: { retag: 3 }, c: { retag: { ORG: 3 } } }); renderQualityMeter(); });
  await page.click('#qualityMeter');
  check('a click opens the detail', await visible(page, '#qualityPanel') && (await page.getAttribute('#qualityMeter', 'aria-expanded')) === 'true');
  const txt = await page.$eval('#qualityPanel', e => e.innerText);
  check('the detail: by kind (with the misses total, reports and the banner), by category and by week', /By kind/i.test(txt) && /Misses/.test(txt) && /Reported/.test(txt) && /leak banner/.test(txt)
    && /By category/i.test(txt) && /Name \(NAME\)/.test(txt) && /By week/i.test(txt) && (txt.match(/\d{4}-\d{2}-\d{2}/g) || []).length >= 2, txt);
  // N waits while the detail is open; Esc closes it.
  const caseBefore = await page.evaluate(() => currentCaseId);
  await page.evaluate(() => { if (document.activeElement) document.activeElement.blur(); document.body.dispatchEvent(new KeyboardEvent('keydown', { key: 'n', bubbles: true })); });
  check('N does not start a new case while the detail is open', await visible(page, '#qualityPanel') && (await page.evaluate(() => currentCaseId)) === caseBefore);
  await page.keyboard.press('Escape');
  check('Esc closes the detail', !(await visible(page, '#qualityPanel')));
  await page.click('#qualityMeter'); await page.click('#qpClose');
  check('✕ closes the detail', !(await visible(page, '#qualityPanel')));
  await page.click('#qualityMeter'); await page.mouse.click(300, 400);
  check('a click outside closes the detail', !(await visible(page, '#qualityPanel')));
  // The detail is built from numbers and the engine's words only: no HTML from a stored record.
  const xss = await page.evaluate(() => { qualityPastes.push({ d: qualityDay(), k: { mask: 1 }, c: { mask: { '<img src=x onerror=alert(1)>': 1 } } }); renderQualityMeter(); openQualityPanel(); const h = $('qpBody').innerHTML; closeQualityPanel(); return h; });
  check('a category name is written as text, never as HTML', !/<img/i.test(xss), xss.slice(0, 200));
  check('no page errors', errors.length === 0, errors);
  await ctx.close();
}

async function part5(browser) {
  console.log('5. Nothing is sent');
  const { ctx, page, errors, requests } = await open(browser, Object.assign(TRIAL(), { sanitizer_usage_stats_v1: '1' }));
  await sanitizeText(page, PASTE);
  await page.evaluate(() => { selText = 'kestrelpad'; manualSanitize('HOST'); });
  await page.evaluate(() => { keepOriginalOnce(mapping.get('contoso\\jroe').token); });
  await page.evaluate(() => { tmToken = mapping.get('ws-fin-07').token; tmRetag('ORG'); });
  await page.click('#qualityMeter'); await page.keyboard.press('Escape');
  await page.evaluate(() => { try { document.dispatchEvent(new Event('visibilitychange')); window.dispatchEvent(new Event('pagehide')); } catch (e) {} });
  await page.waitForTimeout(600);
  const sent = requests.filter(r => r.body && /quality|misses|"everywhere"|"retag"|"banner"\s*:/.test(r.body));
  check('no request carries the meter\'s counts (' + requests.length + ' requests seen)', sent.length === 0, sent.map(r => r.url));
  const diag = await page.evaluate(() => Object.keys(diagnostics()).sort());
  check('diagnostics() (the feedback form) has no field of the meter', JSON.stringify(diag) === JSON.stringify(['app_version', 'browser', 'detectors_on', 'input_lines', 'language', 'mode', 'plan', 'preset', 'screen', 'surface', 'token_counts_by_category', 'watch_terms']), diag);
  // The meter's code: no network call, no usage stat.
  const src = fs.readFileSync(path.resolve(__dirname, '..', file), 'utf8');
  const a = src.indexOf('// ===== Quality meter (release R18'), b = src.indexOf('// ===== Version on screen and update notice');
  const code = a >= 0 && b > a ? src.slice(a, b) : '';
  check('the meter\'s code makes no network call and tracks nothing', code.length > 1000 && !/\bfetch\(|sendBeacon|XMLHttpRequest|WebSocket|\btrack\(|Telemetry|formspree|posthog/.test(code), code.length);
  check('no page errors', errors.length === 0, errors);
  await ctx.close();
}

async function part6(browser) {
  console.log('6. A cancelled re-run puts the count back; a large file is one paste');
  const { ctx, page, errors } = await open(browser, TRIAL());
  await sanitizeText(page, PASTE);
  const undo = await page.evaluate(() => { const u = qualityUndoPoint(); qualityCount('mask', 'HOST'); const mid = qualityCurrent.k.mask || 0; qualityRestoreUndo(u);
    return { mid, after: qualityCurrent.k.mask || 0, stored: JSON.parse(localStorage.getItem('sanitizer_quality_v1')).p.slice(-1)[0].k.mask || 0 }; });
  check('the undo point of a re-run puts the action\'s count back, in memory and in storage', undo.mid === 1 && undo.after === 0 && undo.stored === 0, undo);
  const src = fs.readFileSync(path.resolve(__dirname, '..', file), 'utf8');
  check('a cancelled re-run (restoreRerunUndo) and its undo point (rerunUndoPoint) carry the meter', /function restoreRerunUndo\(u\)\{[\s\S]*?qualityRestoreUndo\(u\.quality\)[\s\S]*?\n\}/.test(src) && /quality: qualityUndoPoint\(\)/.test(src));
  // A large file (over HL_MAX_CHARS): one paste; its preview's first leak scan is its banner count, once.
  const rows = ['Time,Host,Account,Note'];
  for (let i = 0; rows.join('\n').length < 260000; i++) rows.push(`2026-11-0${1 + (i % 9)}T10:${String(i % 60).padStart(2, '0')}:00Z,ws-fin-${String(i % 90).padStart(2, '0')},CONTOSO\\user${i % 40},Dana Brenner reviewed ${i}`);
  const big = rows.join('\n');
  const before = (await meter(page)).n;
  await page.evaluate(t => { sanitizeFileDirect({ name: 'big-export.csv', size: t.length }, t); }, big);
  await page.waitForFunction(() => window.filePreview && !document.getElementById('fpScanState'), null, { timeout: 120000 }).catch(() => {});
  await page.waitForTimeout(500);
  const f = await page.evaluate(() => ({ n: qualityPastes.length, cur: JSON.parse(JSON.stringify(qualityCurrent)) }));
  check('a large file is one paste', f.n === before + 1, f);
  const once = await page.evaluate(() => { const b = qualityCurrent.k.banner || 0; scanPreview(); return b; });
  await page.waitForTimeout(3000);
  const again = await page.evaluate(() => qualityCurrent.k.banner || 0);
  check('its preview\'s first scan is its banner count, and a later scan does not add to it', again === once, { once, again });
  check('no page errors', errors.length === 0, errors);
  await ctx.close();
}

// Independent review of 1.15.7: Clear history in one tab removed the counts, and another open tab of the same browser wrote all of them
// back with its next paste (it saves its whole list). Now a tab drops its copy when another tab removes the key.
async function part7(browser) {
  console.log('7. Two tabs: Clear history or "Remember on this browser" off in one tab, the other does not write the counts back');
  const { ctx, page: a, errors } = await open(browser, TRIAL());
  await sanitizeText(a, PASTE);
  await sanitizeText(a, 'Logon of CONTOSO\\mhadad on ws-fin-09');
  const b = await ctx.newPage();
  // Two tabs of one profile on purpose: the one-tab hand-over (1.15.30, tests/one-tab.test.js) is left out of this one.
  await b.addInitScript(() => { try { delete window.BroadcastChannel; } catch (e) {} });
  const errB = []; b.on('pageerror', e => errB.push(String(e)));
  b.__dialogs = []; b.__answer = true; b.on('dialog', async d => { b.__dialogs.push(d.message()); try { await d.accept(); } catch (e) {} });
  await b.goto(URL); await b.waitForFunction(() => typeof sanitize === 'function');
  await b.evaluate(() => { try { _orgNudgeShown = true; } catch (e) {} });
  check('the second tab reads the 2 saved pastes', (await meter(b)).n === 2, await meter(b));
  await a.evaluate(() => { $('casesSettings').hidden = false; });
  await a.click('#btnHistClear'); await a.waitForTimeout(500);
  check('Clear history in the first tab: the key is gone', (await stored(a)) === null);
  await b.waitForTimeout(200);
  check('…the second tab drops its copy and hides the figure', (await meter(b)).n === 0 && !(await meter(b)).shown, await meter(b));
  await sanitizeText(b, 'Seen on srv-qx-18 today');
  const after = await stored(b);
  check('…and its next paste stores that paste only, not the cleared counts', !!after && JSON.parse(after).p.length === 1 && storeProblems(after, await prefixesOf(b), ['srv-qx-18']).length === 0, after);
  // "Remember on this browser" off in the first tab: the key is removed and the second tab drops its copy too.
  await sanitizeText(b, 'Seen on srv-qx-19 today');
  await a.evaluate(() => { const c = $('chkRemember'); c.checked = false; c.dispatchEvent(new Event('change', { bubbles: true })); });
  await b.waitForTimeout(200);
  check('"Remember on this browser" off in the first tab: the key is gone and the second tab holds no copy to write back', (await stored(a)) === null && (await meter(b)).n === 0, { s: await stored(a), m: await meter(b) });
  check('no page errors', errors.length === 0 && errB.length === 0, errors.concat(errB));
  await ctx.close();
}

(async () => {
  const served = await serveBuild(file);
  URL = served.url;
  const browser = await chromium.launch();
  const only = process.argv.find(a => /^--part=\d+$/.test(a));
  const runs = { 1: part1, 2: part2, 3: part3, 4: part4, 5: part5, 6: part6, 7: part7 };
  try {
    for (const [n, fn] of Object.entries(runs)) {
      if (only && only !== '--part=' + n) continue;
      try { await fn(browser); } catch (e) { fail++; console.log('  FAIL part ' + n + ' crashed: ' + (e && e.stack || e).toString().split('\n').slice(0, 4).join(' | ')); }
    }
  } finally {
    await browser.close();
    await served.close();
  }
  console.log(`TOTAL ${pass}/${pass + fail} passed`);
  process.exit(fail ? 1 : 0);
})();
