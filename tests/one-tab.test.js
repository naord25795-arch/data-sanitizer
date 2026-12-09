#!/usr/bin/env node
'use strict';
// 1.15.30, one Data Sanitizer tab (the Zendesk suite's brief of 7 Dec 2026, Naor: "there's one tab always"), in real pages of one
// browser profile:
//   1. a new tab takes over: the older tab hands over the text of its cases (saved in Cases) and closes, or shows "Moved to your newer
//      Data Sanitizer tab" when it cannot close; the new tab opens the case the older one had, with its text;
//   2. work not saved in Cases (Remember off) is never handed over: the older tab stays as it was, the new tab says so;
//   3. "Work here instead" reloads the moved tab, which becomes the newest: the other tab moves to it;
//   4. a new tab opened by "Open in case" (#case=<code>) keeps its own case; the older tab's text waits in it for its own case;
//   5. a moved tab writes nothing (its autosave is off).
// Synthetic data only (fictional names, documentation IPs, example domains).
//   node tests/one-tab.test.js [build.html]
const { chromium } = require('playwright');
const { serveBuild } = require('./harness');

const file = process.argv.slice(2).find(a => !a.startsWith('--')) || 'src/pwa/app/index.html';
let URL = '';
let pass = 0, fail = 0;
function check(label, ok, detail) {
  if (ok) { pass++; console.log('  ok   ' + label); }
  else { fail++; console.log('  FAIL ' + label + (detail !== undefined ? '  -> ' + JSON.stringify(detail).slice(0, 600) : '')); }
}
const TRIAL = () => ({ sanitizer_trial_v1: JSON.stringify({ start: Date.now() }) });
const SEED = { sanitizer_onboarded_v1: '1', sanitizer_trial_end_note: '1', sanitizer_install_prompt_seen_v1: '1', sanitizer_tips_off: '1', sanitizer_tip_select_v1: '1' };

async function context(browser, init) {
  const ctx = await browser.newContext({ viewport: { width: 1400, height: 900 }, serviceWorkers: 'block' });
  await ctx.addInitScript(init => {
    try { for (const [k, v] of Object.entries(init)) if (localStorage.getItem(k) === null) localStorage.setItem(k, v); } catch (e) {}
  }, Object.assign({}, SEED, init));
  return ctx;
}
async function tab(ctx, hash) {
  const page = await ctx.newPage();
  const errors = [];
  page.on('pageerror', e => errors.push(String(e)));
  page.on('dialog', async d => { try { await d.accept(); } catch (e) {} });
  page.__closed = false; page.on('close', () => { page.__closed = true; });
  await page.goto(URL + (hash || ''));
  await page.waitForFunction(() => typeof sanitize === 'function' && typeof tabOnMessage === 'function');
  await page.evaluate(() => { try { _orgNudgeShown = true; } catch (e) {} });
  return { page, errors };
}
async function paste(page, text) {
  await page.evaluate(t => { document.getElementById('rawInput').value = t; }, text);
  await page.click('#btnSanitize');
  await page.waitForFunction(() => document.getElementById('outputArea').value.trim().length > 0);
}
// Polled from here: waitForFunction with an async predicate returns at once (tests/known-gaps.test.js says the same).
async function saved(page) {
  for (let i = 0; i < 80; i++) {
    if (await page.evaluate(async () => !!currentCaseId && (await histGetAll() || []).some(c => c.id === currentCaseId))) return true;
    await new Promise(r => setTimeout(r, 100));
  }
  return false;
}
// The older tab is gone or covered: either way, nothing editable is left in it.
async function moved(p) {
  for (let i = 0; i < 30; i++) {
    if (p.__closed) return 'closed';
    const c = await p.evaluate(() => { const c = document.getElementById('tabMovedCover'); return c && !c.hidden && /^Moved to your newer/.test(c.textContent) ? 'covered' : ''; }).catch(() => (p.__closed ? 'closed' : ''));
    if (c) return c;
    await new Promise(r => setTimeout(r, 100));
  }
  return '';
}

const TEXT_A = 'Logon of CONTOSO\\adavis on SRV-FIN-01 from 198.51.100.41';
const TEXT_B = 'Logon of CONTOSO\\bcole on SRV-HR-02 from 198.51.100.42';

async function takeOver(browser) {
  console.log('1. A new tab takes over the older one, with its case and text');
  const ctx = await context(browser, TRIAL());
  const a = await tab(ctx);
  await paste(a.page, TEXT_A);
  await saved(a.page);
  const caseA = await a.page.evaluate(() => currentCaseId);
  check('the older tab\'s case is saved in Cases', !!caseA, caseA);
  const b = await tab(ctx);
  const how = await moved(a.page);
  check('the older tab closes, or shows "Moved to your newer Data Sanitizer tab"', how === 'closed' || how === 'covered', how);
  await b.page.waitForFunction(id => currentCaseId === id, caseA, { timeout: 8000 }).catch(() => {});
  const st = await b.page.evaluate(() => ({ id: currentCaseId, raw: rawInput.value, out: outputArea.value, toast: document.getElementById('toast').textContent }));
  check('the new tab opens that case, with its text', st.id === caseA && st.raw === TEXT_A && /SRV-FIN-01/.test(st.raw) && !/adavis/.test(st.out), st);
  check('…and says the other tab moved here', /other Data Sanitizer tab moved here/.test(st.toast), st.toast);
  if (how === 'covered') {
    const cov = await a.page.evaluate(() => ({ moved: tabMoved, btn: !document.getElementById('tmcHere').hidden }));
    check('the covered tab is marked moved, with "Work here instead"', cov.moved && cov.btn, cov);
    // A moved tab writes nothing: a save asked of it now does not touch Cases.
    const before = await b.page.evaluate(async () => JSON.stringify((await histGetAll() || []).map(c => [c.id, c.updatedAt])));
    await a.page.evaluate(async () => { mapping.set('extra-test-value', { token: 'HOST_99', prefix: 'HOST', category: 'Hostname' }); await saveCaseNow(); });
    const after = await b.page.evaluate(async () => JSON.stringify((await histGetAll() || []).map(c => [c.id, c.updatedAt])));
    check('a moved tab writes nothing to Cases', before === after, { before, after });
    // Work here instead: the moved tab reloads, becomes the newest, and the other tab moves to it.
    b.page.on('close', () => { b.page.__closed = true; });
    await a.page.click('#tmcHere');
    await a.page.waitForFunction(() => typeof tabOnMessage === 'function');
    const how2 = await moved(b.page);
    check('"Work here instead": the reloaded tab takes over, the other one moves', how2 === 'closed' || how2 === 'covered', how2);
    await a.page.waitForFunction(id => currentCaseId === id && rawInput.value.length > 0, caseA, { timeout: 8000 }).catch(() => {});
    check('…with the case and its text', await a.page.evaluate(t => rawInput.value === t, TEXT_A));
  }
  check('take over: no page errors', a.errors.length === 0 && b.errors.length === 0, a.errors.concat(b.errors));
  await ctx.close();
}

async function unsaved(browser) {
  console.log('2. Work not saved in Cases stays in its tab');
  const ctx = await context(browser, TRIAL());
  const a = await tab(ctx);
  await a.page.evaluate(() => { const c = document.getElementById('chkRemember'); c.checked = false; c.dispatchEvent(new Event('change')); });
  await paste(a.page, TEXT_A);
  const b = await tab(ctx);
  await b.page.waitForTimeout(1500);
  const st = await a.page.evaluate(() => ({ moved: tabMoved, cover: !!document.getElementById('tabMovedCover') && !document.getElementById('tabMovedCover').hidden, raw: rawInput.value }));
  check('Remember off: the older tab stays as it was, with its text', !a.page.__closed && !st.moved && !st.cover && st.raw === TEXT_A, st);
  check('…and the new tab says why', /stays open: its work is not saved in Cases/.test(await b.page.$eval('#toast', t => t.textContent)), await b.page.$eval('#toast', t => t.textContent));
  check('…and starts empty', await b.page.evaluate(() => !rawInput.value && currentCaseId === null));
  // A paste not sanitized yet is not handed over either.
  const ctx2 = await context(browser, TRIAL());
  const c = await tab(ctx2);
  await c.page.evaluate(t => { rawInput.value = t; }, TEXT_B);
  const d = await tab(ctx2);
  await d.page.waitForTimeout(1500);
  check('a paste not sanitized yet: the older tab keeps it', !c.page.__closed && await c.page.evaluate(t => rawInput.value === t && !tabMoved, TEXT_B));
  check('unsaved: no page errors', a.errors.length + b.errors.length + c.errors.length + d.errors.length === 0, a.errors.concat(b.errors, c.errors, d.errors));
  await ctx.close(); await ctx2.close();
}

async function openInCase(browser) {
  console.log('3. A tab opened by "Open in case" keeps its own case');
  const ctx = await context(browser, TRIAL());
  const a = await tab(ctx);
  await paste(a.page, TEXT_A);
  await saved(a.page);
  const caseA = await a.page.evaluate(() => currentCaseId);
  const b = await tab(ctx, '#case=cfc-t3st01');
  const how = await moved(a.page);
  check('the older tab moves', how === 'closed' || how === 'covered', how);
  await b.page.waitForTimeout(800);
  const st = await b.page.evaluate(id => ({ code: currentCaseCode, id: currentCaseId, raw: rawInput.value, kept: caseTexts.has(id) }), caseA);
  check('the new tab is on the case of its link, empty', st.code === 'cfc-t3st01' && st.id === null && !st.raw, st);
  check('…and the older tab\'s text waits for its own case', st.kept, st);
  await b.page.evaluate(id => openCase(id), caseA);
  await b.page.waitForFunction(id => currentCaseId === id, caseA, { timeout: 8000 }).catch(() => {});
  check('opening that case brings its text back', await b.page.evaluate(t => rawInput.value === t, TEXT_A));
  check('open in case: no page errors', a.errors.length === 0 && b.errors.length === 0, a.errors.concat(b.errors));
  await ctx.close();
}

async function emptyTab(browser) {
  console.log('4. An older tab with nothing open moves at once (the free plan too)');
  const ctx = await context(browser, { sanitizer_trial_v1: JSON.stringify({ start: Date.now() - 40 * 86400000 }) });
  const a = await tab(ctx);
  const b = await tab(ctx);
  const how = await moved(a.page);
  check('nothing open: the older tab moves', how === 'closed' || how === 'covered', how);
  check('…the new tab starts empty, no page errors', await b.page.evaluate(() => !rawInput.value) && a.errors.length === 0 && b.errors.length === 0, a.errors.concat(b.errors));
  await ctx.close();
}

async function races(browser) {
  console.log('5. Races (independent review of 1.15.30): a third tab, a tab that never answers, a cancelled offer, Cases wiped on close');
  // A is busy when B opens; C opens while A waits: A's work goes to C, the newest, and never through B.
  const ctx = await context(browser, TRIAL());
  const a = await tab(ctx);
  await paste(a.page, TEXT_A);
  await saved(a.page);
  const caseA = await a.page.evaluate(() => currentCaseId);
  await a.page.evaluate(() => { _caseBusy = true; });
  const b = await tab(ctx);
  await b.page.waitForTimeout(300);
  const c = await tab(ctx);
  const howB = await moved(b.page);
  await a.page.evaluate(() => { _caseBusy = false; }).catch(() => {});
  const howA = await moved(a.page);
  await c.page.waitForFunction(id => currentCaseId === id, caseA, { timeout: 8000 }).catch(() => {});
  check('three tabs: both older tabs move to the newest', !!howA && !!howB, { howA, howB });
  check('…and the busy one\'s case and text reach it', await c.page.evaluate(([id, t]) => currentCaseId === id && rawInput.value === t, [caseA, TEXT_A]));
  await ctx.close();
  // A tab that never answers: the older tab cancels and stays as it was, uncovered.
  const ctx2 = await context(browser, TRIAL());
  const d = await tab(ctx2);
  await paste(d.page, TEXT_B);
  await saved(d.page);
  const e = await ctx2.newPage();
  e.on('pageerror', x => d.errors.push(String(x)));
  await e.addInitScript(() => {
    const BC = window.BroadcastChannel;
    window.BroadcastChannel = function (name) { const ch = new BC(name); const post = ch.postMessage.bind(ch); ch.postMessage = m => { if (m && m.t === 'hello') post(m); }; return ch; };
  });
  await e.goto(URL);
  await e.waitForFunction(() => typeof tabOnMessage === 'function');
  await d.page.waitForTimeout(4500);
  const st = await d.page.evaluate(() => ({ moved: tabMoved, cover: !!document.getElementById('tabMovedCover') && !document.getElementById('tabMovedCover').hidden, raw: rawInput.value }));
  check('no answer in time: the older tab stays, uncovered, with its text', !d.page.__closed && !st.moved && !st.cover && /SRV-HR-02/.test(st.raw), st);
  check('…and the silent tab took nothing', await e.evaluate(() => caseTexts.size === 0 && !rawInput.value));
  await ctx2.close();
  // The newer tab takes the texts only on the commit: an offer then a cancel leaves it as it was.
  const ctx3 = await context(browser, TRIAL());
  const f = await tab(ctx3);
  const r = await f.page.evaluate(() => {
    const t = { san: { raw: 'x', out: 'y' }, rst: { raw: '', out: '' } };
    tabOnMessage({ data: { t: 'offer', from: 'tab-older', to: TAB_ME.id, current: 'case-older', texts: [['case-older', t]] } });
    const accepted = tabOffers.has('tab-older');
    tabOnMessage({ data: { t: 'cancel', from: 'tab-older', to: TAB_ME.id } });
    return { accepted, kept: tabOffers.size, texts: caseTexts.size };
  });
  check('an offer, then a cancel: accepted, then dropped, nothing taken', r.accepted && r.kept === 0 && r.texts === 0, r);
  await ctx3.close();
  // "Clear Cases when the tab closes" on: closing the moved tab leaves the cases to the newer tab.
  const ctx4 = await context(browser, Object.assign(TRIAL(), { sanitizer_hist_wipeclose_v1: '1' }));
  const g = await tab(ctx4);
  await paste(g.page, TEXT_A);
  await saved(g.page);
  const h = await tab(ctx4);
  const howG = await moved(g.page);
  if (howG === 'covered') await g.page.close({ runBeforeUnload: true });
  await h.page.waitForTimeout(800);
  const n = await h.page.evaluate(async () => (await histGetAll() || []).length);
  check('wipe on close: closing the moved tab keeps the cases for the newer tab', n === 1, { howG, n });
  await ctx4.close();
}

(async () => {
  const server = await serveBuild(file);
  URL = server.url;
  const browser = await chromium.launch();
  try {
    await takeOver(browser);
    await unsaved(browser);
    await openInCase(browser);
    await emptyTab(browser);
    await races(browser);
  } catch (e) { fail++; console.log('  FAIL (threw) ' + (e && e.stack || e)); }
  await browser.close();
  await server.close();
  console.log('\nTOTAL ' + pass + '/' + (pass + fail) + ' passed');
  process.exit(fail ? 1 : 0);
})();
