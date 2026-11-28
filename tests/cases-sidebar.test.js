#!/usr/bin/env node
'use strict';
// The cases sidebar (release R4 of docs/ROADMAP.md, docs/CASES_SIDEBAR_PLAN.md), in a real page:
//   1. layout: a Cases sidebar on the left, "+ New case" at the top, settings behind an icon, the History tab gone;
//   2. cases: "+ New case" empties the text, the list is newest first with the open case marked, a click opens a
//      case with its tokens and, while the tab is open, its text (both modes), rename and delete;
//   3. after a reload only the tokens come back, and no log text is ever written to storage;
//   4. known gap 6: opening a case, from the sidebar or from a case file, restores its mapping only and never
//      replaces the Watch List or the other rules; the record and an exported case file still carry the rules;
//   5. "+ New case" offers Undo when the work it leaves is not saved in Cases (Naor, 6 Nov 2026);
//   6. Clear and Reset keep their jobs;
//   7. collapse to a thin strip, remembered on this browser; collapsed by default on the free plan, open on Pro
//      (Naor, 6 Nov 2026); the panes keep their split;
//   8. narrow screens: a drawer;
//   9. locked encrypted history: the unlock bar is in the sidebar and covers no button, a waiting case is listed
//      and can be reopened from memory, the toast's Unlock opens the sidebar;
//  10. focus mode hides the sidebar; the free plan shows the Pro message and "+ New case" still works;
//  11. switching right after a sanitize never saves one case's tokens under another case;
//  12. the problems found by the independent review of the first build (review mode, delete and rename races,
//      Restore panes after Clear and Reset, Undo, case files, secrets, keyboard, wording, 821-1100px).
// Synthetic data only (fictional names, documentation IPs, example domains).
//   node tests/cases-sidebar.test.js [build.html] [--part=N]
const path = require('path');
const fs = require('fs');
const { chromium } = require('playwright');
const { serveBuild } = require('./harness');

const file = process.argv.slice(2).find(a => !a.startsWith('--')) || 'src/pwa/app/index.html';
let URL = 'file://' + path.resolve(file);   // replaced by the loopback address of serveBuild() below
const DAY = 86400000;
const PASS = 'synthetic passphrase 4';
const COLLAPSE_KEY = 'sanitizer_cases_collapsed_v1';

let pass = 0, fail = 0;
function check(label, ok, detail) {
  if (ok) { pass++; console.log('  ok   ' + label); }
  else { fail++; console.log('  FAIL ' + label + (detail !== undefined ? '  -> ' + JSON.stringify(detail).slice(0, 400) : '')); }
}

const TRIAL = () => ({ sanitizer_trial_v1: JSON.stringify({ start: Date.now() }) });
const EXPIRED = () => ({ sanitizer_trial_v1: JSON.stringify({ start: Date.now() - 30 * DAY }) });
const WIDE = { width: 1400, height: 900 };

const LOG_A = 'Case alpha quokkamarker: logon CONTOSO\\dana.alpha on SRV-APP-01 from 192.0.2.10';
const LOG_B = 'Case beta wombatmarker: logon FABRIKAM\\omer.beta on SRV-WEB-02 from 192.0.2.20';
const MARKERS = ['quokkamarker', 'wombatmarker', 'draftmarker', 'restoremarker'];

// A fresh browser profile. `init` seeds localStorage once (a reload keeps what the app wrote since).
async function open(browser, init = {}, size = WIDE) {
  const ctx = await browser.newContext({ acceptDownloads: true, viewport: size, reducedMotion: 'reduce', serviceWorkers: 'block' });
  await ctx.addInitScript(init => {
    try {
      const seed = Object.assign({ sanitizer_onboarded_v1: '1', sanitizer_trial_end_note: '1', sanitizer_install_prompt_seen_v1: '1', sanitizer_tips_off: '1', sanitizer_tip_select_v1: '1' }, init);
      for (const [k, v] of Object.entries(seed)) if (localStorage.getItem(k) === null) localStorage.setItem(k, v);
    } catch (e) {}
  }, init);
  const page = await ctx.newPage();
  const errors = [];
  page.on('pageerror', e => errors.push(String(e)));
  page.__dialogs = [];
  page.on('dialog', async d => {
    page.__dialogs.push(d.type() + ': ' + d.message());
    try { await d.accept(d.type() === 'prompt' ? PASS : undefined); } catch (e) {}
  });
  await page.goto(URL);
  await ready(page);
  return { ctx, page, errors };
}
async function ready(page) {
  await page.waitForFunction(() => typeof sanitize === 'function');
  await page.evaluate(() => { try { _orgNudgeShown = true; } catch (e) {} });   // the empty-Watch-List nudge would cover the toasts checked here
}
// A reload. Headless Chromium on file:// can open the reloaded page before the last localStorage write of
// the old one is visible (the same delay sameProfileTab works around in tests/known-gaps.test.js), so the
// test reloads again until the page sees every key in `mustSee` (key -> value, or null for "absent").
async function reload(page, mustSee) {
  for (let i = 0; i < 12; i++) {
    await page.waitForTimeout(250);
    await page.reload();
    await ready(page);
    if (!mustSee) return;
    if (await page.evaluate(m => Object.entries(m).every(([k, v]) => localStorage.getItem(k) === v), mustSee)) return;
  }
  throw new Error('a reload never saw the last localStorage write: ' + JSON.stringify(mustSee));
}

async function sanitizeText(page, text) {
  await page.evaluate(t => { document.getElementById('rawInput').value = t; }, text);
  await page.click('#btnSanitize');
  await page.waitForFunction(() => /_\d\d/.test(document.getElementById('outputArea').value));
  return page.$eval('#outputArea', o => o.value);
}
const panes = page => page.evaluate(() => ({ raw: document.getElementById('rawInput').value, out: document.getElementById('outputArea').value }));
const caseId = page => page.evaluate(() => currentCaseId);
const tokenOf = (page, key) => page.evaluate(k => { const e = mapping.get(k); return e ? e.token : null; }, key);
const mapSize = page => page.evaluate(() => mapping.size);
async function records(page) {
  return page.evaluate(async () => (await histGetAll() || []).map(r => ({ id: r.id, name: r.name, updatedAt: r.updatedAt,
    enc: !!(r.data && r.data.__enc), originals: r.data && !r.data.__enc ? (r.data.mapping || []).map(m => m.original_value) : null,
    config: r.data && !r.data.__enc ? r.data.config : null })));
}
async function waitRecords(page, n, ms = 5000) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    if ((await records(page)).length === n) return true;
    await page.waitForTimeout(100);
  }
  return false;
}
const items = page => page.$$eval('#histList .hist-item', els => els.map(e => ({ id: e.getAttribute('data-id'), current: e.classList.contains('current'), text: e.textContent })));
const toastText = page => page.$eval('#toast', t => t.classList.contains('show') ? t.textContent : '');
const toastHasUndo = page => page.$eval('#toast', t => t.classList.contains('show') && !!t.querySelector('.t-action') && /undo/i.test(t.querySelector('.t-action').textContent));
async function clickToastAction(page) { await page.click('#toast .t-action'); }
const box = (page, sel) => page.$eval(sel, e => { const r = e.getBoundingClientRect(); return { x: r.x, y: r.y, w: r.width, h: r.height }; }).catch(() => null);
const visible = (page, sel) => page.$eval(sel, e => { const r = e.getBoundingClientRect(); const s = getComputedStyle(e);
  return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none' && r.right > 0 && r.left < innerWidth; }).catch(() => false);
const overlap = (a, b) => !!(a && b && a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h);
const collapsed = page => page.evaluate(() => document.body.classList.contains('cases-collapsed'));
const lsGet = (page, k) => page.evaluate(k => localStorage.getItem(k), k);
async function openSettings(page) { if (await page.$eval('#casesSettings', e => e.hidden)) await page.click('#btnCasesSettings'); }
async function closeSettings(page) { if (!(await page.$eval('#casesSettings', e => e.hidden))) await page.click('#btnCasesSettings'); }
async function clickCase(page, id, part = '.hi-meta') { await page.click(`#histList .hist-item[data-id="${id}"] ${part}`); }
async function waitCase(page, id, ms = 4000) {
  await page.waitForFunction(id => currentCaseId === id, id, { timeout: ms }).catch(() => {});
  return (await caseId(page)) === id;
}
// Every place the app can write: localStorage, sessionStorage and the History database.
async function storageDump(page) {
  return page.evaluate(async () => {
    const parts = [];
    for (let i = 0; i < localStorage.length; i++) { const k = localStorage.key(i); parts.push(k + '=' + localStorage.getItem(k)); }
    for (let i = 0; i < sessionStorage.length; i++) { const k = sessionStorage.key(i); parts.push(k + '=' + sessionStorage.getItem(k)); }
    parts.push(JSON.stringify(await histGetAll() || []));
    return parts.join('\n');
  });
}
const noMarkers = dump => MARKERS.every(m => !dump.includes(m));

// ---------------------------------------------------------------------------------------------
async function part1(browser) {
  console.log('1. Layout');
  const { ctx, page, errors } = await open(browser, TRIAL());
  check('the sidebar is on the screen', await visible(page, '#casesBar'));
  const bar = await box(page, '#casesBar'), pin = await box(page, '#paneIn'), hdr = await box(page, 'header.titlebar');
  check('the sidebar is on the left of the panes', !!(bar && pin && bar.x + bar.w <= pin.x + 1 && bar.x < 5), { bar, pin });
  check('the sidebar starts below the header', !!(bar && hdr && bar.y >= hdr.y + hdr.h - 1), { bar, hdr });
  const mt = await box(page, '.maptable-wrap');
  check('the sidebar runs down beside the bottom panel too', !!(bar && mt && bar.y + bar.h >= mt.y + mt.h - 2 && bar.x + bar.w <= mt.x + 1), { bar, mt });
  const nb = await box(page, '#btnNewCase'), list = await box(page, '#histList');
  check('"+ New case" is in the sidebar, above the list', !!(nb && list && nb.y + nb.h <= list.y + 1) && await page.$eval('#btnNewCase', b => !!b.closest('#casesBar') && /new case/i.test(b.textContent)));
  check('the History tab is gone', await page.evaluate(() => ['tabHistory', 'historyView', 'historyControls', 'btnHistNew'].every(id => !document.getElementById(id))));
  check('the bottom panel keeps Mappings and Watch List', await page.evaluate(() => !!document.getElementById('tabMapping') && !!document.getElementById('tabWatch')));
  check('settings start closed', await page.$eval('#casesSettings', e => e.hidden));
  await openSettings(page);
  check('the settings icon opens retention, Wipe on tab close, Encrypt history and Clear history',
    await page.evaluate(() => ['histRetention', 'chkWipeOnClose', 'chkHistEncrypt', 'btnHistClear'].every(id => { const e = document.getElementById(id); return e && e.closest('#casesSettings'); }))
    && await visible(page, '#histRetention') && await visible(page, '#btnHistClear'));
  check('settings: retention keeps its default of 14 days', (await page.$eval('#histRetention', s => s.value)) === '14');
  check('settings: say that cases stay on this device', /this device/i.test(await page.$eval('#casesSettings', e => e.textContent)));
  await closeSettings(page);
  check('settings close again', await page.$eval('#casesSettings', e => e.hidden));
  const txt = await page.$eval('#casesBar', e => e.textContent);
  check('the sidebar says to name a case by ticket number or alert type, not by customer', /ticket number/i.test(txt) && /alert type/i.test(txt) && /customer/i.test(txt), txt.slice(0, 300));
  check('an empty list says so', (await items(page)).length === 0 && /no saved cases/i.test(await page.$eval('#histList', e => e.textContent)));
  check('Pro or trial: open by default, nothing stored for it', !(await collapsed(page)) && (await lsGet(page, COLLAPSE_KEY)) === null);
  check('layout: no page errors', errors.length === 0, errors);
  await ctx.close();
}

async function part2(browser) {
  console.log('2. Cases: new, list, open with text, rename, delete');
  const { ctx, page, errors } = await open(browser, TRIAL());
  const outA = await sanitizeText(page, LOG_A);
  check('case A: sanitized', !/SRV-APP-01|dana\.alpha/.test(outA) && outA.includes('quokkamarker'), outA);
  check('case A: saved', await waitRecords(page, 1));
  const idA = await caseId(page);
  const tokA = await tokenOf(page, 'srv-app-01');
  let it = await items(page);
  check('case A: listed and marked open', it.length === 1 && it[0].id === idA && it[0].current, it);
  check('case A: shows its name, time and number of protected values', /case/i.test(it[0].text) && /\d+ values? protected/i.test(it[0].text) && /\d{1,2}:\d{2}/.test(it[0].text), it[0] && it[0].text);

  await page.click('#btnNewCase');
  await page.waitForFunction(() => mapping.size === 0);
  let p = await panes(page);
  check('+ New case: empties the input and the output', p.raw === '' && p.out === '', p);
  check('+ New case: no tokens, no open case yet', (await mapSize(page)) === 0 && (await caseId(page)) === null);
  // The list is drawn after an IndexedDB read: wait for it (up to 3 s) instead of reading it at once. Reading at once
  // failed about one run in two on a busy machine, on 1.14.0 as well (found while building 1.14.1).
  await page.waitForFunction(() => { const e = [...document.querySelectorAll('#histList .hist-item')]; return e.length === 1 && !e[0].classList.contains('current'); }, null, { timeout: 3000 }).catch(() => {});
  it = await items(page);
  check('+ New case: the previous case stays in the list, no longer marked', it.length === 1 && it[0].id === idA && !it[0].current, it);
  check('+ New case: a saved case needs no Undo', !(await toastHasUndo(page)) && /cases/i.test(await toastText(page)), await toastText(page));

  const outB = await sanitizeText(page, LOG_B);
  check('case B: saved as a second case', await waitRecords(page, 2));
  const idB = await caseId(page);
  it = await items(page);
  check('the list is newest first, the open case marked', it.length === 2 && it[0].id === idB && it[0].current && it[1].id === idA && !it[1].current, it);
  check('case B: its own tokens only', (await tokenOf(page, 'srv-web-02')) !== null && (await tokenOf(page, 'srv-app-01')) === null);

  await clickCase(page, idA);
  check('click a case: it opens', await waitCase(page, idA));
  check('click a case: its tokens come back (same token)', (await tokenOf(page, 'srv-app-01')) === tokA && (await tokenOf(page, 'srv-web-02')) === null, { tokA, now: await tokenOf(page, 'srv-app-01') });
  p = await panes(page);
  check('click a case: its text comes back while the tab is open', p.raw === LOG_A && p.out === outA, p);
  it = await items(page);
  check('click a case: it is marked open, the other is not', it.find(x => x.id === idA).current && !it.find(x => x.id === idB).current, it);
  check('open case: no page errors so far', errors.length === 0, errors);
  const again = await sanitizeText(page, LOG_A);
  check('open case: sanitizing again keeps the same tokens', again === outA && (await tokenOf(page, 'srv-app-01')) === tokA, again);

  // Rename: the open case's name; a click on another case's name opens it (Naor, 6 Nov 2026).
  await clickCase(page, idA, '.hi-nametext');
  const inp = await page.$(`#histList .hist-item[data-id="${idA}"] .hi-name input`);
  check('rename: a click on the open case\'s name shows a name box', !!inp);
  if (inp) {
    check('rename: the box suggests a ticket number or alert type', /ticket|alert/i.test(await inp.getAttribute('placeholder') || ''), await inp.getAttribute('placeholder'));
    await inp.fill('INC-1001 phishing');
    await inp.press('Enter');
    await page.waitForTimeout(300);
  }
  let recs = await records(page);
  check('rename: the new name is saved', (recs.find(r => r.id === idA) || {}).name === 'INC-1001 phishing', recs.map(r => r.name));
  check('rename: the list shows it', (await items(page)).some(x => x.id === idA && x.text.includes('INC-1001 phishing')));
  check('rename: the case stays open', (await caseId(page)) === idA);

  await clickCase(page, idB, '.hi-nametext');
  check('a click on another case\'s name opens it', await waitCase(page, idB));
  check('...and shows no name box', !(await page.$(`#histList .hist-item[data-id="${idB}"] .hi-name input`)));
  p = await panes(page);
  check('case B: its text comes back', p.raw === LOG_B && p.out === outB, p);

  // Both modes keep their own text per case.
  await page.click('#modeSeg [data-mode="restore"]');
  await page.evaluate(() => { document.getElementById('rawInput').value = 'restoremarker reply about HOST_01'; });
  await page.click('#btnSanitize');
  await page.waitForFunction(() => /restoremarker/.test(document.getElementById('outputArea').value));
  const rstB = await panes(page);
  check('Restore mode in case B: restored', rstB.out.includes('SRV-WEB-02'), rstB);
  await clickCase(page, idA);
  check('Restore mode: opening case A switches the case', await waitCase(page, idA));
  p = await panes(page);
  check('Restore mode: case A has no reply yet, so the panes are empty', p.raw === '' && p.out === '', p);
  check('Restore mode: the mode stays', await page.evaluate(() => appMode === 'restore'));
  await clickCase(page, idB);
  await waitCase(page, idB);
  p = await panes(page);
  check('Restore mode: back in case B, its reply comes back', p.raw === rstB.raw && p.out === rstB.out, p);
  await page.click('#modeSeg [data-mode="sanitize"]');
  p = await panes(page);
  check('Sanitize mode: case B\'s log comes back', p.raw === LOG_B && p.out === outB, p);

  check('switching never writes the text to storage', noMarkers(await storageDump(page)));

  // Delete: another case, then the open one.
  await clickCase(page, idA, '[data-act="del"]');
  await page.waitForTimeout(300);
  recs = await records(page);
  check('delete: ✕ removes a case from the list and the device', recs.length === 1 && recs[0].id === idB && !(await items(page)).some(x => x.id === idA), recs);
  check('delete: the open case stays open', (await caseId(page)) === idB && (await tokenOf(page, 'srv-web-02')) !== null);
  await clickCase(page, idB, '[data-act="del"]');
  await page.waitForTimeout(300);
  check('delete the open case: gone from the list', (await records(page)).length === 0 && (await items(page)).length === 0);
  p = await panes(page);
  check('delete the open case: the work on screen stays, as a new case', (await caseId(page)) === null && p.raw === LOG_B && (await mapSize(page)) > 0, p);
  check('cases: no page errors', errors.length === 0, errors);
  await ctx.close();
}

async function part3(browser) {
  console.log('3. After a reload: tokens only, no text in storage');
  const { ctx, page, errors } = await open(browser, TRIAL());
  await sanitizeText(page, LOG_A);
  await waitRecords(page, 1);
  const idA = await caseId(page), tokA = await tokenOf(page, 'srv-app-01');
  await page.click('#btnNewCase');
  await sanitizeText(page, LOG_B);
  check('two cases saved', await waitRecords(page, 2));
  check('before the reload: no log text in storage', noMarkers(await storageDump(page)));
  await reload(page);
  const it = await items(page);
  check('after a reload: both cases are listed', it.length === 2, it);
  await clickCase(page, idA);
  check('after a reload: a case opens', await waitCase(page, idA));
  check('after a reload: its tokens come back', (await tokenOf(page, 'srv-app-01')) === tokA);
  const p = await panes(page);
  check('after a reload: its text does not (only the tokens)', p.raw === '' && p.out === '', p);
  check('after a reload: still no log text in storage', noMarkers(await storageDump(page)));
  check('reload: no page errors', errors.length === 0, errors);
  await ctx.close();
}

async function part4(browser) {
  console.log('4. Known gap 6: opening a case restores its mapping only');
  const { ctx, page, errors } = await open(browser, TRIAL());
  const setRules = (terms, allow, ipExt) => page.evaluate(([terms, allow, ipExt]) => {
    const t = document.getElementById('customTerms'); t.value = terms; t.dispatchEvent(new Event('input', { bubbles: true }));
    const a = document.getElementById('allowList'); a.value = allow; a.dispatchEvent(new Event('input', { bubbles: true }));
    const c = document.getElementById('optIpExt'); if (c.checked !== ipExt) { c.checked = ipExt; c.dispatchEvent(new Event('change', { bubbles: true })); }
  }, [terms, allow, ipExt]);
  const rules = () => page.evaluate(() => ({ terms: document.getElementById('customTerms').value, allow: document.getElementById('allowList').value,
    ipExt: document.getElementById('optIpExt').checked, persist: document.getElementById('chkPersist').checked }));

  await setRules('Northwind = ORG', 'keepme.example', true);
  await sanitizeText(page, 'Ticket for Northwind: logon CONTOSO\\lee.north on SRV-NW-05');
  await waitRecords(page, 1);
  const idA = await caseId(page);
  check('case A: the Watch List term was used', (await tokenOf(page, 'northwind')) !== null);
  await page.click('#btnNewCase');
  await setRules('Tailspin = ORG', '', false);
  const now = await rules();

  await clickCase(page, idA);
  check('open from the sidebar: the case opens', await waitCase(page, idA));
  check('open from the sidebar: its tokens come back', (await tokenOf(page, 'northwind')) !== null && (await tokenOf(page, 'srv-nw-05')) !== null);
  let r = await rules();
  check('open from the sidebar: the Watch List is not replaced', r.terms === 'Tailspin = ORG', r);
  check('open from the sidebar: the allowlist and the detector options stay', r.allow === '' && r.ipExt === false && r.persist === now.persist, r);
  const saved = JSON.parse(await lsGet(page, 'sanitizer_config_v1') || '{}');
  check('open from the sidebar: the saved settings keep the current Watch List', saved.watchList === 'Tailspin = ORG', saved.watchList);
  const recA = (await records(page)).find(x => x.id === idA);
  check('the stored record still carries its rules (format unchanged)', !!(recA && recA.config && recA.config.watchList === 'Northwind = ORG' && recA.config.options && recA.config.options.optIpExt === true), recA && recA.config);

  // Open case from a file (#btnOpenCase / #fileCase).
  const caseFile = { kind: 'data-sanitizer-case', version: 1, savedAt: new Date().toISOString(),
    mapping: [{ original_value: 'SRV-FILE-09', anonymized_token: 'HOST_07', category: 'Hostname' }],
    config: { version: 1, watchList: 'Oldterm = ORG', allowList: 'old.example', customPublicDomains: 'old-vendor.example', hostPatterns: 'OLDX', customRegex: 'OLD-[0-9]{4} => USER',
      options: { optIpExt: true, optSecret: false }, persistTokens: false } };
  await page.setInputFiles('#fileCase', { name: 'data-sanitizer-case.json', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(caseFile), 'utf8') });
  await page.waitForFunction(() => mapping.has('srv-file-09'), null, { timeout: 4000 }).catch(() => {});
  check('open case file: its mapping is added', (await tokenOf(page, 'srv-file-09')) === 'HOST_07');
  r = await rules();
  check('open case file: the Watch List is not replaced', r.terms === 'Tailspin = ORG', r);
  check('open case file: the allowlist and Consistent tokens stay', r.allow === '' && r.persist === now.persist, r);
  const other = await page.evaluate(() => ({ dom: document.getElementById('customPublicDomains').value, hp: document.getElementById('hostPatterns').value,
    rx: document.getElementById('customRegex').value, secret: document.getElementById('optSecret').checked, ipExt: document.getElementById('optIpExt').checked }));
  check('open case file: public domains, host patterns, regex and detectors stay', other.dom === '' && other.hp === '' && other.rx === '' && other.secret === true && other.ipExt === false, other);
  check('open case file: the toast says the rules stay', /rules|watch list/i.test(await toastText(page)), await toastText(page));

  // Save case still writes the rules into the file.
  const dl = page.waitForEvent('download', { timeout: 5000 }).catch(() => null);
  await page.evaluate(() => document.getElementById('btnSaveCase').click());
  const d = await dl;
  let exported = null;
  if (d) { try { exported = JSON.parse(fs.readFileSync(await d.path(), 'utf8')); } catch (e) {} }
  check('Save case: the file still carries the rules', !!(exported && exported.config && exported.config.watchList === 'Tailspin = ORG' && Array.isArray(exported.mapping)), exported && exported.config);
  check('gap 6: no page errors', errors.length === 0, errors);
  await ctx.close();
}

async function part5(browser) {
  console.log('5. + New case with unsaved work: Undo');
  {
    const { ctx, page, errors } = await open(browser, EXPIRED());
    check('free plan: starts free', await page.evaluate(() => !freeUnlimited()));
    const out = await sanitizeText(page, LOG_A);
    const tok = await tokenOf(page, 'srv-app-01');
    await page.click('#btnNewCase');
    await page.waitForFunction(() => mapping.size === 0);
    let p = await panes(page);
    check('free plan: + New case empties the text and the tokens', p.raw === '' && p.out === '' && (await mapSize(page)) === 0, p);
    check('free plan: the work was not saved, so the toast offers Undo', await toastHasUndo(page), await toastText(page));
    await clickToastAction(page);
    await page.waitForTimeout(200);
    p = await panes(page);
    check('free plan: Undo brings back the text', p.raw === LOG_A && p.out === out, p);
    check('free plan: Undo brings back the same tokens', (await tokenOf(page, 'srv-app-01')) === tok);
    check('free plan: nothing saved', (await records(page)).length === 0);
    check('free plan undo: no page errors', errors.length === 0, errors);
    await ctx.close();
  }
  {
    const { ctx, page, errors } = await open(browser, TRIAL());
    await page.evaluate(() => { const c = document.getElementById('chkRemember'); c.checked = false; c.dispatchEvent(new Event('change', { bubbles: true })); });
    await sanitizeText(page, LOG_A);
    await page.waitForTimeout(1000);
    check('Remember off: not saved', (await records(page)).length === 0);
    await page.click('#btnNewCase');
    check('Remember off: + New case offers Undo', await toastHasUndo(page), await toastText(page));
    await clickToastAction(page);
    await page.waitForTimeout(200);
    check('Remember off: Undo brings the work back', (await panes(page)).raw === LOG_A && (await tokenOf(page, 'srv-app-01')) !== null);
    await page.evaluate(() => { const c = document.getElementById('chkRemember'); c.checked = true; c.dispatchEvent(new Event('change', { bubbles: true })); });

    await page.click('#btnNewCase');
    await page.evaluate(() => { document.getElementById('rawInput').value = 'draftmarker typed, not sanitized yet'; });
    await page.click('#btnNewCase');
    check('typed, never sanitized: + New case empties it and offers Undo', (await panes(page)).raw === '' && await toastHasUndo(page), await toastText(page));
    await clickToastAction(page);
    await page.waitForTimeout(200);
    check('typed, never sanitized: Undo brings the text back', (await panes(page)).raw === 'draftmarker typed, not sanitized yet');
    await page.click('#btnNewCase');

    // Right after a sanitize (before the 0.7 s autosave): the case is saved first, so nothing is lost.
    await sanitizeText(page, LOG_B);
    await page.click('#btnNewCase');
    check('right after a sanitize: the case is saved before the new one starts', await waitRecords(page, 1, 3000));
    const rec = (await records(page))[0];
    check('right after a sanitize: with its tokens', !!(rec && rec.originals && rec.originals.includes('SRV-WEB-02')), rec);
    check('right after a sanitize: saved, so no Undo', !(await toastHasUndo(page)), await toastText(page));
    check('undo: no page errors', errors.length === 0, errors);
    await ctx.close();
  }
}

async function part6(browser) {
  console.log('6. Clear and Reset keep their jobs');
  const { ctx, page, errors } = await open(browser, TRIAL());
  const out = await sanitizeText(page, LOG_A);
  await waitRecords(page, 1);
  const idA = await caseId(page);
  await page.click('#btnClear');
  await page.waitForTimeout(150);
  let p = await panes(page);
  check('Clear: wipes the text and the tokens', p.raw === '' && p.out === '' && (await mapSize(page)) === 0, p);
  check('Clear: offers Undo', await toastHasUndo(page), await toastText(page));
  check('Clear: starts a new case, the old one stays in the list', (await caseId(page)) === null && (await items(page)).some(x => x.id === idA && !x.current));
  await clickToastAction(page);
  await page.waitForTimeout(300);
  p = await panes(page);
  check('Clear Undo: the text, the tokens and the case come back', p.raw === LOG_A && p.out === out && (await caseId(page)) === idA, p);

  page.__dialogs = [];
  await page.evaluate(() => document.getElementById('btnReset').click());   // in the Mappings tab, collapsed by default
  await page.waitForTimeout(150);
  p = await panes(page);
  check('Reset: asks first when there are tokens', page.__dialogs.some(m => /^confirm: Reset all/.test(m)), page.__dialogs);
  check('Reset: keeps the text, wipes the tokens and the output', p.raw === LOG_A && p.out === '' && (await mapSize(page)) === 0, p);
  check('Reset: starts a new case', (await caseId(page)) === null);

  await sanitizeText(page, LOG_A);
  await page.click('#modeSeg [data-mode="restore"]');
  await page.evaluate(() => { document.getElementById('rawInput').value = 'restoremarker HOST_01'; });
  await page.click('#btnSanitize');
  await page.waitForTimeout(200);
  const before = await mapSize(page);
  await page.click('#btnClear');
  p = await panes(page);
  check('Clear in Restore mode: empties the panes, keeps the mapping', p.raw === '' && p.out === '' && (await mapSize(page)) === before && before > 0, { p, before });
  check('clear and reset: no page errors', errors.length === 0, errors);
  await ctx.close();
}

async function part7(browser) {
  console.log('7. Collapse, remembered; free plan collapsed by default');
  {
    const { ctx, page, errors } = await open(browser, TRIAL());
    const split0 = await box(page, '.split'), in0 = await box(page, '#paneIn'), bar0 = await box(page, '#casesBar');
    await page.click('#btnCasesCollapse');
    await page.waitForTimeout(250);
    const split1 = await box(page, '.split'), in1 = await box(page, '#paneIn'), bar1 = await box(page, '#casesBar');
    check('collapse: a thin strip', await collapsed(page) && !!(bar1 && bar1.w <= 56 && bar1.w > 0), bar1);
    check('collapse: the logs get the width back', !!(split1 && split0 && split1.w > split0.w + 100 && in1.w > in0.w), { split0, split1 });
    check('collapse: the panes keep their split', Math.abs(in1.w / split1.w - in0.w / split0.w) < 0.03, { before: in0.w / split0.w, after: in1.w / split1.w });
    check('collapse: remembered on this browser', (await lsGet(page, COLLAPSE_KEY)) === '1');
    check('collapsed strip: "+ New case" is still there', await visible(page, '#btnNewCase'));
    check('collapsed strip: the list is hidden', !(await visible(page, '#histList')));
    await reload(page, { [COLLAPSE_KEY]: '1' });
    check('reload: still collapsed', await collapsed(page));
    await page.click('#btnCasesCollapse');
    await page.waitForTimeout(250);
    check('expand: open again, remembered', !(await collapsed(page)) && (await lsGet(page, COLLAPSE_KEY)) === '0' && (await box(page, '#casesBar')).w >= bar0.w - 1);
    await reload(page, { [COLLAPSE_KEY]: '0' });
    check('reload: still open', !(await collapsed(page)));
    check('collapse: no page errors', errors.length === 0, errors);
    await ctx.close();
  }
  {
    const { ctx, page, errors } = await open(browser, EXPIRED());
    check('free plan: collapsed by default', await collapsed(page) && (await lsGet(page, COLLAPSE_KEY)) === null);
    check('free plan: the strip shows the Pro lock', await page.$eval('#casesBar', b => [...b.querySelectorAll('.lock')].some(l => !l.hidden && l.getBoundingClientRect().width > 0)));
    await page.click('#btnCasesCollapse');
    await page.waitForTimeout(250);
    check('free plan: expanded, it shows the Pro message', !(await collapsed(page)) && await visible(page, '#histUpsell') && /pro/i.test(await page.$eval('#histList', e => e.textContent)));
    check('free plan: the choice is remembered', (await lsGet(page, COLLAPSE_KEY)) === '0');
    await reload(page, { [COLLAPSE_KEY]: '0' });
    check('free plan: stays open after a reload once opened', !(await collapsed(page)));
    check('free collapse: no page errors', errors.length === 0, errors);
    await ctx.close();
  }
  {
    // A new browser: free until the first sanitize starts the trial, then the sidebar shows the saved case.
    const { ctx, page, errors } = await open(browser, {});
    check('new browser: collapsed before the trial', await collapsed(page));
    await sanitizeText(page, LOG_A);
    await page.waitForTimeout(400);
    check('new browser: the trial opens it', !(await collapsed(page)) && await page.evaluate(() => trialActive()));
    check('new browser: the first case is listed', await waitRecords(page, 1) && (await items(page)).length === 1);
    check('new browser: no page errors', errors.length === 0, errors);
    await ctx.close();
  }
}

async function part8(browser) {
  console.log('8. Narrow screens: a drawer');
  for (const size of [{ width: 760, height: 900 }, { width: 400, height: 800 }]) {
    const { ctx, page, errors } = await open(browser, Object.assign(TRIAL(), { [COLLAPSE_KEY]: '0' }), size);
    const w = size.width;
    check(w + 'px: the sidebar is out of the way', !(await visible(page, '#casesBar')));
    check(w + 'px: a Cases button opens it', await visible(page, '#btnCasesOpen'));
    check(w + 'px: nothing overflows sideways', await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1));
    await page.click('#btnCasesOpen');
    await page.waitForTimeout(200);
    check(w + 'px: the drawer opens over the page', await page.evaluate(() => document.body.classList.contains('cases-open')) && await visible(page, '#casesBar') && await visible(page, '#casesScrim'));
    await page.keyboard.press('Escape');
    await page.waitForTimeout(200);
    check(w + 'px: Esc closes it', !(await page.evaluate(() => document.body.classList.contains('cases-open'))) && !(await visible(page, '#casesBar')));
    await page.click('#btnCasesOpen');
    await page.waitForTimeout(200);
    const bar = await box(page, '#casesBar');
    await page.mouse.click(Math.min(w - 5, bar.x + bar.w + 20), 300);
    await page.waitForTimeout(200);
    check(w + 'px: a click outside closes it', !(await page.evaluate(() => document.body.classList.contains('cases-open'))));
    await sanitizeText(page, LOG_A);
    await waitRecords(page, 1);
    const idA = await caseId(page);
    await page.click('#btnCasesOpen');
    await page.waitForTimeout(200);
    await page.click('#btnNewCase');
    await page.waitForTimeout(200);
    check(w + 'px: + New case closes the drawer', !(await page.evaluate(() => document.body.classList.contains('cases-open'))) && (await panes(page)).raw === '');
    await page.click('#btnCasesOpen');
    await page.waitForTimeout(200);
    await clickCase(page, idA);
    check(w + 'px: a case opens from the drawer', await waitCase(page, idA));
    await page.waitForTimeout(200);
    check(w + 'px: opening a case closes the drawer', !(await page.evaluate(() => document.body.classList.contains('cases-open'))));
    check(w + 'px: no page errors', errors.length === 0, errors);
    await ctx.close();
  }
}

async function part9(browser) {
  console.log('9. Locked encrypted history in the sidebar');
  const { ctx, page, errors } = await open(browser, TRIAL());
  await sanitizeText(page, LOG_A);
  await waitRecords(page, 1);
  const idA = await caseId(page);
  await openSettings(page);
  await page.check('#chkHistEncrypt');
  await page.waitForFunction(() => histEncCfg.enabled && histUnlocked);
  check('encryption on: the case is encrypted', (await records(page)).every(r => r.enc));
  const encFlag = await lsGet(page, 'sanitizer_hist_enc_v1');
  await reload(page, { sanitizer_hist_enc_v1: encFlag });
  check('after a reload: locked', await page.evaluate(() => histEncCfg.enabled && !histUnlocked && !histCryptoKey));
  check('locked: the unlock bar is in the sidebar', await visible(page, '#histUnlockBar') && await page.$eval('#histUnlockBar', e => !!e.closest('#casesBar')));
  const ub = await box(page, '#histUnlockBar');
  check('locked: the unlock bar covers no button of the sidebar', !overlap(ub, await box(page, '#btnNewCase')) && !overlap(ub, await box(page, '#btnCasesSettings')) && !overlap(ub, await box(page, '#btnCasesCollapse')));
  await openSettings(page);
  check('locked: nor Clear history', await visible(page, '#btnHistClear') && !overlap(await box(page, '#histUnlockBar'), await box(page, '#btnHistClear')));
  await closeSettings(page);
  check('locked: the saved case is listed as locked', (await items(page)).some(x => x.id === idA && /locked/i.test(x.text)));

  await page.click('#btnCasesCollapse');
  await page.waitForTimeout(200);
  await sanitizeText(page, LOG_B);
  await page.waitForTimeout(1100);
  const idB = await caseId(page);
  check('locked: the new case waits in memory', (await records(page)).length === 1 && await page.evaluate(id => histPendingSaves.has(id), idB));
  check('locked: the toast offers Unlock', await page.$eval('#toast', t => !!t.querySelector('.t-action') && /unlock/i.test(t.querySelector('.t-action').textContent)), await toastText(page));
  await clickToastAction(page);
  await page.waitForTimeout(250);
  check('toast Unlock: opens the sidebar and the passphrase box', !(await collapsed(page)) && await page.evaluate(() => document.activeElement && document.activeElement.id === 'histUnlockInput'));
  let it = await items(page);
  check('locked: the waiting case is listed, open, waiting for Unlock', it.some(x => x.id === idB && x.current && /unlock/i.test(x.text)), it);

  await page.click('#btnNewCase');
  await page.waitForTimeout(200);
  it = await items(page);
  check('locked: after + New case the waiting case is still listed', it.some(x => x.id === idB && !x.current), it);
  await clickCase(page, idB);
  check('locked: the waiting case opens from memory', await waitCase(page, idB));
  check('locked: with its tokens and its text', (await tokenOf(page, 'srv-web-02')) !== null && (await panes(page)).raw === LOG_B);
  await clickCase(page, idA);
  await page.waitForTimeout(400);
  check('locked: an encrypted case does not open before Unlock', (await caseId(page)) === idB && /passphrase|unlock/i.test(await toastText(page)), await toastText(page));

  await page.fill('#histUnlockInput', PASS);
  await page.click('#histUnlockBtn');
  await page.waitForFunction(() => histUnlocked && !!histCryptoKey);
  check('unlock: the waiting case is saved, encrypted', await waitRecords(page, 2) && (await records(page)).every(r => r.enc));
  await clickCase(page, idA);
  check('unlock: the encrypted case opens', await waitCase(page, idA) && (await tokenOf(page, 'srv-app-01')) !== null);
  check('locked history: no log text in storage', noMarkers(await storageDump(page)));
  check('locked history: no page errors', errors.length === 0, errors);
  await ctx.close();
}

async function part10(browser) {
  console.log('10. Focus mode, free plan');
  {
    const { ctx, page, errors } = await open(browser, TRIAL());
    await page.evaluate(() => toggleZen(true));
    await page.waitForTimeout(100);
    check('focus mode hides the sidebar', !(await visible(page, '#casesBar')));
    await page.evaluate(() => toggleZen(false));
    await page.waitForTimeout(100);
    check('leaving focus mode shows it again', await visible(page, '#casesBar'));
    check('focus mode: no page errors', errors.length === 0, errors);
    await ctx.close();
  }
  {
    const { ctx, page, errors } = await open(browser, Object.assign(EXPIRED(), { [COLLAPSE_KEY]: '0' }));
    check('free plan: the list holds the Pro message', await visible(page, '#histUpsell'));
    await sanitizeText(page, LOG_A);
    await page.waitForTimeout(900);
    check('free plan: nothing is saved', (await records(page)).length === 0);
    await page.click('#btnNewCase');
    check('free plan: + New case still starts a new case', (await panes(page)).raw === '' && (await mapSize(page)) === 0);
    check('free plan: no page errors', errors.length === 0, errors);
    await ctx.close();
  }
}

async function part11(browser) {
  console.log('11. Switching right after a sanitize');
  const { ctx, page, errors } = await open(browser, TRIAL());
  await sanitizeText(page, LOG_A);
  await waitRecords(page, 1);
  const idA = await caseId(page);
  await page.click('#btnNewCase');
  await sanitizeText(page, LOG_B);
  await clickCase(page, idA);           // before the 0.7 s autosave of case B
  await waitCase(page, idA);
  await page.waitForTimeout(1200);
  const recs = await records(page);
  const recA = recs.find(r => r.id === idA), recB = recs.find(r => r.id !== idA);
  check('case B is saved, not lost', recs.length === 2 && !!recB, recs.map(r => r.id));
  check('case B holds only its own tokens', !!(recB && recB.originals.includes('SRV-WEB-02') && !recB.originals.includes('SRV-APP-01')), recB && recB.originals);
  check('case A keeps its own tokens', !!(recA && recA.originals.includes('SRV-APP-01') && !recA.originals.includes('SRV-WEB-02')), recA && recA.originals);
  check('case A is open with its tokens', (await caseId(page)) === idA && (await tokenOf(page, 'srv-web-02')) === null && (await tokenOf(page, 'srv-app-01')) !== null);
  await page.click('#btnNewCase');
  await sanitizeText(page, 'Case gamma: logon CONTOSO\\kai.gamma on SRV-DB-03');
  await page.click('#btnNewCase');      // + New case right after, twice in a row
  await page.click('#btnNewCase');
  await page.waitForTimeout(1200);
  const r2 = await records(page);
  check('+ New case twice right after a sanitize: one new case, saved once', r2.length === 3 && r2.filter(r => r.originals.includes('SRV-DB-03')).length === 1, r2.map(r => r.originals));
  check('switching: no page errors', errors.length === 0, errors);
  await ctx.close();
}

// Found by the independent review of the first 1.14.0 build; each check failed on that build.
async function part12(browser) {
  console.log('12. Review findings');
  const rowDel = (page, id) => page.click(`#histList .hist-item[data-id="${id}"] [data-act="del"]`);
  {
    // Review mode does not stay open on another case's tokens.
    const { ctx, page, errors } = await open(browser, TRIAL());
    await sanitizeText(page, 'Name: Omer Beta logged on to SRV-WEB-02 from 192.0.2.20');
    await waitRecords(page, 1);
    const idB = await caseId(page);
    await page.click('#btnNewCase');
    await sanitizeText(page, 'Name: Dana Alpha logged on to SRV-APP-01 from 192.0.2.10');
    await waitRecords(page, 2);
    await page.evaluate(() => { document.activeElement && document.activeElement.blur(); openReviewMode(); });
    const was = await page.evaluate(() => reviewOpen);
    await clickCase(page, idB);
    await waitCase(page, idB);
    await page.waitForTimeout(200);
    check('review mode: closes when another case opens', was && !(await page.evaluate(() => reviewOpen || !document.getElementById('reviewPanel').hidden)));
    await page.evaluate(() => { document.activeElement && document.activeElement.blur(); openReviewMode(); });
    await page.click('#btnNewCase');
    await page.waitForTimeout(200);
    check('review mode: closes on + New case', !(await page.evaluate(() => reviewOpen)));
    check('review mode: no page errors', errors.length === 0, errors);
    await ctx.close();
  }
  {
    // A deleted case does not come back from a save that was still waiting.
    const { ctx, page, errors } = await open(browser, TRIAL());
    await sanitizeText(page, LOG_A);
    await waitRecords(page, 1);
    const idA = await caseId(page);
    await sanitizeText(page, LOG_A + ' and SRV-APP-09');   // a save waits 0.7 s again
    await rowDel(page, idA);
    await page.waitForTimeout(1300);
    check('delete right after a sanitize: the case stays deleted', (await records(page)).length === 0, (await records(page)).map(r => r.id));
    await sanitizeText(page, LOG_B);
    await openSettings(page);
    await page.click('#btnHistClear');
    await page.waitForTimeout(1300);
    check('Clear history right after a sanitize: nothing comes back', (await records(page)).length === 0, (await records(page)).map(r => r.id));
    await closeSettings(page);

    // Rename box open, then ✕ or another case.
    await page.click('#btnNewCase');
    await sanitizeText(page, LOG_A);
    await waitRecords(page, 1);
    const idR = await caseId(page);
    await page.click('#btnNewCase');
    await sanitizeText(page, LOG_B);
    await waitRecords(page, 2);
    const idS = await caseId(page);
    await clickCase(page, idS, '.hi-nametext');
    await page.fill(`#histList .hist-item[data-id="${idS}"] .hi-name input`, 'INC-2002 renamed');
    const del = await box(page, `#histList .hist-item[data-id="${idS}"] [data-act="del"]`);
    await page.mouse.move(del.x + del.w / 2, del.y + del.h / 2);
    await page.mouse.down(); await page.waitForTimeout(120); await page.mouse.up();
    await page.waitForTimeout(600);
    check('rename box open, then ✕ (a normal click): the case is deleted', !(await records(page)).some(r => r.id === idS), (await records(page)).map(r => r.name));
    await clickCase(page, idR, '.hi-meta');
    await waitCase(page, idR);
    await clickCase(page, idR, '.hi-nametext');
    await page.fill(`#histList .hist-item[data-id="${idR}"] .hi-name input`, 'INC-3003 quick');
    await page.evaluate(id => { document.querySelector(`#histList .hist-item[data-id="${id}"] [data-act="del"]`).click(); }, idR);   // ✕ with no pause
    await page.waitForTimeout(600);
    check('rename box open, then ✕ at once: the case stays deleted', (await records(page)).length === 0, (await records(page)).map(r => r.name));
    check('delete and rename: no page errors', errors.length === 0, errors);
    await ctx.close();
  }
  {
    // A click on another case while a name is being typed opens it, and the name is kept.
    const { ctx, page, errors } = await open(browser, TRIAL());
    await sanitizeText(page, LOG_A);
    await waitRecords(page, 1);
    const idA = await caseId(page);
    await page.click('#btnNewCase');
    await sanitizeText(page, LOG_B);
    await waitRecords(page, 2);
    const idB = await caseId(page);
    await clickCase(page, idB, '.hi-nametext');
    await page.fill(`#histList .hist-item[data-id="${idB}"] .hi-name input`, 'INC-4004 typed');
    const row = await box(page, `#histList .hist-item[data-id="${idA}"] .hi-meta`);
    await page.mouse.move(row.x + 10, row.y + row.h / 2);
    await page.mouse.down(); await page.waitForTimeout(120); await page.mouse.up();
    check('renaming, then a click on another case: it opens', await waitCase(page, idA));
    await page.waitForTimeout(300);
    check('...and the new name is kept', ((await records(page)).find(r => r.id === idB) || {}).name === 'INC-4004 typed');

    // Clear and Reset start a new case: the old case's Restore panes do not move into it.
    await page.click('#modeSeg [data-mode="restore"]');
    await page.evaluate(() => { document.getElementById('rawInput').value = 'restoremarker reply about HOST_01'; });
    await page.click('#btnSanitize');
    await page.waitForFunction(() => /restoremarker/.test(document.getElementById('outputArea').value));
    await page.click('#modeSeg [data-mode="sanitize"]');
    await page.click('#btnClear');
    await sanitizeText(page, 'Case gamma: logon CONTOSO\\kai.gamma on SRV-DB-03');
    await waitRecords(page, 3);
    const idC = await caseId(page);
    await clickCase(page, idA);
    await waitCase(page, idA);
    await clickCase(page, idC);
    await waitCase(page, idC);
    await page.click('#modeSeg [data-mode="restore"]');
    let p = await panes(page);
    check('Clear: the next case does not get the old case\'s Restore panes', !/restoremarker|SRV-APP-01/.test(p.raw + p.out), p);
    await page.click('#modeSeg [data-mode="sanitize"]');
    await page.evaluate(() => { document.getElementById('rawInput').value = 'restoremarker second reply HOST_01'; });
    await page.click('#modeSeg [data-mode="restore"]');
    await page.evaluate(() => { document.getElementById('rawInput').value = 'restoremarker second reply HOST_01'; });
    await page.click('#btnSanitize');
    await page.waitForTimeout(200);
    await page.click('#modeSeg [data-mode="sanitize"]');
    await page.evaluate(() => document.getElementById('btnReset').click());
    await page.click('#modeSeg [data-mode="restore"]');
    p = await panes(page);
    check('Reset: the old case\'s Restore panes go with its tokens', !/restoremarker|SRV-DB-03/.test(p.raw + p.out), p);
    await page.click('#modeSeg [data-mode="sanitize"]');
    check('clear, reset and restore panes: no page errors', errors.length === 0, errors);
    await ctx.close();
  }
  {
    // Undo after opening another case; Undo after new work.
    const { ctx, page, errors } = await open(browser, TRIAL());
    const outA = await sanitizeText(page, LOG_A);
    await waitRecords(page, 1);
    const idA = await caseId(page);
    await page.click('#btnNewCase');
    await page.evaluate(() => { const c = document.getElementById('chkRemember'); c.checked = false; c.dispatchEvent(new Event('change', { bubbles: true })); });
    await sanitizeText(page, LOG_B);
    await clickCase(page, idA);
    await waitCase(page, idA);
    check('unsaved work left by opening a case: Undo offered', await toastHasUndo(page), await toastText(page));
    await clickToastAction(page);
    await page.waitForTimeout(200);
    check('Undo: the work left is back', (await panes(page)).raw === LOG_B && (await caseId(page)) === null);
    await clickCase(page, idA);
    await waitCase(page, idA);
    let p = await panes(page);
    check('after Undo, the case opened before keeps its text', p.raw === LOG_A && p.out === outA, p);
    await page.click('#btnClear');
    await page.click('#btnNewCase');
    await clickCase(page, idA);
    await waitCase(page, idA);
    p = await panes(page);
    check('text wiped by Clear does not come back from memory', p.raw === '' && p.out === '', p);
    await page.evaluate(() => { const c = document.getElementById('chkRemember'); c.checked = true; c.dispatchEvent(new Event('change', { bubbles: true })); });

    await page.click('#btnNewCase');
    await page.evaluate(() => { const c = document.getElementById('chkRemember'); c.checked = false; c.dispatchEvent(new Event('change', { bubbles: true })); });
    await sanitizeText(page, LOG_B);
    await page.click('#btnNewCase');
    check('+ New case on unsaved work: Undo offered', await toastHasUndo(page));
    await page.evaluate(() => { document.getElementById('rawInput').value = 'draftmarker newer log typed after + New case'; });
    await clickToastAction(page);
    await page.waitForTimeout(200);
    check('Undo after new typing does not throw the new text away', (await panes(page)).raw === 'draftmarker newer log typed after + New case', await panes(page));
    check('...and says so', /undo/i.test(await toastText(page)), await toastText(page));
    await page.evaluate(() => { const c = document.getElementById('chkRemember'); c.checked = true; c.dispatchEvent(new Event('change', { bubbles: true })); });
    check('undo: no page errors', errors.length === 0, errors);
    await ctx.close();
  }
  {
    // Tokens added from a case file are saved with the open case.
    const { ctx, page, errors } = await open(browser, TRIAL());
    await sanitizeText(page, LOG_A);
    await waitRecords(page, 1);
    const idA = await caseId(page);
    const caseFile = { kind: 'data-sanitizer-case', version: 1, savedAt: new Date().toISOString(), config: {},
      mapping: [{ original_value: 'SRV-FILE-09', anonymized_token: 'HOST_07', category: 'Hostname' }] };
    await page.setInputFiles('#fileCase', { name: 'data-sanitizer-case.json', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(caseFile), 'utf8') });
    await page.waitForFunction(() => mapping.has('srv-file-09'));
    await page.click('#btnNewCase');
    await page.waitForTimeout(600);
    check('case file into a saved case: the tokens are saved with it', ((await records(page)).find(r => r.id === idA) || { originals: [] }).originals.includes('SRV-FILE-09'));
    await clickCase(page, idA);
    await waitCase(page, idA);
    check('case file into a saved case: they come back when it opens', (await tokenOf(page, 'srv-file-09')) === 'HOST_07');

    // The same secret keeps its token in this tab after switching away and back.
    await page.click('#btnNewCase');
    const LS = 'deploy on SRV-APP-01 api_key=sk-live-9f2Ab7Qk3Rt8Zx1Wm4Yn6UvSynthetic client 192.0.2.10';
    const out1 = await sanitizeText(page, LS);
    await waitRecords(page, 2);
    const idS = await caseId(page);
    check('secret case: the key is a SECRET token', /SECRET_01/.test(out1) && !/sk-live/.test(out1), out1);
    await page.click('#btnNewCase');
    await sanitizeText(page, LOG_B);
    await clickCase(page, idS);
    await waitCase(page, idS);
    await page.click('#btnSanitize');
    await page.waitForTimeout(300);
    check('secret: same token after switching back and sanitizing again', (await page.$eval('#outputArea', o => o.value)) === out1);
    check('secret: still never written to storage', !(await storageDump(page)).includes('sk-live-9f2Ab7Qk3Rt8Zx1Wm4Yn6UvSynthetic'));
    check('case file and secret: no page errors', errors.length === 0, errors);
    await ctx.close();
  }
  {
    // Keyboard on the list; wording.
    const { ctx, page, errors } = await open(browser, TRIAL());
    await sanitizeText(page, LOG_A);
    await waitRecords(page, 1);
    const idA = await caseId(page);
    await page.click('#btnNewCase');
    await sanitizeText(page, LOG_B);
    await waitRecords(page, 2);
    const idB = await caseId(page);
    await page.focus(`#histList .hist-item[data-id="${idA}"]`);
    await page.keyboard.press(' ');
    await page.waitForTimeout(200);
    check('Space on a case does not start focus mode', !(await page.evaluate(() => document.body.classList.contains('zen'))));
    check('Space opens the focused case, like a button', await waitCase(page, idA));
    await page.focus(`#histList .hist-item[data-id="${idB}"]`);
    await page.keyboard.press('Enter');
    check('Enter opens the focused case', await waitCase(page, idB));
    await page.waitForTimeout(300);
    check('after Enter, focus stays on the opened case', await page.evaluate(id => !!document.activeElement && document.activeElement.getAttribute('data-id') === id, idB));
    await page.keyboard.press('Enter');
    await page.waitForTimeout(100);
    check('Enter on the open case renames it', !!(await page.$(`#histList .hist-item[data-id="${idB}"] .hi-name input`)));
    await page.keyboard.press('Escape');
    await page.waitForTimeout(100);
    check('Esc cancels the rename', !(await page.$('#histList .hi-name input')) && ((await records(page)).find(r => r.id === idB) || {}).name !== '');
    await openSettings(page);
    await page.selectOption('#histRetention', '7');
    await page.waitForTimeout(200);
    check('toasts say Cases, not History', /saved cases/i.test(await toastText(page)) && !/history/i.test(await toastText(page)), await toastText(page));
    check('keyboard: no page errors', errors.length === 0, errors);
    await ctx.close();
  }
  // 821 to 1100px: a drawer, so the panes keep their width.
  for (const width of [900, 1100]) {
    const { ctx, page, errors } = await open(browser, Object.assign(TRIAL(), { [COLLAPSE_KEY]: '0' }), { width, height: 800 });
    check(width + 'px: the sidebar is a drawer, out of the way', !(await visible(page, '#casesBar')) && await visible(page, '#btnCasesOpen'));
    const pin = await box(page, '#paneIn');
    check(width + 'px: the panes start at the left edge', !!pin && pin.x < 2, pin);
    check(width + 'px: no page errors', errors.length === 0, errors);
    await ctx.close();
  }
  {
    const { ctx, page } = await open(browser, TRIAL(), { width: 1101, height: 800 });
    check('1101px: the sidebar is a column again', await visible(page, '#casesBar') && !(await visible(page, '#btnCasesOpen')));
    await ctx.close();
  }
}

(async () => {
  const served = await serveBuild(file);   // http, not file://: see serveBuild() in tests/harness.js
  URL = served.url;
  const browser = await chromium.launch();
  const only = process.argv.find(a => /^--part=\d+$/.test(a));
  const runs = { 1: part1, 2: part2, 3: part3, 4: part4, 5: part5, 6: part6, 7: part7, 8: part8, 9: part9, 10: part10, 11: part11, 12: part12 };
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
