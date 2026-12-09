#!/usr/bin/env node
'use strict';
// Known gaps 1 to 5 of docs/RULES.md (release R3 of docs/ROADMAP.md), in a real page:
//   1. a large file goes through the free limits like a paste, and in Restore mode it is restored, never sanitized;
//   2. with "Encrypt history" on, nothing is written in plain text while the tab is locked;
//   3. changing the category of a one-way (secret) token asks first;
//   4. automatic merges (identity handles, domain aliases) have one canonical original, so Restore and the hover card agree;
//   5. the attribution line is added whenever attribution is on, with or without the AI prompt header.
// Synthetic data only (fictional names, documentation IPs, example domains).
//   node tests/known-gaps.test.js [build.html]
const fs = require('fs');
const path = require('path');
const { chromium } = require('playwright');
const { serveBuild } = require('./harness');

const file = process.argv.slice(2).find(a => !a.startsWith('--')) || 'src/pwa/app/index.html';
let URL = 'file://' + path.resolve(file);   // replaced by the loopback address of serveBuild() below
const DAY = 86400000;

let pass = 0, fail = 0;
function check(label, ok, detail) {
  if (ok) { pass++; console.log('  ok   ' + label); }
  else { fail++; console.log('  FAIL ' + label + (detail !== undefined ? '  -> ' + JSON.stringify(detail).slice(0, 400) : '')); }
}

// A fresh browser profile. `init` seeds localStorage once (a reload keeps what the app wrote since).
async function open(browser, init = {}) {
  const ctx = await browser.newContext({ acceptDownloads: true, serviceWorkers: 'block' });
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
  return { ctx, page, errors };
}
const EXPIRED_TRIAL = { sanitizer_trial_v1: JSON.stringify({ start: Date.now() - 30 * DAY }) };

async function paste(page, text) {
  await page.evaluate(t => { const r = document.getElementById('rawInput'); r.value = t; }, text);
  await page.click('#btnSanitize');
  await page.waitForFunction(() => document.getElementById('outputArea').value.trim().length > 0);
}
async function upload(page, name, text) {
  await page.setInputFiles('#fileInput', { name, mimeType: 'text/plain', buffer: Buffer.from(text, 'utf8') });
}
// The next download, or null when none comes within `ms`.
async function nextDownload(page, ms = 8000) {
  try {
    const d = await page.waitForEvent('download', { timeout: ms });
    return { name: d.suggestedFilename(), text: fs.readFileSync(await d.path(), 'utf8') };
  } catch (e) { return null; }
}
const toastText = page => page.$eval('#toast', t => t.classList.contains('show') ? t.textContent : '');
// Since 1.14.10 (R11b) a large file opens a read-only preview of its sanitized copy, and downloads on "Download sanitized
// file" (a second click when the warning asks first). The upload, then the download it leads to, or null.
async function uploadAndDownload(page, name, text, ms = 15000) {
  await upload(page, name, text);
  try { await page.waitForFunction(() => !document.getElementById('filePreview').hidden, null, { timeout: ms }); } catch (e) { return null; }
  // The free plan's line-limit offer opens over the preview: note it, close it, then download.
  await page.waitForTimeout(200);
  const upgrade = await page.evaluate(() => !document.getElementById('upgradeModal').hidden);
  if (upgrade) await page.click('#btnUpgradeClose');
  const dl = nextDownload(page, 4000);
  await page.click('#fpDownload');
  let d = await dl;
  if (!d && !(await page.$eval('#filePreview', e => e.hidden))) { const dl2 = nextDownload(page, 4000); await page.click('#fpDownload'); d = await dl2; }
  if (d) d.upgrade = upgrade;
  return d;
}
// Cases live in the Cases sidebar since 1.14.0 (it replaced the History tab): expand it, and open its
// settings when the next step uses one (Encrypt history, Clear history).
async function showCases(page, settings) {
  await page.evaluate(() => { if (document.body.classList.contains('cases-collapsed')) document.getElementById('btnCasesCollapse').click(); });
  if (settings && await page.$eval('#casesSettings', e => e.hidden)) await page.click('#btnCasesSettings');
}

// "After a reload": a new tab of the same browser profile. A tab opened right after another wrote localStorage
// may not see the write yet (file:// in headless Chromium, worse under load), so open it until it sees the
// encryption flag and the trial, then use it.
async function sameProfileTab(ctx, errors, onDialog) {
  for (let i = 0; i < 15; i++) {
    const t = await ctx.newPage();
    // Two tabs of one profile on purpose: the one-tab hand-over (1.15.30, tests/one-tab.test.js) is left out of this one.
    await t.addInitScript(() => { try { delete window.BroadcastChannel; } catch (e) {} });
    t.on('pageerror', e => errors.push(String(e)));
    if (onDialog) t.on('dialog', onDialog);
    await t.setViewportSize({ width: 1400, height: 900 });
    await t.goto(URL);
    await t.waitForFunction(() => typeof sanitize === 'function');
    const ok = await t.evaluate(() => { try { const c = JSON.parse(localStorage.getItem('sanitizer_hist_enc_v1') || 'null'); return !!(c && c.enabled) && !!localStorage.getItem('sanitizer_trial_v1'); } catch (e) { return false; } });
    if (ok) return t;
    await t.close();
    await new Promise(r => setTimeout(r, 300));
  }
  throw new Error('a new tab never saw the first tab\'s localStorage');
}

// A synthetic log well over HL_MAX_CHARS (250000 characters) and FREE_MAX_LINES (400 lines).
const BIG_LINES = 3000;
function bigLog(tag) {
  const out = [];
  for (let i = 1; i <= BIG_LINES; i++) {
    out.push('2026-11-06T10:00:00Z SRV-APP-01 CONTOSO\\jdoe signed in from 192.0.2.10, ' + tag + ' line ' + String(i).padStart(5, '0') + ', synthetic padding text for the large file test');
  }
  return out.join('\n');
}

async function gap1(browser) {
  console.log('1. Large files');
  const big = bigLog('alpha');
  check('the synthetic file is a large file', big.length > 250000 && big.split('\n').length > 400, big.length);

  // Free plan (trial over): one log of the daily limit, first FREE_MAX_LINES lines, the free-limit notice.
  {
    const { ctx, page, errors } = await open(browser, EXPIRED_TRIAL);
    check('free plan: starts on the free plan', await page.evaluate(() => !isPro && !freeUnlimited()));
    const d = await uploadAndDownload(page, 'big.log', big);
    check('free plan: the file is sanitized, previewed, then downloaded (no case: the time only, never the file\'s name)', !!d && /^sanitized-\d{4}-\d\d-\d\d-\d\d-\d\d-\d\d\.log$/.test(d.name), d && d.name);
    if (d) {
      check('free plan: values are tokenized', !/jdoe|SRV-APP-01/.test(d.text) && /DOMAIN_01\\USER_01/.test(d.text), d.text.slice(0, 200));
      check('free plan: holds the first 400 lines', /line 00001,/.test(d.text) && /line 00400,/.test(d.text));
      check('free plan: nothing after line 400', !/line 00401,/.test(d.text) && !/line 03000,/.test(d.text));
      check('free plan: ends with the free-limit notice', /FREE LIMIT[^\n]*\nSanitized the first 400 of 3,000 lines\. Upgrade to Pro to sanitize the whole log\.$/.test(d.text), d.text.slice(-200));
    }
    check('free plan: counts as one log of the daily limit', (await page.evaluate(() => dailyCount())) === 1, await page.evaluate(() => dailyCount()));
    check('free plan: offers the upgrade for the line limit', !!d && d.upgrade && await page.evaluate(() => !!volumeCtx && volumeCtx.total === 3000));
    check('free plan: the same file again downloads again', !!(await uploadAndDownload(page, 'big.log', big)));
    check('free plan: the same file again does not count twice', (await page.evaluate(() => dailyCount())) === 1, await page.evaluate(() => dailyCount()));
    check('free plan: no trial started', await page.evaluate(() => !trialActive()));
    check('free plan: no page errors', errors.length === 0, errors);
    await ctx.close();
  }

  // Free plan with the daily limit used up: nothing is sanitized, the upgrade dialog opens.
  {
    const used = { day: new Date().toISOString().slice(0, 10), inputs: Array.from({ length: 10 }, (_, i) => 'x:' + i) };
    const { ctx, page, errors } = await open(browser, Object.assign({ sanitizer_usage_v1: JSON.stringify(used) }, EXPIRED_TRIAL));
    const dl = nextDownload(page, 2500);
    await upload(page, 'big.log', big);
    check('limit reached: no download', (await dl) === null);
    check('limit reached: no preview', await page.$eval('#filePreview', e => e.hidden));
    check('limit reached: nothing sanitized', (await page.evaluate(() => mapping.size)) === 0, await page.evaluate(() => mapping.size));
    check('limit reached: the upgrade dialog opens', await page.evaluate(() => !document.getElementById('upgradeModal').hidden));
    check('limit reached: says so', /free limit/i.test(await toastText(page)), await toastText(page));
    check('limit reached: no page errors', errors.length === 0, errors);
    await ctx.close();
  }

  // New browser: the first sanitize starts the trial; Pro saves the case to History.
  {
    const { ctx, page, errors } = await open(browser);
    check('new browser: no trial yet', await page.evaluate(() => !trialUsed()));
    const d = await uploadAndDownload(page, 'big.log', big);
    check('new browser: the file is sanitized to a download', !!d);
    check('new browser: the whole file (trial is unlimited)', !!d && /line 03000,/.test(d.text) && !/FREE LIMIT/.test(d.text));
    check('new browser: the large file starts the trial', await page.evaluate(() => trialActive() && isPro));
    check('new browser: a trial log does not count against the free limit', (await page.evaluate(() => dailyCount())) === 0);
    await page.waitForTimeout(1500);
    const saved = await page.evaluate(async () => (await histGetAll() || []).map(r => ({ id: r.id, n: r.data && r.data.mapping && r.data.mapping.length })));
    check('new browser: Pro saves the case to History', saved.length === 1 && saved[0].n > 0, saved);
    check('new browser: no page errors', errors.length === 0, errors);
    await ctx.close();
  }

  // Restore mode: the file is restored to a download, never sanitized.
  {
    const { ctx, page, errors } = await open(browser, EXPIRED_TRIAL);
    await paste(page, 'CONTOSO\\jdoe signed in on SRV-APP-01');
    const out = await page.$eval('#outputArea', e => e.value);
    check('restore: the small log is tokenized first', /DOMAIN_01\\USER_01/.test(out) && /HOST_01/.test(out), out);
    const before = await page.evaluate(() => ({ size: mapping.size, counters: JSON.stringify(counters), used: dailyCount() }));
    await page.click('[data-mode="restore"]');
    const tokLines = [];
    for (let i = 1; i <= BIG_LINES; i++) tokLines.push(out + ' (reply line ' + String(i).padStart(5, '0') + ' of a long synthetic AI answer, padded to be a large file)');
    const tokText = tokLines.join('\n');
    check('restore: the reply is a large file', tokText.length > 250000, tokText.length);
    const dl = nextDownload(page);
    await upload(page, 'reply.md', tokText);
    const d = await dl;
    check('restore: downloads a restored file, named REAL-DATA- (R11b), never after the file', !!d && /^REAL-DATA-restored-\d{4}-[\d-]+\.md$/.test(d.name), d && d.name);
    if (d) {
      check('restore: tokens come back as the real values', /CONTOSO\\jdoe signed in on SRV-APP-01 \(reply line 00001/.test(d.text) && /reply line 03000/.test(d.text), d.text.slice(0, 200));
      check('restore: no token left', !/USER_01|HOST_01|DOMAIN_01/.test(d.text));
      check('restore: no free-limit notice (Restore is free)', !/FREE LIMIT/.test(d.text));
    }
    const after = await page.evaluate(() => ({ size: mapping.size, counters: JSON.stringify(counters), used: dailyCount() }));
    check('restore: the mapping is unchanged (nothing sanitized)', JSON.stringify(after) === JSON.stringify(before), [before, after]);
    check('restore: says it restored', /[Rr]estored/.test(await toastText(page)), await toastText(page));
    check('restore: no page errors', errors.length === 0, errors);
    await ctx.close();
  }

  // Restore mode with no mapping: nothing to restore with, so no download.
  {
    const { ctx, page, errors } = await open(browser);
    await page.click('[data-mode="restore"]');
    const dl = nextDownload(page, 2500);
    await upload(page, 'reply.md', bigLog('beta'));
    check('restore, no mapping: no download', (await dl) === null);
    // R11b: a file with no token at all is a raw log: the guard says so and offers to sanitize it instead.
    check('restore, no mapping: says the file holds no tokens', /holds no tokens/i.test(await page.$eval('#fileNotice', e => e.hidden ? '' : e.textContent)), await page.$eval('#fileNotice', e => e.textContent));
    check('restore, no mapping: nothing sanitized, no trial', await page.evaluate(() => mapping.size === 0 && !trialUsed()));
    check('restore, no mapping: no page errors', errors.length === 0, errors);
    await ctx.close();
  }
}

async function gap2(browser) {
  console.log('2. Encrypted history while locked');
  const PASS = 'synthetic passphrase 1';
  const opened0 = await open(browser);
  const { ctx, errors } = opened0;
  let page = opened0.page;
  page.on('dialog', d => d.accept(PASS));
  const records = () => page.evaluate(async () => (await histGetAll() || []).map(r => ({ id: r.id, enc: !!(r.data && r.data.__enc), plain: !!(r.data && !r.data.__enc) })));

  await paste(page, 'Logon CONTOSO\\adavis on SRV-FIN-01');
  await page.waitForTimeout(1200);
  await showCases(page, true);
  await page.check('#chkHistEncrypt');
  await page.waitForFunction(() => histEncCfg.enabled && histUnlocked);
  let recs = await records();
  check('encryption on: the first case is encrypted', recs.length === 1 && recs[0].enc, recs);

  const tab2 = await sameProfileTab(ctx, errors, d => d.accept(PASS));
  await page.close();
  page = tab2;
  check('after a reload the tab is locked', await page.evaluate(() => histEncCfg.enabled && !histUnlocked && !histCryptoKey));
  await page.evaluate(() => { _orgNudgeShown = true; });   // the empty-Watch-List nudge would cover the toast checked below
  await page.click('#tabMapping');

  await paste(page, 'Logon CONTOSO\\bcole on SRV-HR-02');
  await page.waitForTimeout(1000);
  check('locked: says the case waits for Unlock', /saved when you unlock/i.test(await toastText(page)), await toastText(page));
  await paste(page, 'Logon CONTOSO\\bcole on SRV-HR-02 and SRV-HR-03');
  await page.waitForTimeout(1200);
  recs = await records();
  check('locked: nothing is written in plain text', recs.every(r => !r.plain), recs);
  check('locked: the new case waits (not written yet)', recs.length === 1, recs);
  check('locked: the unlock bar shows', await page.evaluate(() => !document.getElementById('histUnlockBar').hidden));
  const caseId = await page.evaluate(() => currentCaseId);

  // A plain record as an older version wrote it while locked.
  await page.evaluate(async () => {
    const now = Date.now();
    await histPut({ id: 'case-older-plain', name: 'Case · older', createdAt: now - 60000, updatedAt: now - 60000, stats: { total: 1, ips: 0, hosts: 0, guids: 0 },
      data: { kind: 'data-sanitizer-case', version: 1, savedAt: new Date(now).toISOString(), mapping: [{ original_value: 'older.value@example.com', anonymized_token: 'USER_09', category: 'User (Email)' }], config: {} } });
  });

  await showCases(page);
  await page.fill('#histUnlockInput', 'not the passphrase');
  await page.click('#histUnlockBtn');
  await page.waitForTimeout(1500);
  recs = await records();
  check('wrong passphrase: still locked', await page.evaluate(() => !histUnlocked && !histCryptoKey));
  check('wrong passphrase: the waiting case is not written', recs.length === 2 && !recs.some(r => r.id === caseId), recs);

  await page.fill('#histUnlockInput', PASS);
  await page.click('#histUnlockBtn');
  await page.waitForFunction(() => histUnlocked && !!histCryptoKey);
  // The same wait as below for "same passphrase twice" (1.15.5): polled from here, for the state the checks read.
  for (const t0 = Date.now(); Date.now() - t0 < 60000; await page.waitForTimeout(100)) {
    recs = await records();
    if (recs.length === 3 && recs.every(r => r.enc)) break;
  }
  check('unlock: the waiting case is saved', recs.some(r => r.id === caseId), recs);
  check('unlock: every record is encrypted, the older plain one too', recs.length === 3 && recs.every(r => r.enc), recs);
  const opened = await page.evaluate(async id => {
    const all = await histGetAll();
    const out = {};
    for (const r of all) { try { const d = await histDecryptPayload(r.data, histCryptoKey); out[r.id] = d.mapping.map(m => m.original_value); } catch (e) { out[r.id] = 'ERR'; } }
    return out;
  }, caseId);
  check('unlock: the waiting case holds the latest mapping', Array.isArray(opened[caseId]) && opened[caseId].includes('SRV-HR-03') && opened[caseId].includes('bcole'), opened[caseId]);
  check('unlock: the older record opens with the passphrase', Array.isArray(opened['case-older-plain']) && opened['case-older-plain'].includes('older.value@example.com'), opened['case-older-plain']);
  check('unlock: the waiting case keeps a name', await page.evaluate(async id => { const r = (await histGetAll()).find(x => x.id === id); return !!(r && r.name && r.createdAt <= r.updatedAt); }, caseId));

  await page.click('#tabMapping');
  await paste(page, 'Logon CONTOSO\\bcole on SRV-HR-04');
  await page.waitForTimeout(1200);
  recs = await records();
  check('after unlock: saves go on, encrypted, in the same case', recs.length === 3 && recs.every(r => r.enc), recs);
  check('encrypted history: no page errors', errors.length === 0, errors);
  await ctx.close();

  // Nothing encrypted to check the passphrase against: Unlock asks for it twice (Naor's decision, 6 Nov 2026).
  {
    const o = await open(browser, { sanitizer_trial_v1: JSON.stringify({ start: Date.now() }) });
    const { ctx: c2, errors: e2 } = o;
    let pg = o.page, reply = PASS, asked = [];
    const onDialog = d => { asked.push(d.message()); d.accept(d.type() === 'prompt' && /cannot be checked/.test(d.message()) ? reply : PASS); };
    pg.on('dialog', onDialog);
    await showCases(pg, true);
    await pg.check('#chkHistEncrypt');
    await pg.waitForFunction(() => histEncCfg.enabled && histUnlocked);
    check('empty History: encryption on, nothing saved yet', (await pg.evaluate(async () => (await histGetAll() || []).length)) === 0);
    const t2 = await sameProfileTab(c2, e2, onDialog);
    await pg.close(); pg = t2;
    await pg.evaluate(() => { _orgNudgeShown = true; });
    await paste(pg, 'Logon CONTOSO\\dlane on SRV-LAB-07');
    await pg.waitForTimeout(1000);
    await pg.evaluate(async () => {
      const now = Date.now();
      await histPut({ id: 'case-older-plain-2', name: 'Case · older', createdAt: now, updatedAt: now, stats: { total: 1, ips: 0, hosts: 0, guids: 0 },
        data: { kind: 'data-sanitizer-case', version: 1, savedAt: new Date(now).toISOString(), mapping: [{ original_value: 'older.two@example.com', anonymized_token: 'USER_09', category: 'User (Email)' }], config: {} } });
    });
    const recs2 = () => pg.evaluate(async () => (await histGetAll() || []).map(r => ({ id: r.id, enc: !!(r.data && r.data.__enc) })));
    await showCases(pg);
    asked = []; reply = 'a typo';
    await pg.fill('#histUnlockInput', PASS);
    await pg.click('#histUnlockBtn');
    await pg.waitForTimeout(1200);
    check('nothing to check against: asks for the passphrase again', asked.some(m => /cannot be checked/.test(m)), asked);
    check('second entry differs: stays locked', await pg.evaluate(() => !histUnlocked && !histCryptoKey));
    let r2 = await recs2();
    check('second entry differs: nothing written or encrypted', r2.length === 1 && !r2[0].enc, r2);
    check('second entry differs: says so', /didn.t match/.test(await toastText(pg)), await toastText(pg));
    asked = []; reply = PASS;
    await pg.fill('#histUnlockInput', PASS);
    await pg.click('#histUnlockBtn');
    await pg.waitForFunction(() => histUnlocked && !!histCryptoKey);
    // Wait for the state the check reads (1.15.5): the waiting case saved and both cases encrypted. Unlock saves and encrypts them after
    // it returns, and on a busy machine the paste's autosave (700 ms after the run) can come after Unlock. The wait polls from here:
    // waitForFunction() takes the promise of an async predicate for a truthy value and returned at once, so the check read the History
    // before the save (it failed in two runs of run-all on 10 Nov 2026).
    for (const t0 = Date.now(); Date.now() - t0 < 60000; await pg.waitForTimeout(100)) {
      r2 = await recs2();
      if (r2.length === 2 && r2.every(r => r.enc)) break;
    }
    check('same passphrase twice: unlocked, both cases encrypted', r2.length === 2 && r2.every(r => r.enc), r2);
    // From now on the passphrase is checked against an encrypted case, with no second question.
    const t3 = await sameProfileTab(c2, e2, onDialog);
    await showCases(t3);
    asked = [];
    await t3.fill('#histUnlockInput', PASS);
    await t3.click('#histUnlockBtn');
    await t3.waitForFunction(() => histUnlocked && !!histCryptoKey, null, { timeout: 5000 }).catch(() => {});
    check('with an encrypted case: unlocks with no second question', asked.length === 0 && await t3.evaluate(() => histUnlocked), asked);
    check('ask twice: no page errors', e2.length === 0, e2);
    await c2.close();
  }

  // A waiting case goes with Clear history, and is not saved when History saving is off by Unlock (review before shipping).
  {
    const o = await open(browser, { sanitizer_trial_v1: JSON.stringify({ start: Date.now() }) });
    const { ctx: c3, errors: e3 } = o;
    const onDialog = d => d.accept(d.type() === 'prompt' ? PASS : undefined);
    let pg = o.page;
    pg.on('dialog', onDialog);
    await showCases(pg, true);
    await pg.check('#chkHistEncrypt');
    await pg.waitForFunction(() => histEncCfg.enabled && histUnlocked);
    const t = await sameProfileTab(c3, e3, onDialog);
    await pg.close(); pg = t;
    await pg.evaluate(() => { _orgNudgeShown = true; });
    await paste(pg, 'Logon CONTOSO\\ewong on SRV-QA-03');
    await pg.waitForTimeout(1000);
    check('waiting case: one case waits', (await pg.evaluate(() => histPendingSaves.size)) === 1);
    // Since 1.14.0 the unlock bar sits in the Cases sidebar and covers no button: click Clear history in its settings.
    await showCases(pg, true);
    await pg.click('#btnHistClear');
    await pg.waitForTimeout(300);
    check('Clear history: drops the waiting case too', (await pg.evaluate(() => histPendingSaves.size)) === 0, await toastText(pg));
    await pg.click('#tabMapping');
    await paste(pg, 'Logon CONTOSO\\ewong on SRV-QA-04');
    await pg.waitForTimeout(1000);
    check('waiting case again after Clear history', (await pg.evaluate(() => histPendingSaves.size)) === 1);
    await pg.evaluate(() => { const c = document.getElementById('chkRemember'); c.checked = false; c.dispatchEvent(new Event('change', { bubbles: true })); });
    await showCases(pg);
    await pg.fill('#histUnlockInput', PASS);
    await pg.click('#histUnlockBtn');
    await pg.waitForFunction(() => histUnlocked && !!histCryptoKey);
    await pg.waitForTimeout(500);
    check('Remember off by Unlock: the waiting case is not saved', (await pg.evaluate(async () => (await histGetAll() || []).length)) === 0 && (await pg.evaluate(() => histPendingSaves.size)) === 0);
    check('waiting cases: no page errors', e3.length === 0, e3);
    await c3.close();
  }
}

async function gap3(browser) {
  console.log('3. Change category on a secret');
  const { ctx, page, errors } = await open(browser);
  let dialogs = [], answer = false;
  page.on('dialog', d => { dialogs.push(d.message()); answer ? d.accept() : d.dismiss(); });
  await paste(page, 'AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE host=SRV-WEB-PRD02');
  await page.waitForTimeout(500);
  const tok = await page.evaluate(() => { const i = mapping.get('akiaiosfodnn7example'); return i ? i.token : null; });
  const host = await page.evaluate(() => { const i = mapping.get('srv-web-prd02'); return i ? i.token : null; });
  check('the key is a one-way SECRET token', /^SECRET_\d+$/.test(tok || ''), tok);
  check('the host is a HOST token', /^HOST_\d+$/.test(host || ''), host);
  const terms = () => page.inputValue('#customTerms');

  await page.evaluate(t => openTokenMenu(t, 200, 200), tok);
  await page.click('#tokenMenu [data-recat="USER"]');
  check('secret: asks first', dialogs.length === 1, dialogs);
  check('secret: the question says what happens', /detected as a secret/.test(dialogs[0] || '') && /Watch List on this browser/.test(dialogs[0] || ''), dialogs[0]);
  check('secret, cancel: the token stays', (await page.evaluate(() => { const i = mapping.get('akiaiosfodnn7example'); return i && i.token; })) === tok);
  check('secret, cancel: nothing goes into the Watch List', !/AKIA/.test(await terms()), await terms());
  check('secret, cancel: the output is unchanged', (await page.$eval('#outputArea', e => e.value)).includes(tok));

  dialogs = []; answer = true;
  await page.evaluate(t => openTokenMenu(t, 200, 200), tok);
  await page.click('#tokenMenu [data-recat="USER"]');
  check('secret, OK: asked once', dialogs.length === 1, dialogs);
  check('secret, OK: re-tagged as today (into the Watch List)', /AKIAIOSFODNN7EXAMPLE = USER/.test(await terms()), await terms());

  dialogs = [];
  await page.evaluate(t => openTokenMenu(t, 200, 200), host);
  await page.click('#tokenMenu [data-recat="ORG"]');
  check('other token: no question', dialogs.length === 0, dialogs);
  check('other token: re-tagged as today', /SRV-WEB-PRD02 = ORG/.test(await terms()), await terms());

  // Review mode's Change category goes through the same function.
  dialogs = []; answer = false;
  await paste(page, 'DB_PASSWORD=Qx7#synthetic-Vault-Pass-2026 host=SRV-DB-PRD01');
  await page.waitForTimeout(400);
  const tok2 = await page.evaluate(() => { for (const [k, i] of mapping) if (i.prefix === 'SECRET' && /vault/i.test(k)) return i.token; return null; });
  if (tok2) {
    await page.evaluate(t => { tmToken = t; tmRetag('HOST'); }, tok2);
    check('review path (same function): asks first', dialogs.length === 1, dialogs);
    check('review path, cancel: the token stays', await page.evaluate(t => [...mapping.values()].some(i => i.token === t), tok2));
  } else {
    check('second secret found for the review path', false, await page.evaluate(() => [...mapping.entries()].map(([k, i]) => k + '=' + i.token)));
  }
  check('secret re-tag: no page errors', errors.length === 0, errors);
  await ctx.close();
}

async function gap4(browser) {
  console.log('4. Canonical original for automatic merges');
  const { ctx, page, errors } = await open(browser);
  const groups = () => page.evaluate(() => {
    const rev = buildRestoreMap(), by = {};
    for (const [k, i] of mapping) (by[i.token] = by[i.token] || []).push({ orig: i.displayOriginal || k, canonical: !!i.canonical });
    return Object.entries(by).filter(([, a]) => a.length > 1).map(([t, a]) => ({ t, restore: rev.get(t), hover: originalForToken(t), canon: a.filter(x => x.canonical).map(x => x.orig), members: a.map(x => x.orig) }));
  });
  const fresh = () => page.evaluate(() => { mapping = new Map(); counters = {}; ignoreSet = new Set(); });
  const TEXT = 'Logon CONTOSO\\jsmith on WKS-01. Mail from jsmith@contoso.example. DNS suffix contoso.local; web site contoso.com';

  await fresh();
  await page.evaluate(t => sanitize(t), TEXT);
  let g = await groups();
  const ident = g.find(x => x.members.includes('jsmith') && x.members.some(m => /@contoso\.example$/.test(m)));
  check('identity: the email and the username share one token', !!ident, g);
  if (ident) {
    check('identity: one canonical original', ident.canon.length === 1, ident);
    check('identity: the canonical is the variant the token was given to (the username)', ident.canon[0] === 'jsmith', ident);
    // R13 (1.15.1, item 7): the pair DOMAIN_01\USER_02 restores as CONTOSO\jsmith (checked below), so the token alone gives back the
    // form the case writes alone, the address; Restore and the hover card still agree.
    check('identity: Restore and the hover card agree (the form written alone, since R13)', ident.restore === ident.hover && ident.restore === 'jsmith@contoso.example', ident);
  }
  const dom = g.find(x => x.members.some(m => /^contoso$/i.test(m)) && x.members.includes('contoso.local'));
  // Since 1.15.2 (independent review of R13b, round 1) only the customer's directory spellings fold: CONTOSO and contoso.local share one
  // token; the web site contoso.com, a registrable public domain no label shows to be the customer's, is a token of its own.
  check('domain: CONTOSO and its directory spellings share one token, the public contoso.com its own (since 1.15.2)', !!dom && !dom.members.includes('contoso.com'), g);
  if (dom) {
    check('domain: one canonical original', dom.canon.length === 1, dom);
    check('domain: the canonical is the first spelling seen', /^contoso$/i.test(dom.canon[0] || ''), dom);
    check('domain: Restore and the hover card agree', dom.restore === dom.hover && /^contoso$/i.test(dom.restore || ''), dom);
    const restored = await page.evaluate(t => { const rev = buildRestoreMap(); return t.replace(restoreRegex(rev), m => rev.get(m.toUpperCase()) || m); }, dom.t + '\\' + (ident ? ident.t : 'USER_01'));
    check('domain: DOMAIN\\USER restores to the first spellings', restored.toLowerCase() === 'contoso\\jsmith', restored);
  }
  const json = await page.evaluate(() => JSON.parse(buildJson()).mappings.filter(m => m.canonical).map(m => m.original_value));
  check('the mapping file carries the canonical flag (existing field)', json.includes('jsmith'), json);

  // The next paste keeps the same canonical.
  await page.evaluate(t => sanitize(t), TEXT + '\nAgain: jsmith@contoso.example and CONTOSO.LOCAL');
  g = await groups();
  const ident2 = g.find(x => x.members.includes('jsmith'));
  const dom2 = g.find(x => x.members.includes('contoso.local'));
  check('next paste: still one canonical each', !!ident2 && ident2.canon.length === 1 && !!dom2 && dom2.canon.length === 1, g);
  check('next paste: the same canonical', !!ident2 && ident2.canon[0] === 'jsmith' && !!dom2 && /^contoso$/i.test(dom2.canon[0]), g);

  // A canonical chosen by hand (manual Merge) is kept.
  await page.evaluate(() => { for (const [k, i] of mapping) if (i.prefix === 'USER' && /jsmith/.test(k)) i.canonical = k.includes('@'); });
  await page.evaluate(t => sanitize(t), TEXT);
  g = await groups();
  const ident3 = g.find(x => x.members.includes('jsmith'));
  check('manual choice: kept after the next paste', !!ident3 && ident3.canon.length === 1 && /@contoso\.example$/.test(ident3.canon[0]) && ident3.restore === ident3.hover, ident3);

  // Manual Merge into a group an automatic merge marked: the manual choice wins, in Restore, the hover card and the next paste.
  await fresh();
  await page.evaluate(t => sanitize(t), TEXT + '\nAccount Name: js-ops');
  await page.evaluate(() => { mergeSel = new Set(['jsmith@contoso.example', 'js-ops']); mergeSelected(); });
  g = await groups();
  const man = g.find(x => x.members.includes('jsmith') && x.members.includes('js-ops'));
  check('manual Merge into an automatic group: one canonical, the chosen one', !!man && man.canon.length === 1 && man.canon[0] === 'jsmith@contoso.example' && man.restore === man.hover, man || g);
  await page.evaluate(t => sanitize(t), TEXT);
  g = await groups();
  const man2 = g.find(x => x.members.includes('js-ops'));
  check('manual Merge: still the chosen one after the next paste', !!man2 && man2.canon.length === 1 && man2.canon[0] === 'jsmith@contoso.example' && man2.restore === man2.hover, man2 || g);

  // Speed: a case with 20,000 merged entries stays fast (one pass over the mapping, not one per group).
  await fresh();
  const ms = await page.evaluate(() => {
    const recs = [];
    for (let i = 0; i < 10000; i++) {
      const u = 'user' + String(i).padStart(5, '0');
      recs.push({ original_value: u, anonymized_token: 'USER_' + (i + 1), category: 'Username (field)' });
      recs.push({ original_value: u + '@contoso.example', anonymized_token: 'USER_' + (i + 1), category: 'User (Email)' });
    }
    loadMappingRecords(recs);
    sanitize('Heartbeat from the agent, all good');
    const t0 = performance.now();
    sanitize('Heartbeat from the agent, all good');
    return performance.now() - t0;
  });
  check('20,000 merged entries: a sanitize stays fast', ms < 600, Math.round(ms) + ' ms');

  // A merged group saved by an older version (no canonical) gets one at the next paste.
  await fresh();
  await page.evaluate(() => loadMappingRecords([
    { original_value: 'jdoe', anonymized_token: 'USER_01', category: 'Username (field)' },
    { original_value: 'jdoe@contoso.example', anonymized_token: 'USER_01', category: 'User (Email)' },
  ]));
  await page.evaluate(() => sanitize('Heartbeat from the agent, all good'));
  g = await groups();
  const old = g.find(x => x.t === 'USER_01');
  check('older map: one canonical after the next paste', !!old && old.canon.length === 1 && old.canon[0] === 'jdoe' && old.restore === old.hover, old);

  // Two groups that each had a canonical, merged automatically: one canonical is kept.
  await fresh();
  await page.evaluate(() => loadMappingRecords([
    { original_value: 'mlevi', anonymized_token: 'USER_01', category: 'Username (field)', canonical: true },
    { original_value: 'm.levi', anonymized_token: 'USER_01', category: 'Username (field)' },
    { original_value: 'contoso\\mlevi', anonymized_token: 'USER_02', category: 'User (Domain\\User)', canonical: true },
  ]));
  await page.evaluate(() => sanitize('Heartbeat from the agent, all good'));
  g = await groups();
  const two = g.find(x => x.t === 'USER_01');
  check('two canonicals merged: one is kept', !!two && two.canon.length === 1 && two.restore === two.hover, g);

  // A partner address is not merged, so it gets no canonical.
  await fresh();
  await page.evaluate(() => sanitize('Logon CONTOSO\\rgreen. Mail from rgreen@partner-mail.example'));
  const partner = await page.evaluate(() => { const i = mapping.get('rgreen@partner-mail.example'); return i ? { token: i.token, canonical: !!i.canonical, related: i.related || null } : null; });
  check('partner address: stays its own token, no canonical', !!partner && !partner.canonical && partner.token !== (await page.evaluate(() => (mapping.get('rgreen') || {}).token)), partner);
  check('canonical: no page errors', errors.length === 0, errors);
  await ctx.close();
}

async function gap5(browser) {
  console.log('5. Attribution line without the AI prompt header');
  const SIG = '[Context: entities tokenized for privacy via datasanitizer.app — tokens are deterministic and reversible.]';
  const HEAD = '----- SANITIZED LOGS (Data Sanitizer ';   // the separator line names the build since 1.14.2
  const LOG = 'Logon CONTOSO\\kwhite on SRV-OPS-05';
  const exp = page => page.evaluate(() => exportText());
  const header = (page, on) => page.evaluate(on => { document.getElementById('chkPromptHeader').checked = on; }, on);

  {
    const { ctx, page, errors } = await open(browser, EXPIRED_TRIAL);
    await paste(page, LOG);
    const body = await page.$eval('#outputArea', e => e.value);
    check('free: attribution is on', await page.evaluate(() => attributionOn()));
    await header(page, true);
    let t = await exp(page);
    check('free, header on: header and line, as before', t.includes(HEAD) && t.endsWith('\n\n' + SIG), t.slice(-160));
    await header(page, false);
    t = await exp(page);
    check('free, header off: the attribution line is added', t === body + '\n\n' + SIG, t.slice(-160));
    check('free, header off: no header text', !t.includes(HEAD) && !t.includes('The following logs'));
    const dl = nextDownload(page);
    await page.click('#btnExport');
    const d = await dl;
    check('free, header off: Export carries the line', !!d && d.text.endsWith(SIG), d && d.text.slice(-120));
    await page.evaluate(() => { window.__copied = null; navigator.clipboard.writeText = s => { window.__copied = s; return Promise.resolve(); }; });
    await page.click('#btnCopy');
    await page.waitForTimeout(100);
    check('free, header off: Copy carries the line', (await page.evaluate(() => window.__copied || '')).endsWith(SIG));
    await page.click('[data-mode="restore"]');
    await page.evaluate(b => { document.getElementById('rawInput').value = b; }, body);
    await page.click('#btnSanitize');
    await page.waitForFunction(() => document.getElementById('outputArea').value.trim().length > 0);
    t = await exp(page);
    check('free, Restore: unchanged (restored line only)', t.endsWith('— Sanitized & restored locally via datasanitizer.app') && !t.includes(SIG), t.slice(-120));
    check('free: no page errors', errors.length === 0, errors);
    await ctx.close();
  }
  {
    const { ctx, page, errors } = await open(browser);
    await paste(page, LOG);
    const body = await page.$eval('#outputArea', e => e.value);
    check('trial: attribution on by default', await page.evaluate(() => attributionOn()));
    await header(page, false);
    check('trial, header off: the line is added', (await exp(page)) === body + '\n\n' + SIG);
    await page.evaluate(() => { localStorage.setItem('sanitizer_attribution_v1', 'off'); syncAttributionToggle(); });
    check('trial, switched off: no line without the header', (await exp(page)) === body);
    await header(page, true);
    let t = await exp(page);
    check('trial, switched off: no line with the header either', t.includes(HEAD) && !t.includes(SIG));
    await page.evaluate(() => { localStorage.removeItem('sanitizer_attribution_v1'); license = { valid: true }; applyEffectivePro(); });
    check('paid Pro: attribution off by default', await page.evaluate(() => !attributionOn()));
    await header(page, false);
    check('paid Pro, header off: no line', (await exp(page)) === body);
    check('attribution: no page errors', errors.length === 0, errors);
    await ctx.close();
  }
}

(async () => {
  const served = await serveBuild(file);   // http, not file://: see serveBuild() in tests/harness.js
  URL = served.url;
  const browser = await chromium.launch();
  const only = process.argv.find(a => /^--gap=\d$/.test(a));
  const runs = { 1: gap1, 2: gap2, 3: gap3, 4: gap4, 5: gap5 };
  try {
    for (const [n, fn] of Object.entries(runs)) {
      if (only && only !== '--gap=' + n) continue;
      try { await fn(browser); } catch (e) { fail++; console.log('  FAIL gap ' + n + ' crashed: ' + (e && e.stack || e)); }
    }
  } finally {
    await browser.close();
    await served.close();
  }
  console.log(`TOTAL ${pass}/${pass + fail} passed`);
  process.exit(fail ? 1 : 0);
})();
