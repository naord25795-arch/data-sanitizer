#!/usr/bin/env node
'use strict';
// The case hub (1.15.26, Naor's brief of 2 Dec 2026, handoffs data-sanitizer/2026-12-02-naor-case-hub.md), in a real page:
//   1. case by code: a bundle, two console copies and a close with the same bundle code land in one case with no choosing, and the same
//      object keeps one token across them; another code starts its own case, and a copy of the first code goes back to the first case;
//      a paste with no code stays in the open case and says so; two codes in one paste stop; free plan: the work on screen is never
//      wiped by a paste of another code;
//   2. the timeline: one line per paste and restore (kind, time, source console, token count), never a value, saved with the case,
//      back after a reload with the code; a re-run of the same paste adds no line;
//   3. Restore picks the case: by its code, else the one case that holds every token; none or several: the page asks and restores nothing
//      until the analyst picks; "Restore in the open case anyway" names the tokens the case lacks; the AI reply under the panes moves too;
//   4. #case=<code> switches the case without a reload and takes the code out of the address; an unknown code starts its case;
//   5. the one-shot paste-sanitize-copy copies past a leak banner that lists a value and names it (1.15.27), never copies the free-limit notice; the banner still shows after a routed paste;
//      nothing is sent anywhere.
// Synthetic data only (fictional names, documentation IPs, example domains).
//   node tests/case-hub.test.js [build.html]
const { chromium } = require('playwright');
const { serveBuild } = require('./harness');

const file = process.argv.slice(2).find(a => !a.startsWith('--')) || 'src/pwa/app/index.html';
let URL = '';
const DAY = 86400000;
let pass = 0, fail = 0;
function check(label, ok, detail) {
  if (ok) { pass++; console.log('  ok   ' + label); }
  else { fail++; console.log('  FAIL ' + label + (detail !== undefined ? '  -> ' + JSON.stringify(detail).slice(0, 500) : '')); }
}
const TRIAL = () => ({ sanitizer_trial_v1: JSON.stringify({ start: Date.now() }) });
const FREE = () => ({ sanitizer_trial_v1: JSON.stringify({ start: Date.now() - 30 * DAY }) });
const A = 'cfc-a1b2c3', B = 'cfc-z9y8x7';
const RAW = '=== RAW BUNDLE: paste into the Data Sanitizer first ===\n';
const BUNDLE_A = RAW + '=== ZENDESK ALERT BUNDLE v1 · Bundle: ' + A + ' ===\nTicket: #100101 · Suspicious sign-in\nHost: WS-QA-071\nUser: CONTOSO\\dana.quill\nIP: 192.0.2.41';
const CORTEX_A = RAW + '=== CONSOLE COPY v1 · Cortex XDR · alert card · Bundle: ' + A + ' ===\n=== ALERT ===\nHost Name: WS-QA-071\nUser Name: dana.quill\nSeverity: High\n=== END · SOC Console Tools v1.0.0 · 2026-12-02 10:00 ===';
const SENTINEL_A = RAW + '=== CONSOLE COPY v1 · Microsoft Sentinel · query results · Bundle: ' + A + ' ===\n=== RESULTS ===\nComputer\tAccount\tIpAddress\nWS-QA-071\tCONTOSO\\dana.quill\t192.0.2.41\nSRV-QA-09\tCONTOSO\\omer.lark\t192.0.2.42\n=== END · SOC Console Tools v1.0.0 · 2026-12-02 10:05 ===';
const REPUTATION_A = RAW + '=== CONSOLE COPY v1 · VirusTotal · reputation · Bundle: ' + A + ' ===\nIndicator: 198.51.100.77\nDetections: 3 / 94\n=== END · SOC Console Tools v1.0.0 · 2026-12-02 10:07 ===';
const BUNDLE_B = RAW + '=== ZENDESK ALERT BUNDLE v1 · Bundle: ' + B + ' ===\nTicket: #100202 · Impossible travel\nHost: LT-QA-555\nUser: CONTOSO\\noa.brook\nIP: 192.0.2.88';
const CORTEX_B = RAW + '=== CONSOLE COPY v1 · Cortex XDR · alert card · Bundle: ' + B + ' ===\n=== ALERT ===\nHost Name: LT-QA-555\nUser Name: noa.brook\n=== END · SOC Console Tools v1.0.0 · 2026-12-02 11:00 ===';
const NOCODE = 'Process: powershell.exe\nHost: WS-QA-071\nUser: CONTOSO\\dana.quill';
const REALS = ['WS-QA-071', 'dana.quill', '192.0.2.41', 'SRV-QA-09', 'omer.lark', '192.0.2.42', 'LT-QA-555', 'noa.brook', '192.0.2.88'];

async function open(browser, init = {}, path = '') {
  const ctx = await browser.newContext({ viewport: { width: 1400, height: 900 }, reducedMotion: 'reduce', serviceWorkers: 'block' });
  const requests = [];
  // The site's own page-analytics script tag (docs/RULES.md, rule 1) is not a call of the page's code.
  ctx.on('request', r => { if (!r.url().startsWith(new globalThis.URL(URL).origin) && !/static\.cloudflareinsights\.com/.test(r.url())) requests.push(r.url()); });
  await ctx.addInitScript(init => {
    try {
      const seed = Object.assign({ sanitizer_onboarded_v1: '1', sanitizer_trial_end_note: '1', sanitizer_install_prompt_seen_v1: '1', sanitizer_tips_off: '1', sanitizer_tip_select_v1: '1', sanitizer_cases_collapsed_v1: '0', sanitizer_usage_off: '1' }, init);
      for (const [k, v] of Object.entries(seed)) if (localStorage.getItem(k) === null) localStorage.setItem(k, v);
    } catch (e) {}
  }, init);
  const page = await ctx.newPage();
  const errors = [];
  page.on('pageerror', e => errors.push(String(e)));
  page.on('dialog', async d => { try { await d.accept(); } catch (e) {} });
  await page.goto(URL + path);
  await ready(page);
  return { ctx, page, errors, requests };
}
async function ready(page) {
  await page.waitForFunction(() => typeof sanitize === 'function' && typeof caseRouteThen === 'function');
  await page.evaluate(() => { try { _orgNudgeShown = true; } catch (e) {} });
}
const outVal = page => page.$eval('#outputArea', e => e.value);
const toastText = page => page.$eval('#toast', t => t.classList.contains('show') ? t.textContent : '');
async function waitFor(page, fn, arg, ms = 6000) {
  try { await page.waitForFunction(fn, arg, { timeout: ms }); return true; } catch (e) { return false; }
}
// A paste into the input: the value, then the page's own path (runCurrentMode(), as the paste handler and the Sanitize button run it).
async function paste(page, text) {
  const before = await outVal(page);
  await page.evaluate(t => { const r = document.getElementById('rawInput'); r.value = t; r.dispatchEvent(new Event('input')); }, text);
  await page.click('#btnSanitize');
  await waitFor(page, b => document.getElementById('outputArea').value !== b && !_caseRouting, before, 4000);
  await page.waitForTimeout(150);
}
const hub = page => page.evaluate(() => ({ id: currentCaseId, code: currentCaseCode, lines: caseTimeline.slice(), tokens: [...mapping.entries()].map(([k, v]) => [k, v.token]) }));
const tokenOf = (h, value) => { const r = h.tokens.find(([k]) => k === value.toLowerCase()); return r ? r[1] : null; };
const recs = page => page.evaluate(async () => (await histGetAll() || []).map(r => ({ id: r.id, name: r.name, num: r.num, code: r.code, timeline: r.timeline, enc: !!(r.data && r.data.__enc) })));
async function waitRecs(page, n, ms = 6000) {
  const end = Date.now() + ms;
  while (Date.now() < end) { if ((await recs(page)).length === n) return true; await page.waitForTimeout(100); }
  return false;
}
async function toRestore(page) { await page.click('[data-mode="restore"]'); await page.waitForTimeout(100); }
async function toSanitize(page) { await page.click('[data-mode="sanitize"]'); await page.waitForTimeout(100); }
async function restore(page, text) {
  await page.evaluate(t => { const r = document.getElementById('rawInput'); r.value = t; r.dispatchEvent(new Event('input')); }, text);
  await page.click('#btnSanitize');
  await page.waitForTimeout(150);
  await waitFor(page, () => !_caseRouting, null, 4000);
  await page.waitForTimeout(250);
}

async function part1(browser) {
  console.log('1. Case by code');
  const { ctx, page, errors, requests } = await open(browser, TRIAL());
  await paste(page, BUNDLE_A);
  let h = await hub(page);
  check('a bundle with a code opens a case with that code', h.code === A, h.code);
  const hostTok = tokenOf(h, 'WS-QA-071');
  check('the bundle is sanitized', !!hostTok && !(await outVal(page)).includes('WS-QA-071'), hostTok);
  await waitRecs(page, 1);
  const idA = (await hub(page)).id;
  await paste(page, CORTEX_A);
  h = await hub(page);
  check('a console copy with the same code stays in the same case', h.id === idA && h.code === A, h);
  check('the same host keeps one token across bundle and console copy', tokenOf(h, 'WS-QA-071') === hostTok && (await outVal(page)).includes('Host Name: ' + hostTok), [hostTok, await outVal(page)]);
  await paste(page, SENTINEL_A);
  h = await hub(page);
  check('a second console copy too', h.id === idA && (await outVal(page)).includes(hostTok + '\t'), await outVal(page));
  // Another code: its own case, by itself.
  await paste(page, BUNDLE_B);
  await waitRecs(page, 2);
  h = await hub(page);
  check('another bundle code starts its own case with no choosing', h.id !== idA && h.code === B, h);
  check('the new case does not carry the first case\'s tokens', !tokenOf(h, 'WS-QA-071'), h.tokens);
  check('the toast says a new case was started for the code', /New case for cfc-z9y8x7/.test(await toastText(page)), await toastText(page));
  const idB = h.id;
  // A copy of the first code goes back to the first case: its text and tokens.
  await paste(page, CORTEX_A);
  h = await hub(page);
  check('a console copy of the first code goes back to the first case', h.id === idA && h.code === A, h);
  check('…with its tokens: the same host, the same token', tokenOf(h, 'WS-QA-071') === hostTok, tokenOf(h, 'WS-QA-071'));
  check('…and the toast names the case it was filed in by its code', /Filed in case C-0001.*cfc-a1b2c3/.test(await toastText(page)), await toastText(page));
  // The case left kept its own input, not the paste that moved on.
  const leftB = await page.evaluate(id => { const t = caseTexts.get(id); return t && t.san.raw; }, idB);
  check('the case left keeps its own input', leftB === BUNDLE_B, leftB);
  // No code: the open case, and it says so.
  await paste(page, NOCODE);
  h = await hub(page);
  check('a paste with no code stays in the open case', h.id === idA, h.id);
  check('…and the toast says so', /No bundle code in this paste: filed in the open case \(cfc-a1b2c3\)/.test(await toastText(page)), await toastText(page));
  check('…with the same token for the same host', (await outVal(page)).includes('Host: ' + hostTok), await outVal(page));
  // Two codes in one paste: stop.
  const outBefore = await outVal(page);
  await page.evaluate(t => { document.getElementById('rawInput').value = t; }, BUNDLE_B + '\n' + BUNDLE_A.replace(RAW, '').replace('cfc-a1b2c3', 'cfc-q1q2q3'));
  await page.click('#btnSanitize'); await page.waitForTimeout(600);
  check('two other codes in one paste: nothing is sanitized', (await outVal(page)) === outBefore && (await hub(page)).id === idA);
  check('…and the toast says why, with a way to go on', /2 bundle codes/.test(await toastText(page)) && /open case/i.test(await page.$eval('#toast', t => t.textContent)), await toastText(page));
  // A saved case from before 1.15.26 is found by the code in its automatic name.
  await page.evaluate(async () => { const now = Date.now(); await histPut({ id: 'case-old-code', name: '#100303 · cfc-old111', num: 90, createdAt: now - 5000, updatedAt: now - 5000, stats: { total: 1 }, data: { kind: 'data-sanitizer-case', version: 1, mapping: [{ original_value: 'ws-old-09', anonymized_token: 'HOST_01', category: 'Hostname' }], config: {} } }); });
  await paste(page, RAW + '=== CONSOLE COPY v1 · Cortex XDR · alert card · Bundle: cfc-old111 ===\nHost Name: WS-OLD-09\n=== END · SOC Console Tools v1.0.0 · 2026-12-02 12:00 ===');
  h = await hub(page);
  check('a case saved before codes were stored is found by the code in its name', h.id === 'case-old-code' && h.code === 'cfc-old111' && (await outVal(page)).includes('Host Name: HOST_01'), [h.id, h.code, await outVal(page)]);
  check('no page error', !errors.length, errors);
  check('nothing sent', !requests.length, requests);
  await ctx.close();

  // Free plan: nothing is saved in Cases, so the work on screen is never wiped by a paste of another code.
  const f = await open(browser, FREE());
  await paste(f.page, BUNDLE_A);
  const freeOut = await outVal(f.page);
  check('free plan: a bundle still sets the case code', (await hub(f.page)).code === A);
  await f.page.evaluate(t => { document.getElementById('rawInput').value = t; }, BUNDLE_B);
  await f.page.click('#btnSanitize'); await f.page.waitForTimeout(600);
  check('free plan: a paste of another code does not wipe the unsaved work', (await outVal(f.page)) === freeOut && (await hub(f.page)).code === A);
  const ft = await f.page.$eval('#toast', t => t.textContent);
  check('free plan: it says so and offers a new case for the code', /not saved in Cases/.test(ft) && /New case for cfc-z9y8x7/.test(ft), ft);
  await f.page.click('#toast .t-action'); await f.page.waitForTimeout(700);
  const fh = await hub(f.page);
  check('free plan: one click moves to a new case for the code and sanitizes there', fh.code === B && !tokenOf(fh, 'WS-QA-071') && !!tokenOf(fh, 'LT-QA-555'), fh);
  await f.page.waitForTimeout(1500);
  check('free plan: the work left can be brought back', /Undo/.test(await f.page.$eval('#toast', t => t.textContent)), await f.page.$eval('#toast', t => t.textContent));
  check('free plan: no page error', !f.errors.length, f.errors);
  await f.ctx.close();
}

async function part2(browser) {
  console.log('2. The timeline');
  const { ctx, page, errors } = await open(browser, TRIAL());
  await paste(page, BUNDLE_A);
  await paste(page, CORTEX_A);
  await paste(page, REPUTATION_A);
  await paste(page, NOCODE);
  let h = await hub(page);
  const kinds = h.lines.map(l => [l.kind, l.src || '', l.sub || '', !!l.nc].join('|'));
  check('one line per paste, with its kind and source console', kinds.join(',') === 'bundle|||false,console|Cortex XDR|alert card|false,reputation|VirusTotal||false,paste|||true', kinds);
  check('every line has a time and a token count', h.lines.every(l => l.at > 0 && Number.isInteger(l.n)) && h.lines[0].n >= 3, h.lines);
  // A re-run of the same paste (a setting changed) adds no line.
  await page.evaluate(() => rerunSanitize()); await page.waitForTimeout(400);
  check('a re-run of the same paste adds no line', (await hub(page)).lines.length === 4);
  const strip = await page.$eval('#caseStrip', e => ({ hidden: e.hidden, text: e.textContent }));
  check('the strip shows the case, its code and its count', !strip.hidden && /cfc-a1b2c3/.test(strip.text) && /4 pastes/.test(strip.text), strip);
  await page.click('#btnCaseTimeline');
  const items = await page.$$eval('#caseTimeline li', els => els.map(e => e.textContent));
  check('the timeline lists the lines', items.length === 4 && /bundle/.test(items[0]) && /console copy · Cortex XDR · alert card/.test(items[1]) && /reputation · VirusTotal/.test(items[2]) && /no bundle code/.test(items[3]), items);
  check('no value in the timeline on screen', !REALS.some(v => items.join(' ').toLowerCase().includes(v.toLowerCase())), items);
  // Restored: a close adds its line.
  await toRestore(page);
  const tok = tokenOf(h, 'WS-QA-071');
  await restore(page, 'Bundle: ' + A + '\n\n☑ Process\n✓ No findings\n\nInternal note\n\n' + tok + ' was reviewed.');
  check('the close is restored', (await outVal(page)).includes('WS-QA-071'), await outVal(page));
  h = await hub(page);
  check('a restored close adds a "close" line', h.lines.length === 5 && h.lines[4].kind === 'close' && h.lines[4].n === 1, h.lines.slice(-1));
  await toSanitize(page);
  await page.waitForTimeout(1200);
  h = await hub(page);
  let r = (await recs(page)).find(x => x.id === h.id);
  check('the code and the timeline are saved with the case', r && r.code === A && Array.isArray(r.timeline) && r.timeline.length === 5, r);
  check('no value in the saved timeline', r && !REALS.some(v => JSON.stringify(r.timeline).toLowerCase().includes(v.toLowerCase())), r && r.timeline);
  check('a saved line holds only kind, time, source, page, count', r && r.timeline.every(l => Object.keys(l).every(k => ['at', 'kind', 'src', 'sub', 'n', 'nc'].includes(k))), r && r.timeline);
  // After a reload: opening the case brings back its code and its timeline.
  await page.reload(); await ready(page); await page.waitForTimeout(400);
  await page.evaluate(id => openCase(id), h.id); await page.waitForTimeout(500);
  const back = await hub(page);
  check('after a reload, the case comes back with its code and timeline', back.code === A && back.lines.length === 5, back);
  await paste(page, CORTEX_A.replace('alert card', 'endpoint'));
  const again = await hub(page);
  check('…and the next copy of the code is filed there, with the same tokens', again.id === h.id && tokenOf(again, 'WS-QA-071') === tok, [again.id, tokenOf(again, 'WS-QA-071')]);
  // With Encrypt history on, the code and timeline still hold no value; the mapping stays encrypted.
  check('no page error', !errors.length, errors);
  await ctx.close();
}

async function part3(browser) {
  console.log('3. Restore picks the case');
  const { ctx, page, errors } = await open(browser, TRIAL());
  await paste(page, BUNDLE_A); await paste(page, SENTINEL_A);
  await waitRecs(page, 1); await page.waitForTimeout(900);
  const a = await hub(page);
  await paste(page, BUNDLE_B);
  await waitRecs(page, 2); await page.waitForTimeout(900);
  const b = await hub(page);
  const aHost = tokenOf(a, 'SRV-QA-09'), bHost = tokenOf(b, 'LT-QA-555');
  check('setup: two cases', a.id && b.id && a.id !== b.id && aHost && bHost, [a.id, b.id, aHost, bHost]);
  // A reply with case A's code, while B is open.
  await toRestore(page);
  await restore(page, 'Bundle: ' + A + '\n\n' + aHost + ' is a server.');
  let h = await hub(page);
  check('a reply goes to the case named by its code', h.id === a.id && (await outVal(page)).includes('SRV-QA-09'), [h.id, await outVal(page)]);
  check('…and the toast says so', /Restored in case .*cfc-a1b2c3/.test(await toastText(page)), await toastText(page));
  // No code: the one case that holds every token. SRV-QA-09's token exists only in A (B has one host), so from B it goes to A.
  await page.evaluate(id => openCase(id), b.id); await page.waitForTimeout(400);
  const aUser2 = tokenOf(a, 'omer.lark') || tokenOf(a, 'CONTOSO\\omer.lark');
  await restore(page, 'Check ' + aHost + ' and ' + aUser2 + '.');
  h = await hub(page);
  check('with no code, the one case that holds every token is picked', h.id === a.id && (await outVal(page)).includes('SRV-QA-09'), [h.id, aUser2, await outVal(page)]);
  // Several cases hold every token: the page asks, restores nothing.
  await toSanitize(page);
  await page.click('#btnNewCase'); await page.waitForTimeout(300);
  await toRestore(page);
  const both = 'HOST_01 and USER_01 were seen.';
  await restore(page, both);
  let bar = await page.$eval('#caseRouteBar', e => ({ hidden: e.hidden, text: e.textContent, n: e.querySelectorAll('.cr-case').length }));
  check('several cases hold every token: the page asks which', !bar.hidden && bar.n >= 2 && /Which one/.test(bar.text), bar);
  check('…and nothing is restored until the analyst picks', !(await outVal(page)).trim(), await outVal(page));
  await page.click('#caseRouteBar .cr-case');
  await page.waitForTimeout(600);
  h = await hub(page);
  check('a pick restores in that case', (h.id === a.id || h.id === b.id) && (await outVal(page)).trim() && !(await outVal(page)).includes('HOST_01'), [h.id, await outVal(page)]);
  // None holds every token: the page asks, names what the open case lacks, and "anyway" restores with them named.
  await restore(page, 'Look at HOST_77 next to ' + aHost + '.');
  bar = await page.$eval('#caseRouteBar', e => ({ hidden: e.hidden, text: e.textContent }));
  check('no case holds every token: the page says so and names the missing tokens', !bar.hidden && /No case on this browser holds every token/.test(bar.text) && /HOST_77/.test(bar.text), bar);
  check('…nothing restored yet', !(await outVal(page)).trim());
  await page.click('#caseRouteBar .cr-here'); await page.waitForTimeout(400);
  check('"Restore in the open case anyway" restores and names the unknown token', /HOST_77/.test(await toastText(page)) && /unrecognized|lacks/.test(await toastText(page)), await toastText(page));
  // The AI reply under the panes (Sanitize mode) moves with its case too.
  await toSanitize(page);
  await page.evaluate(id => openCase(id), b.id); await page.waitForTimeout(400);
  await page.evaluate(() => { if (typeof setReplyOpen === 'function') setReplyOpen(true); });
  await page.evaluate(t => {
    const i = document.getElementById('replyInput'); i.focus();
    const dt = new DataTransfer(); dt.setData('text/plain', t);
    i.dispatchEvent(new ClipboardEvent('paste', { clipboardData: dt, bubbles: true, cancelable: true }));
    if (!i.value) i.value = t;
  }, 'Bundle: ' + A + '\n' + aHost + ' was isolated.');
  await waitFor(page, id => currentCaseId === id, a.id, 3000); await page.waitForTimeout(600);
  h = await hub(page);
  const replyOut = await page.$eval('#replyOut', e => e.textContent);
  check('a reply pasted under the panes moves to the case of its code and restores there', h.id === a.id && /SRV-QA-09/.test(replyOut), [h.id, replyOut]);
  check('no page error', !errors.length, errors);
  await ctx.close();
}

async function part4(browser) {
  console.log('4. #case= switches without a reload');
  const { ctx, page, errors } = await open(browser, TRIAL());
  await paste(page, BUNDLE_A); await waitRecs(page, 1); await page.waitForTimeout(900);
  const a = await hub(page);
  await paste(page, BUNDLE_B); await waitRecs(page, 2);
  await page.evaluate(() => { window.__noReload = 'still here'; });
  const navs = await page.evaluate(() => performance.getEntriesByType('navigation').length);
  await page.evaluate(c => { location.hash = '#case=' + c; }, A);
  await waitFor(page, id => currentCaseId === id, a.id, 4000); await page.waitForTimeout(300);
  let h = await hub(page);
  check('#case=<code> opens that case', h.id === a.id && h.code === A, h);
  check('…without a reload', await page.evaluate(() => window.__noReload === 'still here') && (await page.evaluate(() => performance.getEntriesByType('navigation').length)) === navs);
  check('…and the code is taken out of the address', await page.evaluate(() => location.hash === ''), await page.evaluate(() => location.hash));
  check('the case\'s text is back too', (await outVal(page)).includes('ZENDESK ALERT BUNDLE'), await outVal(page));
  // The same link again after moving on works (a new hash each time).
  await page.evaluate(async c => { const t = await findCaseByCode(c); await openCase(t.id); }, B); await page.waitForTimeout(300);
  await page.evaluate(c => { location.hash = '#case=' + c; }, A);
  await waitFor(page, id => currentCaseId === id, a.id, 4000);
  check('the same link works again later', (await hub(page)).id === a.id);
  // An unknown code: a new case with that code, ready for its bundle.
  await page.evaluate(() => { location.hash = '#case=cfc-n3w000'; });
  await waitFor(page, () => currentCaseCode === 'cfc-n3w000', null, 4000);
  h = await hub(page);
  check('an unknown code starts its case', h.code === 'cfc-n3w000' && !h.tokens.length && /New case for cfc-n3w000/.test(await toastText(page)), [h, await toastText(page)]);
  await paste(page, BUNDLE_A.replace(A, 'cfc-n3w000'));
  check('…and its bundle is filed there', (await hub(page)).code === 'cfc-n3w000' && (await hub(page)).lines.length === 1);
  // Only a code is read from the address: anything else leaves the page as it is.
  const before = await hub(page);
  await page.evaluate(() => { location.hash = '#case=WS-QA-071'; }); await page.waitForTimeout(400);
  check('an address with anything but a code changes nothing', (await hub(page)).id === before.id && (await hub(page)).code === before.code);
  check('no page error', !errors.length, errors);
  await ctx.close();
  // Opened with the link: the case is opened once the page has started.
  const fresh = await open(browser, TRIAL());
  await paste(fresh.page, BUNDLE_A); await waitRecs(fresh.page, 1); await fresh.page.waitForTimeout(900);
  const id = (await hub(fresh.page)).id;
  await fresh.page.evaluate(() => newCase()); await fresh.page.waitForTimeout(300);
  await fresh.page.goto(URL + '#case=' + A); await ready(fresh.page);
  await waitFor(fresh.page, i => currentCaseId === i, id, 4000);
  check('a page opened with #case= opens the saved case of the code', (await hub(fresh.page)).id === id && (await hub(fresh.page)).code === A);
  check('a page opened with #case=: no page error', !fresh.errors.length, fresh.errors);
  await fresh.ctx.close();
}

async function part5(browser) {
  console.log('5. The one-shot copy copies past the leak banner and names it (1.15.27, Naor: the 1.15.26 stop was a regression)');
  const { ctx, page, errors, requests } = await open(browser, TRIAL());
  await ctx.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: new globalThis.URL(URL).origin });
  await page.evaluate(() => navigator.clipboard.writeText('sentinel-before'));
  // A text the banner lists a value for (an address in prose with an unusual shape is left readable and flagged).
  const leaky = await page.evaluate(() => {
    const cands = ['Bundle: cfc-a1b2c3\nHost: WS-QA-071\nPlease ask Ksenia to reset the password.\nThe account was used from the Elmwood office.'];
    for (const t of cands) { mapping = new Map(); counters = {}; const out = sanitize(t); outputArea.value = out; const f = scanOutputLeaks(); if (f && f.length) return t; }
    return null;
  });
  await page.evaluate(() => { resetCase(); });
  if (leaky) {
    await page.evaluate(t => navigator.clipboard.writeText(t), leaky);
    await page.evaluate(() => pasteSanitizeCopy()); await page.waitForTimeout(800);
    const clip = await page.evaluate(() => navigator.clipboard.readText());
    check('the one-shot copy copies even when the banner lists a value (as before 1.15.26)', clip !== leaky && /SANITIZED/.test(clip), clip.slice(0, 200));
    check('…the banner shows, and the toast names the possible leaks', !(await page.$eval('#leakBanner', e => e.hidden)) && /copied back/.test(await page.$eval('#toast', t => t.textContent)) && /leak banner lists \d+ possible leak/.test(await page.$eval('#toast', t => t.textContent)), await page.$eval('#toast', t => t.textContent));
  } else check('a leaky synthetic text for the banner was found', false);
  // A clean paste: one click, copied, filed by its code.
  await page.evaluate(t => navigator.clipboard.writeText(t), BUNDLE_B);
  await page.evaluate(() => pasteSanitizeCopy()); await page.waitForTimeout(800);
  const clip2 = await page.evaluate(() => navigator.clipboard.readText());
  check('a clean one-shot paste is filed by its code and copied', (await hub(page)).code === B && /SANITIZED/.test(clip2) && !clip2.includes('LT-QA-555'), [(await hub(page)).code, clip2.slice(0, 200)]);
  check('no page error', !errors.length, errors);
  check('nothing sent', !requests.length, requests);
  await ctx.close();
  // 1.15.27 (review): on the free plan with today's limit reached, the one-shot copy leaves the clipboard alone (no limit notice copied).
  const day = new Date().toISOString().slice(0, 10);
  const lim = await open(browser, Object.assign(FREE(), { sanitizer_usage_v1: JSON.stringify({ day, inputs: ['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j'] }) }));
  await lim.ctx.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: new globalThis.URL(URL).origin });
  await lim.page.evaluate(t => navigator.clipboard.writeText(t), NOCODE);
  await lim.page.evaluate(() => pasteSanitizeCopy()); await lim.page.waitForTimeout(800);
  const clip3 = await lim.page.evaluate(() => navigator.clipboard.readText());
  check('free limit reached: the one-shot copy copies nothing (the clipboard keeps what it had)', clip3 === NOCODE && /free limit/.test(await lim.page.evaluate(() => outputArea.value)), [clip3.slice(0, 120)]);
  check('free limit reached: no page error', !lim.errors.length, lim.errors);
  await lim.ctx.close();
}


async function part6(browser) {
  console.log('6. The independent review of 1.15.26');
  // r1: a reply with a code never leaves unsaved work without asking (free plan, a case of the code saved earlier).
  const f = await open(browser, FREE());
  await f.page.evaluate(async () => { const now = Date.now(); await histPut({ id: 'case-a-saved', name: '#100101 · cfc-a1b2c3', num: 1, code: 'cfc-a1b2c3', createdAt: now - 9000, updatedAt: now - 9000, stats: { total: 1 }, data: { kind: 'data-sanitizer-case', version: 1, mapping: [{ original_value: 'srv-qa-09', anonymized_token: 'HOST_01', category: 'Hostname' }], config: {} } }); });
  await paste(f.page, NOCODE);
  const before = await hub(f.page);
  await toRestore(f.page);
  await restore(f.page, 'Bundle: ' + A + '\nHOST_01 was isolated.');
  const mid = await hub(f.page);
  check('r1 a reply with a code does not leave unsaved work by itself', mid.tokens.length === before.tokens.length && mid.id === before.id && !(await outVal(f.page)).trim(), [mid, await outVal(f.page)]);
  check('r1 …it says so and offers to open the case', /not saved in Cases/.test(await f.page.$eval('#toast', t => t.textContent)) && /Open its case/.test(await f.page.$eval('#toast', t => t.textContent)), await f.page.$eval('#toast', t => t.textContent));
  await f.page.click('#toast .t-action'); await f.page.waitForTimeout(800);
  check('r1 …one click opens it and restores there', (await hub(f.page)).id === 'case-a-saved' && (await outVal(f.page)).includes('srv-qa-09'), await outVal(f.page));
  // Review round 2: in the AI reply area under the panes, a reply held that way is not restored against the unrelated open case.
  await toSanitize(f.page);
  await f.page.click('#btnNewCase'); await f.page.waitForTimeout(300);
  await paste(f.page, 'Host: LT-QA-555\nUser: CONTOSO\\noa.brook');
  await f.page.evaluate(() => { if (typeof setReplyOpen === 'function') setReplyOpen(true); });
  await f.page.evaluate(t => {
    const i = document.getElementById('replyInput'); i.focus();
    const dt = new DataTransfer(); dt.setData('text/plain', t);
    i.dispatchEvent(new ClipboardEvent('paste', { clipboardData: dt, bubbles: true, cancelable: true }));
    if (!i.value) i.value = t;
  }, 'Bundle: ' + A + '\nHOST_01 was isolated by USER_01.');
  await f.page.waitForTimeout(900);
  const ro = await f.page.$eval('#replyOut', e => e.textContent);
  check('r1b a held reply in the reply area is not restored against the open case', !/LT-QA-555|noa\.brook/.test(ro) && /another case/.test(await f.page.$eval('#replyStatus', e => e.textContent)), [ro, await f.page.$eval('#replyStatus', e => e.textContent)]);
  await f.page.click('#toast .t-action'); await f.page.waitForTimeout(900);
  const ro2 = await f.page.$eval('#replyOut', e => e.textContent);
  check('r1b …"Open its case" restores it in its case', (await hub(f.page)).id === 'case-a-saved' && /srv-qa-09/.test(ro2), ro2);
  check('r1 no page error', !f.errors.length, f.errors);
  await f.ctx.close();
  // r2: a stopped paste leaves the open case's own input, so a later re-run never sanitizes the other case's text into it.
  const { ctx, page, errors } = await open(browser, TRIAL());
  await paste(page, BUNDLE_A);
  const a = await hub(page);
  await page.evaluate(t => { document.getElementById('rawInput').value = t; }, BUNDLE_B + '\n' + BUNDLE_A.replace(RAW, '').replace(A, 'cfc-q1q2q3'));
  await page.click('#btnSanitize'); await page.waitForTimeout(600);
  check('r2 after a stop the input is the case\'s own again', (await page.$eval('#rawInput', e => e.value)) === BUNDLE_A);
  await page.evaluate(() => rerunSanitize()); await page.waitForTimeout(500);
  const a2 = await hub(page);
  check('r2 a later re-run adds no value of the other case', !tokenOf(a2, 'LT-QA-555') && a2.tokens.length === a.tokens.length && a2.lines.length === 1, a2);
  // r5: a console copy's header keeps only known consoles and page words in the timeline.
  await paste(page, RAW + '=== CONSOLE COPY v1 · Okta · Ksenia · Bundle: ' + A + ' ===\nUser: CONTOSO\\dana.quill\n=== END · SOC Console Tools v1.0.0 · 2026-12-02 12:00 ===');
  await paste(page, RAW + '=== CONSOLE COPY v1 · Treyr Console · query results · Bundle: ' + A + ' ===\nHost: WS-QA-071\n=== END · SOC Console Tools v1.0.0 · 2026-12-02 12:01 ===');
  const tl = (await hub(page)).lines.slice(-2);
  check('r5 a page kind that is not made of page words is left out', tl[0].src === 'Okta' && !tl[0].sub, tl[0]);
  check('r5 an unknown console is "another console"', tl[1].src === 'another console' && tl[1].sub === 'query results', tl[1]);
  check('r2/r5 no page error', !errors.length, errors);
  await ctx.close();
  // r8: a user who never uses bundle codes: no strip, and Restore with an unknown token works as before (no other case to pick from).
  const u = await open(browser, TRIAL());
  await paste(u.page, NOCODE);
  check('r8 no strip for a case with no bundle code', await u.page.$eval('#caseStrip', e => e.hidden));
  const tok = tokenOf(await hub(u.page), 'WS-QA-071');
  await toRestore(u.page);
  await restore(u.page, 'Isolate ' + tok + ' and check HOST_09.');
  check('r8 with no other case, Restore restores and names the unknown token, as before', (await outVal(u.page)).includes('WS-QA-071') && /HOST_09/.test(await toastText(u.page)) && (await u.page.$eval('#caseRouteBar', e => e.hidden)), [await outVal(u.page), await toastText(u.page)]);
  check('r8 no page error', !u.errors.length, u.errors);
  await u.ctx.close();
}

(async () => {
  const served = await serveBuild(file);
  URL = served.url;
  const browser = await chromium.launch();
  try {
    for (const fn of [part1, part2, part3, part4, part5, part6]) {
      try { await fn(browser); } catch (e) { fail++; console.log('  FAIL crashed: ' + (e && e.stack || e).toString().split('\n').slice(0, 4).join(' | ')); }
    }
  } finally { await browser.close(); await served.close(); }
  console.log(`TOTAL ${pass}/${pass + fail} passed`);
  process.exit(fail ? 1 : 0);
})();
