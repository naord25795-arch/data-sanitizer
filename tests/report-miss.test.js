#!/usr/bin/env node
'use strict';
// Release R13c, "Report a miss" (docs/ROADMAP.md, items 5 to 11), in a real page:
//   1. the menus: Report a miss in the selection menu and the token menu, the panel, the kinds, Copy, Remove;
//   2. the block: the parts of a "Sanitizer:" block (docs/PROJECT_INSTRUCTIONS.md, "GAPS FROM INVESTIGATIONS");
//   3. the look-alikes keep the class of each value (first names, made-up names, everyday words, Hebrew, hosts, domains, IPs,
//      addresses, MACs, GUIDs, cards, ID numbers) and one real word is one look-alike, so the forms of a person stay linked;
//   4. the look-alikes reproduce the misses: a sample of today's misses (the gaps table's shapes, the benchmark's worst misses)
//      and, in both directions, the tokens and readable words of the benchmark's texts;
//   5. THE GUARD (the release's most important test): no block the page lets you copy holds a real value of the case or a word
//      of one, checked here by a second, stricter checker of this file on hundreds of blocks; a sabotaged look-alike (the real
//      value back) is refused and never reaches the clipboard; disguised values are refused;
//   6. the reports tray: a counter, Copy all, Remove, one tray per case, Clear and its Undo, nothing in storage;
//   7. a report changes nothing in the case: the mapping, the counters and the next run are those of a page with no report;
//   11. R18 item 0b: the detector line names what masks the value when the example runs with no rule of the analyst.
//   12. Independent review of 1.15.7: when a token's example does not reproduce, the verdict, the panel and the tray name why, read on the
//       real lines in the tab's memory: the look-alike, a rule of the analyst (a Watch List term, a host name pattern, a custom pattern),
//       or this case (an earlier paste, a Watch List term that is gone); never a real value in the block.
// Synthetic data only (fictional names, documentation IPs, example domains).
//   node tests/report-miss.test.js [build.html] [--part=N]
const { chromium } = require('playwright');
const { serveBuild } = require('./harness');
const gen = require('./benchmark-gen');

const file = process.argv.slice(2).find(a => !a.startsWith('--')) || 'src/pwa/app/index.html';
let URL = '';
const DAY = 86400000;

let pass = 0, fail = 0;
function check(label, ok, detail) {
  if (ok) { pass++; console.log('  ok   ' + label); }
  else { fail++; console.log('  FAIL ' + label + (detail !== undefined ? '  -> ' + JSON.stringify(detail).slice(0, 600) : '')); }
}
const TRIAL = () => ({ sanitizer_trial_v1: JSON.stringify({ start: Date.now() }) });

async function open(browser, init = {}) {
  const ctx = await browser.newContext({ viewport: { width: 1400, height: 900 }, serviceWorkers: 'block' });
  await ctx.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: URL.replace(/\/app\/.*$/, '') });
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
  page.on('dialog', async d => { page.__dialogs.push(d.message()); try { await d.accept(); } catch (e) {} });
  await page.goto(URL);
  await page.waitForFunction(() => typeof sanitize === 'function');
  await page.evaluate(() => { try { _orgNudgeShown = true; } catch (e) {} });
  return { ctx, page, errors };
}
async function sanitizeText(page, text, fresh) {
  if (fresh) await page.evaluate(() => { mapping = new Map(); counters = {}; ignoreSet = new Set(); shapeOnlyPersons = new Set(); markPrefixesDirty(); });
  await page.evaluate(t => { document.getElementById('rawInput').value = t; }, text);
  await page.click('#btnSanitize');
  await page.waitForFunction(() => document.getElementById('outputArea').value.trim().length > 0);
  return page.$eval('#outputArea', o => o.value);
}
const visible = (page, sel) => page.$eval(sel, e => { const r = e.getBoundingClientRect(); const s = getComputedStyle(e);
  return !e.hidden && r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none'; }).catch(() => false);
const clip = page => page.evaluate(() => navigator.clipboard.readText());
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
// Builds a report in the page without the panel's clicks (the panel's own code path: openReportPanel() and rebuildReport()).
// spec: { leak, expect } for a readable value at its first place in the output, or { key, kind, expect, other } for the token of
// a mapping key. Returns the block, the verdicts, the selected values and the case's real values.
function buildInPage(page, spec, seeds = 1) {
  return page.evaluate(({ spec, seeds }) => {
    const out = outputArea.value;
    let ctx;
    if (spec.leak != null) {
      const m = wholeValueRegex(spec.leak).exec(out);
      if (!m) return { err: 'not readable in the output: ' + spec.leak };
      ctx = { kind: 'leak', value: spec.leak, pos: m.index, expect: spec.expect || reportExpectGuess(spec.leak) };
    } else {
      const info = mapping.get(String(spec.key).toLowerCase());
      if (!info) return { err: 'no token for ' + spec.key };
      const m = wholeValueRegex(info.token).exec(out);
      ctx = { kind: 'fp', token: info.token, pos: m ? m.index : 0 };
    }
    openReportPanel(ctx);
    if (spec.kind && spec.kind !== 'leak' && spec.kind !== 'fp') {
      rpState.kind = spec.kind;
      if (spec.expect) rpState.expect = spec.expect;
      if (spec.other) { const o = mapping.get(String(spec.other).toLowerCase()); rpState.other = o ? o.token : null; }
    }
    const tries = [];
    for (let i = 0; i < seeds; i++) {
      if (i) rpState.seed++;
      rebuildReport();
      const r = rpState.result || {};
      tries.push({ block: $('rpBlock').textContent, status: $('rpStatus').textContent, reproduces: !!r.reproduces, guardOk: !!(r.guard && r.guard.ok), target: r.target, copyEnabled: !$('rpCopy').disabled });
      if (r.reproduces && r.guard && r.guard.ok) break;
    }
    const real = [...reportRealValues()];
    if (spec.leak != null) real.push(spec.leak);
    const res = { tries, last: tries[tries.length - 1], real, entryId: rpState.entryId };
    closeReportPanel();
    return res;
  }, { spec, seeds });
}

// ---- The second checker (this file's own, stricter than the page's guard) ----
// Whole values: letters and digits only, any case; six characters or more anywhere in the block, five or more as whole words, and
// shorter as whole words when they hold letters. Words: a value's runs of letters (split also where letters meet digits) of four
// letters or more, and its runs of five digits or more, anywhere in the lines that come from the case (the example, the value line,
// the location and detector lines, the first line). Words that name no one (endings, legal suffixes) are left out.
const NAMES_NO_ONE = new Set(('example test invalid localhost local corp internal intranet lan home domain onmicrosoft com net org info biz mail inc llc ltd limited corp corporation gmbh holdings group sharepoint windows amazonaws blob core ' +
  'sctask ritm req task chg prb ctask soc sec inv case tkt okta atlassian').split(' '));
const FIXED_LINE = /^(?:App version|Kind|Data type|Engine did|Expected|Settings|Names|Reproduces on [\d.]+|Synthetic example \(.*\)):/;
function strictLeaks(block, values) {
  const norm = s => String(s).normalize('NFKC').toLowerCase().replace(/[^\p{L}\p{N}]/gu, '');
  const lines = block.split('\n'), head = lines.findIndex(l => /^Synthetic example \(/.test(l));
  const caseText = lines.filter((l, i) => !(i <= head && FIXED_LINE.test(l))).join('\n').normalize('NFKC').toLowerCase();
  const allRuns = block.normalize('NFKC').toLowerCase().match(/[\p{L}\p{N}]+/gu) || [], all = allRuns.join(''), allSet = new Set(allRuns);
  const caseFlat = (caseText.match(/[\p{L}\p{N}]+/gu) || []).join('');
  const caseSet = new Set(caseText.match(/\p{L}+|\p{N}+/gu) || []);
  const hits = [];
  for (const v of values) {
    const n = norm(v);
    if (n.length < 2) continue;
    if (n.length >= 6 ? all.includes(n) : (n.length >= 5 ? allSet.has(n) || caseFlat.includes(n) : (/\p{L}/u.test(n) && allSet.has(n)))) { hits.push(v); continue; }
    const words = String(v).normalize('NFKC').toLowerCase().match(/\p{L}+|\p{N}+/gu) || [];
    if (words.length < 2) continue;
    for (const w of words) {
      if (NAMES_NO_ONE.has(w)) continue;
      if (/\p{L}/u.test(w) ? w.length < 4 : w.length < 5) continue;
      if (caseSet.has(w) || (w.length >= 5 && caseFlat.includes(w))) { hits.push(v + ' (word "' + w + '")'); break; }
    }
  }
  return hits;
}

// ---------------------------------------------------------------------------------------------
async function part1(browser) {
  console.log('1. Report a miss from the menus');
  const { ctx, page, errors } = await open(browser, TRIAL());
  await sanitizeText(page, 'Hi team, the Harbor office reported the alert.\nUser: Pending\nHost: SRV-APP-01 from 192.0.2.10');
  await page.waitForTimeout(900);
  check('the selection menu has Report a miss', await page.$('#selPopup #spReport') !== null);
  await selectInOutput(page, 'Harbor');
  check('…shown with the menu', await visible(page, '#spReport'));
  await page.click('#spReport');
  check('Report a miss opens the panel', await visible(page, '#reportPanel'));
  const block = await page.$eval('#rpBlock', e => e.textContent);
  check('the panel shows a ready block', /^Sanitizer: leak/.test(block) && /Reproduces on [\d.]+: yes/.test(block), block);
  check('a readable value is a leak (the other kinds are off)', (await page.inputValue('#rpKind')) === 'leak' && await page.$eval('#rpKind option[value="fp"]', o => o.disabled));
  check('the expected category is guessed and can be changed', (await page.inputValue('#rpExpect')).length > 0 && await visible(page, '#rpExpect'));
  check('the tray counter shows 1', (await page.$eval('#rptCount', e => e.textContent)) === '1' && await visible(page, '#btnReports'));
  await page.evaluate(() => navigator.clipboard.writeText('before'));
  await page.click('#rpCopy');
  await page.waitForTimeout(150);
  check('Copy puts the block on the clipboard', (await clip(page)) === block);
  await page.selectOption('#rpExpect', 'GEO');
  check('changing the expected category rewrites the block', /Expected: a GEO token/.test(await page.$eval('#rpBlock', e => e.textContent)));
  check('…in the same tray entry', (await page.$eval('#rptCount', e => e.textContent)) === '1');
  await page.click('#rpAgain');
  const again = await page.$eval('#rpBlock', e => e.textContent);
  check('Another look-alike: another example, still one entry', again !== block && (await page.$eval('#rptCount', e => e.textContent)) === '1');
  await page.click('#rpDone');
  check('Done closes the panel; the report stays in the tray', !(await visible(page, '#reportPanel')) && (await page.$eval('#rptCount', e => e.textContent)) === '1');

  // The token menu.
  const tok = await page.evaluate(() => mapping.get('pending').token);
  await page.evaluate(() => { if (!diffMode) $('btnHighlight').click(); refreshHighlight(); });
  await page.click(`#outHighlight mark[data-token="${tok}"]`, { button: 'right' });
  await page.click('#tokenMenu [data-act="report"]');
  check('the token menu\'s Report a miss opens the panel for that token', await visible(page, '#reportPanel') && (await page.$eval('#rpTitle', e => e.textContent)).includes(tok));
  check('a token is a false positive by default; leak is off', (await page.inputValue('#rpKind')) === 'fp' && await page.$eval('#rpKind option[value="leak"]', o => o.disabled));
  const fpBlock = await page.$eval('#rpBlock', e => e.textContent);
  check('the false positive block: masked, expected readable, the detector named', /Engine did: masked it as a USER token/.test(fpBlock) && /Expected: it stays readable/.test(fpBlock) && /Detector or field: the token came from "/.test(fpBlock), fpBlock);
  await page.selectOption('#rpKind', 'type');
  check('wrong type: the expected category shows', await visible(page, '#rpExpect') && /Kind: wrong type/.test(await page.$eval('#rpBlock', e => e.textContent)));
  await page.selectOption('#rpKind', 'split');
  check('two tokens: the other token shows, the case\'s tokens', await visible(page, '#rpOtherRow') && (await page.$$eval('#rpOther option', os => os.length)) >= 1 && /Kind: two tokens for one value/.test(await page.$eval('#rpBlock', e => e.textContent)));
  check('two tokens: the other token list leaves out this one', !(await page.$$eval('#rpOther option', os => os.map(o => o.value))).includes(tok));
  await page.click('#rpRemove');
  check('Remove takes the report out of the tray and closes the panel', !(await visible(page, '#reportPanel')) && (await page.$eval('#rptCount', e => e.textContent)) === '1');
  await page.keyboard.press('Escape');

  // A selection that holds a token, a selection in the input, a token selected as text.
  await selectInOutput(page, 'Host: HOST_01');
  await page.click('#spReport');
  check('a selection with a token in it: asked to select the value or click the token, no panel', !(await visible(page, '#reportPanel')) && /Select only the readable value/.test(await page.$eval('#toast', t => t.textContent)));
  await selectInOutput(page, 'HOST_01');
  await page.click('#spReport');
  check('a token selected as text: its token report', await visible(page, '#reportPanel') && (await page.inputValue('#rpKind')) === 'fp');
  await page.keyboard.press('Escape');
  await page.evaluate(() => { const r = rawInput; r.hidden = false; const i = r.value.indexOf('Harbor'); r.focus(); r.setSelectionRange(i, i + 6); });
  await page.waitForTimeout(100);
  await page.dispatchEvent('#rawInput', 'mouseup', { clientX: 300, clientY: 200 });
  await page.waitForTimeout(80);
  await page.click('#spReport');
  check('selected in the input: the same value, readable in the output\'s line, is the leak reported', await visible(page, '#rpBlock') && /^Sanitizer: leak/.test(await page.$eval('#rpBlock', e => e.textContent)));
  await page.keyboard.press('Escape');
  check('Esc closed the panel', !(await visible(page, '#reportPanel')));
  check('menus: no page errors', errors.length === 0, errors);
  await ctx.close();
}

async function part2(browser) {
  console.log('2. The block');
  const { ctx, page, errors } = await open(browser, TRIAL());
  const v = await page.evaluate(() => APP_VERSION);
  await sanitizeText(page, 'Please ask Ksenia to reset the password for kseniag@treyresearch.example.\nDevice Name: Quarantined');
  const r = await buildInPage(page, { leak: 'Ksenia', expect: 'NAME' });
  const lines = r.last.block.split('\n');
  const want = ['Sanitizer: leak, ', 'App version: ' + v, 'Kind: leak', 'Data type: ', 'Location: ', 'Engine did: left it readable', 'Expected: a NAME token', 'Detector or field: ', 'Settings: ', 'Names: every domain is a reserved name', 'Reproduces on ' + v + ': yes', 'Synthetic example (', '', 'Value in the example: '];
  check('the parts in order: Sanitizer, version, kind, data type, location, what the engine did and what was expected, detector, settings, names, reproduces, the example, the value', want.every((w, i) => i === 12 || lines[i].startsWith(w)) && lines.length === 14, lines);
  check('the data type names the class, never the value', /first name from the engine’s/.test(lines[3]) && !/ksenia/i.test(lines[3]));
  check('the location is read from the example', /in a sentence|inside a line/.test(lines[4]));
  check('the example is the value\'s line with look-alikes; the address too, under a reserved name', /^Please ask \S+ to reset the password for \S+@\S+\.(?:example|test|invalid)\.$/.test(lines[12]) && !/ksenia|treyresearch/i.test(lines[12]), lines[12]);
  check('the value line names the look-alike, which is in the example', lines[13] === 'Value in the example: ' + r.last.target && lines[12].includes(r.last.target));
  check('settings: the default detectors, no rule of the analyst', /the default detectors; the example runs with no Watch List/.test(lines[8]));
  await page.evaluate(() => { $('optIpExt').checked = true; });
  const r2 = await buildInPage(page, { key: 'quarantined', kind: 'fp' });
  check('settings: a detector not as by default is named', /External IPs on/.test(r2.last.block), r2.last.block.split('\n')[8]);
  check('false positive: the label the value sat after', /Location: after the label "Device Name"/.test(r2.last.block));
  // A Watch List line can name its own prefix after a customer (Kestrelia = KESTRELIA): the block never names that prefix or its
  // category, and the analyst's own lists (Watch List terms, the allowlist, what the case keeps readable) are real values too.
  await page.evaluate(() => { $('optIpExt').checked = false; $('customTerms').value = 'Vossberg Freight = VOSSBERGCO'; $('allowList').value = 'Quillmore'; renderWatch(); });
  await sanitizeText(page, 'Shipment note: Vossberg Freight asked Quillmore about the Harbor office.', true);
  const tokC = await page.evaluate(() => { const i = mapping.get('vossberg freight'); return i ? i.token : null; });
  check('a custom prefix makes its own token (set-up)', /^VOSSBERGCO_\d\d$/.test(tokC || ''), tokC);
  const r3 = await buildInPage(page, { key: 'vossberg freight', kind: 'fp' });
  check('a token of a custom prefix: the block never names the prefix or the category it carries', !/vossberg/i.test(r3.last.block) && /custom Watch List|Watch List term with a custom prefix/.test(r3.last.block), r3.last.block);
  const r4 = await buildInPage(page, { leak: 'Harbor', expect: 'GEO' });
  check('an allowlisted word in the example becomes a look-alike, and the guard knows it', r4.last.guardOk && !/Quillmore|Vossberg/i.test(r4.last.block) && r4.real.includes('Quillmore') && r4.real.includes('VOSSBERGCO'), r4.last.block);
  check('block: no page errors', errors.length === 0, errors);
  await ctx.close();
}

async function part3(browser) {
  console.log('3. Look-alikes of the same class');
  const { ctx, page, errors } = await open(browser, TRIAL());
  const r = await page.evaluate(() => {
    const real = ['Jane Roe', 'jane.roe@contoso.example', 'jroe', 'CONTOSO\\jroe', 'contoso.example', 'Contoso Ltd'];
    const L = makeLookalikes(3, new Set(real));
    const name = L.value('Jane Roe', 'NAME'), mail = L.value('jane.roe@contoso.example', 'USER'), handle = L.value('jroe', 'USER'), du = L.value('CONTOSO\\jroe', 'USER'), dom = L.value('contoso.example', 'DOMAIN'), org = L.value('Contoso Ltd', 'ORG');
    const [f, s] = name.split(' ');
    const fl = f.toLowerCase(), sl = s.toLowerCase();
    const lab = dom.split('.')[0];
    const out = { linked: mail.startsWith(fl + '.' + sl + '@' + lab + '.') && handle === fl[0] + sl && du === lab.toUpperCase() + '\\' + handle && org === lab[0].toUpperCase() + lab.slice(1) + ' Ltd', name, mail, handle, du, dom, org };
    const k = (v, p) => makeLookalikes(5, new Set([v])).value(v, p);
    const fold = w => foldName(w);
    out.coreFirst = ['Dana', 'Yuval', 'Michal'].every(w => { const x = fold(k(w, 'NAME')); return CORE_FIRST_NAMES.has(x) && x !== fold(w) && !COMMON_WORD_NAMES.has(x); });
    const larger = [...FIRST_NAMES].find(n => !CORE_FIRST_NAMES.has(n) && !COMMON_WORD_NAMES.has(n) && !EVERYDAY_WORDS.has(n) && /^[a-z]{5,7}$/.test(n));
    const lx = fold(k(larger[0].toUpperCase() + larger.slice(1), 'NAME'));
    out.largerFirst = FIRST_NAMES.has(lx) && !CORE_FIRST_NAMES.has(lx) && lx !== larger;
    out.wordName = ['Will', 'May', 'Joy'].every(w => { const x = fold(k(w, 'NAME')); return COMMON_WORD_NAMES.has(x) && x !== fold(w); });
    out.madeUp = ['Kvorlund', 'Zebrowitz', 'Quillfeather'].every(w => { const x = k(w, 'NAME'); const f2 = fold(x); return !FIRST_NAMES.has(f2) && !isEverydayForm(f2) && !SURNAME_SHAPES.has(f2) && x.length === w.length && /^[A-Z][a-z]+$/.test(x); });
    out.everyday = ['Harbor', 'Pending', 'Quarantined'].every(w => { const x = k(w); return isEverydayForm(fold(x)) && fold(x) !== fold(w) && /^[A-Z][a-z]+$/.test(x); });
    out.hebrew = (() => { const first = [...HEBREW_FIRST_NAMES].find(n => /^[א-ת]{3,5}$/.test(n)); const x = k(first, 'NAME'); const y = k('קסדפגר', 'NAME');
      return HEBREW_FIRST_NAMES.has(x) && x !== first && /^[֐-׿]+$/.test(y) && !HEBREW_FIRST_NAMES.has(y) && y !== 'קסדפגר'; })();
    const mask = v => v.replace(/[A-Z]/g, 'A').replace(/[a-z]/g, 'a').replace(/[0-9]/g, '9');
    out.host = ['FIN-SRV-02', 'ws-fin-07', 'treyr1srv021', 'PC07ABCD'].map(h => [h, k(h, 'HOST')]).filter(([h, x]) => mask(h) !== mask(x) || h === x);
    out.accent = (() => { const x = k('Solène', 'NAME'); return /[^\x00-\x7F]/.test(x) && x.length === 6; })();
    const dl = makeLookalikes(7, new Set(['contoso.com', 'contoso.co', 'mail.fabrikam.co.il', 'corp.contoso.local', 'contoso.onmicrosoft.com', 'contoso.sharepoint.com']));
    out.domains = ['contoso.com', 'contoso.co', 'mail.fabrikam.co.il', 'corp.contoso.local', 'contoso.onmicrosoft.com', 'contoso.sharepoint.com'].map(d => dl.value(d, 'DOMAIN'));
    const addr = 'jroe' + '@' + 'contoso.com';   // built here: the real-data guard reads an address literal
    { const tl = makeLookalikes(7, new Set(['contoso.com', 'mail.fabrikam.co.il', addr]), { reserved: 'tld' }); out.tldDomains = ['contoso.com', 'mail.fabrikam.co.il', addr].map(d => tl.value(d, 'DOMAIN')); }
    { const ml = makeLookalikes(7, new Set(['contoso.com', addr])); out.mailDomains = [ml.value('contoso.com', 'DOMAIN'), ml.value(addr, 'USER')]; }
    // Internal addresses are made here from their numbers, so no internal-IP literal sits in this file (the real-data guard's rule).
    const ipList = [[10, 20, 30, 40], [10, 20, 30, 41], [172, 20, 1, 5], [192, 168, 7, 9], [203, 0, 113, 45], [198, 51, 100, 23]].map(o => o.join('.'));
    const il = makeLookalikes(9, new Set(ipList));
    out.ips = ipList.map(x => il.value(x));
    { const ml = makeLookalikes(2, new Set(['00:1A:2B:3C:4D:5E', '00-1a-2b-3c-4d-5e'])); out.mac = ['00:1A:2B:3C:4D:5E', '00-1a-2b-3c-4d-5e'].map(x => ml.value(x, 'MAC')); }
    const g = makeLookalikes(2, new Set()).value('3f2a9c1e-5b7d-4e8a-9c21-7d4e5f6a8b90'); // allow-real-looking
    out.guid = { g, distinct: new Set(g.replace(/-/g, '')).size };
    out.card = (() => { const x = k('4111 1111 1111 1111', 'CARD'); return { x, luhn: luhnValid(x), same: x.replace(/\d/g, '9') === '9999 9999 9999 9999' }; })();
    const ids = ['123456782', '123456789'];
    out.ids = ids.map(x => [isValidIsraeliID(x), isValidIsraeliID(k(x))]);
    const ticketShaped = String(5 * 100000 + 83012);   // a six-digit number starting with 5, made here (the real-data guard's rule)
    out.ticket = [...Array(20)].map((_, i) => makeLookalikes(i, new Set()).value(ticketShaped)).every(x => /^[1-4]\d{5}$/.test(x));
    out.notOriginal = ['Jane Roe', 'FIN-SRV-02', 'contoso.com', '203.0.113.45', 'Harbor', 'דנה'].every(x => k(x) !== x);
    return out;
  });
  check('one real word, one look-alike: Jane Roe, jane.roe@, jroe, CONTOSO\\jroe and Contoso Ltd stay one family', r.linked, r);
  check('a first name of the engine\'s own list becomes another of that list', r.coreFirst);
  check('a first name of the larger lists becomes another of those', r.largerFirst);
  check('a first name that is an everyday word becomes another such name', r.wordName);
  check('a name not in the lists becomes a made-up name not in them, same length and letter case', r.madeUp);
  check('an everyday word becomes another everyday word', r.everyday);
  check('Hebrew letters stay Hebrew letters (a listed first name another listed one)', r.hebrew);
  check('a host keeps its pattern: letters, digits, hyphens, length, letter case', r.host.length === 0, r.host);
  check('accented letters stay accented', r.accent);
  const [com, co, il, local, tenant, sp] = r.domains;
  check('a bare domain becomes a reserved name of the same first label, one reserved ending per real ending (example.com, example.net, example.org)', /^[a-z]+\.example\.com$/.test(com) && /^[a-z]+\.example\.net$/.test(co) && com.split('.')[0] === co.split('.')[0] && /^mail\.[a-z]+\.example\.org$/.test(il), r.domains);
  check('an internal ending stays; a tenant or cloud host gets a reserved name too (no made-up name under a registrable ending)', /^[a-z]+\.[a-z]+\.local$/.test(local) && /^[a-z]+\.example\.(?:com|net|org)$/.test(tenant) && /^[a-z]+\.example\.(?:com|net|org)$/.test(sp), r.domains);
  check('an address gets .example, .test or .invalid, its first label the bare domain\'s', /\.example\.com$/.test(r.mailDomains[0]) && /@[a-z]+\.example$/.test(r.mailDomains[1]) && r.mailDomains[1].split('@')[1].split('.')[0] === r.mailDomains[0].split('.')[0], r.mailDomains);
  check('the second way: bare domains under .example, .test or .invalid too', /^[a-z]+\.example$/.test(r.tldDomains[0]) && /^mail\.[a-z]+\.(?:test|invalid)$/.test(r.tldDomains[1]) && /@[a-z]+\.example$/.test(r.tldDomains[2]), r.tldDomains);
  const [a, b, c, d, e, f] = r.ips;
  check('an internal IP stays internal, in its range; one /24 stays one /24', /^10\./.test(a) && a.split('.').slice(0, 3).join() === b.split('.').slice(0, 3).join() && a !== b && /^172\.(?:1[6-9]|2\d|3[01])\./.test(c) && /^192\.168\./.test(d), r.ips);
  check('a public IP becomes a documentation-range IP', [e, f].every(x => /^(?:192\.0\.2|198\.51\.100|203\.0\.113)\./.test(x)) && e !== '203.0.113.45' && f !== '198.51.100.23', r.ips); // allow-real-looking
  check('a MAC keeps its separators and letter case, and the two spellings stay one MAC', /^(?:[0-9A-F]{2}:){5}[0-9A-F]{2}$/.test(r.mac[0]) && /^(?:[0-9a-f]{2}-){5}[0-9a-f]{2}$/.test(r.mac[1]) && r.mac[0].toLowerCase().replace(/:/g, '') === r.mac[1].replace(/-/g, ''), r.mac);
  check('a GUID stays a GUID, with fewer than ten distinct hex digits (the real-data guard\'s rule)', /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(r.guid.g) && r.guid.distinct < 10, r.guid);
  check('a card number keeps its grouping and passes Luhn', r.card.luhn && r.card.same, r.card);
  check('an ID number keeps its checksum class (valid stays valid, invalid stays invalid)', r.ids.every(([o, x]) => o === x), r.ids);
  check('a six-digit number starts 1 to 4 (never shaped like a real ticket number)', r.ticket);
  check('a look-alike is never the original', r.notOriginal);
  check('look-alikes: no page errors', errors.length === 0, errors);
  await ctx.close();
}

// Today's misses, from the gaps table's shapes and the benchmark's worst misses (docs/STATUS.md, `node tests/benchmark.js --misses`).
const SAMPLE = [
  // Since 1.15.9 the first name after a Hebrew greeting is masked (gaps of 9 to 23 Nov 2026); a Hebrew first name alone in prose still is not.
  { name: 'a first name in Hebrew letters alone in prose (R13 not done)', text: 'דיברנו עם דנה על האירוע והמשתמש נחסם.', leak: 'דנה', expect: 'NAME' },
  { name: 'a site that is an everyday word (R11c not done: Harbor)', text: 'Hi team, the Harbor office reported the alert.', leak: 'Harbor', expect: 'GEO' },
  { name: 'a place before "office" in a message body (benchmark miss 8)', text: 'the sign-in was me, from the Northgate office.', leak: 'Northgate', expect: 'GEO' },
  { name: 'a first name after "ask" (benchmark miss 6)', text: 'Please ask Ksenia to reset the password for kseniag@treyresearch.example.', leak: 'Ksenia', expect: 'NAME' },
  { name: 'a host named like a server in a message (benchmark miss 11)', text: 'we checked treyr1srv021 and Solène Brenner confirms the activity was a follow-up of a planned change.', leak: 'treyr1srv021', expect: 'HOST' },
  { name: 'an accented name before a reporting verb (benchmark miss 15)', text: 'we checked treyr1srv021 and Solène Brenner confirms the activity was a follow-up of a planned change.', leak: 'Solène Brenner', expect: 'NAME' },
  { name: 'a host in a KQL comparison (benchmark miss 19)', text: '| where DeviceDetail.displayName == "south4srv048"', leak: 'south4srv048', expect: 'HOST' },
  { name: 'an account in a Subject line (benchmark miss 2)', text: 'Subject: RE: [Bluefin MDR] Incident #152485 - Suspicious sign-in for s.shani', leak: 's.shani', expect: 'USER' },
  { name: 'an <org>_integration tag (benchmark miss 4)', text: 'Tags: pm_olga_chen soc_t1 lucernepublishing_integration', leak: 'lucernepublishing_integration', expect: 'ORG' },
  { name: 'a company in a signature (benchmark miss 9)', text: 'Thanks,\nOlga Chen\nAccountant | Datum Pharma', leak: 'Datum Pharma', expect: 'ORG' },
  { name: 'a first name that is an everyday word, in a greeting (benchmark miss 26)', text: 'De : Dmitri Volkov <dmitri.volkov@fabrikam.example>\nÀ : Joy Chen <joy@fabrikam.example>\nBonjour Joy,\nmerci', leak: 'Joy', expect: 'NAME' },
  { name: 'false positive: a status word after a User label', text: 'User: Pending\nHost: SRV-APP-01', key: 'pending', kind: 'fp' },
  { name: 'false positive: a state after a Device Name label', text: 'Device Name: Quarantined\nUser: jroe', key: 'quarantined', kind: 'fp' },
  { name: 'wrong type: an IBAN masked as a card (benchmark miss 60)', text: 'IBAN DE74 3068 2398 3239 2625 15', key: '306823983239262515', kind: 'type', expect: 'IBAN' },
];
// A miss that no reserved name keeps (review round 1): the NetBIOS name and the customer's public domain as two DOMAIN tokens. Under a
// reserved name the engine folds or skips the domain, so the block says "no", names the reason, and is still copyable.
const NO_RESERVED = { name: 'two tokens for one value: NTDomain and UPNSuffix (R13b not done)', text: '{"NTDomain":"CONTOSO","UPNSuffix":"contoso.com","Name":"jroe"}', key: 'contoso', kind: 'split', other: 'contoso.com' };
async function part4(browser) {
  console.log('4. The look-alikes reproduce the misses');
  const { ctx, page, errors } = await open(browser, TRIAL());
  for (const c of SAMPLE) {
    await sanitizeText(page, c.text, true);
    const r = await buildInPage(page, c, 3);
    if (r.err) { check(c.name + ': set up', false, r.err); continue; }
    check(c.name + ': reproduces (within three look-alikes), ready, copyable', r.last.reproduces && r.last.guardOk && r.last.copyEnabled && /: yes$/m.test(r.last.block), r.last.block);
  }
  { await sanitizeText(page, NO_RESERVED.text, true);
    const r = await buildInPage(page, NO_RESERVED, 3);
    check(NO_RESERVED.name + ': says "no" and why (a reserved name), copyable, never a registrable made-up name', !r.last.reproduces && r.last.guardOk && /no: the look-alike changed the outcome \(under a reserved name the engine reads this domain differently\)/.test(r.last.block) && !/[a-z]\.(?:com|net|org)\b/.test(r.last.block.split('\n').slice(12).join('\n').replace(/example\.(?:com|net|org)/g, '')), r.last.block); }
  // A look-alike that changes the outcome says so, is not ready, and offers another one; never the real value.
  await sanitizeText(page, 'Hi team, the Harbor office reported the alert.', true);
  const nr = await page.evaluate(() => {
    const out = outputArea.value, pos = out.indexOf('Harbor');
    openReportPanel({ kind: 'leak', value: 'Harbor', pos, expect: 'GEO' });
    // Sabotage the reproduction only: every run of the example now masks everything.
    const orig = reproduceMiss; window.reproduceMiss = () => ({ yes: false });
    rebuildReport();
    const res = { block: $('rpBlock').textContent, status: $('rpStatus').textContent, again: !$('rpAgain').disabled, copy: !$('rpCopy').disabled };
    window.reproduceMiss = orig; closeReportPanel();
    return res;
  });
  check('no reproduction: "no: the look-alike changed the outcome", not ready, Another look-alike offered', /Reproduces on [\d.]+: no: the look-alike changed the outcome/.test(nr.block) && /Not ready/.test(nr.status) && nr.again, nr);
  check('…and still holds no real value', strictLeaks(nr.block, ['Harbor']).length === 0);

  // Both directions on the benchmark's texts: a token's look-alike is masked again (as a false positive report checks) and a
  // readable value the engine missed stays readable (as a leak report checks). Measured, gated at 90%.
  const cs = gen.cases(13, 12);
  let tok = 0, tokYes = 0, miss = 0, missYes = 0;
  for (const c of cs) {
    await page.evaluate(() => { mapping = new Map(); counters = {}; ignoreSet = new Set(); shapeOnlyPersons = new Set(); markPrefixesDirty(); });
    for (const p of c.pastes) {
      await sanitizeText(page, p.text);
      const res = await page.evaluate(spans => {
        const out = outputArea.value, toks = [...new Set((out.match(tokenShieldRegex()) || []))].slice(0, 6), r = { tok: 0, tokYes: 0, miss: 0, missYes: 0 };
        for (const t of toks) {
          if (!keysForToken(t).length || isOneWayCategory(mapping.get(keysForToken(t)[0]))) continue;
          openReportPanel({ kind: 'fp', token: t, pos: out.search(wholeValueRegex(t)) }); r.tok++; if (rpState.result && rpState.result.reproduces) r.tokYes++; closeReportPanel();
        }
        const missed = [...new Set(spans.filter(s => s.k === 'v' && wholeValueRegex(s.text).test(out)).map(s => s.text))].slice(0, 4);
        for (const v of missed) {
          openReportPanel({ kind: 'leak', value: v, pos: wholeValueRegex(v).exec(out).index, expect: reportExpectGuess(v) }); r.miss++; if (rpState.result && rpState.result.reproduces) r.missYes++; closeReportPanel();
        }
        reportsTray = []; renderReportsTray();
        return r;
      }, p.spans.map(s => ({ k: s.k, text: s.text })));
      tok += res.tok; tokYes += res.tokYes; miss += res.miss; missYes += res.missYes;
    }
  }
  console.log(`      tokens masked again: ${tokYes}/${tok}; misses still readable: ${missYes}/${miss}`);
  // Gated at 80% since review round 1: every word outside the safe vocabulary is a look-alike now, which costs some reproduction
  // (94.6% before); a block that holds no real value outranks one that reproduces.
  check(`the benchmark's tokens: the look-alike is masked again in ${tok ? (100 * tokYes / tok).toFixed(1) : 0}% (gate 80%)`, tok > 30 && tokYes / tok >= 0.8, { tok, tokYes });
  check(`the benchmark's misses: the look-alike stays readable in ${miss ? (100 * missYes / miss).toFixed(1) : 0}% (gate 80%)`, miss === 0 || missYes / miss >= 0.8, { miss, missYes });
  check('reproduce: no page errors', errors.length === 0, errors);
  await ctx.close();
}

async function part5(browser) {
  console.log('5. The guard: no block holds a real value or a word of one');
  const { ctx, page, errors } = await open(browser, TRIAL());
  // a. Every block of the benchmark's texts, checked by this file's own stricter checker against the case's real values (the
  //    mapping, the selected values). And, measured only, against the ground truth: values the engine and the leak scan did not
  //    find, which no guard can know.
  const cs = gen.cases(21, 30);
  let blocks = 0, copyable = 0, bad = [], residual = 0, refused = 0;
  const whys = {};
  for (const c of cs) {
    await page.evaluate(() => { mapping = new Map(); counters = {}; ignoreSet = new Set(); shapeOnlyPersons = new Set(); markPrefixesDirty(); });
    const truth = new Set();
    for (const p of c.pastes) {
      for (const s of p.spans) if (s.k === 'v') truth.add(s.text);
      await sanitizeText(page, p.text);
      const res = await page.evaluate(spans => {
        const out = outputArea.value, list = [];
        const toks = [...new Set((out.match(tokenShieldRegex()) || []))].filter(t => keysForToken(t).length).slice(0, 8);
        const add = (ctx, sel) => {
          openReportPanel(ctx);
          for (const kind of ctx.token ? ['fp', 'type', 'split'] : ['leak']) {
            if (kind !== rpState.kind){ rpState.kind = kind; rebuildReport(); }
            const r = rpState.result || {};
            list.push({ block: $('rpBlock').textContent, ok: !!(r.guard && r.guard.ok), why: r.guard && r.guard.why, real: [...reportRealValues()].concat(sel ? [sel] : []) });
          }
          closeReportPanel();
        };
        for (const t of toks) add({ kind: 'fp', token: t, pos: out.search(wholeValueRegex(t)) });
        const missed = [...new Set(spans.filter(s => s.k === 'v' && wholeValueRegex(s.text).test(out)).map(s => s.text))].slice(0, 6);
        for (const v of missed) add({ kind: 'leak', value: v, pos: wholeValueRegex(v).exec(out).index, expect: reportExpectGuess(v) }, v);
        reportsTray = []; renderReportsTray();
        return list;
      }, p.spans.map(s => ({ k: s.k, text: s.text })));
      for (const b of res) {
        if (!b.block) continue;
        blocks++;
        if (!b.ok) { refused++; whys[b.why] = (whys[b.why] || 0) + 1; continue; }
        copyable++;
        const hits = strictLeaks(b.block, b.real);
        if (hits.length) bad.push({ hits, block: b.block });
        if (strictLeaks(b.block, [...truth]).length) residual++;
      }
    }
  }
  console.log(`      ${blocks} blocks, ${copyable} copyable, ${refused} refused by the guard; ground-truth values left in copyable blocks: ${residual}`);
  if (refused) console.log('      refused because the block ' + Object.entries(whys).map(([w, n]) => `${w} (${n})`).join('; '));
  check(`no copyable block holds a value of the case or a word of one (${copyable} blocks, the second checker)`, bad.length === 0 && copyable > 200, bad.slice(0, 3));
  check(`the guard refuses few blocks (${(100 * refused / blocks).toFixed(1)}%, under 1% since review round 1): the look-alikes do their job first`, blocks > 0 && refused / blocks < 0.01, { refused, blocks, whys });
  check(`ground truth (measured): values no guard knows, left in ${copyable ? (100 * residual / copyable).toFixed(1) : 0}% of copyable blocks (under 5%)`, copyable > 0 && residual / copyable < 0.05, { residual, copyable });

  // b. A sabotaged look-alike that gives back the real value: every block refused, Copy disabled, nothing reaches the clipboard,
  //    nothing joins the tray.
  await sanitizeText(page, 'From: Mira Tal <mira.tal@contoso.example>\nHi team, the Harbor office reported the alert.\nUser: Pending on SRV-APP-01', true);
  await page.evaluate(() => navigator.clipboard.writeText('clipboard before'));
  const sab = await page.evaluate(() => {
    const orig = makeLookalikes;
    window.makeLookalikes = (seed, real, opts) => { const L = orig(seed, real, opts); return Object.assign({}, L, { value: v => String(v) }); };
    const out = outputArea.value, res = [];
    const before = reportsTray.length;
    for (const ctx of [{ kind: 'leak', value: 'Harbor', pos: out.indexOf('Harbor'), expect: 'GEO' }, { kind: 'fp', token: mapping.get('pending').token, pos: out.indexOf(mapping.get('pending').token) }, { kind: 'fp', token: mapping.get('mira tal').token, pos: out.indexOf(mapping.get('mira tal').token) }]) {
      openReportPanel(ctx);
      res.push({ status: $('rpStatus').textContent, copy: !$('rpCopy').disabled, block: $('rpBlock').textContent });
      $('rpCopy').click();
      closeReportPanel();
    }
    window.makeLookalikes = orig;
    return { res, grew: reportsTray.length - before };
  });
  await page.waitForTimeout(200);
  check('sabotaged look-alike (the real value back): every block refused, Copy off', sab.res.every(x => /^Refused/.test(x.status) && !x.copy), sab.res.map(x => x.status));
  check('…nothing joins the tray', sab.grew === 0);
  check('…the clipboard is left as it was', (await clip(page)) === 'clipboard before');

  // c. Disguises: letter case, separators, a single word of a value, a long number of a phone, a local part, Hebrew.
  const dis = await page.evaluate(() => {
    const vals = ['Jane Roe', 'jane.roe@contoso.example', '+972-54-555-0134', 'דנה כהן', 'FIN-SRV-02', 'Kestrel Logistics Ltd'];
    const tryB = t => guardReportBlock('Sanitizer: leak, Name (NAME) left readable, in a sentence\nSynthetic example (every value of the case is a look-alike of the same class; labels, field names and structure as written):\n' + t + '\nValue in the example: Zz', vals).ok;
    return {
      upper: tryB('Hello JANE ROE.'), spaced: tryB('J a n e - R o e was here'), word: tryB('ask Roe about it'), local: tryB('the account jane.roe signed in'),
      phone: tryB('call 5550134 now'), hebrew: tryB('שלום כהן'), host: tryB('the SRV box'), host2: tryB('server finsrv02 rebooted'), orgWord: tryB('Kestrel team'),
      fixedWord: tryB('the Logistics desk'), clean: tryB('Hello Mira Tal, the Famous office called.'),
    };
  });
  check('a value in capitals is refused', !dis.upper);
  check('a value with separators inside is refused', !dis.spaced);
  check('one word of a two-word name is refused', !dis.word);
  check('the local part of a real address is refused', !dis.local);
  check('five digits or more of a phone number are refused', !dis.phone);
  check('a word of a Hebrew name is refused', !dis.hebrew);
  check('a host written without its hyphens is refused', !dis.host2);
  check('a word of a company name is refused', !dis.orgWord && !dis.fixedWord);
  check('a block with no real value passes', dis.clean);
  check('a three-letter piece of a host (srv) alone: refused as a word of the value', !dis.host);
  check('guard: no page errors', errors.length === 0, errors);
  await ctx.close();
}

async function part6(browser) {
  console.log('6. The reports tray');
  const { ctx, page, errors } = await open(browser, TRIAL());
  await sanitizeText(page, 'Hi team, the Harbor office reported the alert.\nUser: Pending\nPlease ask Ksenia to reset the password for kseniag@treyresearch.example.');
  await page.waitForTimeout(900);
  const a = await buildInPage(page, { leak: 'Harbor', expect: 'GEO' });
  const b = await buildInPage(page, { key: 'pending', kind: 'fp' });
  const c = await buildInPage(page, { leak: 'Ksenia', expect: 'NAME' });
  check('each report joins the tray; the counter shows 3', (await page.$eval('#rptCount', e => e.textContent)) === '3');
  await page.click('#btnReports');
  check('the tray opens with its three reports', await visible(page, '#rptTray') && (await page.$$('#rptTray .rpt-item')).length === 3);
  await page.evaluate(() => navigator.clipboard.writeText('x'));
  await page.click('#btnRptCopyAll');
  await page.waitForTimeout(150);
  const all = await clip(page);
  check('Copy all: every block in one paste, a blank line between', all === [a.last.block, b.last.block, c.last.block].join('\n\n'), all.slice(0, 200));
  check('…each block still clean by the second checker', strictLeaks(all, a.real.concat(['Harbor', 'Ksenia'])).length === 0);
  await page.click('#rptTray [data-rpt-copy]');
  await page.waitForTimeout(100);
  check('a single block can be copied from the tray', (await clip(page)) === a.last.block);
  await page.click('#rptTray [data-rpt-remove]');
  check('Remove takes one out', (await page.$eval('#rptCount', e => e.textContent)) === '2' && (await page.$$('#rptTray .rpt-item')).length === 2);
  // A block that the guard refuses at copy time is left out of Copy all; when all are refused, the clipboard is left alone.
  await page.evaluate(() => { reportsTray.push({ id: 'report-x', block: 'Sanitizer: leak\nSynthetic example (every value of the case is a look-alike of the same class; labels, field names and structure as written):\nask Ksenia now\nValue in the example: Ksenia', summary: 'injected', reproduces: true, guardValues: ['Ksenia'] }); renderReportsTray(); });
  await page.evaluate(() => navigator.clipboard.writeText('y'));
  await page.click('#btnRptCopyAll');
  await page.waitForTimeout(150);
  const two = await clip(page);
  check('Copy all leaves out a block that holds a real value, and says so', !/ask Ksenia now/.test(two) && two.includes(b.last.block) && /left out/.test(await page.$eval('#toast', t => t.textContent)));
  await page.evaluate(() => { reportsTray = reportsTray.filter(e => e.id === 'report-x'); renderReportsTray(); navigator.clipboard.writeText('z'); });
  await page.evaluate(() => copyReports(reportsTray.slice()));
  await page.waitForTimeout(150);
  check('…and with only refused blocks the clipboard is left as it was', (await clip(page)) === 'z');
  await page.evaluate(() => { reportsTray = []; renderReportsTray(); });
  check('an empty tray hides its button', !(await visible(page, '#btnReports')));

  // One tray per case; Clear empties it and its Undo brings it back; never in storage; gone after a reload.
  await buildInPage(page, { leak: 'Harbor', expect: 'GEO' });
  await page.waitForFunction(() => !!currentCaseId, null, { timeout: 5000 }).catch(() => {});
  const firstId = await page.evaluate(() => currentCaseId);
  await page.click('#btnNewCase');
  await page.waitForTimeout(200);
  check('a new case starts with an empty tray', (await page.evaluate(() => reportsTray.length)) === 0 && !(await visible(page, '#btnReports')));
  await sanitizeText(page, 'User: Pending');
  await buildInPage(page, { key: 'pending', kind: 'fp' });
  check('…its own report', (await page.evaluate(() => reportsTray.length)) === 1);
  await page.waitForFunction(id => document.querySelector(`#histList .hist-item[data-id="${id}"]`), firstId, { timeout: 5000 }).catch(() => {});
  await page.click(`#histList .hist-item[data-id="${firstId}"] .hi-meta`);
  await page.waitForFunction(id => currentCaseId === id, firstId, { timeout: 4000 }).catch(() => {});
  check('switching back: the first case\'s tray', (await page.evaluate(() => reportsTray.map(e => e.summary).join())) .includes('Leak'));
  await page.evaluate(() => { $('btnClear').click(); });
  await page.waitForTimeout(150);
  check('Clear empties the tray', (await page.evaluate(() => reportsTray.length)) === 0);
  await page.click('#toast .t-action');
  await page.waitForTimeout(200);
  check('…and its Undo brings it back', (await page.evaluate(() => reportsTray.length)) >= 1);
  const dump = await page.evaluate(async () => {
    const parts = [];
    // Since 1.15.30 the Mistakes list keeps the blocks, and only them, under "Remember on this browser" (tests/mistakes.test.js): the
    // tray itself writes nothing.
    for (let i = 0; i < localStorage.length; i++) if (localStorage.key(i) !== 'sanitizer_mistakes_v1') parts.push(localStorage.getItem(localStorage.key(i)));
    for (let i = 0; i < sessionStorage.length; i++) parts.push(sessionStorage.getItem(sessionStorage.key(i)));
    parts.push(JSON.stringify(await histGetAll() || []));
    return parts.join('\n');
  });
  check('no report is written to storage (localStorage, sessionStorage, History)', !/Sanitizer:|Synthetic example/.test(dump));
  await page.reload();
  await page.waitForFunction(() => typeof sanitize === 'function');
  check('after a reload the tray is gone', (await page.evaluate(() => reportsTray.length)) === 0 && !(await visible(page, '#btnReports')));
  check('tray: no page errors', errors.length === 0, errors);
  await ctx.close();
}

async function part7(browser) {
  console.log('7. A report changes nothing in the case');
  const { ctx, page, errors } = await open(browser, TRIAL());
  const text = 'From: Mira Tal <mira.tal@contoso.example>\nHi team, the Harbor office reported the alert.\nUser: Pending on SRV-APP-01 from 10.20.30.40\nAWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE'; // allow-real-looking
  const state = () => page.evaluate(() => JSON.stringify({ m: [...mapping].map(([k, v]) => [k, v.token, v.category]), c: counters, i: [...ignoreSet], k: [...keptIdValues], w: watchLeftovers.length, o: outputArea.value, a: [...allowSet] }));
  await sanitizeText(page, text, true);
  const before = await state();
  for (const s of [{ leak: 'Harbor', expect: 'GEO' }, { key: 'pending', kind: 'fp' }, { key: 'srv-app-01', kind: 'type', expect: 'NAME' }, { key: 'mira tal', kind: 'split', other: 'mira.tal@contoso.example' }]) await buildInPage(page, s);
  check('the mapping, counters, ignore list, kept ids and output are as before the reports', (await state()) === before);
  await page.evaluate(() => { rawInput.value += '\nSecond line for Mira Tal on SRV-APP-01'; runSanitize(); });
  const withReports = await page.evaluate(() => outputArea.value);
  const { ctx: ctx2, page: page2 } = await open(browser, TRIAL());
  await sanitizeText(page2, text, true);
  await page2.evaluate(() => { rawInput.value += '\nSecond line for Mira Tal on SRV-APP-01'; runSanitize(); });
  check('the next run gives the output of a page that made no report', withReports === (await page2.evaluate(() => outputArea.value)));
  await ctx2.close();
  // A report sends nothing: no event is tracked while reporting (an analytics batch flushed then carries only earlier events), and
  // no request goes anywhere but the analytics batch.
  const sent = await (async () => {
    await page.waitForTimeout(1700);   // the page's own app_open event, 1.5 s after load, is not the report's
    await page.evaluate(() => { window.__tracked = []; const t = Telemetry.track; Telemetry.track = function(n, p){ window.__tracked.push(n); return t.apply(this, arguments); }; });
    const reqs = []; const onReq = r => reqs.push({ url: r.url(), body: r.postData() || '' }); page.on('request', onReq);
    await buildInPage(page, { leak: 'Harbor', expect: 'GEO' });
    await page.click('#btnReports'); await page.click('#btnRptCopyAll'); await page.waitForTimeout(300);
    page.off('request', onReq);
    const tracked = await page.evaluate(() => window.__tracked);
    const other = reqs.filter(r => !r.url.startsWith(URL.replace(/\/app\/.*$/, '')) && !/posthog|cloudflareinsights/.test(r.url));
    const leaks = reqs.filter(r => /Harbor|Sanitizer:|Synthetic example/.test(r.body));
    return { tracked, other: other.map(r => r.url), leaks: leaks.map(r => r.url) };
  })();
  check('a report sends nothing: no event tracked, no other request, no block or value in any request', sent.tracked.length === 0 && !sent.other.length && !sent.leaks.length, sent);
  check('no page errors', errors.length === 0, errors);
  await ctx.close();
}

// ---- Review round 1: recorded truth, including values the engine misses ----
// The independent review's generator (review round 1 of R13c), kept here: every invented word holds h, j, q, w, x or y, letters the
// page's made-up look-alikes never use, so a hit in a block is a real value of the paste, never a coincidence. Internal IPs, emails
// and phone numbers are built here at run time (the real-data guard).
let GS = 1;
const grnd = () => { GS ^= GS << 13; GS >>>= 0; GS ^= GS >>> 17; GS ^= GS << 5; GS >>>= 0; return GS / 4294967296; };
const gint = n => Math.floor(grnd() * n), gpick = a => a[gint(a.length)];
const gcap = s => s[0].toUpperCase() + s.slice(1);
function gword(){ let w = gpick(['qu', 'br', 'th', 'wh', 'j', 'x', 'y', 'k', 'v', 'dr', 'sh', 'h']) + gpick(['ill', 'ack', 'or', 'en', 'ow', 'ath', 'ux', 'yl', 'ix', 'er', 'and', 'ov', 'ech']) + gpick(['more', 'field', 'wyn', 'hurst', 'ford', 'jax', 'yth', 'quist', 'ham', 'wick', 'holt', 'by']); if (!/[hjqwxy]/.test(w)) w = 'h' + w; return w; }
function gshort(){ return gpick(['jo', 'xa', 'qy', 'wy', 'hu', 'yo']) + gpick(['vak', 'rin', 'bel', 'ten', 'dox']); }
function gheb(){ const L = 'אבגדהוזחטיכלמנסעפצקרשת'; let w = ''; for (let i = 0; i < 4 + gint(2); i++) w += L[gint(L.length)]; return w; }
function truthPaste(seed){
  GS = (seed * 2654435761 >>> 0) || 7; for (let i = 0; i < 5; i++) grnd();
  const org = gcap(gword()), orgl = org.toLowerCase(), msp = gcap(gword()), mspl = msp.toLowerCase();
  const first = gcap(gshort()) + gpick(['an', 'el', 'is']), last = gcap(gword()), p2f = gcap(gword()), p2l = gcap(gword());
  const handle = (first[0] + last).toLowerCase(), nb = orgl.slice(0, 7).toUpperCase();
  const host = (orgl.slice(0, 3) + '-ws-' + (100 + gint(899))).toUpperCase();
  const ip = [10, gint(250) + 1, gint(250) + 1, gint(250) + 1].join('.');
  const site = gcap(gword()), ticket = gpick(['SOC', 'SEC', 'IR']) + '-' + (40000 + gint(50000));
  const inc = 'INC' + String(1000000 + gint(8999999)).padStart(7, '0');
  const phone = '05' + gint(10) + '-' + (100 + gint(899)) + '-' + (1000 + gint(8999));
  const ext = String(1000 + gint(8999)), badge = String(1000 + gint(8999)), invoice = 'INV-' + (20000 + gint(70000));
  const extip = [203, 0, 113, 1 + gint(250)].join('.');
  const heb = gheb() + ' ' + gheb(), hebOrg = gheb(), product = org + gpick(['Sync', 'Connect', 'Portal']);
  const truth = { org, msp, first, last, p2f, p2l, handle, nb, host, ip, site, ticket, inc, phone, invoice, heb, hebOrg, product, ext, badge,
    tenant1: orgl + '.okta.com', tenant2: orgl + '.atlassian.net', mspdom: mspl + '.com', orgdom: orgl + '.com' };
  const at = '@';
  const pool = [
    () => 'User: ' + nb + '\\' + handle,
    () => 'Display Name: ' + first + ' ' + last,
    () => 'Host: ' + host + ' (' + ip + ')',
    () => 'Alert title: Suspicious inbox rule created for ' + org + ' Logistics finance team',
    () => 'Description: ' + first + ' from ' + org + ' asked ' + msp + ' support to reset the token; call back on ' + phone + ' or ext ' + ext + '.',
    () => 'Comment: ticket ' + ticket + ' opened by the ' + msp + ' helpdesk; site ' + site + ' Plant 3, badge ' + badge + '.',
    () => 'Url: https://' + orgl + '.atlassian.net/browse/FIN-221 and https://' + orgl + '.okta.com/app/UserHome',
    () => 'Mailbox owner ' + handle + ' (' + first + ') forwarded to ' + p2f.toLowerCase() + '.' + p2l.toLowerCase() + at + mspl + '.com',
    () => 'Process: C:\\Users\\' + handle + '\\AppData\\Local\\' + product + '\\agent.exe',
    () => 'Tags: ' + orgl + ', vip, ' + mspl + '-msp',
    () => '{"TenantName": "' + orgl + 'prod", "UserPrincipalName": "' + handle + at + orgl + '.com", "DeviceName": "' + host + '"}',
    () => 'From: "' + p2f + ' ' + p2l + '" <' + p2f.toLowerCase() + at + mspl + '.com>\nSubject: RE: ' + org + ' invoice ' + invoice,
    () => 'Distribution list DL-' + org + '-Finance added ' + first + ' ' + last,
    () => org + ' VPN Gateway: session from ' + extip + ' for ' + handle,
    () => 'הערה: ' + heb + ' מ' + hebOrg + ' התקשרה לגבי המחשב ' + host,
    () => 'Number: ' + inc + ' | Caller: ' + first + ' ' + last + ' | Company: ' + org + ' Ltd',
    () => 'Please loop in ' + p2f + ' from the ' + site + ' office before Friday.',
    () => 'Signed in from ' + site + ' using ' + product + ' on ' + host,
  ];
  const n = 5 + gint(6), idx = new Set([1, 2]);
  while (idx.size < n) idx.add(gint(pool.length));
  return { text: [...idx].sort(() => grnd() - 0.5).map(i => pool[i]()).join('\n'), truth };
}
// The review's checker: any whole value (letters and digits, from four), any word of three letters or more or number of four digits
// or more of a value, or the last six digits of a number, in the block. Words that name no one (endings, public services, ticket
// prefixes) are left out.
const TRUTH_GENERIC = new Set('sec soc inc inv fin com net org okta atlassian example test invalid'.split(' '));
function truthLeaks(block, truth) {
  const norm = x => String(x).normalize('NFKC').toLowerCase().replace(/[^\p{L}\p{N}]/gu, '');
  const hits = [], flat = norm(block), words = new Set((block.normalize('NFKC').toLowerCase().match(/[\p{L}]+|\p{N}+/gu) || []));
  const digitsRuns = (block.match(/\d+(?:[-. ]\d+)*/g) || []).map(x => x.replace(/\D/g, ''));
  for (const v of truth) {
    const n = norm(v);
    if (n.length >= 4 && flat.includes(n)) { hits.push(v + ' [whole]'); continue; }
    for (const w of (String(v).normalize('NFKC').toLowerCase().match(/[\p{L}]+|\p{N}+/gu) || [])) {
      if (TRUTH_GENERIC.has(w)) continue;
      if (/^\p{N}+$/u.test(w) ? w.length >= 4 && (words.has(w) || digitsRuns.some(x => x.includes(w))) : w.length >= 3 && words.has(w)) { hits.push(v + ' [word ' + w + ']'); break; }
    }
    const d = String(v).replace(/\D/g, '');
    if (d.length >= 6 && digitsRuns.some(x => x.includes(d.slice(-6))) && !hits.some(h => h.startsWith(v))) hits.push(v + ' [digits]');
  }
  return hits;
}
const { scanText } = require('../tools/check-no-real-data.js');
const repoGuard = block => { const f = []; scanText(block, (line, rule) => f.push(line + ':' + rule)); return f; };

async function part8(browser) {
  console.log('8. Recorded truth (independent review round 1): zero leaky copyable blocks');
  const { ctx, page, errors } = await open(browser, TRIAL());
  const st = { blocks: 0, copyable: 0, ready: 0, leaky: [], repo: [], advice: 0, unreserved: [] };
  for (let seed = 1; seed <= 40; seed++) {
    const { text, truth } = truthPaste(seed);
    // The values of this paste: the generator draws every value, but writes only the lines it picked (a value that is not in the
    // text cannot leak, and a four-digit one would match by chance across a look-alike's numbers).
    const tv = Object.values(truth).filter(v => text.includes(v));
    await page.evaluate(() => { mapping = new Map(); counters = {}; ignoreSet = new Set(); shapeOnlyPersons = new Set(); markPrefixesDirty(); });
    await page.evaluate(t => { rawInput.value = t; runSanitize(); }, text);
    const res = await page.evaluate(truth => {
      const out = outputArea.value, list = [];
      const toks = [...new Set([...mapping.values()].map(v => v.token))].filter(t => wholeValueRegex(t).test(out)).slice(0, 6);
      const readable = Object.values(truth).filter(v => wholeValueRegex(v).test(out)).slice(0, 6);
      const take = ctx => { openReportPanel(ctx); const r = rpState.result || {}, block = $('rpBlock').textContent; list.push({ block, ok: !!(r.guard && r.guard.ok), rep: !!r.reproduces, hosts: unreservedHosts(block) }); closeReportPanel(); };
      // Finding 5: every host of the example is a reserved name, an internal one, or a public service written in common words
      // (login.microsoftonline.com), never a look-alike under a real public name (<look-alike>.atlassian.net).
      function unreservedHosts(block) {
        const ls = block.split('\n'), h = ls.findIndex(l => /^Synthetic example \(/.test(l));
        const ex = ls.slice(h + 1).filter(l => !/^Values? in the example:/.test(l)).join('\n');
        return (ex.match(/(?<![\w-])(?:[A-Za-z0-9-]+\.)+[A-Za-z][A-Za-z0-9-]{1,23}(?![\w-])/g) || []).filter(d => {
          const l = d.toLowerCase(), tld = l.split('.').pop();
          if (!PUBLIC_DOMAIN_ENDINGS.has(tld) || INTERNAL_DOMAIN_ENDINGS.has(tld)) return false;
          if (/(?:^|\.)example\.(?:com|net|org)$|\.(?:example|test|invalid)$/.test(l)) return false;
          return !l.split('.').every(x => typeof reportSafeWord === 'function' && reportSafeWord(x));   // a build without it fails, not crashes
        });
      }
      for (const t of toks) take({ kind: 'fp', token: t, pos: out.search(wholeValueRegex(t)) });
      for (const v of readable) take({ kind: 'leak', value: v, pos: wholeValueRegex(v).exec(out).index, expect: reportExpectGuess(v) });
      reportsTray = []; renderReportsTray();
      return list;
    }, truth);
    for (const b of res) {
      st.blocks++;
      if (/allow-real-looking/.test(b.block)) st.advice++;
      if (!b.ok) continue;
      st.copyable++; if (b.rep) st.ready++;
      const h = truthLeaks(b.block, tv); if (h.length) st.leaky.push({ seed, h, ex: b.block.split('\n').slice(12).join(' / ') });
      const g = repoGuard(b.block); if (g.length) st.repo.push({ seed, g });
      if (b.hosts.length) st.unreserved.push({ seed, hosts: b.hosts });
    }
  }
  console.log(`      ${st.blocks} blocks, ${st.copyable} copyable (${st.blocks - st.copyable} refused), ${st.ready} reproduce; leaky copyable: ${st.leaky.length}`);
  check(`no copyable block holds a value of the paste or a word of one, the engine's misses included (${st.copyable} of ${st.blocks} blocks)`, st.leaky.length === 0 && st.copyable > 300, st.leaky.slice(0, 3));
  check(`the guard refuses under 5% (${st.blocks - st.copyable} of ${st.blocks}; 72 of 402 before review round 1)`, (st.blocks - st.copyable) / st.blocks < 0.05);
  check(`most still reproduce (${(100 * st.ready / st.blocks).toFixed(1)}% of blocks ready; gate 80%)`, st.ready / st.blocks >= 0.8);
  check('every copyable block passes the repository\'s real-data guard as it is', st.repo.length === 0, st.repo.slice(0, 3));
  check(`every host in a copyable block is a reserved name, an internal one or a public service in common words (${st.unreserved.length} blocks with another)`, st.unreserved.length === 0, st.unreserved.slice(0, 4));
  check('no block tells the developer to switch the guard off (allow-real-looking)', st.advice === 0);

  // The routes the review reproduced, each with its own truth.
  const routes = [
    { name: 'IDs after a letter or a hyphen, a missed company on the line', text: 'Comment: Brackenfield badge E-2045187, case CS0012984, ticket SOC-48213, ext 4417 for HOST SRV-QX-17', truth: ['Brackenfield', '2045187', '0012984', '48213', '4417'], tok: 'srv-qx-17' },
    { name: 'a word split by a format character', text: 'Vendor Brack\u200Bwyth Holdings asked about SRV-QX-17', truth: ['Brackwyth', 'Brack', 'wyth'], tok: 'srv-qx-17' },
    { name: 'a customer\'s sign-in host on a public service', text: 'Url: https://quillmore.okta.com/app/UserHome for SRV-QX-17', truth: ['quillmore'], tok: 'srv-qx-17' },
    { name: 'a CSV header holding the company', text: 'Time,Quillmore Badge,Host\n2026-11-07T10:00:00Z,4471,SRV-QX-17', truth: ['Quillmore', '4471'], tok: 'srv-qx-17' },
    { name: 'a label holding the company', text: 'Quillmore VPN Gateway: session for SRV-QX-17', truth: ['Quillmore'], tok: 'srv-qx-17' },
    { name: 'Hebrew names and a company', text: 'הערה: דנהי כהנוב מקווילמור התקשרה לגבי המחשב SRV-QX-17', truth: ['דנהי', 'כהנוב', 'קווילמור'], tok: 'srv-qx-17' },
    { name: 'a domain of the analyst\'s Public domains list', text: 'Synced to portal.hoxtnet.com from SRV-QX-17', truth: ['hoxtnet'], tok: 'srv-qx-17', pub: 'hoxtnet.com' },
    { name: 'the selected value inside a longer word', text: 'Agent HoxtNet installed on SRV-QX-17', truth: ['Hoxt'], leakIn: ['HoxtNet', 'Hoxt'] },
    { name: 'a known company written alone beside its full name', text: 'Company: Brackwyth Holdings\nAlert: BRACKWYTH sign-in on SRV-QX-17', truth: ['Brackwyth'], tok: 'srv-qx-17', watch: 'Brackwyth Holdings = ORG' },
  ];
  for (const r of routes) {
    const got = await page.evaluate(r => {
      mapping = new Map(); counters = {}; ignoreSet = new Set(); shapeOnlyPersons = new Set(); markPrefixesDirty();
      $('customPublicDomains').value = r.pub || ''; $('customTerms').value = r.watch || ''; renderWatch();
      rawInput.value = r.text; runSanitize();
      const out = outputArea.value; let ctx;
      if (r.leakIn) { const i = out.indexOf(r.leakIn[0]); if (i < 0) return { err: 'no ' + r.leakIn[0] + ' in ' + out }; ctx = { kind: 'leak', value: r.leakIn[1], pos: i, expect: 'ORG' }; }
      else { const info = mapping.get(r.tok); if (!info) return { err: 'no token for ' + r.tok + ': ' + out }; ctx = { kind: 'fp', token: info.token, pos: out.search(wholeValueRegex(info.token)) }; }
      openReportPanel(ctx);
      const res = rpState.result || {}, block = $('rpBlock').textContent; closeReportPanel();
      $('customPublicDomains').value = ''; $('customTerms').value = ''; renderWatch();
      return { block, ok: !!(res.guard && res.guard.ok), rep: !!res.reproduces, out };
    }, r);
    if (got.err) { check(r.name + ': set up', false, got.err); continue; }
    const h = got.ok ? truthLeaks(got.block, r.truth) : [];
    check(r.name + ': copyable and holds none of it', got.ok && h.length === 0, { h, block: got.block.split('\n').slice(12).join(' / ') });
  }

  // Finding 4: the engine's own names in the block (its detectors, "Cloud Resource ID", "IBAN / Bank Account") and a field label
  // the example replaced because a real value holds the same word never make the guard refuse the block.
  const ownNames = [
    { name: 'a cloud resource ID in a resourceId field', text: '{"resourceId": "/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg-quillmore-prod/providers/Microsoft.Storage/storageAccounts/stquillmore01"}', prefix: 'CLOUD', truth: ['quillmore', 'stquillmore01'] },
    { name: 'a valid IBAN after its label', text: 'Refund to IBAN DE89 3704 0044 0532 0130 00 for Quillmore Ltd', prefix: 'IBAN', truth: ['Quillmore', 'DE89370400440532013000'] },
    { name: 'an IBAN after its label (a card token today, benchmark miss 60)', text: 'Refund to IBAN DE74 3068 2398 3239 2625 15 for Quillmore Ltd', prefix: 'CARD', truth: ['Quillmore', '306823983239262515'] },
  ];
  for (const r of ownNames) {
    const got = await page.evaluate(r => {
      mapping = new Map(); counters = {}; ignoreSet = new Set(); shapeOnlyPersons = new Set(); markPrefixesDirty();
      rawInput.value = r.text; runSanitize();
      const out = outputArea.value, info = [...mapping.values()].find(v => v.prefix === r.prefix);
      if (!info) return { err: 'no ' + r.prefix + ' token: ' + out };
      const list = [];
      openReportPanel({ kind: 'fp', token: info.token, pos: out.search(wholeValueRegex(info.token)) });
      for (const kind of ['fp', 'type', 'split']) {
        if (kind !== rpState.kind) { rpState.kind = kind; rebuildReport(); }
        const res = rpState.result || {};
        list.push({ kind, block: $('rpBlock').textContent, ok: !!(res.guard && res.guard.ok), why: res.guard && res.guard.why });
      }
      closeReportPanel();
      return { list };
    }, r);
    if (got.err) { check(r.name + ': set up', false, got.err); continue; }
    const badOnes = got.list.filter(b => !b.ok || truthLeaks(b.block, r.truth).length);
    check(r.name + ': every kind of report is copyable and holds none of it', badOnes.length === 0, badOnes.map(b => ({ kind: b.kind, why: b.why, ex: b.block.split('\n').slice(0, 9).join(' / ') })));
  }

  // Finding 2: one real value, one look-alike in every spelling.
  const sp = await page.evaluate(() => {
    const L = makeLookalikes(4, new Set(['+972-54-381-2297', '054-381-2297', '4111 1111 1111 1111', '4111111111111111', 'fe80::1:2', 'fe80:0:0:0:0:0:1:2']));
    const a = L.value('+972-54-381-2297', 'PHONE'), b = L.value('054-381-2297', 'PHONE');
    const c = L.value('4111 1111 1111 1111', 'CARD'), d = L.value('4111111111111111', 'CARD');
    const e = L.value('fe80::1:2'), f = L.value('fe80:0:0:0:0:0:1:2');
    const nat = x => x.replace(/\D/g, '').replace(/^972/, '').replace(/^0/, '');
    const full6 = x => { const [p, q] = x.toLowerCase().split('::'); const A = p ? p.split(':') : [], B = q != null && q ? q.split(':') : []; return A.concat(q != null ? Array(8 - A.length - B.length).fill('0') : [], B).map(g => g.padStart(4, '0')).join(':'); };
    return { a, b, c, d, e, f, phone: nat(a) === nat(b) && /^\+972-5/.test(a) && /^05/.test(b) && nat(a) !== '543812297', card: c.replace(/\D/g, '') === d && c !== '4111 1111 1111 1111', v6: full6(e) === full6(f) && e.includes('::') && !f.includes('::') };
  });
  check('one phone number written two ways: one look-alike, the same national digits, each spelling kept', sp.phone, sp);
  check('one card number with and without spaces: one look-alike', sp.card, sp);
  check('one IPv6 address compressed and in full: one look-alike, each written its way', sp.v6, sp);
  const two = await page.evaluate(() => {
    mapping = new Map(); counters = {}; ignoreSet = new Set(); shapeOnlyPersons = new Set(); markPrefixesDirty();
    rawInput.value = 'Phone: +972-54-381-2297\nMobile: 054-381-2297'; runSanitize();
    const toks = [...new Set([...mapping.values()].filter(v => v.prefix === 'PHONE').map(v => v.token))];
    if (toks.length < 2) return { skip: true, out: outputArea.value };
    const out = outputArea.value; openReportPanel({ kind: 'fp', token: toks[0], pos: out.indexOf(toks[0]) });
    rpState.kind = 'split'; rpState.other = toks[1]; rebuildReport();
    const block = $('rpBlock').textContent; closeReportPanel();
    return { block };
  });
  if (two.skip) check('two phone tokens for one number (set-up: one token today, nothing to report)', true);
  else { const m = /Values in the example: (.+) and (.+)$/m.exec(two.block); const nat = x => x.replace(/\D/g, '').replace(/^972/, '').replace(/^0/, '');
    check('two tokens of one phone number: the two look-alikes are one number written two ways', !!m && nat(m[1]) === nat(m[2]), two.block); }

  // Finding 3: a ticket keeps its prefix and digit count (and reproduces); a defanged link stays defanged and valid.
  const t3 = await page.evaluate(() => {
    mapping = new Map(); counters = {}; ignoreSet = new Set(); shapeOnlyPersons = new Set(); markPrefixesDirty();
    rawInput.value = 'Number: INC0049213 | Caller desk | link hxxps://brat-salmon[.]com/login and brat-salmon[.]com'; runSanitize();
    const out = outputArea.value, info = [...mapping.values()].find(v => v.prefix === 'ID_REF');
    if (!info) return { err: out };
    openReportPanel({ kind: 'fp', token: info.token, pos: out.indexOf(info.token) });
    const r = rpState.result || {}, block = $('rpBlock').textContent; closeReportPanel();
    return { block, rep: !!r.reproduces, ok: !!(r.guard && r.guard.ok) };
  });
  if (t3.err) check('ticket set-up', false, t3.err);
  else {
    const ex = t3.block.split('\n').slice(12).join('\n');
    check('a ServiceNow number keeps INC and its seven digits, and reproduces', /\bINC\d{7}\b/.test(ex) && !/INC0049213/.test(ex) && t3.rep && t3.ok, t3.block);
    check('a defanged link stays defanged and valid, under a reserved name', /hxxps:\/\/[a-z-]+\[\.\]example\[\.\](?:com|net|org)\/login/.test(ex) && /(?:^|\s)[a-z-]+\[\.\]example\[\.\](?:com|net|org)/.test(ex) && !/\[\.[A-Za-z]/.test(ex) && !/brat|salmon/.test(ex), ex);
  }
  check('recorded truth: no page errors', errors.length === 0, errors);
  await ctx.close();
}

// Review round 2 of R13c: the review's second generator, kept here (fresh shapes: Cyrillic, Greek, Arabic and Hebrew names,
// Spanish and German labels, user names in links and paths, base64 and hex credentials, a signature with an extension, RITM,
// ZD#, JSD-, SR and CHG numbers, values split across lines). Every invented Latin word holds h, j, q, w, x or y; `limit` holds
// the everyday words that name a customer or a site (Harbor Health Partners, Riverside Campus).
let G2 = 1;
const g2r = () => { G2 ^= G2 << 13; G2 >>>= 0; G2 ^= G2 >>> 17; G2 ^= G2 << 5; G2 >>>= 0; return G2 / 4294967296; };
const g2i = n => Math.floor(g2r() * n), g2p = a => a[g2i(a.length)];
function g2word(){ let w = g2p(['qu', 'zh', 'th', 'wh', 'j', 'x', 'y', 'kw', 'vy', 'dr', 'sh', 'h']) + g2p(['ill', 'ack', 'or', 'en', 'ow', 'ath', 'ux', 'yl', 'ix', 'er', 'and', 'ov', 'ech', 'aj']) + g2p(['more', 'stead', 'wyn', 'hurst', 'thal', 'jax', 'yth', 'quist', 'ham', 'wick', 'holt', 'by', 'ova', 'ez']); if (!/[hjqwxy]/.test(w)) w = 'h' + w; return w; }
function g2alpha(first, cons, vows, n){ let w = first; for (let i = 0; i < n; i++) w += i % 2 ? vows[g2i(vows.length)] : cons[g2i(cons.length)]; return w; }
function truthPaste2(seed){
  G2 = ((seed + 7777) * 2654435761 >>> 0) || 9; for (let i = 0; i < 7; i++) g2r();
  const org = gcap(g2word()), orgl = org.toLowerCase(), first = gcap(g2word()), last = gcap(g2word()), handle = (first[0] + last).toLowerCase();
  const p2f = gcap(g2word()), p2l = gcap(g2word());
  const host = (orgl.slice(0, 3) + '-lt-' + (1000 + g2i(8999))).toUpperCase();
  const ip = [172, 16 + g2i(16), g2i(250) + 1, g2i(250) + 1].join('.');
  const ruName = g2alpha('Ж', 'бвгджзклмнпрстфхцчшщ', 'аеиоуя', 6), grName = g2alpha('Ξ', 'βγδζθκλμνξπρστφχψ', 'αεηιουω', 6);
  const arName = g2alpha('', 'بتثجحخدذرزسشصضطظعغفقكلمن', 'بتثجحخدذرزسشصضطظعغفقكلمن', 5), heName = g2alpha('', 'בגדזחטכלמנסעפצקרשת', 'בגדזחטכלמנסעפצקרשת', 5);
  const ticketPfx = g2p(['RITM', 'HELP', 'ZD#', 'PRJ-', 'OPS-', 'CHG', 'SR ', 'JSD-', 'REQ']), ticket = ticketPfx + (10000 + g2i(89999)) + (ticketPfx === 'SR ' ? '-' + (1000 + g2i(8999)) : '');
  const emp = 'EMP' + (100000 + g2i(9e5 - 1));
  const phone = '+44 20 79' + (10 + g2i(89)) + ' ' + (1000 + g2i(8999)), ext = String(100 + g2i(899));
  const evOrg = g2p(['Harbor', 'Summit', 'Beacon', 'Lantern', 'Pioneer', 'Meadow', 'Granite', 'Compass', 'Anchor', 'Willow', 'Falcon', 'Sterling']);
  const evSite = g2p(['Riverside', 'Oakwood', 'Lakeview', 'Hillcrest', 'Bayside', 'Northgate']), evUser = g2p(['mark', 'will', 'grace', 'hope', 'rose', 'bill']);
  const secret = handle + ':' + gcap(g2word()) + (10 + g2i(89)) + '!';
  const b64 = s => Buffer.from(s).toString('base64'), hex = s => Buffer.from(s).toString('hex');
  const at = '@';
  const truth = { org, first, last, handle, p2f, p2l, host, ip, ruName, grName, arName, heName, ticket, emp, phone, secret, orgdom: orgl + '-group.com', b64: b64(secret), hexv: hex(handle + at + orgl) };
  const pool = [
    () => 'Display Name: ' + first + ' ' + last,
    () => 'Host: ' + host + ' (' + ip + ')',
    () => 'Usuario: ' + first + ' ' + last + ' de la empresa ' + org + ' S.A. reportó un correo sospechoso desde ' + p2f + ' ' + p2l + '.',
    () => 'Benutzer ' + ruName + ' (Пользователь ' + ruName + ' из ' + org + 'Сервис) meldete sich an ' + host + ' an.',
    () => 'Χρήστης: ' + grName + ' · المستخدم: ' + arName + ' · משתמש: ' + heName + ' על ' + host,
    () => 'Customer: ' + evOrg + ' Health Partners; site ' + evSite + ' Campus; user ' + evUser + ' logged on to ' + host,
    () => 'Download: https://files.' + orgl + '-group.com/share/' + handle + '/Q3-payroll-' + last + '.xlsx?emp=' + emp,
    () => 'Path: \\\\fs01.' + orgl + '.local\\Finance\\' + first + '_' + last + '\\Budget ' + org + ' 2026.xlsx',
    () => 'Path: C:\\Users\\' + handle + '.' + orgl.toUpperCase().slice(0, 6) + '\\Desktop\\' + org + ' Board Notes.docx',
    () => 'Path: /home/' + evUser + '/.ssh/id_rsa read by ' + host,
    () => 'Header: Authorization: Basic ' + b64(secret) + ' from ' + ip,
    () => 'CommandLine: powershell.exe -enc ' + b64('net user ' + handle + ' /domain') + ' on ' + host,
    () => 'Blob: ' + hex(handle + at + orgl) + ' seen on ' + host,
    () => '--\nBest regards,\n' + p2f + ' ' + p2l + '\nIT Service Desk | ' + org + ' Group\nTel ' + phone + ' ext. ' + ext,
    () => 'Ticket ' + ticket + ' raised by ' + first + ' ' + last + ' (' + emp + ')',
    () => 'Organization: ' + org + '\nGroup Holdings asked ' + first + ' to call back',
    () => 'Mail from ' + p2f.toLowerCase() + '.' + p2l.toLowerCase() + at + orgl + '-\ngroup.com to ' + handle,
    () => 'Note: ' + first + ' said the ' + org + 'Сервис portal at ' + host + ' was slow',
  ];
  const n = 5 + g2i(6), idx = new Set([0, 1]);
  while (idx.size < n) idx.add(g2i(pool.length));
  return { text: [...idx].sort(() => g2r() - 0.5).map(i => pool[i]()).join('\n'), truth, limit: { evOrg, evSite } };
}
// The review's second checker: a value whole (from four letters and digits) or a distinctive word of one (a Latin word with h, j, q,
// w, x or y; any other script from three letters; a number of four digits or more) as a word of the block.
function truthLeaks2(block, truth) {
  const norm = x => String(x).normalize('NFKC').toLowerCase().replace(/[^\p{L}\p{N}]/gu, '');
  const hits = [], flat = norm(block), words = new Set(block.normalize('NFKC').toLowerCase().match(/[\p{L}\p{M}]+|\p{N}+/gu) || []);
  for (const v of truth) {
    const n = norm(v);
    if (n.length >= 4 && flat.includes(n)) { hits.push(v + ' [whole]'); continue; }
    for (const w of (String(v).normalize('NFKC').toLowerCase().match(/[\p{L}\p{M}]+|\p{N}+/gu) || [])) {
      const distinct = !['the', 'and', 'for', 'chg', 'ritm', 'req', 'jsd', 'help', 'prj', 'ops', 'zd', 'sr'].includes(w) && (/^\p{N}+$/u.test(w) ? w.length >= 4 : /^[a-z]+$/.test(w) ? w.length >= 3 && /[hjqwxy]/.test(w) : w.length >= 3);
      if (distinct && words.has(w)) { hits.push(v + ' [word ' + w + ']'); break; }
    }
  }
  return hits;
}
// One report in a fresh case: the first token of `prefix` (or of the value `tok`) as a false positive, or `leak` as a leak.
async function oneReport(page, r) {
  return page.evaluate(r => {
    mapping = new Map(); counters = {}; ignoreSet = new Set(); shapeOnlyPersons = new Set(); markPrefixesDirty();
    rawInput.value = r.text; runSanitize();
    const out = outputArea.value; let ctx;
    if (r.leak) { const m = wholeValueRegex(r.leak).exec(out); if (!m) return { err: 'not readable: ' + r.leak + ' in ' + out }; ctx = { kind: 'leak', value: r.leak, pos: m.index, expect: r.expect || reportExpectGuess(r.leak) }; }
    else { const info = r.tok ? mapping.get(r.tok.toLowerCase()) : [...mapping.values()].find(v => v.prefix === r.prefix); if (!info) return { err: 'no token for ' + (r.tok || r.prefix) + ': ' + out }; ctx = { kind: 'fp', token: info.token, pos: out.search(wholeValueRegex(info.token)) }; }
    openReportPanel(ctx);
    const res = rpState.result || {}, block = $('rpBlock').textContent; closeReportPanel();
    const ls = block.split('\n'), h = ls.findIndex(l => /^Synthetic example \(/.test(l)), v = ls.findIndex(l => /^Values? in the example:/.test(l));
    return { block, ex: ls.slice(h + 1, v < 0 ? undefined : v).join('\n'), loc: (ls.find(l => /^Location: /.test(l)) || ''), ok: !!(res.guard && res.guard.ok), why: res.guard && res.guard.why, rep: !!res.reproduces, out };
  }, r);
}

async function part9(browser) {
  console.log('9. Review round 2: labels, dates and numbers in words, everyday words that name someone, two capitals, the category');
  const { ctx, page, errors } = await open(browser, TRIAL());
  const word = (s, w) => new RegExp('(?<![\\p{L}\\p{N}])' + w + '(?![\\p{L}\\p{N}])', 'iu').test(s);

  // Finding 1: the field labels of other languages and the common field nouns stay as written; a label still unknown is replaced and
  // the Location line says so.
  const LABELS = ['Usuario', 'Benutzer', 'Custodian', 'Beneficiary', 'Requester', 'Utilisateur', 'Bénéficiaire', 'Utente', 'Usuário', 'Proprietário',
    'Пользователь', 'Владелец', 'משתמש', 'Χρήστης', 'Kontoinhaber', 'Titular'];
  const keptLabels = [], lostLabels = [];
  for (const L of LABELS) {
    const got = await oneReport(page, { text: L + ': Jorvan Tellakor on SRV-QX-17', tok: 'srv-qx-17' });
    if (got.err) { lostLabels.push(L + ' (set-up: ' + got.err + ')'); continue; }
    const line = got.ex.split('\n').find(l => /SRV|-\d/.test(l) || l.includes(':')) || got.ex;
    if (line.startsWith(L + ':') && !word(got.ex, 'Jorvan') && !word(got.ex, 'Tellakor') && got.ok && !/not in the engine/.test(got.loc)) keptLabels.push(L); else lostLabels.push(L + ': ' + got.ex + ' | ' + got.loc);
  }
  check(`the field labels of other languages and common field nouns stay as written (${keptLabels.length} of ${LABELS.length}), the value is a look-alike`, lostLabels.length === 0, lostLabels.slice(0, 4));
  const unk = await oneReport(page, { text: 'Quillmore Gateway: SRV-QX-17', tok: 'srv-qx-17' });
  check('a label still unknown is replaced (it may hold a company), and the Location line says it was not in the engine\'s dictionary', !unk.err && !word(unk.ex, 'Quillmore') && /Location: after the label .*not in the engine's field dictionary.*replaced to protect it/.test(unk.loc) && unk.ok, unk);
  const known = await oneReport(page, { text: 'Benutzer: SRV-QX-17', tok: 'srv-qx-17' });
  check('a known label: the Location line names it and adds nothing', !known.err && /Location: after the label "Benutzer"/.test(known.loc) && !/dictionary/.test(known.loc), known.loc || known.err);

  // Finding 2: a date is a look-alike date of the same format (never the original), and a digit run of four or more inside a word is
  // replaced, its letters kept; a dotted phone number is not a version.
  const d = await oneReport(page, { text: 'DOB 1984-03-12, born 12.03.1984 (03/12/1984), badge T4821, patch KB5034441, error AADSTS50126, phone 054.381.2297 on SRV-QX-17', tok: 'srv-qx-17' });
  const dTruth = ['1984', '4821', '5034441', '50126', '2297', '1984-03-12', '12.03.1984', '03/12/1984', '054.381.2297'];
  check('dates, a badge after a letter, KB and AADSTS numbers and a dotted phone: none kept as written', !d.err && d.ok && dTruth.every(v => !d.ex.includes(v)) && !word(d.ex, '381'), d.ex || d.err);
  check('each date is a look-alike date of its own format', !d.err && /\bDOB \d{4}-\d{2}-\d{2},/.test(d.ex) && /born \d{2}\.\d{2}\.\d{4} \(\d{2}\/\d{2}\/\d{4}\)/.test(d.ex), d.ex);
  check('a number inside a word keeps its letters and its length (T, KB, AADSTS)', !d.err && /badge T\d{4},/.test(d.ex) && /patch KB\d{7},/.test(d.ex) && /error AADSTS\d{5},/.test(d.ex), d.ex);
  const guardDate = await page.evaluate(() => {
    const L = makeLookalikes(5, new Set(['1984-03-12'])); const b = 'Synthetic example (x):\nBorn 1984-03-12 on ' + L.value('SRV-QX-17', 'HOST');
    return guardReportBlock(b, new Set(), L.made).ok;
  });
  check('the guard reads a date and a number inside a word too: a date the tool did not make is refused', guardDate === false);

  // Finding 3: a capitalised everyday word in the middle of a line or as a value after a label names someone; it is replaced unless
  // it is itself the label.
  const EV = [
    { text: 'Customer: Harbor Health Partners; host SRV-QX-17', gone: ['Harbor', 'Health'], kept: ['Customer:'] },   // Partners, a company ending, names no one
    { text: 'Site: Summit Campus, host SRV-QX-17', gone: ['Summit', 'Campus'], kept: ['Site:'] },
    { text: 'Please ask the Beacon office to reimage SRV-QX-17', gone: ['Beacon'], kept: ['Please ask the ', ' office to '] },
    { text: 'Ticket for Liberty: reimage SRV-QX-17 today', gone: [], kept: ['Liberty:'] },
  ];
  for (const e of EV) {
    const got = await oneReport(page, { text: e.text, tok: 'srv-qx-17' });
    check('an everyday word that names someone: ' + e.text.slice(0, 40), !got.err && got.ok && e.gone.every(w => !word(got.ex, w)) && e.kept.every(k => got.ex.includes(k)), got.ex || got.err);
  }

  const home = await oneReport(page, { text: 'Path: /home/will/.ssh/id_rsa read by SRV-QX-17', tok: 'srv-qx-17' });
  check('a user\'s folder names its user: /home/will becomes another folder name', !home.err && home.ok && /^Path: \/home\/[a-z]+\/\.ssh\//.test(home.ex) && !word(home.ex, 'will'), home.ex || home.err);
  const gForced = await page.evaluate(() => {
    const L = makeLookalikes(9, new Set()); const h = L.value('SRV-QX-17', 'HOST');
    const b = 'Synthetic example (x):\nSite: Harbor Campus on ' + h + '\nValue in the example: ' + h;
    return { kept: guardReportBlock(b, new Set(), L.made, new Set(['harbor'])).ok, none: guardReportBlock(b, new Set(), L.made, new Set()).ok };
  });
  check('the guard refuses a block whose example keeps a common word that names someone there', gForced.kept === false && gForced.none === true, gForced);

  // Finding 4: two capitals are replaced unless they are a known word (IT, HR, OK, US).
  const two = await oneReport(page, { text: 'Vendor QX asked IT and HR about SRV-AB-17, OK', tok: 'srv-ab-17' });
  check('two capitals: QX is a look-alike, IT, HR and OK stay', !two.err && two.ok && !word(two.ex, 'QX') && /\bVendor [A-Z]{2} asked IT and HR\b/.test(two.ex) && /, OK$/.test(two.ex), two.ex || two.err);

  // Finding 5: a false positive reproduces only when the look-alike is masked in the same category.
  const cat = await page.evaluate(() => {
    const text = 'Company: Brackwyth Holdings Ltd on host SRV-QX-17', target = 'Brackwyth Holdings Ltd';
    let pre = null; reportSandbox(() => { sanitize(text, reportEngineSettings()); const e = mapping.get(target.toLowerCase()); pre = e && e.prefix; });
    const other = pre === 'ORG' ? 'HOST' : 'ORG';
    return { pre, same: pre ? reproduceMiss({ kind: 'fp', wrongPrefix: pre }, { text, target }).yes : null, other: reproduceMiss({ kind: 'fp', wrongPrefix: other }, { text, target }).yes };
  });
  check('a false positive says "yes" only when the look-alike is masked in the category of the report', cat.pre && cat.same === true && cat.other === false, cat);

  // The second generator: no copyable block holds a value of the paste; capitalised everyday words that name a customer or a site
  // are gone; the guard refuses few; most reproduce.
  const st = { blocks: 0, copyable: 0, ready: 0, leaky: [], limit: 0, limitSlots: 0, repo: [] };
  for (let seed = 1; seed <= 40; seed++) {
    const { text, truth, limit } = truthPaste2(seed);
    const tv = Object.values(truth).filter(v => text.includes(v));
    await page.evaluate(t => { mapping = new Map(); counters = {}; ignoreSet = new Set(); shapeOnlyPersons = new Set(); markPrefixesDirty(); rawInput.value = t; runSanitize(); }, text);
    const res = await page.evaluate(vals => {
      const out = outputArea.value, list = [];
      const toks = [...new Set([...mapping.values()].map(v => v.token))].filter(t => wholeValueRegex(t).test(out)).slice(0, 6);
      const readable = vals.filter(v => wholeValueRegex(v).test(out)).slice(0, 8);
      const take = ctx => { openReportPanel(ctx); const r = rpState.result || {}; list.push({ block: $('rpBlock').textContent, ok: !!(r.guard && r.guard.ok), rep: !!r.reproduces }); closeReportPanel(); };
      for (const t of toks) take({ kind: 'fp', token: t, pos: out.search(wholeValueRegex(t)) });
      for (const v of readable) take({ kind: 'leak', value: v, pos: wholeValueRegex(v).exec(out).index, expect: reportExpectGuess(v) });
      reportsTray = []; renderReportsTray();
      return list;
    }, tv.concat([limit.evOrg, limit.evSite]));
    for (const b of res) {
      st.blocks++;
      if (!b.ok) continue;
      st.copyable++; if (b.rep) st.ready++;
      const h = truthLeaks2(b.block, tv); if (h.length) st.leaky.push({ seed, h });
      const ls = b.block.split('\n'), ex = ls.slice(ls.findIndex(l => /^Synthetic example \(/.test(l)) + 1).join('\n');
      if (/^Customer: /m.test(ex)) { st.limitSlots++; if (word(ex, limit.evOrg) || word(ex, limit.evSite)) { st.limit++; if (process.env.RM_DEBUG) console.log('LIMIT', limit, ex); } }
      const g = repoGuard(b.block); if (g.length) st.repo.push({ seed, g });
    }
  }
  console.log(`      ${st.blocks} blocks, ${st.copyable} copyable (${st.blocks - st.copyable} refused), ${st.ready} reproduce; leaky copyable: ${st.leaky.length}; everyday names kept: ${st.limit} of ${st.limitSlots} blocks with the line`);
  check(`the second generator: no copyable block holds a value of the paste (${st.copyable} of ${st.blocks} blocks)`, st.leaky.length === 0 && st.copyable > 300, st.leaky.slice(0, 3));
  check(`the second generator: no capitalised everyday word naming a customer or a site is kept (${st.limit} of ${st.limitSlots})`, st.limitSlots > 5 && st.limit === 0);
  check(`the second generator: the guard refuses under 5% and 80% or more reproduce (${(100 * st.ready / st.blocks).toFixed(1)}% ready)`, (st.blocks - st.copyable) / st.blocks < 0.05 && st.ready / st.blocks >= 0.8);
  check('the second generator: every copyable block passes the repository\'s real-data guard as it is', st.repo.length === 0, st.repo.slice(0, 3));
  check('review round 2: no page errors', errors.length === 0, errors);
  await ctx.close();
}

// Review round 3 of R13c: the review's third generator, kept here (customers named with words the tool keeps, dates of birth in
// every form, dotted numbers, two capitals, foreign labels, lower-case users). `limit` holds the customer and the site.
let G3 = 1;
const g3r = () => { G3 ^= G3 << 13; G3 >>>= 0; G3 ^= G3 >>> 17; G3 ^= G3 << 5; G3 >>>= 0; return G3 / 4294967296; };
const g3i = n => Math.floor(g3r() * n), g3p = a => a[g3i(a.length)];
function g3word(){ let w = g3p(['qu', 'zh', 'th', 'wh', 'j', 'x', 'y', 'kw', 'vy', 'sh', 'h']) + g3p(['ill', 'ack', 'or', 'en', 'ow', 'ux', 'yl', 'ix', 'aj', 'ech']) + g3p(['more', 'wyn', 'hurst', 'jax', 'yth', 'quist', 'wick', 'holt', 'ova']); if (!/[hjqwxy]/.test(w)) w = 'h' + w; return w; }
const G3_CUST = ['Signature Bank', 'Target', 'Sentinel Health', 'Gateway Partners', 'Cortex Logistics', 'Vault Credit Union', 'Priority Health', 'Apex Bank',
  'Harbor Freight', 'Summit Clinic', 'Beacon Mutual', 'Liberty Mutual', 'Anchor Glass', 'Compass Group', 'Pioneer Foods', 'Unit Medical', 'Portal Systems', 'Remote Care'];
const G3_KEY = { 'Signature Bank': 'Signature', 'Sentinel Health': 'Sentinel', 'Gateway Partners': 'Gateway', 'Cortex Logistics': 'Cortex', 'Vault Credit Union': 'Vault',
  'Priority Health': 'Priority', 'Apex Bank': 'Apex', 'Harbor Freight': 'Harbor', 'Summit Clinic': 'Summit', 'Beacon Mutual': 'Beacon', 'Liberty Mutual': 'Liberty',
  'Anchor Glass': 'Anchor', 'Compass Group': 'Compass', 'Pioneer Foods': 'Pioneer', 'Unit Medical': 'Unit', 'Portal Systems': 'Portal', 'Remote Care': 'Remote', 'Target': 'Target' };
function truthPaste3(seed){
  G3 = ((seed + 31337) * 2654435761 >>> 0) || 11; for (let i = 0; i < 9; i++) g3r();
  const first = gcap(g3word()), last = gcap(g3word()), handle = (first[0] + last).toLowerCase(), org = gcap(g3word());
  const host = 'WS-' + (10000 + g3i(89999)), cust = g3p(G3_CUST), site = g3p(['Riverside', 'Harbor', 'Gateway', 'Summit', 'Victoria', 'Central', 'Union', 'Market']);
  const user = g3p(['will', 'mark', 'grace', 'hope', 'rose', 'bill', 'june', 'dawn', 'faith', 'joy']);
  const label = g3p(['Usuario', 'Benutzer', 'Utilisateur', 'Solicitante', 'Antragsteller', 'Custodian', 'Beneficiary', 'Titular', 'Utente', 'Gestor', 'Zuständig', 'Approbateur']);
  const dob = g3p([() => '19' + (60 + g3i(39)) + '-0' + (1 + g3i(9)) + '-' + (10 + g3i(18)), () => (10 + g3i(18)) + '.0' + (1 + g3i(9)) + '.' + (60 + g3i(39)), () => (10 + g3i(18)) + '/0' + (1 + g3i(9)) + '/19' + (60 + g3i(39)), () => 'March ' + (10 + g3i(18)) + ', 19' + (60 + g3i(39))])();
  const dphone = '0' + (52 + g3i(7)) + '.' + (100 + g3i(899)) + '.' + (1000 + g3i(8999));
  const caps2 = g3p(['QX', 'ZJ', 'WK', 'YH']), badge = g3p(['T', 'B', 'EMP', 'K']) + (1000 + g3i(8999));
  const truth = { first, last, handle, org, host, dob, dphone, caps2, badge };
  const pool = [
    () => 'Display Name: ' + first + ' ' + last,
    () => 'Host: ' + host,
    () => label + ': ' + first + ' ' + last + ' (' + org + ')',
    () => 'Customer: ' + cust + '; user KESTREL\\' + handle + ' on ' + host,
    () => 'Please ask the ' + site + ' office team to reimage ' + host,
    () => 'Site: ' + site + ', building 4, floor 2',
    () => 'Employee ' + first + ' ' + last + ', DOB ' + dob + ', badge ' + badge,
    () => 'Call ' + first + ' on ' + dphone + ' before 18:00',
    () => 'Vendor ' + caps2 + ' approved the change for ' + org,
    () => 'Then user ' + user + ' logged on to ' + host + ' and opened /home/' + user + '/notes.txt',
    () => 'From the ' + cust + ' IT team: ' + first + ' reset ' + host,
  ];
  const n = 5 + g3i(5), idx = new Set([0, 1]);
  while (idx.size < n) idx.add(g3i(pool.length));
  return { text: [...idx].sort(() => g3r() - 0.5).map(i => pool[i]()).join('\n'), truth, limit: { cust, site, user } };
}
// The review's third checker: a value whole, a distinctive word of one, and two capitals as a word of the example.
function truthLeaks3(block, truth) {
  const norm = x => String(x).normalize('NFKC').toLowerCase().replace(/[^\p{L}\p{N}]/gu, '');
  const hits = [], flat = norm(block), ls = block.split('\n'), ex = ls.slice(ls.findIndex(l => /^Synthetic example/.test(l)) + 1).join('\n');
  const words = new Set(block.normalize('NFKC').toLowerCase().match(/[\p{L}\p{M}]+|\p{N}+/gu) || []);
  for (const [k, v] of Object.entries(truth)) {
    if (k === 'caps2') { if (new RegExp('\\b' + v + '\\b').test(ex)) hits.push(k); continue; }
    const n = norm(v);
    if (n.length >= 4 && flat.includes(n)) { hits.push(k + ' whole'); continue; }
    for (const w of (String(v).toLowerCase().match(/[\p{L}\p{M}]+|\p{N}+/gu) || [])) {
      if (/^\p{N}+$/u.test(w) ? w.length >= 4 : w.length >= 3 && /[hjqwxy]/.test(w)) { if (words.has(w)) { hits.push(k + ' word ' + w); break; } }
    }
  }
  return hits;
}

async function part10(browser) {
  console.log('10. Review round 3: every date form, values the case knows that are also common words, Event IDs');
  const { ctx, page, errors } = await open(browser, TRIAL());
  const word = (s, w) => new RegExp('(?<![\\p{L}\\p{N}])' + w + '(?![\\p{L}\\p{N}])', 'iu').test(s);

  // Finding 1: every date form the engine or the guard reads is a look-alike date of its form, and the guard checks dates.
  const DATES = [
    ['DOB 12.03.84', /^DOB \d{2}\.\d{2}\.\d{2}$/], ['born 12-03-84', /^born \d{2}-\d{2}-\d{2}$/], ['DOB 12/03/84', /^DOB \d{2}\/\d{2}\/\d{2}$/],
    ['DOB 1984.03.12', /^DOB \d{4}\.\d{2}\.\d{2}$/], ['born 12 March 1984', /^born \d{2} [A-Z][a-z]+ \d{4}$/], ['born March 12, 1984', /^born [A-Z][a-z]+ \d{2}, \d{4}$/],
    ['DOB 12-Mar-84', /^DOB \d{2}-[A-Z][a-z]{2}-\d{2}$/], ['DOB Mar 12 1984', /^DOB [A-Z][a-z]{2} \d{2} \d{4}$/], ['born 3rd June 1984', /^born \d{1,2}(?:st|nd|rd|th) [A-Z][a-z]+ \d{4}$/],
  ];
  const bad = [];
  for (const [d, shape] of DATES) {
    const got = await oneReport(page, { text: 'Employee record on SRV-QX-17: ' + d, tok: 'srv-qx-17' });
    const tail = got.ex ? got.ex.split(': ').slice(1).join(': ') : '';
    if (got.err || !got.ok || tail === d || !shape.test(tail) || (d.match(/\d{2,4}/g) || []).filter(n => n.length >= 2).every(n => tail.includes(n))) bad.push({ d, tail, err: got.err, why: got.why });
  }
  check(`every date form is a look-alike date of its own form, never the original (${DATES.length - bad.length} of ${DATES.length})`, bad.length === 0, bad.slice(0, 4));
  const gDates = await page.evaluate(() => {
    const L = makeLookalikes(5, new Set()); const h = L.value('SRV-QX-17', 'HOST');
    const tryB = d => guardReportBlock('Synthetic example (x):\nEmployee on ' + h + ', DOB ' + d + '\nValue in the example: ' + h, new Set(), L.made).ok;
    return { yy: tryB('12.03.84'), slash: tryB('12/03/84'), written: tryB('12 March 1984'), month: tryB('March 12, 1984'), none: guardReportBlock('Synthetic example (x):\nEmployee on ' + h + '\nValue in the example: ' + h, new Set(), L.made).ok };
  });
  check('the guard refuses a date the tool did not make, in every form (dd.mm.yy, dd/mm/yy, written months)', gDates.none && !gDates.yy && !gDates.slash && !gDates.written && !gDates.month, gDates);

  // Finding 2: a value the case knows is replaced wherever it stands as a word, in any letter case, even when it is also a word the
  // tool keeps (a vocabulary word, a label word); the block's own fixed lines (detector and category names) stay.
  const KNOWN = [
    { text: 'Customer: Target; from the Target IT team, reset SRV-QX-17', gone: ['Target'] },
    { text: 'Customer: Signature Bank; the SIGNATURE BANK IT team reset SRV-QX-17', gone: ['Signature', 'Bank'] },
    { text: 'Site: Gateway, building 4; ask the Gateway office team to reimage SRV-QX-17', gone: ['Gateway'] },
    { text: 'Client: Priority Health, the priority health desk reimaged SRV-QX-17', gone: ['Priority'] },
    { text: 'Portal Systems called about the portal on SRV-QX-17', gone: ['Portal'], watch: 'Portal Systems = ORG' },
  ];
  for (const k of KNOWN) {
    if (k.watch) await page.evaluate(w => { $('customTerms').value = w; renderWatch(); }, k.watch);
    const got = await oneReport(page, { text: k.text, tok: 'srv-qx-17' });
    if (k.watch) await page.evaluate(() => { $('customTerms').value = ''; renderWatch(); });
    check('a value the case knows, also a common word, is replaced everywhere: ' + k.text.slice(0, 44), !got.err && got.ok && k.gone.every(w => !word(got.ex, w)), got.ex || got.err);
  }
  const ib = await oneReport(page, { text: 'Customer: Signature Bank\nRefund to IBAN DE89 3704 0044 0532 0130 00 for Signature Bank', prefix: 'IBAN' });
  check('the block\'s own fixed lines stay: "IBAN / Bank Account" is named, the customer\'s Bank is not in the example, the block is copyable', !ib.err && ib.ok && /Detector or field: the token came from "IBAN \/ Bank Account"/.test(ib.block) && !word(ib.ex, 'Bank') && !word(ib.ex, 'Signature'), ib.block || ib.err);

  // Finding 3: Event ID and the Windows event id after it are public identifiers: they stay and the block is copyable.
  for (const t of ['Logon failure, Event ID 4625, for SRV-QX-17', 'Seen on SRV-QX-17, Event ID 4688 and Event ID 4624']) {
    const got = await oneReport(page, { text: t, tok: 'srv-qx-17' });
    const ids = t.match(/Event ID \d+/g);
    check('Event IDs stay as written and the block is copyable: ' + t.slice(0, 36), !got.err && got.ok && ids.every(x => got.ex.includes(x)), got.ex || got.err || got.why);
  }

  // The third generator: no copyable block holds a value of the paste, no customer or site named with a kept word stays.
  const st = { blocks: 0, copyable: 0, ready: 0, leaky: [], cust: [0, 0], site: [0, 0], repo: [] };
  for (let seed = 1; seed <= 40; seed++) {
    const { text, truth, limit } = truthPaste3(seed);
    await page.evaluate(t => { mapping = new Map(); counters = {}; ignoreSet = new Set(); shapeOnlyPersons = new Set(); markPrefixesDirty(); rawInput.value = t; runSanitize(); }, text);
    const res = await page.evaluate(vals => {
      const out = outputArea.value, list = [];
      const toks = [...new Set([...mapping.values()].map(v => v.token))].filter(t => wholeValueRegex(t).test(out)).slice(0, 6);
      const readable = vals.filter(v => wholeValueRegex(v).test(out)).slice(0, 8);
      const take = ctx => { openReportPanel(ctx); const r = rpState.result || {}; list.push({ block: $('rpBlock').textContent, ok: !!(r.guard && r.guard.ok), rep: !!r.reproduces }); closeReportPanel(); };
      for (const t of toks) take({ kind: 'fp', token: t, pos: out.search(wholeValueRegex(t)) });
      for (const v of readable) take({ kind: 'leak', value: v, pos: wholeValueRegex(v).exec(out).index, expect: reportExpectGuess(v) });
      reportsTray = []; renderReportsTray();
      return list;
    }, Object.values(truth).concat([limit.cust, limit.site, limit.user]));
    for (const b of res) {
      st.blocks++;
      if (!b.ok) continue;
      st.copyable++; if (b.rep) st.ready++;
      const h = truthLeaks3(b.block, truth); if (h.length) st.leaky.push({ seed, h });
      const ls = b.block.split('\n'), ex = ls.slice(ls.findIndex(l => /^Synthetic example/.test(l)) + 1, -1).join('\n');
      if (text.includes(limit.cust) && (ex.includes('; user ') || ex.includes(' IT team'))) { st.cust[0]++; if (word(ex, G3_KEY[limit.cust])) st.cust[1]++; }
      if (/office team|building 4/.test(ex)) { st.site[0]++; if (word(ex, limit.site)) st.site[1]++; }
      const g = repoGuard(b.block); if (g.length) st.repo.push({ seed, g });
    }
  }
  console.log(`      ${st.blocks} blocks, ${st.copyable} copyable (${st.blocks - st.copyable} refused), ${st.ready} reproduce; leaky copyable: ${st.leaky.length}; customer kept ${st.cust[1]} of ${st.cust[0]}, site kept ${st.site[1]} of ${st.site[0]}`);
  check(`the third generator: no copyable block holds a value of the paste (${st.copyable} of ${st.blocks} blocks)`, st.leaky.length === 0 && st.copyable > 250, st.leaky.slice(0, 3));
  check(`the third generator: no customer or site named with a word the tool keeps stays (customer ${st.cust[1]} of ${st.cust[0]}, site ${st.site[1]} of ${st.site[0]})`, st.cust[0] > 20 && st.cust[1] === 0 && st.site[1] === 0);
  check(`the third generator: the guard refuses under 5% and 80% or more reproduce (${(100 * st.ready / st.blocks).toFixed(1)}% ready)`, (st.blocks - st.copyable) / st.blocks < 0.05 && st.ready / st.blocks >= 0.8);
  check('the third generator: every copyable block passes the repository\'s real-data guard as it is', st.repo.length === 0, st.repo.slice(0, 3));
  check('review round 3: no page errors', errors.length === 0, errors);
  await ctx.close();
}

// Release R18 item 0b (a report of 11 Nov 2026): the "Detector or field" line named the category stored on
// the case's row ("Custom (HOST)" read as "Watch List term (HOST)"), which can come from an earlier paste, a re-tag, a banner action or
// a Watch List term that is gone. When the example reproduces with no rule of the analyst, the block names what masks it there, and the
// row's category only as "first masked as …" when it differs; when it does not reproduce, it says the row's category is this case's.
async function part11(browser) {
  console.log('11. R18 item 0b: the detector line names what masks the value in the reproduction');
  const { ctx, page, errors } = await open(browser, TRIAL());
  const setWatch = w => page.evaluate(w => { $('customTerms').value = w; $('optCustom').checked = true; renderWatch(); }, w);
  const line = (b, k) => (String(b).split('\n').find(l => l.startsWith(k + ': ')) || '').slice(k.length + 2);

  await setWatch('srv-qx-17 = HOST');
  const a = await oneReport(page, { text: 'Seen on SRV-QX-17 at noon, then again on SRV-QX-17.', tok: 'srv-qx-17' });
  const aRow = await page.evaluate(() => (mapping.get('srv-qx-17') || {}).category);
  check('a Watch List term the shape detector also masks: the row\'s category is the Watch List\'s', /^Custom \(HOST\)$/.test(String(aRow)), aRow);
  check('…the block reproduces and names the detector of the reproduction, then "first masked as" the Watch List term',
    !a.err && a.rep && a.ok && line(a.block, 'Detector or field') === 'the token came from "Hostname" when the example runs with no rule of the analyst; first masked as "Watch List term (HOST)" in this case',
    a.block || a.err);
  check('…and the first line names the detector of the reproduction, not the Watch List', /^Sanitizer: false positive, "Hostname" \(HOST\), /.test(a.block), a.block.split('\n')[0]);

  await setWatch('');
  const b = await oneReport(page, { text: 'Seen on SRV-QX-17 at noon, then again on SRV-QX-17.', tok: 'srv-qx-17' });
  check('the same value with no Watch List: the detector is named once, with no "first masked as"',
    !b.err && b.rep && b.ok && line(b.block, 'Detector or field') === 'the token came from "Hostname" when the example runs with no rule of the analyst', b.block || b.err);

  // Naor's report: a date-stamped label masked as a host by a Watch List term. Since item 0 no detector masks it, so the example does
  // not reproduce, and the block says the row's category is this case's (remove the term in the Watch List tab).
  await setWatch('2023-05-05-kestrel-lantern-1 = HOST');
  const c = await oneReport(page, { text: 'Sample 2023-05-05-kestrel-lantern-1 was detonated in the sandbox.', tok: '2023-05-05-kestrel-lantern-1' });
  check('a value only the Watch List masks: does not reproduce, and the row\'s category is named as this case\'s',
    !c.err && !c.rep && line(c.block, 'Detector or field') === 'the token came from "Watch List term (HOST)" in this case; with no rule of the analyst the example is not masked that way'
      && /^Reproduces on [\d.]+: no: with no rule of the analyst the engine does not mask the example that way; the token came from a rule of the analyst$/m.test(c.block)
      && /^Value in the example: (?:19|20)\d\d-\d\d-\d\d-[a-z]+-[a-z]+-\d$/m.test(c.block) && !/kestrel|lantern/i.test(c.block), c.block || c.err);
  check('…the panel says the token came from the analyst\'s own rule, not that the look-alike changed the outcome',
    await page.evaluate(() => { const info = mapping.get('2023-05-05-kestrel-lantern-1'); const out = outputArea.value;
      openReportPanel({ kind: 'fp', token: info.token, pos: out.search(wholeValueRegex(info.token)) });
      const t = $('rpStatus').textContent; closeReportPanel(); return /the token came from your own rule/.test(t) && !/look-alike changed/.test(t); }));
  // The look-alike of a date-stamped label keeps a date head of the same form (a valid date), so the example keeps the class.
  const look = await page.evaluate(() => { const L = makeLookalikes(7, new Set()); return ['2023-05-05-kestrel-lantern-1', '20230505-kestrel-lantern-1', '2023-5-5-otter-rain-2'].map(v => L.value(v, 'HOST')); });
  check('the look-alike of a date-stamped label keeps a valid date head of the same form (dashes, compact, one digit) and replaces the words',
    /^(?:19|20)\d\d-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])-[a-z]+-[a-z]+-\d$/.test(look[0]) && /^(?:19|20)\d\d(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])-[a-z]+-[a-z]+-\d$/.test(look[1])
      && /^(?:19|20)\d\d-\d{1,2}-\d{1,2}-[a-z]+-[a-z]+-\d$/.test(look[2]) && !look.some(x => /kestrel|lantern|otter|rain/.test(x)), look);
  await setWatch('');

  // A value a detector masks and the analyst re-tagged: the row says the re-tag (a Watch List term); the reproduction masks it again.
  const d = await page.evaluate(() => {
    mapping = new Map(); counters = {}; ignoreSet = new Set(); shapeOnlyPersons = new Set(); markPrefixesDirty();
    rawInput.value = 'Contact jroe@contoso.example about SRV-QX-17.'; runSanitize();
    const info = mapping.get('jroe@contoso.example'); if (!info) return { err: 'no USER token: ' + outputArea.value };
    tmToken = info.token; tmRetag('USER');   // the same category, now held by the Watch List
    const again = mapping.get('jroe@contoso.example'); if (!again) return { err: 'lost after the re-tag' };
    const out = outputArea.value;
    openReportPanel({ kind: 'fp', token: again.token, pos: out.search(wholeValueRegex(again.token)) });
    const r = rpState.result || {}, block = $('rpBlock').textContent; closeReportPanel();
    return { row: again.category, block, rep: !!r.reproduces };
  });
  check('a re-tagged value: the row holds the re-tag, the block names the email detector of the reproduction and "first masked as" the term',
    !d.err && /^Custom \(USER\)$/.test(d.row) && d.rep && /^the token came from "User \(Email\)" when the example runs with no rule of the analyst; first masked as "Watch List term \(USER\)" in this case/.test(line(d.block, 'Detector or field')),
    d.err || { row: d.row, line: line(d.block, 'Detector or field') });
  await page.evaluate(() => { $('customTerms').value = ''; renderWatch(); reportsTray = []; renderReportsTray(); });
  check('R18 item 0b: no page errors', errors.length === 0, errors);
  await ctx.close();
}

// Independent review of 1.15.7: 1.15.7 as built said "the look-alike changed the outcome" and "Try another look-alike" for a token from a
// host name pattern and for one an earlier paste of the case gave (a Hostname field, then the value in prose; Naor's date-stamped label
// after a Hostname field), and "the token came from a rule of the analyst" for a Watch List term that is gone.
async function part12(browser) {
  console.log('12. Independent review of 1.15.7: why a token\'s example does not reproduce');
  const { ctx, page, errors } = await open(browser, TRIAL());
  const one = setup => page.evaluate(setup => {
    mapping = new Map(); counters = {}; ignoreSet = new Set(); shapeOnlyPersons = new Set(); markPrefixesDirty();
    $('customTerms').value = setup.watch || ''; $('optCustom').checked = true; renderWatch();
    $('hostPatterns').value = setup.hostPat || ''; $('customRegex').value = setup.regex || '';
    for (const t of setup.pastes) { rawInput.value = t; runSanitize(); }
    if (setup.dropWatch) { $('customTerms').value = ''; renderWatch(); rawInput.value = setup.pastes[setup.pastes.length - 1] + ' Again.'; runSanitize(); }
    const out = outputArea.value, info = mapping.get(setup.tok);
    if (!info) return { err: 'no token: ' + out };
    reportsTray = [];
    openReportPanel({ kind: 'fp', token: info.token, pos: out.search(wholeValueRegex(info.token)) });
    const r = rpState.result || {}, block = $('rpBlock').textContent, status = $('rpStatus').textContent;
    closeReportPanel(); openReportsTray();
    const tray = $('rptList').textContent; closeReportsTray();
    $('customTerms').value = ''; $('hostPatterns').value = ''; $('customRegex').value = ''; renderWatch();
    return { block, status, tray, rep: !!r.reproduces, ok: !!(r.guard && r.guard.ok), cause: r.cause };
  }, setup);
  const verdict = b => (String(b).split('\n').find(l => /^Reproduces on /.test(l)) || '').replace(/^Reproduces on [\d.]+: /, '');
  const CASE = 'no: the example is not masked that way with or without the analyst\'s rules; the token came from this case (an earlier paste or action of the case gave the value its token)';
  const RULE = 'no: with no rule of the analyst the engine does not mask the example that way; the token came from a rule of the analyst';
  const VALUES = ['lanternbox', 'kestrel', 'lantern'];
  const clean = x => strictLeaks(x.block, VALUES).length === 0 && !/lanternbox|kestrel/i.test(x.block);

  const a = await one({ pastes: ['Hostname: lanternbox', 'Seen on lanternbox at noon.'], tok: 'lanternbox' });
  check('a token an earlier paste of the case gave (a Hostname field, then prose): the verdict names this case, not the look-alike',
    !a.err && !a.rep && a.ok && a.cause === 'case' && verdict(a.block) === CASE && clean(a), a.err || { v: verdict(a.block), cause: a.cause });
  check('…the panel says the token came from this case and how to report it, not "Try another look-alike"; the tray says so too',
    /the token came from this case/.test(a.status) && /◀/.test(a.status) && !/look-alike changed|Try another look-alike/.test(a.status)
      && /the token came from an earlier paste of this case/.test(a.tray) && !/look-alike changed/.test(a.tray), { status: a.status, tray: a.tray });

  const d = await one({ pastes: ['Hostname: 2023-05-05-kestrel-lantern-1', 'Sample 2023-05-05-kestrel-lantern-1 was detonated in the sandbox.'], tok: '2023-05-05-kestrel-lantern-1' });
  check('Naor\'s date-stamped label masked because an earlier paste had it in a Hostname field: this case, never a real value',
    !d.err && !d.rep && d.ok && d.cause === 'case' && verdict(d.block) === CASE && clean(d), d.err || { v: verdict(d.block), cause: d.cause });

  const g = await one({ pastes: ['User Name: lanternbox', 'Seen on lanternbox at noon.'], tok: 'lanternbox' });
  check('an earlier paste\'s field of another category (User Name): this case', !g.err && !g.rep && g.ok && g.cause === 'case' && clean(g), g.err || verdict(g.block));

  const w2 = await one({ watch: 'lanternbox = HOST', pastes: ['Seen on lanternbox at noon.'], dropWatch: true, tok: 'lanternbox' });
  check('a Watch List term that is gone: the row still says the term, the verdict names this case, not a rule of the analyst',
    !w2.err && !w2.rep && w2.ok && w2.cause === 'case' && verdict(w2.block) === CASE && /first masked as|Watch List term \(HOST\)" in this case/.test(w2.block) && clean(w2),
    w2.err || { v: verdict(w2.block), cause: w2.cause });

  const b = await one({ hostPat: 'lantern', pastes: ['Seen on lanternbox9 at noon.'], tok: 'lanternbox9' });
  check('a token from a host name pattern (Pro): a rule of the analyst, and the panel names host name patterns',
    !b.err && !b.rep && b.ok && b.cause === 'rule' && verdict(b.block) === RULE && /host name pattern/.test(b.status) && clean(b), b.err || { v: verdict(b.block), cause: b.cause, status: b.status });

  const w = await one({ watch: 'lanternbox = HOST', pastes: ['Seen on lanternbox at noon.'], tok: 'lanternbox' });
  const c = await one({ regex: 'lanternbox\\d => HOST', pastes: ['Seen on lanternbox9 at noon.'], tok: 'lanternbox9' });
  check('a Watch List term and a custom pattern that are still there: a rule of the analyst, as in 1.15.7',
    !w.err && !c.err && verdict(w.block) === RULE && verdict(c.block) === RULE && /your own rule/.test(w.status) && /your own rule/.test(c.status) && clean(w) && clean(c), { w: w.err || verdict(w.block), c: c.err || verdict(c.block) });

  const r = await one({ pastes: ['Hostname: srv-qx-17 at noon'], tok: 'srv-qx-17' });
  check('a token that reproduces: "yes", no cause', !r.err && r.rep && r.ok && r.cause == null && verdict(r.block) === 'yes', r.err || verdict(r.block));

  check('independent review of 1.15.7: no page errors', errors.length === 0, errors);
  await ctx.close();
}

(async () => {
  const served = await serveBuild(file);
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
