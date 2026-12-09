#!/usr/bin/env node
'use strict';
// 1.15.30, the Mistakes list and the leak panel of the 7 Dec 2026 brief (Naor, 7 Dec 2026: "a clear list of where it errs, over-masking
// and misses, and at the end export one report"; kept after the tab closes, approved), in a real page:
//   1. the token menu: "Should not be masked" (an entry, the token readable, one Undo) and "… and the N other" (one entry for all);
//   2. a re-tag is a "Wrong type" entry;
//   3. the leak panel: Mask everywhere and Mask selected are "Missed" entries, Not a leak a "False alarm"; Undo takes each off;
//      a partial watch-term match (the analyst's own term) is not an entry;
//   4. the 7 Dec brief: a count per value and per group, "Select all" (ticks only) and "Not a leak for all" (one Undo), the list
//      folds once every row of the paste is decided;
//   5. Report a miss: a report in the tray is on the list, Remove in the tray takes it off;
//   6. storage: kept under "Remember on this browser" only, no value of a case in it (synthetic blocks; a word of a false alarm only
//      when the analyst ticks it, and then only in the export), gone when Remember is turned off; back after a reload;
//   7. the report: Export report (.txt) and Copy report, the guard on every block, the word asked about first, Clear list with Undo.
// Synthetic data only (fictional names, documentation IPs, example domains).
//   node tests/mistakes.test.js [build.html]
const { chromium } = require('playwright');
const { serveBuild } = require('./harness');

const file = process.argv.slice(2).find(a => !a.startsWith('--')) || 'src/pwa/app/index.html';
let URL = '';

let pass = 0, fail = 0;
function check(label, ok, detail) {
  if (ok) { pass++; console.log('  ok   ' + label); }
  else { fail++; console.log('  FAIL ' + label + (detail !== undefined ? '  -> ' + JSON.stringify(detail).slice(0, 600) : '')); }
}
const REMEMBER = { sanitizer_trial_v1: JSON.stringify({ start: Date.now() }) };

async function open(browser, init = {}, ctxIn) {
  const ctx = ctxIn || await browser.newContext({ viewport: { width: 1400, height: 900 }, serviceWorkers: 'block', acceptDownloads: true });
  if (!ctxIn) {
    await ctx.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: URL.replace(/\/app\/.*$/, '') });
    await ctx.addInitScript(init => {
      try {
        const seed = Object.assign({ sanitizer_onboarded_v1: '1', sanitizer_trial_end_note: '1', sanitizer_install_prompt_seen_v1: '1', sanitizer_tips_off: '1', sanitizer_tip_select_v1: '1' }, init);
        for (const [k, v] of Object.entries(seed)) if (localStorage.getItem(k) === null) localStorage.setItem(k, v);
      } catch (e) {}
    }, init);
  }
  const page = await ctx.newPage();
  const errors = [];
  page.on('pageerror', e => errors.push(String(e)));
  page.on('dialog', async d => { try { await d.accept(); } catch (e) {} });
  await page.goto(URL);
  await page.waitForFunction(() => typeof sanitize === 'function' && typeof renderMistakes === 'function');
  await page.evaluate(() => { try { _orgNudgeShown = true; } catch (e) {} });
  return { ctx, page, errors };
}
async function paste(page, text) {
  await page.evaluate(t => { document.getElementById('rawInput').value = t; }, text);
  await page.click('#btnSanitize');
  await page.waitForFunction(() => document.getElementById('outputArea').value.trim().length > 0);
}
const openList = async page => { if (!(await page.$eval('#leakBanner .lk-detail', e => !e.hidden))) await page.click('#leakBanner .lk-toggle'); };
const entries = page => page.evaluate(() => mistakes.map(e => ({ id: e.id, kind: e.kind, source: e.source, summary: e.summary, block: e.block, nl: e.nl, word: e.word })));
const visible = (page, sel) => page.$eval(sel, e => !e.hidden && !!(e.offsetWidth || e.offsetHeight)).catch(() => false);
async function highlight(page) { await page.evaluate(() => { if (!diffMode) $('btnHighlight').click(); refreshHighlight(); }); }
async function tokenMenu(page, tok) { await highlight(page); await page.click(`#outHighlight mark[data-token="${tok}"]`, { button: 'right' }); }
const clip = page => page.evaluate(() => navigator.clipboard.readText());

// The values of the cases below: none may ever be in storage or in a report.
const REAL = ['Ksenia', 'Elmwood', 'Brookside', 'Deepika', '198.51.100.41', '198.51.100.42', '198.51.100.43', 'treyr3srv195', 'pending.review', 'Alphaview', 'Bravoview'];
const holdsReal = (text, extra = []) => REAL.concat(extra).filter(v => String(text).toLowerCase().includes(v.toLowerCase()));

async function tokenActions(browser) {
  console.log('1. The token menu: Should not be masked, and the other tokens of the category');
  const { ctx, page, errors } = await open(browser);
  check('no Mistakes button while the list is empty', !(await visible(page, '#btnMistakes')));
  await page.evaluate(() => { document.getElementById('optIpExt').checked = true; });   // documentation addresses are external
  await paste(page, 'Hosts 198.51.100.41, 198.51.100.42 and 198.51.100.43 were isolated after the alert.');
  const toks = await page.evaluate(() => ['198.51.100.41', '198.51.100.42', '198.51.100.43'].map(v => (mapping.get(v) || {}).token));
  check('three IP tokens of one category', toks.every(t => /^IP_EXT_\d+$/.test(t || '')), toks);
  await tokenMenu(page, toks[0]);
  check('the menu offers "Should not be masked"', await visible(page, '#tokenMenu [data-act="notmasked"]'));
  const allTxt = await page.$eval('#tmNmAll', e => e.hidden ? '' : e.textContent);
  check('…and "… and the 2 other" tokens of its category', /and the 2 other .* tokens$/.test(allTxt), allTxt);
  await page.click('#tokenMenu [data-act="notmasked"]');
  await page.waitForFunction(() => document.getElementById('outputArea').value.includes('198.51.100.41'));
  let es = await entries(page);
  check('one entry, kind "Should not be masked", from the token menu', es.length === 1 && es[0].kind === 'fp' && /Should not be masked/.test(es[0].source), es);
  check('the token is readable again (as Un-mask)', await page.evaluate(() => !mapping.has('198.51.100.41') && ignoreSet.has('198.51.100.41')));
  check('the entry\'s block is synthetic: no value of the case', es[0].block && !holdsReal(es[0].block).length, holdsReal(es[0].block || ''));
  check('the Mistakes button shows 1', await visible(page, '#btnMistakes') && (await page.$eval('#mkCount', e => e.textContent)) === '1');
  check('the toast has Undo', await page.$eval('#toast', t => /Mistakes list/.test(t.textContent) && !!t.querySelector('button')), await page.$eval('#toast', t => t.textContent));
  await page.click('#toast button');
  await page.waitForFunction(() => !document.getElementById('outputArea').value.includes('198.51.100.41'));
  check('Undo: masked again and off the list', await page.evaluate(() => mistakes.length === 0 && mapping.has('198.51.100.41') && !ignoreSet.has('198.51.100.41')));
  check('…and Ctrl+Z has nothing of it left to undo', await page.evaluate(() => !undoStack.some(u => u.key === '198.51.100.41')));
  // Ctrl+Z, as the toast says, takes the entry off too (independent review of 1.15.30).
  await tokenMenu(page, toks[0]);
  await page.click('#tokenMenu [data-act="notmasked"]');
  await page.waitForFunction(() => document.getElementById('outputArea').value.includes('198.51.100.41'));
  check('Should not be masked again: on the list', await page.evaluate(() => mistakes.length === 1));
  await page.evaluate(() => document.activeElement && document.activeElement.blur());
  await page.keyboard.press('Control+z');
  await page.waitForFunction(() => !document.getElementById('outputArea').value.includes('198.51.100.41'));
  check('Ctrl+Z masks it again and takes the entry off', await page.evaluate(() => mistakes.length === 0 && mapping.has('198.51.100.41')));
  // All of the category.
  await tokenMenu(page, toks[1]);
  await page.click('#tmNmAll');
  await page.waitForFunction(() => ['198.51.100.41', '198.51.100.42', '198.51.100.43'].every(v => document.getElementById('outputArea').value.includes(v)));
  es = await entries(page);
  check('"… and the 2 other": all three readable, one entry that says so', es.length === 1 && /and 2 more tokens of/.test(es[0].summary) && /Same output: 2 more tokens/.test(es[0].block), es);
  await page.click('#toast button');
  await page.waitForFunction(() => !/198\.51\.100\.4/.test(document.getElementById('outputArea').value));
  check('one Undo masks all three again and takes the entry off', await page.evaluate(() => mistakes.length === 0 && ['198.51.100.41', '198.51.100.42', '198.51.100.43'].every(v => mapping.has(v))));
  // A re-tag.
  await tokenMenu(page, toks[2]);
  await page.click('#tokenMenu [data-recat="HOST"]').catch(async () => { await page.evaluate(() => tmRetag('HOST')); });
  await page.waitForTimeout(300);
  es = await entries(page);
  check('a re-tag: a "Wrong type" entry', es.length === 1 && es[0].kind === 'type' && /Re-tag as HOST/.test(es[0].source) && !holdsReal(es[0].block || '').length, es);
  // A custom Watch List prefix is never named in an entry (independent review of 1.15.30).
  await page.evaluate(() => { document.getElementById('customTerms').value = 'Alphaview = ZORGCO\nBravoview = ZORGCO'; document.getElementById('optCustom').checked = true; renderWatch(); });
  await paste(page, 'Ticket moved from Alphaview to Bravoview by the queue.');
  const ztok = await page.evaluate(() => (mapping.get('alphaview') || {}).token);
  await tokenMenu(page, ztok);
  await page.click('#tmNmAll');
  await page.waitForTimeout(400);
  const zs = await entries(page);
  const z = zs.find(e => /more token/.test(e.summary || ''));
  check('"… and the other" on a custom prefix: the entry does not name the prefix', !!z && !/ZORGCO/.test(z.summary + z.block) && /custom Watch List category/.test(z.summary), z);
  check('token menu: no page errors', errors.length === 0, errors);
  await ctx.close();
}

async function leakPanel(browser) {
  console.log('2. The leak panel: Mask everywhere, Mask selected, Not a leak, the 7 Dec brief');
  const { ctx, page, errors } = await open(browser);
  const INPUT = 'Please ask Ksenia to reset the password.\nKsenia said the account was used from the Elmwood office.';
  await paste(page, INPUT);
  await page.waitForFunction(() => !document.getElementById('leakBanner').hidden);
  await openList(page);
  const times = await page.$eval('#leakBanner', e => { const r = [...e.querySelectorAll('.lk-row')].find(x => /Ksenia/.test(x.querySelector('.lk-val').textContent)); return r && r.querySelector('.lk-times') ? r.querySelector('.lk-times').textContent : ''; });
  check('a value twice in the output shows ×2', times === '×2', times);
  check('each group names its count', await page.$$eval('#leakBanner .lk-gcount', c => c.length >= 2 && c.every(x => /^\d+$/.test(x.textContent))));
  check('the panel has a Mistakes tab', await page.$eval('#leakBanner', e => !!e.querySelector('.lk-tab[data-tab="mistakes"]')));
  await page.click('#leakBanner .lk-pair:has(.lk-val:text-is("Ksenia")) .lk-mask');
  await page.waitForFunction(() => !/Ksenia/.test(document.getElementById('outputArea').value));
  await page.waitForFunction(() => mistakes.length === 1, null, { timeout: 8000 }).catch(() => {});
  let es = await entries(page);
  check('Mask everywhere: a "Missed" entry, built from the output before it', es.length === 1 && es[0].kind === 'leak' && /Mask everywhere/.test(es[0].source), es);
  check('…its block is synthetic', es[0] && es[0].block && !holdsReal(es[0].block).length, es[0] && holdsReal(es[0].block || ''));
  await page.click('#leakBanner .lk-pair:has(.lk-val:text-is("Ksenia")) .lk-undo');
  await page.waitForFunction(() => /Ksenia/.test(document.getElementById('outputArea').value));
  check('its Undo takes it off the list', await page.evaluate(() => mistakes.length === 0));
  // Undo before the entry is built: never added.
  await page.evaluate(() => { redactLeakValue('Ksenia', 'NAME', 'likely name'); leakPaste.done.get('ksenia').undo(); });
  await page.waitForTimeout(600);
  check('an Undo before the entry is built: it never comes', await page.evaluate(() => mistakes.length === 0));
  // Not a leak.
  await openList(page);
  await page.click('#leakBanner .lk-pair:has(.lk-val:text-is("Elmwood")) .lk-notleak');
  es = await entries(page);
  check('Not a leak: a "False alarm" entry tied to the Not a leak list', es.length === 1 && es[0].kind === 'alarm' && es[0].nl && !es[0].word, es);
  check('…its block names the list and the shape, never the word', /false alarm in the leak panel/.test(es[0].block) && /Value shape: one word, 7 letters, capitalised/.test(es[0].block) && !/Elmwood/i.test(es[0].block), es[0].block);
  await page.click('#leakBanner .lk-pair:has(.lk-val:text-is("Elmwood")) .lk-undo');
  check('its Undo takes it off the list', await page.evaluate(() => mistakes.length === 0));
  // Collapse once all is decided.
  await openList(page);
  await page.click('#leakBanner .lk-pair:has(.lk-val:text-is("Elmwood")) .lk-notleak');
  check('one row still open: the list stays open', await page.$eval('#leakBanner .lk-detail', e => !e.hidden));
  await page.click('#leakBanner .lk-pair:has(.lk-val:text-is("Ksenia")) .lk-notleak');
  check('every row decided: the list folds to its top line', await page.$eval('#leakBanner .lk-detail', e => e.hidden) && await page.$eval('#leakBanner', e => !e.hidden));
  await page.evaluate(() => { for (const it of notLeakItems.slice()) unmarkNotLeak(it.value, false); });
  check('Remove in the Not a leak list takes the false alarms off too', await page.evaluate(() => mistakes.length === 0));
  // Bulk: Select all ticks only; Not a leak for all, one Undo.
  await paste(page, 'Please ask Ksenia to reset it. Please ask Deepika to check it. Thanks, Brookside team');
  await openList(page);
  const grp = await page.$$eval('#leakBanner .lk-grp', gs => gs.map(g => ({ lbl: g.querySelector('.lk-lbl').textContent, sel: (g.querySelector('.lk-gsel') || {}).textContent || '', nl: (g.querySelector('.lk-gnl') || {}).textContent || '' })));
  const names = grp.find(g => /likely name/.test(g.lbl));
  check('a group of two names: "Select all 2" and "Not a leak for all 2"', names && names.sel === 'Select all 2' && names.nl === 'Not a leak for all 2', grp);
  await page.click('#leakBanner .lk-grp:has(.lk-lbl:text-matches("likely name")) .lk-gsel');
  const ticked = await page.evaluate(() => ({ n: leakSelected.size, out: outputArea.value }));
  check('Select all ticks the rows and changes nothing else', ticked.n === 2 && /Ksenia/.test(ticked.out) && /Deepika/.test(ticked.out), ticked);
  check('…Mask selected names the count', /Mask selected \(2\)/.test(await page.$eval('#leakBanner .lk-masksel', b => b.textContent)));
  await page.click('#leakBanner .lk-masksel');
  await page.click('#leakBanner .lk-confirm-yes');
  await page.waitForFunction(() => !/Ksenia|Deepika/.test(document.getElementById('outputArea').value));
  await page.waitForFunction(() => mistakes.length === 2, null, { timeout: 8000 }).catch(() => {});
  es = await entries(page);
  check('Mask selected: one "Missed" entry per value', es.length === 2 && es.every(e => e.kind === 'leak'), es.map(e => e.kind));
  await page.click('#toast button');
  await page.waitForFunction(() => /Ksenia/.test(document.getElementById('outputArea').value));
  check('its Undo takes both off', await page.evaluate(() => mistakes.length === 0));
  await openList(page);
  await page.click('#leakBanner .lk-grp:has(.lk-lbl:text-matches("likely name")) .lk-gnl');
  es = await entries(page);
  check('Not a leak for all: both on the Not a leak list, one entry each, the output unchanged',
    es.length === 2 && es.every(e => e.kind === 'alarm') && await page.evaluate(() => notLeakItems.length === 2 && /Ksenia/.test(outputArea.value)), es);
  await page.click('#toast button');
  check('one Undo takes both back', await page.evaluate(() => notLeakItems.length === 0 && mistakes.length === 0));
  await openList(page);
  await page.click('#leakBanner .lk-grp:has(.lk-lbl:text-matches("likely name")) .lk-gnl');
  const ats = await page.evaluate(() => notLeakItems.map(x => x.at));
  check('each value marked in one go has its own time (the link to its entry)', new Set(ats).size === ats.length && ats.length === 2, ats);
  await openList(page);   // every row decided: the list folded
  await page.click('#leakBanner .lk-pair:has(.lk-val:text-is("Deepika")) .lk-undo');
  const left = await page.evaluate(() => mistakes.map(e => mistakeWord(e)));
  check('the Undo of one row takes off its own entry only', left.length === 1 && left[0] === 'Ksenia', left);
  await page.evaluate(() => { for (const it of notLeakItems.slice()) unmarkNotLeak(it.value, false); });
  // A partial watch-term match is the analyst's own term: no entry.
  await page.evaluate(() => { document.getElementById('customTerms').value = 'IR = ORG'; renderWatch(); });
  await paste(page, 'The IRsoc queue took it.');
  await page.evaluate(() => { const g = leakPaste.groups.find(x => x.label === LEAK_LOW_LABEL); if (g) redactLeakValue(g.values[0], g.prefix, g.label); });
  await page.waitForTimeout(600);
  check('Mask everywhere on a partial watch-term match: no entry', await page.evaluate(() => mistakes.length === 0));
  check('leak panel: no page errors', errors.length === 0, errors);
  await ctx.close();
}

async function reportsAndStorage(browser) {
  console.log('3. Report a miss, storage, the report');
  const { ctx, page, errors } = await open(browser, REMEMBER);
  await page.evaluate(() => { const c = document.getElementById('chkRemember'); if (!c.checked) { c.checked = true; c.dispatchEvent(new Event('change')); } });
  await paste(page, 'Please ask Ksenia to reset the password.\nThe account was used from the Elmwood office.\nUser: pending.review');
  // Report a miss on a readable value: in the tray and on the list.
  await page.evaluate(() => openReportPanel({ kind: 'leak', value: 'Elmwood', pos: outputArea.value.indexOf('Elmwood'), expect: 'GEO' }));
  await page.waitForFunction(() => reportsTray.length === 1);
  let es = await entries(page);
  check('a report of Report a miss is on the list', es.length === 1 && es[0].source === 'Report a miss' && es[0].kind === 'leak', es);
  await page.evaluate(() => { rpState.seed++; rebuildReport(); });
  check('…the same entry when it is rewritten', (await entries(page)).length === 1);
  await page.evaluate(() => closeReportPanel());
  await page.evaluate(() => { openReportsTray(); });
  await page.click('#rptTray [data-rpt-remove]');
  check('Remove in the tray takes it off the list', (await entries(page)).length === 0);
  // Three entries: a miss, a false alarm, a false positive.
  await page.evaluate(() => openReportPanel({ kind: 'leak', value: 'Elmwood', pos: outputArea.value.indexOf('Elmwood'), expect: 'GEO' }));
  await page.evaluate(() => closeReportPanel());
  await openList(page);
  await page.click('#leakBanner .lk-pair:has(.lk-val:text-is("Ksenia")) .lk-notleak');
  const tok = await page.evaluate(() => { for (const [k, v] of mapping) if (v.prefix === 'USER' || v.prefix === 'NAME') return v.token; return [...mapping.values()][0].token; });
  await tokenMenu(page, tok);
  await page.click('#tokenMenu [data-act="notmasked"]');
  await page.waitForTimeout(300);
  es = await entries(page);
  check('three entries: a miss, a false alarm, a false positive', es.length === 3 && ['leak', 'alarm', 'fp'].every(k => es.some(e => e.kind === k)), es.map(e => e.kind));
  const stored = await page.evaluate(() => localStorage.getItem('sanitizer_mistakes_v1') || '');
  check('kept under Remember on this browser (sanitizer_mistakes_v1)', /"v":1/.test(stored) && JSON.parse(stored).items.length === 3, stored.slice(0, 200));
  check('no value of the case in storage', !holdsReal(stored).length, holdsReal(stored));
  // The list panel.
  await page.click('#btnMistakes');
  check('the Mistakes panel lists them, newest first, with the value as this tab saw it', await page.$$eval('#mkBody .mk-row', rs => rs.length === 3) && await page.$eval('#mkBody', b => /Ksenia/.test(b.textContent) && /Elmwood/.test(b.textContent)));
  // Export with the word left out.
  // Clicked through the page, as the other download tests do (headless Chromium drops the first download of a trusted click there).
  let dl = page.waitForEvent('download', { timeout: 5000 }).catch(() => null);
  await page.evaluate(() => document.querySelector('#mkBody .mk-export').click());
  let d = await dl;
  let txt = d ? require('fs').readFileSync(await d.path(), 'utf8') : '';
  check('Export report (.txt): one file, named by the day', !!d && /^data-sanitizer-mistakes-\d{4}-\d{2}-\d{2}\.txt$/.test(d.suggestedFilename()), d && d.suggestedFilename());
  check('…its head and the three blocks', /^Data Sanitizer mistakes report/.test(txt) && /Mistakes: 3\b/.test(txt) && (txt.match(/^Sanitizer: /mg) || []).length === 3, txt.slice(0, 400));
  check('…no value of the case, and the false alarm\'s word left out', !holdsReal(txt).length && /Word: left out/.test(txt), holdsReal(txt));
  // Tick the word: asked first, then in the report.
  await page.check('#mkBody .mk-word');
  await page.click('#mkBody .mk-export');
  check('a ticked word: the export asks first and names it', await page.$eval('#mkBody .mk-confirm', c => /Ksenia/.test(c.textContent)).catch(() => false));
  dl = page.waitForEvent('download', { timeout: 5000 }).catch(() => null);
  await page.evaluate(() => document.querySelector('#mkBody .mk-confirm-yes').click());
  d = await dl;
  txt = d ? require('fs').readFileSync(await d.path(), 'utf8') : '';
  check('…then the word is in the report, marked as the analyst\'s', /Word: Ksenia \(included by the analyst\)/.test(txt) && !holdsReal(txt, []).filter(v => v !== 'Ksenia').length, txt.slice(-300));
  check('…and still never in storage', !holdsReal(await page.evaluate(() => localStorage.getItem('sanitizer_mistakes_v1') || '')).length);
  // A word ticked after the question is not in the export (independent review of 1.15.30).
  check('only the words listed in the question go in', await page.evaluate(() => { const r = mistakesReportText(new Set()); return /Word: left out/.test(r.text) && !/Word: Ksenia/.test(r.text); }));
  await page.click('#mkBody .mk-export');
  check('…the question is up', await page.$('#mkBody .mk-confirm') !== null);
  await page.uncheck('#mkBody .mk-word');
  check('…and a tick changed under it takes the question away', await page.$('#mkBody .mk-confirm') === null);
  // Copy report.
  await page.evaluate(() => navigator.clipboard.writeText('before'));
  await page.click('#mkBody .mk-copy');
  await page.waitForTimeout(200);
  const c = await clip(page);
  check('Copy report: the same report on the clipboard', /^Data Sanitizer mistakes report/.test(c) && !holdsReal(c).length);
  // The guard: a block that holds a value of the open case is left out of the report.
  await page.evaluate(() => { mistakes.push({ id: 'mistake-test', at: Date.now(), kind: 'leak', source: 'test', version: APP_VERSION, reproduces: true, block: 'Sanitizer: a test block\nLine: Elmwood office', summary: 'Missed: a test' }); });
  const r = await page.evaluate(() => mistakesReportText());
  check('the guard leaves out a block with a value of the open case', r.n === 3 && r.left === 1 && !/Elmwood/.test(r.text), r);
  await page.evaluate(() => { mistakes = mistakes.filter(e => e.id !== 'mistake-test'); mistakesSave(); renderMistakes(); });
  // After a reload: the list is back; values seen in the tab are not (but a false alarm's word is, from the Not a leak list).
  await page.reload();
  await page.waitForFunction(() => typeof renderMistakes === 'function');
  check('after a reload the list is back (3)', await page.evaluate(() => mistakes.length === 3) && (await page.$eval('#mkCount', e => e.textContent)) === '3');
  await page.click('#btnMistakes');
  const body = await page.$eval('#mkBody', b => b.textContent);
  check('…the false alarm\'s word from the Not a leak list, no other value', /Ksenia/.test(body) && !/Elmwood/.test(body), body.slice(0, 300));
  // Esc closes the panel; Clear list asks, then Undo brings it back.
  await page.keyboard.press('Escape');
  check('Esc closes the Mistakes panel', !(await visible(page, '#mkPanel')));
  await page.click('#btnMistakes');
  await page.click('#mkBody .mk-clear');
  await page.click('#mkBody .mk-clear-yes');
  check('Clear list (after its question) empties it', await page.evaluate(() => mistakes.length === 0 && JSON.parse(localStorage.getItem('sanitizer_mistakes_v1')).items.length === 0));
  await page.click('#toast button');
  check('…and Undo brings it back', await page.evaluate(() => mistakes.length === 3));
  // Remember off: the stored list goes; the list stays in this tab.
  await page.evaluate(() => { const c = document.getElementById('chkRemember'); c.checked = false; c.dispatchEvent(new Event('change')); });
  check('Remember off: nothing stored, the list stays in this tab', await page.evaluate(() => localStorage.getItem('sanitizer_mistakes_v1') === null && mistakes.length === 3));
  await page.evaluate(() => mistakeRemove(mistakes[0].id));
  check('…and a change is not stored', await page.evaluate(() => localStorage.getItem('sanitizer_mistakes_v1') === null));
  check('reports and storage: no page errors', errors.length === 0, errors);
  await ctx.close();
}

async function cancelRun(browser) {
  console.log('5. A big paste: a cancelled re-run takes the entry off too');
  const { ctx, page, errors } = await open(browser);
  const lines = ['Please ask Ksenia to reset the password.'];
  for (let i = 0; i < 2200; i++) lines.push('Event ' + i + ' processed on queue 7 with status ok.');
  await page.evaluate(t => { document.getElementById('rawInput').value = t; }, lines.join('\n'));
  await page.click('#btnSanitize');
  await page.waitForFunction(() => document.getElementById('outputArea').value.trim().length > 0 && !engineJob && !engineFinishing, null, { timeout: 60000 });
  const r = await page.evaluate(async () => {
    redactLeakValue('Ksenia', 'NAME', 'likely name');
    const busy = !!engineJob;
    cancelEngineRun();
    await new Promise(res => setTimeout(res, 1500));
    return { busy, watch: document.getElementById('customTerms').value, readable: /Ksenia/.test(outputArea.value), n: mistakes.length };
  });
  check('Mask everywhere on a big paste, then Cancel: nothing changed and no entry', r.busy && !/Ksenia/.test(r.watch) && r.readable && r.n === 0, r);
  check('cancel: no page errors', errors.length === 0, errors);
  await ctx.close();
}

async function leakTab(browser) {
  console.log('4. The leak panel\'s Mistakes tab');
  const { ctx, page, errors } = await open(browser);
  await paste(page, 'Please ask Ksenia to reset the password.\nThe account was used from the Elmwood office.');
  await openList(page);
  await page.click('#leakBanner .lk-pair:has(.lk-val:text-is("Elmwood")) .lk-notleak');
  await page.click('#leakBanner .lk-tab[data-tab="mistakes"]');
  check('the tab counts and lists the entries', await page.$eval('#leakBanner .lk-tab[data-tab="mistakes"] .count', e => e.textContent === '1') && await page.$$eval('#leakBanner .lk-mk .mk-row', r => r.length === 1));
  check('…with Export report', await visible(page, '#leakBanner .lk-mk .mk-export'));
  await page.click('#leakBanner .lk-mk .mk-remove');
  check('Remove there takes it off', await page.evaluate(() => mistakes.length === 0));
  check('Remember is on by default: the stored list follows (empty now)', await page.evaluate(() => document.getElementById('chkRemember').checked && JSON.parse(localStorage.getItem('sanitizer_mistakes_v1')).items.length === 0));
  check('leak tab: no page errors', errors.length === 0, errors);
  await ctx.close();
}

(async () => {
  const server = await serveBuild(file);
  URL = server.url;
  const browser = await chromium.launch();
  try {
    await tokenActions(browser);
    await leakPanel(browser);
    await reportsAndStorage(browser);
    await leakTab(browser);
    await cancelRun(browser);
  } catch (e) { fail++; console.log('  FAIL (threw) ' + (e && e.stack || e)); }
  await browser.close();
  await server.close();
  console.log('\nTOTAL ' + pass + '/' + (pass + fail) + ' passed');
  process.exit(fail ? 1 : 0);
})();
