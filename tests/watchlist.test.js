#!/usr/bin/env node
'use strict';
// Watch List tab: the Filter box and Clear all. Loads a real build in headless Chromium and
// drives the real controls. Synthetic data only (fictional company names).
//   node tests/watchlist.test.js [build.html] [--stub-chrome]
// The Watch List is the analyst's permanent list. Mappings belong to the open case, so
// Clear all must empty the list and leave the case's tokens and output exactly as they were.
const { openBuild } = require('./harness');

const file = process.argv.slice(2).find(a => !a.startsWith('--')) || 'src/pwa/app/index.html';
const stubChrome = process.argv.includes('--stub-chrome');

const TERMS = [['Contoso', 'ORG'], ['Fabrikam', 'ORG'], ['Project Falcon', 'PROJECT'], ['Northwind', 'TERM']];
const LOG = [
  '2026-11-05T10:00:00Z Contoso VPN login user=jane.demo@example.com src=203.0.113.50',
  '2026-11-05T10:01:00Z Fabrikam portal access for Project Falcon by jane.demo@example.com',
  '2026-11-05T10:02:00Z Northwind sync finished',
  '2026-11-05T10:03:00Z Contoso VPN logout user=jane.demo@example.com',
].join('\n');

let pass = 0, fail = 0;
function check(label, ok, detail) {
  if (ok) { pass++; console.log('  ok   ' + label); }
  else { fail++; console.log('  FAIL ' + label + (detail !== undefined ? '  -> ' + JSON.stringify(detail) : '')); }
}

const rows = page => page.$$eval('#watchBody tr:not(.empty-row)', trs => trs.map(tr => tr.querySelector('td.orig').textContent.replace(/\s*⚠$/, '').trim()));
const emptyRow = page => page.$eval('#watchBody', b => { const r = b.querySelector('tr.empty-row'); return r ? r.textContent.trim() : ''; });
const termCount = page => page.evaluate(() => watchTermCount());
const filterCount = page => page.$eval('#watchFilterCount', e => e.textContent.trim());
const toastText = page => page.$eval('#toast', t => t.classList.contains('show') ? t.textContent : '');

async function setFilter(page, v) {
  await page.fill('#watchFilter', v);
  await page.dispatchEvent('#watchFilter', 'input');
}

(async () => {
  const { browser, page, errors } = await openBuild(file, { stubChrome, skipTour: true });
  await page.setViewportSize({ width: 1400, height: 900 });
  let dialogs = 0, answer = true;
  page.on('dialog', d => { dialogs++; answer ? d.accept() : d.dismiss(); });
  try {
    await page.click('#tabWatch');
    for (const [term, cat] of TERMS) {
      await page.fill('#watchInput', term);
      await page.selectOption('#watchCat', cat);
      await page.click('#btnWatchAdd');
    }
    check('four terms added', (await termCount(page)) === 4, await termCount(page));
    check('controls exist', await page.evaluate(() => !!document.getElementById('watchFilter') && !!document.getElementById('btnWatchClear')));

    console.log('Filter');
    await setFilter(page, 'conto');
    check('"conto" shows one row', JSON.stringify(await rows(page)) === '["Contoso"]', await rows(page));
    check('count says 1 of 4', (await filterCount(page)) === '1 of 4', await filterCount(page));
    await setFilter(page, 'FALCON');
    check('match ignores letter case', JSON.stringify(await rows(page)) === '["Project Falcon"]', await rows(page));
    await setFilter(page, 'org');
    check('category matches too (Org)', (await rows(page)).length === 2, await rows(page));
    await setFilter(page, 'zzz');
    check('no match: no rows', (await rows(page)).length === 0, await rows(page));
    check('no match: says so', /No terms match/.test(await emptyRow(page)), await emptyRow(page));
    check('no match: count says 0 of 4', (await filterCount(page)) === '0 of 4', await filterCount(page));
    check('tab badge keeps the full count', (await page.$eval('#watchCount', e => e.textContent)) === '4');
    await page.focus('#watchFilter');
    await page.keyboard.press('Escape');
    check('Esc clears the filter', (await page.inputValue('#watchFilter')) === '' && (await rows(page)).length === 4, await rows(page));
    check('no filter: count is empty', (await filterCount(page)) === '', await filterCount(page));

    await setFilter(page, 'fab');
    await page.click('#watchBody tr:not(.empty-row) button.row-x');
    check('remove while filtered: term gone', (await termCount(page)) === 3, await termCount(page));
    check('remove while filtered: filter kept', (await page.inputValue('#watchFilter')) === 'fab' && (await filterCount(page)) === '0 of 3', await filterCount(page));
    await setFilter(page, 'zzz');
    await page.fill('#watchInput', 'Fabrikam');
    await page.selectOption('#watchCat', 'ORG');
    await page.click('#btnWatchAdd');
    check('adding a term clears the filter so it shows', (await page.inputValue('#watchFilter')) === '' && (await rows(page)).includes('Fabrikam'), await rows(page));

    await page.evaluate(t => { const r = document.getElementById('rawInput'); r.value = t; r.dispatchEvent(new Event('input', { bubbles: true })); }, LOG);
    await page.click('#btnSanitize');
    await page.waitForFunction(() => document.getElementById('outputArea').value.trim().length > 0);
    await page.waitForTimeout(600);   // past the first-run trial toast (350 ms timer)

    console.log('Copy and find');
    await page.click('#tabWatch');
    await page.evaluate(() => { window.__copied = null; navigator.clipboard.writeText = t => { window.__copied = t; return Promise.resolve(); }; });
    const rowOf = term => page.locator('#watchBody tr', { has: page.locator('td.orig', { hasText: term }) });
    await rowOf('Contoso').locator('button.row-copy').click();
    await page.waitForTimeout(50);
    check('copy button copies the term', (await page.evaluate(() => window.__copied)) === 'Contoso', await page.evaluate(() => window.__copied));
    check('copy says so', /Copied/.test(await toastText(page)), await toastText(page));
    check('copy does not jump', !/of 2/.test(await toastText(page)), await toastText(page));
    await rowOf('Contoso').locator('td.orig').click();
    await page.waitForTimeout(80);
    check('row click: left pane shows the highlighted text', await page.evaluate(() => !document.getElementById('inHighlight').hidden));
    check('row click: first of two', /Contoso.*1 of 2/.test(await toastText(page)), await toastText(page));
    const flashed = await page.evaluate(() => ({ left: document.querySelectorAll('#inHighlight mark.flash').length, right: document.querySelectorAll('#outHighlight mark.flash').length }));
    check('row click: every occurrence flashes in both panes', flashed.left === 2 && flashed.right === 2, flashed);
    const cur = () => page.evaluate(() => { const m = [...document.querySelectorAll('#inHighlight mark.wl-current')]; return m.length === 1 ? [...document.querySelectorAll('#inHighlight mark')].indexOf(m[0]) : -1; });
    const first = await cur();
    check('row click: one current mark', first >= 0, first);
    await rowOf('Contoso').locator('td.orig').click();
    await page.waitForTimeout(80);
    check('second click: next occurrence', /2 of 2/.test(await toastText(page)) && (await cur()) > first, [await toastText(page), await cur(), first]);
    await rowOf('Contoso').locator('td.orig').click();
    await page.waitForTimeout(80);
    check('third click: back to the first', /1 of 2/.test(await toastText(page)) && (await cur()) === first, await toastText(page));
    await rowOf('Fabrikam').locator('td.orig').click();
    await page.waitForTimeout(80);
    check('another term starts at its own first', /Fabrikam.*1 of 1/.test(await toastText(page)), await toastText(page));
    await page.fill('#watchInput', 'Woodgrove'); await page.selectOption('#watchCat', 'ORG'); await page.click('#btnWatchAdd');
    await page.waitForTimeout(600);
    await rowOf('Woodgrove').locator('td.orig').click();
    await page.waitForTimeout(80);
    check('term not in the text: says so', /isn.t in the current text/.test(await toastText(page)), await toastText(page));
    await page.evaluate(() => { const r = [...document.querySelectorAll('#watchBody tr')].find(tr => tr.textContent.includes('Woodgrove')); r.querySelector('button.row-x').click(); });
    await page.waitForTimeout(600);
    await rowOf('Northwind').locator('select').selectOption('PROJECT');
    await page.waitForTimeout(100);
    check('category menu does not jump', /is now PROJECT/.test(await toastText(page)) && !/ of /.test(await toastText(page)), await toastText(page));
    await rowOf('Northwind').locator('select').selectOption('TERM');
    await page.waitForTimeout(600);

    console.log('Clear all');
    const before = await page.evaluate(() => ({ out: document.getElementById('outputArea').value, keys: [...mapping.keys()].sort(), map: document.getElementById('mapCount').textContent }));
    check('terms are tokenized before Clear all', !/Contoso|Fabrikam|Northwind|Project Falcon/.test(before.out), before.out);
    await page.click('#tabWatch');
    await setFilter(page, 'conto');

    answer = false; dialogs = 0;
    await page.click('#btnWatchClear');
    check('asks before clearing', dialogs === 1, dialogs);
    check('cancel keeps every term', (await termCount(page)) === 4, await termCount(page));

    answer = true; dialogs = 0;
    await page.click('#btnWatchClear');
    await page.waitForTimeout(100);
    check('clears the Watch List', (await termCount(page)) === 0 && (await page.$eval('#watchCount', e => e.textContent)) === '0', await termCount(page));
    check('Rules panel term list is empty too', (await page.inputValue('#customTerms')).trim() === '');
    check('filter is cleared', (await page.inputValue('#watchFilter')) === '');
    check('empty list shows the usual empty row', /No watch terms yet/.test(await emptyRow(page)), await emptyRow(page));
    const after = await page.evaluate(() => ({ out: document.getElementById('outputArea').value, keys: [...mapping.keys()].sort(), map: document.getElementById('mapCount').textContent }));
    check('case mappings untouched', JSON.stringify(after.keys) === JSON.stringify(before.keys), { before: before.keys.length, after: after.keys.length });
    check('mappings count untouched', after.map === before.map, [before.map, after.map]);
    check('output untouched', after.out === before.out);
    const t = await toastText(page);
    check('toast offers Undo', /Undo/.test(t) && /4 terms/.test(t), t);

    const sameCase = await page.evaluate(() => sanitize('Contoso and Fabrikam again'));
    check('same case: values stay tokenized (case mapping)', !/Contoso|Fabrikam/.test(sameCase), sameCase);

    await page.click('#toast .t-action');
    await page.waitForTimeout(100);
    check('Undo brings every term back', (await termCount(page)) === 4 && (await rows(page)).length === 4, await rows(page));
    check('Undo keeps categories', await page.evaluate(() => parseCustomTerms(document.getElementById('customTerms').value).map(t => t.term + '=' + t.prefix).sort().join(',')) === 'Contoso=ORG,Fabrikam=ORG,Northwind=TERM,Project Falcon=PROJECT');

    await page.click('#btnWatchClear');
    await page.waitForTimeout(100);
    dialogs = 0;
    await page.click('#btnWatchClear');
    check('empty list: no question asked', dialogs === 0, dialogs);
    check('empty list: says it is already empty', /already empty/.test(await toastText(page)), await toastText(page));

    const fresh = await page.evaluate(() => { mapping = new Map(); counters = {}; return sanitize('Northwind sync finished'); });
    check('new case after Clear all: term no longer forced', /Northwind/.test(fresh), fresh);

    check('no page errors', errors.length === 0, errors);
  } catch (e) {
    fail++; console.log('  FAIL crashed: ' + (e && e.stack || e));
  } finally {
    await browser.close();
  }
  console.log(`TOTAL ${pass}/${pass + fail} passed`);
  process.exit(fail ? 1 : 0);
})();
