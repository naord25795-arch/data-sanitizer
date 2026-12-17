#!/usr/bin/env node
'use strict';
// 1.15.33 (Naor, 16 Dec 2026: "removing from here is so laggy"): the mapping table's ✕ (Remove, a false positive).
// Before, every ✕ re-ran the whole engine on the paste in the same click: on a 150 KB paste the page froze about half a second per
// click, and removing five rows froze it five times. Now:
//   1. the click answers at once: the row leaves the table and the toast shows, no engine run inside the click;
//   2. quick removals are one re-run: the engine runs once, when the clicks stop (or at the next other click or key);
//   3. the result is the same as before: the output and the mapping equal those of one full re-run with the same removals;
//   4. Undo (Ctrl+Z) while removals wait puts the value back and the re-run gives the same result as the old path;
//   5. any other click or key runs the waiting re-run first, so Copy and every other action see the up-to-date output;
//   6. with an empty input there is nothing to re-run: the table redraws at once, as before.
// Synthetic data only (tests/timing-gen.js: fictional names, documentation IPs, example domains).
//   node tests/table-remove.test.js [build.html]
const { chromium } = require('playwright');
const { serveBuild } = require('./harness');
const { paste } = require('./timing-gen');

const file = process.argv.slice(2).find(a => !a.startsWith('--')) || 'src/pwa/app/index.html';
let pass = 0, fail = 0;
function check(label, ok, detail) {
  if (ok) { pass++; console.log('  ok   ' + label); }
  else { fail++; console.log('  FAIL ' + label + (detail !== undefined ? '  -> ' + JSON.stringify(detail).slice(0, 400) : '')); }
}

async function open(browser, url) {
  const ctx = await browser.newContext({ serviceWorkers: 'block' });
  await ctx.route(/posthog|cloudflareinsights|formspree/, route => route.abort());
  await ctx.addInitScript(() => {
    try { for (const k of ['sanitizer_onboarded_v1', 'sanitizer_trial_end_note', 'sanitizer_install_prompt_seen_v1', 'sanitizer_tips_off', 'sanitizer_tip_select_v1']) localStorage.setItem(k, '1'); } catch (e) {}
  });
  const page = await ctx.newPage();
  const errors = [];
  page.on('pageerror', e => errors.push(String(e)));
  await page.setViewportSize({ width: 1400, height: 900 });
  await page.goto(url);
  await page.waitForFunction(() => typeof sanitize === 'function');
  // Count the engine runs in the page.
  await page.evaluate(() => { window.__runs = 0; const s = window.sanitize; window.sanitize = function () { window.__runs++; return s.apply(this, arguments); }; sanitize = window.sanitize; });
  return { ctx, page, errors };
}
const TEXT = paste('mixed', 60 * 1024, 7);
const settle = page => page.waitForFunction(() => !(typeof _removeBatch !== 'undefined' && _removeBatch) && !running && !engineJob && !engineFinishing, null, { timeout: 30000 });
const snap = page => page.evaluate(() => ({ out: outputArea.value, map: JSON.stringify([...mapping].map(([k, v]) => [k, v.token])), ignore: [...ignoreSet].sort() }));
// The reference: the same removals, then one full re-run the old way.
const reference = (page, keys) => page.evaluate(keys => {
  for (const k of keys) { mapping.delete(k); ignoreSet.add(k); }
  runSanitize();
  return { out: outputArea.value, map: JSON.stringify([...mapping].map(([k, v]) => [k, v.token])), ignore: [...ignoreSet].sort() };
}, keys);

(async () => {
  const server = await serveBuild(file);
  const browser = await chromium.launch();
  try {
    const { ctx, page, errors } = await open(browser, server.url);
    const start = async () => {
      await page.evaluate(t => { mapping = new Map(); counters = {}; ignoreSet = new Set(); undoStack = []; rawInput.value = t; runSanitize(); }, TEXT);
      await settle(page);
      return page.evaluate(() => { const s = structuredClone(engineStateSnapshot()); window.__s0 = s; return [...document.querySelectorAll('#mapBody tr.map-row:not(.map-group-head) button.row-x')].slice(0, 6).map(b => b.dataset.orig); });
    };
    const restart = () => page.evaluate(() => { installEngineState(structuredClone(window.__s0)); undoStack = []; runSanitize(); });
    const clickX = key => page.evaluate(key => {
      const b = [...document.querySelectorAll('#mapBody button.row-x')].find(x => x.dataset.orig === key);
      const r0 = window.__runs, t0 = performance.now();
      b.dispatchEvent(new PointerEvent('pointerdown', { bubbles: true })); b.click();
      const ms = performance.now() - t0;
      return { ms, ran: window.__runs - r0, rowGone: ![...document.querySelectorAll('#mapBody tr.map-row')].some(tr => tr.dataset.orig === key && !tr.hidden),
        toast: $('toast').textContent };
    }, key);

    console.log('1-3. Remove answers at once; quick removals are one re-run with the same result');
    {
      const keys = await start();
      check('the paste gives rows to remove', keys.length >= 3, keys.length);
      const r0 = await page.evaluate(() => window.__runs);
      const clicks = [];
      for (const k of keys.slice(0, 3)) clicks.push(await clickX(k));
      check('each ✕ runs no engine inside the click', clicks.every(c => c.ran === 0), clicks.map(c => c.ran));
      check('each ✕ takes the row out of the table at once', clicks.every(c => c.rowGone));
      check('each ✕ shows its toast at once', clicks.every(c => /Removed/.test(c.toast)), clicks.map(c => c.toast.slice(0, 30)));
      check('each ✕ returns quickly (under 60 ms)', clicks.every(c => c.ms < 60), clicks.map(c => Math.round(c.ms)));
      await settle(page);
      const runs = await page.evaluate(r0 => window.__runs - r0, r0);
      check('three quick removals are one engine run', runs === 1, runs);
      const got = await snap(page);
      check('the removed values are out of the mapping and in the ignore list', keys.slice(0, 3).every(k => !JSON.parse(got.map).some(([m]) => m === k) && got.ignore.includes(k)));
      await restart();
      const ref = await reference(page, keys.slice(0, 3));
      check('the output and the mapping equal one full re-run with the same removals', got.out === ref.out && got.map === ref.map && JSON.stringify(got.ignore) === JSON.stringify(ref.ignore));
    }

    console.log('4. Undo while the removals wait');
    {
      const keys = await start();
      await clickX(keys[0]); await clickX(keys[1]);
      const r0 = await page.evaluate(() => window.__runs);
      await page.keyboard.press('Control+z');
      await settle(page);
      const runs = await page.evaluate(r0 => window.__runs - r0, r0);
      const got = await snap(page);
      check('Ctrl+Z while removals wait: one engine run for both', runs === 1, runs);
      check('…the undone value is back in the mapping and out of the ignore list, the other stays removed',
        JSON.parse(got.map).some(([m]) => m === keys[1]) && !got.ignore.includes(keys[1]) && got.ignore.includes(keys[0]));
      await restart();
      const ref = await reference(page, [keys[0]]);
      check('…and the output equals one full re-run with only the first removal', got.out === ref.out);
    }

    console.log('5. Another click or key runs the waiting re-run first');
    {
      const keys = await start();
      await clickX(keys[0]);
      const seen = await page.evaluate(key => {
        const r0 = window.__runs;
        document.body.dispatchEvent(new PointerEvent('pointerdown', { bubbles: true }));
        return { ran: window.__runs - r0, waiting: !!_removeBatch };
      }, keys[0]);
      check('a click elsewhere runs the waiting re-run before its own action', seen.ran === 1 && !seen.waiting, seen);
      await clickX(keys[1]);
      const seenKey = await page.evaluate(() => {
        const r0 = window.__runs;
        document.dispatchEvent(new KeyboardEvent('keydown', { key: 'c', ctrlKey: true, bubbles: true }));
        return { ran: window.__runs - r0, waiting: !!_removeBatch };
      });
      check('a key (Ctrl+C) runs the waiting re-run before its own action', seenKey.ran === 1 && !seenKey.waiting, seenKey);
    }

    console.log('6. Empty input');
    {
      await start();
      const r = await page.evaluate(() => {
        rawInput.value = '';
        const key = [...mapping.keys()][0];
        const r0 = window.__runs;
        removeMapping(key);
        return { ran: window.__runs - r0, waiting: !!_removeBatch, inTable: [...document.querySelectorAll('#mapBody tr.map-row')].some(tr => tr.dataset.orig === key) };
      });
      check('with an empty input, Remove redraws the table at once and waits for nothing', r.ran === 0 && !r.waiting && !r.inTable, r);
    }
    check('no page errors', !errors.length, errors.slice(0, 3));
    await ctx.close();
  } finally { await browser.close(); await server.close(); }
  console.log(`\nTOTAL ${pass}/${pass + fail} passed`);
  process.exit(fail ? 1 : 0);
})().catch(e => { console.error(e); console.log(`\nTOTAL ${pass}/${pass + 1 + fail} passed`); process.exit(1); });
