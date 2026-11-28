#!/usr/bin/env node
'use strict';
// Sync (split-pane scroll) tests. Loads a real build in headless Chromium and scrolls with a
// real mouse wheel, because the failures here are about which pane is on screen, not about a
// function's return value. Synthetic data only.
//   node tests/sync.test.js [build.html] [--stub-chrome]
const path = require('path');
const { openBuild } = require('./harness');

const file = process.argv.slice(2).find(a => !a.startsWith('--')) || 'src/pwa/app/index.html';
const stubChrome = process.argv.includes('--stub-chrome');
const LINES = 400;
const log = Array.from({ length: LINES }, (_, i) =>
  `2026-11-05T10:${String(i % 60).padStart(2, '0')}:00Z host-demo-${String(i).padStart(3, '0')} user=jane.demo${i}@example.com src=10.20.${i % 250}.${(i * 7) % 250} action=login result=ok`).join('\n');
const wide = log.split('\n').map(l => l + ' ' + 'detail=' + 'abcdefghij'.repeat(25)).join('\n');
const reply = Array.from({ length: LINES }, (_, i) => `## Finding ${i}\nThe account USER_01 logged in from IP_01 on line ${i}.\n`).join('\n');

const IN = ['inHighlight', 'rawInput'], OUT = ['outHighlight', 'outRestored', 'outputArea'];

async function freshPage() {
  // skipTour: the first-run tour opens panels over the left pane, on a timer.
  const { browser, page, errors } = await openBuild(file, { stubChrome, skipTour: true });
  await page.setViewportSize({ width: 1400, height: 900 });
  return { browser, page, errors };
}
const settle = page => page.evaluate(() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(() => setTimeout(r, 40)))));
const shownId = (page, ids) => page.evaluate(ids => ids.find(id => { const e = document.getElementById(id); return e && !e.hidden && e.getBoundingClientRect().height > 0; }) || null, ids);
async function state(page) {
  const a = await shownId(page, IN), b = await shownId(page, OUT);
  return page.evaluate(([a, b]) => {
    const r = id => { const e = document.getElementById(id); const d = e.scrollHeight - e.clientHeight; return { id, top: e.scrollTop, ratio: d > 0 ? e.scrollTop / d : 0, range: d }; };
    return { a: r(a), b: r(b) };
  }, [a, b]);
}
async function wheel(page, ids, dy) {
  const id = await shownId(page, ids);
  if (!id) throw new Error('no pane on screen: ' + JSON.stringify(await page.evaluate(ids => ids.map(i => { const e = document.getElementById(i); return [i, e.hidden, e.getBoundingClientRect().height]; }), ids)));
  const box = await page.locator('#' + id).boundingBox();
  if (!box) throw new Error(`pane ${id} vanished: ` + JSON.stringify(await page.evaluate(() => ['inHighlight', 'rawInput', 'outHighlight', 'outRestored', 'outputArea'].map(i => { const e = document.getElementById(i); return [i, e.hidden, Math.round(e.getBoundingClientRect().height)]; }).concat([document.body.className, document.activeElement && document.activeElement.id]))));
  await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2);
  await page.mouse.wheel(0, dy);
  await settle(page);
  return id;
}
async function load(page, text = log) {
  await page.evaluate(t => { const r = document.getElementById('rawInput'); r.value = t; r.dispatchEvent(new Event('input', { bubbles: true })); }, text);
  await page.click('#btnSanitize');
  await page.waitForFunction(() => document.getElementById('outputArea').value.trim().length > 0);
  await settle(page);
}
async function assertAligned(page, label) {
  const s = await state(page);
  if (s.a.range <= 0 || s.b.range <= 0) throw new Error(`${label}: no scroll range (${s.a.id} ${s.a.range}, ${s.b.id} ${s.b.range})`);
  if (Math.abs(s.a.ratio - s.b.ratio) > 0.02) throw new Error(`${label}: panes apart: ${s.a.id} ${s.a.ratio.toFixed(3)}, ${s.b.id} ${s.b.ratio.toFixed(3)}`);
}
// The contract: move either pane with the wheel, the other one follows, right away.
async function bothWays(page, label) {
  await wheel(page, IN, 900);  await assertAligned(page, `${label}, wheel on the left`);
  await wheel(page, OUT, 700); await assertAligned(page, `${label}, wheel on the right`);
  await wheel(page, IN, -500); await assertAligned(page, `${label}, wheel back on the left`);
  await wheel(page, OUT, -300); await assertAligned(page, `${label}, wheel back on the right`);
}
const clickSync = async page => { await page.click('#btnSync'); await settle(page); };
const clickLeft = async page => {
  const box = await page.locator('#inHighlight').boundingBox();
  await page.mouse.click(box.x + box.width / 2, box.y + box.height / 2);
  await settle(page);
};
// Pasting as the browser does it: the paste event, then the text goes in, the caret lands at
// the end of it and the box scrolls there. (The clipboard API is refused on file:// pages.)
async function paste(page, text) {
  await page.evaluate(t => {
    const r = document.getElementById('rawInput');
    r.focus(); r.select();
    r.dispatchEvent(new ClipboardEvent('paste', { bubbles: true, cancelable: true }));
    document.execCommand('insertText', false, t);
  }, text);
  await page.waitForTimeout(250);
  await settle(page);
}

const scenarios = {
  'Highlight view: both panes follow': async page => { await load(page); await bothWays(page, 'highlight'); },
  'Clicking into the left pane keeps Sync alive': async page => {
    await load(page); await clickLeft(page);
    if (await shownId(page, IN) !== 'rawInput') throw new Error('the click did not reveal the editable box');
    await bothWays(page, 'after click');
  },
  'Clicking into the left pane keeps your place': async page => {
    await load(page); await wheel(page, IN, 1500); await assertAligned(page, 'before click');
    const before = (await state(page)).a.ratio;
    await clickLeft(page);
    const s = await state(page);
    if (Math.abs(s.a.ratio - before) > 0.02) throw new Error(`left pane jumped: ${before.toFixed(3)} to ${s.a.ratio.toFixed(3)}`);
    await assertAligned(page, 'after click');
  },
  'Sync off and on after clicking in': async page => {
    await load(page); await clickLeft(page); await clickSync(page); await clickSync(page);
    await bothWays(page, 'after toggle');
  },
  'Sync off really is off, and on realigns': async page => {
    await load(page); await clickSync(page);
    await wheel(page, IN, 1500);
    const s = await state(page);
    if (s.b.top !== 0) throw new Error('the right pane moved with Sync off');
    await clickSync(page); await assertAligned(page, 'Sync back on'); await bothWays(page, 'Sync back on');
  },
  'Find in the output keeps Sync alive and shows the match': async page => {
    await load(page); await wheel(page, IN, 600);
    await page.evaluate(() => { const o = document.getElementById('outputArea'); const f = document.getElementById('findInput'); f.value = o.value.split('\n')[300]; f.dispatchEvent(new Event('input', { bubbles: true })); });
    await settle(page);
    const s = await state(page);
    if (s.b.id !== 'outputArea') throw new Error('Find did not reveal the output text');
    if (s.b.ratio < 0.5) throw new Error(`Find did not go to the match: ${s.b.ratio.toFixed(3)}`);
    await assertAligned(page, 'after Find'); await bothWays(page, 'after Find');
  },
  'Find a match near the top while scrolled down': async page => {
    await load(page); await wheel(page, IN, 2500);
    await page.evaluate(() => { const o = document.getElementById('outputArea'); const f = document.getElementById('findInput'); f.value = o.value.split('\n')[1]; f.dispatchEvent(new Event('input', { bubbles: true })); });
    await settle(page);
    const s = await state(page);
    if (s.b.top !== 0) throw new Error(`the match is not in view, output at ${s.b.top}`);
    await assertAligned(page, 'after Find'); await bothWays(page, 'after Find');
  },
  'Find in the input': async page => {
    await load(page); await wheel(page, OUT, 600);
    await page.evaluate(() => { findTarget = rawInput; const f = document.getElementById('findInput'); f.value = rawInput.value.split('\n')[300]; f.dispatchEvent(new Event('input', { bubbles: true })); });
    await settle(page);
    const s = await state(page);
    if (s.a.id !== 'rawInput' || s.a.ratio < 0.5) throw new Error(`Find did not go to the match in the input: ${s.a.id} ${s.a.ratio.toFixed(3)}`);
    await assertAligned(page, 'after Find'); await bothWays(page, 'after Find');
  },
  'Locate a token with Highlight off': async page => {
    await load(page);
    await page.click('#btnHighlight'); await settle(page);
    await page.evaluate(() => locateToken(document.getElementById('outputArea').value.match(/\b[A-Z_]+_\d+\b/g).slice(-1)[0]));
    await page.waitForTimeout(900);
    await assertAligned(page, 'after locate'); await bothWays(page, 'after locate');
  },
  'Leak locate keeps Sync alive': async page => {
    await load(page);
    if (await page.evaluate(() => typeof locateLeakValue !== 'function')) return;   // PWA only
    await page.evaluate(() => { const o = document.getElementById('outputArea'); locateLeakValue(o.value.split('\n')[300].slice(0, 30)); });
    await settle(page);
    await assertAligned(page, 'after locate'); await bothWays(page, 'after locate');
  },
  'Highlight off and on': async page => {
    await load(page); await wheel(page, IN, 900);
    await page.click('#btnHighlight'); await settle(page);
    await assertAligned(page, 'Highlight off'); await bothWays(page, 'Highlight off');
    await wheel(page, OUT, 800);
    await page.click('#btnHighlight'); await settle(page);
    await assertAligned(page, 'Highlight on'); await bothWays(page, 'Highlight on');
  },
  'Bottom edge many times (the old stale guard)': async page => {
    await load(page);
    for (let i = 0; i < 4; i++) {
      await wheel(page, IN, 200000); await assertAligned(page, `bottom ${i}`);
      await wheel(page, OUT, -150); await assertAligned(page, `up from bottom ${i}`);
      await wheel(page, IN, 200000); await wheel(page, OUT, 200000); await assertAligned(page, `both bottom ${i}`);
    }
  },
  'Sanitize again keeps the panes together': async page => {
    await load(page); await wheel(page, IN, 900); await clickLeft(page);
    await page.click('#btnSanitize'); await settle(page);
    await assertAligned(page, 'after second Sanitize'); await bothWays(page, 'after second Sanitize');
  },
  'Sanitize again with Highlight off': async page => {
    await load(page); await page.click('#btnHighlight'); await settle(page);
    await wheel(page, IN, 900);
    await page.click('#btnSanitize'); await settle(page);
    await assertAligned(page, 'after second Sanitize'); await bothWays(page, 'after second Sanitize');
  },
  'A real first paste starts at the top on both sides': async page => {
    await paste(page, log);
    const s = await state(page);
    if (s.a.top !== 0 || s.b.top !== 0) throw new Error(`landed at ${s.a.top} and ${s.b.top}`);
    await bothWays(page, 'after paste');
  },
  'A real second paste keeps the panes together': async page => {
    await paste(page, log); await wheel(page, IN, 1500); await clickLeft(page);
    await paste(page, log.replace(/jane/g, 'alex'));
    await assertAligned(page, 'after second paste'); await bothWays(page, 'after second paste');
  },
  'Wrap on and off': async page => {
    await load(page, wide); await wheel(page, IN, 900);
    await page.click('#btnWrap'); await settle(page);
    await assertAligned(page, 'Wrap on'); await bothWays(page, 'Wrap on');
    await page.click('#btnWrap'); await settle(page);
    await assertAligned(page, 'Wrap off'); await bothWays(page, 'Wrap off');
  },
  'Window resize': async page => {
    await load(page); await wheel(page, IN, 900);
    await page.setViewportSize({ width: 1100, height: 700 }); await settle(page);
    await assertAligned(page, 'after resize'); await bothWays(page, 'after resize');
  },
  'Narrow single-pane view, then wide again': async page => {
    await page.setViewportSize({ width: 420, height: 800 }); await settle(page);
    await load(page); await wheel(page, OUT, 900);
    await page.setViewportSize({ width: 1400, height: 900 }); await settle(page);
    await bothWays(page, 'wide again');
  },
  'Clear and start again': async page => {
    await load(page); await wheel(page, IN, 900);
    await page.click('#btnClear'); await settle(page);
    await load(page); await assertAligned(page, 'after Clear'); await bothWays(page, 'after Clear');
  },
  'Restore view, Formatted and plain': async page => {
    await load(page);
    await page.click('[data-mode="restore"]'); await settle(page);
    await page.evaluate(t => { const r = document.getElementById('rawInput'); r.value = t; r.dispatchEvent(new Event('input', { bubbles: true })); }, reply);
    await page.click('#btnSanitize'); await settle(page);
    await assertAligned(page, 'Restore'); await bothWays(page, 'Restore');
    await page.click('#btnHighlight'); await settle(page);
    await assertAligned(page, 'Restore toggled'); await bothWays(page, 'Restore toggled');
    await page.click('[data-mode="sanitize"]'); await settle(page);
    await assertAligned(page, 'back to Sanitize'); await bothWays(page, 'back to Sanitize');
  },
  'A flip right after a scroll, before its event arrives': async page => {
    await load(page);
    await page.evaluate(() => { const a = document.getElementById('inHighlight'); a.scrollTop = 800; a.dispatchEvent(new Event('scroll')); a.dispatchEvent(new MouseEvent('mousedown', { bubbles: true })); });
    await settle(page);
    await bothWays(page, 'after the race');
  },
};

// Seeded random walk over everything a person can do to these panes. After each step, the
// wheel must still move the other pane.
async function randomWalk(page, seed, steps) {
  let s = seed; const rnd = n => { s = (s * 1664525 + 1013904223) >>> 0; return (s >>> 8) % n; };
  await load(page);
  const trail = [];
  const actions = {
    wheelLeft: () => wheel(page, IN, 200 + rnd(1500)),
    wheelRight: () => wheel(page, OUT, 200 + rnd(1500)),
    wheelUp: () => wheel(page, IN, -(200 + rnd(1500))),
    clickLeft: async () => { if (await shownId(page, IN) === 'inHighlight') await clickLeft(page); },
    toggleSyncTwice: async () => { await clickSync(page); await clickSync(page); },
    toggleHighlight: async () => { await page.click('#btnHighlight'); await settle(page); },
    toggleWrap: async () => { await page.click('#btnWrap'); await settle(page); },
    sanitize: async () => { await page.click('#btnSanitize'); await settle(page); },
    find: async () => { await page.fill('#findInput', 'result=ok'); await settle(page); await page.fill('#findInput', ''); await settle(page); },
  };
  // Weighted toward what breaks things: anything that swaps a pane.
  const names = [...Object.keys(actions), 'clickLeft', 'clickLeft', 'clickLeft', 'find', 'find', 'sanitize'];
  for (let i = 0; i < steps; i++) {
    const name = names[rnd(names.length)]; trail.push(name);
    await actions[name]();
    try {
      await wheel(page, IN, 300); await assertAligned(page, 'left');
      await wheel(page, OUT, -200); await assertAligned(page, 'right');
    } catch (e) { throw new Error(`seed ${seed} after ${trail.slice(-6).join(' > ')}: ${e.message}`); }
  }
}

(async () => {
  let pass = 0; const failures = [];
  const only = process.env.SYNC_ONLY;
  for (const [name, fn] of Object.entries(scenarios)) {
    if (only && !name.includes(only)) continue;
    const { browser, page, errors } = await freshPage();
    try { await fn(page); if (errors.length) throw new Error('page error: ' + errors[0]); pass++; console.log(`  ok    ${name}`); }
    catch (e) { failures.push(name); console.log(`  FAIL  ${name}\n        ${e.message.split('\n')[0]}`); }
    await browser.close();
  }
  if (!only || only === 'walk') for (const seed of (process.env.SYNC_SEEDS || '11,23,37,41,59,71').split(',').map(Number)) {
    const name = `Random walk, seed ${seed}`;
    const { browser, page, errors } = await freshPage();
    try { await randomWalk(page, seed, 16); if (errors.length) throw new Error('page error: ' + errors[0]); pass++; console.log(`  ok    ${name}`); }
    catch (e) { failures.push(name); console.log(`  FAIL  ${name}\n        ${e.message.split('\n')[0]}`); }
    await browser.close();
  }
  console.log(`\nTOTAL ${path.basename(file)}: ${pass}/${pass + failures.length} passed`);
  process.exit(failures.length ? 1 : 0);
})();
