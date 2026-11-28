'use strict';
// The timing harness (release R13d, 1.15.4): how long a huge paste takes, where the time goes, and the longest stretch the page's main
// thread is blocked (a long task, as Chrome's PerformanceObserver reports it: past a few seconds of one, Chrome offers to "Wait").
// Synthetic pastes in the shapes Naor pastes (tests/timing-gen.js), in the page (headless Chromium, a real Ctrl+V into the input) and
// in plain Node (the engine's passes one by one). docs/TESTS.md, "Timing".
//
//   node tests/timing.test.js                       the gate of run-all: 1 MB in the page and in Node, the Restore of a large
//                                                   mapping, the engine's linearity, each under a generous limit (a guard against
//                                                   a return of the slow paths, not a race); exit 1 when one is over
//   node tests/timing.test.js --measure             the table of NOTES: 1, 5 and 20 MB (--sizes 1,5), mixed (--shapes ah,signin,…)
//   node tests/timing.test.js --measure --node-only / --page-only, --restore-cap 300 (seconds before a Restore is stopped),
//                                                   --json FILE (the numbers), [path/to/index.html] (another build, to compare)
//   node tests/timing.test.js --resolver           the gate (or with --measure the table) with the resolver of R15 on (1.15.5, behind
//                                                   its engine-internal switch, off by default): in Node and in the page and its worker
// Nothing the harness makes is written to disk but the --json file, which holds numbers only.
const path = require('path');
const fs = require('fs');
const { serveBuild } = require('./harness');
const { loadEngine } = require('./engine-node');
const gen = require('./timing-gen');

const ROOT = path.resolve(__dirname, '..');
const args = process.argv.slice(2);
const flag = f => args.includes(f);
const opt = (f, d) => { const i = args.indexOf(f); return i >= 0 && args[i + 1] ? args[i + 1] : d; };
const FILE = path.resolve(ROOT, args.find((a, i) => !a.startsWith('--') && !(i && /^--(sizes|shapes|restore-cap|json)$/.test(args[i - 1]))) || 'src/pwa/app/index.html');
const ENGINE = path.join(path.dirname(FILE), 'engine.js');
const MB = 1048576;
const SEED = 7;
// The resolver's switch (R15): tests/engine-node.js reads SANITIZER_RESOLVER; the page gets setResolverMode(true) once loaded, and its
// worker gets the switch with the engine's state.
const RESOLVER = flag('--resolver');
if (RESOLVER) process.env.SANITIZER_RESOLVER = '1';

// ---- Node: the engine's passes one by one -----------------------------------------------------------------------
// Every function of the engine that sanitize() calls directly is timed when sanitize() calls it (not when it calls itself or
// another), so the parts add up to the run.
function nodeEngine() {
  const eng = loadEngine(ENGINE);
  const src = fs.readFileSync(ENGINE, 'utf8');
  // Since 1.15.6 (R17) sanitize() runs the paste cleanup around the passes, which are in sanitizePipeline(): both bodies are timed, so
  // the parts still add up to the run and the passes are timed one by one.
  const bodyOf = name => { const s0 = src.indexOf('\nfunction ' + name + '(text, settings){'), s1 = src.indexOf('\n}\n', s0); return s0 < 0 ? '' : src.slice(s0, s1); };
  const body = bodyOf('sanitize') + bodyOf('sanitizePipeline');
  const declared = new Set([...src.matchAll(/^function\s+([A-Za-z_$][\w$]*)\s*\(/gm)].map(m => m[1]));
  const names = [...new Set([...body.matchAll(/\b([A-Za-z_$][\w$]*)\s*\(/g)].map(m => m[1]))].filter(n => declared.has(n) && n !== 'sanitize' && n !== 'sanitizePipeline');
  const stats = new Map(); let depth = 0, inRun = false;
  eng.context.__timed = (n, fn) => function () {
    if (!inRun || depth) return fn.apply(this, arguments);
    depth++; const t = process.hrtime.bigint();
    try { return fn.apply(this, arguments); } finally { depth--; const s = stats.get(n) || { ms: 0, n: 0 }; s.ms += Number(process.hrtime.bigint() - t) / 1e6; s.n++; stats.set(n, s); }
  };
  for (const n of names) eng.run(`${n} = __timed(${JSON.stringify(n)}, ${n})`);
  // Restore is the page's: buildRestoreMap() and restoreRegex() read only the mapping (as the benchmark loads them).
  const html = fs.readFileSync(FILE, 'utf8');
  const fnSrc = name => { const s = html.indexOf('\nfunction ' + name + '('); if (s < 0) return ''; const e = html.indexOf('\n}\n', s); return html.slice(s + 1, e + 3); };
  eng.run(['buildRestoreMap', 'restoreRegex', 'restoreText', 'firstIndexes'].map(fnSrc).join('\n'));
  return {
    eng,
    run(text) {
      eng.reset(); stats.clear(); inRun = true;
      const t = process.hrtime.bigint();
      let out;
      try { out = eng.sanitize(text, {}); } finally { inRun = false; }
      const ms = Number(process.hrtime.bigint() - t) / 1e6;
      const map = eng.get('mapping');
      return { ms, out, rows: map.size, passes: [...stats].sort((a, b) => b[1].ms - a[1].ms).map(([n, s]) => ({ name: n, ms: s.ms, calls: s.n })) };
    },
    restore(text) {
      eng.context.__rt = text;
      const t = process.hrtime.bigint();
      const r = eng.run(`(() => { const rev = buildRestoreMap(); if (typeof restoreText === 'function') return restoreText(__rt, rev).text; const re = restoreRegex(rev); return __rt.replace(re, x => { const v = rev.get(x.toUpperCase()); return v != null ? v : x; }); })()`);
      delete eng.context.__rt;
      return { ms: Number(process.hrtime.bigint() - t) / 1e6, text: r };
    },
  };
}

// ---- the page --------------------------------------------------------------------------------------------------
// Page functions timed by name when they exist (inclusive: a function that calls another counts both). The breakdown of NOTES reads
// the steps of a run from them.
const PAGE_FNS = ['runSanitize', 'runSanitizeInWorker', 'finishSanitizeRun', 'sanitize', 'runEngineAsync', 'installEngineResult', 'scanOutputLeaks', 'applyFreeLimits', 'pushRecent', 'refreshHighlight', 'buildDetectSummary',
  'renderLeakBanner', 'scanLeaks', 'findLikelyMisses', 'renderReviewGutter', 'computeCoverage', 'computeStats', 'renderTable', 'updateLineCounts', 'scheduleAutosave',
  'exportText', 'tokenNotesPart', 'writeOutputToClipboard', 'recordCopy', 'runRestore', 'buildRestoreMap', 'restoreRegex', 'restoreText', 'guardBlocks',
  'unknownTokensIn', 'recoverFlattenedBreaks', 'refreshRestoreView', 'switchMode', 'autosaveNow', 'saveCaseToHistory'];

async function openPage() {
  const { chromium } = require('playwright');
  const srv = await serveBuild(FILE);
  const browser = await chromium.launch();
  const ctx = await browser.newContext({ serviceWorkers: 'block', permissions: ['clipboard-read', 'clipboard-write'], viewport: { width: 1440, height: 900 } });
  const page = await ctx.newPage();
  const errors = [];
  page.on('pageerror', e => errors.push(String(e)));
  await page.addInitScript(() => {
    try { localStorage.setItem('sanitizer_onboarded_v1', '1'); } catch (e) {}
    window.__lt = [];
    try { new PerformanceObserver(l => { for (const e of l.getEntries()) window.__lt.push([e.startTime, e.duration]); }).observe({ type: 'longtask', buffered: true }); } catch (e) {}
  });
  await page.goto(srv.url);
  await page.waitForFunction(() => typeof sanitize === 'function' && typeof runSanitize === 'function');
  if (RESOLVER) await page.evaluate(() => setResolverMode(true));
  await page.evaluate(names => {
    window.__fn = {}; window.__end = {}; window.__start = {};
    for (const n of names) {
      const f = window[n]; if (typeof f !== 'function') continue;
      window[n] = function () {
        const t = performance.now(); if (!__start[n]) __start[n] = t; const rec = d => { const s = __fn[n] || (__fn[n] = { ms: 0, n: 0 }); s.ms += d; s.n++; __end[n] = performance.now(); };
        let r;
        try { r = f.apply(this, arguments); } catch (e) { rec(performance.now() - t); throw e; }
        if (r && typeof r.then === 'function') r.then(() => rec(performance.now() - t), () => rec(performance.now() - t)); else rec(performance.now() - t);
        return r;
      };
    }
  }, PAGE_FNS);
  return { browser, page, errors, close: async () => { await browser.close().catch(() => {}); await srv.close(); } };
}
const nextPaint = page => page.evaluate(() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(() => setTimeout(r, 0)))));
// Wait until the main thread has had no long task for `quietMs` (an autosave or a late render counts), at most `capMs`.
async function settle(page, quietMs, capMs) {
  const t0 = Date.now();
  for (;;) {
    const lastEnd = await page.evaluate(() => { let e = 0; for (const [s, d] of __lt) e = Math.max(e, s + d); return performance.now() - e; });
    if (lastEnd >= quietMs || Date.now() - t0 > capMs) return;
    await page.waitForTimeout(250);
  }
}
const longestSince = (page, t0) => page.evaluate(t0 => { let m = 0, total = 0; for (const [s, d] of __lt) if (s + d > t0) { m = Math.max(m, d); total += d; } return { longest: m, total }; }, t0);
const fnTimes = page => page.evaluate(() => JSON.parse(JSON.stringify(__fn)));
const resetFns = page => page.evaluate(() => { __fn = {}; __end = {}; __start = {}; });

// One paste, one Copy and one Restore, as Naor does them. Returns the numbers; a phase that does not end in its cap is "stopped".
async function measurePage(text, caps) {
  const pg = await openPage();
  const { page } = pg;
  const res = { size: text.length };
  try {
    // Paste: the text goes on the clipboard, then a real Ctrl+V into the input; the run starts by itself (autoRun()).
    await page.evaluate(t => navigator.clipboard.writeText(t), text);
    await page.evaluate(() => { window.__t0 = 0; const on = e => { if (/^v$/i.test(e.key) && e.ctrlKey) { window.__t0 = performance.now(); document.removeEventListener('keydown', on, true); } }; document.addEventListener('keydown', on, true); });
    await page.focus('#rawInput');
    await resetFns(page);
    await page.keyboard.press('Control+V');
    // The run ends with finishSanitizeRun() (1.15.4) or runSanitize() (earlier builds), whichever the build has.
    const done = await page.waitForFunction(() => (__end.finishSanitizeRun > 0 || (typeof finishSanitizeRun !== 'function' && __end.runSanitize > 0)) && outputArea.value.length > 0, null, { timeout: caps.paste * 1000, polling: 250 }).then(() => true, () => false);
    if (!done) { res.paste = { stopped: caps.paste }; return res; }
    await nextPaint(page);
    const t = await page.evaluate(() => ({ t0: __t0, end: performance.now(), runStart: __start.runSanitizeInWorker || __start.runSanitize, outLen: outputArea.value.length, rows: mapping.size }));
    await settle(page, 1500, 120000);
    const lt = await longestSince(page, t.t0);
    const quiet = await page.evaluate(() => performance.now());
    res.paste = { ms: t.end - t.t0, intoTextarea: t.runStart - t.t0, longest: lt.longest, blockedTotal: lt.total, settled: quiet - t.t0, fns: await fnTimes(page), rows: t.rows, outLen: t.outLen };
    const out = await page.evaluate(() => outputArea.value);
    // Copy: the button, as Naor clicks it (the AI prompt header with its token notes, then the clipboard).
    await resetFns(page);
    const c0 = await page.evaluate(() => { const t = performance.now(); document.getElementById('btnCopy').click(); return t; });
    const copied = await page.waitForFunction(() => __end.writeOutputToClipboard > 0, null, { timeout: caps.copy * 1000, polling: 250 }).then(() => true, () => false);
    if (!copied) res.copy = { stopped: caps.copy };
    else {
      await nextPaint(page);
      const c1 = await page.evaluate(() => performance.now());
      await settle(page, 1000, 60000);
      res.copy = { ms: c1 - c0, longest: (await longestSince(page, c0)).longest, fns: await fnTimes(page) };
    }
    // Restore: switch to Restore, put the sanitized output (every token of the case) on the clipboard, Ctrl+A and Ctrl+V.
    await page.evaluate(() => document.querySelector('#modeSeg button[data-mode="restore"]').click());
    await page.evaluate(t => navigator.clipboard.writeText(t), out);
    await page.focus('#rawInput');
    await settle(page, 500, 30000);
    await resetFns(page);
    await page.evaluate(() => { window.__t0 = 0; const on = e => { if (/^v$/i.test(e.key) && e.ctrlKey) { window.__t0 = performance.now(); document.removeEventListener('keydown', on, true); } }; document.addEventListener('keydown', on, true); });
    await page.keyboard.press('Control+A');
    await page.keyboard.press('Control+V');
    const restored = await page.waitForFunction(() => __end.runRestore > 0, null, { timeout: caps.restore * 1000, polling: 500 }).then(() => true, () => false);
    if (!restored) { res.restore = { stopped: caps.restore }; return res; }
    await nextPaint(page);
    const r = await page.evaluate(() => ({ t0: __t0, end: performance.now(), same: null }));
    await settle(page, 1000, 60000);
    res.restore = { ms: r.end - r.t0, longest: (await longestSince(page, r.t0)).longest, fns: await fnTimes(page),
      exact: await page.evaluate(t => outputArea.value === t, text) };
    res.errors = pg.errors.slice(0, 5);
    return res;
  } finally { await pg.close(); }
}

// ---- report ----------------------------------------------------------------------------------------------------
const sec = ms => ms == null ? '-' : ms >= 10000 ? (ms / 1000).toFixed(0) + ' s' : ms >= 1000 ? (ms / 1000).toFixed(1) + ' s' : Math.round(ms) + ' ms';
const cell = p => !p ? '-' : p.stopped ? `stopped at ${p.stopped} s` : sec(p.ms);
function pageLine(label, r) {
  const f = (r.paste && r.paste.fns) || {};
  const part = n => f[n] ? `${n} ${sec(f[n].ms)}` : null;
  return `| ${label} | ${cell(r.paste)} | ${r.paste && r.paste.longest != null ? sec(r.paste.longest) : '-'} | ${cell(r.copy)} | ${cell(r.restore)} | ${r.restore && r.restore.longest != null ? sec(r.restore.longest) : '-'} |` +
    `\n    paste into the input ${r.paste && r.paste.intoTextarea != null ? sec(r.paste.intoTextarea) : '-'}; ` +
    ['sanitize', 'runEngineAsync', 'installEngineResult', 'refreshHighlight', 'scanOutputLeaks', 'renderLeakBanner', 'buildDetectSummary', 'renderReviewGutter', 'computeCoverage', 'renderTable', 'applyFreeLimits', 'pushRecent']
      .map(part).filter(Boolean).join(', ') +
    (r.paste && r.paste.blockedTotal != null ? `; blocked in all ${sec(r.paste.blockedTotal)}, settled after ${sec(r.paste.settled)}; ${r.paste.rows} mapping rows` : '') +
    (r.copy && r.copy.fns ? `\n    Copy: exportText ${sec((r.copy.fns.exportText || {}).ms)}, tokenNotesPart ${sec((r.copy.fns.tokenNotesPart || {}).ms)}` : '') +
    (r.restore && r.restore.fns ? `\n    Restore: ${['runRestore', 'restoreText', 'buildRestoreMap', 'restoreRegex', 'guardBlocks', 'unknownTokensIn', 'refreshRestoreView'].map(n => r.restore.fns[n] ? n + ' ' + sec(r.restore.fns[n].ms) : null).filter(Boolean).join(', ')}; exact ${r.restore.exact}` : '');
}

async function measure() {
  const sizes = opt('--sizes', '1,5,20').split(',').map(Number);
  const shapes = opt('--shapes', 'mixed').split(',');
  const cap = +opt('--restore-cap', 300);
  const json = { build: FILE, node: [], page: [] };
  if (!flag('--page-only')) {
    console.log('Node: the engine alone (sanitize(), its passes one by one)');
    for (const mb of sizes) for (const sh of shapes) {
      const ne = nodeEngine();
      const text = gen.paste(sh, Math.round(mb * MB), SEED);
      const r = ne.run(text);
      console.log(`  ${sh} ${mb} MB: sanitize ${sec(r.ms)} (${r.rows} mapping rows)`);
      console.log('    ' + r.passes.slice(0, 14).map(p => `${p.name} ${sec(p.ms)}${p.calls > 1 ? ' x' + p.calls : ''}`).join(', '));
      json.node.push({ shape: sh, mb, ms: r.ms, rows: r.rows, passes: r.passes.slice(0, 30) });
      if (global.gc) global.gc();
    }
  }
  if (!flag('--node-only')) {
    console.log('\nThe page (headless Chromium): a real Ctrl+V, Copy, then Restore of the output');
    console.log('| paste | paste to output | longest block | Copy | Restore | longest block in Restore |\n| --- | --- | --- | --- | --- | --- |');
    for (const mb of sizes) for (const sh of shapes) {
      const text = gen.paste(sh, Math.round(mb * MB), SEED);
      const r = await measurePage(text, { paste: Math.max(120, 30 * mb * 4), copy: 120, restore: cap });
      console.log(pageLine(`${sh} ${mb} MB`, r));
      if (r.errors && r.errors.length) console.log('    page errors: ' + r.errors.join(' | '));
      json.page.push(Object.assign({ shape: sh, mb }, r));
    }
  }
  if (opt('--json')) fs.writeFileSync(opt('--json'), JSON.stringify(json, null, 1));
}

// ---- the gate of run-all ------------------------------------------------------------------------------------------
// Generous limits, far above what this build takes on a slow machine and far below what the slow paths took (NOTES of 1.15.4 gives
// both): a guard against their return, not a race. Each limit names what it guards.
async function gate() {
  let pass = 0, fail = 0;
  const check = (name, ok, detail) => { if (ok) pass++; else fail++; console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? '  (' + detail + ')' : ''}`); };
  // 1. The engine grows with the paste, not faster: four times the text in under eight times the time (mixed shapes, Node).
  {
    const ne = nodeEngine();
    ne.run(gen.paste('mixed', 0.1 * MB, SEED));   // warm the engine up
    const a = ne.run(gen.paste('mixed', 0.5 * MB, SEED)), b = ne.run(gen.paste('mixed', 2 * MB, SEED));
    check('the engine: 4x the paste in under 8x the time (0.5 MB and 2 MB, mixed)', b.ms < 8 * a.ms, `${sec(a.ms)} and ${sec(b.ms)}, x${(b.ms / a.ms).toFixed(1)}`);
    // The names glued to a status word (replaceStatusGluedNames()): one pattern of every person's name over the whole paste took 146 s
    // of a 20 MB paste in 1.15.3, and 105 s for 2,000 people over 3 MB (this check's text). It must still find the glued one.
    ne.eng.context.__t = gen.paste('mixed', 3 * MB, SEED) + '\nContoso - Dana RoePending #12345\n';
    const g = ne.eng.run(`(() => { const persons = [], F = ['Dana','Lukas','Yael','Karim','Petra','Claire','Omer','Ravi','Mei','Owen'], L = ['Roe','Levi','Brenner','Haddad','Dupont','Keller','Okafor','Silva','Novak','Tanaka'];
      for (let i = 0; i < 2000; i++) persons.push({ first: F[i % 10], last: L[(i / 10 | 0) % 10] + (i >= 100 ? 'x' + i : '') });
      const t = Date.now(); const out = replaceStatusGluedNames(__t, persons); return [Date.now() - t, /NAME_\\d+Pending #12345/.test(out)]; })()`);
    check('the names glued to a status word, 2,000 people over 3 MB: under 5 s, and the glued one found', g[0] < 5000 && g[1], sec(g[0]));
    const u = ne.run(gen.paste('users', 1 * MB, SEED));
    // Restore of that export's output: the pattern of every token took 119 s in Node (1.15.3); restoreText() reads it once.
    const r = ne.restore(u.out);
    check('Restore of the output of a 1 MB user export (' + u.rows + ' mapping rows): under 10 s', r.ms < 10000, sec(r.ms));
    // The numbers kept readable, where each first stands (the review gutter): one pass for all of them.
    ne.eng.context.__t = u.out.repeat(3);
    const f = ne.eng.run(`(() => { const vals = []; for (let i = 0; i < 3000; i++) vals.push(String(100000000 + i * 7919)); const t = Date.now(); firstIndexes(__t, vals); return Date.now() - t; })()`);
    check('where 3,000 numbers first stand in a 3 MB output: under 5 s', f < 5000, sec(f));
  }
  // 2. The page: a 1 MB paste never blocks the page for long (the engine runs in the worker), and Copy and Restore stay quick.
  {
    const r = await measurePage(gen.paste('mixed', 1 * MB, SEED), { paste: 120, copy: 60, restore: 60 });
    const p = r.paste || {};
    check('a 1 MB paste: the output within 60 s', p.ms != null && p.ms < 60000, p.stopped ? 'stopped' : sec(p.ms));
    check('…and no task blocks the page for 1.5 s or more (Chrome offers to "Wait" past a few seconds)', p.longest != null && p.longest < 1500, sec(p.longest));
    check('…in the worker', !!(p.fns && p.fns.runEngineAsync), p.fns ? Object.keys(p.fns).join(',') : '');
    check('Copy of it: under 5 s', r.copy && r.copy.ms < 5000, r.copy && (r.copy.stopped ? 'stopped' : sec(r.copy.ms)));
    check('Restore of it: under 15 s, no task of 3 s or more', r.restore && r.restore.ms < 15000 && r.restore.longest < 3000, r.restore && (r.restore.stopped ? 'stopped' : sec(r.restore.ms) + ', longest ' + sec(r.restore.longest)));
    check('no page errors', !(r.errors && r.errors.length), (r.errors || []).join(' | '));
  }
  console.log(`\nTOTAL ${pass}/${pass + fail} passed`);
  process.exit(fail ? 1 : 0);
}

module.exports = { nodeEngine, measurePage, openPage };
if (require.main === module) {
  if (flag('--measure')) measure().catch(e => { console.error(e); process.exit(2); });
  else gate().catch(e => { console.error(e); process.exit(2); });
}
