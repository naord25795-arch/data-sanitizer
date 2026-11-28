// Shared test harness: loads a real build in headless Chromium and exposes a clean sanitize().
// Synthetic data only. Never paste real tickets into these files.
const path = require('path');
const fs = require('fs');

async function openBuild(file, { stubChrome = false, skipTour = false } = {}) {
  // Loaded here, not at the top: openEngine() (plain Node) must work where Playwright is not installed.
  const { chromium } = require('playwright');
  const browser = await chromium.launch();
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  const errors = [];
  page.on('pageerror', e => errors.push(String(e)));
  if (skipTour) await page.addInitScript(() => { try { localStorage.setItem('sanitizer_onboarded_v1', '1'); } catch (e) {} });
  if (stubChrome) {
    await page.addInitScript(() => {
      const noop = () => {};
      const ev = { addListener: noop, removeListener: noop };
      window.chrome = { runtime: { onMessage: ev, sendMessage: noop, getURL: s => s, id: 'x', lastError: null },
                        storage: { local: { get: (k, cb) => cb && cb({}), set: noop, remove: noop }, onChanged: ev,
                                   session: { get: (k, cb) => cb && cb({}), set: noop } },
                        tabs: { query: (q, cb) => cb && cb([]) }, sidePanel: {} };
    });
  }
  await page.goto('file://' + path.resolve(file));
  await page.waitForFunction(() => typeof sanitize === 'function');
  // The resolver of R15 (1.15.5) is behind an engine-internal switch, off by default: SANITIZER_RESOLVER=1 turns it on in the page for a
  // test run (docs/TESTS.md, "The resolver"). The page itself never turns it on.
  if (process.env.SANITIZER_RESOLVER === '1') await page.evaluate(() => { if (typeof setResolverMode === 'function') setResolverMode(true); });
  return { browser, page, errors };
}

// Fresh, default-settings run: no carry-over between cases unless `keep` is true.
async function run(page, text, { keep = false, opts = {} } = {}) {
  return page.evaluate(({ text, keep, opts }) => {
    if (!keep) { mapping = new Map(); counters = {}; ignoreSet = new Set(); }
    for (const [id, v] of Object.entries(opts)) { const el = document.getElementById(id); if (el) el.checked = v; }
    const out = sanitize(text);
    const rows = [...mapping.entries()].map(([k, v]) => ({ key: k, token: v.token, category: v.category }));
    return { out, rows };
  }, { text, keep, opts });
}
// Serves a build over http on 127.0.0.1 (a free port, loopback only) for tests that reload the page or open a
// second tab of the same profile. On file:// headless Chromium can hand a reloaded page an older copy of
// localStorage, and keep it: seen on about one reload in three after the app wrote a key. Serves the folder
// above the build's own (src/pwa for src/pwa/app/index.html), so its ../ links resolve. Open the pages in a
// context with serviceWorkers: 'block', so the app's service worker never caches the build under test.
function serveBuild(file) {
  const http = require('http');
  const fs = require('fs');
  const abs = path.resolve(file);
  const root = path.dirname(path.dirname(abs));
  const types = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.json': 'application/json', '.svg': 'image/svg+xml',
    '.png': 'image/png', '.webmanifest': 'application/manifest+json', '.txt': 'text/plain' };
  const server = http.createServer((req, res) => {
    const rel = decodeURIComponent(String(req.url || '/').split('?')[0]);
    const f = path.join(root, rel);
    if (!f.startsWith(root + path.sep) || !fs.existsSync(f) || fs.statSync(f).isDirectory()) { res.writeHead(404); res.end(); return; }
    res.writeHead(200, { 'content-type': (types[path.extname(f)] || 'application/octet-stream') + '; charset=utf-8', 'cache-control': 'no-store' });
    fs.createReadStream(f).pipe(res);
  });
  return new Promise((resolve, reject) => {
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => resolve({
      url: 'http://127.0.0.1:' + server.address().port + '/' + path.relative(root, abs).split(path.sep).join('/'),
      close: () => new Promise(r => server.close(() => r())),
    }));
  });
}
// The engine alone, in plain Node, with no browser (release R8, 1.14.5): openEngine('src/pwa/app/engine.js') returns
// { browser, page, errors } like openBuild, so run() and page.evaluate(fn, arg) work unchanged for code that only
// touches the engine. A small stand-in for the screen holds the option checkboxes, the five lists and outputArea, and a
// builder reads them the way the page's buildEngineSettings() does (no Pro, no tenant registry). A function that calls
// a page function (buildReviewQueue, buildRestoreMap, scanLeaks…) fails with a ReferenceError: keep those for the browser.
function openEngine(file) {
  const { loadEngine, OPTION_KEYS } = require('./engine-node');
  const eng = loadEngine(file);
  const ctx = eng.context;
  const def = eng.run('DEFAULT_ENGINE_OPTIONS');
  const els = {};
  const el = id => els[id] || (els[id] = { id, checked: false, value: '' });
  for (const [id, key] of Object.entries(OPTION_KEYS)) el(id).checked = !!def[key];
  const LISTS = { watchList: 'customTerms', allowList: 'allowList', publicDomains: 'customPublicDomains', hostPatterns: 'hostPatterns', customRegex: 'customRegex' };
  for (const id of Object.values(LISTS)) el(id);
  el('outputArea');
  const known = new Set(Object.keys(els));
  ctx.document = { getElementById: id => known.has(id) ? el(id) : null };
  ctx.outputArea = el('outputArea');
  ctx.__screenSettings = () => {
    const s = { pro: false, keepOrgTokens: false };
    Object.defineProperty(s, 'options', { enumerable: true, get: () => { const o = {}; for (const [id, key] of Object.entries(OPTION_KEYS)) o[key] = el(id).checked; return o; } });
    for (const [k, id] of Object.entries(LISTS)) Object.defineProperty(s, k, { enumerable: true, get: () => el(id).value });
    return s;
  };
  eng.run('setEngineSettingsSource(__screenSettings)');
  // Restore lives in the page, but buildRestoreMap() and restoreRegex() are plain functions of the mapping (as the benchmark reads
  // them): load them from the page's source, so the fixtures' Restore checks (roundTrip, restoreProbe) run in Node too (R13).
  { const html = fs.readFileSync(path.join(path.dirname(file), 'index.html'), 'utf8');
    const fnSrc = name => { const s = html.indexOf('\nfunction ' + name + '('); if (s < 0) return ''; const e = html.indexOf('\n}\n', s); return html.slice(s + 1, e + 3); };
    const src = fnSrc('buildRestoreMap') + '\n' + fnSrc('restoreRegex');
    if (src.trim()) eng.run(src); }
  const page = {
    evaluate: async (fn, arg) => {
      ctx.__arg = arg === undefined ? undefined : JSON.parse(JSON.stringify(arg));
      const json = eng.run('(() => { const r = (' + fn.toString() + ')(__arg); return r === undefined ? undefined : JSON.stringify(r); })()');
      return json === undefined ? undefined : JSON.parse(json);
    },
  };
  return { browser: { close: async () => {} }, page, errors: [] };
}
module.exports = { openBuild, run, serveBuild, openEngine };
