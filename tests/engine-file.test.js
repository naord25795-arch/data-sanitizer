#!/usr/bin/env node
'use strict';
// The engine as a file of its own (release R8, 1.14.5). Plain Node, no browser.
//   node tests/engine-file.test.js
// Checks that the page loads src/pwa/app/engine.js before its own script and hands it its settings, that the engine
// reads nothing of the page (a text scan, and a run where every page name is a trap that records any use), that the
// service worker keeps it for offline use (and answers a failed engine.js with a network error, never with the page) and
// _headers revalidates it, and that it runs in Node with no browser.
// Byte-identical output is tests/baseline.test.js; the release archive is tests/release-guard.test.js.
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const ROOT = path.resolve(__dirname, '..');
const read = p => fs.readFileSync(path.join(ROOT, p), 'utf8');
const PAGE = read('src/pwa/app/index.html');
const ENGINE = read('src/pwa/app/engine.js');
let pass = 0, fail = 0;
const check = (name, ok, detail) => { if (ok) pass++; else fail++; console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${ok || !detail ? '' : '  ' + detail}`); };

// 1. Loading order: config.js, then engine.js, then the page's own script.
{
  const lines = PAGE.split('\n');
  const at = lines.indexOf('<script src="engine.js"></script>');
  check('index.html loads engine.js with a plain script tag', at > 0 && (PAGE.match(/<script[^>]*src=["'][^"']*engine\.js/g) || []).length === 1);
  check('…after config.js and right before the page\'s own script', lines[at - 1] === '<script src="../config.js"></script>' && lines[at + 1] === '<script>', JSON.stringify(lines.slice(at - 1, at + 2)));
  check('the page installs its settings builder (setEngineSettingsSource(buildEngineSettings))', /\nsetEngineSettingsSource\(buildEngineSettings\);\n/.test(PAGE) && /\nfunction buildEngineSettings\(\)\{/.test(PAGE));
  check('engine.js is strict, as the page\'s script is', /^\s*\/\*[\s\S]*?\*\/\s*"use strict";/.test(ENGINE));
  check('sanitize() lives in engine.js only', /\nfunction sanitize\(text, settings\)\{/.test(ENGINE) && !/\nfunction sanitize\(/.test(PAGE));
  // Since 1.15.6 (R17): the passes in sanitizePipeline(), the paste cleanup around them in sanitize(), both in the engine only.
  check('sanitizePipeline() and the paste cleanup (tidyPaste(), tidyProject()) live in engine.js only', ['sanitizePipeline', 'tidyPaste', 'tidyProject'].every(n => new RegExp('\\nfunction ' + n + '\\(').test(ENGINE) && !new RegExp('\\nfunction ' + n + '\\(').test(PAGE)));
}

// 1b. One version for the page and its engine (R10b, 1.14.8): ENGINE_VERSION is written from APP_VERSION, never by hand,
// and the page refuses to run with an engine of another version (the browser half is in tests/baseline.test.js).
{
  const app = (PAGE.match(/^const APP_VERSION = '([^']+)';/m) || [])[1];
  const eng = ENGINE.match(/^const ENGINE_VERSION = '([^']+)';/gm) || [];
  check('engine.js declares ENGINE_VERSION once, equal to APP_VERSION (node tools/stamp-engine-version.js writes it)', eng.length === 1 && eng[0] === `const ENGINE_VERSION = '${app}';`, JSON.stringify({ app, eng }));
  const pageScript = PAGE.slice(PAGE.indexOf('<script src="engine.js"></script>'));
  const at = pageScript.search(/^const APP_VERSION = /m), guard = pageScript.indexOf('engineLoadError');
  check('the page declares APP_VERSION before its engine check, and the check compares ENGINE_VERSION with it', at > 0 && guard > at && /ENGINE_VERSION/.test(pageScript.slice(at, guard + 800)) && /engVer !== APP_VERSION/.test(pageScript.slice(at, guard + 800)));
  check('tools/release.sh stamps the engine and refuses a build whose engine is another version', /node tools\/stamp-engine-version\.js \|\|/.test(read('tools/release.sh')) && /stamp-engine-version\.js --check/.test(read('tools/release.sh')) && /ENGINE_VERSION = '\$VER'/.test(read('tools/release.sh')));
  check('tests/run-all.js stamps it first', /steps = \[\s*(?:\/\/[^\n]*\n\s*)?\['engine version from APP_VERSION', \['tools\/stamp-engine-version\.js'\]\]/.test(read('tests/run-all.js')));
}

// 2. The engine reads nothing of the page: text scan of its code (comments removed).
{
  const code = ENGINE.split('\n').filter(l => !/^\s*(\/\/|\*|\/\*)/.test(l)).map(l => l.replace(/(^|\s)\/\/\s.*$/, '$1')).join('\n');
  const RULES = [
    ['document.', /\bdocument\s*\./], ['window.', /\bwindow\s*\./], ['getElementById / querySelector', /getElementById|querySelector/],
    ['$(\'id\')', /(^|[^\\\w$])\$\(\s*['"]/m], ['navigator.', /\bnavigator\s*\./], ['location.', /(^|[^.\w])location\s*\./m],
    ['the page\'s Pro state (isPro)', /\bisPro\b/], ['getOptions()', /\bgetOptions\s*\(/], ['freeUnlimited() / trialActive()', /\b(?:freeUnlimited|trialActive)\s*\(/],
    ['a network call', /\bfetch\s*\(|\bsendBeacon\s*\(|\bXMLHttpRequest\b|\bWebSocket\b/],
  ];
  const found = RULES.filter(([, re]) => re.test(code)).map(([n]) => n);
  check('engine.js code names no page API, page state or network call', !found.length, found.join(', '));
  const ls = (code.match(/\blocalStorage\b/g) || []).length;
  const lsOk = [...code.matchAll(/\blocalStorage\b/g)].every(m => { const before = code.slice(0, m.index); const fn = (before.match(/\nfunction (\w+)\(/g) || []).pop() || ''; return /loadTenantRegistry|saveTenantRegistry|forgetTenantRegistry/.test(fn); });
  check('localStorage only in the tenant registry (load, save, forget)', ls === 3 && lsOk, ls + ' uses');
}

// 3. The same, by running it: every page name is a trap. Load, then sanitize under default and Pro settings.
{
  const TRAPS = ['document', 'window', 'self', 'navigator', 'location', 'localStorage', 'sessionStorage', 'indexedDB', 'fetch', 'XMLHttpRequest',
    '$', 'isPro', 'getOptions', 'freeUnlimited', 'trialActive', 'rawInput', 'outputArea', 'mapBody', 'toast', 'buildEngineSettings'];
  const touched = new Map();
  const sandbox = { console, atob, btoa, TextEncoder, TextDecoder, URL, URLSearchParams };
  for (const n of TRAPS) Object.defineProperty(sandbox, n, { configurable: true, get() { touched.set(n, (touched.get(n) || 0) + 1); return undefined; } });
  const ctx = vm.createContext(sandbox);
  let err = null;
  try { new vm.Script(ENGINE, { filename: 'engine.js' }).runInContext(ctx); } catch (e) { err = e; }
  check('engine.js loads in plain Node, with no browser', !err, err && String(err));
  const onLoad = new Map(touched);
  check('on load it touches only the tenant registry\'s storage', [...onLoad.keys()].every(k => k === 'localStorage'), JSON.stringify([...onLoad]));
  touched.clear();
  const { cases, VARIANTS } = require('./baseline-corpus');
  const run = src => vm.runInContext(src, ctx);
  let runErr = null, outs = 0;
  try {
    for (const v of VARIANTS) {
      ctx.__s = { options: Object.assign({}, run('DEFAULT_ENGINE_OPTIONS'), v.all === undefined ? {} : Object.fromEntries(Object.keys(run('DEFAULT_ENGINE_OPTIONS')).map(k => [k, v.all]))),
        watchList: v.terms, allowList: v.allow, publicDomains: v.pub, hostPatterns: v.hostPat, customRegex: v.regex, pro: !!v.pro, keepOrgTokens: !!v.pro };
      // tokenNotes(), which the page calls when it copies the output (R13b), runs on every output too.
      for (const c of cases(60)) { ctx.__t = c.text; run('mapping = new Map(); counters = {}; ignoreSet = new Set(); tokenNotes(sanitize(__t, __s))'); outs++; }
    }
    run('mapping = new Map(); counters = {};'); ctx.__t = 'User: jdoe99 on DESKTOP-4F1KQ9A'; run('sanitize(__t)'); outs++;   // no settings: the defaults
    ctx.__t = 'Contoso'; run('isReservedToken("USER_01"); rebuildAllowSet(); customToken(__t, "ORG", "Organization")'); outs++;   // engine functions the page calls between runs
  } catch (e) { runErr = e; }
  check(`it sanitizes ${outs} inputs under ${VARIANTS.length} settings with no page`, !runErr, runErr && String(runErr.stack || runErr).split('\n').slice(0, 2).join(' | '));
  const bad = [...touched].filter(([k]) => k !== 'localStorage');
  check('while running it touches no page name (only the tenant registry\'s storage, with keepOrgTokens)', !bad.length, JSON.stringify(bad));
  check('sanitize(text) with no settings and no page uses DEFAULT_ENGINE_OPTIONS', run('sanitize("x"), JSON.stringify(normalizeEngineSettings(null).options) === JSON.stringify(DEFAULT_ENGINE_OPTIONS)') === true);
  // The second argument: only a plain object is settings ([...].map(sanitize) passes an index, as before 1.14.5).
  ctx.__t = 'Customer: Contoso\nUser: jdoe99 from 192.0.2.40 and dana.levi@contoso.example';
  const fresh = 'mapping = new Map(); counters = {}; ignoreSet = new Set(); ';
  const plain = run(fresh + 'sanitize(__t)'), withIndex = run(fresh + 'sanitize(__t, 1)'), withArray = run(fresh + 'sanitize(__t, [1])'), withEmpty = run(fresh + 'sanitize(__t, {})');
  const ipOn = run(fresh + 'sanitize(__t, { options: { ipExternal: true } })');
  check('a second argument that is not a plain object is ignored; {} is the defaults', withIndex === plain && withArray === plain && withEmpty === plain, JSON.stringify([plain, withIndex, withArray, withEmpty]));
  check('a partial settings object changes only what it names', /IP_EXT_01/.test(ipOn) && ipOn.replace(/IP_EXT_01/, '192.0.2.40') === plain, ipOn);
}

// 4. Offline and caching.
// A large file grows linearly (independent review of 1.15.1, round 1): reading the whole mapping each time a spelling joined an entity
// made the first paste of a 3 MB CSV about 14 times slower. Four times the rows (accounts with their UPN, DOMAIN\\user and URL-encoded
// UPN, a company with a suffix, one MAC written two ways) must take well under eight times as long: linear is about four, the bug
// was about twenty. A ratio, so the machine's speed does not matter.
{
  const { loadEngine, settingsFor } = require('./engine-node');
  const make = n => { const rows = ['DisplayName,UserPrincipalName,SamAccountName,DomainUser,Company,MAC,MacDashed,LoginUrl'];
    for (let i = 0; i < n; i++) { const h = (i >> 8).toString(16).padStart(2, '0') + ':' + (i & 255).toString(16).padStart(2, '0');
      rows.push(`"Roe${i}, Jane",jane.roe${i}@contoso.example,jroe${i},CONTOSO\\jroe${i},"Vendor${i % 40} B.V.",00:1A:2B:3C:${h.toUpperCase()},00-1a-2b-3c-${h.replace(':', '-')},https://portal.example/u?user=jane.roe${i}%40contoso.example`); }
    return rows.join('\n'); };
  const time = n => { const e = loadEngine(path.join(ROOT, 'src/pwa/app/engine.js')); const st = settingsFor(e, { id: 'default' }); e.reset(); const t = Date.now(); e.sanitize(make(n), st); return Math.max(1, Date.now() - t); };
  const a = time(2000), b = time(8000);
  check('a large file grows linearly: 8,000 account rows take under 8 times the time of 2,000 (R13 review timing guard)', b / a < 8, `${a} ms and ${b} ms, ratio ${(b / a).toFixed(1)}`);
}
// The token notes grow linearly too (independent review of R13b, round 1): each address domain was compared with every name of the
// customer's, so 12,000 rows of distinct NetBIOS domains and senders took 13 s at each Copy. tokenNotes() on four times the rows must take
// well under eight times as long (linear is about four; the bug was about twelve to sixteen).
{
  const { loadEngine, settingsFor } = require('./engine-node');
  const ip = (...o) => o.join('.');
  const make = n => { const rows = ['Customer: Contoso', 'Time,DeviceName,AccountUpn,Sender,RemoteIP'];
    for (let i = 0; i < n; i++) rows.push(`2026-11-07,ws${i},NBDOM${i}\\jroe${i},ext${i}@zq${(i * 7919) % 100000}lab.example,${ip(10, 2, (i >> 8) & 255, i & 255)}`);
    return rows.join('\n'); };
  const time = n => { const e = loadEngine(path.join(ROOT, 'src/pwa/app/engine.js')); const st = settingsFor(e, { id: 'default' }); e.reset(); e.context.__o = e.sanitize(make(n), st);
    const t = Date.now(); e.run('tokenNotes(__o)'); return Math.max(1, Date.now() - t); };
  const a = time(2000), b = time(8000);
  check('the token notes grow linearly: on 8,000 rows of distinct domains tokenNotes() takes under 8 times the time of 2,000 (R13b review timing guard)', b / a < 8, `${a} ms and ${b} ms, ratio ${(b / a).toFixed(1)}`);
}

{
  const sw = read('src/pwa/app/sw.js');
  let assets = null;
  const self = { location: { origin: 'https://datasanitizer.example' }, addEventListener: (t, f) => { if (t === 'install') f({ waitUntil: p => p }); }, skipWaiting() {}, clients: { claim() {} } };
  const caches = { open: async () => ({ addAll: async a => { assets = a; } }) };
  vm.runInNewContext(sw, { self, caches, fetch: () => Promise.reject(new Error('offline')), URL, console });
  setTimeout(() => {
    check('the service worker caches engine.js at install, with the page', Array.isArray(assets) && assets.includes('./engine.js') && assets.includes('./index.html'), JSON.stringify(assets));
    const headers = read('src/pwa/_headers');
    check('_headers revalidates /app/engine.js (Cache-Control: no-cache)', /\n\/app\/engine\.js\n\s+Cache-Control: no-cache\n/.test(headers));
    swFallback().then(() => { console.log(`TOTAL ${pass}/${pass + fail} passed`); process.exit(fail ? 1 : 0); });
  }, 50);
}

// 5. Offline and failing: the service worker answers a failed page load with the cached page, a failed script (engine.js)
//    with a network error, never with HTML, and a cached file with the cached copy (1.14.5).
async function swFallback() {
  const sw = read('src/pwa/app/sw.js');
  const listeners = {};
  const cache = new Map([['https://datasanitizer.example/app/index.html', 'PAGE'], ['https://datasanitizer.example/app/icons/icon-192.png', 'ICON']]);
  const self = { location: { origin: 'https://datasanitizer.example' }, addEventListener: (t, f) => { listeners[t] = f; }, skipWaiting() {}, clients: { claim() {} } };
  const abs = u => new URL(u, 'https://datasanitizer.example/app/sw.js').href;
  const caches = { open: async () => ({ put: async () => {}, addAll: async () => {} }), match: async r => cache.get(abs(typeof r === 'string' ? r : r.url)), keys: async () => [], delete: async () => true };
  const Response = { error: () => 'NETWORK_ERROR' };
  vm.runInNewContext(sw, { self, caches, fetch: () => Promise.reject(new Error('offline')), URL, Response, console });
  const answer = (url, mode) => new Promise(res => listeners.fetch({ request: { method: 'GET', url, mode }, respondWith: p => Promise.resolve(p).then(res) }));
  check('offline, a page load gets the cached page', (await answer('https://datasanitizer.example/app/', 'navigate')) === 'PAGE');
  const eng = await answer('https://datasanitizer.example/app/engine.js', 'no-cors');
  check('offline and not cached, engine.js gets a network error, never the page', eng === 'NETWORK_ERROR', String(eng));
  check('offline, a cached file gets its cached copy', (await answer('https://datasanitizer.example/app/icons/icon-192.png', 'no-cors')) === 'ICON');
}
