'use strict';
// Loads the engine (src/pwa/app/engine.js) in plain Node, with no browser and no page (release R8, 1.14.5).
// The context has no document, window or localStorage: the engine must not need them. The tenant registry, the one
// thing the engine keeps in the browser, stays in memory here.
//   const eng = loadEngine('src/pwa/app/engine.js');
//   eng.reset();  const out = eng.sanitize(text, { options: { name: true }, watchList: 'Contoso = ORG' });
//   eng.get('mapping')  // any top-level name of the engine
// The resolver of R15 (1.15.5) is behind an engine-internal switch, off by default: SANITIZER_RESOLVER=1 in the environment turns it
// on in every engine this loader makes (the tests and the benchmark run both ways with it: docs/TESTS.md, "The resolver"), and
// eng.resolver(true) turns it on in one engine. It is no engine setting and nothing is stored.
const fs = require('fs');
const vm = require('vm');

// Checkbox id -> option name in the settings object, as the page's getOptions() reads them. tests/baseline.test.js
// checks this table against the page.
const OPTION_KEYS = {
  optIpInt: 'ipInternal', optIpExt: 'ipExternal', optGuid: 'guid', optMac: 'mac', optSid: 'sid', optEmail: 'email', optFqdn: 'fqdn',
  optExtDomain: 'extDomains', optDomainUser: 'domainUser', optHost: 'hostname', optFields: 'fields', optCompany: 'company',
  optCustom: 'custom', optSecret: 'secret', optCloud: 'cloud', optEntropy: 'entropy', optHash: 'hash', optUserCtxIp: 'userCtxExtIp',
  optName: 'name', optAddress: 'address', optDate: 'date', optZip: 'zip',
};

const STRUCTURED_CLONE_SRC = `globalThis.structuredClone = function structuredClone(v){
  const seen = new Map();
  const c = x => {
    if(x === null || typeof x !== 'object') return x;
    if(seen.has(x)) return seen.get(x);
    if(x instanceof Map){ const m = new Map(); seen.set(x, m); for(const [k, y] of x) m.set(c(k), c(y)); return m; }
    if(x instanceof Set){ const s = new Set(); seen.set(x, s); for(const y of x) s.add(c(y)); return s; }
    if(x instanceof RegExp){ const r = new RegExp(x.source, x.flags); seen.set(x, r); return r; }
    if(x instanceof Date){ const d = new Date(x.getTime()); seen.set(x, d); return d; }
    if(Array.isArray(x)){ const a = []; seen.set(x, a); for(const y of x) a.push(c(y)); return a; }
    const o = {}; seen.set(x, o); for(const k of Object.keys(x)){ if(typeof x[k] === 'function') throw new Error('DataCloneError'); o[k] = c(x[k]); } return o;
  };
  return c(v);
};`;
function loadEngine(file) {
  const code = fs.readFileSync(file, 'utf8');
  const sandbox = { console, atob, btoa, TextEncoder, TextDecoder, URL, URLSearchParams };
  const ctx = vm.createContext(sandbox);
  // structuredClone, as a browser and a worker have it (sanitize() takes the engine's state with it before a paste cleanup, R17), made
  // inside the context so the copies are its own Maps and Sets (Node's would be of another realm).
  vm.runInContext(STRUCTURED_CLONE_SRC, ctx);
  new vm.Script(code, { filename: file }).runInContext(ctx);
  const run = src => vm.runInContext(src, ctx);
  if (process.env.SANITIZER_RESOLVER === '1') run('setResolverMode(true)');
  return {
    context: ctx,
    run,
    get: name => run(name),
    resolver: on => run('setResolverMode(' + (on ? 'true' : 'false') + ')'),
    sanitize: (text, settings) => { ctx.__t = text; ctx.__s = settings; try { return run('sanitize(__t, __s)'); } finally { delete ctx.__t; delete ctx.__s; } },
    // A fresh case, as the tests start one in the page.
    reset: () => run('mapping = new Map(); counters = {}; ignoreSet = new Set(); tenantRegistry = new Map(); shapeOnlyPersons = new Set(); markPrefixesDirty();'),
  };
}

// The settings object for a corpus variant (tests/baseline-corpus.js), as the page builds it from the same screen.
function settingsFor(eng, v) {
  const options = Object.assign({}, eng.run('DEFAULT_ENGINE_OPTIONS'));
  if (v.all !== undefined) for (const k of Object.values(OPTION_KEYS)) options[k] = v.all;
  for (const [id, on] of Object.entries(v.opts || {})) options[OPTION_KEYS[id]] = on;
  return { options, watchList: v.terms || '', allowList: v.allow || '', publicDomains: v.pub || '', hostPatterns: v.hostPat || '',
    customRegex: v.regex || '', pro: !!v.pro, keepOrgTokens: !!v.pro && v.remember !== false };
}

module.exports = { loadEngine, settingsFor, OPTION_KEYS };
