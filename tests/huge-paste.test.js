#!/usr/bin/env node
'use strict';
// Huge pastes without a freeze (release R13d, 1.15.4): the engine in a Web Worker, and the slow paths read in one pass, change no byte.
//   node tests/huge-paste.test.js [src/pwa/app/index.html] [--node-only]
// Plain Node (no browser):
//   1. ENGINE_STATE_NAMES names every top-level `let` of engine.js but the three that do not travel, and the snapshot and install
//      functions carry each one;
//   2. a run "through a worker" (the state cloned out, a second engine runs it, the state cloned back, as the browser's postMessage
//      does) leaves the same output and the same whole state as a run in place, on the baseline corpus (every variant, the two long
//      cases, the large log);
//   3. restoreText() gives what text.replace(restoreRegex(rev), …) gives, on the corpus outputs, their altered spellings and
//      odd mappings; tokensSeenAsWords() what one pattern per token gives; firstIndexes() what indexOf() gives;
//   4. replaceStatusGluedNames() gives what its 1.15.3 version gives (kept below as the reference), on header bars and the corpus.
// In the browser (the build served over http on 127.0.0.1, so a worker can start):
//   5. the worker and the in-page engine give the same output, mapping, counters, ignore list, kept numbers and leftovers on the
//      whole baseline corpus (each run of the worker installed with installEngineResult());
//   6. a big paste through the page (a real Ctrl+V): the progress overlay and its bar, the same output and mapping as the engine in
//      the page, no input reaches the page during the run, Cancel and Escape change nothing, a dropped result when the case changed;
//   7. the page runs the engine itself where a worker cannot start (file://) or answers for another engine version;
//   8. a big file goes through the worker to its preview, with the mapping of a run in the page; the tenant registry is saved as a
//      run in the page saves it.
// Synthetic data only.
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const ROOT = path.resolve(__dirname, '..');
const args = process.argv.slice(2);
const FILE = path.resolve(args.find(a => !a.startsWith('--')) || path.join(ROOT, 'src/pwa/app/index.html'));
const ENGINE = path.join(path.dirname(FILE), 'engine.js');
const NODE_ONLY = args.includes('--node-only');
const REVIEW_ONLY = args.includes('--review-only');   // only part 9 in the browser (while fixing it)
const { loadEngine, settingsFor } = require('./engine-node');
const { cases, largeLog, VARIANTS } = require('./baseline-corpus');
const gen = require('./timing-gen');

let pass = 0, fail = 0;
const check = (name, ok, detail) => { if (ok) pass++; else fail++; console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${ok || !detail ? '' : '\n      ' + detail}`); };
const ser = v => JSON.stringify(v, (k, x) => x instanceof Map ? { __map: [...x] } : x instanceof Set ? { __set: [...x] } : x instanceof RegExp ? { __re: x.source, f: x.flags } : x);
const SRC = fs.readFileSync(ENGINE, 'utf8');
const HTML = fs.readFileSync(FILE, 'utf8');
const fnSrc = name => { const s = HTML.indexOf('\nfunction ' + name + '('); if (s < 0) return ''; const e = HTML.indexOf('\n}\n', s); return HTML.slice(s + 1, e + 3); };
const constSrc = name => { const m = HTML.match(new RegExp('\\nconst ' + name + ' = [^\\n]*\\n')); return m ? m[0] : ''; };
function pageEngine() {   // the engine with the page's Restore and review helpers, as the benchmark loads Restore
  const e = loadEngine(ENGINE);
  e.run(['buildRestoreMap', 'restoreRegex', 'restoreText', 'tokensSeenAsWords', 'firstIndexes'].map(fnSrc).join('\n') + constSrc('NUMERIC_ORDER'));
  return e;
}

// ---- 1. the state that travels ----------------------------------------------------------------------------------
{
  const lets = [];
  for (const m of SRC.matchAll(/^let (.*?);/gm)) for (const part of m[1].split(/,(?![^{]*\})/)) lets.push(part.trim().split(/\s*=/)[0]);
  const NOT = ['engineSettingsSource', 'runSettings', 'engineProgressHook', 'resolverMode'];   // resolverMode: R15's switch, carried apart (1.15.5)
  const e = loadEngine(ENGINE);
  const names = e.run('ENGINE_STATE_NAMES');
  const want = lets.filter(n => !NOT.includes(n)).sort();
  check(`ENGINE_STATE_NAMES names every top-level let of engine.js but ${NOT.join(', ')} (${want.length})`, JSON.stringify([...names].sort()) === JSON.stringify(want),
    'missing: ' + want.filter(n => !names.includes(n)).join(', ') + ' | extra: ' + names.filter(n => !want.includes(n)).join(', '));
  const snapKeys = Object.keys(e.run('engineStateSnapshot()')).sort();
  check('engineStateSnapshot() gives each of them, the two session sets and the resolver\'s switch', JSON.stringify(snapKeys) === JSON.stringify([...names, 'idMaskOnce', 'idKeepOk', 'resolverMode'].sort()), snapKeys.join(','));
  const inst = SRC.slice(SRC.indexOf('function installEngineState('), SRC.indexOf('\n}\n', SRC.indexOf('function installEngineState(')));
  const missing = names.filter(n => !new RegExp('(?:^|[\\s;{])' + n.replace(/\$/g, '\\$') + ' = s\\.' + n.replace(/\$/g, '\\$') + ';').test(inst));
  check('installEngineState() assigns each of them', !missing.length, missing.join(', '));
  check('engine.js answers a run only inside a worker, and names its version in every reply', /if\(typeof WorkerGlobalScope !== 'undefined' && typeof self !== 'undefined' && self instanceof WorkerGlobalScope\)/.test(SRC)
    && (SRC.match(/version: ENGINE_VERSION/g) || []).length >= 4);
}

// ---- 2. a run through a worker, in Node -------------------------------------------------------------------------------
if (!REVIEW_ONLY) {
  const t0 = Date.now();
  const R = loadEngine(ENGINE), P = loadEngine(ENGINE), W = loadEngine(ENGINE);
  const stateOf = e => ser(structuredClone(e.run('engineStateSnapshot()')));   // cloned into this realm, so its Maps and Sets serialize
  // A page (P) that sends each run to a worker (W) the way the browser does: its state structured-cloned out, the worker's back.
  const viaWorker = (text, settings) => {
    W.context.__msg = structuredClone({ text, settings, state: P.run('engineStateSnapshot()') });
    const reply = structuredClone(W.run('(() => { installEngineState(__msg.state); const out = sanitize(__msg.text, __msg.settings); return { out, state: engineStateSnapshot() }; })()'));
    P.context.__st = reply.state; P.run('installEngineState(__st)'); delete P.context.__st;
    return reply.out;
  };
  const cs = cases(), log = largeLog();
  const jobs = [];
  for (const v of VARIANTS) jobs.push({ v, items: cs, keep: false });
  for (const vid of ['default', 'investigate']) jobs.push({ v: VARIANTS.find(x => x.id === vid), items: cs, keep: true });
  for (const vid of ['default', 'all-on', 'rules-pro']) jobs.push({ v: VARIANTS.find(x => x.id === vid), items: [{ id: 'log', text: log }], keep: false });
  let runs = 0, outDiff = [], stateDiff = [];
  for (const j of jobs) {
    const sR = settingsFor(R, j.v), sP = settingsFor(P, j.v);
    R.reset(); P.reset();
    for (const it of j.items) {
      if (!j.keep) { R.reset(); P.reset(); }
      const a = R.sanitize(it.text, sR), b = viaWorker(it.text, sP);
      runs++;
      if (a !== b) outDiff.push(j.v.id + '/' + it.id);
      else if (stateOf(R) !== stateOf(P)) stateDiff.push(j.v.id + '/' + it.id);
    }
  }
  check(`a run through a worker gives the output of a run in place on all ${runs} corpus runs`, !outDiff.length, outDiff.slice(0, 6).join(', '));
  check('…and leaves the same whole state (every name of ENGINE_STATE_NAMES and the session sets) after each run', !stateDiff.length, stateDiff.slice(0, 6).join(', '));
  console.log(`      (${runs} runs in ${((Date.now() - t0) / 1000).toFixed(1)} s)`);
}

// ---- 3. Restore and the other one-pass readings ----------------------------------------------------------------------
if (!REVIEW_ONLY) {
  const e = pageEngine();
  let n = 0, bad = [];
  const cmp = (label, text) => {
    e.context.__t = text;
    const r = e.run(`(() => { const rev = buildRestoreMap(); let h = 0; const a = __t.replace(restoreRegex(rev), t => { const v = rev.get(t.toUpperCase()); if(v != null){ h++; return v; } return t; }); const b = restoreText(__t, rev); return a === b.text && h === b.hits; })()`);
    n++; if (!r && bad.length < 6) bad.push(label);
  };
  // Spellings an AI writes, and the edges of the pattern: lower case, glued to the next token or word, a plural, a digit after, a domain
  // or a dash after, "_" around, letters the "i" flag treats apart (ſ, K, ı, ß), a token after letters.
  const muts = t => [['as written', t], ['lower case', t.toLowerCase()], ['doubled', t.replace(/([A-Z]+_\d+)/g, '$1$1')], ['plural', t.replace(/([A-Z]+_\d+)/g, '$1s')],
    ['digit after', t.replace(/([A-Z]+_\d+)/g, '$11')], ['domain after', t.replace(/([A-Z]+_\d+)/g, '$1.com')], ['dots after', t.replace(/([A-Z]+_\d+)/g, '$1...')], ['dash after', t.replace(/([A-Z]+_\d+)/g, '$1-x')],
    ['underscores', t.replace(/([A-Z]+_\d+)/g, '_$1_')], ['folding letters', t.replace(/ /g, 'ſ').replace(/S/g, 'ſ').replace(/K/g, '\u212A').replace(/I/g, 'ı')], ['after letters', t.replace(/([A-Z]+_\d+)/g, 'x$1')],
    ['backslash pairs', t.replace(/([A-Z]+_\d+)\\+([A-Z]+_\d+)/g, '$1\\\\$2')], ['%40 after', t.replace(/@/g, '%40')],
    ['after an address', t.replace(/([A-Z]+_\d+@[A-Za-z0-9.\-]+)/g, '$1-x $1.-y $1._z $1..')],
    // Since 1.15.11: right after an encoded "/" (an Azure portal link's ARM id), %2F and %2f; restoreText() missed it (independent review).
    ['after %2F', t.replace(/([A-Z]+_\d+)/g, '%2F$1 x%2f$1')]];
  let i = 0;
  for (const c of cases()) {
    e.reset();
    const out = e.sanitize(c.text, settingsFor(e, VARIANTS[i++ % VARIANTS.length]));
    for (const [k, t] of muts(out)) cmp(c.id + ' ' + k, t);
  }
  for (const sh of ['users', 'mixed']) {
    e.reset(); const out = e.sanitize(gen.paste(sh, 250000, 11), {});
    for (const [k, t] of muts(out.slice(0, 150000))) cmp(sh + ' ' + k, t);
  }
  // Mappings no run makes: keys in lower case, with a rest that starts with a symbol, with no "_", a prefix with no digit-ending token.
  const odd = [[['ORG_01', 'Contoso'], ['org_02', 'Fabrikam'], ['@HOME', 'x'], ['TEAM', 'Blue'], ['USER_01@CONTOSO.EXAMPLE', 'a'], ['USER_01', 'b'], ['DOMAIN_01\\USER_01', 'c'], ['UPN=USER_01', 'd']],
    [['@HOME', 'x'], ['TEAM', 'Blue']], [['ß_01', 'x'], ['SS_01', 'y']]];
  const oddText = 'ORG_01ORG_01 org_02 ORG_02 TEAM TEAMS xTEAM @HOME a@HOME USER_01@contoso.example USER_01@CONTOSO.EXAMPLE.test USER_01@CONTOSO.EXAMPLE' + '-x USER_01@CONTOSO.EXAMPLE' + '.-y USER_01@CONTOSO.EXAMPLE' + '.. USER_01 DOMAIN_01\\USER_01 domain_01\\user_01 UPN=USER_01 upn=user_0123 ß_01 SS_01 ss_01 x_ORG_01 ORG_01_12TEAM';
  for (const rows of odd) {
    e.context.__rows = rows; e.context.__t = oddText;
    const r = e.run(`(() => { const rev = new Map(__rows); let h = 0; const a = __t.replace(restoreRegex(rev), t => { const v = rev.get(t.toUpperCase()); if(v != null){ h++; return v; } return t; }); const b = restoreText(__t, rev); return [a === b.text && h === b.hits, a, b.text]; })()`);
    n++; if (!r[0] && bad.length < 8) bad.push('odd mapping: ' + JSON.stringify(r.slice(1)));
  }
  check(`restoreText() gives the replace of restoreRegex(), and its count, on ${n} texts and mappings`, !bad.length, bad.join(' | '));
  // tokensSeenAsWords() and the pattern per token; firstIndexes() and indexOf().
  let n2 = 0, bad2 = [];
  for (const c of cases().slice(0, 160)) {
    e.reset(); const out = e.sanitize(c.text, settingsFor(e, VARIANTS[1]));
    e.context.__t = out + ' secret_01 SECRET_0 xSECRET_01 SECRET_01x';
    const r = e.run(`(() => { const toks = [...new Set([...mapping.values()].map(i => i.token))].concat(['SECRET_01', 'CARD_99', 'ODD-1']); const a = toks.filter(t => new RegExp('\\\\b' + escapeRegExp(t) + '\\\\b', 'i').test(__t)); const b = tokensSeenAsWords(__t, toks); return a.length === b.length && a.every(t => b.includes(t)); })()`);
    n2++; if (!r && bad2.length < 4) bad2.push(c.id);
    const r2 = e.run(`(() => { const vals = (__t.match(/\\d{5,9}/g) || []).slice(0, 40).concat(['123456789', '000', 'abc', 'TOKEN']); const at = firstIndexes(__t, vals); return vals.every(v => at.get(v) === __t.indexOf(v)); })()`);
    n2++; if (!r2 && bad2.length < 4) bad2.push('firstIndexes ' + c.id);
  }
  check(`tokensSeenAsWords() and firstIndexes() give what a pattern per token and indexOf() give (${n2} texts)`, !bad2.length, bad2.join(', '));
  const toks = ['USER_10', 'USER_9', 'USER_100', 'HOST_02', 'host_1', 'IP_INT_03', 'IP_INT_3', 'A_1', 'a_01', 'Z_9'];
  const ok = toks.every(a => toks.every(b => Math.sign(e.run('NUMERIC_ORDER').compare(a, b)) === Math.sign(a.localeCompare(b, undefined, { numeric: true }))));
  check('NUMERIC_ORDER orders as localeCompare(…, {numeric: true})', ok);
}

// ---- 4. replaceStatusGluedNames(), against its 1.15.3 version ---------------------------------------------------------------
if (!REVIEW_ONLY) {
  // The 1.15.3 function, unchanged: the reference.
  const REF = `function replaceStatusGluedNames(text, persons){
  const forms = new Map();
  const add = p => { if(p && p.first && p.last) for(const f of [p.first + ' ' + p.last, p.last + ' ' + p.first]) if(!forms.has(f.toLowerCase())) forms.set(f.toLowerCase(), p); };
  persons.forEach(add);
  for(const info of mapping.values()) if(info.person && info.person.last && info.canonical) add(info.person);
  if(!forms.size) return text;
  const alt = [...forms.keys()].sort((a, b) => b.length - a.length).map(k => k.split(' ').map(escapeRegExp).join('[ \\\\t]+')).join('|');
  const re = new RegExp('(?<![' + WORDCH + '._@\\\\\\\\/])(?:' + alt + ')(?=[A-Za-z])', 'gi');
  return replaceOutsideTokens(text, re, function(m){
    const a = arguments, n = a.length, named = typeof a[n - 1] === 'object', off = named ? a[n - 3] : a[n - 2], str = named ? a[n - 2] : a[n - 1];
    const after = str.slice(off + m.length);
    if(!STATUS_AFTER_RE.test(after) && !RUNNER_BUTTON_AFTER_RE.test(after)) return m;
    const p = forms.get(m.replace(/[ \\t]+/g, ' ').toLowerCase());
    return (p && personToken(p, CATEGORIES.NAME.label)) || m;
  });
}`;
  const NEW = loadEngine(ENGINE), OLD = loadEngine(ENGINE);
  OLD.run(REF);
  check('the reference is the 1.15.3 function (its pattern and test, word for word)', OLD.run('replaceStatusGluedNames.toString()').includes("str.slice(off + m.length)") && !OLD.run('replaceStatusGluedNames.toString()').includes('statusGluedLines'));
  const F = ['Dana', 'Lukas', 'Yael', 'Karim', 'Petra', 'Claire', 'Omer', 'Ravi', 'Mei', 'Will'], L = ['Roe', 'Levi', 'Brenner', 'Haddad', 'Dupont', 'Keller', 'Okafor', 'Da', 'Stone', "O'Brien"];
  const ST = ['Pending', 'Open', 'New', 'On-hold', 'Hold', 'Solved', 'Closed', 'Copy', 'Copy as close note', 'Copy as internal note', 'Opened', 'Copyright', 'pending'];
  const texts = [];
  let seed = 9; const r = () => (seed = (seed * 1103515245 + 12345) % 2147483648) / 2147483648, pick = a => a[Math.floor(r() * a.length)];
  for (let i = 0; i < 260; i++) {
    const lines = [];
    const people = Array.from({ length: 1 + Math.floor(r() * 4) }, () => [pick(F), pick(L)]);
    lines.push('Requester\n' + people[0].join(' '));
    for (let k = 0; k < 2 + Math.floor(r() * 6); k++) {
      const [f, l] = pick(people), st = pick(ST), sep = pick([' ', '\t', '  ']), eol = pick(['\n', '\r\n', '']);
      lines.push(pick(['ContosoContoso - ', 'Fabrikam-', '', 'x', 'Ticket: ', 'HOST_01 ', '@']) + pick([f + sep + l, l + sep + f, f.toUpperCase() + sep + l, f + sep + l + 'x']) + st + pick([' #12345', '', ' ', '\n']) + eol);
      lines.push(pick(['From: ' + f + ' ' + l + ' <' + f.toLowerCase() + '@contoso.example>', f + ' ' + l + ' wrote:', 'Hi ' + f + ',', 'Open the file', 'Pending review']));
    }
    texts.push(lines.join(pick(['\n', '\r\n'])));
  }
  let n = 0, bad = [];
  const both = (text, settings, keep) => {
    if (!keep) { NEW.reset(); OLD.reset(); }
    const a = OLD.sanitize(text, settings), b = NEW.sanitize(text, settings);
    n++;
    if (a !== b || ser(structuredClone([...OLD.get('mapping')])) !== ser(structuredClone([...NEW.get('mapping')]))) bad.push(JSON.stringify(text.slice(0, 120)));
  };
  for (const t of texts) both(t, { options: { name: true } }, false);
  for (const t of texts.slice(0, 80)) both(t, {}, false);
  NEW.reset(); OLD.reset(); for (const t of texts.slice(0, 60)) both(t, { options: { name: true } }, true);   // one case: the names of earlier pastes
  for (const c of cases()) both(c.text, { options: { name: true } }, false);
  check(`replaceStatusGluedNames() gives the output and mapping of its 1.15.3 version on ${n} texts (header bars, Runner buttons, CRLF, one case)`, !bad.length, bad.slice(0, 3).join(' | '));
  // The lines it reads: none without a glued status word; the line of each.
  const lines = NEW.run(`[statusGluedLines('a\\nDana RoePending #1\\nb', ['dana roe']), statusGluedLines('Dana Roe Pending', ['dana roe']), statusGluedLines('x\\r\\nDANA ROECopy\\r\\n', ['dana roe']), statusGluedLines('a', ['da\\nna'])]`);
  check('statusGluedLines(): the glued line only, with its line break; null for a name with a line break in it', JSON.stringify(lines) === JSON.stringify([[[2, 21]], [], [[3, 17]], null]), JSON.stringify(lines));
}

// ---- 5 to 8. in the browser ----------------------------------------------------------------------------------------------
(async () => {
  if (NODE_ONLY) return finish();
  const { chromium } = require('playwright');
  const { serveBuild } = require('./harness');
  const srv = await serveBuild(FILE);
  const browser = await chromium.launch();
  const open = async (url, opts) => {
    const ctx = await browser.newContext(Object.assign({ serviceWorkers: 'block', permissions: ['clipboard-read', 'clipboard-write'] }, opts || {}));
    const page = await ctx.newPage();
    const errors = [];
    page.on('pageerror', e => errors.push(String(e)));
    await page.addInitScript(() => { try { localStorage.setItem('sanitizer_onboarded_v1', '1'); } catch (e) {} });
    await page.goto(url);
    await page.waitForFunction(() => typeof sanitize === 'function' && typeof runEngineAsync === 'function');
    return { ctx, page, errors };
  };
  try {
    // 5. The whole baseline corpus: the worker against the page, in one page, each run on the same screen settings and the same case.
    if (!REVIEW_ONLY) {
      const { ctx, page, errors } = await open(srv.url);
      const cs = cases(), log = largeLog();
      const jobs = [];
      for (const v of VARIANTS) jobs.push({ v, items: cs, keep: false });
      for (const vid of ['default', 'investigate']) jobs.push({ v: VARIANTS.find(x => x.id === vid), items: cs, keep: true });
      for (const vid of ['default', 'all-on', 'rules-pro']) jobs.push({ v: VARIANTS.find(x => x.id === vid), items: [{ id: 'log', text: log }], keep: false });
      const t0 = Date.now();
      let runs = 0; const differ = [];
      for (const j of jobs) {
        const res = await page.evaluate(async ({ items, variant, keep }) => {
          const ser = v => JSON.stringify(v, (k, x) => x instanceof Map ? { __map: [...x] } : x instanceof Set ? { __set: [...x] } : x);
          const $ = id => document.getElementById(id);
          const TEXTS = { terms: 'customTerms', allow: 'allowList', pub: 'customPublicDomains', hostPat: 'hostPatterns', regex: 'customRegex' };
          if (!window.__dsDefaults) window.__dsDefaults = { opts: OPT_IDS.map(id => [id, $(id).checked]), texts: Object.values(TEXTS).map(id => [id, $(id) ? $(id).value : null]), pro: isPro, remember: $('chkRemember').checked };
          const D = window.__dsDefaults;
          const restore = () => { for (const [id, v] of D.opts) $(id).checked = v; for (const [id, v] of D.texts) if ($(id)) $(id).value = v; isPro = D.pro; $('chkRemember').checked = D.remember; };
          const reset = () => { mapping = new Map(); counters = {}; ignoreSet = new Set(); tenantRegistry = new Map(); shapeOnlyPersons = new Set(); try { localStorage.removeItem('sanitizer_tenant_registry_v1'); } catch (e) {} markPrefixesDirty(); };
          const rec = o => ser({ out: o, mapping: [...mapping], counters, ignore: [...ignoreSet], kept: [...keptIdValues], leftovers: watchLeftovers, registry: localStorage.getItem('sanitizer_tenant_registry_v1') });
          restore();
          if (variant.all !== undefined) for (const id of OPT_IDS) $(id).checked = variant.all;
          for (const [id, v] of Object.entries(variant.opts || {})) $(id).checked = v;
          for (const [k, id] of Object.entries(TEXTS)) if (variant[k] !== undefined) $(id).value = variant[k];
          if (variant.pro) isPro = true;
          if (variant.remember !== undefined) $('chkRemember').checked = variant.remember;
          const inPage = [], inWorker = [];
          try {
            reset();
            for (const it of items) { if (!keep) reset(); inPage.push(rec(sanitize(it.text))); }
            reset();
            for (const it of items) { if (!keep) reset(); const r = await runEngineAsync(it.text); installEngineResult(r); inWorker.push(rec(r.out)); }
          } finally { restore(); reset(); }
          return inPage.map((p, i) => p === inWorker[i] ? null : items[i].id).filter(Boolean).concat(['#' + inPage.length]);
        }, { items: j.items, variant: j.v, keep: j.keep });
        runs += +res.pop().slice(1);
        differ.push(...res.map(id => j.v.id + (j.keep ? '-case' : '') + '/' + id));
      }
      check(`the worker gives the page's output, mapping, counters, ignore list, kept numbers, leftovers and tenant registry on all ${runs} runs of the baseline corpus`, !differ.length && runs > 2000, differ.slice(0, 8).join(', '));
      console.log(`      (${runs} runs, each in the page and in the worker, in ${((Date.now() - t0) / 1000).toFixed(1)} s)`);
      check('no page errors while running the corpus in the worker', !errors.length, errors.slice(0, 3).join(' | '));
      await ctx.close();
    }

    // 6. A big paste through the page, as Naor pastes: Ctrl+V, the overlay, the result.
    const big = gen.paste('mixed', 700 * 1000, 21), big2 = gen.paste('ticket', 400 * 1000, 22);
    if (!REVIEW_ONLY) {
      const { ctx, page, errors } = await open(srv.url);
      try {
      // What the engine in the page gives for the same paste from the same case, with the settings of the run (the first sanitize
      // starts the trial, so the reference is made after the run, from the state the run started from).
      const sameAsPage = () => page.evaluate(() => {
        const ui = { out: outputArea.value, map: JSON.stringify([...mapping]) }, after = structuredClone(engineStateSnapshot());
        installEngineState(structuredClone(window.__s0)); const o = sanitize(rawInput.value), m = JSON.stringify([...mapping]);
        installEngineState(after);
        return o === ui.out && m === ui.map;
      });
      await page.evaluate(() => { window.__s0 = structuredClone(engineStateSnapshot()); });
      await page.evaluate(t => navigator.clipboard.writeText(t), big);
      await page.focus('#rawInput');
      await page.keyboard.press('Control+V');
      await page.waitForFunction(() => !!engineJob, null, { timeout: 20000 });
      const during = await page.evaluate(async () => {
        await new Promise(r => setTimeout(r, 400));
        const shown = !$('fileLoadOverlay').hidden && !$('floaderProgress').hidden && !$('floaderCancel').hidden;
        const size = mapping.size, raw = rawInput.value.length, reached = [];
        // Input during the run reaches nothing: a click on Reset and Clear, the N key (each would change the case).
        for (const id of ['btnReset', 'btnClear']) $(id).addEventListener('click', () => reached.push(id), { once: true });
        document.addEventListener('keydown', e => { if (e.key === 'n') reached.push('N'); }, { once: true });
        $('btnReset').click(); $('btnClear').click();
        document.dispatchEvent(new KeyboardEvent('keydown', { key: 'n', bubbles: true }));
        return { shown, size, sizeAfter: mapping.size, raw, rawAfter: rawInput.value.length, reached, title: $('floaderTitle').textContent };
      });
      check('a big paste runs in the worker, with the overlay, its bar and Cancel', during.shown && /paste/i.test(during.title), JSON.stringify(during));
      check('…and no click or key reaches the page during the run (Reset, Clear, N)', during.size === during.sizeAfter && during.raw === during.rawAfter && !during.reached.length, JSON.stringify(during.reached));
      await page.waitForFunction(() => !engineJob && !engineFinishing && outputArea.value.length > 0, null, { timeout: 180000 }).catch(() => {});
      const got = await page.evaluate(() => ({ input: rawInput.value, overlay: !$('fileLoadOverlay').hidden, banner: !!$('detectSummary').textContent }));
      check('the output and mapping are those of the engine in the page', got.input === big && await sameAsPage());
      check('the overlay closes, and the summary line is drawn', !got.overlay && got.banner);
      // A second paste in the same case: the case's tokens carry over, as in the page.
      await page.evaluate(() => { window.__s0 = structuredClone(engineStateSnapshot()); });
      await page.evaluate(t => navigator.clipboard.writeText(t), big2);
      await page.focus('#rawInput');
      await page.keyboard.press('Control+A'); await page.keyboard.press('Control+V');
      await page.waitForFunction(() => !!engineJob, null, { timeout: 20000 });
      await page.waitForFunction(() => !engineJob && !engineFinishing, null, { timeout: 180000 });
      check('a second big paste in the case gives the output and mapping of the page (the tokens carry over)', await page.evaluate(t => rawInput.value === t, big2) && await sameAsPage());
      // Cancel: the button, then Escape. Nothing changes.
      const before = await page.evaluate(() => ({ out: outputArea.value, map: JSON.stringify([...mapping]), counters: JSON.stringify(counters) }));
      for (const how of ['button', 'Escape']) {
        await page.evaluate(t => navigator.clipboard.writeText(t), big + '\nplus one line for ' + how);
        await page.focus('#rawInput');
        await page.keyboard.press('Control+A'); await page.keyboard.press('Control+V');
        await page.waitForFunction(() => !!engineJob, null, { timeout: 20000 });
        await page.waitForTimeout(500);
        if (how === 'button') await page.click('#floaderCancel'); else await page.keyboard.press('Escape');
        await page.waitForFunction(() => !engineJob, null, { timeout: 10000 });
        await page.waitForTimeout(300);
        const after = await page.evaluate(() => ({ out: outputArea.value, map: JSON.stringify([...mapping]), counters: JSON.stringify(counters), overlay: !$('fileLoadOverlay').hidden, worker: !!engineWorker }));
        check(`Cancel (${how}): the output, mapping and counters are as they were, the overlay is gone, the worker stopped`, after.out === before.out && after.map === before.map && after.counters === before.counters && !after.overlay && !after.worker);
      }
      // After a cancel the next run starts a new worker and works.
      await page.click('#btnSanitize');
      await page.waitForFunction(() => !engineJob && !engineFinishing && outputArea.value.includes('plus one line for Escape'), null, { timeout: 180000 });
      check('after a cancel, Sanitize runs again in a new worker', await page.evaluate(() => !!engineWorker && !engineWorkerOff));
      // A result for a case that changed during the run is dropped (the page cannot take input, so the change is made here directly).
      const dropped = await page.evaluate(async t => {
        rawInput.value = t; const p = runSanitizeInWorker();
        await new Promise(r => setTimeout(r, 50));
        const m0 = mapping; mapping = new Map([...m0]);   // another case's mapping object
        await p;
        const kept = mapping.size === m0.size && !outputArea.value.includes('the dropped one');
        mapping = m0; return kept;
      }, big2 + '\nthe dropped one');
      check('a result is dropped when the case changed during the run', dropped);
      check('no page errors on the paste path', !errors.length, errors.slice(0, 3).join(' | '));
      } catch (e) { check('the paste path ran to its end (a big paste in the worker, Cancel, a dropped result)', false, String(e).split('\n')[0]); }
      await ctx.close();
    }

    // 7. Where a worker cannot start (file://), or answers for another engine version, the page runs the engine itself.
    if (!REVIEW_ONLY) {
      const { ctx, page, errors } = await open('file://' + FILE);
      const r = await page.evaluate(async t => {
        const ref = (() => { const s0 = engineStateSnapshot(); const o = sanitize(t); const m = JSON.stringify([...mapping]); installEngineState(structuredClone(s0)); return { o, m }; })();
        rawInput.value = t; runCurrentMode();
        for (let i = 0; i < 600 && !(outputArea.value && !running); i++) await new Promise(r => setTimeout(r, 100));
        return { usable: engineWorkerUsable(), same: outputArea.value === ref.o && JSON.stringify([...mapping]) === ref.m };
      }, big2);
      check('on file:// no worker is tried, and a big paste runs in the page with the same result', !r.usable && r.same, JSON.stringify(r));
      check('no page errors on file://', !errors.length, errors.slice(0, 3).join(' | '));
      await ctx.close();
    }
    if (!REVIEW_ONLY) {
      const { ctx, page, errors } = await open(srv.url);
      // The worker's engine.js is another version (a deploy after the page loaded): the page refuses its answers.
      await ctx.route('**/engine.js', async route => {
        const resp = await route.fetch();
        const body = (await resp.text()).replace(/^const ENGINE_VERSION = '[^']+';/m, "const ENGINE_VERSION = '0.0.0-other';");
        route.fulfill({ response: resp, body });
      });
      const r = await page.evaluate(async t => {
        const ref = (() => { const s0 = engineStateSnapshot(); const o = sanitize(t); const m = JSON.stringify([...mapping]); installEngineState(structuredClone(s0)); return { o, m }; })();
        rawInput.value = t; runCurrentMode();
        for (let i = 0; i < 900 && !(outputArea.value && !running); i++) await new Promise(r => setTimeout(r, 100));
        return { off: engineWorkerOff, same: outputArea.value === ref.o && JSON.stringify([...mapping]) === ref.m };
      }, big2);
      check('a worker of another engine version is refused: the page runs the engine, same result, no worker from then on', r.off && r.same, JSON.stringify(r));
      check('no page errors with a worker of another version', !errors.length, errors.slice(0, 3).join(' | '));
      await ctx.close();
    }

    // 8. A big file through the worker to its preview; the tenant registry saved as a run in the page saves it.
    if (!REVIEW_ONLY) {
      const { ctx, page, errors } = await open(srv.url);
      await page.evaluate(() => { window.__s0 = structuredClone(engineStateSnapshot()); });
      await page.setInputFiles('#fileInput', { name: 'export.csv', mimeType: 'text/plain', buffer: Buffer.from(big, 'utf8') });
      await page.waitForFunction(() => !!engineJob, null, { timeout: 20000 });
      const shown = await page.evaluate(async () => { await new Promise(r => setTimeout(r, 200)); return !$('fileLoadOverlay').hidden && !$('floaderProgress').hidden && /file/i.test($('floaderTitle').textContent); });
      await page.waitForFunction(() => !engineJob && !$('filePreview').hidden, null, { timeout: 180000 });
      const same = await page.evaluate(t => {
        const map = JSON.stringify([...mapping]), after = structuredClone(engineStateSnapshot());
        installEngineState(structuredClone(window.__s0)); sanitize(t); const m = JSON.stringify([...mapping]);
        installEngineState(after); return m === map;
      }, big);
      check('a big file runs in the worker (overlay with its bar), opens its preview, with the mapping of a run in the page', shown && same, JSON.stringify({ shown, same }));
      // The tenant registry (Pro, Remember on, an ORG term in the Watch List): saved as after a run in the page.
      const reg = await page.evaluate(async t => {
        isPro = true; $('chkRemember').checked = true; $('customTerms').value = 'Contoso = ORG\nNorthwind = ORG';
        mapping = new Map(); counters = {}; ignoreSet = new Set(); tenantRegistry = new Map(); localStorage.removeItem('sanitizer_tenant_registry_v1');
        sanitize(t); const inPage = localStorage.getItem('sanitizer_tenant_registry_v1');
        mapping = new Map(); counters = {}; ignoreSet = new Set(); tenantRegistry = new Map(); localStorage.removeItem('sanitizer_tenant_registry_v1');
        installEngineResult(await runEngineAsync(t)); const viaWorker = localStorage.getItem('sanitizer_tenant_registry_v1');
        return { inPage, viaWorker };
      }, 'Customer: Contoso\nNorthwind and Contoso met.\n' + big2);
      check('the tenant registry is saved after a run in the worker as after a run in the page', reg.inPage && reg.inPage === reg.viaWorker, JSON.stringify(reg));
      check('no page errors on the file path', !errors.length, errors.slice(0, 3).join(' | '));
      await ctx.close();
    }

    // 9. Independent review round 1 (10 Nov 2026), each a test that failed on the first 1.15.4 build.
    {
      const { ctx, page, errors } = await open(srv.url);
      page.on('dialog', d => d.accept().catch(() => {}));
      try {
        // 9.1 Every piece of engine state goes to the worker and back: each piece changed before a run, then a run in the page and a
        // run in the worker from that same state must leave the same output and the same whole state. A worker that skips a piece
        // (installs it or sends it back) fails here (the review's sabotage left the analyst's "Mask it" choices out).
        const st = await page.evaluate(async text => {
          const ser = v => JSON.stringify(v, (k, x) => x instanceof Map ? { __map: [...x] } : x instanceof Set ? { __set: [...x] } : x instanceof RegExp ? { __re: x.source } : x);
          isPro = true; $('chkRemember').checked = true; $('customTerms').value = 'Northwind = ORG\nFabrikam = ORG\nzzproj = TERM';
          const base = structuredClone(engineStateSnapshot());
          // Each change made on the live variable itself (never through installEngineState(), which is what is under test).
          const tweak = {
            mapping: () => { mapping.set('zz-sentinel-host7', { token: 'HOST_77', category: 'Hostname', prefix: 'HOST', css: 'host', displayOriginal: 'zz-sentinel-host7', confidence: 'high', canonical: true }); },
            counters: () => { counters = { HOST: 40, USER: 9, ORG: 5 }; },
            preexistingTokenLiterals: () => { preexistingTokenLiterals.add('HOST_99'); }, persistTokens: () => { persistTokens = false; }, ignoreSet: () => { ignoreSet.add('ws-fin-007'); },
            allowSet: () => { allowSet.add('zz'); }, customPublicDomainSet: () => { customPublicDomainSet.add('zz.example'); }, _pfxDirty: () => { _pfxDirty = true; }, _pfxAlt: () => { _pfxAlt = 'HOST|USER'; },
            _shieldCache: () => { _shieldCache = { key: '', re: null }; }, _gateOff: () => { _gateOff = 1; }, tenantRegistry: () => { tenantRegistry.set('northwind', 'ORG_42'); },
            ipNoteSink: () => { ipNoteSink = new Set([[10, 9, 9, 9].join('.')]); }, ipNoteUserIps: () => { ipNoteUserIps = true; }, _labelReCache: () => { _labelReCache = null; },
            _rawStructure: () => { _rawStructure = null; }, _rawLearned: () => { _rawLearned = null; },
            labelledIdValues: () => { labelledIdValues.add('987654321'); }, phoneLineValues: () => { phoneLineValues.add('031234567'); }, keptIdValues: () => { keptIdValues.add('111111118'); }, shapeOnlyPersons: () => { shapeOnlyPersons.add('dana roe'); },
            runOwnDomains: () => { runOwnDomains.add('zz.example'); }, domainLabelIndex: () => { domainLabelIndex.set('zz', ['zz.example']); }, domainLabelPublic: () => { domainLabelPublic = null; },
            extDomainCtx: () => { extDomainCtx = null; }, entityIndex: () => { entityIndex.set('zz', 'HOST_77'); }, legacyAliasKeys: () => { legacyAliasKeys.add('zz'); },
            orgBaseIndex: () => { orgBaseIndex.set('zz', 'zz'); }, joinedTokens: () => { joinedTokens.set('HOST_77', 'HOST'); }, tokensAtRunStart: () => { tokensAtRunStart.add('HOST_77'); },
            runKnownOrgs: () => { runKnownOrgs.add('zz'); }, watchLeftovers: () => { watchLeftovers.push({ value: 'zzprojx', prefix: 'TERM' }); },
            lastPasteTidy: () => { lastPasteTidy = { source: 'zz', sourceLabel: null, counts: { format: 0, breaks: 1, words: 0, pairs: 0 }, edits: 1, skipped: false, fallback: false }; },   // the paste cleanup's report (R17, 1.15.6)
            resolverMode: () => { resolverMode = true; },   // the resolver of R15 (1.15.5): the worker runs it as the page does
            // Readable stays readable (gaps of 27 Nov 2026, 1.15.12): the domains shown readable, and the mapping they belong to.
            shownExtDomains: () => { shownExtOwner = mapping; shownExtDomains = new Set(['zz-files.example']); }, shownExtOwner: () => { shownExtOwner = mapping; },
            idMaskOnce: () => { idMaskOnce.add('123456782'); }, idKeepOk: () => { idKeepOk.add('111111118'); },
          };
          const names = ENGINE_STATE_NAMES.concat(['idMaskOnce', 'idKeepOk', 'resolverMode']);
          const missing = names.filter(n => !(n in tweak)), out = [];
          for (const n of names) {
            if (!(n in tweak)) continue;
            installEngineState(structuredClone(base)); tweak[n]();
            const s1 = structuredClone(engineStateSnapshot());
            const a = sanitize(text); const A = ser(structuredClone(engineStateSnapshot()));
            installEngineState(structuredClone(s1)); tweak[n]();   // the same state again, also if installEngineState() left the piece out
            const res = await runEngineAsync(text); installEngineResult(res); const B = ser(structuredClone(engineStateSnapshot()));
            if (a !== res.out || A !== B) out.push(n + (a !== res.out ? ' (output)' : ' (state)'));
          }
          installEngineState(structuredClone(base)); resolverMode = false;   // installEngineState() leaves the switch (1.15.5)
          return { missing, differ: out, n: names.length };
        }, 'Reference 123456782 and Reference 987654321 on ws-fin-007 for zz-sentinel-host7.\nCustomer: Northwind\nFabrikam and Northwind met; zzprojx.\nUser: CONTOSO\\jroe\n' + big2.slice(0, 60000));
        check(`each of the ${st.n} pieces of engine state, changed before a run, gives the same output and state through the worker as in the page`, !st.missing.length && !st.differ.length, 'not changed by the test: ' + st.missing.join(',') + ' | differ: ' + st.differ.join(', '));
        // The review's case: Consistent tokens off, a number the analyst chose to mask ("Mask it"), a big paste through the page.
        const masked = await page.evaluate(async t => {
          installEngineState(structuredClone(engineStateSnapshot()));
          persistTokens = false; idMaskOnce.add('123456782');
          rawInput.value = t; await runSanitizeInWorker();
          const r = { worker: !/Reference 123456782/.test(outputArea.value), ssn: /Reference SSN_\d+/.test(outputArea.value) };
          persistTokens = true; idMaskOnce.delete('123456782'); return r;
        }, 'Reference 123456782\n' + big2);
        check('a number the analyst chose to mask ("Mask it") is masked by a run in the worker, Consistent tokens off', masked.worker && masked.ssn, JSON.stringify(masked));

        // 9.2 The first save of a case during a big paste (the autosave 0.7 s after a run gives the case its id): the big paste is kept.
        await page.evaluate(() => { resetCase(); currentCaseId = null; rawInput.value = ''; outputArea.value = ''; isPro = true; $('chkRemember').checked = true; });
        await page.evaluate(t => navigator.clipboard.writeText(t), ('Host: ws-fin-007 User: CONTOSO\\jroe from ' + [10, 1, 2, 3].join('.') + '\n').repeat(20));
        await page.focus('#rawInput'); await page.keyboard.press('Control+V');
        await page.waitForTimeout(500);
        await page.evaluate(t => navigator.clipboard.writeText(t), big2);
        // The small paste's output turned the input into its highlight; a click on it gives the input back, as the analyst does.
        await page.evaluate(() => { const h = $('inHighlight'); if (h && !h.hidden) h.dispatchEvent(new MouseEvent('mousedown', { bubbles: true })); });
        await page.focus('#rawInput'); await page.keyboard.press('Control+A'); await page.keyboard.press('Control+V');
        await page.waitForFunction(() => !!engineJob, null, { timeout: 20000 });
        await page.waitForFunction(() => !engineJob && !engineFinishing, null, { timeout: 180000 });
        const kept = await page.evaluate(() => ({ len: outputArea.value.length, caseId: currentCaseId, toast: $('toast').textContent }));
        check('a big paste is kept when the case gets its id from its first save during the run', kept.len > 300000 && !!kept.caseId && !/not used/.test(kept.toast), JSON.stringify({ len: kept.len, caseId: !!kept.caseId }));
        // A run's result that is not used says so, and no other toast covers it.
        const held = await page.evaluate(async t => {
          rawInput.value = t; const p = runSanitizeInWorker();
          await new Promise(r => setTimeout(r, 50));
          const m0 = mapping; mapping = new Map([...m0]);
          await p; toast('Another message');
          const shown = $('toast').textContent; mapping = m0;
          return /not used/.test(shown);
        }, big2 + '\nthe held one');
        check('the toast of a result not used stays up, another toast waits behind it', held);

        // 9.3 A file chosen during a paste's run is not opened; the paste's run goes on, with its overlay and Cancel, and is kept.
        await page.evaluate(t => navigator.clipboard.writeText(t), big + '\nwith a file during the run');
        await page.focus('#rawInput'); await page.keyboard.press('Control+A'); await page.keyboard.press('Control+V');
        await page.waitForFunction(() => !!engineJob, null, { timeout: 20000 });
        await page.evaluate(() => { window.__job0 = engineJob.id; });
        await page.setInputFiles('#fileInput', { name: 'other.log', mimeType: 'text/plain', buffer: Buffer.from(big2, 'utf8') });
        await page.waitForTimeout(300);
        const busy = await page.evaluate(async () => {
          const same = !!engineJob && engineJob.id === window.__job0, overlay = !$('floaderCancel').hidden || !$('fileLoadOverlay').hidden;
          let err = null; try { await runEngineAsync('x'); } catch (e) { err = e; }
          return { same, overlay, busyNotFailed: !!(err && err.busy && !err.workerFailed) };
        }).catch(e => ({ error: String(e) }));
        await page.waitForFunction(() => !engineJob && !engineFinishing, null, { timeout: 180000 });
        const after = await page.evaluate(() => ({ paste: outputArea.value.includes('with a file during the run'), preview: !$('filePreview').hidden }));
        check('a file chosen during a run is not opened: the run goes on and its result is kept; a second run is "busy", never "failed"', busy.busyNotFailed && after.paste && !after.preview, JSON.stringify({ busy, after }));

        // 9.4 Clear, Reset, + New case, N, opening a case, deleting a case and Clear history drop the worker and what it held.
        const run = async () => { await page.evaluate(t => { rawInput.value = t; runCurrentMode(); }, big2 + '\n' + Math.random()); await page.waitForFunction(() => !running && !engineJob && !engineFinishing && !!engineWorker, null, { timeout: 180000 }); };
        const dropped = {};
        // Gone from the page and from the tab: no worker left (Playwright lists the page's live workers).
        const gone = async () => { await page.waitForTimeout(400); return (await page.evaluate(() => !engineWorker)) && page.workers().length === 0; };
        await run(); await page.evaluate(() => $('btnClear').click()); dropped.clear = await gone();
        await run(); await page.evaluate(() => $('btnReset').click()); dropped.reset = await gone();
        await run(); await page.evaluate(() => newCase()); dropped.newCase = await gone();
        await run(); await page.waitForTimeout(1200);
        await page.evaluate(() => { if (document.activeElement) document.activeElement.blur(); document.body.dispatchEvent(new KeyboardEvent('keydown', { key: 'n', bubbles: true })); });
        dropped.keyN = await gone();
        await run(); await page.waitForTimeout(1200);
        const ids = await page.evaluate(async () => { await flushAutosave(); return ((await histGetAll()) || []).map(c => c.id); });
        const other = await page.evaluate(ids => ids.find(id => id !== currentCaseId), ids);
        if (other) { await page.evaluate(id => openCase(id), other); dropped.openCase = await gone(); } else dropped.openCase = 'no other case';
        await run(); await page.waitForTimeout(1200);
        await page.evaluate(async () => { await flushAutosave(); await deleteCase(currentCaseId); }); dropped.deleteCase = await gone();
        await run(); await page.waitForTimeout(1200);
        await page.evaluate(() => $('btnHistClear').click()); await page.waitForTimeout(400); dropped.clearHistory = await gone();
        check('Clear, Reset, + New case, N, opening a case, deleting a case and Clear history each drop the worker and the case it held', Object.values(dropped).every(v => v === true), JSON.stringify(dropped));

        // 9.5 The page's own re-runs on a big paste run in the worker too, with the page's result, and the caller's toast after it.
        await page.evaluate(() => { resetCase(); rawInput.value = ''; });
        await run();
        const rr = await page.evaluate(async () => {
          const s0 = structuredClone(engineStateSnapshot());
          redactLeakValue('Northwind', 'ORG');                       // Mask everywhere
          const inWorker = !!engineJob;
          for (let i = 0; i < 1800 && (running || engineJob || engineFinishing); i++) await new Promise(r => setTimeout(r, 100));
          const ui = { out: outputArea.value, map: JSON.stringify([...mapping]), toast: $('toast').textContent };
          const after = structuredClone(engineStateSnapshot());
          installEngineState(structuredClone(s0)); const o = sanitize(rawInput.value); const m = JSON.stringify([...mapping]); installEngineState(after);
          return { inWorker, same: o === ui.out && m === ui.map, toast: /Masked "Northwind" everywhere/.test(ui.toast) };
        });
        check('Mask everywhere on a big paste runs in the worker, gives the page\'s result, and its toast comes after the run', rr.inWorker && rr.same && rr.toast, JSON.stringify(rr));
        check('no page errors in the review round 1 checks', !errors.length, errors.slice(0, 3).join(' | '));
      } catch (e) { check('the review round 1 checks ran to their end', false, String(e).split('\n')[0] + (process.env.HP_DEBUG ? ' ' + e.stack : '')); }
      await ctx.close();
    }

    // 10. Independent review round 2 (10 Nov 2026): an action that changes the case and re-runs it is all or nothing.
    {
      const { ctx, page, errors } = await open(srv.url);
      page.on('dialog', d => d.accept().catch(() => {}));
      try {
        const settle = () => page.waitForFunction(() => !running && !engineJob && !engineFinishing, null, { timeout: 180000 });
        await page.evaluate(t => { isPro = true; rawInput.value = t; runCurrentMode(); }, big + '\nCustomer: Northwind\nFabrikam and Northwind met.\n');
        await settle();
        const look = () => page.evaluate(() => {
          const rev = buildRestoreMap();
          return JSON.stringify({ map: [...mapping], counters, ignore: [...ignoreSet], mask: [...idMaskOnce], out: outputArea.value, cfg: collectConfig(), undo: undoStack.length,
            allowAdds: [...sessionAllowAdds], leak: leakExpanded, orphans: unknownTokensIn(outputArea.value, rev).length });
        });
        const before = await look();
        const actions = {
          're-tag HOST_01 as ORG': () => { tmToken = 'HOST_01'; tmRetag('ORG'); },
          'Remove IP_INT_01': () => { const k = [...mapping].find(([, i]) => i.token === 'IP_INT_01'); removeMapping(k[0]); },
          'Mask everywhere': () => redactLeakValue('Fabrikam', 'ORG'),
          'a Watch List term': () => addWatchTerm('Northwind', 'ORG'),
          'Redact all': () => { const b = document.querySelector('#leakBanner .lk-fix'); if (b && !b.hidden) b.click(); else { rerunUndoPoint(); $('optIpExt').checked = true; saveConfig(); rerunSanitize(); } },
        };
        const res = {};
        for (const [name, act] of Object.entries(actions)) {
          await page.evaluate(new Function('return (' + act.toString() + ')();'));
          const started = await page.waitForFunction(() => !!engineJob, null, { timeout: 20000 }).then(() => true, () => false);
          await page.waitForTimeout(150);
          await page.keyboard.press('Escape');
          await settle();
          const after = await look();
          const t = await page.evaluate(() => $('toast').textContent);
          res[name] = started && after === before && /nothing changed/.test(t);
          if (!res[name]) { const a = JSON.parse(after), b = JSON.parse(before); res[name] = { started, differ: Object.keys(a).filter(k => JSON.stringify(a[k]) !== JSON.stringify(b[k])), toast: t.slice(0, 60) }; }
        }
        check('an action that changes the case and re-runs it, cancelled (Esc), puts the mapping, the lists, the output and the screen back, and says so (re-tag, Remove, Mask everywhere, a Watch List term, Redact all)',
          Object.values(res).every(v => v === true), JSON.stringify(res));
        // And not cancelled, the same action runs to its end with the page's result (a re-tag).
        const done = await page.evaluate(async () => {
          const s0 = structuredClone(engineStateSnapshot()), cfg0 = collectConfig(), out0 = outputArea.value;
          // The same re-tag in the page (no worker), then from the same start through the worker.
          engineWorkerOff = true; tmToken = 'HOST_01'; tmRetag('ORG'); engineWorkerOff = false;
          const ref = { out: outputArea.value, map: JSON.stringify([...mapping]) };
          installEngineState(structuredClone(s0)); applyConfig(cfg0); outputArea.value = out0;
          tmToken = 'HOST_01'; tmRetag('ORG');
          const inWorker = !!engineJob;
          for (let i = 0; i < 1800 && (running || engineJob || engineFinishing); i++) await new Promise(r => setTimeout(r, 100));
          return { inWorker, same: outputArea.value === ref.out && JSON.stringify([...mapping]) === ref.map, orphans: unknownTokensIn(outputArea.value, buildRestoreMap()).length };
        });
        check('…and not cancelled, a re-tag runs to its end in the worker with the page\'s result and no token left without its row', done.inWorker && done.same && !done.orphans, JSON.stringify(done));
        // 10.2 A re-run asked for during a run in the worker is refused as busy; the run goes on and its result is kept.
        const busy = await page.evaluate(async t => {
          rawInput.value = t; runCurrentMode();   // as a paste starts it ("Working…" on the button)
          for (let i = 0; i < 200 && !engineJob; i++) await new Promise(r => setTimeout(r, 25));
          const id = engineJob && engineJob.id; let ranInPage = false; const orig = window.sanitize;
          window.sanitize = function () { ranInPage = true; return orig.apply(this, arguments); };
          rerunSanitize();
          window.sanitize = orig;
          const stillSame = !!engineJob && engineJob.id === id;
          for (let i = 0; i < 1800 && (running || engineJob || engineFinishing); i++) await new Promise(r => setTimeout(r, 100));
          return { ranInPage, stillSame, kept: outputArea.value.includes('busy marker') };
        }, big2 + '\nbusy marker');
        check('a re-run asked for during a run in the worker is refused as busy: no engine in the page, the run goes on and is kept', !busy.ranInPage && busy.stillSame && busy.kept, JSON.stringify(busy));
        check('no page errors in the review round 2 checks', !errors.length, errors.slice(0, 3).join(' | '));
      } catch (e) { check('the review round 2 checks ran to their end', false, String(e).split('\n')[0]); }
      await ctx.close();
    }
  } finally { await browser.close(); await srv.close(); }
  finish();
})().catch(e => { console.error(e); fail++; finish(); });

function finish() {
  console.log(`\nTOTAL ${pass}/${pass + fail} passed`);
  process.exit(fail ? 1 : 0);
}
