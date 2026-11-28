#!/usr/bin/env node
'use strict';
// Byte-identical baseline (release R8, 1.14.5): the engine's output and mapping, compared with the ones recorded from
// 1.14.4, the last build with the engine inside index.html. A change to the engine that is meant to change nothing must
// leave every hash here as it was.
//   node tests/baseline.test.js [src/pwa/app/index.html] [--update] [--dump DIR] [--no-transcripts]
// What it compares, each as a sha256 of the output, the whole mapping, counters, ignoreSet, the numbers kept readable
// and the Watch List leftovers:
//   1. the synthetic corpus (tests/baseline-corpus.js): 320 SOC-style inputs under 5 settings, each on a fresh case; the
//      same inputs as one long case (default and "investigate" settings); a log of more than 400,000 characters under
//      3 settings; the built-in samples under 2;
//   2. every sanitize() call of tests/fixtures.test.js and tests/engine.test.js, recorded by tests/record-hook.js. A call
//      is found by its input, the settings on the screen and the mapping before it, so a new fixture is reported as
//      new, never as a change;
//   3. with src/pwa/app/engine.js beside the build: the corpus again in plain Node, with no browser (tests/engine-node.js),
//      which must give the browser's hashes; the engine's default options match the page's checkboxes; in the page, a
//      second argument to sanitize() that is not a plain object changes nothing; when engine.js does not load, the page
//      says so and stops.
// --update writes tests/baseline/engine-baseline.json from this build: only after a change that is meant to change the
// output, and say in NOTES.md how many outputs changed. --dump writes the full records, for a diff between two builds.
// Synthetic data only.
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { spawnSync } = require('child_process');
const { openBuild, serveBuild } = require('./harness');
const { cases, largeLog, VARIANTS } = require('./baseline-corpus');

const ROOT = path.resolve(__dirname, '..');
const args = process.argv.slice(2);
const file = path.resolve(args.find(a => !a.startsWith('--') && /\.html$/.test(a)) || path.join(ROOT, 'src/pwa/app/index.html'));
const UPDATE = args.includes('--update');
const DUMP = args.includes('--dump') ? path.resolve(args[args.indexOf('--dump') + 1]) : null;
const NO_TRANSCRIPTS = args.includes('--no-transcripts');
const GOLDEN = path.join(__dirname, 'baseline', 'engine-baseline.json');
const ENGINE_FILE = path.join(path.dirname(file), 'engine.js');

const sha = (s, n = 32) => crypto.createHash('sha256').update(s).digest('hex').slice(0, n);
const ser = v => JSON.stringify(v, (k, x) => x instanceof Map ? { __map: [...x] } : x instanceof Set ? { __set: [...x] } : x);
let pass = 0, fail = 0;
const check = (name, ok, detail) => { if (ok) pass++; else fail++; console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${ok || !detail ? '' : '\n      ' + detail}`); };
if (DUMP) fs.mkdirSync(DUMP, { recursive: true });
const dump = (name, lines) => { if (DUMP) fs.writeFileSync(path.join(DUMP, name), lines.join('\n') + '\n'); };

// ---- the corpus jobs: [id, variant, inputs, one case (keep)] --------------------------------------------------------
function corpusJobs() {
  const cs = cases(), jobs = [];
  for (const v of VARIANTS) jobs.push({ name: v.id, variant: v, items: cs, keep: false });
  for (const vid of ['default', 'investigate']) jobs.push({ name: 'seq-' + vid, variant: VARIANTS.find(v => v.id === vid), items: cs.map(c => ({ id: 'seq-' + c.id, text: c.text })), keep: true });
  const log = largeLog();
  for (const vid of ['default', 'all-on', 'rules-pro']) jobs.push({ name: 'log-' + vid, variant: VARIANTS.find(v => v.id === vid), items: [{ id: 'log', text: log }], keep: false });
  return { jobs, count: cs.length, logChars: log.length };
}

// Runs in the page. Screen settings as an analyst would set them; a fresh case per input unless `keep`.
function pageRun({ items, variant, keep }) {
  const ser = v => JSON.stringify(v, (k, x) => x instanceof Map ? { __map: [...x] } : x instanceof Set ? { __set: [...x] } : x);
  const $ = id => document.getElementById(id);
  const TEXTS = { terms: 'customTerms', allow: 'allowList', pub: 'customPublicDomains', hostPat: 'hostPatterns', regex: 'customRegex' };
  if (!window.__dsDefaults) window.__dsDefaults = { opts: OPT_IDS.map(id => [id, $(id).checked]), texts: Object.values(TEXTS).map(id => [id, $(id) ? $(id).value : null]), pro: isPro, remember: $('chkRemember').checked };
  const D = window.__dsDefaults;
  const restore = () => { for (const [id, v] of D.opts) $(id).checked = v; for (const [id, v] of D.texts) if ($(id)) $(id).value = v; isPro = D.pro; $('chkRemember').checked = D.remember; };
  const reset = () => { mapping = new Map(); counters = {}; ignoreSet = new Set(); tenantRegistry = new Map(); shapeOnlyPersons = new Set(); try { localStorage.removeItem('sanitizer_tenant_registry_v1'); } catch (e) {} markPrefixesDirty(); };
  restore();
  if (variant.all !== undefined) for (const id of OPT_IDS) $(id).checked = variant.all;
  for (const [id, v] of Object.entries(variant.opts || {})) $(id).checked = v;
  for (const [k, id] of Object.entries(TEXTS)) if (variant[k] !== undefined) $(id).value = variant[k];
  if (variant.pro) isPro = true;
  if (variant.remember !== undefined) $('chkRemember').checked = variant.remember;
  const out = [];
  try {
    reset();
    for (const it of items) {
      if (!keep) reset();
      const o = sanitize(it.text);
      out.push(ser({ out: o, mapping: [...mapping], counters, ignore: [...ignoreSet], kept: [...keptIdValues], leftovers: watchLeftovers }));
    }
  } finally { restore(); reset(); }
  return out;
}

async function runCorpusBrowser(page, jobs) {
  const res = new Map();
  for (const j of jobs) {
    const recs = await page.evaluate(pageRun, { items: j.items, variant: j.variant, keep: j.keep });
    j.items.forEach((it, i) => res.set(it.id + '/' + j.name, recs[i]));
  }
  // The built-in samples (SAMPLE and SAMPLES), as the empty-state pills load them.
  const samples = await page.evaluate(() => [['SAMPLE', SAMPLE], ...Object.entries(SAMPLES)].map(([k, t]) => ({ id: 'sample-' + k, text: t })));
  for (const vid of ['default', 'rules-pro']) {
    const v = VARIANTS.find(x => x.id === vid);
    const recs = await page.evaluate(pageRun, { items: samples, variant: v, keep: false });
    samples.forEach((it, i) => res.set(it.id + '/' + vid, recs[i]));
  }
  return { res, samples };
}

function runCorpusNode(jobs, samples) {
  const { loadEngine, settingsFor } = require('./engine-node');
  const eng = loadEngine(ENGINE_FILE);
  const res = new Map();
  const runOne = (items, v, keep, tag) => {
    const s = settingsFor(eng, v);
    eng.reset();
    for (const it of items) {
      if (!keep) eng.reset();
      const o = eng.sanitize(it.text, s);
      res.set(it.id + '/' + tag, ser({ out: o, mapping: [...eng.get('mapping')], counters: eng.get('counters'), ignore: [...eng.get('ignoreSet')], kept: [...eng.get('keptIdValues')], leftovers: eng.get('watchLeftovers') }));
    }
  };
  for (const j of jobs) runOne(j.items, j.variant, j.keep, j.name);
  for (const vid of ['default', 'rules-pro']) runOne(samples, VARIANTS.find(x => x.id === vid), false, vid);
  return { res, eng };
}

// ---- transcripts of the fixture and engine tests --------------------------------------------------------------------
function transcript(test, testArgs) {
  const tmp = path.join(require('os').tmpdir(), `ds-rec-${process.pid}-${test.replace(/\W/g, '')}.jsonl`);
  try { fs.unlinkSync(tmp); } catch (e) {}
  const r = spawnSync(process.execPath, ['-r', path.join(__dirname, 'record-hook.js'), path.join(__dirname, test), ...testArgs],
    { cwd: path.dirname(path.dirname(path.dirname(path.dirname(file)))), encoding: 'utf8', env: Object.assign({}, process.env, { DS_RECORD: tmp }), maxBuffer: 1 << 28 });
  const lines = fs.existsSync(tmp) ? fs.readFileSync(tmp, 'utf8').split('\n').filter(Boolean) : [];
  try { fs.unlinkSync(tmp); } catch (e) {}
  const map = {}, seen = {}, full = [];
  for (const l of lines) {
    const { page, rec } = JSON.parse(l);
    const base = page + ':' + sha(String(rec.input), 16) + sha(ser(rec.screen), 8) + sha(String(rec.before), 16);
    const n = seen[base] = (seen[base] || 0) + 1;
    const key = base + '#' + n;
    const value = ser({ out: rec.out, mapping: rec.mapping, counters: rec.counters, ignore: rec.ignore, kept: rec.kept, leftovers: rec.leftovers });
    map[key] = sha(value);
    full.push(JSON.stringify({ key, input: rec.input, value: JSON.parse(value) }));
  }
  return { map, full, status: r.status, calls: lines.length };
}

(async () => {
  const golden = fs.existsSync(GOLDEN) ? JSON.parse(fs.readFileSync(GOLDEN, 'utf8')) : null;
  if (!golden && !UPDATE) { console.log('FAIL  no baseline at tests/baseline/engine-baseline.json (run with --update on the reference build)'); process.exit(1); }
  const { jobs, count, logChars } = corpusJobs();
  console.log(`corpus: ${count} inputs, ${VARIANTS.length} settings, 2 long cases, a log of ${logChars} characters`);
  const t0 = Date.now();
  const { browser, page, errors } = await openBuild(file, { skipTour: true });
  let browserRes, samples;
  try { ({ res: browserRes, samples } = await runCorpusBrowser(page, jobs)); } finally { await browser.close(); }
  console.log(`browser corpus: ${browserRes.size} runs in ${((Date.now() - t0) / 1000).toFixed(1)} s`);
  const corpus = {};
  for (const [k, v] of browserRes) corpus[k] = sha(v);
  dump('corpus.jsonl', [...browserRes].map(([k, v]) => JSON.stringify({ key: k, value: JSON.parse(v) })));
  check('no page errors while running the corpus', !errors.length, errors.slice(0, 3).join(' | '));

  const transcripts = {};
  if (!NO_TRANSCRIPTS) {
    for (const [name, test, targs] of [['fixtures', 'fixtures.test.js', [file]], ['engine', 'engine.test.js', []]]) {
      const t1 = Date.now();
      const t = transcript(test, targs);
      transcripts[name] = t.map;
      dump(`transcript-${name}.jsonl`, t.full);
      console.log(`${name} transcript: ${t.calls} sanitize() calls in ${((Date.now() - t1) / 1000).toFixed(1)} s (the test exited ${t.status})`);
      check(`${name}: sanitize() calls were recorded`, t.calls > 0);
    }
  }

  if (UPDATE) {
    let built = '';
    try { built = (fs.readFileSync(file, 'utf8').match(/const APP_VERSION = '([^']+)'/) || [])[1] || ''; } catch (e) {}
    const out = { about: 'Hashes of the engine output and mapping (tests/baseline.test.js). Recorded from the build named here. Synthetic data only.',
      recordedFrom: built, corpus, transcripts: NO_TRANSCRIPTS && golden ? golden.transcripts : transcripts };
    fs.mkdirSync(path.dirname(GOLDEN), { recursive: true });
    fs.writeFileSync(GOLDEN, JSON.stringify(out, null, 0).replace(/,"/g, ',\n"') + '\n');
    console.log(`written: tests/baseline/engine-baseline.json (${Object.keys(corpus).length} corpus hashes, ` +
      Object.entries(out.transcripts).map(([k, v]) => `${Object.keys(v).length} ${k} calls`).join(', ') + `), from ${built}`);
  } else {
    // 1. corpus
    const gc = golden.corpus, diff = [], missing = [], extra = [];
    for (const k of Object.keys(gc)) { if (!(k in corpus)) missing.push(k); else if (gc[k] !== corpus[k]) diff.push(k); }
    for (const k of Object.keys(corpus)) if (!(k in gc)) extra.push(k);
    check(`corpus: all ${Object.keys(gc).length} outputs and mappings byte-identical to ${golden.recordedFrom}`, !diff.length && !missing.length && !extra.length,
      [diff.length ? `${diff.length} changed: ${diff.slice(0, 8).join(', ')}` : '', missing.length ? `${missing.length} not run: ${missing.slice(0, 5).join(', ')}` : '', extra.length ? `${extra.length} not in the baseline: ${extra.slice(0, 5).join(', ')}` : ''].filter(Boolean).join('; '));
    // 2. transcripts
    for (const [name, map] of Object.entries(transcripts)) {
      const g = (golden.transcripts || {})[name] || {};
      const changed = Object.keys(map).filter(k => k in g && g[k] !== map[k]);
      const added = Object.keys(map).filter(k => !(k in g)), gone = Object.keys(g).filter(k => !(k in map));
      const same = Object.keys(map).length - changed.length - added.length;
      check(`${name}: every recorded call gives the output and mapping of ${golden.recordedFrom} (${same} identical)`, !changed.length, `${changed.length} changed: ${changed.slice(0, 8).join(', ')}`);
      if (added.length || gone.length) console.log(`      note: ${added.length} calls not in the baseline (new or reordered fixtures), ${gone.length} baseline calls not made`);
    }
  }

  // 3. Node, when the engine is a file of its own
  if (fs.existsSync(ENGINE_FILE)) {
    const t2 = Date.now();
    let nodeRes = null, eng = null, err = null;
    try { ({ res: nodeRes, eng } = runCorpusNode(jobs, samples)); } catch (e) { err = e; }
    check('the engine runs in plain Node, with no browser', !err, err && String(err.stack || err).split('\n').slice(0, 3).join(' | '));
    if (nodeRes) {
      console.log(`node corpus: ${nodeRes.size} runs in ${((Date.now() - t2) / 1000).toFixed(1)} s`);
      const differ = [...browserRes.keys()].filter(k => nodeRes.get(k) !== browserRes.get(k));
      check(`Node gives the browser's output and mapping on all ${browserRes.size} corpus runs`, !differ.length, `${differ.length} differ: ${differ.slice(0, 8).join(', ')}`);
      dump('corpus-node.jsonl', [...nodeRes].map(([k, v]) => JSON.stringify({ key: k, value: JSON.parse(v) })));
      // The engine's defaults are the page's checkboxes, and the id -> option table of tests/engine-node.js is the page's.
      const { OPTION_KEYS } = require('./engine-node');
      const b2 = await openBuild(file, { skipTour: true });
      try {
        const pg = await b2.page.evaluate(ids => {
          const def = getOptions(), flips = {};
          for (const id of OPT_IDS) { const el = document.getElementById(id); el.checked = !el.checked; const o = getOptions(); flips[id] = Object.keys(o).filter(k => o[k] !== def[k]); el.checked = !el.checked; }
          return { def, flips, built: buildEngineSettings() };
        }, Object.keys(OPTION_KEYS));
        const engDef = eng.run('DEFAULT_ENGINE_OPTIONS');
        check('DEFAULT_ENGINE_OPTIONS equals the page\'s checkboxes on a fresh page (getOptions())', JSON.stringify(Object.entries(engDef).sort()) === JSON.stringify(Object.entries(pg.def).sort()), JSON.stringify({ engine: engDef, page: pg.def }));
        const badIds = Object.entries(pg.flips).filter(([id, keys]) => keys.length !== 1 || keys[0] !== OPTION_KEYS[id]).map(([id, keys]) => id + '->' + keys.join('+'));
        check('each option checkbox turns exactly its option in the settings (tests/engine-node.js OPTION_KEYS)', !badIds.length && Object.keys(OPTION_KEYS).length === Object.keys(pg.flips).length, badIds.join(', '));
        check('the page\'s settings object holds the options and every list the engine reads', pg.built && JSON.stringify(pg.built.options) === JSON.stringify(pg.def) &&
          ['watchList', 'allowList', 'publicDomains', 'hostPatterns', 'customRegex', 'pro', 'keepOrgTokens'].every(k => k in pg.built), JSON.stringify(pg.built));
        // The second argument, in the page: only a plain object is settings, and what it leaves out comes from the screen.
        const arg = await b2.page.evaluate(() => {
          const ct = document.getElementById('customTerms'), had = ct.value; ct.value = 'Project Falcon';
          const fresh = () => { mapping = new Map(); counters = {}; ignoreSet = new Set(); };
          const t = 'Project Falcon: jdoe99 from 203.0.113.55';
          try {
            fresh(); const one = sanitize(t);
            fresh(); const mapped = [t, t].map(sanitize);
            fresh(); const empty = sanitize(t, {});
            fresh(); const partial = sanitize(t, { options: { ipExternal: true } });
            return { one, mapped, empty, partial };
          } finally { ct.value = had; fresh(); }
        });
        check('in the page, [..].map(sanitize) and sanitize(text, {}) use the screen\'s settings, as sanitize(text) does', arg.one === 'TERM_01: jdoe99 from 203.0.113.55' && arg.mapped.every(o => o === arg.one) && arg.empty === arg.one, JSON.stringify(arg));
        check('in the page, a partial settings object keeps the rest of the screen (the Watch List)', arg.partial === 'TERM_01: jdoe99 from IP_EXT_01', arg.partial);
      } finally { await b2.browser.close(); }
      // engine.js that does not load (a failed request): the page says so and stops, and never sanitizes.
      const srv = await serveBuild(file);
      const { chromium } = require('playwright');
      const br = await chromium.launch();
      try {
        const ctx = await br.newContext({ serviceWorkers: 'block' });
        const pg = await ctx.newPage();
        const errs = [];
        pg.on('pageerror', e => errs.push(String(e)));
        await pg.route('**/engine.js', r => r.abort());
        await pg.goto(srv.url);
        const st = await pg.evaluate(() => ({ alert: (document.getElementById('engineLoadError') || {}).textContent || '', role: (document.getElementById('engineLoadError') || { getAttribute: () => '' }).getAttribute('role'),
          sanitize: typeof sanitize }));
        check('engine.js missing: the page shows an alert and stops, with no other error', /did not load completely/.test(st.alert) && st.role === 'alert' && st.sanitize === 'undefined' && errs.length === 1 && /engine\.js did not load/.test(errs[0]), JSON.stringify({ st, errs }));
        // An engine of another version (an older copy a cache kept): the same alert, and the page stops (R10b, 1.14.8).
        const eng = fs.readFileSync(path.join(path.dirname(file), 'engine.js'), 'utf8');
        for (const [what, body] of [['an older version', eng.replace(/^const ENGINE_VERSION = '[^']*';/m, "const ENGINE_VERSION = '0.0.1';")],
                                    ['no version at all', eng.replace(/^const ENGINE_VERSION = '[^']*';/m, '')]]) {
          const pg2 = await ctx.newPage();
          const errs2 = [];
          pg2.on('pageerror', e => errs2.push(String(e)));
          await pg2.route('**/engine.js', r => r.fulfill({ status: 200, contentType: 'text/javascript', body }));
          await pg2.goto(srv.url);
          const st2 = await pg2.evaluate(() => ({ alert: (document.getElementById('engineLoadError') || {}).textContent || '', role: (document.getElementById('engineLoadError') || { getAttribute: () => '' }).getAttribute('role'),
            ver: (document.getElementById('appVer') || {}).textContent || '' }));
          check('engine.js of ' + what + ': the page shows the alert and stops before any of its own code runs', /did not load completely/.test(st2.alert) && /another version/.test(st2.alert) && st2.role === 'alert' && !st2.ver && errs2.length === 1 && /engine\.js did not load: version/.test(errs2[0]), JSON.stringify({ st2, errs2 }));
          await pg2.close();
        }
      } finally { await br.close(); await srv.close(); }
    }
  } else console.log('note: no src/pwa/app/engine.js beside this build, so the Node part is skipped');

  console.log(`TOTAL ${pass}/${pass + fail} passed`);
  process.exitCode = fail ? 1 : 0;
})().catch(e => { console.error(e); process.exit(2); });
