'use strict';
// Records every sanitize() call a browser test makes, for the byte-identical baseline (release R8, 1.14.5).
//   DS_RECORD=out.jsonl node -r ./tests/record-hook.js tests/fixtures.test.js src/pwa/app/index.html
// Loaded with -r before a test, it wraps sanitize() in every page the test opens (after the page's own scripts ran)
// and writes one JSON line per call: the page, the call's number in that page, the input, the settings on the screen
// at that moment, the mapping before, the output, and what the run left behind (mapping, counters, ignoreSet, the
// numbers kept readable, the Watch List leftovers). tests/baseline.test.js turns these lines into hashes.
// It reads the screen the same way in every version, so a build from before the engine moved (1.14.4) records the
// same lines as the build after it. Synthetic data only: it records what the tests type.
const fs = require('fs');
const OUT = process.env.DS_RECORD;
if (OUT) {
  const pw = require('playwright');
  // Runs in the page. Keep it to browser globals that every version has: OPT_IDS, mapping, counters, ignoreSet.
  const INIT = `(() => {
    const ser = v => JSON.stringify(v, (k, x) => x instanceof Map ? { __map: [...x] } : x instanceof Set ? { __set: [...x] } : x);
    const val = id => { const el = document.getElementById(id); return el ? el.value : null; };
    const chk = id => { const el = document.getElementById(id); return el ? !!el.checked : null; };
    function screen(){
      return { opts: (typeof OPT_IDS !== 'undefined' ? OPT_IDS : []).map(id => [id, chk(id)]),
        terms: val('customTerms'), allow: val('allowList'), pub: val('customPublicDomains'), hostPat: val('hostPatterns'),
        regex: val('customRegex'), pro: typeof isPro !== 'undefined' ? isPro : null, remember: chk('chkRemember'),
        persist: typeof persistTokens !== 'undefined' ? persistTokens : null };
    }
    let n = 0;
    function wrap(){
      if (typeof sanitize !== 'function' || window.__dsRecWrapped) return;
      window.__dsRecWrapped = true;
      const orig = sanitize;
      window.sanitize = function(text){
        const call = n++;
        let head = null;
        try { head = { call, input: text, extra: arguments.length > 1, screen: screen(), before: ser({ m: [...mapping], c: counters, i: [...ignoreSet] }) }; } catch (e) {}
        const out = orig.apply(this, arguments);
        try {
          window.__dsRecSink(ser(Object.assign(head || { call }, { out, mapping: [...mapping], counters, ignore: [...ignoreSet],
            kept: typeof keptIdValues !== 'undefined' ? [...keptIdValues] : null,
            leftovers: typeof watchLeftovers !== 'undefined' ? watchLeftovers : null })));
        } catch (e) {}
        return out;
      };
    }
    document.addEventListener('DOMContentLoaded', wrap);
  })();`;
  let pageSeq = 0;
  const ids = new WeakMap();
  const pageId = p => { if (!ids.has(p)) ids.set(p, pageSeq++); return ids.get(p); };
  const fd = fs.openSync(OUT, 'a');
  async function arm(ctx) {
    if (ctx.__dsArmed) return; ctx.__dsArmed = true;
    ctx.on('page', p => pageId(p));
    await ctx.addInitScript(INIT);
    await ctx.exposeBinding('__dsRecSink', (source, json) => { fs.writeSync(fd, JSON.stringify({ page: pageId(source.page) }).slice(0, -1) + ',"rec":' + json + '}\n'); });
    const close = ctx.close.bind(ctx);
    ctx.close = async (...a) => { await flush(ctx); return close(...a); };
  }
  async function flush(ctx) { for (const p of ctx.pages()) { try { await p.evaluate('0'); } catch (e) {} } }
  const launch = pw.chromium.launch.bind(pw.chromium);
  pw.chromium.launch = async (...args) => {
    const browser = await launch(...args);
    const newContext = browser.newContext.bind(browser);
    browser.newContext = async (...a) => { const c = await newContext(...a); await arm(c); return c; };
    const newPage = browser.newPage.bind(browser);
    browser.newPage = async (...a) => { const p = await newPage(...a); await arm(p.context()); pageId(p); return p; };
    const close = browser.close.bind(browser);
    browser.close = async (...a) => { for (const c of browser.contexts()) await flush(c); return close(...a); };
    return browser;
  };
}
