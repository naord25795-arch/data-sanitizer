#!/usr/bin/env node
'use strict';
// Release R6 of docs/ROADMAP.md (1.14.2), in a real page served over http on 127.0.0.1:
//   1. the version on screen: `v<APP_VERSION>` in the header, small and muted, visible at every width and in
//      focus mode, with no extra height;
//   2. the update notice: when the tab regains focus (or comes back into view) and every 15 minutes the page
//      fetches app/version.json (cache no-store, no cookies, no referrer, nothing sent); a newer version shows a
//      compact banner with Reload and close; the same, an older or a broken answer shows nothing; offline,
//      nothing; the page never reloads by itself; Reload keeps a just-made case in History; close hides it until
//      a still newer version appears; the banner covers none of the main buttons;
//   3. the version in the copied text: the separator line of the AI prompt header names the build, in Copy and
//      Export; with the header off, in the output pane and in Restore nothing changes; since 1.15.2 (R13b, part 3b) the
//      header's "Token notes" too: where they stand, Copy and Export, header off, Restore, no hint, the cap, no real value;
//   4. the service worker leaves app/version.json to the network (never cached, so offline answers nothing);
//      the version.json beside the build is valid and not newer than the build.
// Synthetic data only (documentation IPs, example names).
//   node tests/version.test.js [build.html] [--part=N]
const path = require('path');
const fs = require('fs');
const vm = require('vm');
const { chromium } = require('playwright');
const { serveBuild } = require('./harness');

const file = process.argv.slice(2).find(a => !a.startsWith('--')) || 'src/pwa/app/index.html';
const onlyPart = +((process.argv.find(a => a.startsWith('--part=')) || '').split('=')[1] || 0);
let PAGE_URL = '';
const DAY = 86400000;
const NOTICE = v => `Version ${v} is available. Reload to use it. Reloading clears the text in both panes; saved cases stay in History.`;
const LOG = 'Logon CONTOSO\\dana.levi on SRV-APP-01 from 192.0.2.10';

let pass = 0, fail = 0;
function check(label, ok, detail) {
  if (ok) { pass++; console.log('  ok   ' + label); }
  else { fail++; console.log('  FAIL ' + label + (detail !== undefined ? '  -> ' + JSON.stringify(detail).slice(0, 400) : '')); }
}
const sleep = ms => new Promise(r => setTimeout(r, ms));
async function waitFor(fn, ms = 3000) { const end = Date.now() + ms; while (Date.now() < end) { if (await fn()) return true; await sleep(50); } return !!(await fn()); }

// The build's own version, read from the file, so the test works on any build.
const SRC = fs.readFileSync(file, 'utf8');
const APP_VERSION = (SRC.match(/^const APP_VERSION = '([^']*)';/m) || [])[1] || '';
const parts = APP_VERSION.split('.').map(Number);
const NEWER = [parts[0], parts[1], parts[2] + 8].join('.');           // 1.14.2 -> 1.14.10: numeric, not text, order
const NEWER2 = [parts[0], parts[1] + 1, 0].join('.');                // a still newer one
const OLDER = [parts[0], parts[1] - 1, 99].join('.');                // 1.14.2 -> 1.13.99

// A fresh profile. `ver` is what app/version.json answers: a string (as JSON), or { status, body, abort }.
async function open(browser, { size = { width: 1280, height: 800 }, init = {}, clock = false, cookie = false, dialog = 'dismiss' } = {}) {
  const ctx = await browser.newContext({ viewport: size, reducedMotion: 'reduce', serviceWorkers: 'block', acceptDownloads: true });
  if (cookie) await ctx.addCookies([{ name: 'probe', value: 'cookie-must-not-travel', url: new URL(PAGE_URL).origin }]);
  await ctx.addInitScript(init => {
    try {
      const seed = Object.assign({ sanitizer_onboarded_v1: '1', sanitizer_trial_end_note: '1', sanitizer_install_prompt_seen_v1: '1', sanitizer_tips_off: '1', sanitizer_tip_select_v1: '1' }, init);
      for (const [k, v] of Object.entries(seed)) if (localStorage.getItem(k) === null) localStorage.setItem(k, v);
    } catch (e) {}
    // Record what the page asks of fetch(), to read the options of the version request.
    const real = window.fetch;
    window.__fetches = [];
    window.fetch = function (input, opts) { try { window.__fetches.push({ url: String(input && input.url || input), opts: JSON.parse(JSON.stringify(opts || {})) }); } catch (e) {} return real.apply(this, arguments); };
  }, init);
  if (clock) await ctx.clock.install();
  const page = await ctx.newPage();
  const errors = [];
  page.on('pageerror', e => errors.push(String(e)));
  const state = { ver: APP_VERSION, hits: [], dialogs: [], delay: 0 };
  page.on('dialog', d => { state.dialogs.push(d.message()); (dialog === 'accept' ? d.accept() : d.dismiss()).catch(() => {}); });
  await page.route('**/version.json*', async route => {
    const req = route.request();
    state.hits.push({ url: req.url(), method: req.method(), headers: req.headers(), body: req.postData() });
    const v = state.ver;
    if (state.delay) { const ms = state.delay; state.delay = 0; await sleep(ms); }
    if (v && v.abort) return route.abort('internetdisconnected');
    if (v && v.answer) return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ version: v.answer }) });
    if (v && typeof v === 'object') return route.fulfill({ status: v.status || 200, contentType: v.type || 'application/json', body: v.body });
    return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ version: v }) });
  });
  await page.goto(PAGE_URL);
  if (clock) await page.clock.runFor(500); else await page.waitForFunction(() => typeof sanitize === 'function');
  return { ctx, page, errors, state };
}
const bar = page => page.evaluate(() => {
  const b = document.getElementById('updateBar');
  if (!b) return { exists: false, shown: false };
  const r = b.getBoundingClientRect();
  return { exists: true, shown: !b.hidden && getComputedStyle(b).display !== 'none' && r.width > 0 && r.height > 0, text: (document.getElementById('updateMsg') || b).textContent.trim() };
});
// What a focus event triggers. The check is throttled against a focus and a visibilitychange of the same return,
// so the test clears the throttle (updateCheckAt) between its steps.
async function regainFocus(page, state) {
  const before = state.hits.length;
  await page.evaluate(() => { try { updateCheckAt = 0; } catch (e) {} window.dispatchEvent(new Event('focus')); });
  await waitFor(() => state.hits.length > before, 1500);
  await sleep(150);
  return state.hits.length > before;
}

async function part1(browser) {
  console.log('1. The version on screen');
  const sizes = [[1280, 800], [1440, 900], [1100, 800], [900, 800], [820, 800], [600, 800], [520, 800], [414, 800], [390, 800], [375, 800], [360, 800]];
  for (const [w, h] of sizes) {
    const { ctx, page, errors } = await open(browser, { size: { width: w, height: h } });
    const r = await page.evaluate(() => {
      const el = document.getElementById('appVer');
      const hdr = document.querySelector('header.titlebar');
      if (!el) return { exists: false };
      const box = el.getBoundingClientRect(), hb = hdr.getBoundingClientRect();
      const cs = getComputedStyle(el), title = document.querySelector('header .app-title');
      const withIt = hb.height;
      el.style.display = 'none'; const without = hdr.getBoundingClientRect().height; el.style.display = '';
      return {
        exists: true, text: el.textContent.trim(), inHeader: hdr.contains(el),
        visible: box.width > 0 && box.height > 0 && cs.visibility !== 'hidden' && +cs.opacity > 0,
        inside: box.left >= 0 && box.right <= innerWidth + 0.5 && box.top >= hb.top - 0.5 && box.bottom <= hb.bottom + 0.5,
        oneLine: box.height <= parseFloat(cs.fontSize) * 1.8, font: parseFloat(cs.fontSize),
        muted: cs.color !== getComputedStyle(title).color,
        withIt, without, overflow: hdr.scrollWidth > hdr.clientWidth + 1,
      };
    });
    const tag = `${w}px: `;
    if (!r.exists) { check(tag + 'a version in the header (#appVer)', false, 'missing'); await ctx.close(); continue; }
    check(tag + 'shows v' + APP_VERSION, r.text === 'v' + APP_VERSION, r.text);
    check(tag + 'in the header, visible, inside the screen and the header', r.inHeader && r.visible && r.inside, r);
    check(tag + 'no extra height, no overflow', r.withIt === r.without && !r.overflow, { withIt: r.withIt, without: r.without, overflow: r.overflow });
    if (w === 1280) {
      check('small (11px at most), one line, muted', r.font <= 11 && r.oneLine && r.muted, r);
      await page.evaluate(() => document.body.classList.add('zen'));
      const zen = await page.evaluate(() => { const b = document.getElementById('appVer').getBoundingClientRect(); return b.width > 0 && b.height > 0; });
      check('focus mode: still visible', zen);
      check('no page errors', errors.length === 0, errors);
    }
    await ctx.close();
  }
}

// From 601 to 820px the header does not wrap: ⋯ and the Upgrade or trial badge must stay on screen (the independent
// review found them pushed off by the version at 601-770px on the first build).
async function part1b(browser) {
  console.log('1b. The header from 601 to 820px');
  const today = new Date().toISOString().slice(0, 10);
  const modes = { 'free plan': {}, 'free plan with the daily meter': { sanitizer_usage_v1: JSON.stringify({ day: today, inputs: ['a', 'b', 'c'] }) },
    trial: { sanitizer_trial_v1: JSON.stringify({ start: Date.now() }) } };
  const widths = { 'free plan': [820, 800, 768, 735, 700, 680, 640, 601], 'free plan with the daily meter': [820, 800, 768, 735, 700, 680], trial: [820, 800, 768, 735, 700, 680, 640, 601] };
  for (const [m, init] of Object.entries(modes)) {
    const { ctx, page } = await open(browser, { size: { width: 900, height: 800 }, init });
    const bad = [];
    for (const w of widths[m]) {
      await page.setViewportSize({ width: w, height: 800 });
      await sleep(40);
      const r = await page.evaluate(() => {
        const o = document.getElementById('btnOverflow').getBoundingClientRect(), p = document.querySelector('#proSlot > *:last-child'), v = document.getElementById('appVer');
        const vr = v ? v.getBoundingClientRect() : null;
        return { more: o.right <= innerWidth + 0.5, pro: !p || p.getBoundingClientRect().right <= innerWidth + 0.5, ver: !!vr && vr.width > 0 && vr.right <= innerWidth + 0.5 };
      });
      if (!r.more || !r.pro || !r.ver) bad.push(w + (r.more ? '' : ' ⋯') + (r.pro ? '' : ' badge') + (r.ver ? '' : ' version'));
    }
    check(`${m}: the version, the badge and ⋯ on screen at ${widths[m].join(', ')}px`, !bad.length, bad);
    await ctx.close();
  }
}

async function part2(browser) {
  console.log('2. The update notice');
  {
    const { ctx, page, errors, state } = await open(browser, { cookie: true });
    check('at load: no banner', !(await bar(page)).shown);
    state.ver = NEWER;
    const asked = await regainFocus(page, state);
    check('focus: the page asks for version.json', asked, state.hits.length);
    const h = state.hits[state.hits.length - 1] || { headers: {} };
    check('the request: GET of app/version.json, no query, no body', !!state.hits.length && h.method === 'GET' && /\/app\/version\.json$/.test(h.url) && !h.body, h);
    check('the request: no cookie, no referrer', !!state.hits.length && !h.headers.cookie && !h.headers.referer, h.headers);
    const f = (await page.evaluate(() => window.__fetches)).filter(x => /version\.json/.test(x.url)).pop() || {};
    check('the request: cache no-store, credentials omit', f.opts && f.opts.cache === 'no-store' && f.opts.credentials === 'omit', f);
    let b = await bar(page);
    check(`newer (${NEWER}): the banner shows`, b.shown, b);
    check('the banner text', b.text === NOTICE(NEWER), b.text);
    const btns = await page.evaluate(() => {
      const r = document.getElementById('btnUpdateReload'), c = document.getElementById('btnUpdateClose');
      const vis = e => !!e && e.getBoundingClientRect().width > 0;
      return { reload: vis(r) && r.textContent.trim(), close: vis(c) && (c.getAttribute('aria-label') || c.textContent.trim()) };
    });
    check('Reload and close buttons', btns.reload === 'Reload' && !!btns.close, btns);
    const contrast = await page.evaluate(() => {
      const lum = c => { const m = c.match(/\d+(\.\d+)?/g).slice(0, 3).map(Number).map(v => { v /= 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); }); return 0.2126 * m[0] + 0.7152 * m[1] + 0.0722 * m[2]; };
      const ratio = el => { const cs = getComputedStyle(el); const a = lum(cs.color), b = lum(cs.backgroundColor); return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05); };
      const btn = document.getElementById('btnUpdateReload'), root = document.documentElement, was = root.getAttribute('data-theme');
      btn.style.transition = 'none';   // read the theme's colour, not a transition's first frame
      root.setAttribute('data-theme', 'dark'); const dark = ratio(btn);
      root.setAttribute('data-theme', 'light'); const light = ratio(btn);
      if (was === null) root.removeAttribute('data-theme'); else root.setAttribute('data-theme', was);
      btn.style.transition = '';
      return { dark: +dark.toFixed(2), light: +light.toFixed(2) };
    });
    check('Reload: white text at 4.5:1 or more, dark and light', contrast.dark >= 4.5 && contrast.light >= 4.5, contrast);
    await page.hover('#btnUpdateReload');
    const hover = await page.evaluate(() => {
      const btn = document.getElementById('btnUpdateReload'), cs = getComputedStyle(btn);
      const f = (cs.filter.match(/brightness\(([\d.]+)\)/) || [])[1]; const k = f === undefined ? 1 : +f;
      const lin = v => { v = Math.min(255, v * k) / 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); };
      const [r, g, b] = cs.backgroundColor.match(/\d+(\.\d+)?/g).map(Number);
      const L = 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b);
      return { filter: cs.filter, ratio: +((1.05) / (L + 0.05)).toFixed(2) };
    });
    check('Reload on hover: still 4.5:1 or more (dark)', hover.ratio >= 4.5, hover);
    await page.mouse.move(5, 300);
    await sleep(150);
    const live = await page.evaluate(() => { const l = document.getElementById('updateLive'), b = document.getElementById('updateBar'); return l ? { text: l.textContent.trim(), inBar: b.contains(l), hidden: l.hidden || getComputedStyle(l).display === 'none', role: l.getAttribute('role') } : null; });
    check('read aloud: an always-present live region outside the strip gets the text', !!live && live.text === NOTICE(NEWER) && !live.inBar && !live.hidden && live.role === 'status', live);
    const cover = await page.evaluate(() => {
      const bb = document.getElementById('updateBar');
      if (!bb || bb.hidden) return { missing: true };
      const b = bb.getBoundingClientRect();
      const hit = id => { const e = document.getElementById(id); if (!e) return false; const r = e.getBoundingClientRect(); return r.width > 0 && !(r.right <= b.left || r.left >= b.right || r.bottom <= b.top || r.top >= b.bottom); };
      const hdr = document.querySelector('header.titlebar').getBoundingClientRect();
      return { sanitize: hit('btnSanitize'), copy: hit('btnCopy'), export: hit('btnExport'), header: b.top < hdr.bottom };
    });
    check('the banner covers no main button and not the header', !cover.missing && !cover.sanitize && !cover.copy && !cover.export && !cover.header, cover);
    await page.evaluate(() => { window.__stillHere = 1; });
    await sleep(1500);
    check('never reloads by itself', await page.evaluate(() => window.__stillHere === 1));
    await page.click('#btnUpdateClose').catch(() => {});
    check('close hides it', !(await bar(page)).shown);
    await regainFocus(page, state);
    check('closed: the same version does not show it again', !(await bar(page)).shown);
    state.ver = NEWER2;
    await regainFocus(page, state);
    b = await bar(page);
    check(`a still newer one (${NEWER2}) shows it again`, b.shown && b.text === NOTICE(NEWER2), b);
    await page.click('#btnUpdateClose').catch(() => {});
    check('no page errors', errors.length === 0, errors);
    await ctx.close();
  }
  for (const [label, ver] of [
    ['the same version', APP_VERSION], [`an older one (${OLDER})`, OLDER], ['a version as a number', { body: '{"version":99}' }],
    ['a version that is not a dotted number', { body: JSON.stringify({ version: '<img src=x onerror=alert(1)>' }) }],
    ['a page instead of JSON', { type: 'text/html', body: '<!doctype html><title>app</title>' }],
    ['a 404', { status: 404, body: 'not found' }], ['a failed request', { abort: true }],
  ]) {
    const { ctx, page, errors, state } = await open(browser);
    state.ver = ver;
    const asked = await regainFocus(page, state);
    check(label + ': asked, no banner', asked && !(await bar(page)).shown, { asked, bar: await bar(page) });
    check(label + ': no page errors', errors.length === 0, errors);
    await ctx.close();
  }
  {
    const { ctx, page, errors, state } = await open(browser);
    state.ver = NEWER;
    await ctx.setOffline(true);
    await regainFocus(page, state);
    check('offline: nothing shows', !(await bar(page)).shown);
    check('offline: nothing asked', state.hits.length === 0, state.hits.length);
    check('offline: no page errors', errors.length === 0, errors);
    await ctx.setOffline(false);
    await regainFocus(page, state);
    check('back online, on focus: the banner', (await bar(page)).shown);
    await ctx.close();
  }
  {
    const { ctx, page, state } = await open(browser);
    state.ver = NEWER;
    const before = state.hits.length;
    await page.evaluate(() => {
      try { updateCheckAt = 0; } catch (e) {}
      Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => 'visible' });
      document.dispatchEvent(new Event('visibilitychange'));
    });
    await waitFor(() => state.hits.length > before, 1500);
    await sleep(150);
    check('back into view (visibilitychange): asked and shown', state.hits.length > before && (await bar(page)).shown, state.hits.length);
    await ctx.close();
  }
  {
    // Two checks in flight: a slow, older answer arriving last never replaces the newer one (review).
    const { ctx, page, state } = await open(browser);
    state.ver = { answer: NEWER }; state.delay = 900;
    await page.evaluate(() => { updateCheckAt = 0; checkForUpdate(); });
    await waitFor(() => state.hits.length === 1, 1500);
    state.ver = { answer: NEWER2 };
    await page.evaluate(() => { updateCheckAt = 0; checkForUpdate(); });
    await sleep(1400);
    const b = await bar(page);
    check('a slow older answer after a newer one: the strip keeps the newer version', b.shown && b.text === NOTICE(NEWER2), { hits: state.hits.length, b });
    await ctx.close();
  }
  const ENC = JSON.stringify({ enabled: true, salt: 'c3ludGhldGljc2FsdDEyMw==' });
  const storeCase = page => page.evaluate(() => new Promise(res => {
    const rq = indexedDB.open('datasanitizer');
    rq.onsuccess = () => { const tx = rq.result.transaction('cases', 'readwrite'); tx.objectStore('cases').put({ id: 'case-othertab', name: 'INC-0001', createdAt: Date.now(), updatedAt: Date.now(), stats: { total: 1 }, data: {} }); tx.oncomplete = () => res(true); tx.onerror = () => res(false); };
    rq.onerror = () => res(false);
  }));
  const rememberOff = page => page.evaluate(() => { const c = document.getElementById('chkRemember'); c.checked = false; c.dispatchEvent(new Event('change')); });
  for (const [label, init, prep, ask] of [
    ['History kept for this session only', { sanitizer_hist_retention_v1: 'session' }, null, /session only/],
    ['encrypted History still locked', { sanitizer_hist_enc_v1: ENC }, null, /locked/],
    // Round 2 of the review: a session-only History with Remember turned off still loses its stored cases, and
    // locked plus session-only names both losses.
    ['session only, Remember turned off after a case was saved', { sanitizer_hist_retention_v1: 'session' }, rememberOff, /session only/],
    // Locked and session only: each load wipes what is stored, so the session loss counts only when a case is stored
    // now (here one written as another tab of the same browser would).
    ['locked and session only, nothing stored', { sanitizer_hist_enc_v1: ENC, sanitizer_hist_retention_v1: 'session' }, null, /^History is locked(?![\s\S]*session only)[\s\S]*Reload anyway\?$/],
    ['locked and session only, a case stored by another tab', { sanitizer_hist_enc_v1: ENC, sanitizer_hist_retention_v1: 'session' }, storeCase, /locked[\s\S]*session only/],
    ['default History settings', {}, null, null],
  ]) {
    // Reload asks first where it would lose cases (review); Cancel keeps the tab, OK reloads.
    for (const dialog of ask ? ['dismiss', 'accept'] : ['dismiss']) {
      const { ctx, page, state, errors } = await open(browser, { dialog, init: Object.assign({ sanitizer_trial_v1: JSON.stringify({ start: Date.now() }) }, init) });
      await page.fill('#rawInput', LOG);
      await page.click('#btnSanitize');
      await page.waitForFunction(() => document.getElementById('outputArea').value.trim().length > 0);
      await sleep(1000);
      if (prep) { await prep(page); await sleep(300); }
      state.ver = NEWER;
      await regainFocus(page, state);
      await page.evaluate(() => { window.__stillHere = 1; });
      const nav = page.waitForNavigation({ timeout: 4000 }).then(() => true, () => false);
      await page.focus('#btnUpdateReload').catch(() => {});
      await page.keyboard.press('Enter');
      const reloaded = await nav;
      const asked = state.dialogs.filter(m => ask && ask.test(m)).length;
      if (!ask) check(`${label}: Reload reloads without asking`, reloaded && state.dialogs.length === 0, state.dialogs);
      else if (dialog === 'dismiss') {
        await sleep(200);
        check(`${label}: Reload asks first; Cancel keeps the tab and its text`, asked === 1 && !reloaded && await page.evaluate(() => window.__stillHere === 1 && !!document.getElementById('outputArea').value.trim() && !document.getElementById('btnUpdateReload').disabled), state.dialogs);
        check(`${label}: after Cancel the keyboard focus is back on Reload`, await page.evaluate(() => document.activeElement && document.activeElement.id === 'btnUpdateReload'), await page.evaluate(() => document.activeElement && (document.activeElement.id || document.activeElement.tagName)));
      }
      else check(`${label}: OK reloads`, asked === 1 && reloaded, state.dialogs);
      check(`${label}: no page errors`, errors.length === 0, errors);
      await ctx.close();
    }
  }
  {
    // Every 15 minutes, with a fake clock: nothing before, one check after.
    const { ctx, page, state, errors } = await open(browser, { clock: true });
    state.ver = NEWER;
    const at0 = state.hits.length;
    await page.clock.runFor(14 * 60 * 1000);
    await sleep(300);
    const at14 = state.hits.length;
    await page.clock.runFor(61 * 1000);
    await waitFor(() => state.hits.length > at14, 2000);
    await sleep(150);
    check('15 minutes: no check before, one after', at14 === at0 && state.hits.length === at14 + 1, { at0, at14, after: state.hits.length });
    check('15 minutes: the banner shows', (await bar(page)).shown);
    await page.clock.runFor(15 * 60 * 1000 + 1000);
    await waitFor(() => state.hits.length > at14 + 1, 2000);
    check('30 minutes: checked again', state.hits.length === at14 + 2, state.hits.length);
    check('15 minutes: no page errors', errors.length === 0, errors);
    await ctx.close();
  }
  {
    // Reload: the page reloads on the click only, and a case made right before it stays in History (trial).
    const { ctx, page, state, errors } = await open(browser, { init: { sanitizer_trial_v1: JSON.stringify({ start: Date.now() }) } });
    state.ver = NEWER;
    await regainFocus(page, state);
    // Sanitize, then Reload at once: the case's autosave (0.7 s) has not run yet.
    await page.fill('#rawInput', LOG);
    await page.click('#btnSanitize');
    await page.waitForFunction(() => document.getElementById('outputArea').value.trim().length > 0);
    await page.evaluate(() => { window.__stillHere = 1; });
    const nav = page.waitForNavigation({ timeout: 5000 }).then(() => true, () => false);
    await page.click('#btnUpdateReload').catch(() => {});
    const reloaded = await nav;
    await page.waitForFunction(() => typeof sanitize === 'function').catch(() => {});
    check('Reload reloads the page', reloaded && !(await page.evaluate(() => window.__stillHere === 1)));
    await sleep(600);
    const listed = await page.evaluate(() => document.querySelectorAll('#histList .hist-item').length);
    const stored = await page.evaluate(() => new Promise(res => {
      const rq = indexedDB.open('datasanitizer');
      rq.onsuccess = () => { try { const tx = rq.result.transaction('cases', 'readonly'); const c = tx.objectStore('cases').count(); c.onsuccess = () => res(c.result); c.onerror = () => res(-1); } catch (e) { res(-2); } };
      rq.onerror = () => res(-3);
    }));
    check('Reload: the case made right before it is saved', stored >= 1 && listed >= 1, { stored, listed });
    check('Reload: the panes are empty after it', await page.evaluate(() => !document.getElementById('rawInput').value && !document.getElementById('outputArea').value.trim()));
    check('Reload: no page errors', errors.length === 0, errors);
    await ctx.close();
  }
}

async function part3(browser) {
  console.log('3. The version in the copied text');
  const SEP = `\n\n----- SANITIZED LOGS (Data Sanitizer ${APP_VERSION}) -----\n`;
  const { ctx, page, errors } = await open(browser);
  await page.fill('#rawInput', LOG);
  await page.click('#btnSanitize');
  await page.waitForFunction(() => document.getElementById('outputArea').value.trim().length > 0);
  const body = await page.$eval('#outputArea', e => e.value);
  await page.evaluate(() => { document.getElementById('chkPromptHeader').checked = true; });
  const t = await page.evaluate(() => exportText());
  check('header on: the separator line names the build', t.includes(SEP + body), t.slice(0, 520));
  check('header on: one separator line, the old one gone', t.split('----- SANITIZED LOGS').length === 2 && !t.includes('----- SANITIZED LOGS -----'));
  check('the output pane holds no header', !body.includes('SANITIZED LOGS'));
  await page.evaluate(() => { window.__copied = null; navigator.clipboard.writeText = s => { window.__copied = s; return Promise.resolve(); }; });
  await page.click('#btnCopy');
  await waitFor(() => page.evaluate(() => !!window.__copied), 1500);
  check('Copy carries it', (await page.evaluate(() => window.__copied || '')).includes(SEP + body));
  const dl = page.waitForEvent('download', { timeout: 15000 }).catch(() => null);
  await page.click('#btnExport').catch(e => console.log('    (Export click: ' + String(e).split('\n')[0] + ')'));
  const d = await dl;
  let text = '';
  if (d) { const p = await d.path().catch(() => null); if (p) text = fs.readFileSync(p, 'utf8'); }
  check('Export carries it', text.includes(SEP + body), text.slice(0, 200));
  // Pasted again into Sanitize (a whole earlier copy), the separator line comes back as it was.
  // In a fresh mapping, then the case's own back: since 1.14.10 Restore restores only tokens of the case (the Restore guard).
  const again = await page.evaluate(t => { const keep = [mapping, counters, ignoreSet]; mapping = new Map(); counters = {}; ignoreSet = new Set(); try { return sanitize(t); } finally { [mapping, counters, ignoreSet] = keep; markPrefixesDirty(); } }, t);
  check('pasted again: the separator line stays readable', again.includes(SEP.trim()), again.slice(0, 520));
  await page.evaluate(() => { document.getElementById('chkPromptHeader').checked = false; });
  const off = await page.evaluate(() => exportText());
  check('header off: no separator, no version', !off.includes('SANITIZED LOGS') && !off.includes('Data Sanitizer ' + APP_VERSION) && off.startsWith(body), off.slice(0, 200));
  await page.click('[data-mode="restore"]');
  await page.evaluate(b => { document.getElementById('rawInput').value = b; }, body);
  await page.click('#btnSanitize');
  await page.waitForFunction(() => document.getElementById('outputArea').value.trim().length > 0);
  await page.evaluate(() => { document.getElementById('chkPromptHeader').checked = true; });
  const rest = await page.evaluate(() => exportText());
  check('Restore: no header, no version', !rest.includes('SANITIZED LOGS') && !rest.includes('Data Sanitizer ' + APP_VERSION), rest.slice(0, 200));
  check('no page errors', errors.length === 0, errors);
  await ctx.close();
}

// R13b (1.15.2): the "Token notes" part of the AI prompt header. One line per token of the output that a name pattern gives a hint, between
// the instruction and the separator line, only with the header on and in Sanitize mode; with no hint the header is the one of 1.15.1.
const INTRO_1151 = 'The following logs have been sanitized: real values were replaced with consistent placeholder tokens (e.g. HOST_01, USER_01, IP_INT_01, SECRET_01). '
  + 'Each token is a stable identifier — the same token always refers to the same original value. Keep these tokens unchanged in your analysis and reference them by name; do not invent real values for them.';
const NOTES_INTRO = 'Token notes (hints from name patterns in the original values; they may be wrong, and they contain no real values):';
async function part3b(browser) {
  console.log('3b. Token notes in the copied header (R13b)');
  const ip = (...o) => o.join('.');
  const SEP = `----- SANITIZED LOGS (Data Sanitizer ${APP_VERSION}) -----\n`;
  const PASTE = ['Host: DC01 logon from DESKTOP-AB12CD3', 'User: svc_backup', 'Upn: jane.doe_fabrikam.example#EXT#@contoso.onmicrosoft.com', 'Mail: jane.doe@fabrikam.example',
    'Customer: Contoso', 'Visited contoso.com and c0ntoso.com', `src=${ip(10, 1, 2, 3)} dst=${ip(10, 1, 2, 77)}`].join('\n');
  const { ctx, page, errors } = await open(browser);
  await page.fill('#rawInput', PASTE);
  await page.click('#btnSanitize');
  await page.waitForFunction(() => document.getElementById('outputArea').value.trim().length > 0);
  const body = await page.$eval('#outputArea', e => e.value);
  await page.evaluate(() => { document.getElementById('chkPromptHeader').checked = true; });
  const t = await page.evaluate(() => exportText());
  const tok = v => page.evaluate(v => (mapping.get(v) || {}).token, v);
  const T = { dc: await tok('dc01'), desk: await tok('desktop-ab12cd3'), svc: await tok('svc_backup'), guest: await tok('jane.doe_fabrikam.example#ext#@contoso.onmicrosoft.com'),
    home: await tok('jane.doe@fabrikam.example'), cust: await tok('contoso.com'), look: await tok('c0ntoso.com'), ip1: await tok(ip(10, 1, 2, 3)), ip2: await tok(ip(10, 1, 2, 77)) };
  const want = [`${T.dc}: domain controller`, `${T.desk}: personal machine (Windows default name)`, `${T.svc}: service account`, `${T.guest}: guest account (#EXT#) of ${T.home}`,
    `${T.look}: resembles ${T.cust} (one character changed)`, `${T.ip1}: same /24 subnet as ${T.ip2}`, `${T.ip2}: same /24 subnet as ${T.ip1}`]
    .sort((a, b) => { const r = x => ['HOST', 'USER', 'DOMAIN', 'IP_INT'].indexOf(x.split(':')[0].replace(/_\d+$/, '')), n = x => +x.split(':')[0].replace(/^.*_/, ''); return r(a) - r(b) || n(a) - n(b); });   // hosts, accounts, domains, IPs, each by number
  const expected = INTRO_1151 + '\n\n' + NOTES_INTRO + '\n' + want.join('\n') + '\n\n' + SEP + body;
  check('header on: the token notes between the instruction and the separator line, one line per token', t.startsWith(expected), t.slice(0, 1200));
  check('the output pane holds no notes', !body.includes('Token notes') && !body.includes('domain controller'));
  const block = t.slice(t.indexOf(NOTES_INTRO), t.indexOf(SEP));
  const real = await page.evaluate(() => [...mapping.entries()].flatMap(([k, v]) => [k, v.displayOriginal]).filter(Boolean));
  const leaked = real.filter(v => v.length >= 3 && block.toLowerCase().includes(v.toLowerCase()));
  check('the notes hold no real value of the case', !leaked.length, leaked);
  await page.evaluate(() => { window.__copied = null; navigator.clipboard.writeText = s => { window.__copied = s; return Promise.resolve(); }; });
  await page.click('#btnCopy');
  await waitFor(() => page.evaluate(() => !!window.__copied), 1500);
  check('Copy carries them', (await page.evaluate(() => window.__copied || '')).startsWith(expected));
  const dl = page.waitForEvent('download', { timeout: 15000 }).catch(() => null);
  await page.click('#btnExport').catch(e => console.log('    (Export click: ' + String(e).split('\n')[0] + ')'));
  const d = await dl;
  let text = '';
  if (d) { const p = await d.path().catch(() => null); if (p) text = fs.readFileSync(p, 'utf8'); }
  check('Export carries them', text.startsWith(expected), text.slice(0, 300));
  // A copy pasted again (into a fresh case): the notes stay as they are, tokens and phrases are never tokenized again.
  const again = await page.evaluate(t => { const keep = [mapping, counters, ignoreSet]; mapping = new Map(); counters = {}; ignoreSet = new Set(); try { return sanitize(t); } finally { [mapping, counters, ignoreSet] = keep; markPrefixesDirty(); } }, t);
  check('pasted again: the notes stay readable', again.includes(NOTES_INTRO + '\n' + want.join('\n') + '\n\n'), again.slice(0, 900));
  await page.evaluate(() => { document.getElementById('chkPromptHeader').checked = false; });
  const off = await page.evaluate(() => exportText());
  check('header off: no notes', !off.includes('Token notes') && !off.includes('domain controller') && off.startsWith(body), off.slice(0, 200));
  await page.evaluate(() => { document.getElementById('chkPromptHeader').checked = true; });
  // A hint never stops a copy: an engine function that throws gives the header of 1.15.1.
  const thrown = await page.evaluate(() => { const real = tokenNotes; tokenNotes = () => { throw new Error('x'); }; try { return exportText(); } finally { tokenNotes = real; } });
  // Since 1.15.21 a case saved in Cases adds its "Case C-…" line after the first paragraph (Naor, 30 Nov 2026); the rest is as before.
  const caseLine = await page.evaluate(() => typeof caseHeaderPart === 'function' ? caseHeaderPart() : '');
  check('a failing tokenNotes(): the header without notes, the copy goes on', thrown.startsWith(INTRO_1151 + '\n\n' + caseLine + SEP + body), thrown.slice(0, 600));
  await page.click('[data-mode="restore"]');
  await page.evaluate(b => { document.getElementById('rawInput').value = b; }, body);
  await page.click('#btnSanitize');
  await page.waitForFunction(() => document.getElementById('outputArea').value.trim().length > 0);
  const rest = await page.evaluate(() => exportText());
  check('Restore: no notes', !rest.includes('Token notes') && !rest.includes('domain controller'), rest.slice(0, 200));
  await page.click('[data-mode="sanitize"]');
  // No hint: the header of 1.15.1, byte for byte.
  const { body2, plain } = await page.evaluate(() => { mapping = new Map(); counters = {}; ignoreSet = new Set(); outputArea.value = sanitize('Mail from dana.levi@contoso.example about 192.0.2.10'); return { body2: outputArea.value, plain: exportText() }; });
  const caseLine2 = await page.evaluate(() => typeof caseHeaderPart === 'function' ? caseHeaderPart() : '');
  check('no hint: the header of 1.15.1, byte for byte (with the case line of 1.15.21 for a saved case)', plain.startsWith(INTRO_1151 + '\n\n' + caseLine2 + SEP + body2) && !plain.includes('Token notes'), plain.slice(0, 600));
  // More than TOKEN_NOTES_MAX notes: the first ones, then how many more.
  await page.evaluate(() => { mapping = new Map(); counters = {}; ignoreSet = new Set(); });
  const many = Array.from({ length: 205 }, (_, i) => 'Hostname: web' + String(i + 1).padStart(3, '0')).join('\n');
  const capped = await page.evaluate(m => { const prev = outputArea.value; outputArea.value = sanitize(m); try { return { t: exportText(), max: TOKEN_NOTES_MAX }; } finally { outputArea.value = prev; } }, many);
  const lines = capped.t.slice(capped.t.indexOf(NOTES_INTRO), capped.t.indexOf(SEP)).trim().split('\n');
  check('more than the cap: ' + capped.max + ' lines, then how many more', lines.length === capped.max + 2 && lines[capped.max] === 'HOST_200: web server' && lines[capped.max + 1] === '(5 more tokens have notes)', lines.slice(-3));
  check('no page errors', errors.length === 0, errors);
  await ctx.close();
}

function part4() {
  console.log('4. The service worker and version.json');
  const swFile = path.join(path.dirname(path.resolve(file)), 'sw.js');
  const sw = fs.readFileSync(swFile, 'utf8');
  const listeners = {};
  const self = { location: { origin: 'https://datasanitizer.example' }, addEventListener: (t, f) => { listeners[t] = f; }, skipWaiting() {}, clients: { claim() {} } };
  const caches = { open: async () => ({ put: async () => {} }), match: async () => undefined, keys: async () => [], delete: async () => true };
  // Response: since 1.14.5 the worker answers a failed request that is not a page load with Response.error().
  vm.runInNewContext(sw, { self, caches, fetch: () => Promise.reject(new Error('offline')), URL, Response: { error: () => ({ type: 'error' }) }, console });
  const answered = u => { let r = false; listeners.fetch({ request: { method: 'GET', url: u }, respondWith: () => { r = true; } }); return r; };
  check('the service worker leaves version.json to the network', !answered('https://datasanitizer.example/app/version.json'));
  check('it still answers the app itself', answered('https://datasanitizer.example/app/index.html') && answered('https://datasanitizer.example/app/'));
  check('…and a file only named like it', answered('https://datasanitizer.example/app/version.json.bak'));
  const vj = path.join(path.dirname(path.resolve(file)), 'version.json');
  let v = null; try { v = JSON.parse(fs.readFileSync(vj, 'utf8')).version; } catch (e) {}
  const cmp = (a, b) => { const x = a.split('.').map(Number), y = b.split('.').map(Number); for (let i = 0; i < Math.max(x.length, y.length); i++) { const d = (x[i] || 0) - (y[i] || 0); if (d) return d; } return 0; };
  check('version.json beside the build: valid, a dotted number, not newer than the build', typeof v === 'string' && /^\d+(\.\d+){1,3}$/.test(v) && cmp(v, APP_VERSION) <= 0, v);
}

(async () => {
  const srv = await serveBuild(file);
  PAGE_URL = srv.url;
  const browser = await chromium.launch();
  try {
    if (!onlyPart || onlyPart === 1) { await part1(browser); await part1b(browser); }
    if (!onlyPart || onlyPart === 2) await part2(browser);
    if (!onlyPart || onlyPart === 3) { await part3(browser); await part3b(browser); }
    if (!onlyPart || onlyPart === 4) part4();
  } finally { await browser.close(); await srv.close(); }
  console.log(`TOTAL ${pass}/${pass + fail} passed`);
  process.exit(fail ? 1 : 0);
})().catch(e => { console.error(e); process.exit(2); });
