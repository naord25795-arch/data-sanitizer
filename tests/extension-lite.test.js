#!/usr/bin/env node
'use strict';
// The lite Chrome extension (src/extension-lite/, built by tools/build-extension-lite.js), loaded in a real Chromium:
//   1. the popup sanitizes with the site's engine: the same output and the same copied text (AI prompt header, separator with the
//      version, signature) as the site's page on the same text; the same value keeps its token across pastes; it copies;
//   2. Restore brings the real values back for this session's tokens; New case forgets them;
//   3. more than 400 lines: the first 400 are sanitized and the popup says so;
//   4. the right-click flow on a page: the selection, line breaks kept, sanitized and copied; the badge; the popup shows it;
//   5. nothing goes to the network.
// Synthetic data only (fictional names, documentation IPs, example domains).
//   node tests/extension-lite.test.js
const fs = require('fs');
const os = require('os');
const path = require('path');
const http = require('http');
const { execFileSync } = require('child_process');
const { chromium } = require('playwright');
const { openBuild } = require('./harness');

const ROOT = path.resolve(__dirname, '..');
let pass = 0, fail = 0;
function check(label, ok, detail) {
  if (ok) { pass++; console.log('  ok   ' + label); }
  else { fail++; console.log('  FAIL ' + label + (detail !== undefined ? '  -> ' + JSON.stringify(detail).slice(0, 400) : '')); }
}
const IPIN = '10.20.5.44';   // a private test address, never a customer's // allow-real-looking
const LOG = [
  `2026-11-20T08:14:22Z host=SRV-DEMO-01 user=CONTOSO\\jdoe src=${IPIN} dst=203.0.113.48 action=login result=success`,
  `2026-11-20T08:15:02Z host=SRV-DEMO-01 user=jdoe@contoso.example src=${IPIN} action=mailbox_rule_created`,
].join('\n');

(async () => {
  // A page to select text on, served on 127.0.0.1 (the test build may read it; the real build reads a page only on a click).
  const server = http.createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    res.end('<!doctype html><title>t</title><pre id="log">' + LOG.replace(/&/g, '&amp;').replace(/</g, '&lt;') + '</pre><p id="other">unrelated text</p>');
  });
  await new Promise(r => server.listen(0, '127.0.0.1', r));
  const ORIGIN = 'http://127.0.0.1:' + server.address().port;
  const ext = fs.mkdtempSync(path.join(os.tmpdir(), 'ds-lite-'));
  execFileSync(process.execPath, [path.join(ROOT, 'tools/build-extension-lite.js'), '--out', ext, '--test-host', 'http://127.0.0.1'], { stdio: 'pipe' });
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'ds-lite-profile-'));
  const ctx = await chromium.launchPersistentContext(profile, { channel: 'chromium', headless: true,
    args: ['--disable-extensions-except=' + ext, '--load-extension=' + ext] });
  const outside = [];
  ctx.on('request', r => { const u = r.url(); if (!/^(chrome-extension|data|blob|about):/.test(u) && !u.startsWith(ORIGIN)) outside.push(u); });
  try {
    let [sw] = ctx.serviceWorkers();
    if (!sw) sw = await ctx.waitForEvent('serviceworker', { timeout: 15000 });
    const id = sw.url().split('/')[2];
    check('the extension loads (service worker running)', /^[a-p]{32}$/.test(id), sw.url());

    // The site's page on the same text, for the comparison (free plan, prompt header on).
    const site = await openBuild(path.join(ROOT, 'src/pwa/app/index.html'), { skipTour: true });
    const siteOut = await site.page.evaluate(t => { mapping = new Map(); counters = {}; ignoreSet = new Set(); const body = sanitize(t); outputArea.value = body; appMode = 'sanitize';
      const h = document.getElementById('chkPromptHeader'); if (h) h.checked = true; return { body, copy: exportText() }; }, LOG);
    await site.browser.close();

    console.log('1. Sanitize in the popup');
    const popup = await ctx.newPage();
    await popup.goto('chrome-extension://' + id + '/popup.html');
    await popup.waitForFunction(() => /engine \d/.test(document.getElementById('ver').textContent), null, { timeout: 15000 });
    await popup.fill('#input', LOG);
    await popup.click('#run');
    await popup.waitForFunction(() => !document.getElementById('output').hidden, null, { timeout: 15000 });
    const body = await popup.$eval('#output', e => e.textContent);
    check('the output is the site\'s output, byte for byte', body === siteOut.body, { ext: body, site: siteOut.body });
    check('no real value left', !/jdoe|SRV-DEMO|10\.20\.5\.44|contoso/i.test(body), body);
    check('tokens are highlighted', await popup.$$eval('#output .tok', els => els.length) >= 3);
    const r1 = await sw.evaluate(() => __ds.toEngine({ type: 'stats' }));
    check('the popup says it copied', /Copied/.test(await popup.$eval('#status', e => e.textContent)));
    const copied = await sw.evaluate(async t => (await __ds.toEngine({ type: 'sanitize', text: t })).copy, LOG);
    check('the copied text is the site\'s copy (header, separator, signature)', copied === siteOut.copy, { ext: copied.slice(0, 300), site: siteOut.copy.slice(0, 300) });
    check('the version in the separator is the engine\'s', copied.includes('(Data Sanitizer ' + r1.version + ')'));
    const again = await sw.evaluate(async ip0 => (await __ds.toEngine({ type: 'sanitize', text: 'login by jdoe@contoso.example from ' + ip0 })).body, IPIN);
    const u = (body.match(/USER_\d+/) || [])[0], ip = (body.match(/IP_INT_\d+/) || [])[0];
    check('the same value keeps its token in a later paste', !!u && !!ip && again.includes(ip) && /USER_\d+/.test(again), { again, u, ip });

    console.log('2. Restore and New case');
    await popup.click('#tabRestore');
    await popup.fill('#input', 'Check ' + ip + ' and the sign-ins of ' + u + ' on the host.');
    await popup.click('#run');
    await popup.waitForFunction(() => !document.getElementById('output').hidden);
    const restored = await popup.$eval('#output', e => e.textContent);
    check('Restore gives the real values back', restored.includes(IPIN) && !restored.includes(ip), restored);
    check('the real-values note shows', !(await popup.$eval('#realNote', e => e.hidden)));
    await popup.click('#reset');
    await popup.waitForTimeout(300);
    await popup.fill('#input', 'Check ' + ip + '.');
    await popup.click('#run');
    await popup.waitForTimeout(500);
    check('after New case, the old tokens are unknown', (await popup.$eval('#output', e => e.textContent)).includes(ip) && /No token/.test(await popup.$eval('#status', e => e.textContent)));
    check('after New case, the token count is 0', (await sw.evaluate(() => __ds.toEngine({ type: 'stats' }))).tokens === 0);

    console.log('3. Long logs');
    await popup.click('#tabSanitize');
    const long = Array.from({ length: 450 }, (_, i) => 'line ' + i + ' host=SRV-DEMO-' + String(i % 9).padStart(2, '0') + ' src=10.20.5.' + (i % 200)).join('\n');
    await popup.fill('#input', long);
    await popup.click('#run');
    await popup.waitForFunction(() => !document.getElementById('output').hidden);
    const lb = await popup.$eval('#output', e => e.textContent);
    check('450 lines: 400 sanitized', lb.split('\n').length === 400, lb.split('\n').length);
    check('450 lines: the popup says so, with the full app link', !(await popup.$eval('#cut', e => e.hidden)));

    console.log('4. Right-click on a page');
    await sw.evaluate(() => __ds.toEngine({ type: 'reset' }));
    const page = await ctx.newPage();
    await ctx.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: ORIGIN });
    await page.goto(ORIGIN + '/');
    await page.evaluate(() => { const r = document.createRange(); r.selectNodeContents(document.getElementById('log')); const s = getSelection(); s.removeAllRanges(); s.addRange(r); });
    const res = await sw.evaluate(async origin => { const [tab] = await chrome.tabs.query({ url: origin + '/*' }); return __ds.runOnTab(tab, ''); }, ORIGIN);
    check('the selection was sanitized and copied', res && res.ok && res.copied, res && { ok: res.ok, copied: res.copied, error: res.error });
    check('its line breaks were kept', res && res.body.split('\n').length === 2, res && res.body);
    await page.bringToFront();
    const clip = await page.evaluate(() => navigator.clipboard.readText()).catch(e => 'ERR ' + e);
    check('the clipboard holds the sanitized copy, with no real value', /SANITIZED LOGS/.test(clip) && !/jdoe|SRV-DEMO|10\.20\.5\.44/.test(clip), clip.slice(0, 200));
    check('the badge says done', await sw.evaluate(() => chrome.action.getBadgeText({})) === '✓');
    const p2 = await ctx.newPage();
    await p2.goto('chrome-extension://' + id + '/popup.html');
    await p2.waitForFunction(() => !document.getElementById('output').hidden, null, { timeout: 10000 });
    check('the popup shows the right-click result', /From your right-click/.test(await p2.$eval('#meta', e => e.textContent)) && (await p2.$eval('#output', e => e.textContent)) === res.body);
    const empty = await sw.evaluate(() => __ds.sanitizeAndCopy('   '));
    check('an empty selection does nothing', empty && !empty.ok && empty.error === 'empty');

    console.log('5. Nothing goes to the network');
    check('no request left the browser', outside.length === 0, outside);
  } finally {
    await ctx.close();
    server.close();
    fs.rmSync(ext, { recursive: true, force: true });
    fs.rmSync(profile, { recursive: true, force: true });
  }
  console.log(`TOTAL ${pass}/${pass + fail} passed`);
  process.exit(fail ? 1 : 0);
})().catch(e => { console.error(e); process.exit(1); });
