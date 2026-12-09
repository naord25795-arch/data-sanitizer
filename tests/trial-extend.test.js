#!/usr/bin/env node
'use strict';
// 1.15.15, in a real page:
//   1. the extra week: when the 7-day trial has ended (no license), the Upgrade dialog, the daily-limit text and the one-time
//      "trial ended" note offer 7 more days of Pro for an email, once. The form sends only the email, a source and a time to the
//      trial webhook, never log text; Pro comes back for 7 days; it is never offered twice, nor while a trial is active, nor
//      before the trial was used (then the old trial offer stays);
//   2. a calmer first visit: no spotlight tour and no rotating tip on a first visit, a tour link in the empty screen that starts
//      the tour, the tips from the next visit on;
//   3. the install / bookmark nudge does not show in the first 6 hours after the trial started, and still shows after them.
// Synthetic data only (fictional names, documentation IPs, example domains).
//   node tests/trial-extend.test.js [build.html]
const { chromium } = require('playwright');
const { serveBuild } = require('./harness');

const file = process.argv.slice(2).find(a => !a.startsWith('--')) || 'src/pwa/app/index.html';
let URL = '';
const DAY = 86400000, HOUR = 3600000;
const LOG = 'user=jdoe@example.com src=192.0.2.44 host=SRV-DEMO-01 action=login';

let pass = 0, fail = 0;
function check(label, ok, detail) {
  if (ok) { pass++; console.log('  ok   ' + label); }
  else { fail++; console.log('  FAIL ' + label + (detail !== undefined ? '  -> ' + JSON.stringify(detail).slice(0, 400) : '')); }
}

// quiet = the seed the other page tests use (tour seen, notes shown, tips off); a first visit passes quiet: false.
async function open(browser, init = {}, { quiet = true } = {}) {
  const ctx = await browser.newContext({ serviceWorkers: 'block' });
  const posts = [];
  await ctx.route(/formspree\.io/, async route => { posts.push(route.request().postData() || ''); await route.fulfill({ status: 200, contentType: 'application/json', body: '{"ok":true}' }); });
  await ctx.route(/posthog|cloudflareinsights/, route => route.abort());
  await ctx.addInitScript(([init, quiet]) => {
    try {
      const base = quiet ? { sanitizer_onboarded_v1: '1', sanitizer_trial_end_note: '1', sanitizer_install_prompt_seen_v1: '1', sanitizer_tips_off: '1', sanitizer_tip_select_v1: '1' } : {};
      const seed = Object.assign(base, init);
      for (const [k, v] of Object.entries(seed)) if (localStorage.getItem(k) === null) localStorage.setItem(k, v);
    } catch (e) {}
  }, [init, quiet]);
  const page = await ctx.newPage();
  const errors = [];
  page.on('pageerror', e => errors.push(String(e)));
  await page.setViewportSize({ width: 1400, height: 900 });
  await page.goto(URL);
  await page.waitForFunction(() => typeof sanitize === 'function');
  await page.evaluate(() => { _orgNudgeShown = true; window.__tracked = []; const t = Telemetry.track; Telemetry.track = function(n, p){ window.__tracked.push(n); return t.apply(this, arguments); }; });
  return { ctx, page, errors, posts };
}
const trialSeed = (start, ext) => ({ sanitizer_trial_v1: JSON.stringify(ext ? { start, ext } : { start }) });
const state = page => page.evaluate(() => ({ active: trialActive(), left: trialDaysLeft(), canExtend: canExtendTrial(), pro: isPro,
  stored: JSON.parse(localStorage.getItem('sanitizer_trial_v1') || 'null') }));
const statusHtml = page => page.$eval('#licStatus', e => e.innerHTML);

(async () => {
  const server = await serveBuild(file);
  URL = server.url;
  const browser = await chromium.launch();
  try {
    console.log('1. The extra week');
    {
      const { ctx, page, errors, posts } = await open(browser, trialSeed(Date.now() - 8 * DAY));
      let s = await state(page);
      check('an ended trial: not active, the extra week can be given', !s.active && s.canExtend && !s.pro, s);
      await page.evaluate(() => openUpgrade());
      let html = await statusHtml(page);
      check('the Upgrade dialog offers 7 more days', /id="btnExtendTrial"/.test(html) && /7 more days/.test(html) && !/btnStartTrial/.test(html), html);
      await page.click('#btnExtendTrial');
      check('the button opens the email form', await page.$('#trialEmail') !== null && /7 more days/.test(await page.$eval('#btnTrialGo', e => e.textContent)));
      await page.fill('#trialEmail', 'not-an-email');
      await page.click('#btnTrialGo');
      check('a bad address is refused, nothing sent', /valid email/.test(await page.$eval('#trialErr', e => e.textContent)) && posts.length === 0 && !(await state(page)).active);
      await page.evaluate(t => { document.getElementById('rawInput').value = t; }, LOG);   // log text on the page must never travel
      await page.fill('#trialEmail', 'analyst@example.com');
      await page.click('#btnTrialGo');
      await page.waitForTimeout(300);
      s = await state(page);
      check('Pro is back for 7 days', s.active && s.left === 7 && s.pro && s.stored && s.stored.ext > Date.now() - 60000, s);
      const body = posts.length ? JSON.parse(posts[0]) : {};
      check('one post with only the email, the source and a time', posts.length === 1 && Object.keys(body).sort().join(',') === 'email,source,timestamp'
        && body.email === 'analyst@example.com' && body.source === 'trial_extension_7d', posts);
      check('no log text in what was sent', posts.every(p => !/jdoe|192\.0\.2\.44|SRV-DEMO/.test(p)), posts);
      check('the event trial_extend, with no value', (await page.evaluate(() => window.__tracked)).includes('trial_extend'));
      check('the dialog closed', await page.$eval('#upgradeModal', e => e.hidden));
      check('not offered again while the extra week runs', !(await state(page)).canExtend);
      check('no page errors', errors.length === 0, errors);
      await ctx.close();
    }
    {
      const { ctx, page } = await open(browser, trialSeed(Date.now() - 20 * DAY, Date.now() - 8 * DAY));
      const s = await state(page);
      check('an extra week that ended: not active, never offered again', !s.active && !s.canExtend, s);
      await page.evaluate(() => openUpgrade());
      const html = await statusHtml(page);
      check('the dialog says the trial ended, no offer', !/btnExtendTrial|btnStartTrial/.test(html) && /trial has ended/.test(html), html);
      await ctx.close();
    }
    {
      const { ctx, page } = await open(browser, trialSeed(Date.now() - 2 * DAY));
      const s = await state(page);
      check('an active trial: no offer, 5 days left', s.active && s.left === 5 && !s.canExtend, s);
      await ctx.close();
    }
    {
      const { ctx, page } = await open(browser, {});
      check('no trial yet: the extra week is not offered', !(await state(page)).canExtend);
      await page.evaluate(() => openUpgrade());
      const html = await statusHtml(page);
      check('the dialog keeps the trial offer', /btnStartTrial/.test(html) && !/btnExtendTrial/.test(html), html);
      await ctx.close();
    }
    {
      const { ctx, page } = await open(browser, trialSeed(Date.now() - 8 * DAY));
      await page.evaluate(() => { usage.day = usageToday(); usage.inputs = Array.from({ length: FREE_DAILY_SANITIZES }, (_, i) => 'h' + i); });
      await page.evaluate(t => { document.getElementById('rawInput').value = t; }, LOG);
      await page.click('#btnSanitize');
      await page.waitForTimeout(400);
      const out = await page.$eval('#outputArea', e => e.value);
      check('the daily limit offers 7 more days', /free limit/.test(out) && /7 more days of Pro/.test(out), out);
      const html = await statusHtml(page);
      check('the dialog opened at the limit says the same, with the button', /7 more days/.test(html) && /btnExtendTrial/.test(html), html);
      await ctx.close();
    }
    {
      const { ctx, page } = await open(browser, Object.assign(trialSeed(Date.now() - 8 * DAY)), { quiet: true });
      await page.evaluate(() => { localStorage.removeItem('sanitizer_trial_end_note'); loadLicense(); });
      await page.waitForTimeout(1600);
      const t = await page.$eval('#toast', e => ({ show: e.classList.contains('show'), text: e.textContent }));
      check('the trial-ended note offers the extra week', t.show && /7 more days/.test(t.text) && /Get 7 days/.test(t.text), t);
      await page.click('#toast .t-action');
      check('its button opens the dialog with the offer', !(await page.$eval('#upgradeModal', e => e.hidden)) && /btnExtendTrial/.test(await statusHtml(page)));
      await ctx.close();
    }

    console.log('2. A calmer first visit');
    {
      const { ctx, page, errors } = await open(browser, {}, { quiet: false });
      await page.waitForTimeout(1800);
      check('no spotlight tour on a first visit', await page.$('.tour-tip') === null && await page.$$eval('.tour-spot', els => els.every(e => getComputedStyle(e).display === 'none' || !e.offsetWidth)));
      check('no rotating tip on a first visit', await page.$eval('#hdrTip', e => e.hidden));
      check('no toast on a first visit', !(await page.$eval('#toast', e => e.classList.contains('show'))));
      check('the first visit is remembered', await page.evaluate(() => localStorage.getItem('sanitizer_onboarded_v1') === '1'));
      check('the empty screen has the tour link', await page.$eval('#btnEmptyTour', e => !!e.offsetWidth && /tour/i.test(e.textContent)));
      await page.click('#btnEmptyTour');
      await page.waitForTimeout(300);
      check('the link starts the tour', await page.$('.tour-tip') !== null);
      check('no page errors', errors.length === 0, errors);
      const page2 = await ctx.newPage();
      // The first visit's tab stays: the one-tab hand-over (1.15.30, tests/one-tab.test.js) is left out of this second tab.
      await page2.addInitScript(() => { try { delete window.BroadcastChannel; } catch (e) {} });
      await page2.setViewportSize({ width: 1400, height: 900 });
      await page2.goto(URL);
      await page2.waitForFunction(() => typeof sanitize === 'function');
      await page2.waitForTimeout(600);
      check('the next visit shows the rotating tip, no tour', !(await page2.$eval('#hdrTip', e => e.hidden)) && await page2.$('.tour-tip') === null);
      await page2.waitForTimeout(700);
      check('the next visit shows the selection tip once', /select any value/.test(await page2.$eval('#toast', e => e.classList.contains('show') ? e.textContent : '')));
      await ctx.close();
    }

    console.log('3. The install / bookmark nudge');
    {
      const { ctx, page } = await open(browser, { sanitizer_install_prompt_seen_v1: '0' }, { quiet: true });
      await page.evaluate(() => localStorage.removeItem('sanitizer_trial_v1'));
      await page.evaluate(() => { trial = null; applyEffectivePro(); });
      await page.evaluate(t => { document.getElementById('rawInput').value = t; }, LOG);
      await page.click('#btnSanitize');
      await page.waitForTimeout(1800);
      const s = await state(page);
      check('the first sanitize starts the trial', s.active && s.left === 7, s);
      check('no install / bookmark nudge in the same session', await page.$eval('#onboard', e => e.hidden));
      await ctx.close();
    }
    {
      const { ctx, page } = await open(browser, Object.assign({ sanitizer_install_prompt_seen_v1: '0' }, trialSeed(Date.now() - 7 * HOUR)), { quiet: true });
      await page.evaluate(() => showInstallOrBookmarkPrompt());
      check('7 hours after the trial started, the nudge shows', !(await page.$eval('#onboard', e => e.hidden)));
      await ctx.close();
    }
    {
      const { ctx, page } = await open(browser, Object.assign({ sanitizer_install_prompt_seen_v1: '0' }, trialSeed(Date.now() - 5 * HOUR)), { quiet: true });
      await page.evaluate(() => showInstallOrBookmarkPrompt());
      check('5 hours after, it still waits', await page.$eval('#onboard', e => e.hidden));
      await ctx.close();
    }
  } finally {
    await browser.close();
    server.close();
  }
  console.log(`TOTAL ${pass}/${pass + fail} passed`);
  process.exit(fail ? 1 : 0);
})().catch(e => { console.error(e); process.exit(1); });
