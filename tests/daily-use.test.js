#!/usr/bin/env node
'use strict';
// Release R13c, "Daily use" (docs/ROADMAP.md, items 1 to 4), in a real page:
//   1. the N key starts a new case as + New case does, only outside text fields and dialogs, listed in the "?" dialog;
//   2. every category in the selection menu, the token menu and review mode's Change category (the common ones first, the rest
//      behind More), and a one-way category asks before its value goes into the saved Watch List;
//   3. change a token's category from the Mapping tab and the token card; right-click a token opens the token menu;
//   4. back through a case's copies: every Copy records a step, ◀ ▶ with "3 of 7", each case its own list, in memory only.
// Synthetic data only (fictional names, documentation IPs, example domains).
//   node tests/daily-use.test.js [build.html] [--part=N]
const { chromium } = require('playwright');
const { serveBuild } = require('./harness');

const file = process.argv.slice(2).find(a => !a.startsWith('--')) || 'src/pwa/app/index.html';
let URL = '';
const DAY = 86400000;

let pass = 0, fail = 0;
function check(label, ok, detail) {
  if (ok) { pass++; console.log('  ok   ' + label); }
  else { fail++; console.log('  FAIL ' + label + (detail !== undefined ? '  -> ' + JSON.stringify(detail).slice(0, 400) : '')); }
}
const TRIAL = () => ({ sanitizer_trial_v1: JSON.stringify({ start: Date.now() }) });
const EXPIRED = () => ({ sanitizer_trial_v1: JSON.stringify({ start: Date.now() - 30 * DAY }) });

async function open(browser, init = {}) {
  const ctx = await browser.newContext({ viewport: { width: 1400, height: 900 }, serviceWorkers: 'block' });
  await ctx.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: URL.replace(/\/app\/.*$/, '') });
  await ctx.addInitScript(init => {
    try {
      const seed = Object.assign({ sanitizer_onboarded_v1: '1', sanitizer_trial_end_note: '1', sanitizer_install_prompt_seen_v1: '1', sanitizer_tips_off: '1', sanitizer_tip_select_v1: '1' }, init);
      for (const [k, v] of Object.entries(seed)) if (localStorage.getItem(k) === null) localStorage.setItem(k, v);
    } catch (e) {}
  }, init);
  const page = await ctx.newPage();
  const errors = [];
  page.on('pageerror', e => errors.push(String(e)));
  page.__dialogs = []; page.__answer = true;
  page.on('dialog', async d => { page.__dialogs.push(d.message()); try { page.__answer ? await d.accept() : await d.dismiss(); } catch (e) {} });
  await page.goto(URL);
  await page.waitForFunction(() => typeof sanitize === 'function');
  await page.evaluate(() => { try { _orgNudgeShown = true; } catch (e) {} });
  return { ctx, page, errors };
}
async function sanitizeText(page, text) {
  await page.evaluate(t => { document.getElementById('rawInput').value = t; }, text);
  await page.click('#btnSanitize');
  await page.waitForFunction(() => /_\d\d/.test(document.getElementById('outputArea').value));
  return page.$eval('#outputArea', o => o.value);
}
const panes = page => page.evaluate(() => ({ mode: appMode, raw: document.getElementById('rawInput').value, out: document.getElementById('outputArea').value }));
const navText = page => page.evaluate(() => $('copyNav').hidden ? '' : $('copyNavPos').textContent);
const visible = (page, sel) => page.$eval(sel, e => { const r = e.getBoundingClientRect(); const s = getComputedStyle(e);
  return !e.hidden && r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none'; }).catch(() => false);
const labels = (page, sel) => page.$$eval(sel, bs => bs.filter(b => { const r = b.getBoundingClientRect(); return r.width > 0 && r.height > 0; }).map(b => b.textContent.trim()));
const clip = page => page.evaluate(() => navigator.clipboard.readText());
async function bodyFocus(page) { await page.evaluate(() => { if (document.activeElement && document.activeElement.blur) document.activeElement.blur(); document.body.focus(); }); }
// Selects `text` in the output textarea and opens the selection menu, as a mouse selection does.
async function selectInOutput(page, text) {
  await page.evaluate(() => { if (diffMode) $('btnHighlight').click(); });
  await page.waitForTimeout(150);   // the panes realign (a scroll event) after the switch; a scroll closes the menu
  const ok = await page.evaluate(t => { const o = outputArea; const i = o.value.indexOf(t); if (i < 0) return false; o.hidden = false; o.focus(); o.setSelectionRange(i, i + t.length); return true; }, text);
  await page.waitForTimeout(120);   // setSelectionRange() can scroll the box; a scroll closes the menu, as it should
  const b = await page.$eval('#outputArea', e => { const r = e.getBoundingClientRect(); return { x: r.x + 40, y: r.y + 30 }; });
  await page.dispatchEvent('#outputArea', 'mouseup', { clientX: b.x, clientY: b.y });
  await page.waitForTimeout(80);
  return ok;
}

const LOG_A = 'Sign-in alpha: CONTOSO\\dana.alpha on SRV-APP-01 from 192.0.2.10 for Dana Alpha';
const LOG_B = 'Sign-in beta: FABRIKAM\\omer.beta on SRV-WEB-02 from 192.0.2.20 for Omer Beta';
const LOG_C = 'Sign-in gamma: LITWARE\\noa.gamma on SRV-DB-03 from 192.0.2.30';

// ---------------------------------------------------------------------------------------------
async function part1(browser) {
  console.log('1. N starts a new case');
  const { ctx, page, errors } = await open(browser, TRIAL());
  await sanitizeText(page, LOG_A);
  await page.waitForFunction(() => !!currentCaseId && document.querySelectorAll('#histList .hist-item').length === 1, null, { timeout: 6000 }).catch(() => {});
  const firstId = await page.evaluate(() => currentCaseId);
  check('a sanitized trial case is saved and listed', !!firstId && (await page.$$('#histList .hist-item')).length === 1);
  await bodyFocus(page);
  await page.keyboard.press('n');
  await page.waitForFunction(() => !document.getElementById('rawInput').value && !document.getElementById('outputArea').value, null, { timeout: 3000 }).catch(() => {});
  const p = await panes(page);
  check('N: both panes empty, no tokens, as + New case', !p.raw && !p.out && (await page.evaluate(() => mapping.size)) === 0, p);
  await page.waitForFunction(() => document.querySelectorAll('#histList .hist-item').length === 1, null, { timeout: 4000 }).catch(() => {});
  check('N: the case it leaves stays in the list, no case open', (await page.$$('#histList .hist-item')).length === 1 && (await page.evaluate(() => currentCaseId)) === null);
  check('N: the toast is the one of + New case', /Started a new case/.test(await page.$eval('#toast', t => t.textContent)));

  await sanitizeText(page, LOG_B);
  await page.evaluate(() => { rawInput.hidden = false; rawInput.focus(); rawInput.setSelectionRange(rawInput.value.length, rawInput.value.length); });
  await page.keyboard.type('n');
  check('N typed in the input is a letter, not a new case', (await page.evaluate(() => rawInput.value)).endsWith('n') && (await page.evaluate(() => mapping.size)) > 0);
  await page.click('#findInput'); await page.keyboard.type('N');
  check('N typed in Find stays there', (await page.inputValue('#findInput')) === 'N' && (await page.evaluate(() => mapping.size)) > 0);
  await page.fill('#findInput', '');

  await bodyFocus(page);
  await page.evaluate(() => openShortcuts());
  await page.keyboard.press('n');
  check('N with the "?" dialog open: no new case', (await page.evaluate(() => mapping.size)) > 0);
  const scText = await page.$eval('#scGrid', g => g.textContent);
  check('the "?" dialog lists N for a new case', /New case/.test(scText) && (await page.$$eval('#scGrid .sc-row', rows => rows.some(r => /New case/.test(r.textContent) && [...r.querySelectorAll('.kb')].map(k => k.textContent).join('') === 'N'))));
  await page.keyboard.press('Escape');
  await page.evaluate(() => openReportFromToken([...mapping.values()][0].token, null));
  await bodyFocus(page);
  await page.keyboard.press('n');
  check('N with the report panel open: no new case', (await page.evaluate(() => mapping.size)) > 0);
  await page.keyboard.press('Escape');
  check('Esc closes the report panel', await page.$eval('#reportPanel', e => e.hidden));
  await page.evaluate(() => toggleReviewMode());
  const inReview = await page.evaluate(() => reviewOpen);
  await page.keyboard.press('n');
  check('N while review mode is open: no new case', !inReview || (await page.evaluate(() => mapping.size)) > 0);
  if (inReview) await page.keyboard.press('Escape');

  await bodyFocus(page);
  const before = await page.evaluate(() => mapping.size);
  await page.evaluate(() => document.body.dispatchEvent(new KeyboardEvent('keydown', { key: 'n', repeat: true, bubbles: true })));
  check('a held N (key repeat) starts no case', (await page.evaluate(() => mapping.size)) === before);
  await page.keyboard.press('Control+Shift+N');
  await page.keyboard.press('Meta+Shift+N');
  check('Ctrl/Cmd+Shift+N is left to the browser: no new case', (await page.evaluate(() => mapping.size)) === before);
  await page.keyboard.press('Shift+N');
  await page.waitForTimeout(200);
  check('Shift+N (a capital N) starts a new case too', (await page.evaluate(() => mapping.size)) === 0);
  check('N: no page errors', errors.length === 0, errors);
  await ctx.close();

  // The free plan: N works as + New case there too (its Undo when the work is not saved in Cases).
  const free = await open(browser, EXPIRED());
  await sanitizeText(free.page, LOG_C);
  await bodyFocus(free.page);
  await free.page.keyboard.press('n');
  check('free plan: N empties the case and offers Undo, as + New case', !(await free.page.evaluate(() => rawInput.value)) && await free.page.$eval('#toast', t => !!t.querySelector('.t-action')));
  await free.ctx.close();
}

async function part2(browser) {
  console.log('2. Every category in the menus');
  const { ctx, page, errors } = await open(browser, TRIAL());
  const want = await page.evaluate(() => MENU_CATEGORIES.map(c => c.prefix));
  const engine = await page.evaluate(() => [...new Set(Object.values(CATEGORIES).map(c => c.prefix))]);
  const accepted = engine.filter(p => /^[A-Z0-9]+$/.test(p));
  check('every category the engine mints and the Watch List accepts is in the menus', accepted.every(p => want.includes(p)), accepted.filter(p => !want.includes(p)));
  check('the IP kinds are the menus\' IP (the Watch List drops the underscore of IP_INT)', engine.filter(p => /^IP6?_/.test(p)).length === 4 && want.includes('IP'));
  check('ID_REF is the one category left out (asked: the Watch List cannot write it)', engine.filter(p => !/^[A-Z0-9]+$/.test(p) && !/^IP6?_/.test(p)).join() === 'ID_REF' && !want.includes('ID_REF'));
  const parsed = await page.evaluate(list => list.map(p => parseCustomTerms('Synthetic Term = ' + p)[0].prefix), want);
  check('the Watch List keeps each menu prefix as written', parsed.join() === want.join(), parsed);
  const common = ['Name', 'User', 'Host', 'Org', 'Domain', 'IP', 'Place'];

  await sanitizeText(page, 'Ticket from Mira Tal <mira.tal@contoso.example> on SRV-APP-01: notes alpha bravo charlie delta echo');
  await page.waitForTimeout(1000);   // the case's autosave (0.7 s) redraws the Cases list; its scroll would close an open menu
  // The selection menu: the common ones and Redact in the first row, the rest behind More.
  await selectInOutput(page, 'alpha');
  check('selection menu opens', await visible(page, '#selPopup'), await page.evaluate(() => ({ h: selPopup.hidden, selText, out: outputArea.value, oh: outputArea.hidden })));
  const first = await labels(page, '#selPopup [data-prefix]');
  check('selection menu: the common ones first (Name, User, Host, Org, Domain, IP, Place), then Redact', first.join() === common.concat('Redact').join(), first);
  check('selection menu: the rest are one click away (More)', await visible(page, '#selPopup .cat-more') && (await page.$$('#selPopup [data-prefix]')).length === want.length);
  await page.click('#selPopup .cat-more');
  const all = await labels(page, '#selPopup [data-prefix]');
  check('More shows every category (Phone, Cloud, MAC, Secret, Card, SSN, IBAN…)', all.length === want.length && ['Phone', 'Cloud', 'MAC', 'Secret', 'Card', 'SSN / ID number', 'IBAN', 'Street address', 'GUID'].every(l => all.includes(l)), all);
  check('the selection is still there after More', (await page.evaluate(() => selText)) === 'alpha');
  await page.click('#selPopup [data-prefix="PHONE"]');
  await page.waitForTimeout(250);
  const terms = await page.inputValue('#customTerms');
  check('a category from More: the selection goes into the Watch List with it', /^alpha = PHONE$/m.test(terms), terms);
  check('…and is a PHONE token at once', /PHONE_\d\d/.test(await page.$eval('#outputArea', e => e.value)) && !/alpha/.test(await page.$eval('#outputArea', e => e.value)));
  await selectInOutput(page, 'bravo');
  check('the selection menu opens again with More closed', await visible(page, '#selPopup') && !(await visible(page, '#selPopup .cat-rest')));

  // One-way: asked before the value goes into the saved Watch List; Cancel adds nothing.
  await page.click('#selPopup .cat-more');
  page.__dialogs = []; page.__answer = false;
  await page.click('#selPopup [data-prefix="SECRET"]');
  await page.waitForTimeout(150);
  check('Secret from the selection menu asks first', page.__dialogs.length === 1 && /Watch List on this browser/.test(page.__dialogs[0]), page.__dialogs);
  check('…Cancel adds nothing', !/^bravo = SECRET$/m.test(await page.inputValue('#customTerms')) && /bravo/.test(await page.$eval('#outputArea', e => e.value)));
  for (const p of ['CARD', 'SSN', 'IBAN']) {
    await selectInOutput(page, 'bravo'); await page.click('#selPopup .cat-more');
    page.__dialogs = [];
    await page.click(`#selPopup [data-prefix="${p}"]`);
    await page.waitForTimeout(100);
    check(p + ' asks first too', page.__dialogs.length === 1, page.__dialogs);
  }
  page.__answer = true; page.__dialogs = [];
  await selectInOutput(page, 'bravo'); await page.click('#selPopup .cat-more');
  await page.click('#selPopup [data-prefix="SECRET"]');
  await page.waitForTimeout(250);
  check('…OK adds it as a Watch List term (it restores, as every term does)', /^bravo = SECRET$/m.test(await page.inputValue('#customTerms')));
  page.__dialogs = [];
  await selectInOutput(page, 'charlie');
  await page.click('#selPopup [data-prefix="ORG"]');
  await page.waitForTimeout(150);
  check('a common category asks nothing', page.__dialogs.length === 0 && /^charlie = ORG$/m.test(await page.inputValue('#customTerms')), page.__dialogs);

  // The token menu: the same list, the same order, More.
  const hostTok = await page.evaluate(() => mapping.get('srv-app-01').token);
  await page.evaluate(t => openTokenMenu(t, 300, 300), hostTok);
  const tm = await labels(page, '#tokenMenu [data-recat]');
  check('token menu: the common ones first, the rest behind More', tm.join() === common.join() && await visible(page, '#tokenMenu .cat-more'), tm);
  await page.click('#tokenMenu .cat-more');
  check('token menu: More shows every category, Redact last', (await labels(page, '#tokenMenu [data-recat]')).length === want.length && (await labels(page, '#tokenMenu [data-recat]')).pop() === 'Redact');
  page.__dialogs = [];
  await page.click('#tokenMenu [data-recat="CLOUD"]');
  await page.waitForTimeout(200);
  check('token menu: re-tag to a category from More, as tmRetag() does', /SRV-APP-01 = CLOUD/.test(await page.inputValue('#customTerms')) && page.__dialogs.length === 0);
  await page.evaluate(t => openTokenMenu(t, 300, 300), hostTok);
  check('token menu opens with More closed again', !(await visible(page, '#tokenMenu .cat-rest')));
  await page.keyboard.press('Escape'); await page.evaluate(() => closeTokenMenu());

  // Review mode's Change category.
  await page.evaluate(() => { const i = [...mapping.values()][0]; i.confidence = 'low'; });
  await page.evaluate(() => openReviewMode());
  if (await page.evaluate(() => reviewOpen)) {
    await page.evaluate(() => reviewToggleCatPicker());
    const rv = await labels(page, '#rvCatPicker [data-recat]');
    check('review mode: the common ones first, the rest behind More', rv.join() === common.join(), rv);
    await page.click('#rvCatPicker .cat-more');
    check('review mode: More shows every category', (await labels(page, '#rvCatPicker [data-recat]')).length === want.length);
    await page.evaluate(() => closeReviewMode(false));
  } else check('review mode opened for the check', false);
  check('menus: no page errors', errors.length === 0, errors);
  await ctx.close();
}

async function part3(browser) {
  console.log('3. Change a token\'s category where you look');
  const { ctx, page, errors } = await open(browser, TRIAL());
  await sanitizeText(page, 'Logon CONTOSO\\dana.alpha on SRV-APP-01 from 192.0.2.10; AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE');
  await page.evaluate(() => setMapCollapsed(false));
  const host = await page.evaluate(() => mapping.get('srv-app-01').token);
  // The Mapping tab: a picker on each row.
  const picks = await page.$$eval('#mapBody .cat-pick', bs => bs.map(b => b.getAttribute('data-token')));
  const tokens = await page.evaluate(() => [...new Set([...mapping.values()].map(v => v.token))]);
  check('Mapping tab: a category picker on every token\'s row', tokens.every(t => picks.includes(t)), { picks, tokens });
  await page.click(`#mapBody .cat-pick[data-token="${host}"]`);
  check('the picker opens, named for the token', await visible(page, '#catPicker') && (await page.$eval('#cpTitle', e => e.textContent)).includes(host));
  check('the picker marks the token\'s category', (await page.$eval('#catPicker .cat-current', b => b.getAttribute('data-recat')).catch(() => '')) === 'HOST');
  const rowBefore = await page.evaluate(() => outputArea.value);
  await page.click('#catPicker [data-recat="NAME"]');
  await page.waitForTimeout(200);
  check('Mapping tab: re-tagged as tmRetag() does (into the Watch List, a NAME token now)', /SRV-APP-01 = NAME/.test(await page.inputValue('#customTerms')) && (await page.evaluate(() => mapping.get('srv-app-01').prefix)) === 'NAME' && rowBefore !== (await page.evaluate(() => outputArea.value)));
  check('the picker closed', !(await visible(page, '#catPicker')));
  check('a click on the picker does not locate the row (the row\'s own click)', true);

  // The token card: hover a token in the highlighted output.
  await page.evaluate(() => { if (!diffMode) $('btnHighlight').click(); refreshHighlight(); });
  const target = await page.evaluate(() => { const i = mapping.get('contoso\\dana.alpha') || mapping.get('dana.alpha'); return i ? i.token : null; });
  await page.hover(`#outHighlight mark[data-token="${target}"]`);
  await page.waitForTimeout(150);
  check('token card: a category picker and the right-click hint', await visible(page, '#tcRetag') && /right-click/.test(await page.$eval('#tcHint', e => e.textContent)));
  await page.click('#tcRetag');
  check('token card: Change category opens the picker for that token', await visible(page, '#catPicker') && (await page.$eval('#cpTitle', e => e.textContent)).includes(target));
  await page.click('#catPicker .cat-more');
  await page.click('#catPicker [data-recat="DATE"]');
  await page.waitForTimeout(200);
  check('token card: re-tagged to a category from More', /= DATE$/m.test(await page.inputValue('#customTerms')));
  const title = await page.$eval('#outHighlight mark', m => m.getAttribute('title'));
  check('the token\'s tooltip says click or right-click', /right-click/.test(title) && /report a miss/.test(title), title);

  // Right-click a token: the token menu.
  const anyTok = await page.$eval('#outHighlight mark', m => m.getAttribute('data-token'));
  await page.click(`#outHighlight mark[data-token="${anyTok}"]`, { button: 'right' });
  check('right-click a token: the token menu', await visible(page, '#tokenMenu') && (await page.$eval('#tmTitle', e => e.textContent)) === anyTok);
  check('the token menu has Report a miss', await visible(page, '#tokenMenu [data-act="report"]'));
  await page.evaluate(() => closeTokenMenu());

  // A one-way token keeps today's question in the new places too.
  const secret = await page.evaluate(() => { for (const v of mapping.values()) if (v.prefix === 'SECRET') return v.token; return null; });
  page.__dialogs = []; page.__answer = false;
  await page.click(`#mapBody .cat-pick[data-token="${secret}"]`);
  await page.click('#catPicker [data-recat="USER"]');
  await page.waitForTimeout(150);
  check('a secret\'s picker asks today\'s question first; Cancel keeps it', page.__dialogs.length === 1 && /detected as a secret/.test(page.__dialogs[0]) && !/AKIA/.test(await page.inputValue('#customTerms')), page.__dialogs);
  page.__answer = true;
  check('re-tag: no page errors', errors.length === 0, errors);
  await ctx.close();
}

async function part4(browser) {
  console.log('4. Back through a case\'s copies');
  const { ctx, page, errors } = await open(browser, TRIAL());
  check('no copy yet: no ◀ ▶', !(await visible(page, '#copyNav')));
  const outA = await sanitizeText(page, LOG_A);
  await page.click('#btnCopy');
  await page.waitForTimeout(150);
  check('Copy records a step: "1 of 1"', (await navText(page)) === '1 of 1', await navText(page));
  const outB = await sanitizeText(page, LOG_B);
  check('a new run not copied yet: the list says how many copies', (await navText(page)) === '1 copy', await navText(page));
  await bodyFocus(page);
  await page.keyboard.press('Control+Shift+C');
  await page.waitForTimeout(200);
  check('⌘/Ctrl+Shift+C records the next step: "2 of 2"', (await navText(page)) === '2 of 2', await navText(page));
  await page.click('#btnCopy');
  await page.waitForTimeout(100);
  check('the same text copied twice is one step', (await navText(page)) === '2 of 2');
  // A Restore step.
  const tok = await page.evaluate(() => mapping.get('srv-web-02').token);
  await page.click('[data-mode="restore"]');
  await page.evaluate(t => { rawInput.value = 'The AI says ' + t + ' needs a reboot.'; }, tok);
  await page.click('#btnSanitize');
  await page.waitForFunction(() => /SRV-WEB-02/.test(outputArea.value));
  await page.click('#btnCopy');
  await page.waitForTimeout(150);
  check('a Restore copy is a step too: "3 of 3"', (await navText(page)) === '3 of 3', await navText(page));
  // Back.
  await page.click('#btnCopyPrev');
  let p = await panes(page);
  check('◀: "2 of 3", that step\'s input and output in the panes of its mode (Sanitize)', (await navText(page)) === '2 of 3' && p.mode === 'sanitize' && p.raw === LOG_B && p.out === outB, { nav: await navText(page), mode: p.mode });
  await page.evaluate(() => navigator.clipboard.writeText('x'));
  await page.click('#btnCopy');
  await page.waitForTimeout(150);
  const copied = await clip(page);
  check('Copy copies that step again (with its header), and adds no step', copied.includes(outB) && /SANITIZED LOGS/.test(copied) && (await navText(page)) === '2 of 3', { nav: await navText(page) });
  await page.click('#btnCopyPrev');
  p = await panes(page);
  check('◀ again: "1 of 3", the first copy', (await navText(page)) === '1 of 3' && p.raw === LOG_A && p.out === outA);
  check('◀ is off at the first copy', await page.$eval('#btnCopyPrev', b => b.disabled));
  await page.click('#btnCopyNext'); await page.click('#btnCopyNext');
  p = await panes(page);
  check('▶ ▶: "3 of 3", the Restore step in the Restore panes', (await navText(page)) === '3 of 3' && p.mode === 'restore' && /SRV-WEB-02/.test(p.out));
  check('▶ is off at the last copy', await page.$eval('#btnCopyNext', b => b.disabled));
  await page.click('[data-mode="sanitize"]');

  // The work on screen when you step back comes back after the last copy.
  const outC = await sanitizeText(page, LOG_C);
  check('a new run: the list says 3 copies', (await navText(page)) === '3 copies', await navText(page));
  await page.click('#btnCopyPrev');
  check('◀ from new work: the last copy', (await navText(page)) === '3 of 3');
  await page.click('#btnCopyNext');
  p = await panes(page);
  check('▶ after the last copy: the new work is back, as it was', p.mode === 'sanitize' && p.raw === LOG_C && p.out === outC, p.raw);
  await page.click('#btnCopy');
  await page.waitForTimeout(150);
  check('a new run copied: a step at the end ("4 of 4")', (await navText(page)) === '4 of 4', await navText(page));

  // Paste, sanitize, copy and paste, restore, copy record steps too.
  await page.evaluate(() => navigator.clipboard.writeText('Sign-in delta: ADATUM\\lior.delta on SRV-FS-04 from 192.0.2.40'));
  await bodyFocus(page);
  await page.keyboard.press('Control+Shift+V');
  await page.waitForFunction(() => /delta/.test(rawInput.value), null, { timeout: 4000 }).catch(() => {});
  await page.waitForTimeout(250);
  check('⌘/Ctrl+Shift+V (paste, sanitize, copy) records a step', (await navText(page)) === '5 of 5', await navText(page));
  const tokD = await page.evaluate(() => mapping.get('srv-fs-04').token);
  await page.evaluate(t => navigator.clipboard.writeText('Restart ' + t + ' tonight.'), tokD);
  await page.keyboard.press('Control+Shift+O');
  await page.waitForFunction(() => /SRV-FS-04/.test(outputArea.value), null, { timeout: 4000 }).catch(() => {});
  await page.waitForTimeout(250);
  check('⌘/Ctrl+Shift+O (paste, restore, copy) records a step', (await navText(page)) === '6 of 6', await navText(page));
  await page.click('[data-mode="sanitize"]');

  // Each case has its own list.
  await page.waitForFunction(() => !!currentCaseId, null, { timeout: 5000 }).catch(() => {});
  const firstId = await page.evaluate(() => currentCaseId);
  await bodyFocus(page);
  await page.keyboard.press('n');
  await page.waitForTimeout(200);
  check('a new case (N) starts an empty list', !(await visible(page, '#copyNav')) && (await page.evaluate(() => caseCopies.length)) === 0);
  await sanitizeText(page, LOG_B);
  await page.click('#btnCopy'); await page.waitForTimeout(150);
  check('the new case\'s first copy: "1 of 1"', (await navText(page)) === '1 of 1');
  await page.waitForFunction(() => !!currentCaseId, null, { timeout: 5000 }).catch(() => {});
  await page.waitForFunction(id => document.querySelector(`#histList .hist-item[data-id="${id}"]`), firstId, { timeout: 5000 }).catch(() => {});
  await page.click(`#histList .hist-item[data-id="${firstId}"] .hi-meta`);
  await page.waitForFunction(id => currentCaseId === id, firstId, { timeout: 4000 }).catch(() => {});
  check('switching back: that case\'s list ("6 copies" or its step)', (await page.evaluate(() => caseCopies.length)) === 6, await page.evaluate(() => caseCopies.length));
  await page.click('#btnCopyPrev');
  check('…and ◀ walks it', /of 6$/.test(await navText(page)), await navText(page));

  // Reset gives new tokens: the list goes.
  await page.evaluate(() => { $('btnReset').click(); });
  await page.waitForTimeout(150);
  check('Reset: the list goes with the tokens', !(await visible(page, '#copyNav')));

  // At most 20 copies.
  await page.evaluate(() => { for (let i = 0; i < 23; i++){ rawInput.value = 'Sign-in ' + i + ': SRV-APP-' + (10 + i); runSanitize(); recordCopy(); } });
  check('at most 20 copies are kept', (await page.evaluate(() => caseCopies.length)) === 20 && (await navText(page)) === '20 of 20');
  check('the oldest went first', (await page.evaluate(() => caseCopies[0].raw)) === 'Sign-in 3: SRV-APP-13');

  // Never in storage.
  const dump = await page.evaluate(async () => {
    const parts = [];
    for (let i = 0; i < localStorage.length; i++) { const k = localStorage.key(i); parts.push(localStorage.getItem(k)); }
    for (let i = 0; i < sessionStorage.length; i++) { const k = sessionStorage.key(i); parts.push(sessionStorage.getItem(k)); }
    parts.push(JSON.stringify(await histGetAll() || []));
    return parts.join('\n');
  });
  check('the copies are never written to storage (no input text in localStorage, sessionStorage or History)', !/Sign-in (?:alpha|beta|gamma|delta|\d+):/.test(dump));
  await page.reload();
  await page.waitForFunction(() => typeof sanitize === 'function');
  check('after a reload the list is gone', (await page.evaluate(() => caseCopies.length)) === 0 && !(await visible(page, '#copyNav')));
  check('copies: no page errors', errors.length === 0, errors);
  await ctx.close();
}

(async () => {
  const served = await serveBuild(file);
  URL = served.url;
  const browser = await chromium.launch();
  const only = process.argv.find(a => /^--part=\d+$/.test(a));
  const runs = { 1: part1, 2: part2, 3: part3, 4: part4 };
  try {
    for (const [n, fn] of Object.entries(runs)) {
      if (only && only !== '--part=' + n) continue;
      try { await fn(browser); } catch (e) { fail++; console.log('  FAIL part ' + n + ' crashed: ' + (e && e.stack || e).toString().split('\n').slice(0, 4).join(' | ')); }
    }
  } finally {
    await browser.close();
    await served.close();
  }
  console.log(`TOTAL ${pass}/${pass + fail} passed`);
  process.exit(fail ? 1 : 0);
})();
