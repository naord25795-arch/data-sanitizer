#!/usr/bin/env node
'use strict';
// Release R20, "the round trip in one screen" (docs/ROADMAP.md, items 1 to 3), in a real page:
//   1. the area: under the two panes in Sanitize mode, a slim bar that opens to the AI's reply (left, under the input) and the same
//      reply restored (right, under the output); hidden in Restore mode (which is unchanged) and in focus mode; no overflow from a
//      phone to a wide screen;
//   2. it restores as Restore does: the same text as restoreText() and as Restore mode's own output for the same reply (a token in
//      another letter case, glued to a word, a DOMAIN\user pair, an address); each restored value marked; ⌘/Ctrl+Enter in the reply
//      restores it and does not sanitize the input;
//   3. a word shaped like a token that is not a token of this case is marked and not restored, with the line saying the AI may have
//      invented it (as the engine writes a token, and in another letter case standing alone); near misses are not marked; a one-way
//      token is kept and is no invention;
//   4. Copy gives the restored text (with the attribution line when it is on, as Restore's Copy); Download is REAL-DATA-restored-…; no
//      copy step and no count of the quality meter;
//   5. never saved: no key, record or case of the browser holds the reply or its restored text, and no request is made;
//   6. the reply moves with the case's text in the tab's memory (+ New case, opening the case again, Clear and its Undo, Reset), and is
//      restored again when the case's tokens change (a later paste gives a token the reply names);
//   7. a long reply (a big paste's size) never blocks the page: slices between which the page takes input, the share done and Cancel;
//      slices of any size give the result of the whole text;
//   8. the Restore guard: a raw log, another case's reply, a case with no tokens: nothing restored, and the note says why.
// Synthetic data only (fictional names, documentation IPs, example domains).
//   node tests/reply.test.js [build.html] [--part=N]
const { chromium } = require('playwright');
const { serveBuild } = require('./harness');

const file = process.argv.slice(2).find(a => !a.startsWith('--')) || 'src/pwa/app/index.html';
const onlyPart = (process.argv.find(a => a.startsWith('--part=')) || '').slice(7);
let URL = '';

let pass = 0, fail = 0;
function check(label, ok, detail) {
  if (ok) { pass++; console.log('  ok   ' + label); }
  else { fail++; console.log('  FAIL ' + label + (detail !== undefined ? '  -> ' + JSON.stringify(detail).slice(0, 600) : '')); }
}
const TRIAL = () => ({ sanitizer_trial_v1: JSON.stringify({ start: Date.now() }) });

async function open(browser, init = {}, size = { width: 1400, height: 900 }) {
  const ctx = await browser.newContext({ viewport: size, serviceWorkers: 'block', acceptDownloads: true });
  await ctx.addInitScript(init => {
    try {
      const seed = Object.assign({ sanitizer_onboarded_v1: '1', sanitizer_trial_end_note: '1', sanitizer_install_prompt_seen_v1: '1', sanitizer_tips_off: '1', sanitizer_tip_select_v1: '1' }, init);
      for (const [k, v] of Object.entries(seed)) if (localStorage.getItem(k) === null) localStorage.setItem(k, v);
    } catch (e) {}
    // The clipboard, kept in the page for the test (Copy writes it).
    try { Object.defineProperty(navigator.clipboard, 'writeText', { configurable: true, value: async t => { window.__clip = String(t); } }); } catch (e) {}
  }, init);
  const page = await ctx.newPage();
  const errors = [], requests = [];
  page.on('pageerror', e => errors.push(String(e)));
  page.on('request', r => requests.push(r.url()));
  page.on('dialog', async d => { try { await d.accept(); } catch (e) {} });
  await page.goto(URL);
  await page.waitForFunction(() => typeof sanitize === 'function' && typeof renderReply === 'function');
  await page.evaluate(() => { try { _orgNudgeShown = true; } catch (e) {} });
  return { ctx, page, errors, requests };
}
async function sanitizeText(page, text) {
  await page.evaluate(t => { document.getElementById('rawInput').value = t; }, text);
  await page.click('#btnSanitize');
  await page.waitForFunction(() => document.getElementById('outputArea').value.trim().length > 0);
  await page.waitForTimeout(80);
  return page.$eval('#outputArea', o => o.value);
}
// Types a reply into the area as a person pastes it (the input event), then waits for its restore.
async function putReply(page, text) {
  await page.evaluate(() => { if (!replyOpen) $('btnReplyToggle').click(); });
  await page.evaluate(t => { const i = $('replyInput'); i.value = t; i.dispatchEvent(new Event('input', { bubbles: true })); }, text);
  await page.waitForFunction(() => !replyT && !replyJob, null, { timeout: 60000 });
  await page.waitForTimeout(30);
}
const state = page => page.evaluate(() => ({
  status: $('replyStatus').textContent, note: $('replyNote').hidden ? '' : $('replyNote').textContent, out: $('replyOut').textContent,
  inv: [...$('replyOut').querySelectorAll('mark.rp-inv')].map(m => m.textContent), vals: $('replyOut').querySelectorAll('.rp-val').length,
  sec: [...$('replyOut').querySelectorAll('.rp-sec')].map(m => m.textContent), copy: !$('btnReplyCopy').disabled, dl: !$('btnReplyExport').disabled,
  reply: $('replyInput').value, open: replyOpen, res: replyRes ? { text: replyRes.text, hits: replyRes.hits, inv: replyRes.inv, guard: replyRes.guard, secrets: replyRes.secrets } : null,
}));
const box = (page, sel) => page.$eval(sel, e => { const r = e.getBoundingClientRect(); const s = getComputedStyle(e);
  return { x: r.x, y: r.y, w: r.width, h: r.height, bottom: r.bottom, right: r.right, shown: !e.hidden && r.width > 0 && r.height > 0 && s.display !== 'none' && s.visibility !== 'hidden' }; }).catch(() => ({ shown: false }));

const ip4 = (...n) => n.join('.');
const PASTE = [
  'Alert: Suspicious sign-in for Dana Brenner (dana.brenner@contoso.example)',
  'Host Name: ws-fin-07  IP: ' + ip4(10, 20, 30, 40),
  'User: CONTOSO\\jroe  Device: kestrelpad',
  'Password: Kx9#mPq2vL7wZr4t',
  'Note: contact Omer Lavi.',
].join('\n');
// The AI's reply: tokens of the case in their own spelling, in lower case, glued to a word, as a DOMAIN\user pair; a one-way token; and
// words shaped like tokens that are not tokens of the case.
const REPLY = [
  '## Summary',
  'NAME_01 (USER_01) signed in from IP_INT_01 on HOST_01; HOST_01computer was the source.',
  'The account DOMAIN_01\\USER_02 should be reviewed; host_01 is the same machine.',
  'Rotate SECRET_01 now.',
  'Also check HOST_09 and user_42, which appear in the timeline.',
  'ORG_02computer is unrelated.',
  '- isolate HOST_01 and notify NAME_02',
].join('\n');
const REPLY_WORDS = ['signed in from', 'should be reviewed', 'appear in the timeline', 'is unrelated', 'isolate'];

async function part1(browser) {
  console.log('1. The area under the panes');
  const { ctx, page, errors } = await open(browser, TRIAL());
  const bar = await box(page, '#replyArea'), split = await box(page, '.split'), panel = await box(page, '.maptable-wrap');
  check('the AI reply bar shows in Sanitize mode, under the panes and over the bottom panel', bar.shown && bar.y >= split.bottom - 1 && bar.bottom <= panel.y + 1, { bar, split, panel });
  check('it is closed when the page loads: a slim bar (under 48 px)', !(await box(page, '#replyBody')).shown && bar.h < 48 && await page.$eval('#btnReplyToggle', b => b.getAttribute('aria-expanded')) === 'false', bar);
  check('its bar says what it is for, and that nothing is saved', /AI.s answer/.test(await page.textContent('#replyStatus')) && /Nothing is saved/.test(await page.textContent('#replyStatus')));
  await page.click('#btnReplyToggle');
  const body = await box(page, '#replyBody');
  const inC = await box(page, '#replyInput'), outC = await box(page, '#replyOut'), pIn = await box(page, '#paneIn'), pOut = await box(page, '#paneOut');
  check('the toggle opens it: the reply on the left, under the input; restored on the right, under the output', body.shown && await page.$eval('#btnReplyToggle', b => b.getAttribute('aria-expanded')) === 'true'
    && Math.abs(inC.x - pIn.x) < 3 && Math.abs(outC.x - pOut.x) < 3 && Math.abs(inC.y - outC.y) < 80, { inC, outC, pIn, pOut });
  check('the reply box takes the focus when opened', await page.evaluate(() => document.activeElement && document.activeElement.id) === 'replyInput');
  check('the restored side says it holds real values', /real values/i.test(await page.textContent('#replyBody')));
  await page.click('[data-mode="restore"]');
  check('Restore mode: the area is hidden (Restore mode is unchanged)', !(await box(page, '#replyArea')).shown);
  check('Restore mode keeps its own panes and titles', await page.textContent('#rawPaneTitle') === 'AI response (with tokens)' && await page.textContent('#outPaneTitle') === 'Restored');
  await page.click('[data-mode="sanitize"]');
  check('back in Sanitize mode the area is back, still open', (await box(page, '#replyArea')).shown && (await box(page, '#replyBody')).shown);
  await page.evaluate(() => toggleZen(true));
  check('focus mode hides it', !(await box(page, '#replyArea')).shown);
  await page.evaluate(() => toggleZen(false));
  for (const w of [1400, 1000, 760, 400]) {
    await page.setViewportSize({ width: w, height: 820 });
    await page.waitForTimeout(150);
    const ov = await page.evaluate(() => ({ sw: document.documentElement.scrollWidth, iw: window.innerWidth,
      bar: (() => { const r = $('replyArea').getBoundingClientRect(); return r.right <= window.innerWidth + 1 && r.width > 0; })(),
      heads: [...document.querySelectorAll('#replyArea .reply-col-head')].every(h => h.scrollWidth <= h.clientWidth + 2) }));
    check('at ' + w + ' px: the bar fits, no horizontal overflow, the column heads fit', ov.sw <= ov.iw + 1 && ov.bar && ov.heads, ov);
  }
  check('no page error', !errors.length, errors);
  await ctx.close();
}

async function part2(browser) {
  console.log('2. It restores as Restore does');
  const { ctx, page, errors } = await open(browser, TRIAL());
  await sanitizeText(page, PASTE);
  await putReply(page, REPLY);
  const s = await state(page);
  const want = await page.evaluate(r => restoreText(r, buildRestoreMap()).text, REPLY);
  check('the restored text is restoreText() of the reply with the case\'s tokens', s.out === want && s.res.text === want, { out: s.out, want });
  check('real values are back: the name, the address, the IP, the host (in its own spelling, in lower case, glued to a word), the DOMAIN\\user pair',
    s.out.includes('Dana Brenner (dana.brenner@contoso.example) signed in from ' + ip4(10, 20, 30, 40) + ' on ws-fin-07; ws-fin-07computer')
    && s.out.includes('CONTOSO\\jroe should be reviewed; ws-fin-07 is the same machine') && s.out.includes('notify Omer Lavi'), s.out);
  check('each restored value is marked (' + s.res.hits + ')', s.vals === s.res.hits && s.res.hits === 9, s);
  check('the status counts them', /Restored 9 tokens/.test(s.status), s.status);
  check('Copy and Download are on', s.copy && s.dl);
  // Restore mode, the same reply: the same text.
  await page.click('[data-mode="restore"]');
  await page.evaluate(r => { rawInput.value = r; runRestore(); }, REPLY);
  const rm = await page.$eval('#outputArea', o => o.value);
  check('Restore mode gives the same text for the same reply', rm === s.out, { rm, out: s.out });
  await page.click('[data-mode="sanitize"]');
  check('the reply and its restored copy are still there after the round through Restore mode', (await state(page)).out === s.out && (await state(page)).reply === REPLY);
  // ⌘/Ctrl+Enter in the reply restores it and does not sanitize the input.
  await page.evaluate(() => { window.__sanCalls = 0; const f = runSanitize; runSanitize = function(){ window.__sanCalls++; return f.apply(this, arguments); }; });
  await page.evaluate(() => { const i = $('replyInput'); i.value = i.value + '\nRecheck HOST_01.'; });
  await page.focus('#replyInput');
  await page.keyboard.press('Control+Enter');
  await page.waitForTimeout(150);
  const s2 = await state(page);
  check('Ctrl+Enter in the reply restores it, and does not sanitize the input', s2.out.endsWith('Recheck ws-fin-07.') && await page.evaluate(() => window.__sanCalls) === 0, { tail: s2.out.slice(-40), calls: await page.evaluate(() => window.__sanCalls) });
  // A reply pasted from an AI chat keeps its structure (Restore mode's rich paste), and its tokens restore.
  await page.evaluate(() => { const i = $('replyInput'); i.value = ''; i.focus(); });
  await page.evaluate(() => {
    const dt = new DataTransfer();
    dt.setData('text/html', '<h2>Findings</h2><ul><li>Isolate <strong>HOST_01</strong> now</li><li>Reset <code>USER_02</code></li></ul>');
    dt.setData('text/plain', 'Findings\nIsolate HOST_01 now\nReset USER_02');
    $('replyInput').dispatchEvent(new ClipboardEvent('paste', { clipboardData: dt, bubbles: true, cancelable: true }));
  });
  await page.waitForTimeout(400);
  const s3 = await state(page);
  check('a reply pasted from an AI chat keeps its structure as Markdown, as in Restore mode, and restores', /##\s*Findings/.test(s3.reply) && /- Isolate \*\*HOST_01\*\* now/.test(s3.reply) && s3.out.includes('**ws-fin-07**') && s3.out.includes('`jroe`'), s3);
  // A file dropped on the area is read as the reply (the page's checks of a file), and the browser never opens it in place of the page.
  const drop = await page.evaluate(async r => {
    const dt = new DataTransfer(); dt.items.add(new File([r], 'reply.txt', { type: 'text/plain' }));
    const ev = new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true });
    $('replyInput').dispatchEvent(ev);
    return ev.defaultPrevented;
  }, REPLY);
  await page.waitForFunction(r => $('replyInput').value === r && !replyT && !replyJob, REPLY, { timeout: 5000 }).catch(() => {});
  const s4 = await state(page);
  check('a text file dropped on the area is read as the reply and restored (the drop does not open the file)', drop && s4.reply === REPLY && s4.out === s.out, { drop, reply: s4.reply.slice(0, 40) });
  const drop2 = await page.evaluate(async () => {
    const dt = new DataTransfer(); dt.items.add(new File([new Uint8Array([0x50, 0x4b, 3, 4, 0, 0, 0, 0, 1, 2, 3])], 'archive.zip'));
    const ev = new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true });
    $('replyArea').dispatchEvent(ev);
    await new Promise(r => setTimeout(r, 300));
    return { prevented: ev.defaultPrevented, reply: $('replyInput').value, notice: !$('fileNotice').hidden };
  });
  check('a file the page cannot read is refused there too, and the reply stays', drop2.prevented && drop2.reply === REPLY && drop2.notice, drop2);
  // Independent review of 1.15.8: a reply that lost its line breaks (one line) gets the paragraph breaks Restore mode adds to it
  // (recoverFlattenedBreaks()), so the area's text and its Copy are Restore mode's; its values are still marked.
  const FLAT = 'Summary: HOST_01 shows signs of compromise by DOMAIN_01\\USER_02. Recommended actions: isolate HOST_01 and reset USER_02. Findings (step 2): NAME_01 signed in.Next steps: notify NAME_01.';
  await putReply(page, FLAT);
  const sf = await state(page), fcopy = await page.evaluate(() => replyExportText());
  await page.click('[data-mode="restore"]');
  await page.evaluate(r => { rawInput.value = r; runRestore(); }, FLAT);
  const frm = await page.$eval('#outputArea', o => o.value), frcopy = await page.evaluate(() => exportText());
  await page.click('[data-mode="sanitize"]');
  check('a reply on one line: the area gives Restore mode\'s text, with its paragraph breaks, and the same Copy; its values are marked',
    sf.out === frm && sf.res.text === frm && fcopy === frcopy && /\.\n\nFindings \(step 2\): Dana Brenner signed in\.\n\nNext steps:/.test(sf.out) && sf.vals === sf.res.hits && sf.res.hits === 6,
    { out: sf.out, frm, vals: sf.vals, hits: sf.res.hits });
  check('no page error', !errors.length, errors);
  await ctx.close();
}

async function part3(browser) {
  console.log('3. Words shaped like tokens that are not tokens of this case');
  const { ctx, page, errors } = await open(browser, TRIAL());
  await sanitizeText(page, PASTE);
  await putReply(page, REPLY);
  const s = await state(page);
  check('HOST_09, user_42 and ORG_02 (glued to a word) are marked, in reading order', JSON.stringify(s.inv) === JSON.stringify(['HOST_09', 'user_42', 'ORG_02']), s.inv);
  check('they are not restored: the restored text keeps them as written', s.out.includes('Also check HOST_09 and user_42,') && s.out.includes('ORG_02computer is unrelated.'));
  check('the note says the AI may have invented them, and names them', /3 words shaped like tokens are not tokens of this case \(HOST_09, USER_42, ORG_02\): the AI may have invented them/.test(s.note), s.note);
  check('the status says it too', /3 words not of this case/.test(s.status), s.status);
  check('a one-way token of the case is kept as written, marked as a secret, and is no invention', JSON.stringify(s.sec) === '["SECRET_01"]' && /1 secret token kept as written: secrets never restore/.test(s.note) && s.out.includes('Rotate SECRET_01 now.'), s);
  // Restore mode's own warning counts the same words as the engine writes them; the area adds lower case standing alone.
  const unk = await page.evaluate(r => unknownTokensIn(r, buildRestoreMap()), REPLY);
  check('as the engine writes them, they are the words Restore mode warns about (' + unk.join(', ') + ')', unk.every(t => s.res.inv.includes(t)) && s.res.inv.filter(t => !unk.includes(t)).join() === 'USER_42', { unk, inv: s.res.inv });
  // Near misses: never marked.
  const near = 'Near misses: HOST_1 (one digit), localhost_42, host_42.corp.example, user_42@example.com, srv-host_42, C:\\Users\\user_42\\, my_user_42, SQL_HOST_01 and HOST_01.DOMAIN_01.';
  await putReply(page, near);
  const n = await state(page);
  check('near misses are not marked: one digit, inside a word, a name, an address, a path, a dashed name', n.inv.length === 0, n.inv);
  check('a token of the case after "_" and a split host restore as in Restore mode', n.out === await page.evaluate(r => restoreText(r, buildRestoreMap()).text, near) && n.out.includes('SQL_ws-fin-07') && /ws-fin-07\.CONTOSO/i.test(n.out), n.out);
  // A word of another letter case that is a token of the case restores (Restore's rule), the same word not of the case is marked.
  await putReply(page, 'Host_01 and Host_77 and nAmE_01.');
  const m = await state(page);
  check('Host_01 and nAmE_01 restore, Host_77 is marked', m.out === 'ws-fin-07 and Host_77 and Dana Brenner.' && JSON.stringify(m.inv) === '["Host_77"]', m);
  check('no page error', !errors.length, errors);
  await ctx.close();
}

async function part4(browser) {
  console.log('4. Copy and Download');
  for (const [label, init] of [['attribution on (the trial\'s default)', TRIAL()], ['attribution off (a trial\'s choice)', Object.assign(TRIAL(), { sanitizer_attribution_v1: 'off' })]]) {
    const { ctx, page, errors } = await open(browser, init);
    await sanitizeText(page, PASTE);
    await putReply(page, REPLY);
    const before = await page.evaluate(() => ({ copies: caseCopies.length, q: JSON.stringify(qualityPastes), cur: JSON.stringify(qualityCurrent) }));
    await page.click('#btnReplyCopy');
    await page.waitForTimeout(150);
    const r = await page.evaluate(() => ({ clip: window.__clip, text: replyRes.text, on: attributionOn(), sig: SIG_RESTORED }));
    const want = r.on ? r.text.replace(/\s+$/, '') + '\n\n' + r.sig : r.text;
    check(label + ': Copy gives the restored text' + (r.on ? ' and the attribution line, as Restore\'s Copy' : ', exactly'), r.clip === want && (label.includes('off') ? !r.on : r.on), r);
    // Restore mode's Copy on the same reply gives the same text.
    await page.click('[data-mode="restore"]');
    await page.evaluate(t => { rawInput.value = t; runRestore(); }, REPLY);
    const rm = await page.evaluate(() => exportText());
    check(label + ': the same as Restore mode\'s Copy of the same reply', rm === r.clip, { rm, clip: r.clip });
    await page.click('[data-mode="sanitize"]');
    const after = await page.evaluate(() => ({ copies: caseCopies.length, q: JSON.stringify(qualityPastes), cur: JSON.stringify(qualityCurrent) }));
    check(label + ': no copy step (◀ ▶) and no count of the quality meter', after.copies === before.copies && after.q === before.q && after.cur === before.cur, { before, after });
    const [dl] = await Promise.all([page.waitForEvent('download'), page.click('#btnReplyExport')]);
    const name = dl.suggestedFilename();
    const body = await (async () => { const p = await dl.path(); return require('fs').readFileSync(p, 'utf8'); })();
    check(label + ': Download is REAL-DATA-restored-….txt with the same text', /^REAL-DATA-restored-.*\.txt$/.test(name) && body === r.clip, { name });
    check(label + ': no page error', !errors.length, errors);
    await ctx.close();
  }
}

async function part5(browser) {
  console.log('5. Never saved, nothing sent');
  const { ctx, page, errors, requests } = await open(browser, TRIAL());
  await sanitizeText(page, PASTE);
  await page.waitForTimeout(500);
  const mark = requests.length;   // the page's own loads (its scripts, the page analytics tag of docs/RULES.md rule 1) come before
  await putReply(page, REPLY);
  await page.click('#btnReplyCopy');
  await Promise.all([page.waitForEvent('download'), page.click('#btnReplyExport')]);
  await page.waitForTimeout(1200);   // the case's autosave (0.7 s after a run)
  await page.evaluate(() => newCase());
  await page.waitForTimeout(600);
  const dump = await page.evaluate(async () => {
    const ls = {}; for (let i = 0; i < localStorage.length; i++) { const k = localStorage.key(i); ls[k] = localStorage.getItem(k); }
    const ss = {}; for (let i = 0; i < sessionStorage.length; i++) { const k = sessionStorage.key(i); ss[k] = sessionStorage.getItem(k); }
    let idb = [];
    try { idb = await histGetAll(); } catch (e) { idb = ['error ' + e]; }
    return JSON.stringify({ ls, ss, idb });
  });
  const hits = REPLY_WORDS.filter(w => dump.includes(w)).concat(dump.includes('ws-fin-07 is the same machine') ? ['the restored text'] : []);
  check('no key, record or case of the browser holds the reply or its restored text', !hits.length && dump.includes('ws-fin-07'), hits);
  check('the saved case is there (so the check above read it)', /case-/.test(dump));
  const mem = await page.evaluate(() => JSON.stringify([...caseTexts.values()].map(t => t.reply)));
  check('the case left keeps its reply in the tab\'s memory with its tokens, never its restored text', mem.includes('should be reviewed') && !mem.includes('ws-fin-07 is the same machine'), mem.slice(0, 200));
  const other = requests.slice(mark).filter(u => !/^http:\/\/127\.0\.0\.1:\d+\//.test(u) && !/^(data|blob):/.test(u));
  check('no request left the machine from the reply on (paste, restore, Copy, Download, + New case)', !other.length, other);
  check('no page error', !errors.length, errors);
  await ctx.close();
}

async function part6(browser) {
  console.log('6. The reply moves with the case, and follows its tokens');
  const { ctx, page, errors } = await open(browser, TRIAL());
  await sanitizeText(page, PASTE);
  await putReply(page, REPLY);
  const first = await state(page);
  await page.waitForTimeout(900);
  const id1 = await page.evaluate(() => currentCaseId);
  await page.evaluate(() => newCase());
  await page.waitForTimeout(300);
  let s = await state(page);
  check('+ New case: the area is empty', s.reply === '' && s.out === '' && !s.copy, s);
  await page.evaluate(id => openCase(id), id1);
  await page.waitForTimeout(600);
  s = await state(page);
  check('opening the case again brings back its reply, restored the same', s.reply === REPLY && s.out === first.out, { s: s.out, first: first.out });
  // Clear, and its Undo.
  await page.click('#btnClear');
  await page.waitForTimeout(200);
  s = await state(page);
  check('Clear empties the area', s.reply === '' && s.out === '');
  await page.evaluate(() => { const b = document.querySelector('#toast button, .toast button'); if (b) b.click(); });
  await page.waitForTimeout(800);
  s = await state(page);
  check('Clear\'s Undo brings the reply back, restored', s.reply === REPLY && s.out === first.out, s.out);
  // Reset wipes the tokens: the reply goes too, so it never restores against new tokens.
  await page.evaluate(() => $('btnReset').click());   // its question is accepted (open())
  await page.waitForTimeout(200);
  s = await state(page);
  check('Reset empties it (its tokens are wiped)', s.reply === '' && s.out === '' && !s.copy);
  // A reply that names a token the case does not have yet: marked; the paste that gives it restores it there by itself.
  await sanitizeText(page, PASTE);
  await putReply(page, 'Compare HOST_01 with HOST_02.');
  s = await state(page);
  check('HOST_02, not yet a token of the case, is marked', JSON.stringify(s.inv) === '["HOST_02"]', s.inv);
  await page.evaluate(() => { $('chkPersist').checked = true; persistTokens = true; });
  await sanitizeText(page, PASTE + '\nHost Name: ws-hr-11');
  await page.waitForTimeout(400);
  s = await state(page);
  check('after the next paste of the case gives HOST_02, the reply restores it without being touched', s.out === 'Compare ws-fin-07 with ws-hr-11.' && !s.inv.length, s);
  // Filtering the Mappings table changes no token: the reply is not restored again.
  await page.evaluate(() => { window.__runs = 0; const f = replyRestore; replyRestore = function(){ window.__runs++; return f.apply(this, arguments); }; });
  await page.evaluate(() => { const f = $('mapFilter'); f.value = 'ws'; f.dispatchEvent(new Event('input', { bubbles: true })); });
  await page.waitForTimeout(400);
  check('typing in the Mappings filter does not restore the reply again', await page.evaluate(() => window.__runs) === 0);
  check('no page error', !errors.length, errors);
  await ctx.close();
}

async function part7(browser) {
  console.log('7. A long reply never blocks the page');
  const { ctx, page, errors } = await open(browser, TRIAL());
  await sanitizeText(page, PASTE);
  // Slices of any size give the result of the whole text: synthetic replies built around the places a slice may end.
  const bad = await page.evaluate(() => {
    const words = ['HOST_01', 'host_01', 'HOST_09', 'user_42', 'SECRET_01', 'DOMAIN_01\\USER_02', 'USER_01', 'NAME_01', 'ORG_02x', 'IP_INT_01',
      'x', 'the', '%2FHOST_01', 'HOST_01.DOMAIN_01', 'srv-host_42', 'a.b', 'HOST_01computer', 'C:\\Users\\user_42\\', '...', '-'];
    const seps = [' ', '  ', '\n', '\r\n', '\t', '', '.', ', ', ' \n ', '\n\n'];
    let seed = 7; const rnd = n => { seed = (seed * 1103515245 + 12345) & 0x7fffffff; return seed % n; };
    const out = [];
    for (let k = 0; k < 120; k++) {
      let t = ''; const len = 5 + rnd(60);
      for (let i = 0; i < len; i++) t += words[rnd(words.length)] + seps[rnd(seps.length)];
      const whole = replyComputeNow(t, 1e9);
      for (const size of [1, 2, 3, 5, 8, 13, 40]) {
        const p = replyComputeNow(t, size);
        if (p.text !== whole.text || p.hits !== whole.hits || p.inv.join() !== whole.inv.join() || p.secrets !== whole.secrets || JSON.stringify(p.guard) !== JSON.stringify(whole.guard) || p.html !== whole.html) {
          out.push({ size, t: t.slice(0, 120) }); break;
        }
      }
      const g = guardBlocks(t, buildRestoreMap());
      if (JSON.stringify(g ? g.found : null) !== JSON.stringify(whole.guard ? whole.guard.found : null)) out.push({ guard: true, t: t.slice(0, 120), g, w: whole.guard });
      if (!whole.guard && whole.text !== recoverFlattenedBreaks(restoreText(t, buildRestoreMap()).text)) out.push({ restore: true, t: t.slice(0, 120) });
    }
    return out;
  });
  check('on 120 synthetic replies, slices of 1 to 40 characters give the whole text\'s result (text, marks, counts, guard), and it is Restore mode\'s (restoreText(), then recoverFlattenedBreaks())', !bad.length, bad.slice(0, 3));
  // Independent review of 1.15.8: replies on one line with headings Restore mode breaks into paragraphs: the area's text is Restore mode's
  // and, when it is marked, the marks spell it exactly.
  const flat = await page.evaluate(() => {
    const words = ['HOST_01', 'NAME_01', 'USER_02', 'DOMAIN_01\\USER_02', 'IP_INT_01', 'HOST_09', 'SECRET_01', 'the host', 'was seen', 'and', '(step 2)'];
    const heads = ['. Next steps: ', '.Findings: ', '. Findings (step 2): ', ') Summary: ', '. Impact (HOST_01): ', ': Actions: ', '] Notes: ', '. '];
    let seed = 11; const rnd = n => { seed = (seed * 1103515245 + 12345) & 0x7fffffff; return seed % n; };
    const out = []; let changed = 0, marked = 0;
    for (let k = 0; k < 150; k++) {
      let t = ''; const len = 8 + rnd(40);
      for (let i = 0; i < len; i++) t += words[rnd(words.length)] + (rnd(2) ? ' ' : heads[rnd(heads.length)]);
      const r = replyComputeNow(t), want = recoverFlattenedBreaks(restoreText(t, buildRestoreMap()).text);
      if (r.guard) continue;
      if (want !== restoreText(t, buildRestoreMap()).text) changed++;
      let shown = null;
      if (r.html != null) { marked++; const d = document.createElement('pre'); d.innerHTML = r.html; shown = d.textContent; }
      if (r.text !== want || (shown != null && shown !== want)) out.push({ t: t.slice(0, 160), text: r.text.slice(0, 160), want: want.slice(0, 160) });
    }
    return { out, changed, marked };
  });
  check('on 150 synthetic replies on one line: the text is Restore mode\'s (' + flat.changed + ' with paragraph breaks added), and the marked view spells it (' + flat.marked + ' marked)',
    !flat.out.length && flat.changed >= 10 && flat.marked >= 100, flat.out.slice(0, 2));
  // Independent review of 1.15.8: where the slices of a long reply end is found in the window only: a 20 MB reply on one line took about
  // half a second there before (the last line end was looked for back to the text's start, for each slice).
  const ends = await page.evaluate(() => {
    const unit = 'HOST_01 talked to USER_02 '; const big = 'x\n' + unit.repeat(Math.ceil(20e6 / unit.length));
    const t0 = performance.now(); const e = replySliceEnds(big, 131072); const ms = performance.now() - t0;
    let ok = e[e.length - 1] === big.length;
    for (let i = 0, from = 0; i < e.length && ok; i++) { const c = big.charCodeAt(e[i] - 1); if (i < e.length - 1 && c !== 32 && c !== 10) ok = false; from = e[i]; }
    return { ms: Math.round(ms), ok, n: e.length };
  });
  check('the slices of a 20 MB reply on one line are found in ' + ends.ms + ' ms (under 250 ms; about 500 ms before), each ending after a space or a line end', ends.ok && ends.ms < 250, ends);
  // A long reply: about 1.6 MB. It is put in the box first (the box's own drawing is the browser's), then restored as a paste does
  // (scheduleReplyRestore(0)), with a heartbeat that records the longest stretch the page did not answer.
  const line = 'Step: isolate HOST_01, reset USER_02 on DOMAIN_01, check HOST_09 and IP_INT_01; NAME_01 was notified. ';
  const long = Array.from({ length: 16000 }, (_, i) => line + i).join('\n');
  await page.evaluate(t => { if (!replyOpen) $('btnReplyToggle').click(); $('replyInput').value = t; }, long);
  await page.waitForTimeout(1500);
  await page.evaluate(() => {
    window.__gap = 0; window.__last = performance.now(); window.__sawProgress = false; window.__t0 = performance.now();
    window.__hb = setInterval(() => { const n = performance.now(); window.__gap = Math.max(window.__gap, n - window.__last); window.__last = n; if (!$('replyProgress').hidden) window.__sawProgress = true; }, 5);
    scheduleReplyRestore(0);
  });
  await page.waitForFunction(() => !replyT && !replyJob && replyRes && !replyRes.running, null, { timeout: 60000 });
  await page.waitForTimeout(300);
  const m = await page.evaluate(() => { clearInterval(window.__hb); return { gap: Math.round(window.__gap), saw: window.__sawProgress, slices: replySliceEnds($('replyInput').value, replySliceChars).length }; });
  const s = await state(page);
  const want = await page.evaluate(t => restoreText(t, buildRestoreMap()).text, long);
  check('a 1.6 MB reply is restored in ' + m.slices + ' slices with the share done, and the page never stopped for more than 0.4 s, drawing included (longest ' + m.gap + ' ms)', m.saw && m.gap < 400, m);
  check('its restored text is the whole text\'s', s.res.text === want && s.res.hits === 16000 * 5);
  check('shown as plain text, with the note naming the invented token', s.inv.length === 0 && /HOST_09/.test(s.note) && /plain text/.test(s.note), s.note);
  // Cancel, on a run made slow on purpose (small slices, short steps), so it is still running when the button is pressed.
  await page.evaluate(t => { replySliceChars = 2000; REPLY_SLICE_MS = 2; const i = $('replyInput'); i.value = t + '\nmore'; replyRestore(); }, long);
  await page.waitForTimeout(150);
  const running = await page.evaluate(() => !!replyJob && !$('replyProgress').hidden);
  await page.click('#btnReplyCancel');
  await page.waitForTimeout(200);
  const c = await state(page);
  check('Cancel stops it: nothing restored, Copy off, the note says so', running && c.out === '' && !c.copy && /Cancelled/.test(c.note) && await page.evaluate(() => !replyJob), { running, c: { out: c.out.length, note: c.note } });
  await page.evaluate(() => { const f = $('mapFilter'); f.value = 'x'; f.dispatchEvent(new Event('input', { bubbles: true })); });
  await page.waitForTimeout(400);
  check('a change of the Mappings filter after Cancel does not start it again', await page.evaluate(() => !replyJob && replyRes && replyRes.cancelled));
  check('no page error', !errors.length, errors);
  await ctx.close();
}

async function part8(browser) {
  console.log('8. The Restore guard');
  const { ctx, page, errors } = await open(browser, TRIAL());
  await page.evaluate(() => $('btnReplyToggle').click());
  await putReply(page, 'Please look at HOST_01.');
  let s = await state(page);
  check('a case with no tokens yet: nothing restored, the note says to sanitize first', s.out === '' && !s.copy && /no tokens yet/.test(s.note), s);
  await sanitizeText(page, PASTE);
  await page.waitForTimeout(300);
  s = await state(page);
  check('once the case has tokens, the reply waiting there is restored', s.out === 'Please look at ws-fin-07.', s);
  await putReply(page, PASTE);
  s = await state(page);
  check('a raw log (no token): nothing restored, Copy off, "it looks like a raw log"', s.out === '' && !s.copy && /looks like a raw log/.test(s.note) && !s.note.includes('ws-fin-07'), s);
  await putReply(page, 'Check HOST_31 and USER_44 first.');
  s = await state(page);
  check('only another case\'s tokens: nothing restored, the note names them', s.out === '' && !s.copy && /no tokens of this case/.test(s.note) && /HOST_31/.test(s.note), s.note);
  // 900 lines and one token of the case: a raw export with a stray token (the guard needs one per 400 lines).
  const raw = Array.from({ length: 900 }, (_, i) => 'event ' + i + ' on ' + (i === 3 ? 'HOST_01' : 'srv-' + i) + ' ' + (i % 2 ? 'ok' : 'failed')).join('\n');
  await putReply(page, raw);
  s = await state(page);
  check('a long text with a stray token: "too few tokens of this case"', s.out === '' && /too few tokens of this case/.test(s.note), s.note);
  check('no page error', !errors.length, errors);
  await ctx.close();
}

(async () => {
  const srv = await serveBuild(file);
  URL = srv.url;
  const browser = await chromium.launch();
  const parts = [part1, part2, part3, part4, part5, part6, part7, part8];
  try {
    for (let i = 0; i < parts.length; i++) if (!onlyPart || String(i + 1) === onlyPart) await parts[i](browser);
  } catch (e) { fail++; console.log('  FAIL crashed: ' + (e && e.stack || e)); }
  await browser.close();
  await srv.close();
  console.log(`\nTOTAL ${pass}/${pass + fail} AI reply checks passed`);
  process.exit(fail ? 1 : 0);
})();
