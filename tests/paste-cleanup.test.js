#!/usr/bin/env node
'use strict';
// Paste cleanup inside the site (release R17, 1.15.6): the engine reads a tidied copy of a paste (tidyPaste()) and lays its tokens back
// over the paste as it was pasted (tidyProject()). docs/ENGINE.md, "Paste cleanup"; docs/UI_AND_STORAGE.md, "Paste cleanup note".
//   node tests/paste-cleanup.test.js [src/pwa/app/index.html] [--node-only]
// Plain Node (no browser):
//   1. each rule tidies its shape, as an edit of the reading; near misses (keys in one word, Key:Value lists, logs, JSON, tables,
//      prose, a value the engine already reads glued) give no edit;
//   2. the output keeps the paste's own text outside the tokens (the benchmark's alignment, one space next to a token allowed) on the
//      benchmark's paste cleanup part and on fresh seeds, and no paste falls back;
//   3. when the tokens cannot be laid over the paste, the engine goes back to the state the run started from and reads the paste as it
//      is: the output and the mapping of the passes on the paste itself;
//   4. lastPasteTidy: what was tidied, by kind, the source by its traits, null when nothing was tidied;
//   5. speed: tidyPaste() on a 1 MB log and on a 1 MB page copy.
// In the browser (the build served over http on 127.0.0.1, so a worker can start):
//   6. the note over the input: shown after a run that tidied, with what was tidied; hidden for a paste with nothing to tidy, in Restore
//      mode, after Clear, and when closed (until the next run that tidies); the input never changes;
//   7. a run in the worker gives the page's output and its lastPasteTidy.
// Synthetic data only.
const path = require('path');
const ROOT = path.resolve(__dirname, '..');
const args = process.argv.slice(2);
const FILE = path.resolve(args.find(a => !a.startsWith('--')) || path.join(ROOT, 'src/pwa/app/index.html'));
const ENGINE = path.join(path.dirname(FILE), 'engine.js');
const NODE_ONLY = args.includes('--node-only');
const { loadEngine } = require('./engine-node');
const gen = require('./benchmark-gen');
const B = require('./benchmark');
const tgen = require('./timing-gen');

let pass = 0, fail = 0;
const check = (name, ok, detail) => { if (ok) pass++; else fail++; console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${ok || detail === undefined ? '' : '\n      ' + String(detail).slice(0, 600)}`); };
const ser = v => JSON.stringify(v, (k, x) => x instanceof Map ? { __map: [...x] } : x instanceof Set ? { __set: [...x] } : x);
const eng = loadEngine(ENGINE);
const tidy = text => eng.run('tidyPaste(' + JSON.stringify(text) + ')');
const kinds = t => t.edits.flatMap(e => e.kinds);

// ---- 1. the rules and their near misses ---------------------------------------------------------------------------
{
  const RULES = [
    ['a menu word glued to the author', 'Dana BrennerInternal note\nok', 'words', 'Dana Brenner\nInternal note\nok'],
    ['a time glued to the author (day first)', 'Dana Brenner10 Nov 2026, 09:12\nok', 'words', 'Dana Brenner\n10 Nov 2026, 09:12\nok'],
    ['a time glued to the author (relative)', 'Omer Levi3 hours ago', 'words', 'Omer Levi\n3 hours ago'],
    ['a label glued to its value (a capital after a small letter)', 'Device nameWS-FIN-07\nDisplay nameDana Brenner', 'pairs', 'Device name: WS-FIN-07\nDisplay name: Dana Brenner'],
    ['a label glued to a value in small letters, beside another glued row', 'Device nameWS-FIN-07\nDomaincontoso.local', 'pairs', 'Device name: WS-FIN-07\nDomain: contoso.local'],
    ['labels on lines of their own, two pairs', 'Device name\nws-fin-07\nUser\njroe', 'pairs', 'Device name: ws-fin-07\nUser: jroe'],
    ['a lost line break before a field', 'Host Name: ws-fin-07Public IP: 203.0.113.9', 'breaks', 'Host Name: ws-fin-07\nPublic IP: 203.0.113.9'],
    ['a lost line break after an all-capital value', 'Host Name: DESKTOP-AB12CDEPublic IP: 203.0.113.9', 'breaks', 'Host Name: DESKTOP-AB12CDE\nPublic IP: 203.0.113.9'],
    ['a mail header after a lost line break', 'From: Dana Brenner <dana@contoso.example>To: Omer Levi <omer@contoso.example>', 'breaks', 'From: Dana Brenner <dana@contoso.example>\nTo: Omer Levi <omer@contoso.example>'],
    ['a sentence glued after an address', 'reset jane.roe@contoso.example' + '.Thanks, Dana', 'breaks', 'reset jane.roe@contoso.example' + '.\nThanks, Dana'],
    ['a sentence glued after an everyday word', 'It was me.Please close it.', 'breaks', 'It was me.\nPlease close it.'],
    ['a format character inside a value', 'User: jr​oe', 'format', 'User: jroe'],
    ['a direction mark right after a label', 'User: ‎jroe', 'format', 'User: jroe'],
    // The suite's brief of 8 Dec 2026 (1.15.29): a leak alert's card rows and its table of found credentials, the key glued to the value.
    ['a card row of a two-word key glued to its value (a site, a list of sites)', 'Login pageportal.contoso.com\nCustomer entitiescontoso.com, portal.contoso.com', 'pairs', 'Login page: portal.contoso.com\nCustomer entities: contoso.com, portal.contoso.com'],
    ['table cells of two keys glued to their values, after a label of the row', 'BOT table: emailj.doe77@fabrikam-mail.example\tdomainfabrikam-mail.com\tpassword********', 'pairs', 'BOT table: email: j.doe77@fabrikam-mail.example\tdomain: fabrikam-mail.com\tpassword: ********'],
    ['a glued cell before a cell of another kind gets a space, not a colon', 'emailj.doe77@fabrikam-mail.example\tdomainfabrikam-mail.com\tCombolist 2026', 'pairs', 'email: j.doe77@fabrikam-mail.example\tdomain fabrikam-mail.com\tCombolist 2026'],
    ['a label glued to its value after a byte order mark', '\uFEFFDisplay nameDana Brenner\nDevice nameWS-FIN-07', 'pairs', '\uFEFFDisplay name: Dana Brenner\nDevice name: WS-FIN-07'],
    // Gaps of 9 to 23 Nov 2026 (1.15.9): line breaks written as literal \n, \r\n and \t in an export or a JSON value pasted alone.
    ['line breaks written as \\n (two, a capital after each), \\r\\n as one, \\t as a tab', 'User: jroe\\nHost: ws-fin-07\\r\\nTime: 09:14\\n\\tStatus: closed', 'escapes', 'User: jroe\nHost: ws-fin-07\nTime: 09:14\n\tStatus: closed'],
    ['one \\n after a word in small letters and before a capitalised word', 'The host was isolated.\\nContact Dana Brenner.', 'escapes', 'The host was isolated.\nContact Dana Brenner.'],
    ['a small letter after \\n too, when the paste shows the trait twice over', 'User: jroe\\nHost: ws-fin-07\\nThe user jroe\\nwas isolated.', 'escapes', 'User: jroe\nHost: ws-fin-07\nThe user jroe\nwas isolated.'],
  ];
  for (const [name, input, kind, want] of RULES) {
    const t = tidy(input);
    check('rule: ' + name, kinds(t).includes(kind) && t.text === want, JSON.stringify({ text: t.text, kinds: kinds(t) }));
  }
  const NEAR = [
    // Gaps of 9 to 23 Nov 2026 (1.15.9): a backslash and a small letter is a folder or an account (C:\Users\nancy, CONTOSO\nsmith); JSON's own
    // escapes inside a JSON string stay JSON's; a doubled backslash is a path's.
    ['a folder, an account or a JSON escape after a backslash', 'C:\\Users\\nancy\\network\\notes.txt\nAccount: CONTOSO\\nsmith\n{"description":"Host: ws-fin-07\\nUser: jroe","path":"C:\\\\Users\\\\nancy\\\\New"}'],
    ['a NetBIOS name before \\n and a small letter, a dotted domain before it', 'CONTOSO\\nsmith\ncontoso.com\\nsmith\nUser: jroe\\nhost: ws01'],
    ['keys written in one word', 'UserAgent: Mozilla/5.0\nUserPrincipalName jroe@contoso.example\nDisplayName'],
    ['a Key:Value list', 'UPNSuffix:contoso.example DnsDomain:contoso.local NTDomain:CONTOSO'],
    ['an entity list', 'Entities - 3, Name:jroe, NTDomain:CONTOSO, Sid:S-1-5-21-1-2-3-1104, Type:account'],
    ['a CamelCase key after a value', 'SubjectUserName: SYSTEMTargetUserName: jroe\nStatus: NewUser: jroe'],
    ['a version, a product, a time in a log line', 'IPv6 address: 2001:db8::1\nOffice365 is installed\nNov  7 10:03:11 ws-fin-07 sshd[1234]: Failed password'],
    ['values that end in a menu-like word', 'Operation: HardDelete\nMail action: AutoForward\nStatus: AutoReply'],
    ['a dotted or numbered name before a glued sentence', 'We isolated ws-fin-07.Please reset jroe.adm.Thanks'],
    ['an author line the engine reads glued (a copy button)', 'Contoso - Dana BrennerCopy as close note\nContoso - Dana BrennerCopy'],
    ['a single label line and value', 'User\njroe'],
    // 1.15.29: a cell of one key alone (a site called domaintools), a key and its separator, a value of another shape.
    ['a cell of one glued key alone, a key with its separator, a value of another shape', 'domaintools.com\tblocked\nemail: jroe@contoso.example\temail jroe@contoso.example\nLogin pageant 2026\nemailjs.com'],
    ['one-word keys on two rows, file names of key words, a process list', 'urlscan.io\tclean\ndomaintools.com\tclean\nurls.txt\tpasswords.txt\nLoginUI.exe\turlmon.dll'],
    ['JSON, CSV and TSV', '{"UserName":"jroe","DeviceName":"ws-fin-07"}\nUser,Device\njroe,ws-fin-07\nUser\tDevice\njroe\tws-fin-07'],
    ['a word joiner before a capitalised word, beside a space or a tab, at a line end', 'User on source device - jroe⁠Domain controller - dc01\nName⁠ | Title\nשם\t‏דנה לוי‏\njroe⁠'],
    ['a byte order mark before a plain field (a file from a spreadsheet)', '\uFEFFHost Name: ws-fin-07\nUser: jroe'],
    ['prose', 'The user jroe signed in from 203.0.113.9 at 10:42 and opened a session.\nPlease let us know if the activity is expected and legitimate, if NOT:'],
    // Independent review of 1.15.6: a value whose end looks like a time or a date is not an author glued to the time; only a line that
    // is a name of two to four words is (a secret's tail stayed readable: "Password: SECRET_01 12:34").
    ['a value whose end looks like a time or a date (a secret, a host, a single word)', 'Password: Qwerty12:34\npassword: Welcome2026-01-01\nHost: Fileserver10:02\nSecret\nSummer1/1/2025\nDana10:02\nLogin by Dana Brenner10:02'],
    // Independent review of 1.15.6: a glued sentence inside structured text (a JSON string, a CSV or semicolon row, a table row, a
    // key=value or a long log line): a line break there broke the reading of the whole object or row.
    ['a glued sentence inside JSON, a CSV row, a table row, a key=value log line', '{"Type":"account","Name":"svc-sql","Comment":"it was me.Thanks"}\n'
      + 'Comment;Owner;Device\nwas me.Thanks;svc-sql;lab7\n| it was me.Thanks | svc-sql | lab7 |\nComment,Caller,Machine\nthe user said it was me.Thanks,svc-sql,lab7\nok,svc-web,lab8\n'
      + 'msg="it was me.Thanks" duser=svc-sql\n<Data Name="Comment">it was me.Thanks</Data>'],
    ['a glued sentence in a log line over 600 characters', 'host=ws01 user=jroe msg=it was me.Thanks ' + 'lorem '.repeat(110)],
    // Gaps of 24 Nov 2026 (1.15.10): Sentinel's Entities list written name first, each type on the line after its name: a type line
    // there labels the line above it, never the one below, so no pair is made ("Host: jdoe" read the next entity as a host).
    ['a Sentinel Entities list written name first, its types on the lines after', 'Entities\nltq9x2vbnm\nHost\nsrvq7h3k\nHost\njdoe\nAccount\nJane Roe\nAccount\n203.0.113.7\nIP'],
  ];
  for (const [name, input] of NEAR) { const t = tidy(input); check('near miss: ' + name + ': no edit', t.edits.length === 0, JSON.stringify({ text: t.text, kinds: kinds(t) })); }
  // Edits never overlap, are in order, and give the reading.
  const all = gen.tidyCases(9, 120).map(c => c.pastes[0].text);
  let bad = 0;
  for (const text of all) {
    const t = tidy(text); let last = 0, built = '';
    for (const e of t.edits) { if (e.at < last) bad++; built += text.slice(last, e.at) + e.ins; last = e.at + e.del; }
    if (built + text.slice(last) !== t.text) bad++;
  }
  check(`the edits are in order, never overlap, and give the reading (${all.length} pastes)`, bad === 0, bad);
}

// ---- 2. the output keeps the paste's text outside the tokens -------------------------------------------------------------
{
  for (const seed of [9, 31, 57]) {
    const cs = gen.tidyCases(seed, 120);
    let aligned = 0, tidied = 0, fallback = 0; const misaligned = [];
    for (const c of cs) {
      const p = c.pastes[0];
      eng.reset();
      const out = eng.sanitize(p.text);
      const rep = eng.get('lastPasteTidy');
      if (rep && rep.edits) tidied++;
      if (rep && rep.fallback) fallback++;
      const r = B.scorePaste(Object.assign({ allSpans: p.spans, caseText: p.text }, p), out, [...eng.get('mapping').entries()], '', new Map(), []);
      if (r.aligned) aligned++; else if (misaligned.length < 2) misaligned.push(p.shape + ': ' + out.slice(0, 200));
    }
    check(`seed ${seed}: every output of the paste cleanup part aligns with its paste (${aligned}/${cs.length}), all tidied (${tidied}), no fallback (${fallback})`,
      aligned === cs.length && tidied === cs.length && fallback === 0, misaligned.join(' | '));
  }
  // The same paste twice in a case: the second run changes nothing, and sanitizing an output again leaves it as it is.
  const text = 'Dana BrennerInternal note\nDevice nameWS-FIN-07\nUserCONTOSO\\jroe\nHost Name: ws-fin-07Public IP: 203.0.113.9';
  eng.reset(); const o1 = eng.sanitize(text), o2 = eng.sanitize(text), o3 = eng.sanitize(o1);
  check('a tidied paste twice in a case gives the same output; its output sanitized again stays as it is', o1 === o2 && o3 === o1, JSON.stringify([o1, o2, o3]));
}

// ---- 2b. structured text keeps its reading (independent review of 1.15.6) -----------------------------------------------
// A glued sentence inside a JSON string, a semicolon row or a table row made the line break that broke the whole object or row: the
// account and the host of the row, masked in 1.15.5, were readable. A secret whose end looks like a time kept that end readable.
{
  const CASES = [
    ['a JSON entity whose comment holds a glued sentence', '{"Type":"account","Name":"svc-sql","NTDomain":"CONTOSO","Comment":"the user said it was me.Thanks"}', ['svc-sql']],
    ['a semicolon CSV row', 'Comment;Owner;Device\nwas me.Thanks;svc-sql;lab7\nok;svc-web;lab8', ['svc-sql', 'lab7', 'svc-web', 'lab8']],
    ['a markdown table row', '| Note | Account | Device |\n|---|---|---|\n| it was me.Thanks | svc-sql | lab7 |', ['svc-sql', 'lab7']],
    ['a quoted CSV cell', 'Comment,Caller,Machine\n"the user said it was me.Thanks",svc-sql,lab7\n"ok",svc-web,lab8', ['lab7', 'lab8']],
    ['a password whose end looks like a time', 'Password: Qwerty12:34', ['Qwerty', '12:34']],
    ['a password whose end looks like a date', 'password: Welcome2026-01-01', ['Welcome', '2026-01-01']],
  ];
  for (const [name, text, gone] of CASES) {
    eng.reset(); const out = eng.sanitize(text);
    const left = gone.filter(v => out.toLowerCase().includes(v.toLowerCase()));
    check('structured text and secrets: ' + name + ': masked as in 1.15.5', left.length === 0, JSON.stringify({ out, left }));
  }
}

// ---- 3. the fallback --------------------------------------------------------------------------------------------------
{
  const text = 'Pre: x\nDevice nameWS-FIN-07\nUser\njroe\nDisplay name\nDana Brenner\nmail jane​.roe@contoso.example';
  const ref = loadEngine(ENGINE); ref.reset();
  const want = ref.run('sanitizePipeline(' + JSON.stringify(text) + ')'), wantMap = ser(ref.get('mapping')), wantCounters = ser(ref.get('counters'));
  const e2 = loadEngine(ENGINE); e2.reset();
  e2.run('tidyProject = function(){ return null; }');
  const got = e2.sanitize(text), rep = e2.get('lastPasteTidy');
  check('a lay-over that fails: the paste read as it is, with the output of the passes on it', got === want, JSON.stringify([got, want]));
  check('... and the state the run started from: the mapping and the counters of that run alone', ser(e2.get('mapping')) === wantMap && ser(e2.get('counters')) === wantCounters);
  check('... and lastPasteTidy says so (fallback)', !!rep && rep.fallback === true && rep.edits > 0, JSON.stringify(rep));
  // In a case: the earlier paste's tokens stay.
  const e3 = loadEngine(ENGINE); e3.reset(); e3.sanitize('User: jroe');
  const before = ser(e3.get('mapping'));
  e3.run('tidyProject = function(){ return null; }'); e3.sanitize(text);
  const ref2 = loadEngine(ENGINE); ref2.reset(); ref2.sanitize('User: jroe'); ref2.run('sanitizePipeline(' + JSON.stringify(text) + ')');
  check('... in a case: the earlier paste\'s mapping kept, the same mapping as reading the paste as it is', ser(e3.get('mapping')) === ser(ref2.get('mapping')) && before.length > 0);
}

// ---- 4. the report ----------------------------------------------------------------------------------------------------
{
  const rep = text => { eng.reset(); eng.sanitize(text); return eng.get('lastPasteTidy'); };
  check('nothing to tidy: lastPasteTidy is null', rep('Host Name: ws-fin-07\nUser: jroe') === null);
  const r = rep('Dana BrennerInternal note\nDevice nameWS-FIN-07\nDisplay nameOmer Levi\nHost Name: ws-fin-07Public IP: 203.0.113.9\nUser: jr​oe');
  check('the counts by kind', r && r.counts.words === 1 && r.counts.pairs === 2 && r.counts.breaks === 1 && r.counts.format === 1 && r.edits === 5, JSON.stringify(r));
  const SOURCES = [
    ['ticket', 'Requester\nDana Brenner\nAssignee\nSOC\nDana BrennerInternal note\nTags: phishing'],
    ['defender', 'Microsoft Defender for Endpoint\nhttps://security.microsoft.com/alerts/da123\nDevice nameWS-FIN-07'],
    ['entra', 'Sign-in logs\nMicrosoft Entra ID\nConditional Access: Success\nUser\nDana Brenner\nUsername\ndana@contoso.example'],
    ['sentinel', 'Microsoft Sentinel\nSigninLogs\n| where UserPrincipalName == "x"\nDevice nameWS-FIN-07'],
    ['xsiam', 'Cortex XSIAM\nOpen investigation #2345\nCausality chain: explorer.exe\nHost Name: ws-fin-07Public IP: 203.0.113.9'],
    ['mail', 'From: Dana Brenner <dana@contoso.example>To: Omer Levi <omer@contoso.example>\nSubject: Re: sign-inDate: Fri, 7 Nov 2026 10:21:04 +0200'],
    ['log', '2026-11-07T10:00:01Z host=ws01 user=jroe\n2026-11-07T10:00:02Z host=ws01 user=jroe\n2026-11-07T10:00:03Z host=ws01 user=jr​oe'],
  ];
  for (const [id, text] of SOURCES) { const x = rep(text); check(`the source read by its traits: ${id}`, x && x.source === id, JSON.stringify(x)); }
}

// ---- 5. speed ---------------------------------------------------------------------------------------------------------
{
  const time = text => { const t0 = Date.now(); tidy(text); return Date.now() - t0; };
  for (const shape of ['mixed', 'ticket']) {
    const log = tgen.paste(shape, 1 << 20, 7), ms = time(log);
    check(`tidyPaste() on the timing harness's 1 MB ${shape} paste: ${ms} ms (under 1,500)`, ms < 1500, ms);
  }
  let page = ''; const cs = gen.tidyCases(9, 120).map(c => c.pastes[0].text);
  while (page.length < (1 << 20)) page += cs[page.length % cs.length] + '\n';
  const ms = time(page); check(`tidyPaste() on 1 MB of page copies: ${ms} ms (under 2,000)`, ms < 2000, ms);
}

// ---- 6 and 7. in the browser ----------------------------------------------------------------------------------------------
async function browserPart() {
  const { chromium } = require('playwright');
  const { serveBuild } = require('./harness');
  const srv = await serveBuild(FILE);
  const browser = await chromium.launch();
  try {
    const ctx = await browser.newContext({ viewport: { width: 1400, height: 900 }, serviceWorkers: 'block' });
    await ctx.addInitScript(() => { try { for (const k of ['sanitizer_onboarded_v1', 'sanitizer_trial_end_note', 'sanitizer_install_prompt_seen_v1', 'sanitizer_tips_off', 'sanitizer_tip_select_v1']) localStorage.setItem(k, '1');
      localStorage.setItem('sanitizer_trial_v1', JSON.stringify({ start: Date.now() })); } catch (e) {} });
    const page = await ctx.newPage();
    const errors = []; page.on('pageerror', e => errors.push(String(e)));
    await page.goto(srv.url);
    await page.waitForFunction(() => typeof sanitize === 'function' && typeof runEngineAsync === 'function');
    await page.evaluate(() => { try { _orgNudgeShown = true; } catch (e) {} });
    const note = () => page.evaluate(() => { const el = document.getElementById('tidyNote'); return { hidden: el.hidden, text: el.textContent }; });
    const run = async text => {
      await page.evaluate(t => { document.getElementById('rawInput').value = t; }, text);
      await page.click('#btnSanitize');
      await page.waitForFunction(() => document.getElementById('outputArea').value.length > 0);
      return page.evaluate(() => ({ raw: document.getElementById('rawInput').value, out: document.getElementById('outputArea').value }));
    };
    const TIDIED = 'Dana BrennerInternal note\nDevice nameWS-FIN-07\nDisplay nameOmer Levi\nHost Name: ws-fin-07Public IP: 203.0.113.9';
    const r1 = await run(TIDIED);
    const n1 = await note();
    check('after a run that tidied: the note is shown', !n1.hidden && /Tidied for reading/.test(n1.text), JSON.stringify(n1));
    check('... it says what was tidied, by kind', /1 menu word or time unglued/.test(n1.text) && /2 labels marked with their values/.test(n1.text) && /1 lost line break restored/.test(n1.text), n1.text);
    check('... and that the text is unchanged', /Your text is unchanged/.test(n1.text), n1.text);
    check('... the input is the paste, the output keeps its text outside the tokens', r1.raw === TIDIED && /^NAME_\d+Internal note\nDevice name HOST_\d+\nDisplay name NAME_\d+\nHost Name: HOST_\d+Public IP: IP_EXT_\d+$/.test(r1.out), JSON.stringify(r1));
    const fresh = await page.evaluate(t => { mapping = new Map(); counters = {}; ignoreSet = new Set(); return sanitize(t); }, TIDIED);
    check('... the output is sanitize()\'s', fresh === r1.out, JSON.stringify([fresh, r1.out]));
    await page.click('[data-mode="restore"]');
    check('Restore mode: the note is hidden', (await note()).hidden);
    await page.click('[data-mode="sanitize"]');
    await run(TIDIED);
    check('back in Sanitize mode, after a run: shown again', !(await note()).hidden);
    await page.click('#tidyNote .tn-x');
    check('closed: hidden', (await note()).hidden);
    await run('Host Name: ws-fin-07\nUser: jroe');
    check('a paste with nothing to tidy: hidden', (await note()).hidden);
    await run(TIDIED);
    check('the next run that tidies shows it again', !(await note()).hidden);
    // Independent review of 1.15.6: back through a case's copies (◀), an earlier copy's panes are not the run the note describes.
    await run('Host Name: ws-fin-07\nUser: jroe'); await page.evaluate(() => recordCopy());
    await run(TIDIED); await page.evaluate(() => recordCopy());
    check('a tidied run, copied: shown', !(await note()).hidden);
    await page.evaluate(() => stepCopy(-1));
    const back = await page.evaluate(() => ({ raw: rawInput.value, nav: document.getElementById('copyNavPos').textContent }));
    check('◀ to an earlier copy (nothing tidied there): the note is hidden', (await note()).hidden && back.raw === 'Host Name: ws-fin-07\nUser: jroe', JSON.stringify(back));
    await page.evaluate(() => resetCase());
    check('a new case (Clear, + New case): hidden', (await note()).hidden && await page.evaluate(() => lastPasteTidy === null));
    // 7. The worker.
    const w = await page.evaluate(async t => {
      mapping = new Map(); counters = {}; ignoreSet = new Set();
      const inPage = sanitize(t), repPage = JSON.stringify(lastPasteTidy);
      mapping = new Map(); counters = {}; ignoreSet = new Set(); lastPasteTidy = null;
      const res = await runEngineAsync(t); installEngineResult(res);
      return { same: res.out === inPage, rep: JSON.stringify(lastPasteTidy) === repPage, out: res.out, inPage };
    }, TIDIED + '\nmail jane​.roe@contoso.example');
    check('a run in the worker: the page\'s output and lastPasteTidy', w.same && w.rep, JSON.stringify(w));
    check('no page error', errors.length === 0, errors.join(' | '));
    await ctx.close();
  } finally { await browser.close(); await srv.close(); }
}

(async () => {
  if (!NODE_ONLY) { try { await browserPart(); } catch (e) { check('browser part ran', false, e && e.stack); } }
  console.log(`\nTOTAL ${pass}/${pass + fail} passed`);
  process.exit(fail ? 1 : 0);
})();
