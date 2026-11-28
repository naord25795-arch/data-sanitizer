#!/usr/bin/env node
'use strict';
// The resolver of R15 (1.15.5): detectors propose spans, one resolver chooses, then the passes mint (docs/ENGINE.md, "The resolver").
// It is behind an engine-internal switch, OFF by default: Naor reviews it before it becomes the default (docs/ROADMAP.md, R15 item 4).
// This test runs the engine both ways, in plain Node (docs/TESTS.md, "The resolver"):
//   node tests/resolver.test.js            all of it, about a minute
//   node tests/resolver.test.js --quick    parts 1 to 3 only (seconds)
//   --engine FILE                          another engine file (a sabotaged copy, to prove a part catches it)
// 1. The switch: off in a fresh engine, no key of the engine settings, never turned on by the page, carried to the Web Worker with the
//    engine's state; with it off no plan is made.
// 2. The old order bugs: each fixture fails with the switch off and passes with it on, or passes both ways where the old fix is in
//    place (the card rule before SIDs, learned values inside emails: the two the roadmap names).
// 3. A proposal writes nothing: the plan checks it on every run (the mapping and the counters before and after) and falls back to the
//    passes' own order if it did; it never falls back on the inputs here.
// 4. Every regression fixture passes with the switch on (tests/fixtures.test.js in Node, SANITIZER_RESOLVER=1).
// 5. The benchmark with the switch on: every gated score at or above the baseline (tests/benchmark.js --resolver).
// 6. The byte-identical corpus (tests/baseline-corpus.js, the 2,243 runs Node makes): with the switch on, the runs that differ are the
//    recorded ones, for the recorded reasons (EXPECTED_CORPUS below).
// 7. Speed: a 1 MB mixed paste (tests/timing-gen.js) with the switch on in under twice the time it takes with it off.
// Synthetic data only.
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { spawnSync } = require('child_process');
const { loadEngine, settingsFor } = require('./engine-node');

const ROOT = path.resolve(__dirname, '..');
const ARGV = process.argv.slice(2);
const ENGINE = ARGV.includes('--engine') ? path.resolve(ARGV[ARGV.indexOf('--engine') + 1]) : path.join(ROOT, 'src/pwa/app/engine.js');
const QUICK = ARGV.includes('--quick');
let pass = 0, fail = 0;
const check = (name, ok, detail) => { if (ok) pass++; else fail++; console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${ok || !detail ? '' : '\n      ' + detail}`); };
const flat = s => String(s).replace(/\n/g, ' ⏎ ');

// ---- 1. the switch -------------------------------------------------------------------------------------------------------------
{
  const e = loadEngine(ENGINE);
  check('the switch is off in a fresh engine', e.get('resolverMode') === false || process.env.SANITIZER_RESOLVER === '1');
  e.resolver(false);
  e.reset(); e.sanitize('User: jroe\nmail jroe@contoso.example');
  check('with it off, no plan is made (resolverRun.last stays empty)', e.run('resolverRun.last') === null);
  check('it is no key of the engine settings (a public interface)', !e.run('ENGINE_SETTING_NAMES').some(n => /resolv/i.test(n)));
  e.reset(); e.sanitize('User: jroe', { resolver: true, resolverMode: true });
  check('a settings object cannot turn it on', e.get('resolverMode') === false && e.run('resolverRun.last') === null);
  const html = fs.readFileSync(path.join(ROOT, 'src/pwa/app/index.html'), 'utf8');
  check('the page never turns it on (no call of setResolverMode, no word of resolverMode in index.html)', !/setResolverMode|resolverMode/.test(html));
  // A mode of the page, never part of a state the page installs (review round 1: an undo point copied it): the snapshot carries it to
  // the worker and engineWorkerRun() sets it there; installEngineState() (a worker's result, an undo point) leaves it as it is.
  check('it is no piece of the engine state (not in ENGINE_STATE_NAMES)', !e.run('ENGINE_STATE_NAMES').includes('resolverMode'));
  e.resolver(true);
  const snap = e.run('engineStateSnapshot()');
  check('…the snapshot sent to the worker carries it', snap.resolverMode === true);
  e.resolver(false); e.context.__s = snap; e.run('installEngineState(__s)');
  check('…installEngineState() leaves it: on, an undo point, off, undo: still off', e.get('resolverMode') === false);
  e.context.__m = { state: snap, text: 'mail jroe@contoso.example', settings: {}, id: 1 };
  e.run('engineWorkerRun(__m, () => {})');
  check('…engineWorkerRun() sets it from the page\'s snapshot (the worker follows the page)', e.get('resolverMode') === true && !!e.run('resolverRun.last'));
  e.resolver(false);
  // The loader turns it on with SANITIZER_RESOLVER=1 (parts 4 and 5 rely on it: without it they would pass with the switch off).
  const r = spawnSync(process.execPath, ['-e', `const { loadEngine } = require(${JSON.stringify(path.join(__dirname, 'engine-node.js'))}); const e = loadEngine(${JSON.stringify(ENGINE)}); e.reset(); e.sanitize('mail jroe@contoso.example'); console.log(JSON.stringify([e.get('resolverMode'), !!e.run('resolverRun.last')]));`],
    { encoding: 'utf8', env: Object.assign({}, process.env, { SANITIZER_RESOLVER: '1' }) });
  check('tests/engine-node.js turns it on with SANITIZER_RESOLVER=1, and a plan is then made', (r.stdout || '').trim() === '[true,true]', (r.stdout || '') + (r.stderr || '').slice(0, 200));
}

// ---- 2. the old order bugs -------------------------------------------------------------------------------------------------
// `both`: the old fix is in place, so it passes with the switch off too. Otherwise it fails with the switch off (the bug of pass
// order) and passes with it on. `settings` as the page would pass them.
const ORDER = [
  // The two the roadmap names (R15 item 2).
  { name: 'the card rule before SIDs: card-shaped digits inside a SID stay the SID', both: true,
    input: 'Sid: S-1-5-21-4111111111-1111111111-1111-1013',
    check: o => /^Sid: S-1-5-21-SID_\d+-1013$/.test(o) && !/CARD_/.test(o) },
  { name: 'learned values inside emails: a learned account inside its address, one USER token for the address', both: true,
    input: 'User: jroe\nmail jroe@contoso.example',
    check: o => /^mail USER_\d+$/m.test(o) },
  // The card rule before SIDs and GUIDs, still open in 1.15.4: a card right after one stayed readable. Fixed in the default engine too
  // since review round 1 (a grouped card after other digits, redactSecrets()), so these pass both ways now.
  { name: 'a card right after a SID, a space between: the card is CARD (it stayed readable)', both: true,
    input: 'SID S-1-5-21-3623811015-3361044348-30300820-1013 4111 1111 1111 1111 exp',
    check: o => /^SID S-1-5-21-SID_\d+-1013 CARD_\d+ exp$/.test(o) },
  { name: 'a card right after an Entra SID (S-1-12-1): CARD', both: true,
    input: 'S-1-12-1-1234567890-1234567890-1234567890-1234567890 4111 1111 1111 1111',
    check: o => /^SID_\d+ CARD_\d+$/.test(o) },
  { name: 'a card right after a GUID: CARD', both: true,
    input: 'aaaa1111-bbbb-2222-cccc-333344445555 4111 1111 1111 1111',
    check: o => /^GUID_\d+ CARD_\d+$/.test(o) },
  // Learned values before secrets: a piece of a password was a restorable USER token, the rest readable (rule 3).
  { name: 'a learned account inside a password: one SECRET (it was USER_01-2026!)',
    input: 'User: jroe\nconnection Password=jroe-2026!; Server=x',
    check: o => /Password=SECRET_\d+; Server=x$/.test(o) && !/2026/.test(o) },
  { name: 'a learned account inside a quoted JSON password: one SECRET',
    input: 'User: jroe\nset "password": "jroe_2026!"',
    check: o => /"password": "SECRET_\d+"$/.test(o) },
  { name: 'a learned account inside a key=value secret: one SECRET',
    input: 'User Name: svc-backup\nsvc_password=svc-backup#77',
    check: o => /svc_password=SECRET_\d+$/.test(o) && !/#77/.test(o) },
  { name: 'a learned account inside a Bearer credential: one SECRET',
    input: 'User: jroe\nAuthorization: Bearer jroe-AbC123xyz',
    check: o => /Bearer SECRET_\d+$/.test(o) && !/AbC123/.test(o) },
  { name: 'a learned account inside a connection string\'s password: one SECRET, the User Id keeps the account\'s token',
    input: 'Account Name: sqladmin\nServer=db01;User Id=sqladmin;Password=sqladmin-Pass1;',
    check: o => { const u = (o.match(/^Account Name: (USER_\d+)$/m) || [])[1]; return !!u && o.includes('User Id=' + u + ';Password=SECRET_') && !/Pass1/.test(o); } },
  // Learned values before GUIDs: a host named like a GUID group broke the GUID.
  { name: 'a learned host that is a GUID\'s group: one GUID token (it was aaaa1111-HOST_01-…)',
    input: 'Hostname: cafe\nid aaaa1111-cafe-1111-2222-333344445555',
    check: o => /^id GUID_\d+$/m.test(o) },
  { name: 'a learned host that is a GUID\'s last group: one GUID token (it was SECRET_01HOST_01)',
    input: 'Hostname: ab12ab12ab12\nid 11111111-2222-3333-4444-ab12ab12ab12',
    check: o => /^id GUID_\d+$/m.test(o) },
  // Learned values before cloud ids: the ARN lost its shape and its account stayed readable. Fixed in the default engine too by 1.15.5's
  // default-engine fix (an ARN's account id whatever follows it), so it passes both ways now.
  { name: 'a learned host inside an ARN: the account is CLOUD, the resource keeps the host\'s token', both: true,
    input: 'Hostname: prod-web\narn:aws:ec2:us-east-1:123456789012:instance/prod-web',
    check: o => { const h = (o.match(/^Hostname: (HOST_\d+)$/m) || [])[1]; return !!h && new RegExp('^arn:aws:ec2:us-east-1:CLOUD_\\d+:instance/' + h + '$', 'm').test(o); } },
  { name: 'a learned organization inside an Azure resource group\'s name: one CLOUD token, the path kept (it was CLOUD_01ORG_01SECRET_01, "/providers/Microsoft" one-way)',
    input: 'Customer: Contoso\nid /subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg-contoso-soc/providers/Microsoft.OperationalInsights/workspaces/law-contoso-prod',
    check: o => /\/resourceGroups\/CLOUD_\d+\/providers\/Microsoft\.OperationalInsights\/workspaces\//.test(o) && !/SECRET_/.test(o) },
  // MAC before IPv6: six two-hex groups at the end of an IPv6 address became a MAC token inside it.
  { name: 'an IPv6 address ending in six two-hex groups stays one address (an IOC, External IPs off: readable whole)',
    input: 'addr 2001:db8:aa:bb:cc:dd:ee:ff seen',
    check: o => o === 'addr 2001:db8:aa:bb:cc:dd:ee:ff seen' },
  { name: '…an internal one is one IP6_INT token',
    input: 'addr fd00:1:aa:bb:cc:dd:ee:ff seen',
    check: o => /^addr IP6_INT_\d+ seen$/.test(o) },
  // The email guard of the learned values: an address whose local part starts with an accented letter (the email pattern starts after
  // it) was taken in part, and the start stayed readable.
  // Fixed in the default engine too since review round 1 (the email pattern takes non-ASCII letters), so it passes both ways now.
  { name: 'a UPN read from its label, its local part accented: one USER token (it was lucíUSER_01)', both: true,
    input: 'UserPrincipalName: lucía.peretz@contoso.example',
    check: o => /^UserPrincipalName: USER_\d+$/.test(o) },
  // The ID numbers kept for the review queue: a digit run inside a device id that the device-id pass masks is no number to review.
  { name: 'a device id\'s digits are not listed for review as an ID number (keptIdValues)',
    input: 'MdatpDeviceId:aaca179673983c22141771e9d8a41dc0c5ffffff', kept: true,
    check: (o, e) => /^MdatpDeviceId:GUID_\d+$/.test(o) && e.get('keptIdValues').size === 0 },
  // What the resolver must not change (the old order was right): each passes both ways.
  { name: 'a password before "@host" stays one-way, the host a DOMAIN (the address gives way to the secret)', both: true,
    input: 'svc://svcuser:Pa55word@db.contoso.com/x',   // allow-real-looking (fictitious: contoso.com is Microsoft's example name)
    check: o => /^svc:\/\/svcuser:SECRET_\d+@DOMAIN_\d+\/x$/.test(o) },
  { name: 'a learned account as a DOMAIN\\user part: DOMAIN_01\\ and the account\'s own token', both: true,
    input: 'User: jroe\nlogon CONTOSO\\jroe ok',
    check: o => { const u = (o.match(/^User: (USER_\d+)$/m) || [])[1]; return !!u && new RegExp('^logon DOMAIN_\\d+\\\\' + u + ' ok$', 'm').test(o); } },
  { name: 'a learned domain as a DOMAIN\\user part', both: true,
    input: 'Account Domain: CONTOSO\nUser: CONTOSO\\jroe',
    check: o => { const d = (o.match(/^Account Domain: (DOMAIN_\d+)$/m) || [])[1]; return !!d && new RegExp('^User: ' + d + '\\\\USER_\\d+$', 'm').test(o); } },
  { name: 'a learned organization inside a dotted name: the name is one DOMAIN token', both: true,
    input: 'Customer: Contoso\nhost contoso-corp.local',
    check: o => /^host DOMAIN_\d+$/m.test(o) },
  { name: 'an encoded address after key=: the address one token, &next readable', both: true,
    input: 'encoded: user=billing%40phish-verify.example&next=1',
    check: o => /^encoded: user=USER_\d+&next=1$/.test(o) },
  { name: 'a French phone written with dots (an IPv4 inside it) stays one PHONE', both: true,
    input: 'Tel 06.39.98.12.34',
    check: o => /^Tel PHONE_\d+$/.test(o) },
  { name: 'a GUID written as an address\'s local part keeps its own token there', both: true,
    input: 'UPN 11111111-2222-3333-4444-555555555555@contoso.onmicrosoft.com',   // allow-real-looking (fictitious)
    check: o => /^UPN GUID_\d+@DOMAIN_\d+$/.test(o) },
  { name: 'the nil GUID stays as written (Fixture 2)', both: true,
    input: '"id":"00000000-0000-0000-0000-000000000000"',
    check: o => o === '"id":"00000000-0000-0000-0000-000000000000"' },
  // Independent review round 1 (each failed on the build it reviewed, with the switch on, and the default-engine ones with it off too).
  { name: 'review 1: an accented address beside its DOMAIN\\user account: one USER token, nothing readable', both: true,
    input: 'logon CONT\\lucía.peretz\nmail lucía.peretz@cont.example',
    check: o => { const a = (o.match(/^logon DOMAIN_\d+\\(USER_\d+)$/m) || [])[1]; return !!a && o.includes('mail ' + a) && !/luc/i.test(o); } },
  { name: 'review 1: a labelled accented UPN, then the same address unlabelled in a later paste: one token', both: true,
    pre: ['UserPrincipalName: lucía.peretz@cont.example'], input: 'sign-in by lucía.peretz@cont.example',
    check: o => o === 'sign-in by USER_01' },
  { name: 'review 1: a JSON \\n before a password label is a line break, never DOMAIN\\user; the JSON stays valid', both: true,
    input: '{"msg":"note\\nPassword=Winter#2026"}',
    check: o => { try { JSON.parse(o); } catch (e) { return false; } return o === '{"msg":"note\\nPassword=SECRET_01"}'; } },
  { name: 'review 1: JSON \\t, \\r and \\u escapes stay as written', both: true,
    input: '{"m":"line1\\nline2\\tcol\\r\\u0041x"}', check: o => o === '{"m":"line1\\nline2\\tcol\\r\\u0041x"}' },
  { name: 'review 1: a card after another number (Amount 7 4111 …): CARD', both: true,
    input: 'Amount 7 4111 1111 1111 1111', check: o => o === 'Amount 7 CARD_01' },
  { name: 'review 1: a password label after a literal \\n in plain text: the label readable, the password one-way (it was DOMAIN_01\\USER_01=…)',
    input: 'set WS01\\nPassword=Ab1!xyz\ncfg\\nclient_secret=Zq8!kd02Lx',
    check: o => o === 'set WS01\\nPassword=SECRET_01\ncfg\\nclient_secret=SECRET_02' },
  // Review round 2, item 4: two the quick run must catch, as the benchmark's order part does: the one-way tier (a word before the label
  // longer than the password, so the longest span alone would give DOMAIN\user, and the password stayed readable in that sabotage), and the SID
  // proposer (a SID whose sub-authorities look like an SSN).
  // Since 1.15.9 (gaps of 9 to 23 Nov 2026) the paste cleanup reads a literal \n before a capitalised word as a line break, so this one
  // passes both ways (review 1's "cfg\nclient_secret", a small letter after the \n, is still the resolver's).
  { name: 'review 2: a password label after a literal \\n, the word before it longer than the password: the password one-way, the label readable (it was DOMAIN_01\\USER_01=…)', both: true,
    input: 'set deployment77\\nPassword=Zq7#2', check: o => o === 'set deployment77\\nPassword=SECRET_01' },
  { name: 'review 2: a SID whose sub-authorities look like an SSN: one SID token (it was S-1-5-21-SSN_01-1500)',
    input: 'Source User Id: S-1-5-21-123-45-1234-1500', check: o => o === 'Source User Id: S-1-5-21-SID_01-1500' },
  // Review round 2, items 1 to 3 (default-engine fixes, so both ways).
  { name: 'review 2: a Hebrew prefix glued to an address stays outside its token: one token for the address', both: true,
    input: 'שלחתי ל-jroe@cont.example וגם jroe@cont.example', check: o => o === 'שלחתי ל-USER_01 וגם USER_01' },
  { name: 'review 2: an accented account\'s bare form in prose is masked as its ASCII twin is', both: true,
    input: 'logon CONT\\lucía.peretz ok\nmail lucía.peretz@cont.example\nseen lucía.peretz again', check: o => /^seen NAME_\d+ again$/m.test(o) && !/luc/.test(o) },
  { name: 'review 2: a one-backslash account under an account key in JSON: one USER token, the JSON valid', both: true,
    input: '{"Account":"CONT\\nadia","msg":"x\\nadia"}', check: o => o === '{"Account":"USER_01","msg":"x\\nadia"}' },
  { name: 'review 1: External domains off, a GUID as a readable host\'s first label is still GUID (a readable span hides nothing)', both: true,
    settings: { options: { extDomains: false } }, input: 'https://11111111-2222-3333-4444-555555555555.update-check.net/x',
    check: o => o === 'https://GUID_01.update-check.net/x' },
  { name: 'review 1: …and a SID before .evil.net', both: true,
    settings: { options: { extDomains: false } }, input: 'beacon S-1-5-21-1111-2222-3333-500.evil.net',
    check: o => o === 'beacon S-1-5-21-SID_01-500.evil.net' },
  { name: 'review 1: a GUID as a dotted name\'s first label keeps its link to the same GUID elsewhere', both: true,
    input: 'tenant 11111111-2222-3333-4444-555555555555 dns 11111111-2222-3333-4444-555555555555.update-check.net',
    check: o => /^tenant (GUID_\d+) dns \1\./.test(o) },
];
{
  const off = loadEngine(ENGINE), on = loadEngine(ENGINE);
  off.resolver(false); on.resolver(true);
  let fixed = 0, held = 0;
  for (const c of ORDER) {
    off.reset(); on.reset();
    for (const p of c.pre || []) { off.sanitize(p, c.settings); on.sanitize(p, c.settings); }
    const a = off.sanitize(c.input, c.settings), b = on.sanitize(c.input, c.settings);
    const okOff = !!c.check(a, off), okOn = !!c.check(b, on);
    const st = on.run('resolverRun.last') || {};
    if (c.both) { check('both ways: ' + c.name, okOff && okOn, `off: ${flat(a)}  on: ${flat(b)}`); held++; }
    else { check('fixed by the resolver: ' + c.name, !okOff && okOn, `off (must fail): ${flat(a)}  on (must pass): ${flat(b)}`); fixed++; }
    if (st.fallback) check('…the plan did not fall back: ' + c.name, false, st.fallback);
  }
  console.log(`      (${fixed} fixtures fail with the switch off and pass with it on; ${held} pass both ways)`);
}

// ---- 3. a proposal writes nothing --------------------------------------------------------------------------------------------
{
  const e = loadEngine(ENGINE); e.resolver(true);
  const inputs = ORDER.map(c => c.input).concat([ORDER.map(c => c.input).join('\n')]);
  let fallbacks = 0, plans = 0;
  for (const t of inputs) { e.reset(); e.sanitize(t); const st = e.run('resolverRun.last'); if (st) plans++; if (!st || st.fallback) fallbacks++; }
  // A second paste of a case: a NetBIOS domain spelled like a dotted domain the case holds folds into its token (domainAliasToken()),
  // which writes to the mapping in a real run and must not during a proposal.
  e.reset(); e.sanitize('DnsDomain: contoso.local\nUser: jroe@contoso.local');   // allow-real-looking (fictitious, an internal ending)
  const second = e.sanitize('logon CONTOSO\\jroe ok'), st2 = e.run('resolverRun.last');
  plans += st2 ? 1 : 0; if (!st2 || st2.fallback) fallbacks++;
  check(`a plan is made on every run with the switch on, and none falls back (its own check that a proposal wrote nothing) (${plans} runs, one a second paste: ${second})`, plans === inputs.length + 1 && !fallbacks, `${fallbacks} fell back`);
  // The check itself: a proposal that writes is caught (a detector made to mint during its proposal).
  e.reset();
  e.run('var __gt = getToken; getToken = function(v, p, l, c, d, f){ if(resolverRun.dry){ resolverRun.dry--; try{ return __gt(v, p, l, c, d, f); } finally{ resolverRun.dry++; } } return __gt(v, p, l, c, d, f); }');
  e.sanitize('User: jroe\nmail jroe@contoso.example');
  const st = e.run('resolverRun.last');
  e.run('getToken = __gt');
  check('…and a proposal made to write to the mapping is caught: the run falls back to the passes\' own order', !!(st && /wrote to the mapping/.test(st.fallback)), JSON.stringify(st && st.fallback));
}

if (QUICK) { console.log(`\nTOTAL ${pass}/${pass + fail} passed (quick)`); process.exit(fail ? 1 : 0); }

// ---- 4. every regression fixture with the switch on -----------------------------------------------------------------------------
{
  const r = spawnSync(process.execPath, [path.join(__dirname, 'fixtures.test.js'), ENGINE], { cwd: ROOT, encoding: 'utf8', env: Object.assign({}, process.env, { SANITIZER_RESOLVER: '1' }), maxBuffer: 1 << 26 });
  const total = ((r.stdout || '').match(/TOTAL (\d+)\/(\d+) pass, (\d+) fail/) || []);
  check(`every regression fixture passes with the switch on (Node: ${total[1] || '?'}/${total[2] || '?'})`, r.status === 0 && total[3] === '0', (r.stdout || '').split('\n').filter(l => /FAIL/.test(l)).slice(0, 6).join(' | '));
}

// ---- 5. the benchmark with the switch on ----------------------------------------------------------------------------------------
{
  const r = spawnSync(process.execPath, [path.join(__dirname, 'benchmark.js'), '--resolver', '--engine', ENGINE], { cwd: ROOT, encoding: 'utf8', maxBuffer: 1 << 26 });
  const last = (r.stdout || '').trim().split('\n').slice(-1)[0] || '';
  check('the benchmark with the switch on: every gated score at or above the baseline (' + last.replace(/^benchmark: /, '') + ')', r.status === 0 && /with the resolver on/.test(r.stdout || ''), (r.stdout || '').split('\n').filter(l => /FAILED|below/.test(l)).slice(0, 6).join(' | '));
}

// ---- 6. the corpus with the switch on ---------------------------------------------------------------------------------------------
// Every run of tests/baseline-corpus.js that Node makes (the page's built-in samples need the browser), both ways. The runs that differ
// with the switch on, and why:
//   kept   the output and the mapping are the same; the review queue's numbers differ: an Israeli-ID-shaped digit run inside a hash or a
//          device id that a later pass masks whole was listed for review with the switch off, and is not with it on
//   numbers the same text but for token numbers: the large log, whose CloudTrail ARNs the switch holds from the learned values, so
//          their user names get their tokens later (until 1.15.5's default-engine fix the switch off left 71 of their AWS account ids
//          readable: tests/fixtures.test.js, group "1.15.5 default-engine fixes")
const EXPECTED_CORPUS = {
  kept: ['c032/all-on', 'c077/all-on', 'c167/all-on', 'c227/all-on', 'c282/all-on', 'c032/investigate', 'c077/investigate', 'c167/investigate',
    'c227/investigate', 'c282/investigate', 'seq-c032/seq-investigate', 'seq-c077/seq-investigate', 'seq-c167/seq-investigate', 'seq-c227/seq-investigate',
    'seq-c282/seq-investigate'],
  numbers: ['log/log-default', 'log/log-all-on', 'log/log-rules-pro'],
};
{
  const { cases, largeLog, VARIANTS } = require('./baseline-corpus');
  const sha = s => crypto.createHash('sha256').update(s).digest('hex').slice(0, 32);
  const ser = v => JSON.stringify(v, (k, x) => x instanceof Map ? { __map: [...x] } : x instanceof Set ? { __set: [...x] } : x);
  const cs = cases(), jobs = [];
  for (const v of VARIANTS) jobs.push({ name: v.id, variant: v, items: cs, keep: false });
  for (const vid of ['default', 'investigate']) jobs.push({ name: 'seq-' + vid, variant: VARIANTS.find(v => v.id === vid), items: cs.map(c => ({ id: 'seq-' + c.id, text: c.text })), keep: true });
  const log = largeLog();
  for (const vid of ['default', 'all-on', 'rules-pro']) jobs.push({ name: 'log-' + vid, variant: VARIANTS.find(v => v.id === vid), items: [{ id: 'log', text: log }], keep: false });
  const runAll = on => {
    const e = loadEngine(ENGINE); e.resolver(on);
    const res = new Map();
    for (const j of jobs) {
      const s = settingsFor(e, j.variant); e.reset();
      for (const it of j.items) {
        if (!j.keep) e.reset();
        const out = e.sanitize(it.text, s);
        res.set(it.id + '/' + j.name, { out, mapping: ser([...e.get('mapping')]), rest: ser({ counters: e.get('counters'), ignore: [...e.get('ignoreSet')], leftovers: e.get('watchLeftovers') }), kept: [...e.get('keptIdValues')],
          full: ser({ out, mapping: [...e.get('mapping')], counters: e.get('counters'), ignore: [...e.get('ignoreSet')], kept: [...e.get('keptIdValues')], leftovers: e.get('watchLeftovers') }) });
      }
    }
    return res;
  };
  const golden = JSON.parse(fs.readFileSync(path.join(__dirname, 'baseline', 'engine-baseline.json'), 'utf8')).corpus;
  const off = runAll(false), on = runAll(true);
  const offOk = [...off].every(([k, v]) => golden[k] === sha(v.full));
  check(`the corpus with the switch off is the baseline's, byte for byte (${off.size} runs)`, offOk);
  const differ = [...on.keys()].filter(k => on.get(k).full !== off.get(k).full);
  const why = k => {
    const a = off.get(k), b = on.get(k);
    if (a.out === b.out && a.mapping === b.mapping && a.rest === b.rest && b.kept.every(x => a.kept.includes(x)) && b.kept.length < a.kept.length) return 'kept';
    const N = t => t.replace(/\b([A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*)_\d{2,}(?!\d)/g, '$1_#');
    if (a.out !== b.out && N(a.out) === N(b.out)) return 'numbers';
    return 'other';
  };
  const got = { kept: [], numbers: [], other: [] };
  for (const k of differ) got[why(k)].push(k);
  const same = (x, y) => JSON.stringify([...x].sort()) === JSON.stringify([...y].sort());
  check(`the corpus with the switch on: ${on.size - differ.length} of ${on.size} runs identical, ${differ.length} differ`, true);
  check(`…${got.kept.length} differ only in the review queue's kept numbers (a digit run inside a hash or a device id), as recorded`, same(got.kept, EXPECTED_CORPUS.kept), `got ${got.kept.join(', ')}`);
  check(`…${got.numbers.length} differ only in token numbers (the large log's CloudTrail ARNs), as recorded`, same(got.numbers, EXPECTED_CORPUS.numbers), `got ${got.numbers.join(', ')}`);
  check('…and none differs for another reason', !got.other.length, got.other.slice(0, 8).join(', '));
}

// ---- 7. speed ----------------------------------------------------------------------------------------------------------------------
{
  const gen = require('./timing-gen');
  const e = loadEngine(ENGINE);
  const text = gen.paste('mixed', 1048576, 7);
  e.reset(); e.sanitize(gen.paste('mixed', 102400, 7), {});   // warm up
  const time = on => { let best = Infinity; for (let i = 0; i < 2; i++) { e.resolver(on); e.reset(); const t = Date.now(); e.sanitize(text, {}); best = Math.min(best, Date.now() - t); } return best; };
  const a = time(false), b = time(true);
  e.resolver(false);
  check(`a 1 MB mixed paste with the switch on in under twice the time with it off (${(a / 1000).toFixed(2)} s off, ${(b / 1000).toFixed(2)} s on, x${(b / a).toFixed(2)})`, b < 2 * a);
}

console.log(`\nTOTAL ${pass}/${pass + fail} passed`);
process.exit(fail ? 1 : 0);
