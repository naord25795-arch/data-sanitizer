#!/usr/bin/env node
'use strict';
// The visible safety net (release R11c of docs/ROADMAP.md, 1.14.12), in a real page:
//   1. after each run the leak banner lists likely misses (findLikelyMisses(), read from the output text only): a name-like
//      pair, a host next to an IP or named like a server, the local part of an email, a word after a user, host or account
//      label, a long number after an ID label, an organization or a place where one usually stands;
//   2. it stays quiet on clean text (decoys, prose, queries, tables of labels, tokens only), and leaves out the values the
//      analyst keeps readable (the allowlist, "keep for this case");
//   3. each item has Locate and "Mask everywhere", which adds the value to the Watch List with its category and sanitizes
//      again; the layer itself never masks anything; the free plan's Watch List limit holds; "Redact all" shows only for
//      groups it can fix; the usage counts of the banner send what they sent before (scanLeaks(out, { misses: false }));
//   4. a large file's preview lists them too, and Mask everywhere masks the value in its copy.
// Synthetic data only (fictional names and organizations, documentation IPs, example domains).
//   node tests/leak-banner.test.js [build.html]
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

async function open(browser, init = {}) {
  const ctx = await browser.newContext({ acceptDownloads: true, serviceWorkers: 'block' });
  await ctx.addInitScript(init => {
    try {
      const seed = Object.assign({ sanitizer_onboarded_v1: '1', sanitizer_trial_end_note: '1', sanitizer_install_prompt_seen_v1: '1', sanitizer_tips_off: '1', sanitizer_tip_select_v1: '1' }, init);
      for (const [k, v] of Object.entries(seed)) if (localStorage.getItem(k) === null) localStorage.setItem(k, v);
    } catch (e) {}
  }, init);
  const page = await ctx.newPage();
  const errors = [];
  page.on('pageerror', e => errors.push(String(e)));
  await page.setViewportSize({ width: 1400, height: 900 });
  await page.goto(URL);
  await page.waitForFunction(() => typeof sanitize === 'function');
  await page.evaluate(() => { _orgNudgeShown = true; });   // the empty-Watch-List nudge would cover the toasts checked below
  return { ctx, page, errors };
}
const EXPIRED_TRIAL = { sanitizer_trial_v1: JSON.stringify({ start: Date.now() - 30 * DAY }) };
async function paste(page, text) {
  await page.evaluate(t => { document.getElementById('rawInput').value = t; }, text);
  await page.click('#btnSanitize');
  await page.waitForFunction(() => document.getElementById('outputArea').value.trim().length > 0);
}
// What the banner lists for an output text: [{ label, prefix, values, miss }].
const scan = (page, text, opts) => page.evaluate(([t, o]) => scanLeaks(t, o), [text, opts || null]);
const listed = (found, value) => found.find(f => f.values.includes(value));
const openList = async page => { if (!(await page.$eval('#leakBanner .lk-detail', e => !e.hidden))) await page.click('#leakBanner .lk-toggle'); };

// ---- 1. Likely misses, one per shape (output text as the engine leaves it: tokens where it masked) ----------------------
const SHAPES = [
  // [what, output text, value, label, prefix]
  ['a name before its address', 'Clicked by: May Kovalenko <USER_05>', 'May Kovalenko', 'likely name', 'NAME'],
  ['a name before an escaped address in an HTML cell', '<tr><td>Recipient</td><td>Joy Roe &lt;USER_01&gt;</td></tr>', 'Joy Roe', 'likely name', 'NAME'],
  ['a name in a To line after the organization', 'To: ORG_01 - NAME_01, ORG_01 - Joy Roe, ORG_01 - SOC', 'Joy Roe', 'likely name', 'NAME'],
  ['a name in a JSON name field', '      "assignedTo": "Guy Dupont",', 'Guy Dupont', 'likely name', 'NAME'],
  ['a first name after a first-name label', 'Given Name\tKsenia', 'Ksenia', 'likely name', 'NAME'],
  ['a first name after a greeting', 'Hi Ksenia,\nThe sign-in was blocked.', 'Ksenia', 'likely name', 'NAME'],
  ['an everyday-word first name with a surname, in prose', 'The on-call task was handed to Art Zhou yesterday.', 'Art Zhou', 'likely name', 'NAME'],
  ['a pair before a reporting verb', 'Anke Iyer from GEO_01 reported that HOST_01 was slow.', 'Anke Iyer', 'likely name', 'NAME'],
  ['a known first name after "ask"', 'Please ask Ksenia to reset the password for USER_03.', 'Ksenia', 'likely name', 'NAME'],
  ['a name off the lists after "ask"', 'Please ask Deepika to reset the password for USER_03.', 'Deepika', 'likely name', 'NAME'],
  ['the half of a name next to a person token', 'To: ORG_01 - NAME_06 Kowalski, ORG_01 - SOC', 'Kowalski', 'likely name', 'NAME'],
  ['a name tag', 'Tags: pm_may_wisniewski soc_t1', 'may_wisniewski', 'likely name', 'NAME'],
  ['a name line after a closing', 'Thanks,\nMay Sharma', 'May Sharma', 'likely name', 'NAME'],
  ['a name glued to a Runner button', 'Fourth Coffee - May SharmaCopy as close note', 'May Sharma', 'likely name', 'NAME'],
  ['a host after a host label in an HTML cell', '<tr><td>Device</td><td>lab-box</td></tr></table>', 'lab-box', 'likely host', 'HOST'],
  ['a hyphenated host next to an IP', 'ts=2026-11-07T10:01:00Z process=regsvr32.exe reception-pc 203.0.113.174', 'reception-pc', 'likely host', 'HOST'],
  ['a host next to an IP token', 'Workstation lab-box (IP_INT_01) was isolated.', 'lab-box', 'likely host', 'HOST'],
  ['a host named like a server, in prose', 'The account USER_01 logged in to treyr3srv195 at 10:42.', 'treyr3srv195', 'likely host', 'HOST'],
  ['a host after "session to"', 'and opened a session to dc02.', 'dc02', 'likely host', 'HOST'],
  ['a host in a KQL comparison', '| where DeviceDetail.displayName == "bluey3srv182"', 'bluey3srv182', 'likely host', 'HOST'],
  ['a host after schtasks /s', 'schtasks /create /s lucer5srv034 /u DOMAIN_01\\USER_03 /p SECRET_01 /tn "Update"', 'lucer5srv034', 'likely host', 'HOST'],
  // Review round 2: host names in Title Case, in strong places, and a role word with a number.
  ['a host in Title Case beside an IP', 'Reception-PC 203.0.113.174', 'Reception-PC', 'likely host', 'HOST'],
  ['a host in Title Case in a Device cell', '<tr><td>Device</td><td>Lab-Box-07</td></tr>', 'Lab-Box-07', 'likely host', 'HOST'],
  ['a host in an escaped HTML cell', '&lt;td&gt;Device&lt;/td&gt;&lt;td&gt;Lab-Box-08&lt;/td&gt;', 'Lab-Box-08', 'likely host', 'HOST'],
  ['a host in Title Case in a KQL comparison', '| where DeviceName == "Sales-PC-03"', 'Sales-PC-03', 'likely host', 'HOST'],
  ['a host in Title Case after schtasks /s', 'schtasks /create /s Fin-Srv-02 /tn "Update"', 'Fin-Srv-02', 'likely host', 'HOST'],
  ['a host in Title Case after "logged in to"', 'The account USER_01 logged in to Fin-Srv-03 at 10:42.', 'Fin-Srv-03', 'likely host', 'HOST'],
  ['an everyday word with a number after "session to"', 'and opened a session to gate-02.', 'gate-02', 'likely host', 'HOST'],
  ['the local part of an email', 'Requester: jroe@DOMAIN_01', 'jroe', 'likely account', 'USER'],
  ['the local part of a URL-encoded email', 'GET /api?email=jroe%40DOMAIN_02 HTTP/1.1', 'jroe', 'likely account', 'USER'],
  ['a word after a user label', 'User: jroe\nStatus: Failed', 'jroe', 'likely account', 'USER'],
  ['a word after an account label in JSON', '{"AccountName": "adm-novak", "Type": "account"}', 'adm-novak', 'likely account', 'USER'],
  ['an account after "sign-in for"', 'Subject: RE: [ORG_01 MDR] Incident #152485 - Suspicious sign-in for s.shani', 's.shani', 'likely account', 'USER'],
  ['an account-shaped entity name in a JSON export', '{"Name": "zhou27", "UPNSuffix": "DOMAIN_01"}', 'zhou27', 'likely account', 'USER'],
  ['a plain entity name beside an account key', '{"Name": "rachelc", "UPNSuffix": "DOMAIN_01"}', 'rachelc', 'likely account', 'USER'],
  ['a first.last account', '        "Name": "omar.cohen",', 'omar.cohen', 'likely account', 'USER'],
  ['a long number after an ID label', 'ID number: 123456780', '123456780', 'likely ID number', 'SSN'],
  ['a long number after a passport label', 'Passport number: 24681357', '24681357', 'likely ID number', 'SSN'],
  ['an organization in an integration tag', 'Tags: pm_NAME_05 soc_t1 cohowinery_integration', 'cohowinery', 'likely organization', 'ORG'],
  ['a company after a job title in a signature', 'Sales Representative | Margie Travel', 'Margie Travel', 'likely organization', 'ORG'],
  ['a company after a job title, no separator', 'Payroll Specialist Trey Research Italy', 'Trey Research', 'likely organization', 'ORG'],
  ['an organization before "helpdesk"', 'The task was handed to NAME_02 at the VanArsdel helpdesk.', 'VanArsdel', 'likely organization', 'ORG'],
  ['an organization before a person token', 'Trey Research - NAME_01Copy as close note', 'Trey Research', 'likely organization', 'ORG'],
  ['a place before "office"', 'the sign-in was me, from the Elmwood office.', 'Elmwood', 'likely place', 'GEO'],
  ['a place after "from" and before "reported"', 'NAME_02 from Brookside reported that HOST_01 was slow.', 'Brookside', 'likely place', 'GEO'],
  ['a site in a requester parenthesis', 'ORG_01 - NAME_01 (ORG_01-Munich)', 'Munich', 'likely place', 'GEO'],
];

// ---- 2. Clean text: nothing new is listed ----------------------------------------------------------------------------
const QUIET = [
  'Reputation checks were not associated with known malicious activity.',
  'Microsoft Defender for Endpoint detected suspicious PowerShell activity on the device. Review the process tree.',
  'DeviceProcessEvents\n| where FileName =~ "powershell.exe" and ProcessCommandLine has "-enc"\n| summarize count() by DeviceName, AccountName',
  'Get-ADUser -Filter * -Properties LastLogonDate | Select-Object Name, SamAccountName',
  'Hi team,\nPlease find below the summary. We blocked the sender and reset the password.\nBest regards,\nSOC Team',
  'Hello team,\nHi All, see below. Dear Customer, your ticket was updated.',
  'Alert: Impossible travel activity\nSeverity: Medium\nStatus: New\nCategory: Initial Access\nMITRE: T1078 Valid Accounts',
  'User: SYSTEM\nAccount Name: -\nLogon Type: 3\nWorkstation Name: -\nProcess Name: C:\\Windows\\System32\\svchost.exe',
  'Device: iPhone\nDevice: Windows 10\nHost: N/A\nComputer: localhost\nUser: Unknown',
  'Server: Microsoft-IIS/10.0\nContent-Type: text/html; charset=utf-8\nX-Powered-By: ASP.NET',
  'The attacker used Mimikatz and Rubeus, then moved laterally with PsExec and WMI. Contact Microsoft support if needed.',
  'The VPN gateway at 203.0.113.10 rejected the connection. TLSv1.2 handshake failed. IPv4 203.0.113.11 was blocked by rule 198.51.100.7.',
  'Mark the incident as resolved. Will update the ticket tomorrow. May need to escalate. Grant Access was removed.',
  'Update KB5034441 failed on build 22631. Upgrade to Office365 and Win11. log4j2 CVE-2021-44228. Use the result01 and news24 feeds.',
  '<tr><td>Status</td><td>Resolved</td></tr><tr><td>Device</td><td>HOST_01</td></tr><tr><td>User</td><td>USER_01</td></tr>',
  'The sign-in for USER_02 was successful. Logon for USER_03 failed. Authentication for the account was blocked.',
  'In the Main office and the Head office, the Security team reviewed the alerts.',
  'ID: 4625\nEvent ID number: 4625\nProcess ID: 1234\nTicket ID: 123456',
  'e.target.value = document.cookie; console.log(window.location); s.length > 0',
  'TimeGenerated\tUpn\tInitUpn\tTargetUpn\tOperationName',
  'Description: The following properties of this sign-in are unfamiliar for the given user: UserAgent, Country, ASN.',
  'Microsoft Defender for Endpoint | on-call',
  '2026-11-07T10:00:00Z\tHOST_01\tDOMAIN_01\\USER_01\trundll32.exe\t-NoP -W Hidden -enc LpCdm6yPqEKStVGaNwEfEy3G\t192.0.2.206',
  'user-info\t192.0.2.40\t200\ntoken-refresh\t192.0.2.41\t200\nmobile-phone\t192.0.2.42\tSafari',
  'Please reset the credentials of the affected user account.reset their credentials and revoke sessions.',
  'The user flew to GEO_01 yesterday. Use Get-ADUser with -Identity to look an account up.',
  'Tags: pm_release_notes soc_t1',
  'Hazel Sandstorm and Ruby Sleet are actors.',
  '{"name": "Suspicious sign-in", "displayName": "Microsoft Graph", "assignedTo": "SOC Tier 1"}',
  '"Name": "powershell.exe", "Name": "rundll32", "Name": "system.diagnostics"',
  '{"User":"IIS APPPOOL\\\\DefaultAppPool"}',
  'Escalated to T2. Assigned to SOC T2 group. Handed to the on-call engineer. Reported by the customer.',
  'שלום, המשתמש דיווח על הודעת פישינג. נא לאפס סיסמה.',
  // Review round 1 of 1.14.12, each listed by the reviewed build. A single everyday word is never listed (Mask everywhere on
  // "May" would mask the verb in every later paste):
  'Hi May,\nThe sign-in was blocked.',
  'Given Name\tMay\nThanks,\nMay',
  'Hi Will,\nHi Art,\nHi Summer,',
  'NAME_02 from Harbor reported that HOST_01 was slow.',
  // Field names and events beside an IP; a domain kept readable on purpose (External domains off, rule 5):
  'src_ip 203.0.113.5 dst_ip 198.51.100.7 dst_port 443 action allowed',
  '2026-11-07 10:00:01 brute-force 203.0.113.9 blocked\n2026-11-07 10:00:02 port-scan 198.51.100.23 blocked\n2026-11-07 10:00:03 geo-blocked 203.0.113.14 denied',
  'Tor-exit 198.51.100.1 and c2-server 203.0.113.66 were observed. aes256-cts 203.0.113.11 tls1_3 198.51.100.11',
  'host=update-check.example.io\nHost: login-verify-portal.example\n| Remote host | update-check.example |',
  // Products:
  'Installed MySQL80 and PostgreSQL14 on the box. The MSSQL15 instance was patched.',
  'connected to Wi-Fi then signed in to Office-365 and logged in to Okta-SSO.',
  '<tr><td>Device</td><td>Windows-Server</td></tr><tr><td>Computer</td><td>Microsoft-Edge</td></tr>',
  'Device: iPad Pro\nDevice: Galaxy-S23\nComputer: MacBook-Air',
  'Your DocuSign invoice is ready. Please review the QuickBooks invoice and the PayPal invoice attached.',
  'Ask Copilot to explain the KQL query. Please ask Claude to summarize the incident. Contact Proofpoint about the quarantine.',
  // Ticket fields and titles:
  'Analyst | Tier 2\nEscalation Engineer | Pending\nSecurity Engineer | On-call',
  'NAME_01 (ORG_01-Remote) and NAME_02 (ORG_02-Contractor) and NAME_03 (Contoso-Temp)',
  'Account lockout policy applied. Lockout duration 30.',
  'Alert: Suspicious sign-in from Tor exit node',
  'Cortex XSIAM · Possible Brute Force · Incident #ID_REF_01\nCortex XSIAM · Emotet · Incident #ID_REF_02',
  // Review round 2: field names beside an IP, and defanged indicators (the engine leaves them whole).
  'src_host 203.0.113.5 dst_host 198.51.100.7 src_ip 203.0.113.6 user_name 198.51.100.8',
  'Host: login-verify-portal[.]example\ndhost=evil-portal[.]example\nRemote host: update-check[.]example\nHost: hxxps://phish-host-01/login',
  // Review round 3: other ways to defang a dot.
  'Host: evil-portal[dot]example\nHost: evil-portal(.)example\nHost: evil-portal{.}example\nHost: evil-portal(dot)example',
];

async function shapes(browser) {
  console.log('1. Likely misses, one per shape');
  const { ctx, page, errors } = await open(browser);
  for (const [what, text, value, label, prefix] of SHAPES) {
    const found = await scan(page, text);
    const g = listed(found, value);
    check(what + ': "' + value + '" as ' + prefix, !!g && g.label === label && g.prefix === prefix, found.map(f => f.label + ' ' + f.prefix + ': ' + f.values.join(' | ')));
  }
  console.log('2. Clean text stays quiet');
  for (const text of QUIET) {
    const found = (await scan(page, text)).filter(f => f.miss || f.label === 'likely name');
    check('quiet: ' + text.replace(/\s+/g, ' ').slice(0, 70), found.length === 0, found.map(f => f.label + ': ' + f.values.join(' | ')));
  }
  // A value the analyst keeps readable is never listed: the allowlist, and "keep for this case".
  {
    const r = await page.evaluate(() => {
      const al = document.getElementById('allowList'), had = al.value;
      al.value = 'Ksenia'; mapping = new Map(); counters = {}; ignoreSet = new Set();
      const o = sanitize('Please ask Ksenia to reset the password.');
      const a = scanLeaks(o).some(f => f.values.includes('Ksenia'));
      al.value = had; rebuildAllowSet();
      ignoreSet.add('treyr3srv195');
      const b = scanLeaks('The account USER_01 logged in to treyr3srv195 at 10:42.').some(f => f.values.includes('treyr3srv195'));
      ignoreSet.delete('treyr3srv195');
      return { a, b };
    });
    check('a value on the allowlist is not listed', r.a === false, r);
    check('a value kept for this case is not listed', r.b === false, r);
  }
  // The usage counts of the banner (Telemetry) read the scan without the likely misses: what they sent before 1.14.12.
  {
    const r = await page.evaluate(() => ({ with: scanLeaks('the sign-in was me, from the Elmwood office.').length, without: scanLeaks('the sign-in was me, from the Elmwood office.', { misses: false }).length,
      src: String(renderLeakBanner).includes('misses: false') }));
    check('scanLeaks(out, { misses: false }) leaves the likely misses out', r.with === 1 && r.without === 0, r);
    check('the banner\'s usage count reads the scan without them', r.src, r);
  }
  // This layer never masks anything by itself: the scan leaves the output, the mapping and the Watch List as they were.
  {
    const r = await page.evaluate(() => {
      mapping = new Map(); counters = {}; ignoreSet = new Set();
      const o = sanitize('Please ask Ksenia to reset the password for jane.roe@contoso.example. The sign-in was from the Elmwood office.');
      const before = JSON.stringify([...mapping]), wl = document.getElementById('customTerms').value;
      const f = scanLeaks(o);
      return { listed: f.reduce((n, g) => n + g.values.length, 0), same: JSON.stringify([...mapping]) === before && document.getElementById('customTerms').value === wl };
    });
    check('the scan masks nothing: mapping and Watch List unchanged', r.listed >= 2 && r.same, r);
  }
  // Rare input stays fast (review round 1: 50,000 tabs on one line took 1.5 s, 8,000 entity names in one JSON object 1.3 s).
  {
    const ms = await page.evaluate(() => {
      const time = t => { const a = performance.now(); scanLeaks(t); return performance.now() - a; };
      scanLeaks('warm up');
      return { tabs: Math.round(time('ok' + '\t'.repeat(50000) + 'done')), json: Math.round(time('{' + Array.from({ length: 8000 }, () => '"Name": "abc"').join(', ') + '}')) };
    });
    check('50,000 tabs on one line and 8,000 entity names in one JSON object scan in under 0.6 s each', ms.tabs < 600 && ms.json < 600, ms);
  }
  check('shapes: no page errors', errors.length === 0, errors);
  await ctx.close();
}

async function banner(browser) {
  console.log('3. The banner: Locate and Mask everywhere');
  const { ctx, page, errors } = await open(browser);   // a new browser: the trial starts on the first sanitize (Pro)
  const INPUT = 'Please ask Ksenia to reset the password.\nThe account was used from the Elmwood office.';
  await paste(page, INPUT);
  await page.waitForFunction(() => !document.getElementById('leakBanner').hidden);
  const top = await page.$eval('#leakBanner .lk-msg', e => e.textContent);
  check('the banner names the likely misses', /1 likely name/.test(top) && /1 likely place/.test(top), top);
  check('no "Redact all" (1.15.28: Mask selected, after a question)', await page.$$eval('#leakBanner .lk-fix', b => b.length === 0));
  check('the sanitize toast says so too, not "safe to paste"', await page.$eval('#toast', e => /2 possible leaks: check the list/.test(e.textContent) && !/safe to paste/.test(e.textContent)), await page.$eval('#toast', e => e.textContent));
  check('the summary says possible leaks, not "Safe to paste"', await page.$eval('#detectSummary', e => /possible leak/.test(e.textContent) && !/Safe to paste/.test(e.textContent)), await page.$eval('#detectSummary', e => e.textContent));
  await page.click('#leakBanner .lk-toggle');
  const items = await page.$$eval('#leakBanner .lk-pair', ps => ps.map(p => ({ loc: !!p.querySelector('.lk-locate'), val: (p.querySelector('.lk-val') || {}).textContent, mask: (p.querySelector('.lk-mask') || {}).textContent })));
  check('each item: Locate, the value, Mask everywhere', items.length === 2 && items.every(i => i.loc && i.val && i.mask === 'Mask everywhere'), items);
  check('in the preview a value locates; in the banner it masks (both kept as they were)', await page.evaluate(() => { const a = leakItem('x', 'HOST', () => {}, () => {}, 'preview'), b = leakItem('x', 'HOST', () => {}, () => {}, 'output'); return !!a.querySelector('.fp-locate') && !a.querySelector('.lk-locate') && !!b.querySelector('.lk-locate') && !!b.querySelector('.lk-val'); }));
  // Locate: the value is selected in the output.
  await page.click('#leakBanner .lk-pair:has(.lk-val:text-is("Elmwood")) .lk-locate');
  const sel = await page.evaluate(() => outputArea.value.slice(outputArea.selectionStart, outputArea.selectionEnd));
  check('Locate selects the value in the output', sel === 'Elmwood', sel);
  check('a click on the value locates it (1.15.28: it masked it before)', await page.$eval('#leakBanner .lk-val', e => /Locate/.test(e.title) && !/everywhere/.test(e.title)));
  // Mask everywhere.
  await page.click('#leakBanner .lk-pair:has(.lk-val:text-is("Ksenia")) .lk-mask');
  await page.waitForFunction(() => !/Ksenia/.test(document.getElementById('outputArea').value));
  const after = await page.evaluate(() => ({ out: outputArea.value, terms: document.getElementById('customTerms').value, tok: (mapping.get('ksenia') || {}).token,
    banner: scanLeaks(outputArea.value).map(f => f.values.join('|')).join(','), toast: document.getElementById('toast').textContent }));
  check('Mask everywhere adds "Ksenia = NAME" to the Watch List', /^Ksenia = NAME$/m.test(after.terms), after.terms);
  check('…and sanitizes again: the value is a NAME token', /^NAME_\d+$/.test(after.tok || '') && after.out.includes(after.tok), after);
  check('…and the banner no longer lists it; the place is still listed', !/Ksenia/.test(after.banner) && /Elmwood/.test(after.banner), after.banner);
  check('…and says so', /Masked "Ksenia" everywhere as NAME/.test(after.toast), after.toast);
  check('the list stays open after Mask everywhere', await page.$eval('#leakBanner .lk-detail', e => !e.hidden));
  await page.click('#leakBanner .lk-pair:has(.lk-val:text-is("Elmwood")) .lk-mask');
  await page.waitForFunction(() => leakListed === 0);
  check('the last one masked: nothing left to review and the summary says "Safe to paste"', await page.$eval('#detectSummary', e => /Safe to paste/.test(e.textContent)), await page.$eval('#detectSummary', e => e.textContent));
  check('a later paste with the same value gets the same token (the Watch List)', await page.evaluate(() => { const t = mapping.get('elmwood').token; return sanitize('Office: the Elmwood office again').includes(t); }));
  // Mask everywhere on a host (before 1.15.28 a click on the value did this).
  await paste(page, 'Please ask Ksenia to reset it. The account logged in to treyr3srv195 at 10:42.');
  if (!(await page.$eval('#leakBanner .lk-detail', e => !e.hidden))) await page.click('#leakBanner .lk-toggle');
  await page.click('#leakBanner .lk-pair:has(.lk-val:text-is("treyr3srv195")) .lk-mask');
  await page.waitForFunction(() => !/treyr3srv195/.test(document.getElementById('outputArea').value));
  check('Mask everywhere adds "treyr3srv195 = HOST" and masks it', await page.evaluate(() => /^treyr3srv195 = HOST$/m.test(document.getElementById('customTerms').value)));
  // Locate goes to the value as a whole word, not to a longer word that holds it (review round 1).
  await paste(page, 'The Northgateway team called back.\nThe sign-in was me, from the Northgate office.');
  if (!(await page.$eval('#leakBanner .lk-detail', e => !e.hidden))) await page.click('#leakBanner .lk-toggle');
  await page.click('#leakBanner .lk-pair:has(.lk-val:text-is("Northgate")) .lk-locate');
  const whole = await page.evaluate(() => ({ at: outputArea.selectionStart, want: outputArea.value.indexOf('Northgate office') }));
  check('Locate selects the whole word, not the start of "Northgateway"', whole.at === whole.want && whole.want > 0, whole);
  // A likely ID number is Locate only: a one-way value is never saved (rule 3; review round 1 of 1.14.12).
  await paste(page, 'ID number: 123456780');
  if (!(await page.$eval('#leakBanner .lk-detail', e => !e.hidden))) await page.click('#leakBanner .lk-toggle');
  const idItem = await page.$eval('#leakBanner', e => { const p = [...e.querySelectorAll('.lk-pair')].find(x => /123456780/.test(x.textContent)); return p ? { mask: !!p.querySelector('.lk-mask'), note: /never saved/.test(e.textContent) } : null; });
  check('a likely ID number: no Mask everywhere, and a note says it is never saved', !!idItem && !idItem.mask && idItem.note, idItem);
  let asked = '';
  const onDialog = d => { asked = d.message(); d.dismiss(); };
  page.on('dialog', onDialog);
  await page.click('#leakBanner .lk-val:text-is("123456780")');
  await page.waitForTimeout(200);
  const idAfter = await page.evaluate(() => ({ sel: outputArea.value.slice(outputArea.selectionStart, outputArea.selectionEnd), terms: document.getElementById('customTerms').value }));
  check('…a click on it locates it and saves nothing', !asked && idAfter.sel === '123456780' && !/123456780/.test(idAfter.terms), { asked, idAfter });
  check('…and the Watch List refuses a one-way value even when asked directly', await page.evaluate(() => addLeakToWatchList('123456780', 'SSN') === false && !/123456780/.test(document.getElementById('customTerms').value)));
  // The older "secret/key" group: Mask everywhere saves the key, after a question.
  await page.evaluate(() => { document.getElementById('optSecret').checked = false; document.getElementById('optEntropy').checked = false; });
  await paste(page, 'aws_access_key_id = AKIAEXAMPLE000000001');
  if (!(await page.$eval('#leakBanner .lk-detail', e => !e.hidden))) await page.click('#leakBanner .lk-toggle');
  asked = '';
  await page.click('#leakBanner .lk-pair:has(.lk-val:text-is("AKIAEXAMPLE000000001")) .lk-mask');
  await page.waitForTimeout(200);
  page.off('dialog', onDialog);
  check('a key of the "secret/key" group: Mask everywhere asks first; Cancel saves nothing', /secret/.test(asked) && await page.evaluate(() => !/AKIAEXAMPLE/.test(document.getElementById('customTerms').value)), asked);
  await page.evaluate(() => { document.getElementById('optSecret').checked = true; document.getElementById('optEntropy').checked = true; });
  // 1.15.28: no "Redact all" for any group; a readable address (the email detector off) is listed with Mask everywhere.
  await page.evaluate(() => { document.getElementById('optEmail').checked = false; });
  await paste(page, 'Contact jane.roe@contoso.example about it.');
  await openList(page);
  check('a readable address: listed with Mask everywhere, and no "Redact all"', await page.$eval('#leakBanner', e => /jane\.roe@contoso\.example/.test(e.textContent) && !e.querySelector('.lk-fix') && !!e.querySelector('.lk-mask')));
  await page.evaluate(() => { document.getElementById('optEmail').checked = true; });
  check('banner: no page errors', errors.length === 0, errors);
  await ctx.close();
}

async function freeLimit(browser) {
  console.log('4. The free plan\'s Watch List limit holds');
  const FIVE = 'Alpha = ORG\nBravo = ORG\nCharlie = ORG\nDelta = ORG\nEcho = ORG';
  const { ctx, page, errors } = await open(browser, EXPIRED_TRIAL);
  await page.evaluate(t => { document.getElementById('customTerms').value = t; renderWatch(); }, FIVE);
  check('free plan, 5 terms', await page.evaluate(() => !isPro && watchTermCount() === 5), await page.evaluate(() => ({ isPro, n: watchTermCount() })));
  await paste(page, 'Please ask Ksenia to reset the password.');
  await page.click('#leakBanner .lk-toggle');
  await page.click('#leakBanner .lk-pair:has(.lk-val:text-is("Ksenia")) .lk-mask');
  await page.waitForTimeout(300);
  const r = await page.evaluate(() => ({ modal: !document.getElementById('upgradeModal').hidden, n: watchTermCount(), out: outputArea.value }));
  check('at the limit, Mask everywhere opens the upgrade offer and adds nothing', r.modal && r.n === 5 && /Ksenia/.test(r.out), r);
  await page.evaluate(() => closeUpgrade());
  await page.evaluate(() => { const ta = document.getElementById('customTerms'); ta.value = ta.value.split('\n').slice(0, 4).join('\n'); renderWatch(); });
  await page.click('#leakBanner .lk-pair:has(.lk-val:text-is("Ksenia")) .lk-mask');
  await page.waitForFunction(() => !/Ksenia/.test(document.getElementById('outputArea').value));
  check('under the limit, it adds the term (the 5th)', await page.evaluate(() => watchTermCount() === 5 && /^Ksenia = NAME$/m.test(document.getElementById('customTerms').value)));
  check('free limit: no page errors', errors.length === 0, errors);
  await ctx.close();
}

async function preview(browser) {
  console.log('5. A large file\'s preview lists them, and Mask everywhere masks the copy');
  const { ctx, page, errors } = await open(browser);
  // Over HL_MAX_CHARS: a note column that names a site the way a mail body does, from row 1500 on, so in both chunks of the
  // scan (row 0 holds a longer word with the site's name in it).
  const rows = Array.from({ length: 3000 }, (_, i) => `2026-11-07T10:${String(i % 60).padStart(2, '0')}:00Z,ws-fin-${String(i % 40).padStart(2, '0')},${i >= 1500 ? 'the sign-in was me from the Elmwood office' : i === 0 ? 'Elmwoodvale team note' : 'synthetic padding text for the large file test'} line ${i}`);
  const csv = 'Timestamp,Computer,Note\n' + rows.join('\n');
  await page.setInputFiles('#fileInput', { name: 'big.csv', mimeType: 'text/csv', buffer: Buffer.from(csv, 'utf8') });
  await page.waitForFunction(() => !document.getElementById('filePreview').hidden, null, { timeout: 30000 });
  await page.waitForFunction(() => /Possible leaks|No likely leak/.test(document.getElementById('fpLeaks').textContent) && !/Checking/.test(document.getElementById('fpLeaks').textContent), null, { timeout: 30000 });
  const leaks = await page.$eval('#fpLeaks', e => e.textContent);
  check('the preview lists the likely place', /likely place/.test(leaks) && /Elmwood/.test(leaks), leaks.slice(0, 300));
  check('the count is of distinct values over the chunks: 1 likely place in both chunks, not 2 (review round 1)', /\b1 likely place\b/.test(leaks) && !/\b2 likely places\b/.test(leaks), leaks.slice(0, 200));
  const pair = await page.$eval('#fpLeaks', e => { const p = [...e.querySelectorAll('.lk-pair')].find(x => /Elmwood/.test(x.textContent)); return p ? { loc: !!p.querySelector('.fp-locate'), mask: (p.querySelector('.lk-mask') || {}).textContent } : null; });
  check('each item: the value (Locate) and Mask everywhere', !!pair && pair.loc && pair.mask === 'Mask everywhere', pair);
  // Locate goes to the value as a whole word: line 1502 (row 1500), not the "Elmwoodvale" of line 2 (review round 1).
  await page.evaluate(() => { const p = [...document.querySelectorAll('#fpLeaks .lk-pair')].find(x => /Elmwood/.test(x.textContent)); p.querySelector('.fp-locate').click(); });
  const hit = await page.evaluate(() => filePreview.hit && { line: filePreview.hit.line, mark: (document.querySelector('#fpWindow mark.fp-hit') || {}).textContent });
  check('Locate in the preview finds the whole word, not a longer word', !!hit && hit.line === 1501 && hit.mark === 'Elmwood', hit);
  await page.evaluate(() => { const p = [...document.querySelectorAll('#fpLeaks .lk-pair')].find(x => /Elmwood/.test(x.textContent)); p.querySelector('.lk-mask').click(); });
  await page.waitForFunction(() => filePreview && !/Elmwood office/.test(filePreview.out), null, { timeout: 20000 });
  const r = await page.evaluate(() => ({ terms: document.getElementById('customTerms').value, tok: (mapping.get('elmwood') || {}).token, n: (filePreview.out.match(/GEO_\d+ office/g) || []).length, longer: /Elmwoodvale/.test(filePreview.out) }));
  check('Mask everywhere in the preview: into the Watch List, masked in the copy with its token, a longer word left', /^Elmwood = GEO$/m.test(r.terms) && /^GEO_\d+$/.test(r.tok || '') && r.n === 1500 && r.longer, r);
  await page.waitForFunction(() => !document.getElementById('fpDownload').disabled, null, { timeout: 30000 });
  check('the copy is checked again and the download is ready', await page.$eval('#fpLeaks', e => !/Elmwood\b/.test(e.textContent)));
  check('preview: no page errors', errors.length === 0, errors);
  await ctx.close();
}

// ---- 6. The review panel (1.15.28, Naor, 7 Dec 2026): no change on a stray click, Undo, "Not a leak", less noise --------------
// Synthetic data only. The short Watch List terms "IR" and "ON" stand for an analyst's short customer code.
const rowValues = page => page.$$eval('#leakBanner .lk-detail .lk-pair', ps => ps.map(p => (p.querySelector('.lk-val') || {}).textContent));
async function review(browser) {
  console.log('6. The review panel: Not a leak, Undo, Mask selected, less noise');
  const { ctx, page, errors } = await open(browser);
  // a. Partial watch-term matches: a short term inside an ordinary word is no leak; written in capitals, glued, it still is.
  await page.evaluate(() => { document.getElementById('customTerms').value = 'IR = ORG\nON = ORG'; renderWatch(); });
  await paste(page, 'First responder checked the stairs.\nDatos personales del usuario.\nEscalated to the IRsoc queue and the ONcall rota.');
  const partial = await page.evaluate(() => (scanLeaks(outputArea.value).find(f => f.label === 'partial watch-term match') || { values: [] }).values);
  check('a short term inside an ordinary word is not listed (First, stairs, personales)', !partial.some(v => /^(?:First|stairs|personales)$/i.test(v)), partial);
  check('…a short term in capitals glued to a word still is (IRsoc, ONcall)', partial.includes('IRsoc') && partial.includes('ONcall'), partial);
  await page.evaluate(() => { document.getElementById('allowList').value = 'IRsoc'; rebuildAllowSet(); });
  const partial2 = await page.evaluate(() => (scanLeaks(outputArea.value).find(f => f.label === 'partial watch-term match') || { values: [] }).values);
  check('…and a value on the allowlist is not listed', !partial2.includes('IRsoc') && partial2.includes('ONcall'), partial2);
  await page.evaluate(() => { document.getElementById('allowList').value = ''; rebuildAllowSet(); document.getElementById('customTerms').value = ''; renderWatch(); });

  // b. The rows: the value locates, the line it is on, Mask everywhere and Not a leak; no "Redact all".
  const INPUT = 'Please ask Ksenia to reset the password.\nThe account was used from the Elmwood office.';
  await paste(page, INPUT);
  await openList(page);
  const rows = await page.$$eval('#leakBanner .lk-detail .lk-pair', ps => ps.map(p => ({ val: (p.querySelector('.lk-val') || {}).textContent, ctx: (p.querySelector('.lk-ctx') || {}).textContent,
    mask: !!p.querySelector('.lk-mask'), nl: !!p.querySelector('.lk-notleak'), sel: !!p.querySelector('input.lk-sel') })));
  check('each row: the value, its line, a checkbox, Mask everywhere and Not a leak', rows.length === 2 && rows.every(r => r.mask && r.nl && r.sel) && /Elmwood office/.test(rows.find(r => r.val === 'Elmwood').ctx), rows);
  check('no "Redact all" button any more', await page.$$eval('#leakBanner .lk-fix', b => b.length === 0));
  const out0 = await page.evaluate(() => outputArea.value);
  await page.click('#leakBanner .lk-val:text-is("Elmwood")');
  const sel = await page.evaluate(() => ({ s: outputArea.value.slice(outputArea.selectionStart, outputArea.selectionEnd), out: outputArea.value, terms: document.getElementById('customTerms').value }));
  check('a click on the value only locates it: nothing saved, the output unchanged', sel.s === 'Elmwood' && sel.out === out0 && !/Elmwood/.test(sel.terms), sel);

  // c. Mask everywhere: the row stays where it was, done, with Undo; Undo takes the term out and the value is readable again.
  const order0 = await rowValues(page);
  await page.click('#leakBanner .lk-pair:has(.lk-val:text-is("' + order0[0] + '")) .lk-mask');
  await page.waitForFunction(v => !new RegExp('\\b' + v + '\\b').test(document.getElementById('outputArea').value), order0[0]);
  await openList(page);
  const order1 = await rowValues(page);
  const done = await page.$eval('#leakBanner .lk-detail .lk-pair', p => ({ done: p.classList.contains('lk-done'), undo: !!p.querySelector('.lk-undo'), text: p.textContent }));
  check('after Mask everywhere the rows keep their order, the masked one done in place with Undo', JSON.stringify(order1) === JSON.stringify(order0) && done.done && done.undo, { order0, order1, done });
  check('…the toast offers Undo', await page.$eval('#toast', e => !!e.querySelector('.t-action') && /Undo/.test(e.textContent)));
  check('…the headline counts only what is left to review', await page.$eval('#leakBanner .lk-msg', e => /\b1 likely/.test(e.textContent) && !/\b2 /.test(e.textContent)), await page.$eval('#leakBanner .lk-msg', e => e.textContent));
  await page.click('#leakBanner .lk-detail .lk-pair .lk-undo');
  await page.waitForFunction(v => new RegExp('\\b' + v + '\\b').test(document.getElementById('outputArea').value), order0[0]);
  const und = await page.evaluate(v => ({ terms: document.getElementById('customTerms').value, listed: scanLeaks(outputArea.value).some(f => f.values.includes(v)) }), order0[0]);
  check('Undo: the term leaves the Watch List, the value is readable and listed again', !new RegExp(order0[0]).test(und.terms) && und.listed, und);

  // d. Not a leak: the output does not change, the value is no longer listed, here or in a later paste, and it is kept in its own list.
  await openList(page);
  const outB = await page.evaluate(() => outputArea.value);
  await page.click('#leakBanner .lk-pair:has(.lk-val:text-is("Elmwood")) .lk-notleak');
  await page.waitForTimeout(150);
  const nl = await page.evaluate(() => ({ out: outputArea.value, listed: scanLeaks(outputArea.value).some(f => f.values.includes('Elmwood')),
    stored: JSON.parse(localStorage.getItem('sanitizer_notleak_v1') || 'null'), terms: document.getElementById('customTerms').value, allow: document.getElementById('allowList').value }));
  check('Not a leak: the output is unchanged and nothing goes to the Watch List or the allowlist', nl.out === outB && !/Elmwood/.test(nl.terms) && !/Elmwood/.test(nl.allow), nl);
  check('…the value is no longer listed', !nl.listed);
  check('…it is saved in its own list with its category, time and source', !!nl.stored && nl.stored.v === 1 && nl.stored.items.length === 1 && nl.stored.items[0].value === 'Elmwood'
    && nl.stored.items[0].label === 'likely place' && nl.stored.items[0].at > 0 && nl.stored.items[0].src === 'leak panel', nl.stored);
  check('…its row is done in place with Undo', await page.$eval('#leakBanner .lk-pair:has(.lk-val:text-is("Elmwood"))', p => p.classList.contains('lk-done') && !!p.querySelector('.lk-undo')));
  await paste(page, 'Second paste: the Elmwood office again, ask Ksenia.');
  check('a later paste: the value is still not listed', await page.evaluate(() => !scanLeaks(outputArea.value).some(f => f.values.includes('Elmwood')) && scanLeaks(outputArea.value).some(f => f.values.includes('Ksenia'))));
  // The list tab: what was marked, with Remove.
  await openList(page);
  await page.click('#leakBanner .lk-tab[data-tab="notleak"]');
  const tab = await page.$eval('#leakBanner .lk-nl-list', e => e.textContent);
  check('the "Not a leak" tab lists it with its category', /Elmwood/.test(tab) && /likely place/.test(tab), tab);
  await page.click('#leakBanner .lk-nl-list .lk-nl-remove');
  await page.waitForTimeout(150);
  check('Remove there: it is listed again and gone from storage', await page.evaluate(() => scanLeaks(outputArea.value).some(f => f.values.includes('Elmwood'))
    && JSON.parse(localStorage.getItem('sanitizer_notleak_v1')).items.length === 0));
  // Remember on this browser off: kept for this tab only, and the stored list is removed.
  await page.evaluate(() => { const c = document.getElementById('chkRemember'); c.checked = false; c.dispatchEvent(new Event('change')); });
  await page.evaluate(() => markNotLeak('Elmwood', 'likely place'));
  check('with Remember off: honoured in this tab, nothing stored', await page.evaluate(() => !scanLeaks(outputArea.value).some(f => f.values.includes('Elmwood')) && localStorage.getItem('sanitizer_notleak_v1') === null));
  await page.evaluate(() => { const c = document.getElementById('chkRemember'); c.checked = true; c.dispatchEvent(new Event('change')); unmarkNotLeak('Elmwood'); });

  // e. Mask selected: nothing selected, nothing to do; a selection asks first and lists what will happen; Cancel changes nothing.
  await paste(page, INPUT);
  await openList(page);
  check('"Mask selected" is off until a value is ticked', await page.$eval('#leakBanner .lk-masksel', b => b.disabled));
  await page.check('#leakBanner .lk-pair:has(.lk-val:text-is("Ksenia")) input.lk-sel');
  await page.check('#leakBanner .lk-pair:has(.lk-val:text-is("Elmwood")) input.lk-sel');
  check('…ticking two turns it on, with the count', await page.$eval('#leakBanner .lk-masksel', b => !b.disabled && /\(2\)/.test(b.textContent)));
  const outC = await page.evaluate(() => outputArea.value);
  await page.click('#leakBanner .lk-masksel');
  const conf = await page.$eval('#leakBanner .lk-confirm', e => e.textContent);
  check('…a click asks first, naming each value and its category, and changes nothing yet', /Ksenia/.test(conf) && /NAME/.test(conf) && /Elmwood/.test(conf) && /GEO/.test(conf)
    && await page.evaluate(o => outputArea.value === o && !/Ksenia|Elmwood/.test(document.getElementById('customTerms').value), outC), conf);
  await page.click('#leakBanner .lk-confirm .lk-confirm-no');
  check('…Cancel: nothing changed', await page.evaluate(o => outputArea.value === o && !document.querySelector('#leakBanner .lk-confirm'), outC));
  await page.click('#leakBanner .lk-masksel');
  await page.click('#leakBanner .lk-confirm .lk-confirm-yes');
  await page.waitForFunction(() => !/Ksenia|Elmwood/.test(document.getElementById('outputArea').value));
  check('…confirmed: both go to the Watch List and are masked', await page.evaluate(() => /^Ksenia = NAME$/m.test(document.getElementById('customTerms').value) && /^Elmwood = GEO$/m.test(document.getElementById('customTerms').value)));
  await page.click('#toast .t-action');
  await page.waitForFunction(() => /Ksenia/.test(document.getElementById('outputArea').value) && /Elmwood/.test(document.getElementById('outputArea').value));
  check('…Undo in the toast takes both back', await page.evaluate(() => !/Ksenia|Elmwood/.test(document.getElementById('customTerms').value)));

  // e2. Review round 1: Undo puts back the custom-terms option Mask everywhere turned on, and a Watch List line in its place.
  await page.evaluate(() => { document.getElementById('customTerms').value = 'Alpha = ORG\nKsenia = GEO\nBravo = ORG'; renderWatch(); document.getElementById('optCustom').checked = false; });
  await paste(page, INPUT);
  await openList(page);
  await page.click('#leakBanner .lk-pair:has(.lk-val:text-is("Ksenia")) .lk-mask');
  await page.waitForFunction(() => !/Ksenia/.test(document.getElementById('outputArea').value));
  await page.click('#leakBanner .lk-pair:has(.lk-val:text-is("Ksenia")) .lk-undo');
  await page.waitForFunction(() => /Ksenia/.test(document.getElementById('outputArea').value));
  const back = await page.evaluate(() => ({ terms: document.getElementById('customTerms').value, custom: document.getElementById('optCustom').checked }));
  check('Undo: the Watch List is as it was, line in place, and the custom-terms option off again', back.terms === 'Alpha = ORG\nKsenia = GEO\nBravo = ORG' && back.custom === false, back);
  await page.evaluate(() => { document.getElementById('customTerms').value = ''; renderWatch(); document.getElementById('optCustom').checked = true; });

  // f. Hide for this paste changes nothing; a one-way value has no checkbox and no Not a leak (it is never saved).
  const outD = await page.evaluate(() => outputArea.value);
  check('the button says "Hide for this paste"', /Hide for this paste/.test(await page.$eval('#leakBanner .lk-x', e => e.textContent)));
  await page.click('#leakBanner .lk-x');
  check('"Hide for this paste" hides the panel and changes nothing', await page.evaluate(o => document.getElementById('leakBanner').hidden && outputArea.value === o, outD));
  check('…and it stays hidden through a redraw of the same paste (review round 1)', await page.evaluate(() => { renderLeakBanner(); return document.getElementById('leakBanner').hidden; }));
  await paste(page, 'ID number: 123456780');
  await openList(page);
  const idRow = await page.$eval('#leakBanner', e => { const p = [...e.querySelectorAll('.lk-pair')].find(x => /123456780/.test(x.textContent)); return p ? { sel: !!p.querySelector('.lk-sel'), nl: !!p.querySelector('.lk-notleak'), mask: !!p.querySelector('.lk-mask') } : null; });
  check('a likely ID number: no checkbox, no Mask everywhere, no Not a leak', !!idRow && !idRow.sel && !idRow.nl && !idRow.mask, idRow);
  check('review: no page errors', errors.length === 0, errors);
  await ctx.close();
}

(async () => {
  const srv = await serveBuild(file);
  URL = srv.url;
  const browser = await chromium.launch();
  try {
    await shapes(browser);
    await banner(browser);
    await freeLimit(browser);
    await preview(browser);
    await review(browser);
  } catch (e) {
    fail++; console.log('  FAIL crashed: ' + (e && e.stack || e));
  } finally {
    await browser.close();
    await srv.close();
  }
  console.log(`\nTOTAL ${pass}/${pass + fail} pass, ${fail} fail`);
  process.exit(fail ? 1 : 0);
})();
