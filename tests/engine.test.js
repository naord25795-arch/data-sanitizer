#!/usr/bin/env node
/* ============================================================================
 * Data Sanitizer — detection-engine regression tests
 *
 *   node engine.test.js
 *
 * Loads the real app (../src/pwa/app/index.html) in headless Chromium and
 * runs sanitize() against a corpus of cases. Each case asserts:
 *   redact: substrings that MUST NOT survive in the output (leak = fail)
 *   keep:   substrings that MUST survive untouched (over-redaction = fail)
 *   token:  optional — a token prefix that must appear (e.g. "SECRET_")
 *
 * Add a case here every time you add/adjust a pattern. Green = safe to ship.
 * ========================================================================== */
const path = require('path');
const { chromium } = require('playwright');

const APP = 'file://' + path.resolve(__dirname, '../src/pwa/app/index.html');

// Options overrides per case (checkbox id -> checked). External IPs are OFF by
// default in the app; turn them on where a case needs them.
const cases = [
  // ---- Secrets ----
  { name:'password= value', input:'login password=Hunter2Winter ok',
    redact:['Hunter2Winter'], keep:['password='], token:'SECRET_' },
  { name:'OpenAI/Anthropic sk- key', input:'api_key=sk-ant-api03-AbCdEf123456XyZ789ghijk',
    redact:['sk-ant-api03-AbCdEf123456XyZ789ghijk'], token:'SECRET_' },
  { name:'AWS access key id', input:'AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE',
    redact:['AKIAIOSFODNN7EXAMPLE'], token:'SECRET_' },
  { name:'GitHub token', input:'ghp_16C7e42F292c6912E7710c838347Ae178B4a here', // allow-real-looking
    redact:['ghp_16C7e42F292c6912E7710c838347Ae178B4a'], token:'SECRET_' }, // allow-real-looking
  { name:'Google API key', input:'key AIzaSyD3aBcDeFgHiJkLmNoPqRsTuVwXyZ12345',
    redact:['AIzaSyD3aBcDeFgHiJkLmNoPqRsTuVwXyZ12345'], token:'SECRET_' },
  { name:'JWT', input:'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.KfAbC123DefGhI',
    redact:['eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.KfAbC123DefGhI'], keep:['Bearer'], token:'SECRET_' },
  { name:'connection-string password', input:'DB="postgres://svc:P@ssw0rd!x@db-01:5432/app"',
    redact:['P@ssw0rd!x'], token:'SECRET_' },
  { name:'private key block', input:'-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKC\n-----END RSA PRIVATE KEY-----',
    redact:['MIIEpAIBAAKC'], token:'SECRET_' },
  { name:'client_secret', input:'client_secret=GOCSPX-Ab12Cd34Ef56Gh78Ij90Kl',
    redact:['GOCSPX-Ab12Cd34Ef56Gh78Ij90Kl'], token:'SECRET_' },

  // ---- High-entropy catch-all ----
  { name:'unknown random key', input:'token=Zx9Kp2Qw7Rn4Ts6Vy1Bc8Df3Gh5Jk0Lm',
    redact:['Zx9Kp2Qw7Rn4Ts6Vy1Bc8Df3Gh5Jk0Lm'], token:'SECRET_' },
  { name:'readable config name kept', input:'this_is_a_long_config_setting_name=on',
    keep:['this_is_a_long_config_setting_name'] },
  { name:'git sha kept', input:'commit 5f3a2b1c9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a done',
    keep:['5f3a2b1c9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a'] },
  { name:'long plain word kept', input:'supercalifragilisticexpialidocious',
    keep:['supercalifragilisticexpialidocious'] },

  // ---- Payment / national id ----
  { name:'valid card (Luhn)', input:'card 4111 1111 1111 1111 exp',
    redact:['4111 1111 1111 1111','4111111111111111'], token:'CARD_' },
  { name:'invalid 16-digit kept', input:'order 1234 5678 9012 3456 ref',
    keep:['1234 5678 9012 3456'] },
  { name:'US SSN', input:'ssn 123-45-6789 on file',
    redact:['123-45-6789'], token:'SSN_' },

  // ---- Cloud ----
  { name:'AWS ARN', input:'role arn:aws:iam::123456789012:user/deploy-bot active',
    redact:['arn:aws:iam::123456789012:user/deploy-bot','123456789012'], token:'CLOUD_' },
  { name:'EC2 instance id', input:'instance i-0abcd1234ef567890 running', // allow-real-looking
    redact:['i-0abcd1234ef567890'], token:'CLOUD_' }, // allow-real-looking

  // ---- IPv4 ----
  { name:'internal IPv4', input:'src=10.20.5.44 dst=192.168.1.1', // allow-real-looking
    redact:['10.20.5.44','192.168.1.1'], token:'IP_INT_' }, // allow-real-looking
  { name:'external IPv4 kept by default (IOC)', input:'dst=45.133.1.77', // allow-real-looking
    keep:['45.133.1.77'] }, // allow-real-looking
  { name:'external IPv4 redacted when enabled', input:'dst=45.133.1.77', // allow-real-looking
    opts:{optIpExt:true}, redact:['45.133.1.77'], token:'IP_EXT_' }, // allow-real-looking

  // ---- IPv6 ----
  { name:'link-local IPv6', input:'ll fe80::1ff:fe23:4567:890a scope',
    redact:['fe80::1ff:fe23:4567:890a'], token:'IP6_INT_' },
  { name:'ULA IPv6', input:'addr fd12:3456:789a:1::1 up',
    redact:['fd12:3456:789a:1::1'], token:'IP6_INT_' },
  { name:'global IPv6 redacted when external enabled', input:'peer 2001:db8:85a3::8a2e:370:7334',
    opts:{optIpExt:true}, redact:['2001:db8:85a3::8a2e:370:7334'], token:'IP6_EXT_' },

  // ---- Identity ----
  { name:'GUID', input:'tenantId=9188040d-6c67-4c5b-b112-36a304b66dad', // allow-real-looking
    redact:['9188040d-6c67-4c5b-b112-36a304b66dad'], token:'GUID_' }, // allow-real-looking
  { name:'MAC', input:'mac=00:1A:2B:3C:4D:5E',
    redact:['00:1A:2B:3C:4D:5E'], token:'MAC_' },
  { name:'SID', input:'sid=S-1-5-21-3623811015-3361044348-30300820-1013',
    redact:['S-1-5-21-3623811015-3361044348-30300820-1013'], token:'SID_' },
  { name:'email', input:'user jsmith@contoso.com signed in', // allow-real-looking
    redact:['jsmith@contoso.com'], token:'USER_' }, // allow-real-looking
  { name:'domain\\user', input:'account=CONTOSO\\jsmith logon',
    redact:['CONTOSO\\jsmith'], token:'USER_' },
  { name:'FQDN', input:'server corp.contoso.com reached',
    redact:['corp.contoso.com'], token:'DOMAIN_' },

  // ---- Must-not-break (over-redaction guards) ----
  { name:'Windows path kept', input:'ran C:\\WINDOWS\\System32\\WScript.exe now',
    keep:['C:\\WINDOWS\\System32\\WScript.exe'] },
  { name:'boolean value kept', input:'feature enabled=true verified=false',
    keep:['enabled=true','verified=false'] },
  { name:'public DNS kept', input:'resolver 8.8.8.8 fallback', // allow-real-looking
    keep:['8.8.8.8'] }, // allow-real-looking

  // ---- Determinism ----
  { name:'same value -> same token', input:'a=10.0.0.5 b=10.0.0.5', // allow-real-looking
    check:(out)=>{ const m=out.match(/IP_INT_\d+/g)||[]; return m.length===2 && m[0]===m[1]; } },
];

(async () => {
  const browser = await chromium.launch();
  const page = await browser.newPage();
  const pageErrors = [];
  page.on('pageerror', e => pageErrors.push(e.message));
  await page.goto(APP);
  await page.waitForSelector('#rawInput');

  let pass = 0, fail = 0;
  const failures = [];

  for (const c of cases) {
    const res = await page.evaluate(({ input, opts }) => {  // eslint-disable-line
      // reset state + options for isolation
      try { if (typeof resetCase === 'function') resetCase(); } catch (e) {}
      const setAll = (v) => document.querySelectorAll('.options-grid input[type=checkbox]').forEach(cb => {});
      // default: leave options as their HTML defaults, then apply per-case overrides
      if (opts) for (const id in opts) { const el = document.getElementById(id); if (el) el.checked = opts[id]; }
      const out = sanitize(input);
      // restore option defaults we may have changed
      if (opts) for (const id in opts) { const el = document.getElementById(id); if (el) el.checked = (id!=='optIpExt'); }
      return out;
    }, { input: c.input, opts: c.opts });

    const problems = [];
    for (const r of (c.redact || [])) if (res.includes(r)) problems.push(`leaked "${r}"`);
    for (const k of (c.keep || []))  if (!res.includes(k)) problems.push(`lost "${k}"`);
    if (c.token && !res.includes(c.token)) problems.push(`missing token ${c.token}`);
    if (c.check && !c.check(res)) problems.push(`custom check failed`);

    if (problems.length) { fail++; failures.push({ name:c.name, problems, out:res }); }
    else { pass++; }
  }

  await browser.close();

  console.log(`\n  Data Sanitizer — engine tests\n`);
  for (const f of failures) {
    console.log(`  ✗ ${f.name}`);
    f.problems.forEach(p => console.log(`      - ${p}`));
    console.log(`      output: ${JSON.stringify(f.out).slice(0,160)}`);
  }
  if (pageErrors.length) {
    console.log(`\n  ⚠ page errors:`);
    pageErrors.forEach(e => console.log(`      - ${e}`));
  }
  console.log(`\n  ${pass}/${pass+fail} passed${fail?`, ${fail} FAILED`:''}.\n`);
  process.exit(fail || pageErrors.length ? 1 : 0);
})();
