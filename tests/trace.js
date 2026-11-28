// Shows which detector created each wrong token, and that a bad value survives into the next paste.
// Usage: node trace.js <build> [--stub-chrome]. Synthetic data only.
const { openBuild, run } = require('./harness');
const CASES = [
  ['Authenticity: not verified', 'not'],
  ['Feedback from customer: legitimate.', 'legitimate'],
  ['C:\\Users\\Public\\Application Data\\Vendor', 'Data'],
  ['C:\\Program Files\\Acme Agent\\config', 'Agent'],
  ['Mutex Global\\MsWinZonesCacheCounter', 'Global'],
  ['HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion', 'NT'],
  ['C:\\Tools\\Python 3\\lib', '3'],
  ['The login URL is below.', 'URL'],
  ['To: Acme Com', 'Com'],
  ['To: ACME MDR - SOC', 'MDR'],
  ['To: Sentinel MDR', 'Sentinel'],
  ['Error AADSTS50173', 'AADSTS50173'],
  ['"id":"00000000-0000-0000-0000-000000000000"', '0000'],
  ['Ticket reference 123456782', '123456782'],
];
(async () => {
  const { browser, page } = await openBuild(process.argv[2], { stubChrome: process.argv.includes('--stub-chrome') });
  await page.evaluate(() => {
    window.__log = [];
    const orig = getToken;
    getToken = function (value) {
      const before = mapping.size, t = orig.apply(this, arguments);
      if (mapping.size > before) {
        const st = new Error().stack.split('\n').slice(2).map(l => (l.match(/at (?:Object\.)?([\w$.]+) /) || [])[1]).filter(n => n && !/^(String\.|Array\.|Map\.|replaceOutsideTokens|transformOutsideTokens|tokenFor|learnedToken|pass$|passFn$|<anonymous>)/.test(n));
        window.__log.push({ value, token: t, via: [...new Set(st)].slice(0, 3).join(' < ') });
      }
      return t;
    };
  });
  for (const [input, want] of CASES) {
    await page.evaluate(() => { window.__log = []; });
    await run(page, input);
    const log = await page.evaluate(() => window.__log);
    const hit = log.filter(l => l.value.toLowerCase().includes(want.toLowerCase()));
    console.log(JSON.stringify({ input, created: (hit.length ? hit : log).map(h => `${h.value} -> ${h.token} [${h.via}]`) }));
  }
  // Poison test: paste 1 holds the trigger, paste 2 is clean Fixture 2 text.
  console.log('--- cross-paste');
  for (const [p1, p2] of [['Authenticity: not verified', 'Reputation checks were not associated with known malicious activity.'],
                          ['HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)']]) {
    await run(page, p1);
    const r = await run(page, p2, { keep: true });
    console.log(JSON.stringify({ paste1: p1, paste2out: r.out }));
  }
  await browser.close();
})();
