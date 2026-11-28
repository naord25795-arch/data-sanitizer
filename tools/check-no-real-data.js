'use strict';
// Guard: fails when docs, tests, fixtures or release notes contain something that looks like real customer data.
// Run: node tools/check-no-real-data.js            (exit 1 when something is found; prints file:line and the rule, NEVER the text)
//      node tools/check-no-real-data.js --self-test  (proves the checks catch what they should)
//      node tools/check-no-real-data.js --hash "Some Customer"   (prints the line to add to tools/denylist.sha256)
//      node tools/check-no-real-data.js --files a.json b.json      (only these files; "allow-real-looking" is ignored)
//      node tools/check-no-real-data.js --names-only <dir>         (denylisted names only, every text file under dir: used on built releases)
// src/ always gets the names-only scan: sample logs there hold IPs and emails on purpose, but a denylisted name never passes.
// In analysis/ (the Analysis runner's results) a line can never opt out with "allow-real-looking".
// tools/pack.sh runs it before an archive is made, tests/run-all.js runs it first, so nothing real can travel unnoticed.
// The denylist holds SHA-256 hashes only: the names themselves are never written down.

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const ROOT = path.resolve(__dirname, '..');
const sha = s => crypto.createHash('sha256').update(String(s).toLowerCase()).digest('hex');

if (require.main === module && process.argv[2] === '--hash') {
  const v = process.argv[3] || '';
  if (!v) { console.log('usage: node tools/check-no-real-data.js --hash "Name"'); process.exit(2); }
  console.log(sha(v) + '   # ' + v.length + ' characters');
  process.exit(0);
}

// ---- rules -------------------------------------------------------------------------------------------------
const SAFE_IP = [/^203\.0\.113\./, /^198\.51\.100\./, /^192\.0\.2\./, /^127\./, /^0\.0\.0\.0$/, /^255\./];
const SAFE_EMAIL_DOMAIN = /(^|\.)(example|test|invalid|localhost)$|^example\.(com|net|org)$|^anthropic\.com$/i;
const IP_RE = /(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\d]|\.\d)/g;
const EMAIL_RE = /[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)/g;
const TICKET_RE = /(?<![\d.\-:/])([5-9]\d{5})(?![\d.]|:\d)/g;      // real Zendesk numbers are 6 digits and start with 5-9 today; fixtures use 1xxxxx-4xxxxx
const UUID_RE = /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi;
const WORD_RE = /[A-Za-z0-9_][A-Za-z0-9_.@-]*/g;

const hashesIn = f => { try { return new Set(fs.readFileSync(path.join(__dirname, f), 'utf8').split('\n').map(l => l.replace(/#.*/, '').trim()).filter(l => /^[0-9a-f]{64}$/.test(l))); } catch (e) { return new Set(); } };
const deny = hashesIn('denylist.sha256');
// update 129: GUIDs that are public constants of a hunting query (a Windows class, a provider's CLSID), each one looked up in a public source before it was listed.
// Only that exact value passes; every other GUID is still a finding. Add one with --hash "<guid>".
const pub = hashesIn('public-constants.sha256');

function scanText(text, onFinding, opts) {
  const lines = text.split('\n');
  const noAllow = !!(opts && opts.noAllow);
  lines.forEach((line, i) => {
    const n = i + 1;
    if (!noAllow && /allow-real-looking/.test(line)) return;
    for (const m of line.matchAll(IP_RE)) {
      const o = m.slice(1, 5).map(Number);
      if (o.some(x => x > 255)) continue;                       // version numbers like 10.0.826.23019
      if (SAFE_IP.some(re => re.test(m[0]))) continue;
      onFinding(n, 'ip-address');
    }
    for (const m of line.matchAll(EMAIL_RE)) if (!SAFE_EMAIL_DOMAIN.test(m[1])) onFinding(n, 'email-address');
    // a run of digits inside a hash is no ticket number (update 129: src/hunt-overrides.json is keyed by SHA-256)
    for (const m of line.replace(/\b[0-9a-f]{32,}\b/gi, x => ' '.repeat(x.length)).matchAll(TICKET_RE)) { if (!pub.has(sha(m[0].replace(/\D/g, '')))) onFinding(n, 'ticket-number-like'); }   // update 136: a public code in tools/public-constants.sha256 (Entra's 500121) is no ticket
    for (const m of line.matchAll(UUID_RE)) if (new Set(m[0].replace(/-/g, '').toLowerCase()).size >= 10 && !pub.has(sha(m[0]))) onFinding(n, 'real-looking-uuid');
    for (const m of line.matchAll(WORD_RE)) {
      const w = m[0].replace(/^[.\-@]+|[.\-@]+$/g, '').toLowerCase();
      if (w.length < 3) continue;
      const parts = new Set([w, ...w.split(/[.\-@_]/).filter(p => p.length >= 4)]);
      for (const p of parts) if (deny.has(sha(p))) { onFinding(n, 'denylisted-name'); break; }
    }
  });
  // two-word names ("first second") are checked as a bigram too
  lines.forEach((line, i) => {
    const w = (line.toLowerCase().match(/[a-z0-9_]+/g) || []);
    for (let k = 0; k + 1 < w.length; k++) if (deny.has(sha(w[k] + ' ' + w[k + 1]))) onFinding(i + 1, 'denylisted-name');
  });
}

function filesToScan() {
  const out = [];
  const walk = (dir, test) => {
    if (!fs.existsSync(dir)) return;
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      if (e.name === 'node_modules' || e.name === 'vendor' || e.name === '.transfer' || e.name.startsWith('.')) continue;   // update 136: tools/vendor is Microsoft's package, pinned by SHA-256 in its PIN.json
      const p = path.join(dir, e.name);
      if (e.isDirectory()) walk(p, test); else if (test(p)) out.push(p);
    }
  };
  const text = p => /\.(md|js|json|txt|sh|csv)$/i.test(p);
  walk(path.join(ROOT, 'docs'), text);
  walk(path.join(ROOT, 'tests'), text);
  walk(path.join(ROOT, 'tools'), text);
  walk(path.join(ROOT, 'analysis'), text);
  walk(path.join(ROOT, 'src'), p => /\.json$/i.test(p));   // update 129: the query pack and its overrides (the userscript itself is not scanned)
  walk(path.join(ROOT, 'releases'), p => /NOTES\.md$/i.test(p));
  ['README.md', 'CHANGELOG.md'].forEach(f => { if (fs.existsSync(path.join(ROOT, f))) out.push(path.join(ROOT, f)); });
  return out;
}

// Every text file under dir. Binary files are skipped; a name is looked for in everything a browser could serve as text.
function textFilesUnder(dir) {
  const out = [];
  const walk = d => {
    if (!fs.existsSync(d)) return;
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      if (e.name === 'node_modules' || e.name === '.DS_Store') continue;
      const p = path.join(d, e.name);
      if (e.isDirectory()) walk(p);
      else if (/\.(html?|js|mjs|map|css|md|txt|json|webmanifest|xml|svg|csv)$/i.test(e.name) || e.name === '_headers') out.push(p);
    }
  };
  walk(dir);
  return out;
}
function namesOnly(files, base) {
  const res = [];
  for (const f of files) {
    const seen = new Set();
    scanText(fs.readFileSync(f, 'utf8'), (n, rule) => { if (rule === 'denylisted-name' && !seen.has(n)) { seen.add(n); res.push(path.relative(base, f) + ':' + n + '  denylisted-name'); } }, { noAllow: true });
  }
  return res;
}

// ---- self-test ---------------------------------------------------------------------------------------------
function selfTest() {
  const found = text => { const r = []; scanText(text, (n, rule) => r.push(rule)); return r; };
  const fails = [];
  const expect = (name, text, rule) => { const r = found(text); if (rule ? !r.includes(rule) : r.length) fails.push(name + ' -> ' + JSON.stringify(r)); };
  expect('private ip', 'host ' + ['192', '168', '1', '20'].join('.'), 'ip-address');
  expect('public ip', 'from ' + ['8', '8', '4', '4'].join('.'), 'ip-address');
  expect('doc ip is fine', 'from 203.0.113.50 and 198.51.100.7', null);
  expect('version is not an ip', 'FxVersion/10.0.826.23019', null);
  expect('email', 'mail ' + 'jane' + '@' + 'corp' + '.com', 'email-address');
  expect('example email is fine', 'mail jane@acme.example', null);
  expect('ticket number', 'see #' + '7' + '54111', 'ticket-number-like');
  expect('fixture number is fine', 'see #264312 and 165 requests', null);
  expect('timestamp is fine', 'at 2026-10-21T04:23:30Z', null);
  expect('real uuid', 'tenant 3f2a9c1e-5b7d-4e8a-9c21-7d4e5f6a8b90', 'real-looking-uuid'); // allow-real-looking
  expect('fake uuid is fine', 'app 11111111-aaaa-4bbb-8ccc-000000000001', null);
  {
    // a listed public constant passes, the GUID next to it does not
    const probe = '3f2a9c1e-5b7d-4e8a-9c21-7d4e5f6a8b91'; // allow-real-looking
    pub.add(sha(probe));
    expect('listed public constant', 'clsid ' + probe, null);
    pub.delete(sha(probe));
    expect('the same GUID, not listed', 'clsid ' + probe, 'real-looking-uuid');
  }
  if (deny.size) {
    // the denylist itself must work: hash a probe word, check it is caught, then check an unrelated word is not
    const probe = 'zzprobe' + 'name';
    deny.add(sha(probe));
    expect('denylisted word', 'customer ' + probe + ' opened', 'denylisted-name');
    deny.delete(sha(probe));
  }
  if (fails.length) { console.log('check-no-real-data self-test FAILED:\n  ' + fails.join('\n  ')); process.exit(1); }
  console.log('check-no-real-data self-test: ok (' + deny.size + ' denylisted names)');
}

module.exports = { scanText, sha, deny };
if (require.main !== module) return;
if (process.argv[2] === '--self-test') { selfTest(); process.exit(0); }

// ---- run ---------------------------------------------------------------------------------------------------
if (process.argv[2] === '--names-only') {
  const dir = path.resolve(process.argv[3] || '.');
  const hits = namesOnly(textFilesUnder(dir), dir);
  hits.slice(0, 60).forEach(x => console.log('  ✗ ' + x));
  console.log(`check-no-real-data --names-only: ${hits.length} findings`);
  process.exit(hits.length ? 1 : 0);
}
const only = process.argv[2] === '--files' ? process.argv.slice(3).map(f => path.resolve(f)) : null;
if (!only) selfTest();
const findings = [];
const ANALYSIS = path.join(ROOT, 'analysis') + path.sep;
for (const f of only || filesToScan()) {
  let t; try { t = fs.readFileSync(f, 'utf8'); } catch (e) { findings.push(path.relative(ROOT, f) + ':0  unreadable'); continue; }
  const seen = new Set();
  scanText(t, (n, rule) => { const k = n + rule; if (!seen.has(k)) { seen.add(k); findings.push(path.relative(ROOT, f) + ':' + n + '  ' + rule); } }, { noAllow: !!only || f.startsWith(ANALYSIS) });
}
if (!only) findings.push(...namesOnly(textFilesUnder(path.join(ROOT, 'src')), ROOT));
findings.slice(0, 60).forEach(x => console.log('  ✗ ' + x));
if (findings.length > 60) console.log('  … and ' + (findings.length - 60) + ' more');
console.log(`check-no-real-data: ${findings.length} findings` + (deny.size ? '' : ' (no denylist loaded)'));
if (findings.length) {
  console.log('  Replace each with a placeholder (Customer A, svc-admin-1, <ip-1>, #T01) or a made-up value. Text is not printed on purpose.');
  process.exitCode = 1;
}
