'use strict';
// The benchmark's generator (release R9, 1.14.6): synthetic texts in the shapes Naor works with, each carrying its
// ground truth. Nothing is stored: the same seed gives the same texts on every machine. docs/TESTS.md, "Benchmark".
//
//   cases(seed, n)  n cases; each case is one customer (people, accounts, hosts, domains, ids, secrets) and two pastes
//                   of different shapes, sanitized one after the other in the same case, as an analyst does
//   SHAPES          the shapes, by name; each takes a case and returns pieces
//
// A text is built from pieces (render() joins them and records where each one sits):
//   'plain text'       structure: labels and template words. Must stay readable
//   V(cat, text, o)    a sensitive value with its expected category (NAME, ORG, USER, EMAIL, HOST, DOMAIN, IP, GUID,
//                      SID, SECRET, ID_REF, GEO, PHONE, CARD, SSN, IBAN, CLOUD), its entity (o.ent: every spelling of
//                      one person, account, host… shares one) and where it sits (o.at, used to group misses)
//   D(kind, text)      a decoy: must come back byte for byte (Fixture 2 lines, buttons, schema names, IOCs…)
//   N(text)            neutral: not scored either way (job titles, departments, attacker domains the default settings
//                      tokenize on purpose, sign-in IPs that External IPs keeps readable)
//   J(obj), CSVJ(obj)  a JSON value (or a JSON value inside a CSV cell): checked to still parse after sanitizing
//   L(...pieces)       a link: checked to keep its shape
//
// The real-data guard's rules hold for every generated value (tools/check-no-real-data.js): IPv4 only from the
// documentation ranges, emails only on example domains, no six-digit number that starts with 5 to 9, GUIDs with fewer
// than ten distinct hex digits. tests/benchmark.js runs the guard on every generated text.
// One exception since release R10 (1.14.7, Naor's decision of 7 Nov 2026): internal IPs (RFC 1918, category IP_INT) are
// measured. They are made at run time from numbers, from a second random stream of the case (so the other values stay
// the same), and are never written in a file: this file holds no IP-shaped literal of them, the guard check of a text
// skips them (guardCleanPaste), and tests/benchmark.js masks them in everything it prints or writes.

const { rng } = require('./baseline-corpus');
const { scanText } = require('../tools/check-no-real-data.js');

// ---- pieces -------------------------------------------------------------------------------------------------
const V = (cat, text, o) => ({ k: 'v', cat, text: String(text), ent: (o && o.ent) || cat + ':' + String(text).toLowerCase(), at: (o && o.at) || '', sub: o && o.sub, first: o && o.first });
const D = (kind, text) => ({ k: 'd', kind, text: String(text) });
const N = text => ({ k: 'n', text: String(text) });
const G = (group, pieces) => ({ k: 'g', group, pieces });
const L = (...pieces) => G('link', pieces);
const C = (...pieces) => ({ k: 'c', pieces });            // a JSON string made of several pieces
function T(strings, ...vals) { const out = []; strings.forEach((s, i) => { if (s) out.push(s); if (i < vals.length) out.push(vals[i]); }); return out; }
const isPiece = p => p && typeof p === 'object' && (p.k === 'v' || p.k === 'd' || p.k === 'n');

function flat(p, out) {
  out = out || [];
  if (p == null || p === false) return out;
  if (typeof p === 'string' || typeof p === 'number') { out.push(String(p)); return out; }
  if (Array.isArray(p)) { p.forEach(x => flat(x, out)); return out; }
  if (p.k === 'g' || p.k === 'c') return flat(p.pieces, out);
  out.push(p); return out;
}
const mapText = (p, fn) => typeof p === 'string' ? fn(p) : Object.assign({}, p, { text: fn(p.text) });
const jsonEsc = s => JSON.stringify(s).slice(1, -1);
// JSON with pieces as string values. A value that is itself pieces (C(...), or a nested J()) is written as one string.
function J(v, indent) {
  const out = [];
  const ser = (x, depth) => {
    const nl = indent ? '\n' + ' '.repeat(indent * (depth + 1)) : '', end = indent ? '\n' + ' '.repeat(indent * depth) : '';
    if (isPiece(x)) { out.push('"', mapText(x, jsonEsc), '"'); return; }
    if (x && x.k === 'c' || x && x.k === 'g') { out.push('"'); flat(x).forEach(p => out.push(mapText(p, jsonEsc))); out.push('"'); return; }
    if (typeof x === 'string') { out.push(JSON.stringify(x)); return; }
    if (x === null || typeof x === 'number' || typeof x === 'boolean') { out.push(String(x)); return; }
    if (Array.isArray(x)) { out.push('['); x.forEach((y, i) => { if (i) out.push(','); out.push(nl); ser(y, depth + 1); }); if (x.length) out.push(end); out.push(']'); return; }
    const keys = Object.keys(x);
    out.push('{'); keys.forEach((k, i) => { if (i) out.push(','); out.push(nl, JSON.stringify(k) + (indent ? ': ' : ':')); ser(x[k], depth + 1); }); if (keys.length) out.push(end); out.push('}');
  };
  ser(v, 0);
  return G('json', out);
}
// A JSON value inside one CSV cell: every quote doubled, the cell in quotes.
function CSVJ(v) { const inner = flat(J(v)).map(p => mapText(p, s => s.replace(/"/g, '""'))); return G('csvjson', ['"', ...inner, '"']); }

function render(pieces) {
  let text = '';
  const spans = [], groups = [];
  const walk = p => {
    if (p == null || p === false) return;
    if (typeof p === 'string' || typeof p === 'number') { text += p; return; }
    if (Array.isArray(p)) { p.forEach(walk); return; }
    if (p.k === 'g') { const s = text.length; walk(p.pieces); groups.push({ group: p.group, start: s, end: text.length }); return; }
    if (p.k === 'c') { walk(p.pieces); return; }
    const s = text.length; text += p.text; spans.push(Object.assign({}, p, { start: s, end: text.length }));
  };
  walk(pieces);
  return { text, spans, groups };
}

// ---- random values ------------------------------------------------------------------------------------------
const guardClean = s => { let bad = false; scanText(String(s), () => { bad = true; }, { noAllow: true }); return !bad; };
function kit(r) {
  const int = (a, b) => a + Math.floor(r() * (b - a + 1));
  const pick = a => a[Math.floor(r() * a.length)];
  const chance = p => r() < p;
  const shuffle = a => { a = a.slice(); for (let i = a.length - 1; i > 0; i--) { const j = Math.floor(r() * (i + 1)); [a[i], a[j]] = [a[j], a[i]]; } return a; };
  const pad = (n, w) => String(n).padStart(w, '0');
  const clean = fn => { for (let i = 0; i < 60; i++) { const v = fn(); if (guardClean(v)) return v; } throw new Error('benchmark-gen: no guard-clean value'); };
  const from = (set, n) => { let s = ''; for (let i = 0; i < n; i++) s += set[int(0, set.length - 1)]; return s; };
  const hex = n => clean(() => from('0123456789abcdef', n));
  const alnum = (n, set) => clean(() => from(set || 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789', n));
  const digits = n => clean(() => int(1, 4) + from('0123456789', n - 1));   // never 5-9 first: the guard's ticket rule
  // At most 9 distinct hex digits, so the guard never reads it as a real GUID.
  const guid = () => clean(() => { const al = shuffle('0123456789abcdef'.split('')).slice(0, 7); const f = n => from(al, n);
    return [f(8), f(4), '4' + f(3), pick(['8', '9', 'a', 'b']) + f(3), f(12)].join('-'); });
  const docIp = () => pick(['203.0.113.', '198.51.100.', '192.0.2.']) + int(2, 254);
  const luhn = body => { let s = 0, alt = true; for (let i = body.length - 1; i >= 0; i--) { let n = +body[i]; if (alt) { n *= 2; if (n > 9) n -= 9; } s += n; alt = !alt; } return body + ((10 - s % 10) % 10); };
  const ilId = () => clean(() => { const b = int(1, 4) + from('0123456789', 7); let s = 0; for (let i = 0; i < 8; i++) { let n = +b[i] * (i % 2 ? 2 : 1); if (n > 9) n -= 9; s += n; } return b + ((10 - s % 10) % 10); });
  return { int, pick, chance, shuffle, pad, clean, from, hex, alnum, digits, guid, docIp, luhn, ilId, r };
}

// ---- pools (all invented or Microsoft's fictitious names) ---------------------------------------------------
// First names by origin. "word": names that are also everyday words (the engine needs more evidence for them).
const FIRST = {
  en: ['Dana', 'Jane', 'John', 'Paul', 'Claire', 'Ian', 'Laura', 'Kevin', 'Emily', 'Rachel', 'Steven', 'Megan', 'Owen', 'Fiona'],
  he: ['Yael', 'Noa', 'Omer', 'Lior', 'Tamar', 'Itai', 'Shira', 'Eitan', 'Hadas', 'Nimrod', 'Avishai', 'Reut', 'Tzipora', 'Yehuda', 'Ofek', 'Liat'],
  ar: ['Karim', 'Omar', 'Layla', 'Yousef', 'Rania', 'Tarek', 'Samir', 'Nadia', 'Amira', 'Bilal', 'Hiba', 'Wael'],
  ru: ['Dmitri', 'Olga', 'Sergei', 'Natalia', 'Yevgeny', 'Svetlana', 'Pavel', 'Irina', 'Anatoly', 'Ksenia'],
  de: ['Lukas', 'Petra', 'Jürgen', 'Anke', 'Matthias', 'Sabine', 'Florian', 'Katrin', 'Dieter', 'Ute'],
  fr: ['Hélène', 'Mathieu', 'Céline', 'Benoît', 'Aurélie', 'Guillaume', 'Solène', 'Thibault'],
  es: ['Javier', 'Lucía', 'Rodrigo', 'Inês', 'Joaquim', 'Mariana', 'Alejandro', 'Paloma'],
  pl: ['Krzysztof', 'Agnieszka', 'Wojciech', 'Małgorzata', 'Bartosz', 'Zofia'],
  in: ['Ravi', 'Priya', 'Arjun', 'Ananya', 'Vikram', 'Deepika', 'Sanjay', 'Kavya'],
  cjk: ['Wei', 'Mei', 'Jun', 'Haruto', 'Yuki', 'Kenji', 'Xiaoming', 'Aiko', 'Hiroshi', 'Lan'],
  word: ['Will', 'Mark', 'Rose', 'Guy', 'May', 'Hope', 'Grace', 'Bill', 'Faith', 'Joy', 'Frank', 'Dawn', 'Rich', 'Art'],
};
const ORIGIN_LABEL = { en: 'English', he: 'Hebrew, Latin letters', 'he-script': 'Hebrew letters', ar: 'Arabic', ru: 'Russian', de: 'German', fr: 'French', es: 'Spanish or Portuguese',
  pl: 'Polish', in: 'Indian', cjk: 'Chinese or Japanese', word: 'also an everyday word' };
const ORIGIN_WEIGHTS = [['en', 3], ['he', 4], ['ar', 2], ['ru', 2], ['de', 2], ['fr', 2], ['es', 1], ['pl', 1], ['in', 2], ['cjk', 2], ['word', 2]];
const LAST = ['Roe', 'Levi', 'Cohen', 'Brenner', 'Haddad', 'Lindqvist', 'Dupont', 'Keller', 'Okafor', 'Tanaka', 'Silva', 'Novak', 'Mizrahi',
  'Peretz', 'Biton', 'Kovalenko', 'Ivanova', 'Schneider', 'Moreau', 'Fernández', 'Kowalski', 'Sharma', 'Iyer', 'Nakamura', 'Zhou', 'Shani',
  'Katz', 'Avraham', 'Abergil', 'Dahan', 'Friedman', 'Hoffmann', 'Lefebvre', 'Romero', 'Wiśniewski', 'Reddy', 'Kobayashi', 'Chen',
  'Mansour', 'Khalil', 'Petrov', 'Sokolova', 'Weber', 'Girard', 'Ortega', 'Nowak', 'Menon', 'Watanabe', 'Lindgren', 'Ashkenazi'];
const LAST_WORD = ['Stone', 'Rivers', 'Baker', 'Young', 'Wood'];
const HEB = [['דנה', 'dana'], ['יעל', 'yael'], ['נועה', 'noa'], ['אורי', 'uri'], ['משה', 'moshe'], ['תמר', 'tamar'], ['איתי', 'itai'], ['שירה', 'shira']];
const HEB_LAST = [['לוי', 'levi'], ['כהן', 'cohen'], ['מזרחי', 'mizrahi'], ['פרץ', 'peretz'], ['ביטון', 'biton'], ['אברהם', 'avraham']];
const HEB_CITIES = ['חיפה', 'תל אביב', 'ירושלים', 'באר שבע', 'אשדוד', 'נתניה', 'רחובות'];
// Customers: one word or several, with a legal suffix sometimes.
const ORGS = ['Contoso', 'Fabrikam', 'Northwind', 'Tailspin', 'Woodgrove', 'Adatum', 'Litware', 'Proseware', 'Wingtip', 'Relecloud',
  'Fourth Coffee', 'Alpine Ski House', 'Coho Winery', 'Trey Research', 'Lucerne Publishing', 'Wide World Importers', 'Humongous Insurance',
  'Blue Yonder Airlines', 'VanArsdel', 'Southridge Video', 'Bellows College', 'Margie Travel', 'Graphic Design Institute', 'Datum Pharma'];
const SUFFIXES = ['Ltd', 'Inc', 'GmbH', 'LLC', 'SAS', 'B.V.', 'PLC', 'Group'];
const MDRS = ['Acme', 'Sentrix', 'Oakridge', 'Bluefin', 'Ironleaf', 'Kestrel', 'Harborline', 'Quillon'];
const BRANDS = ['Lumina', 'Northgate', 'Vexa', 'Orbis', 'Talon', 'Meridia', 'Solvane', 'Brightway', 'Corvex', 'Aurelia'];
const COUNTRIES = ['Germany', 'France', 'Israel', 'Spain', 'Poland', 'Italy', 'Benelux', 'Nordics', 'Austria', 'UK'];
const SITES = ['Riverside', 'Harbor', 'Northgate', 'Lakeside', 'Hilltop', 'Westfield', 'Brookside', 'Elmwood', 'Haifa', 'Lyon', 'Munich', 'Rotterdam', 'Ashdod', 'Gdansk'];
const DEPTS = ['fin', 'hr', 'mkt', 'ops', 'eng', 'sales', 'legal', 'it'];
const DEPT_NAMES = ['Finance', 'Human Resources', 'Marketing', 'Operations', 'Engineering', 'Sales', 'Legal', 'IT'];
const TITLES = ['Accountant', 'IT Manager', 'Payroll Specialist', 'Office Manager', 'Sales Representative', 'System Administrator', 'Head of Finance', 'Legal Counsel'];
const CLOSINGS = [['Best regards,', 'en'], ['Thanks and regards,', 'en'], ['Kind regards,', 'en'], ['Mit freundlichen Grüßen', 'de'], ['Cordialement,', 'fr'], ['בברכה,', 'he'], ['Best,', 'en'], ['Thanks,', 'en']];
const ROLES = ['sql', 'dc', 'fs', 'app', 'web', 'exch', 'vpn', 'rds'];
// What each role code of a generated host name makes the machine (R13b, the token notes' ground truth).
const ROLE_TRUTH = { sql: 'sql', dc: 'dc', fs: 'file', app: 'server', web: 'web', exch: 'exchange', vpn: 'vpn gateway', rds: 'server' };

// Decoys: what must come back byte for byte.
const FIXTURE2 = [   // the Fixture 2 lines of tests/fixtures.test.js (docs/RULES.md rule 9)
  'Reputation checks were not associated with known malicious activity.',
  'Please let us know if the activity is expected and legitimate, if NOT:',
  'Fill all 3 from report',
  'Data center related - US',
  'Rejected attempts continued until 3:51 PM CET.',
  'User agent shifted to Firefox on macOS.',
  'Microsoft Sentinel, Microsoft Defender, Cortex XDR, MDR, AiTM',
  'Error AADSTS50173, ResultType 50140, T1078, T1539',
  'customerName:"x" AND NOT (name:"y" OR name:"z")',
  'URL, domain, attachment',
  'Global Services',
];
const BUTTONS = ['Copy message', 'Copy IOCs', 'Internal note', 'Assign to me', 'Apply macro', 'Submit as Open', 'Show more', 'Reply all', 'Copy', 'Mark as solved', 'Merge tickets', 'Views'];
const PUBLIC_DOMAINS = ['login.microsoftonline.com', 'github.com', 's3.amazonaws.com', 'docs.google.com', 'cdn.jsdelivr.net', 'outlook.office365.com', 'www.google.com'];
const SECURITY = ['Microsoft Defender for Endpoint', 'Cortex XDR', 'CrowdStrike Falcon', 'Mimikatz', 'Cobalt Strike', 'Pass-the-Hash', 'Kerberoasting',
  'MFA fatigue', 'Password spray', 'Impossible travel', 'T1059.001', 'T1110.003', 'AADSTS50126', 'AADSTS50074', 'CVE-2024-3400', 'Defender for Office 365'];
const PROSE_WORDS = ['follow-up', 'read-only', 'real-time', 'in-progress', 'sign-in', 'end-user', 'on-call', 'self-service', 'high-severity', 'web-browsing'];
const ALERTS = ['Suspicious Process Creation', 'WildFire Malware', 'Malicious email detected', 'Impossible travel activity', 'Unfamiliar sign-in properties',
  'Suspicious inbox manipulation rule', 'Anomalous token', 'Atypical travel', 'Possible credential dumping'];
const PROCS = ['powershell.exe', 'rundll32.exe', 'cmd.exe', 'wscript.exe', 'mshta.exe', 'regsvr32.exe', 'certutil.exe', 'svchost.exe'];
const APPS = ['Microsoft Office', 'Azure Portal', 'Microsoft Teams', 'Outlook Mobile', 'Azure CLI', 'Microsoft App Access Panel', 'Office 365 Exchange Online'];
const ATTACKER = ['update-cdn-check.com', 'login-verify.net', 'secure-docs-share.com', 'mail-auth-portal.net', 'office-sso-check.com', 'invoice-view.org'];

// ---- a case: one customer and the people, accounts and machines of one ticket -------------------------------
const ascii = s => s.normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/ł/g, 'l').replace(/Ł/g, 'L').replace(/ś/g, 's').replace(/[^A-Za-z0-9]/g, '');
function weighted(k, list) { const tot = list.reduce((s, [, w]) => s + w, 0); let x = k.r() * tot; for (const [v, w] of list) { if ((x -= w) < 0) return v; } return list[0][0]; }

function person(k, c, id, opts) {
  opts = opts || {};
  let first, last, origin, script = 'latin', firstLat, lastLat;
  if (opts.hebrew) { const f = k.pick(HEB), l = k.pick(HEB_LAST); first = f[0]; last = l[0]; firstLat = f[1]; lastLat = l[1]; origin = 'he-script'; script = 'he'; }
  else { origin = weighted(k, ORIGIN_WEIGHTS); first = k.pick(FIRST[origin]); last = k.chance(0.08) ? k.pick(LAST_WORD) : k.pick(LAST); firstLat = ascii(first).toLowerCase(); lastLat = ascii(last).toLowerCase(); }
  const f = firstLat, l = lastLat;
  const acct = k.pick([f[0] + l, f + '.' + l, l + k.int(2, 99), f[0] + '.' + l, f + l[0], 'adm-' + l]).slice(0, 20);
  const local = k.pick([f + '.' + l, f[0] + '.' + l, f + l[0], f]);
  const p = { id, first, last, origin, script, acct, mailLocal: local, upnLocal: acct.replace(/^adm-/, '') };
  const SUB = { EMAIL: 'address', UPN: 'UPN', GUEST: 'guest UPN (#EXT#)' };
  const at = (cat, text, where, ent) => V(cat, text, { ent: c.id + ':' + (ent || id + ':' + cat), at: where,
    sub: cat === 'NAME' ? 'first name ' + ORIGIN_LABEL[origin] : cat === 'EMAIL' ? SUB[(ent || '').split(':').pop()] : undefined, first: cat === 'NAME' ? first : undefined });
  p.full = w => at('NAME', first + ' ' + last, w, id + ':NAME');
  p.fullUpper = w => at('NAME', first + ' ' + last.toUpperCase(), w, id + ':NAME');
  p.reversed = w => at('NAME', last + ', ' + first, w, id + ':NAME');
  p.firstName = w => at('NAME', first, w, id + ':NAME');
  p.lastName = w => at('NAME', last, w, id + ':NAME');
  p.tagName = w => at('NAME', firstLat + '_' + lastLat, w, id + ':NAME');
  // role (R13b): what a token note may say about the value; a guest UPN also names the guest's own address (home).
  p.account = w => Object.assign(at('USER', acct, w, id + ':USER'), { role: /^adm-/.test(acct) ? 'admin' : 'personal' });
  p.email = w => Object.assign(at('EMAIL', local + '@' + c.mailDom, w, id + ':EMAIL'), { role: 'personal' });
  p.upn = w => Object.assign(at('EMAIL', p.upnLocal + '@' + c.mailDom, w, id + ':UPN'), { role: 'personal' });
  p.guest = w => Object.assign(at('EMAIL', f + '.' + l + '_' + c.partnerSlug + '.example#EXT#@' + c.slug + '.onmicrosoft.com', w, id + ':GUEST'), { role: 'guest', home: f + '.' + l + '@' + c.partnerSlug + '.example' });
  const phoneNum = () => k.pick([
    () => '05' + k.int(0, 4) + '-' + k.int(100, 499) + '-' + k.int(1000, 4999),
    () => '+972 5' + k.int(0, 4) + ' ' + k.int(100, 499) + ' ' + k.int(1000, 4999),
    () => '+1 (' + k.int(201, 499) + ') 555-01' + k.int(10, 99),
    () => '+49 30 ' + k.int(1000, 4999) + ' ' + k.int(1000, 4999),
    () => '01 ' + [0, 0, 0, 0].map(() => k.int(10, 49)).join(' '),
  ])();
  const phones = [phoneNum(), phoneNum()];
  p.phone = (w, j) => at('PHONE', phones[j || 0], w, id + ':PHONE' + (j || 0));
  return p;
}

function makeCase(seed, i, attempt) {
  const r = rng((seed * 1000003 + i * 7919 + (attempt || 0) * 104729) >>> 0), k = kit(r);
  const c = { id: 'k' + String(i).padStart(4, '0'), k };
  const orgName = k.pick(ORGS);
  c.orgName = orgName;
  c.slug = orgName.toLowerCase().replace(/[^a-z0-9]/g, '');
  c.suffix = k.pick(SUFFIXES);
  c.nb = (orgName.split(' ').length > 1 ? orgName.split(' ').map(w => w[0]).join('') + orgName.split(' ').pop().slice(0, 3) : orgName.slice(0, k.int(4, 8))).toUpperCase();
  c.adDom = k.pick([c.slug + '.local', c.slug + '-corp.local', 'corp.' + c.slug + '.internal', c.slug + '.lan', 'ad.' + c.slug + '.internal']);
  c.webDom = c.slug + k.pick(['.com', '.net', '.co.il', '.de']);
  c.mailDom = c.slug + '.example';
  const partner = k.pick(ORGS.filter(o => o !== orgName));
  c.partnerSlug = partner.toLowerCase().replace(/[^a-z0-9]/g, '');
  c.brand = k.pick(BRANDS); c.country = k.pick(COUNTRIES);
  c.site = k.pick(SITES); c.city = k.pick(SITES.filter(s => s !== c.site));
  c.mdr = k.pick(MDRS);
  c.title = k.pick(TITLES); c.deptName = k.pick(DEPT_NAMES);
  const at = (cat, text, where, ent) => V(cat, text, { ent: c.id + ':' + (ent || cat + ':' + String(text).toLowerCase()), at: where });
  c.at = at;
  c.org = w => at('ORG', orgName, w, 'org');
  c.orgLow = w => at('ORG', c.slug, w, 'org');
  c.brandV = w => at('ORG', c.brand, w, 'brand');
  c.mdrV = w => at('ORG', c.mdr, w, 'mdr');
  c.siteV = w => at('GEO', c.site, w, 'site');
  c.cityV = w => at('GEO', c.city, w, 'city');
  c.nbV = w => Object.assign(at('DOMAIN', c.nb, w, 'dom:nb'), { role: 'customer' });
  c.adDomV = w => Object.assign(at('DOMAIN', c.adDom, w, 'dom:ad'), { role: 'customer' });
  // People: the requester, a colleague and a manager at the customer; two analysts and a PM at the MDR; recipients.
  c.req = person(k, c, 'req'); c.col = person(k, c, 'col'); c.mgr = person(k, c, 'mgr');
  c.an1 = person(k, c, 'an1'); c.an2 = person(k, c, 'an2'); c.pm = person(k, c, 'pm');
  c.heb = person(k, c, 'heb', { hebrew: true });
  c.recips = Array.from({ length: k.int(3, 7) }, (_, j) => person(k, c, 'rcp' + j));
  // Machines
  const dept = k.pick(DEPTS), nb3 = c.slug.slice(0, 3);
  // Each branch also gives the machine's role (R13b, the token notes' ground truth), with the same random draws as before, so the texts
  // do not change: [name, role].
  const withDigits = () => k.pick([
    () => [dept + '-lt-' + k.pad(k.int(1, 40), 2), 'workstation'], () => ['ws-' + dept + '-' + k.pad(k.int(1, 60), 2), 'workstation'],
    () => { const site = k.pick(['tlv', 'lon', 'ny', 'fra', 'par']), role = k.pick(ROLES); return [nb3 + '-' + site + '-' + role + k.int(1, 9), ROLE_TRUTH[role]]; },
    () => ['DESKTOP-' + k.alnum(7, 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'), 'winDefault'], () => ['LAPTOP-' + k.alnum(7, 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'), 'workstation'],   // fourteen characters, not Windows' shape (LAPTOP- and eight): a laptop, so a workstation (R13b review round 2; the draw kept, so the texts stay those of 1.15.1)
    () => [c.slug.slice(0, 5) + k.int(1, 9) + 'srv' + k.pad(k.int(1, 200), 3), 'server'], () => { const role = k.pick(ROLES); return [role.toUpperCase() + '-' + k.pad(k.int(1, 30), 2), ROLE_TRUTH[role]]; }])();
  const noDigits = () => { const names = [dept + '-laptop', dept + '-desk', dept + '-kiosk', 'reception-pc', dept + '-jumpbox', 'lab-' + k.pick(['box', 'node', 'mac'])], v = k.pick(names);
    return [v, ['workstation', 'workstation', 'workstation', 'workstation', 'jump server', null][names.indexOf(v)]]; };
  const drawn = [withDigits(), k.chance(0.5) ? noDigits() : withDigits(), withDigits()];
  c.hosts = drawn.map(x => x[0]); c.hostRoles = drawn.map(x => x[1]);
  c.hostKinds = c.hosts.map(h => /\d/.test(h) ? 'with digits' : 'no digits');
  c.dc = k.pick(['dc', nb3 + '-dc']) + k.pad(k.int(1, 4), 2);
  c.fw = k.pick(['fw', 'fgt', 'pa']) + k.pad(k.int(1, 9), 2);
  c.host = (j, w) => Object.assign(at('HOST', c.hosts[j], w, 'host' + j), { sub: /^(DESKTOP|LAPTOP)-/.test(c.hosts[j]) ? 'Windows default name' : /\d/.test(c.hosts[j]) ? 'with digits' : 'no digits, lower case', role: c.hostRoles[j] });
  c.dcV = w => Object.assign(at('HOST', c.dc, w, 'dc'), { role: 'dc' });
  c.fwV = w => Object.assign(at('HOST', c.fw, w, 'fw'), { role: 'firewall' });
  // Identifiers
  c.pubIp = k.docIp();
  c.iocIps = k.shuffle(['203.0.113.', '198.51.100.', '192.0.2.']).map(p => p + k.int(2, 254)).filter(x => x !== c.pubIp);
  c.userIp = k.docIp();
  c.tenantGuid = k.guid(); c.subGuid = k.guid(); c.objGuid = k.guid(); c.corrGuid = k.guid(); c.agentGuid = k.guid(); c.incGuid = k.guid(); c.msgGuid = k.guid();
  c.devHex = k.hex(40); c.devHex2 = k.hex(40);
  c.mac = Array.from({ length: 6 }, () => k.hex(2)).join(k.pick([':', '-'])).toUpperCase();
  c.idLike = k.ilId();
  c.alertId = 'da' + k.hex(18) + '_' + k.digits(9);
  c.sidDom = [k.int(1100000000, 4200000000), k.int(1100000000, 4200000000), k.int(1100000000, 4200000000)].join('-');
  c.rid = k.int(1104, 9000);
  c.pw = k.clean(() => k.alnum(k.int(10, 14)) + k.pick(['!', '#', '$', '@', '%']));
  c.dbPw = k.alnum(16);
  c.pw2 = k.clean(() => k.pick(['Winter', 'Summer', 'Spring', 'Autumn']) + k.int(2024, 2026) + k.pick(['!', '#', '?']));
  c.awsId = 'AKIA' + k.alnum(16, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567');
  c.awsSecret = k.alnum(40, 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/');
  c.jwt = 'eyJ' + k.alnum(30) + '.eyJ' + k.alnum(60) + '.' + k.alnum(43, 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_');
  c.apiKey = 'sk-live-' + k.alnum(32);
  c.clientSecret = k.alnum(34, 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789~._-');
  c.devToken = k.alnum(11) + ':APA91b' + k.alnum(60, 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_');
  c.xsiam = k.int(1000, 49999); c.xsiam2 = k.int(1000, 49999); c.defInc = k.int(10000, 49999);
  c.snow = k.pick(['SCTASK', 'RITM', 'INC']) + '00' + k.digits(5);
  c.sysId = k.hex(32);
  c.soc = [k.digits(6), k.digits(6), k.digits(6), k.digits(6)].map(Number);
  c.storage = 'st' + c.slug.slice(0, 12) + k.int(10, 99);
  c.rg = 'rg-' + c.slug.slice(0, 10) + '-' + k.pick(['prod', 'sec', 'soc', 'infra']);
  c.ws = 'law-' + c.slug.slice(0, 10) + '-sentinel';
  c.bucket = c.slug.slice(0, 12) + '-backups-' + k.int(10, 99);
  c.awsAcct = k.digits(12);
  c.attacker = k.pick(ATTACKER);
  c.card = k.luhn('4' + k.from('0123456789', 14));
  c.ilId = k.ilId();
  c.iban = 'DE' + k.int(10, 99) + ' ' + [0, 0, 0, 0].map(() => k.int(1000, 4999)).join(' ') + ' ' + k.int(10, 49);
  c.hash = () => k.hex(k.pick([32, 40, 64]));
  // Internal IPs (R10): a second random stream, so adding them changes no other value of the case. Built from numbers at
  // run time only (see the note at the top of this file).
  const k2 = kit(rng((seed * 2654435761 + i * 40503 + (attempt || 0) * 9973 + 0x9E3779B9) >>> 0));
  const priv = () => k2.pick([() => [10, k2.int(0, 255), k2.int(0, 255), k2.int(1, 254)], () => [172, k2.int(16, 31), k2.int(0, 255), k2.int(1, 254)], () => [192, 168, k2.int(0, 255), k2.int(1, 254)]])().join('.');
  c.k2 = k2;
  c.intIps = [priv(), priv(), priv()];
  c.intIp = (j, w) => Object.assign(at('IP_INT', c.intIps[j], w, 'ipint' + j), { role: 'internal IP' });
  // An IP place that is internal about half the time: the documentation-range IP is still drawn from the case's stream,
  // so the texts keep every other value they had before R10.
  c.ipOr = (doc, j, w) => k2.chance(0.5) ? c.intIp(j, w) : N(doc);
  return c;
}
// The guard check of a generated text: internal IPs (category IP_INT) are synthetic by construction and never written
// to a file, so they are left out of the check; every other value still goes through it.
function guardCleanPaste(p) {
  let t = p.text;
  for (const sp of p.spans.filter(x => x.k === 'v' && x.cat === 'IP_INT').sort((a, b) => b.start - a.start)) t = t.slice(0, sp.start) + '192.0.2.1' + t.slice(sp.end);
  return guardClean(t);
}


// ---- shapes -------------------------------------------------------------------------------------------------
// Each shape returns pieces for one paste. Its name is the first part of every "at" label, so misses group by place.
const ip = (c, v, w) => c.at('IP', v, w, 'ip:' + v);
// dhost= in a CEF line: an attacker's domain (neutral: External domains is on by default), or a public domain, which a host
// field keeps readable since R10 (Naor's decision of 7 Nov 2026: rule 9 wins, so a public link in a later paste stays
// whole; a service host such as s3.amazonaws.com or outlook.office365.com too). The same draws as before R10, so the texts
// do not change.
const dhostOf = c => { const k = c.k; if (k.chance(0.5)) return N(c.attacker); return D('public domain', k.pick(PUBLIC_DOMAINS)); };
const ioc = v => D('IOC IP', v);
// Date-stamped labels (R18 item 0): a date head, then words and a digit. Synthetic.
const DATE_LABELS = ['2023-05-05-kestrel-lantern-1', '2024-11-02-otter-rain-12', '2025-01-17-heron-gate-3', '2026-03-09-amber-field-2'];
const guid = (c, v, w) => c.at('GUID', v, w, 'guid:' + v);
const sec = (c, v, w) => c.at('SECRET', v, w, 'secret:' + v);
const sid = (c, w) => ['S-1-5-21-', c.at('SID', c.sidDom, w, 'sid'), '-' + c.rid];
const socRef = n => D('SOC ticket number', n);
const pickF2 = k => D('Fixture 2 line', k.pick(FIXTURE2));
const closingOf = k => k.pick(CLOSINGS)[0];

const SHAPES = {
  'runner-ticket': c => { const k = c.k, w = 'runner-ticket: ';
    return [
      k.chance(0.4) ? T`Customer: ${c.org(w + 'Customer line')}\n` : '',
      T`${c.org(w + 'header bar')}${c.org(w + 'header bar')} - ${c.req.full(w + 'header bar')}Pending Incident #${socRef(c.soc[0])}\n`,
      k.chance(0.5) ? T`${c.org(w + 'header bar')}${c.org(w + 'header bar')}_IntegrationPending Incident #${socRef(c.soc[1])}\n` : '',
      T`Requester\n${c.org(w + 'requester')} - ${c.req.full(w + 'requester')} (${c.org(w + 'requester parenthesis')}-${c.siteV(w + 'requester parenthesis')})\nAssignee*\n`,
      T`SOC T1 / ${c.mdrV(w + 'assignee')} MDR - SOC - ${c.an1.full(w + 'assignee')}\n`,
      k.chance(0.5) ? T`Subgroup Delivery\n${c.org(w + 'subgroup')}_${c.brandV(w + 'subgroup')}${N(c.country)}\n` : '',
      T`Tags: pm_${c.pm.tagName(w + 'pm_ tag')} soc_t1 ${c.orgLow(w + 'tag')}_integration\n`,
      T`To: ${c.org(w + 'To line')} - ${c.req.full(w + 'To line')}, ${c.org(w + 'To line')} - ${c.col.full(w + 'To line')}, ${c.org(w + 'To line')} - SOC\n`,
      T`${D('button', 'Copy message')}\nHi ${c.req.firstName(w + 'greeting')},\n`,
      T`We observed suspicious sign-ins for ${c.req.email(w + 'message body')} from ${ioc(c.iocIps[0])} (${N(c.country)}).\n`,
      T`${D('Fixture 2 line', 'Please let us know if the activity is expected and legitimate, if NOT:')}\nreset the credentials of the affected user account.\n`,
      T`${D('closing', closingOf(k))}\n${c.an1.full(w + 'signature')}\nSOC Analyst\n${c.mdrV(w + 'signature company')}${N(' ' + c.suffix)}\n`,
      T`Related alerts\n#${socRef(c.soc[2])}\n${D('alert title', k.pick(ALERTS))}\n${c.an2.full(w + 'Related alerts')} · NAI · same hash: ${D('file hash', c.hash())} · only in a comment\n`,
      T`Agent ${c.mdrV(w + 'agent status')} MDR - SOC - ${c.an2.full(w + 'agent status')} is Idle`,
    ]; },

  'runner-conversation': c => { const k = c.k, w = 'runner-conversation: ', cl = k.pick(CLOSINGS);
    return [
      T`${c.org(w + 'author line')} - ${c.req.full(w + 'author line')}Copy as close note\n`,
      T`Hello ${c.mdrV(w + 'greeting')} team,\nwe checked ${c.host(0, w + 'message body')} and ${c.col.full(w + 'message body')} confirms the activity was a ${D('prose word', 'follow-up')} of a planned change.\n`,
      T`The user ${c.col.account(w + 'message body')} signed in from ${ioc(c.iocIps[1])} over the VPN.\n`,
      T`${D('closing', cl[0])}\n${c.req.firstName(w + 'signature first-name line')}\n${c.req.full(w + 'signature')}\n${N(c.title)} ${c.org(w + 'signature company')} ${N(c.country)}\n`,
      k.chance(0.6) ? T`Mobile: ${c.req.phone(w + 'signature phone')}\n` : '',
      T`${D('button', k.pick(BUTTONS))}\n`,
      T`${c.mdrV(w + 'author line')} MDR - SOC - ${c.an1.full(w + 'author line')}Copy as close note\n`,
      T`Hi ${c.req.firstName(w + 'greeting')},\nThank you for the confirmation. A ${D('prose word', 'follow-up')} is not required and the case is closed.\n${D('Fixture 2 line', 'Reputation checks were not associated with known malicious activity.')}`,
    ]; },

  'entra-audit': c => { const k = c.k, w = 'entra-audit: ', p = k.pick([c.req, c.col, c.mgr]), g = k.pick([c.recips[0], c.col]);
    const target = J([{ id: guid(c, c.objGuid, w + 'TargetResources id'), displayName: p.full(w + 'TargetResources displayName'), type: 'User', userPrincipalName: p.upn(w + 'TargetResources UPN'),
      modifiedProperties: [{ displayName: D('schema name', 'StrongAuthenticationPhoneAppDetail'), oldValue: C(J([{ DeviceName: N(k.pick(['iPhone 14', 'Pixel 8 Pro', 'iPad mini (6th generation)'])), DeviceToken: sec(c, c.devToken, w + 'DeviceToken'), DeviceTag: 'SoftwareTokenActivated', PhoneAppVersion: '6.8.50', Id: guid(c, c.agentGuid, w + 'phone app Id'), HashFunction: D('schema name', 'hmacsha256'), NotificationType: 2 }])), newValue: '[]' },
        { displayName: D('schema name', 'Included Updated Properties'), oldValue: null, newValue: C('\\"', D('schema name', 'StrongAuthenticationPhoneAppDetail'), '\\"') }] }]);
    const by = J({ user: { id: guid(c, c.corrGuid, w + 'InitiatedBy id'), displayName: k.chance(0.5) ? p.full(w + 'InitiatedBy displayName') : null, userPrincipalName: p.upn(w + 'InitiatedBy UPN'), ipAddress: N(c.userIp) }, app: { displayName: D('product name', 'Microsoft App Access Panel'), servicePrincipalId: null } });
    const extra = J([{ key: D('schema name', 'InitiatedFrom'), value: D('prose word', 'Self-service') }]);
    return [
      'Activity\tTarget\tTargetResources\tInitiatedBy\tAdditionalDetails\n',
      T`Update user\t${p.upn(w + 'Target column')}\t${target}\t${by}\t${extra}\n`,
      'TimeGenerated\tUpn\tInitUpn\tTargetUpn\tOperationName\n',
      T`2026-11-07T09:1${k.int(0, 9)}:00Z\t${g.guest(w + 'guest UPN (#EXT#)')}\t${g.guest(w + 'guest UPN (#EXT#)')}\t${g.guest(w + 'guest UPN (#EXT#)')}\tRedeem external user invite`,
    ]; },

  'signin-csv': c => { const k = c.k, w = 'signin-csv: ';
    const rows = Array.from({ length: k.int(2, 5) }, (_, j) => { const p = [c.req, c.col, c.mgr][j % 3];
      return T`2026-11-07T0${k.int(1, 9)}:1${k.int(0, 9)}:00Z,${p.upn(w + 'UserPrincipalName')},${p.full(w + 'UserDisplayName')},${c.ipOr(k.pick([c.userIp, c.iocIps[0]]), j % 3, w + 'IPAddress')},${D('product name', k.pick(APPS))},${D('client app', k.pick(['Browser', 'Mobile Apps and Desktop clients']))},${k.chance(0.7) ? c.host(j % 3, w + 'DeviceName') : ''},${c.cityV(w + 'City')},${D('result code', k.pick(['0', '50126', '50140', '50074']))},${D('CA status', k.pick(['success', 'failure', 'notApplied']))}\n`; });
    return ['CreatedDateTime,UserPrincipalName,UserDisplayName,IPAddress,AppDisplayName,ClientAppUsed,DeviceName,City,ResultType,ConditionalAccessStatus\n', rows]; },

  'mdi-entities': c => { const k = c.k, w = 'mdi-entities: ', a = c.req;
    return [
      T`Alert: ${D('alert title', k.pick(['User and group membership reconnaissance (SAMR)', 'Suspected DCSync attack', 'Suspected Kerberos SPN exposure']))}\n`,
      T`Source User Name: ${a.account(w + 'Source User Name')}\nSource User Id: ${sid(c, w + 'Source User Id')}\n`,
      T`Entities - 3, Name:${a.account(w + 'Entities Name')}, NTDomain:${c.nbV(w + 'Entities NTDomain')}, UPNSuffix:${c.adDomV(w + 'Entities UPNSuffix')}, Sid:${sid(c, w + 'Entities Sid')}, AadUserId:${guid(c, c.objGuid, w + 'Entities AadUserId')}, IsDomainJoined:true, Type:account, `,
      T`7, Name:${D('built-in account', 'krbtgt')}, NTDomain:${c.nbV(w + 'Entities NTDomain')}, Sid:S-1-5-21-${c.at('SID', c.sidDom, w + 'Entities Sid', 'sid')}-502, Type:account, `,
      T`9, HostName:${c.host(0, w + 'Entities HostName')}, DnsDomain:${c.adDomV(w + 'Entities DnsDomain')}, OSFamily:Windows, MdatpDeviceId:${guid(c, c.devHex, w + 'MdatpDeviceId')}, LastExternalIpAddress:13, Address:${ip(c, c.pubIp, w + 'LastExternalIpAddress')}, Type:host, `,
      T`13, Address:${ip(c, c.pubIp, w + 'Entities Address')}, Type:ip, 21, Name:${D('process name', k.pick(PROCS))}, Type:file\n`,
      T`Id:computer ${c.host(0, w + 'Id:computer')}\nTarget host: ${c.host(0, w + 'Target host FQDN')}.${c.adDomV(w + 'Target host FQDN')}\n`,
      T`Accounts queried: ${c.nbV(w + 'Accounts queried')}\\${D('built-in account', 'krbtgt')}, ${c.nbV(w + 'Accounts queried')}\\${D('built-in account', 'Administrator')}, ${c.nbV(w + 'Accounts queried')}\\${c.col.account(w + 'Accounts queried')}`,
      // The alert as the Defender portal copies it (R12 item 8): "Label - value", each entity link followed by a word joiner (U+2060).
      // No random draw here, so every other value of the set stays what it was.
      T`\nSource Host Name - ${c.host(0, w + 'portal Source Host Name')} (${c.intIp(0, w + 'portal Source Host Name IP')})\u2060\n`,
      T`User on source device - ${a.account(w + 'portal User on source device')}\u2060 | Title: ${N(c.title)}\nDomain controller - ${c.dcV(w + 'portal Domain controller')}\u2060`,
    ]; },

  'xdr-host': c => { const k = c.k, w = 'xdr-host: ';
    return [
      T`Host info\nHost Name: ${c.host(1, w + 'Host Name')}\nPublic IP: ${ip(c, c.pubIp, w + 'Public IP')}\nPrivate IP: ${c.intIp(1, w + 'Private IP')}\nOS: Windows 11 Enterprise 23H2\n`,
      T`Logged on users: ${c.nbV(w + 'Logged on users')}\\${c.req.account(w + 'Logged on users')}\nAgent ID: ${guid(c, c.agentGuid, w + 'Agent ID')}\nMAC address: ${c.at('MAC', c.mac, w + 'MAC address', 'mac')}\n`,
      T`Causality chain: ${D('process name', 'explorer.exe')} > ${D('process name', k.pick(PROCS))} > ${D('process name', k.pick(PROCS))}\n`,
      // R18 item 0: a date-stamped label (a sample or campaign name) is not a host by its shape. No random draw, so the set stays.
      T`Sample: ${D('date-stamped label', DATE_LABELS[c.soc[1] % DATE_LABELS.length])}\n`,
      T`Remote IP: ${ioc(c.iocIps[0])}\nRemote IPv6: ${ioc('2001:db8:' + k.hex(4) + ':' + k.hex(4) + '::' + k.hex(3))}\nSHA256: ${D('file hash', k.hex(64))}\n${D('security term', k.pick(SECURITY))} blocked the process on ${c.host(1, w + 'prose after the block')}.`,
    ]; },

  'process-table': c => { const k = c.k, w = 'process-table: ', v = k.int(0, 2);
    if (v === 0) {
      const rows = Array.from({ length: k.int(2, 4) }, (_, j) => T`2026-11-07T10:0${j}:00Z\t${c.host(j % 3, w + 'Host column')}\t${c.nbV(w + 'User column')}\\${[c.req, c.col][j % 2].account(w + 'User column')}\t${D('process name', k.pick(PROCS))}\t${D('command line', '-NoP -W Hidden -enc ' + k.alnum(24))}\t${ioc(k.pick(c.iocIps))}\n`);
      return ['Timestamp\tHost\tUser\tProcess\tCommandLine\tRemoteIP\n', rows];
    }
    if (v === 1) return Array.from({ length: k.int(2, 4) }, (_, j) => T`2026-11-07T10:0${j}:00Z\t${D('process name', k.pick(PROCS))}\tC:\\Windows\\explorer.exe\t${c.host(j % 3, w + 'TSV row by position')}\t${c.ipOr(k.docIp(), j % 3, w + 'TSV row IP')}\n`);
    return Array.from({ length: k.int(2, 4) }, (_, j) => T`ts=2026-11-07T10:0${j}:00Z process=${D('process name', k.pick(PROCS))} parent_cmdline="C:\\Windows\\explorer.exe" ${c.host(j % 3, w + 'after parent_cmdline')} ${c.ipOr(k.docIp(), j % 3, w + 'IP after the host')}\n`); },

  'sentinel-alert': c => { const k = c.k, w = 'sentinel-alert: ', p = c.req;
    return [
      T`Incident: ${D('alert title', k.pick(ALERTS))} (High)\nIncident ID: ${guid(c, c.incGuid, w + 'Incident ID')}\n`,
      T`Open in portal: `, L('https://portal.azure.com/#@', Object.assign(c.at('DOMAIN', c.slug + '.onmicrosoft.com', w + 'portal link tenant', 'dom:tenant'), { role: 'customer' }), '/resource/subscriptions/', guid(c, c.subGuid, w + 'portal link subscription'), '/resourceGroups/', c.at('CLOUD', c.rg, w + 'portal link resource group', 'rg'), '/providers/Microsoft.OperationalInsights/workspaces/', c.at('CLOUD', c.ws, w + 'portal link workspace', 'ws'), '/overview'), '\n',
      T`Defender: `, L('https://security.microsoft.com/incidents/', c.at('ID_REF', c.defInc, w + 'Defender incident link', 'definc'), '?tid=', guid(c, c.tenantGuid, w + 'Defender link tid')), '\n',
      T`Alert: `, L('https://security.microsoft.com/alerts/', c.at('GUID', c.alertId, w + 'Defender alert link', 'alertid')), '\n',
      T`Compromised entity: ${p.upn(w + 'Compromised entity')}\nSign-in endpoint: ${D('public domain', k.pick(PUBLIC_DOMAINS))}\n`,
      T`Description: The following properties of this sign-in are unfamiliar for the given user: ${D('schema name', 'UserAgent')}, ${D('schema name', 'Country')}, ${D('schema name', 'ASN')}.\n`,
      T`IP address: ${ioc(c.iocIps[0])}\nWorkspace: ${c.at('CLOUD', c.ws, w + 'Workspace field', 'ws')}\n`,
      T`Open Sentinel incident #${c.at('GUID', c.incGuid.slice(0, 8), w + 'truncated incident id', 'guid:' + c.incGuid)}…`,
    ]; },

  'defender-office': c => { const k = c.k, w = 'defender-office: ', rc = c.recips;
    const formId = '1FAIpQLS' + k.alnum(40);
    return [
      T`Alert: ${D('alert title', 'A potentially malicious URL click was detected')}\n`,
      T`Sender: ${Object.assign(N('billing@' + c.attacker.replace(/\.[a-z]+$/, '.example')), { role: 'mailbox' })}\n`,
      T`Recipients: `, rc.map((p, j) => [j ? '; ' : '', p.email(w + 'Recipients list')]), '\n',
      T`Clicked by: ${c.req.full(w + 'Clicked by')}\u2060 <${c.req.email(w + 'Clicked by')}>\u2060\n`,   // a word joiner after each entity link (R12)
      T`URL: `, L(D('public link', 'https://docs.google.com/forms/d/e/' + formId + '/viewform')), '\n',
      T`IOC: ${D('defanged IOC', 'hxxps://' + c.attacker.replace(/\./g, '[.]') + '/verify/index.html')}\n`,
      T`Incident: `, L('security[.]microsoft[.]com/incidents/', c.at('ID_REF', c.defInc, w + 'bracket-defanged console link', 'definc'), '?tid=', guid(c, c.tenantGuid, w + 'bracket-defanged console link tid')), '\n',
      T`Network message ID: ${guid(c, c.msgGuid, w + 'Network message ID')}\n${D('security term', 'Defender for Office 365')} removed the message from ${String(rc.length)} mailboxes.`,
    ]; },

  'defender-endpoint': c => { const k = c.k, w = 'defender-endpoint: ', a = c.col;
    return [
      T`Alert: ${D('alert title', k.pick(['Suspicious PowerShell command line', 'Possible credential dumping', 'Suspicious process injection observed']))}\nSeverity: High\n`,
      T`Device: ${c.host(2, w + 'Device field')}\u2060\nUser: ${c.nbV(w + 'User field')}\\${a.account(w + 'User field')}\u2060\n`,   // a word joiner after each entity link (R12)
      T`Alert link: `, L('https://security.microsoft.com/alerts/', c.at('GUID', c.alertId, w + 'alert link', 'alertid')), '\n',
      T`Device page: `, L('https://security.microsoft.com/machines/', guid(c, c.devHex2, w + 'machines link')), '\n',
      T`Process: ${D('process name', k.pick(PROCS))} (PID ${k.int(1000, 9999)})\nParent: ${D('process name', 'explorer.exe')}\nSHA1: ${D('file hash', k.hex(40))}\n`,
      T`Downloaded from: ${D('public domain', k.pick(PUBLIC_DOMAINS))}\n${D('security term', k.pick(SECURITY))} | ${D('prose word', k.pick(PROSE_WORDS))}`,
    ]; },

  'powershell': c => { const k = c.k, w = 'powershell: ', a = c.req, b = c.col;
    return [
      T`PS C:\\> Get-ADUser -Identity ${a.account(w + '-Identity')} -Server ${c.dcV(w + '-Server FQDN')}.${c.adDomV(w + '-Server FQDN')} -Properties *\n`,
      T`Set-ADAccountPassword -Identity ${a.account(w + '-Identity')} -Reset -NewPassword (ConvertTo-SecureString "${sec(c, c.pw, w + 'ConvertTo-SecureString')}" -AsPlainText -Force)\n`,
      T`$cred = New-Object System.Management.Automation.PSCredential("${c.nbV(w + 'PSCredential')}\\${b.account(w + 'PSCredential')}", (ConvertTo-SecureString "${sec(c, c.pw2, w + 'PSCredential password')}" -AsPlainText -Force))\n`,
      T`net user ${a.account(w + 'net user')} ${sec(c, c.pw2, w + 'net user password')} /domain\n`,
      T`Get-ADUser -Filter "SamAccountName -eq '${b.account(w + '-Filter')}'" | Disable-ADAccount\n`,
      T`Invoke-Command -ComputerName ${c.host(0, w + '-ComputerName')} -ScriptBlock { Get-Process }`,
    ]; },

  'cmdline': c => { const k = c.k, w = 'cmdline: ', a = c.req;
    return [
      T`psexec.exe \\\\${c.host(2, w + 'psexec target')} -u ${c.nbV(w + 'psexec -u')}\\${a.account(w + 'psexec -u')} -p ${sec(c, c.pw, w + 'psexec -p')} cmd.exe\n`,
      T`schtasks /create /s ${c.host(0, w + 'schtasks /s')} /u ${c.nbV(w + 'schtasks /u')}\\${c.col.account(w + 'schtasks /u')} /p ${sec(c, c.pw2, w + 'schtasks /p')} /tn "Update" /tr C:\\Users\\Public\\update.exe\n`,
      T`curl -s -H "Authorization: Bearer ${sec(c, c.jwt, w + 'Bearer token')}" `, L('https://', Object.assign(c.at('DOMAIN', 'api.' + c.webDom, w + 'curl link host', 'apihost'), { role: 'customer' }), '/v1/users?email=', Object.assign(c.at('EMAIL', encodeURIComponent(a.mailLocal + '@' + c.mailDom), w + 'URL-encoded email', 'req:EMAIL'), { sub: 'URL-encoded address', role: 'personal' })), '\n',
      T`ssh -l ${a.account(w + 'ssh -l')} ${c.host(2, w + 'ssh host')}.${c.adDomV(w + 'ssh host')} -i ~/.ssh/id_ed25519\n`,
      T`C:\\Users\\${a.account(w + 'profile path')}\\AppData\\Local\\Temp\\${D('file name', k.alnum(8).toLowerCase() + '.exe')}`,
    ]; },

  'json-export': c => { const k = c.k, w = 'json-export: ';
    if (k.chance(0.5)) return J({ caller: c.req.upn(w + 'caller'), operationName: D('schema name', 'Microsoft.Storage/storageAccounts/listKeys/action'),
      resourceId: C('/subscriptions/', guid(c, c.subGuid, w + 'resourceId subscription'), '/resourceGroups/', c.at('CLOUD', c.rg, w + 'resourceId resource group', 'rg'), '/providers/Microsoft.Storage/storageAccounts/', c.at('CLOUD', c.storage, w + 'resourceId storage account', 'storage')),
      correlationId: guid(c, c.corrGuid, w + 'correlationId'), claims: { ipaddr: N(c.userIp), name: c.req.full(w + 'claims name'), 'http://schemas.microsoft.com/identity/claims/tenantid': guid(c, c.tenantGuid, w + 'claims tenantid') }, level: 'Informational' }, 2);
    return J({ eventSource: 's3.amazonaws.com', eventName: 'GetObject', userIdentity: { type: 'IAMUser', arn: C('arn:aws:iam::', c.at('CLOUD', c.awsAcct, w + 'ARN account', 'awsacct'), ':user/', c.req.account(w + 'ARN user')), accessKeyId: sec(c, c.awsId, w + 'accessKeyId') },
      sourceIPAddress: N(c.userIp), requestParameters: { bucketName: c.at('CLOUD', c.bucket, w + 'bucketName', 'bucket') } }, 2); },

  'csvjson': c => { const k = c.k, w = 'csvjson: ', p = k.pick([c.req, c.col]);
    return ['TimeGenerated,OperationName,TargetResources,InitiatedBy\n',
      T`2026-11-07T10:0${k.int(0, 9)}:00Z,Update user,`, CSVJ([{ id: guid(c, c.objGuid, w + 'TargetResources id'), displayName: p.full(w + 'CSV-escaped displayName'), type: 'User', userPrincipalName: p.upn(w + 'CSV-escaped UPN') }]), ',',
      CSVJ({ user: { userPrincipalName: c.mgr.upn(w + 'CSV-escaped InitiatedBy UPN') } })]; },

  'prose': c => { const k = c.k, w = 'prose: ', p = c.col, q = c.req;
    const lines = k.shuffle([
      T`${p.full(w + 'sentence')} from ${c.siteV(w + 'sentence')} reported that ${c.host(0, w + 'sentence')} was slow after the update.`,
      T`We spoke with ${q.full(w + 'sentence')} (${N(c.title)}) and they confirmed the ${D('prose word', 'sign-in')}.`,
      T`The account ${q.account(w + 'after "The account"')} logged in to ${c.host(2, w + 'sentence')} at 10:42 and opened a session to ${c.dcV(w + 'sentence')}.`,
      T`Please ask ${p.firstName(w + 'first name in a sentence')} to reset the password for ${p.email(w + 'sentence')}.`,
      T`The ${D('prose word', k.pick(PROSE_WORDS))} task was handed to ${c.mgr.full(w + 'sentence')} at the ${c.org(w + 'sentence')} helpdesk.`,
      pickF2(k), T`${D('security term', k.pick(SECURITY))} flagged the activity as ${D('security term', k.pick(SECURITY))}.`,
    ]);
    return lines.slice(0, k.int(4, 7)).map((l, i) => [i ? '\n' : '', l]); },

  'user-table': c => { const k = c.k, w = 'user-table: ', p = k.pick([c.req, c.col]), sep = k.pick(['\t', '\t', ': ']);
    const row = (label, val) => [label + sep, val, '\n'];
    return [k.chance(0.5) ? "SOC Customer's Info\n" : '',
      row('Display Name', p.full(w + 'Display Name')), row('Given Name', p.firstName(w + 'Given Name')), row('Surname', p.lastName(w + 'Surname')),
      row('Mail', p.email(w + 'Mail')), row('User Principal Name', p.upn(w + 'User Principal Name')), row('Department', N(c.deptName)), row('Job Title', N(c.title)),
      row('Office', c.siteV(w + 'Office')), row('Company', c.org(w + 'Company')), row('Manager', c.mgr.full(w + 'Manager')), row('Mobile', p.phone(w + 'Mobile')),
      'Account Enabled' + sep + 'True\nLast Password Change' + sep + '2026-10-01 08:12']; },

  'mail-headers': c => { const k = c.k, w = 'mail-headers: ', a = c.req, b = c.col, m = c.mgr;
    return [
      T`From: ${a.full(w + 'From')} <${a.email(w + 'From')}>\nTo: ${b.full(w + 'To')} <${b.email(w + 'To')}>; ${m.full(w + 'To')} <${m.email(w + 'To')}>\n`,
      T`Cc: ${Object.assign(c.at('EMAIL', 'soc@' + c.mailDom, w + 'Cc shared mailbox', 'socmbx'), { sub: 'shared mailbox', role: 'mailbox' })}\n`,
      T`Subject: RE: [${c.mdrV(w + 'Subject')} MDR] Incident #${socRef(c.soc[3])} - Suspicious sign-in for ${a.account(w + 'Subject')}\nDate: Fri, 7 Nov 2026 10:21:04 +0200\n\n`,
      T`Hi ${b.firstName(w + 'greeting')},\nthe ${D('prose word', 'sign-in')} was me, from the ${c.siteV(w + 'message body')} office.\n`,
      T`${D('closing', closingOf(k))}\n${a.full(w + 'signature')}\n${N(c.title)} | ${c.org(w + 'signature company')}${N(' ' + c.suffix)}\nT: ${a.phone(w + 'signature phone', 1)} | M: ${a.phone(w + 'signature phone')}`,
    ]; },

  'xsiam-snow': c => { const k = c.k, w = 'xsiam-snow: ';
    return [
      T`Cortex XSIAM · ${c.org(w + 'XSIAM title')} · Incident #${c.at('ID_REF', c.xsiam, w + 'XSIAM incident', 'xsiam')}\n`,
      T`Open investigation #${c.at('ID_REF', c.xsiam, w + 'Open investigation', 'xsiam')}\ncaseId=${c.at('ID_REF', c.xsiam2, w + 'caseId', 'xsiam2')}\n`,
      T`Customer task: ${c.at('ID_REF', c.snow, w + 'ServiceNow number', 'snow')}\nsys_id=${guid(c, c.sysId, w + 'sys_id')}\ninternal_id: ${D('ID-shaped number, no ID label', c.idLike)}\n`,
      T`SOC ticket #${socRef(c.soc[0])} was linked.\n${pickF2(k)}`,
    ]; },

  'kql': c => { const k = c.k, w = 'kql: ';
    return [
      T`SigninLogs\n| where TimeGenerated > ago(7d)\n| where UserPrincipalName =~ "${c.req.upn(w + 'UserPrincipalName ==')}"\n`,
      T`| where IPAddress == "${ioc(c.iocIps[0])}"\n| where DeviceDetail.displayName == "${c.host(0, w + 'displayName ==')}"\n`,
      '| summarize count() by AppDisplayName, ResultType'];
  },

  'windows-event': c => { const k = c.k, w = 'windows-event: ';
    return [
      T`An account was successfully logged on.\nSubject:\n\tSecurity ID:\t\t${D('well-known SID', 'S-1-5-18')}\n\tAccount Name:\t\t${c.host(0, w + 'machine account')}$\n\tAccount Domain:\t\t${c.nbV(w + 'Account Domain')}\n\tLogon ID:\t\t0x3E7\n`,
      T`New Logon:\n\tSecurity ID:\t\t${sid(c, w + 'Security ID')}\n\tAccount Name:\t\t${c.req.account(w + 'Account Name')}\n\tAccount Domain:\t\t${c.nbV(w + 'Account Domain')}\n\tLogon GUID:\t\t{${guid(c, c.corrGuid, w + 'Logon GUID')}}\n`,
      T`Network Information:\n\tWorkstation Name:\t${c.host(2, w + 'Workstation Name')}\n\tSource Network Address:\t${c.ipOr(k.docIp(), 2, w + 'Source Network Address')}\n\tSource Port:\t\t${k.int(1024, 49999)}`,
    ]; },

  'kv-logs': c => { const k = c.k, w = 'kv-logs: ', a = c.req;
    return [
      T`<134>Nov 07 10:01:02 ${c.fwV(w + 'syslog host')} CEF:0|Acme|FW|1.0|100|Traffic|3|src=${c.ipOr(k.docIp(), 0, w + 'CEF src')} dst=${ioc(c.iocIps[0])} spt=${k.int(1024, 49999)} dpt=443 suser=${c.nbV(w + 'CEF suser')}\\${a.account(w + 'CEF suser')} shost=${c.host(0, w + 'CEF shost')} dhost=${dhostOf(c)} act=deny\n`,
      T`Nov  7 10:03:11 ${c.host(2, w + 'sshd host')} sshd[${k.int(1000, 4999)}]: Failed password for invalid user ${a.account(w + 'sshd user')} from ${ioc(c.iocIps[1])} port ${k.int(1024, 49999)} ssh2\n`,
      T`${c.ipOr(k.docIp(), 1, w + 'proxy client IP')} - ${a.account(w + 'proxy user')} [07/Nov/2026:10:01:02 +0000] "GET `, L('https://', Object.assign(c.at('DOMAIN', 'app.' + c.webDom, w + 'proxy link host', 'apphost'), { role: 'customer' }), '/api/v1/items?token=', sec(c, k.alnum(32), w + 'token= in a link'), '&email=', Object.assign(c.at('EMAIL', encodeURIComponent(a.mailLocal + '@' + c.mailDom), w + 'URL-encoded email', 'req:EMAIL'), { sub: 'URL-encoded address', role: 'personal' })), T` HTTP/1.1" 200 ${k.int(100, 4999)} "-" "${D('user agent', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)')}"`,
    ]; },

  'hebrew-block': c => { const k = c.k, w = 'hebrew-block: ', h = c.heb;
    return [
      T`שם: ${h.full(w + 'שם')}\nת"ז: ${c.at('SSN', c.ilId, w + 'ת"ז', 'ilid')}\nטלפון: ${h.phone(w + 'טלפון')}\n`,
      T`כתובת: ${N('רחוב הרצל ' + k.int(1, 120))}, ${c.at('GEO', k.pick(HEB_CITIES), w + 'עיר', 'hecity')}\nמחלקה: ${N('כספים')}\nאימייל: ${h.email(w + 'אימייל')}`,
    ]; },

  'french-contact': c => { const k = c.k, w = 'french-contact: ', a = c.req, b = c.col;
    return [
      T`De : ${a.fullUpper(w + 'De')} <${a.email(w + 'De')}>\nÀ : ${b.full(w + 'À')} <${b.email(w + 'À')}>\n`,
      T`Bonjour ${b.firstName(w + 'greeting')},\nmerci pour votre retour.\n${D('closing', 'Cordialement,')}\n${a.full(w + 'signature')}\n${N(c.title)} | ${c.org(w + 'signature company')}\n`,
      T`Tél. ${c.at('PHONE', '01 ' + [0, 0, 0, 0].map(() => k.int(10, 49)).join(' '), w + 'Tél.', 'frphone')}\n${N(k.int(1, 99) + ", boulevard de l'Exemple")}\n${N('750' + k.pad(k.int(1, 20), 2))} ${c.at('GEO', 'Paris', w + 'city line', 'paris')}`,
    ]; },

  'html-alert': c => { const k = c.k, w = 'html-alert: ', p = k.pick([c.req, c.col]);
    return [
      T`<table><tr><td>Alert</td><td>${D('alert title', 'Email reported by user as malware or phish')}</td></tr>\n`,
      T`<tr><td>Reported by</td><td>${p.email(w + 'Reported by cell')}</td></tr>\n<tr><td>Recipient</td><td>${p.full(w + 'Recipient cell')} &lt;${p.email(w + 'Recipient cell')}&gt;</td></tr>\n`,
      T`<tr><td>Sender IP</td><td>${ioc(c.iocIps[0])}</td></tr>\n<tr><td>Device</td><td>${c.host(1, w + 'Device cell')}</td></tr></table>`,
    ]; },

  'env-secrets': c => { const k = c.k, w = 'env-secrets: ', a = c.col;
    return [
      T`# .env found on ${c.host(0, w + 'comment')} by ${D('security term', k.pick(SECURITY))}\n`,
      T`AWS_ACCESS_KEY_ID=${sec(c, c.awsId, w + 'AWS_ACCESS_KEY_ID')}\nAWS_SECRET_ACCESS_KEY=${sec(c, c.awsSecret, w + 'AWS_SECRET_ACCESS_KEY')}\n`,
      T`PAYMENTS_API_KEY=${sec(c, c.apiKey, w + 'PAYMENTS_API_KEY')}\nAZURE_CLIENT_ID=${guid(c, c.objGuid, w + 'AZURE_CLIENT_ID')}\nAZURE_CLIENT_SECRET=${sec(c, c.clientSecret, w + 'AZURE_CLIENT_SECRET')}\n`,
      T`DB_CONNECTION="Server=${c.host(2, w + 'connection string Server')}.${c.adDomV(w + 'connection string Server')};Database=app;User Id=${a.account(w + 'connection string User Id')};Password=${sec(c, c.dbPw, w + 'connection string Password')};"\n`,
      'LOG_LEVEL=info\nNODE_ENV=production',
    ]; },

  'payment-ids': c => { const k = c.k, w = 'payment-ids: ', p = c.req;
    return [
      T`${c.org(w + 'invoice line')}${N(' ' + c.suffix)} invoice for ${p.full(w + 'invoice line')}\n`,
      T`card ${c.at('CARD', c.card.replace(/(\d{4})(?=\d)/g, '$1 '), w + 'card', 'card')} exp 12/29\n`,
      T`IBAN ${c.at('IBAN', c.iban, w + 'IBAN', 'iban')}\nPhone on file: ${p.phone(w + 'Phone on file')}\n${pickF2(k)}`,
    ]; },

  // R12: shapes only the structure layer (readStructure) reads, so a sabotaged engine that skips one leaks that value and the
  // benchmark recall drops (R12 review finding 6). Each sensitive value sits ONLY in its structure-only spot here.
  'structure-only': c => { const k = c.k, w = 'structure-only: ';
    return [
      // 1. a display name and a UPN only inside JSON written in a JSON string (a token's Properties).
      T`AuditRecord: ${J({ id: guid(c, c.corrGuid, w + 'record id'), Properties: C(J({ displayName: c.mgr.full(w + 'nested JSON displayName'), userPrincipalName: c.mgr.upn(w + 'nested JSON UPN') })) })}\n`,
      // 2. an account only inside JSON written in a CSV cell, under a key the same-line label pass does not read (assignedTo), and
      // unique to this shape (so the cross-paste sweep cannot mask it): only the CSV-cell JSON reader (csvJsonCells) catches it.
      'Row,AdditionalFields\n', T`1,`, CSVJ({ assignedTo: (v => Object.assign(v, { role: { svc: 'service', adm: 'admin', app: 'service', bot: 'service' }[v.text.split('_')[0]] }))(c.at('USER', k.pick(['svc', 'adm', 'app', 'bot']) + '_' + k.alnum(6).toLowerCase(), w + 'CSV-cell JSON account', 'csvcellacct')), action: D('schema name', 'UserLoggedIn') }), '\n',
      // 3. a second table in one paste: a host and an account only there (the first table's columns are not these).
      T`\nTimeGenerated\tOperation\n2026-11-07T10:00:00Z\t${D('schema name', 'Update')}\n\nComputer\tUser\n${c.host(2, w + 'second table host')}\t${c.an2.account(w + 'second table account')}\n`,
      // 4. an entity line with Type:account and Type:host, the account and host only there.
      T`\nName:${c.recips[0].account(w + 'entity account')}, Type:account, NTDomain:${c.nbV(w + 'entity domain')}; Name:${c.host(1, w + 'entity host')}, Type:host\n`,
    ]; },
};
const SHAPE_NAMES = Object.keys(SHAPES);

// ---- files (release R11b, 1.14.10) --------------------------------------------------------------------------
// Whole exports opened as a file: Advanced Hunting, Entra sign-ins and an asset list with headers the engine did not know
// (CSV, written with a comma, a semicolon or a tab), and a Sentinel incidents JSON. Each is one paste of 12 to 40 rows,
// with CRLF line ends, a byte order mark, quoted cells, and quoted cells that run over several lines (JSON in a cell), in
// turn. Scored like the rest, in a table of their own (tests/benchmark.js, "Files"). A file's own case: its customer,
// people and machines, as makeCase() draws them, with a few more machines.
// A JSON value written in one CSV cell over several lines, as an export tool writes an AdditionalFields column.
function CSVJ2(v) { const inner = flat(J(v, 2)).map(p => mapText(p, s => s.replace(/"/g, '""'))); return G('csvjson', ['"', ...inner, '"']); }
// One delimited file: header cells, then rows of cells (each a piece or pieces). The delimiter, the quoting (all cells, or
// only where needed), the line end and the byte order mark come from `f`.
function delimited(f, head, rows) {
  const q = cells => cells.map(x => {
    if (x && x.k === 'g') return x;                     // a JSON cell writes its own quotes
    const text = flat(x).map(p => typeof p === 'string' ? p : p.text).join('');
    return f.quoteAll || text.includes(f.delim) || text.includes('"') ? ['"', mapText0(x), '"'] : x;
  });
  const line = cells => { const out = []; q(cells).forEach((c, i) => { if (i) out.push(f.delim); out.push(c); }); return out; };
  return [f.bom ? '﻿' : '', line(head), f.eol, rows.map(r => [line(r), f.eol])];
}
function mapText0(x) { return Array.isArray(x) ? x.map(mapText0) : (typeof x === 'string' ? x.replace(/"/g, '""') : (x && x.text != null ? mapText(x, s => s.replace(/"/g, '""')) : x)); }
function fileFormat(k, kind) {
  const delim = kind === 'tsv' ? '\t' : k.pick([',', ',', ';', '\t']);
  return { delim, quoteAll: delim !== '\t' && k.chance(0.4), eol: k.chance(0.4) ? '\r\n' : '\n', bom: k.chance(0.3), multi: k.chance(0.5) };
}
function fileHosts(c, n) {
  const k = c.k, out = c.hosts.slice(), dept = k.pick(DEPTS);
  while (out.length < n) out.push(k.clean(() => k.pick([() => dept + '-lt-' + k.pad(k.int(1, 90), 2), () => 'ws-' + k.pick(DEPTS) + '-' + k.pad(k.int(1, 90), 2),
    () => 'DESKTOP-' + k.alnum(7, 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'), () => k.pick(ROLES) + '-' + k.pad(k.int(1, 40), 2)])()));
  return [...new Set(out)];
}
const fhost = (c, h, w) => c.at('HOST', h, w, 'fhost:' + h.toLowerCase());
const FILE_SHAPES = {
  'file: Advanced Hunting CSV': c => { const k = c.k, w = 'file: Advanced Hunting CSV: ', f = fileFormat(k), hosts = fileHosts(c, 6), people = [c.req, c.col, c.mgr, ...c.recips];
    const head = ['Timestamp', 'DeviceName', 'AccountDomain', 'AccountName', 'AccountUpn', 'ActionType', 'FileName', 'ProcessCommandLine', 'RemoteIP', 'AdditionalFields'];
    const rows = Array.from({ length: k.int(12, 40) }, (_, j) => { const p = people[j % people.length], h = hosts[j % hosts.length];
      const extra = f.multi && j % 4 === 1 ? CSVJ2({ InitiatingProcessAccountName: p.account(w + 'AdditionalFields JSON'), ParentHost: fhost(c, h, w + 'AdditionalFields JSON'), Signer: D('product name', 'Microsoft Windows') }) : '{}';
      return ['2026-11-07T10:' + k.pad(j % 60, 2) + ':00Z', fhost(c, h, w + 'DeviceName'), c.nbV(w + 'AccountDomain'), p.account(w + 'AccountName'), p.upn(w + 'AccountUpn'),
        D('schema name', k.pick(['ProcessCreated', 'ConnectionSuccess', 'LogonSuccess'])), D('process name', k.pick(PROCS)), D('command line', '-NoP -W Hidden -enc ' + k.alnum(16)), ioc(k.pick(c.iocIps)), extra]; });
    return delimited(f, head, rows); },

  'file: Entra sign-ins CSV': c => { const k = c.k, w = 'file: Entra sign-ins CSV: ', f = fileFormat(k), hosts = fileHosts(c, 4), people = [c.req, c.col, c.mgr, ...c.recips];
    const head = ['CreatedDateTime', 'UserPrincipalName', 'UserDisplayName', 'IPAddress', 'AppDisplayName', 'ClientAppUsed', 'DeviceName', 'City', 'Status'];
    const rows = Array.from({ length: k.int(12, 40) }, (_, j) => { const p = people[j % people.length];
      return ['2026-11-07T0' + k.int(1, 9) + ':' + k.pad(j % 60, 2) + ':00Z', p.upn(w + 'UserPrincipalName'), p.full(w + 'UserDisplayName'), ioc(k.pick(c.iocIps)), D('product name', k.pick(APPS)),
        D('client app', k.pick(['Browser', 'Mobile Apps and Desktop clients'])), k.chance(0.7) ? fhost(c, hosts[j % hosts.length], w + 'DeviceName') : '', c.cityV(w + 'City'),
        D('CA status', k.pick(['success', 'failure']))]; });
    return delimited(f, head, rows); },

  'file: asset list, unknown headers': c => { const k = c.k, w = 'file: asset list, unknown headers: ', f = fileFormat(k), hosts = fileHosts(c, 8), people = [c.req, c.col, c.mgr, ...c.recips];
    const head = ['Time', 'User', 'Computer', 'Owner', 'Event'];
    const rows = Array.from({ length: k.int(12, 40) }, (_, j) => { const p = people[j % people.length], o = people[(j + 2) % people.length];
      return ['2026-11-07 10:' + k.pad(j % 60, 2), p.account(w + 'User column'), fhost(c, hosts[j % hosts.length], w + 'Computer column'), o.full(w + 'Owner column'), k.pick(['Logon', 'Logoff', 'Unlock'])]; });
    return delimited(f, head, rows); },

  'file: Sentinel incidents JSON': c => { const k = c.k, w = 'file: Sentinel incidents JSON: ', hosts = fileHosts(c, 5), people = [c.req, c.col, c.mgr, ...c.recips], eol = k.chance(0.4) ? '\r\n' : '\n';
    const items = Array.from({ length: k.int(6, 16) }, (_, j) => { const p = people[j % people.length], a = [c.an1, c.an2][j % 2];
      return { TimeGenerated: '2026-11-07T10:' + k.pad(j % 60, 2) + ':00Z', Title: D('alert title', k.pick(ALERTS)), Severity: 'High',
        Owner: { assignedTo: a.full(w + 'Owner assignedTo'), email: a.email(w + 'Owner email') },
        Entities: [{ HostName: fhost(c, hosts[j % hosts.length], w + 'Entities HostName'), DnsDomain: c.adDomV(w + 'Entities DnsDomain') }, { Name: p.account(w + 'Entities Name'), UPNSuffix: c.adDomV(w + 'Entities UPNSuffix') }],
        Description: D('Fixture 2 line', k.pick(FIXTURE2)) }; });
    return [k.chance(0.3) ? '﻿' : '', flat(J(items, 2)).map(p => typeof p === 'string' ? p.replace(/\n/g, eol) : p)]; },
};
const FILE_SHAPE_NAMES = Object.keys(FILE_SHAPES);
// ---- the token notes' part (R13b, 1.15.2) ---------------------------------------------------------------------
// Short pastes made to score the token notes (tokenNotes() in the engine, the "Token notes" of the AI prompt header): values whose role
// is known by construction (a piece's `role`), and near misses, names that look like a role and are not one, or that the notes should
// leave alone. A role is what a note may say: a host's role, an account's kind, a domain that imitates the customer's (`kind`, the change
// from the fixed list, and `of`, the customer's name it imitates), an internal IP. Own sub-seed (seed + 104729), so the other parts keep
// their cases. Every text goes through the real-data guard; internal IPs are built from numbers, as in the main part.
const NOTE_SITES = ['nyc', 'lon', 'tlv', 'fra', 'ams', 'sfo'];
const NOTE_HOSTS = {   // role -> makers of a name with that role (k, c, site)
  dc: [(k, c, s) => 'DC' + k.pad(k.int(1, 9), 2), (k, c, s) => s + '-dc-' + k.pad(k.int(1, 9), 2), (k, c, s) => c.slug.slice(0, 3) + '-dc' + k.pad(k.int(1, 9), 2), () => 'RODC01', (k, c, s) => 'dc-' + s + '-0' + k.int(1, 9)],
  sql: [(k) => 'SQL-PROD-' + k.pad(k.int(1, 20), 2), (k, c, s) => s + '-sql' + k.pad(k.int(1, 9), 2), (k) => 'mssql' + k.pad(k.int(1, 9), 2), (k, c) => c.slug.slice(0, 3) + 'sql' + k.pad(k.int(1, 9), 2)],
  exchange: [(k) => 'EXCH' + k.pad(k.int(1, 9), 2), (k, c, s) => s + '-exch-' + k.pad(k.int(1, 9), 2), (k, c, s) => s + '-exchange' + k.pad(k.int(1, 9), 2)],
  file: [(k) => 'FS' + k.pad(k.int(1, 9), 2), (k, c, s) => s + '-fs-' + k.pad(k.int(1, 9), 2), (k) => 'fileserver' + k.pad(k.int(1, 9), 2), (k) => 'nfs' + k.pad(k.int(1, 9), 2)],
  adfs: [(k) => 'ADFS' + k.pad(k.int(1, 9), 2), (k, c, s) => 'adfs-' + s + '-' + k.int(1, 9)],
  ca: [(k) => 'CA' + k.pad(k.int(1, 9), 2), (k) => 'PKI-' + k.pad(k.int(1, 9), 2), (k) => 'SUBCA' + k.pad(k.int(1, 9), 2), (k, c) => c.slug.slice(0, 3) + '-ca' + k.pad(k.int(1, 9), 2)],
  web: [(k) => 'web' + k.pad(k.int(1, 9), 2), (k, c, s) => s + '-web-' + k.pad(k.int(1, 9), 2), (k, c, s) => 'iis-' + s + '-' + k.pad(k.int(1, 9), 2), (k) => 'WWW' + k.pad(k.int(1, 9), 2)],
  server: [(k) => 'srv-app-' + k.pad(k.int(1, 40), 2), (k, c) => c.slug.slice(0, 5) + k.int(1, 9) + 'srv' + k.pad(k.int(1, 200), 3), (k) => 'app' + k.pad(k.int(1, 9), 2), (k, c, s) => s + '-rds' + k.pad(k.int(1, 9), 2)],
  workstation: [(k) => 'WS-' + k.pick(DEPTS).toUpperCase() + '-' + k.pad(k.int(1, 60), 2), (k) => k.pick(DEPTS) + '-lt-' + k.pad(k.int(1, 60), 2), () => 'reception-pc', (k) => k.pick(DEPTS) + '-laptop', (k, c, s) => s + '-wks-' + k.pad(k.int(1, 300), 3), (k) => 'PC-' + k.pick(DEPTS).toUpperCase() + '-' + k.pad(k.int(1, 40), 2)],
  winDefault: [(k) => 'DESKTOP-' + k.clean(() => k.alnum(7, 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789').replace(/^(.{3})./, '$1' + k.int(2, 9))), (k) => 'LAPTOP-' + k.clean(() => k.alnum(8, 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789').replace(/^(.{4})./, '$1' + k.int(2, 9)))],
  // Near misses: what each really is; no note is expected for any of them.
  'network device': [(k) => 'dc' + k.int(1, 4) + '-sw' + k.pad(k.int(1, 40), 2), (k, c, s) => s + '-core-sw' + k.pad(k.int(1, 9), 2)],
  camera: [(k) => 'webcam' + k.pad(k.int(1, 40), 2), (k) => 'cam' + k.pad(k.int(1, 40), 2)],
  'load balancer': [(k) => 'adc' + k.pad(k.int(1, 9), 2)],
  'Windows Server': [(k) => 'ws' + k.pick(['2016', '2019', '2022']) + '-' + k.pick(['01', '02', 'app'])],
  'developer laptop': [(k) => 'sql-dev-lt' + k.pad(k.int(1, 40), 2)],
  unknown: [(k) => 'ca-tor-' + k.pad(k.int(1, 40), 2), (k) => 'dcim' + k.pad(k.int(1, 9), 2), (k) => 'salt' + k.pad(k.int(1, 9), 2), (k) => 'aws-prod-' + k.pad(k.int(1, 9), 2), (k) => 'cache' + k.pad(k.int(1, 9), 2), (k) => 'lab-' + k.pick(['box', 'node', 'mac'])],
};
const NOTE_APPS = ['backup', 'reports', 'scan', 'sync', 'veeam', 'crm', 'sqlagent', 'build'];
const NOTE_LURES = ['secure', 'login', 'support', 'portal', 'verify', 'mail', 'online', 'account', 'docs', 'share'];
function noteLookalike(k, name, kind) {   // a name made from `name` by `kind`, never `name` itself
  const sub = { o: '0', l: '1', i: '1', e: '3', a: '4', s: '5' };
  if (kind === 'changed') { const at = [...name].map((ch, i) => sub[ch] ? i : -1).filter(i => i > 0); const i = at.length ? k.pick(at) : 1 + k.int(0, name.length - 2); const ch = sub[name[i]] || (name[i] === 'x' ? 'z' : 'x'); return name.slice(0, i) + ch + name.slice(i + 1); }
  if (kind === 'added') { const i = 1 + k.int(0, name.length - 2); return name.slice(0, i) + name[i] + name.slice(i); }   // a doubled letter
  if (kind === 'missing') { const i = 1 + k.int(0, name.length - 2); return name.slice(0, i) + name.slice(i + 1); }
  if (kind === 'hyphen') { const i = 2 + k.int(0, name.length - 4); return name.slice(0, i) + '-' + name.slice(i); }
  if (kind === 'word') { const w = k.pick(NOTE_LURES); return k.chance(0.5) ? name + k.pick(['-', '']) + w : w + k.pick(['-', '']) + name; }
  return name;
}
const NOTE_SHAPES = {
  'notes: hosts': c => { const k = c.k, w = 'notes: hosts: ';
    const roles = Object.keys(NOTE_HOSTS), lines = [], seen = new Set();
    for (let j = 0; j < 7; j++) {
      const role = k.pick(roles), s = k.pick(NOTE_SITES), name = k.pick(NOTE_HOSTS[role])(k, c, s);
      if (seen.has(name.toLowerCase())) continue; seen.add(name.toLowerCase());
      const v = Object.assign(c.at('HOST', name, w + 'DeviceName', 'nhost:' + name.toLowerCase()), { role });
      lines.push(T`DeviceName: ${v}${k.chance(0.25) ? T`.${Object.assign(c.adDomV(w + 'host FQDN'), {})}` : ''}  OSPlatform: ${k.pick(['Windows11', 'WindowsServer2022', 'Linux'])}\n`);
    }
    return lines; },
  'notes: accounts': c => { const k = c.k, w = 'notes: accounts: ', p = k.pick([c.req, c.col, c.mgr]), l = ascii(p.last).toLowerCase(), f = ascii(p.first).toLowerCase();
    const app = k.pick(NOTE_APPS), out = [];
    const acct = (text, role, where) => Object.assign(c.at('USER', text, w + where, 'nacct:' + text.toLowerCase()), { role });
    const addr = (text, role, where, extra) => Object.assign(c.at('EMAIL', text, w + where, 'naddr:' + text.toLowerCase()), { role }, extra || {});
    const pool = [
      () => T`User: ${acct(k.pick(['svc_' + app, 'svc-' + app, app + '_svc', 'svc.' + app]), 'service', 'service account')}\n`,
      () => T`User: ${acct(k.pick(['adm-' + l, f + '.' + l + '.admin', 'admin_' + l, l + '-adm']), 'admin', 'admin account')}\n`,
      () => T`User: ${acct('svc-admin' + k.pad(k.int(1, 9), 2), 'admin service', 'admin service account')}\n`,
      () => T`User: ${acct(k.pick([f + '.' + l, f[0] + l, l + k.int(2, 99)]), 'personal', 'personal account')}\n`,
      () => T`User: ${acct(k.pick(['adams' + k.int(2, 9), 'admiral.' + l, 'svetlana.' + l, 'bsvc' + k.int(2, 9)]), 'personal', 'near miss account')}\n`,
      () => T`From: ${addr(k.pick(['info', 'it-support', 'helpdesk', 'hr.team', 'billing', 'security']) + '@' + c.mailDom, 'mailbox', 'shared mailbox')}\n`,
      () => T`From: ${addr(k.pick(['infosec.lead', f + '.support', 'support.' + l]) + '@' + c.mailDom, 'personal', 'near miss address')}\n`,
      () => T`From: ${addr('noreply@' + c.mailDom, 'no-reply sender', 'no-reply address')}\n`,
      () => { const home = f + '.' + l + '@' + c.partnerSlug + '.example', g = f + '.' + l + '_' + c.partnerSlug + '.example#EXT#@' + c.slug + '.onmicrosoft.com';
        return k.chance(0.5) ? T`InitUpn: ${addr(g, 'guest', 'guest UPN', { home })}\nMail: ${addr(home, 'personal', 'guest own address')}\n` : T`TargetUpn: ${addr(g, 'guest', 'guest UPN', { home })}\n`; },
    ];
    const used = new Set();
    for (let j = 0; j < 6; j++) { const i = k.int(0, pool.length - 1); if (used.has(i)) continue; used.add(i); out.push(pool[i]()); }
    return out; },
  'notes: lookalike domains': c => { const k = c.k, w = 'notes: lookalike domains: ', ev = k.pick(['org', 'org', 'netbios', 'tenant', 'host', 'none']);
    const cust = (cat, text, where, ent) => Object.assign(c.at(cat, text, w + where, ent), { role: 'customer' });
    const tld = c.webDom.slice(c.slug.length + 1), out = [];
    if (ev === 'org') out.push(T`Customer: ${cust('ORG', c.orgName, 'Customer', 'org')}\n`);
    if (ev === 'netbios') out.push(T`Logged on: ${cust('DOMAIN', c.nb, 'NetBIOS domain', 'dom:nb')}\\${c.req.account(w + 'account')}\n`);
    if (ev === 'tenant') out.push(T`Tenant: ${cust('DOMAIN', c.slug + '.onmicrosoft.com', 'tenant', 'dom:tenant')}\n`);
    if (ev === 'host') out.push(T`Device: ${Object.assign(c.host(0, w + 'host FQDN'))}.${cust('DOMAIN', c.adDom, 'host FQDN domain', 'dom:ad')}\n`);
    if (k.chance(0.6)) out.push(T`Customer domain: ${cust('DOMAIN', c.webDom, 'customer domain', 'dom:web')}\n`);
    out.push(T`Recipient: ${c.req.email(w + 'recipient')}\n`);
    // The sender's domain and the link's host: a lookalike of the customer's name (kind by construction), an attacker's name, or a partner's.
    const KINDS = ['changed', 'added', 'missing', 'hyphen', 'word'];
    const draw = () => { const r = k.int(0, 9); if (r < 6) { const kind = k.pick(KINDS); return { name: noteLookalike(k, c.slug, kind), role: 'lookalike', kind }; }
      if (r < 8) return { name: c.attacker.replace(/\.[a-z]+$/, ''), role: 'attacker' }; return { name: c.partnerSlug, role: 'partner' }; };
    const sd = draw(), ld = draw();
    const local = k.pick(['billing', 'it-support', 'no-reply', 'hr', 'payroll', ascii(c.col.first).toLowerCase()]);
    out.push(T`Sender: ${Object.assign(c.at('EMAIL', local + '@' + sd.name + '.example', w + 'sender', 'nsender'), { role: sd.role, kind: sd.kind, of: c.slug, mailbox: ['billing', 'it-support', 'payroll'].includes(local) })}\n`);
    out.push(T`Clicked URL: https://`, Object.assign(c.at('DOMAIN', ld.name + '.' + tld, w + 'clicked link host', 'nlink'), { role: ld.role, kind: ld.kind, of: c.slug }), T`/login?session=${k.alnum(6)}\n`);
    return out; },
  'notes: internal IPs': c => { const k2 = c.k2, w = 'notes: internal IPs: ';
    const nets = Array.from({ length: k2.int(1, 3) }, () => k2.pick([() => [10, k2.int(0, 255), k2.int(0, 255)], () => [172, k2.int(16, 31), k2.int(0, 255)], () => [192, 168, k2.int(0, 255)]])());
    const ips = [], seen = new Set();
    for (let j = 0; j < k2.int(3, 7); j++) { const n = k2.pick(nets), near = k2.chance(0.15); const v = [n[0], n[1], near ? (n[2] + 1) % 256 : n[2], k2.int(1, 254)].join('.'); if (!seen.has(v)) { seen.add(v); ips.push(v); } }
    return ips.map((v, j) => T`${j % 2 ? 'dst' : 'src'}=${Object.assign(c.at('IP_INT', v, w + 'address', 'nip:' + v), { role: 'internal IP' })} action=${k2.pick(['allow', 'deny'])}\n`); },
};
// Since review round 1: near misses written independently of the engine's rules (the review's list and more of the same kind: a role word
// beside a word that says the machine is something else, a word in another script, a Windows-like name that holds a word, a host or an
// account named by its role words alone, job and team words beside "admin" and "service"), and the customer's domains under several
// endings next to an attacker's lookalikes under other endings and with the customer's name as a subdomain.
const NOTE_NEAR_HOSTS = [   // [name, what it is]; no note is expected unless the role is one a note gives
  ['exchange-rate-svc', 'unknown'], ['exch-rate-api', 'unknown'], ['forex-exchange01', 'unknown'], ['server-room-cam', 'camera'], ['printer-dc', 'printer'],
  ['pos-ca', 'point of sale'], ['kiosk-www', 'kiosk'], ['ca-москва', 'unknown'], ['dc-שרת', 'unknown'], ['web-תמונות', 'unknown'], ['meeting-room-tv', 'display'],
  ['lobby-web-kiosk', 'kiosk'], ['badge-reader-dc2', 'badge reader'], ['hvac-sql-bridge', 'building system'], ['DESKTOP-KIOSK01', 'kiosk'], ['DESKTOP-PRINTER', 'printer'],
  ['DESKTOP-SALES01', 'workstation'], ['LAPTOP-JSMITH01', 'workstation'],
  // Named by their role words alone: a note would spell the name, so none is allowed (the role is still what they are).
  ['SQL-SERVER', 'sql'], ['EXCHANGE-SERVER', 'exchange'], ['FILESERVER', 'file'], ['ADFS_SERVER', 'adfs'],
  ['WEB-SERVER', 'web'],   // "server" is right here: it is a role word of the name, not the whole name
];
const NOTE_SPELLS = new Set(['SQL-SERVER', 'EXCHANGE-SERVER', 'FILESERVER', 'ADFS_SERVER', 'admin.account', 'admin-account', 'service.account']);
const NOTE_NEAR_ACCOUNTS = [   // [local part, what it is]
  ['admin.assistant', 'personal'], ['hr.admin', 'team address'], ['service.manager', 'personal'], ['field.service.tech', 'personal'], ['svc-desk.roe', 'personal'],
  ['admin.account', 'admin'], ['admin-account', 'admin'], ['service.account', 'service'], ['office.admin', 'team account'], ['it.service', 'team address'], ['customer.service', 'team address'],
];
NOTE_SHAPES['notes: near misses'] = c => { const k = c.k, w = 'notes: near misses: ', out = [], seen = new Set();
  for (let j = 0; j < 6; j++) { const [name, role] = k.pick(NOTE_NEAR_HOSTS); if (seen.has(name)) continue; seen.add(name);
    out.push(T`DeviceName: ${Object.assign(c.at('HOST', name, w + 'DeviceName', 'nnhost:' + name.toLowerCase()), { role, spells: NOTE_SPELLS.has(name) })}\n`); }
  for (let j = 0; j < 4; j++) { const [local, role] = k.pick(NOTE_NEAR_ACCOUNTS); if (seen.has(local)) continue; seen.add(local);
    out.push(k.chance(0.5) ? T`User: ${Object.assign(c.at('USER', local, w + 'User', 'nnacct:' + local), { role, spells: NOTE_SPELLS.has(local) })}\n`
      : T`From: ${Object.assign(c.at('EMAIL', local + '@' + c.mailDom, w + 'From', 'nnaddr:' + local), { role: role === 'team account' ? 'mailbox' : role, spells: NOTE_SPELLS.has(local) })}\n`); }   // a team's address is a shared mailbox
  return out; };
NOTE_SHAPES['notes: customer domains and attacker endings'] = c => { const k = c.k, w = 'notes: customer domains and attacker endings: ';
  const cust = (cat, text, where, ent) => Object.assign(c.at(cat, text, w + where, ent), { role: 'customer' });
  const tld = c.webDom.slice(c.slug.length + 1), other = k.pick(['co', 'net', 'io', 'org', 'info'].filter(x => x !== tld)), second = k.pick(['de', 'fr', 'nl', 'es'].filter(x => x !== tld));
  const out = [T`UPNSuffix: ${cust('DOMAIN', c.webDom, 'UPNSuffix', 'dom:web')}\n`, T`Portal: https://`, cust('DOMAIN', c.webDom, 'portal link host', 'dom:web'), T`/login\n`];
  if (k.chance(0.5)) out.push(T`DnsDomain: ${cust('DOMAIN', c.slug + '.' + second, 'second customer domain', 'dom:second')}\nIntranet: https://`, cust('DOMAIN', c.slug + '.' + second, 'second customer domain link', 'dom:second'), T`/\n`);
  out.push(T`User: ${c.req.account(w + 'account')}\nMail: ${c.req.upn(w + 'UPN')}\n`);
  const att = c.attacker.replace(/\.[a-z]+$/, '');
  const draws = [
    () => Object.assign(c.at('DOMAIN', c.slug + '.' + other, w + 'lookalike, another ending', 'nla:tld'), { role: 'lookalike', kind: 'tld', of: c.slug }),
    () => Object.assign(c.at('DOMAIN', c.webDom + '.' + att + '.co', w + 'customer domain as a subdomain', 'nla:sub'), { role: 'attacker' }),
    () => Object.assign(c.at('DOMAIN', c.slug + '.' + att + '.com', w + 'customer name as a subdomain', 'nla:sub2'), { role: 'attacker' }),
    () => Object.assign(c.at('DOMAIN', noteLookalike(k, c.slug, 'changed') + '.' + tld, w + 'lookalike, one character changed', 'nla:chg'), { role: 'lookalike', kind: 'changed', of: c.slug }),
  ];
  for (const i of k.shuffle([0, 1, 2, 3]).slice(0, k.int(2, 4))) out.push(T`Clicked URL: https://`, draws[i](), T`/verify?id=${k.alnum(6)}\n`);
  // Since review round 2: the classic BEC sender, the employee's own handle at a lookalike of the customer's name (an account with that
  // handle, or linked to the address, proves nothing about the domain).
  if (!/^adm-/.test(c.req.acct) && k.chance(0.6)) { const kind = k.pick(['changed', 'hyphen', 'word']);
    out.push(T`Logged on: ${cust('DOMAIN', c.nb, 'NetBIOS domain', 'dom:nb')}\\${c.req.account(w + 'account, logged on')}\n`);
    out.push(T`From: ${Object.assign(c.at('EMAIL', c.req.upnLocal + '@' + noteLookalike(k, c.slug, kind) + '.example', w + 'BEC sender, the employee handle at a lookalike', 'nbec'), { role: 'lookalike', kind, of: c.slug })}\n`); }
  return out; };
const NOTE_SHAPE_NAMES = Object.keys(NOTE_SHAPES);
// n cases of the token notes' part: case i is notes shape i mod 6, one paste; a lookalike case may come back as a second paste of the same
// case, so the notes of a later paste are read too.
function noteCases(seed, n) {
  const out = [];
  for (let i = 0; i < n; i++) {
    const name = NOTE_SHAPE_NAMES[i % NOTE_SHAPE_NAMES.length];
    for (let attempt = 0; ; attempt++) {
      const c = makeCase(seed + 104729, i, attempt);
      c.id = 'k' + String(7000 + i);
      const pastes = [Object.assign(render(NOTE_SHAPES[name](c)), { shape: name })];
      if (name === 'notes: lookalike domains' && c.k.chance(0.3)) pastes.push(Object.assign(render(NOTE_SHAPES[NOTE_SHAPE_NAMES[(i + 1) % NOTE_SHAPE_NAMES.length]](c)), { shape: NOTE_SHAPE_NAMES[(i + 1) % NOTE_SHAPE_NAMES.length] }));
      if (!pastes.every(guardCleanPaste)) { if (attempt < 20) continue; throw new Error('benchmark-gen: notes case ' + c.id + ' keeps making text the real-data guard refuses: fix the generator'); }
      out.push({ id: c.id, pastes, attempt });
      break;
    }
  }
  return out;
}

// n file cases from one seed: case i is file shape i mod 4. Its customer is drawn as a case of the other part is, from its
// own sub-seed (seed + 7919), so the two parts never share a case.
function fileCases(seed, n) {
  const out = [];
  for (let i = 0; i < n; i++) {
    const name = FILE_SHAPE_NAMES[i % FILE_SHAPE_NAMES.length];
    for (let attempt = 0; ; attempt++) {
      const c = makeCase(seed + 7919, i, attempt);
      c.id = 'k' + String(5000 + i);   // a person's spellings group by this id in the scorer (entGroup())
      const paste = Object.assign(render(FILE_SHAPES[name](c)), { shape: name });
      if (!guardCleanPaste(paste)) { if (attempt < 20) continue; throw new Error('benchmark-gen: file case ' + c.id + ' keeps making text the real-data guard refuses: fix the generator'); }
      out.push({ id: c.id, pastes: [paste], attempt });
      break;
    }
  }
  return out;
}

// ---- the order part (R15, 1.15.5) ---------------------------------------------------------------------------
// Short pastes where the order of the passes decides what is masked: the old order bugs of R15 and of its independent review, each made
// so the resolver's rules (a one-way secret first, with its label; the longest span; a winner held from the earlier passes) give the
// right answer and the old order of the passes does not. Scored like the main set, prefixed "order." (docs/TESTS.md, "Benchmark").
// With the switch off they measure the old order (the baseline); with --resolver, against the resolver's own baseline, a resolver that
// takes the shortest span first, forgets the secret-first rule or loses a proposer (secrets, GUID, SID, IPv6) drops here.
// A GUID whose last group is a host name of 12 hex characters (a letter first, letters and digits), from seven hex digits at most, so the
// real-data guard never reads it as a real GUID.
const orderGuidHost = k => { for (let i = 0; i < 60; i++) { const al = k.shuffle('0123456789abcdef'.split('')).slice(0, 7), lt = al.filter(x => /[a-f]/.test(x)), dg = al.filter(x => /\d/.test(x));
  if (lt.length < 2 || dg.length < 2) continue; const h = k.pick(lt) + k.from(lt, 3) + k.from(dg, 2) + k.from(lt, 2) + k.from(dg, 2) + k.from(lt, 2), f = n => k.from(al, n);
  const g = [f(8), f(4), f(4), f(4), h].join('-'); if (guardClean(g) && guardClean(h)) return { g, h }; } throw new Error('benchmark-gen: no guard-clean GUID host'); };
const ORDER_SHAPES = {
  // Learned values before secrets: a learned account inside the password.
  'order: a learned account inside a password': c => { const k = c.k, w = 'order: password: ', a = c.req, pw = a.acct + k.pick(['-', '_', '.']) + k.int(2020, 2029) + k.pick(['!', '#', '$']);
    const line = k.pick([
      () => T`connection Password=${V('SECRET', pw, { at: w + 'Password=' })}; Server=${D('schema name', 'tcp')}\n`,
      () => T`set "password": "${V('SECRET', pw, { at: w + 'JSON password' })}"\n`,
      () => T`svc_password=${V('SECRET', pw, { at: w + 'key=value' })}\n`,
      () => T`Authorization: Bearer ${V('SECRET', a.acct + '-' + k.int(2020, 2029) + k.alnum(6), { at: w + 'Bearer' })}\n`]);   // a token's characters only
    return T`User: ${a.account(w + 'User label')}\n${line()}`; },
  // Learned values before GUIDs: a learned host named like one of a GUID's groups.
  'order: a learned host named like a GUID group': c => { const k = c.k, w = 'order: GUID group: ', { g, h } = orderGuidHost(k);
    return T`Hostname: ${c.at('HOST', h, w + 'Hostname label', 'ordhost')}\nAgent ID ${c.at('GUID', g, w + 'GUID', 'ordguid')}\n`; },
  // MAC before IPv6: six two-hex groups at the end of an IPv6 address.
  'order: an IPv6 address ending in MAC-shaped groups': c => { const k = c.k, g = () => k.from('abcdef', 1) + k.from('0123456789abcdef', 1), tail = [g(), g(), g(), g(), g(), g()].join(':');
    return T`Remote IPv6: ${ioc('2001:db8:' + tail)}\nSeen from ${D('schema name', 'ConnectionSuccess')} on the edge.\n`; },
  // Secrets before SIDs: a SID whose sub-authorities have the shape of an SSN (valid SID syntax, 3-2-4 digits).
  'order: a SID whose sub-authorities look like an SSN': c => { const k = c.k, w = 'order: SID: ', dom = k.int(101, 499) + '-' + k.int(10, 89) + '-' + k.int(1001, 4999);
    return T`Source User Id: S-1-5-21-${c.at('SID', dom, w + 'Source User Id', 'ordsid')}-${N(String(k.int(1100, 1999)))}\n`; },
  // The secret-first rule: a literal \n before a password label, the word before it longer than the password.
  'order: a password label after a literal \\n': c => { const k = c.k, w = 'order: label: ', host = k.pick(['configuration', 'appserver', 'deployment', 'webfarm']) + k.int(10, 99), pw = k.alnum(3) + k.pick(['!', '#']) + k.int(1, 9);
    return T`set ${N(host)}\\n${D('schema name', 'Password')}=${V('SECRET', pw, { at: w + 'Password=' })}\n`; },
  // Learned values before cloud ids: the customer's organization inside an Azure resource group's name.
  'order: the organization inside an Azure resource group': c => { const k = c.k, w = 'order: resource group: ', rg = 'rg-' + c.slug + '-' + k.pick(['soc', 'prod', 'sec']);
    return T`Customer: ${c.org(w + 'Customer label')}\nid /subscriptions/${c.at('GUID', k.guid(), w + 'subscription', 'ordsub')}/resourceGroups/${c.at('CLOUD', rg, w + 'resource group', 'ordrg')}/${D('schema name', 'providers/Microsoft.OperationalInsights')}/workspaces\n`; },
  // The old order was right here, and the resolver must keep it (a guard against a resolver that breaks it).
  'order: a GUID as a dotted name\'s first label': c => { const k = c.k, w = 'order: GUID host: ', g = k.guid();
    return T`tenant ${c.at('GUID', g, w + 'tenant', 'ordten')} dns ${c.at('GUID', g, w + 'dns label', 'ordten')}.${N('update-check.net')}\n`; },
  'order: a card after another number': c => { const k = c.k, w = 'order: card: ', card = k.luhn('4' + k.from('0123456789', 14)), g = card.replace(/(\d{4})(?=\d)/g, '$1 ');
    return T`Amount ${N(String(k.int(2, 9)))} ${V('CARD', g, { at: w + 'after a quantity' })}\n`; },
};
const ORDER_SHAPE_NAMES = Object.keys(ORDER_SHAPES);
function orderCases(seed, n) {
  const out = [];
  for (let i = 0; i < n; i++) {
    const name = ORDER_SHAPE_NAMES[i % ORDER_SHAPE_NAMES.length];
    for (let attempt = 0; ; attempt++) {
      const c = makeCase(seed + 15485863, i, attempt);
      c.id = 'k' + String(9000 + i);
      const paste = Object.assign(render(ORDER_SHAPES[name](c)), { shape: name });
      if (!guardCleanPaste(paste)) { if (attempt < 20) continue; throw new Error('benchmark-gen: order case ' + c.id + ' keeps making text the real-data guard refuses: fix the generator'); }
      out.push({ id: c.id, pastes: [paste], attempt });
      break;
    }
  }
  return out;
}

// ---- paste cleanup (release R17, 1.15.6) ------------------------------------------------------------------------
// Copies from a web page that lost part of their layout, from each kind of source (traits any user of the tool has, never one
// organization's page: Naor, 10 Nov 2026): a ticket conversation with the author glued to the time or a menu word, a portal side panel
// with labels glued to their values or on lines of their own, an email whose header lines lost their breaks, an XDR host card with
// fields run together, sentences glued at a lost line break, format characters inside values. The engine reads a tidied copy
// (tidyPaste()); each paste is its own case, scored like the rest, in a table of its own (tests/benchmark.js, "Paste cleanup").
const TIDY_TIMES = k => k.pick([
  () => k.pick(['Nov', 'Oct', 'Sep']) + ' ' + k.int(1, 28) + ', 2026, ' + k.int(1, 12) + ':' + k.pad(k.int(0, 59), 2) + ' ' + k.pick(['AM', 'PM']),
  () => k.int(1, 28) + ' ' + k.pick(['Nov', 'Oct', 'Sep']) + ' 2026, ' + k.pad(k.int(0, 23), 2) + ':' + k.pad(k.int(0, 59), 2),
  () => '2026-11-' + k.pad(k.int(1, 28), 2) + ' ' + k.pad(k.int(0, 23), 2) + ':' + k.pad(k.int(0, 59), 2),
  () => k.pick(['Today', 'Yesterday']) + ' at ' + k.pad(k.int(0, 23), 2) + ':' + k.pad(k.int(0, 59), 2),
  () => k.int(2, 11) + ' ' + k.pick(['minutes', 'hours', 'days']) + ' ago'])();
const TIDY_MENU = ['Internal note', 'Public reply', 'Reply all', 'Show more', 'Copy link', 'Translate', 'Forward message', 'Add comment'];
// A value with a format character inside it (after its third character), as rich text and portals leave them.
const withFormat = (v, ch) => { const t = v.text, at = Math.min(3, t.length - 1); return Object.assign({}, v, { text: t.slice(0, at) + ch + t.slice(at), sub: 'a format character inside' }); };
const TIDY_SHAPES = {
  'tidy: ticket conversation': c => { const k = c.k, w = 'tidy: ticket: ', a = c.req, b = c.an1, p = c.col;
    return [
      T`${a.full(w + 'author glued to the time')}${D('time', TIDY_TIMES(k))}\n`,
      T`Hi team, ${c.host(0, w + 'message body')} stopped responding after the update.\n`,
      T`${b.full(w + 'author glued to a menu word')}${D('button', k.pick(TIDY_MENU))}\n`,
      T`We isolated ${c.host(0, w + 'sentence glued at a lost break')}.Please reset the credentials of ${p.account(w + 'sentence glued at a lost break')}.Thanks, the user signed in from ${ioc(c.iocIps[0])}.\n`,
      T`${b.full(w + 'author glued to the time')}${D('time', TIDY_TIMES(k))}\n`,
      T`${D('Fixture 2 line', 'Please let us know if the activity is expected and legitimate, if NOT:')}\nreset the credentials of the affected user account.`,
    ]; },
  'tidy: portal side panel': c => { const k = c.k, w = 'tidy: panel: ', a = c.col;
    if (k.chance(0.5)) return [
      T`Alert: ${D('alert title', k.pick(['Suspicious PowerShell command line', 'Possible credential dumping', 'Suspicious process injection observed']))}\n`,
      T`Device name\n${c.host(1, w + 'label on its own line')}\nDomain\n${c.adDomV(w + 'label on its own line')}\nUser\n${a.account(w + 'label on its own line')}\n`,
      T`Logged on users\n${c.nbV(w + 'label on its own line')}\\${c.req.account(w + 'label on its own line')}\n`,
      T`Severity\nHigh\nStatus\nNew`];
    return [
      T`Alert: ${D('alert title', k.pick(['Suspicious PowerShell command line', 'Possible credential dumping', 'Suspicious process injection observed']))}\n`,
      T`Device name${c.host(1, w + 'label glued to its value')}\nDomain${c.adDomV(w + 'label glued to its value')}\nUser${c.nbV(w + 'label glued to its value')}\\${a.account(w + 'label glued to its value')}\n`,
      T`Display name${a.full(w + 'label glued to its value')}\n`,
      T`Source Host Name - ${c.host(1, w + 'field before a lost break')}User on source device - ${a.account(w + 'field after a lost break')}\n`,
      T`Severity: High`]; },
  'tidy: sign-in panel': c => { const k = c.k, w = 'tidy: sign-in: ', p = k.pick([c.req, c.mgr]);
    if (k.chance(0.5)) return [
      T`Sign-in event details\nUser\n${p.full(w + 'label on its own line')}\nUsername\n${p.upn(w + 'label on its own line')}\n`,
      T`Object ID: ${guid(c, c.objGuid, w + 'Object ID')}\nIP address\n${N(c.userIp)}\nApplication\n${D('product name', k.pick(APPS))}\nStatus\nSuccess`];
    return [
      T`Sign-in event details\nUser${p.full(w + 'label glued to its value')}\nUsername${p.upn(w + 'label glued to its value')}\n`,
      T`Object ID: ${guid(c, c.objGuid, w + 'Object ID')}\nIP address${N(c.userIp)}\nApplication: ${D('product name', k.pick(APPS))}`]; },
  'tidy: email': c => { const k = c.k, w = 'tidy: email: ', a = c.req, b = c.col;
    return [
      T`From: ${a.full(w + 'header line')} <${a.email(w + 'header line')}>To: ${b.full(w + 'header after a lost break')} <${b.email(w + 'header after a lost break')}>Cc: ${Object.assign(c.at('EMAIL', 'soc@' + c.mailDom, w + 'header after a lost break', 'socmbx'), { sub: 'shared mailbox', role: 'mailbox' })}\n`,
      T`Subject: Suspicious sign-in for ${a.account(w + 'value before a lost break')}Date: Fri, 7 Nov 2026 10:21:04 +0200\n\n`,
      T`Hi ${b.firstName(w + 'greeting')},\nthe sign-in from ${ioc(c.iocIps[1])} was me.Please close the ticket.Thanks,\n${a.full(w + 'signature')}`]; },
  'tidy: XDR host card': c => { const k = c.k, w = 'tidy: XDR: ';
    return [
      T`Host info\nHost Name: ${c.host(2, w + 'value before a lost break')}Public IP: ${ip(c, c.pubIp, w + 'field after a lost break')}Private IP: ${c.intIp(2, w + 'field after a lost break')}\n`,
      T`Logged on users: ${c.nbV(w + 'value before a lost break')}\\${c.req.account(w + 'value before a lost break')}Agent ID: ${guid(c, c.agentGuid, w + 'field after a lost break')}\n`,
      T`Causality chain: ${D('process name', 'explorer.exe')} > ${D('process name', k.pick(PROCS))}`]; },
  'tidy: format characters': c => { const k = c.k, w = 'tidy: format: ', a = c.req, ch = k.pick(['​', '­', '⁠', '﻿']);
    return [
      T`User: ${withFormat(a.account(w + 'inside an account'), ch)}\nDevice: ${withFormat(c.host(0, w + 'inside a host'), ch)}\n`,
      T`Please reset the password of ${withFormat(a.email(w + 'inside an address'), ch)} today.\n`,
      T`UPN: ‎${a.upn(w + 'after the label')}‏\n`,
      T`${a.account(w + 'written plainly')} logged on to ${c.host(0, w + 'written plainly')} at 10:42.`]; },
  // Gaps of 9 to 23 Nov 2026 (1.15.9): a ticket's text exported with its line breaks written as literal \n (and \r\n, \t): the labels
  // after them are fields, the account before one is no DOMAIN of a DOMAIN\user pair, and the executable before one stays a decoy.
  'tidy: escaped export': c => { const k = c.k, w = 'tidy: escaped: ', a = c.req, p = c.col;
    return [
      T`Description: Alert details:\\nUser: ${a.account(w + 'field after an escaped break')}\\nHost: ${c.host(0, w + 'field after an escaped break')}\\nSeverity: High\\n`,
      T`The user ${a.account(w + 'value before an escaped break')}\\nwas isolated on ${c.host(0, w + 'value before an escaped break')}\\r\\nContact ${p.full(w + 'name after an escaped break')}.\\n`,
      T`Process: ${D('process name', k.pick(PROCS))}\\nParent: ${D('process name', 'explorer.exe')}\\n\\tStatus: closed`]; },
  // The suite's brief of 8 Dec 2026 (1.15.29): a leak alert's card rows and its table of found credentials, each key glued to its value.
  'tidy: leak alert card': c => { const w = 'tidy: leak card: ', a = c.req;
    const site = where => Object.assign(c.at('DOMAIN', 'portal.' + c.webDom, w + where, 'dom:portal'), { role: 'customer' });
    return [
      T`Login page: ${site('card row')}\n`,
      T`Login page${site('card row glued')}\nMatched term${site('card row glued')}\n`,
      T`email${a.email(w + 'table cell glued')}\tdomain${Object.assign(c.at('DOMAIN', c.webDom, w + 'table cell glued', 'dom:web'), { role: 'customer' })}\tpassword********\n`,
      T`Leaked account: ${a.email(w + 'written plainly')}`]; },
};
const TIDY_SHAPE_NAMES = Object.keys(TIDY_SHAPES);
function tidyCases(seed, n) {
  const out = [];
  for (let i = 0; i < n; i++) {
    const name = TIDY_SHAPE_NAMES[i % TIDY_SHAPE_NAMES.length];
    for (let attempt = 0; ; attempt++) {
      const c = makeCase(seed + 32452843, i, attempt);
      c.id = 'k' + String(9500 + i);
      const paste = Object.assign(render(TIDY_SHAPES[name](c)), { shape: name });
      if (!guardCleanPaste(paste)) { if (attempt < 20) continue; throw new Error('benchmark-gen: paste cleanup case ' + c.id + ' keeps making text the real-data guard refuses: fix the generator'); }
      out.push({ id: c.id, pastes: [paste], attempt });
      break;
    }
  }
  return out;
}

// ---- general formats (release R19, 1.15.8) ------------------------------------------------------------------
// The formats of other common security and IT tools, beyond Microsoft (Naor, 10 Nov 2026): each shape follows the field names and layout
// of the tool's public documentation (its log or export format), every value synthetic and guard-clean. Never a keyword, name or layout of
// one organization: the product stays general (Naor, 10 Nov 2026). Each paste is its own case, scored like the rest, in a table of its own
// with the prefix "gen." (tests/benchmark.js, "General formats"), so the Microsoft parts' baseline does not move by itself.
const GEN_TIME = k => '2026-11-' + k.pad(k.int(1, 28), 2) + 'T' + k.pad(k.int(0, 23), 2) + ':' + k.pad(k.int(0, 59), 2) + ':' + k.pad(k.int(0, 59), 2);
const GEN_SYSLOG_TIME = k => 'Nov ' + String(k.int(1, 28)).padStart(2, ' ') + ' ' + k.pad(k.int(0, 23), 2) + ':' + k.pad(k.int(0, 59), 2) + ':' + k.pad(k.int(0, 59), 2);
const GEN_UA = ['Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36', 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15',
  'aws-cli/2.15.30 Python/3.11.8 Windows/10 exe/AMD64', 'kubectl/v1.29.2 (linux/amd64) kubernetes/4b8e819', 'curl/8.4.0', 'python-requests/2.31.0'];
const GEN_PEOPLE = c => [c.req, c.col, c.mgr];
// A person's account, address or display name, by the place's usual form.
const genUser = (k, p, w) => k.pick([() => p.account(w), () => p.account(w), () => p.upn(w)])();
const GENERAL_SHAPES = {
  // Splunk search results exported as CSV (the Common Information Model's field names: user, src, dest, action, app; host is the machine that sent the event).
  'general: Splunk CSV': c => { const k = c.k, w = 'general: Splunk CSV: ', q = k.chance(0.6) ? '"' : '';
    const cell = v => q ? [q, v, q] : v, row = cells => [...cells.flatMap((v, i) => [i ? ',' : '', cell(v)]), '\n'];
    const out = [row(['_time', 'host', 'source', 'sourcetype', 'user', 'src', 'dest', 'action', 'app', 'signature', 'count'])];
    for (let i = 0, n = k.int(3, 6); i < n; i++) { const p = k.pick(GEN_PEOPLE(c)), h = k.int(0, 2);
      out.push(row([GEN_TIME(k) + '.000+0200', c.dcV(w + 'host column'), D('schema name', 'WinEventLog:Security'), 'WinEventLog', p.account(w + 'user column'), c.intIp(h, w + 'src column'), c.host(h, w + 'dest column'),
        k.pick(['success', 'failure']), D('schema name', k.pick(['win:remote', 'win:local', 'ntlm'])), D('alert title', k.pick(['An account was successfully logged on', 'An account failed to log on'])), String(k.int(1, 40))])); }
    return out; },

  // Splunk search results exported as JSON, one result per line (the Windows add-on's field names: Account_Name, ComputerName…).
  'general: Splunk JSON': c => { const k = c.k, w = 'general: Splunk JSON: ', out = [];
    for (let i = 0, n = k.int(2, 4); i < n; i++) { const p = k.pick(GEN_PEOPLE(c)), h = k.int(0, 2);
      out.push(J({ preview: false, offset: i, result: { _time: GEN_TIME(k) + '.000+02:00', host: c.dcV(w + 'host'), source: D('schema name', 'WinEventLog:Security'), sourcetype: 'WinEventLog', EventCode: k.pick(['4624', '4625', '4648']),
        Account_Name: p.account(w + 'Account_Name'), Account_Domain: c.nbV(w + 'Account_Domain'), ComputerName: C(c.host(h, w + 'ComputerName'), '.', c.adDomV(w + 'ComputerName')),
        Workstation_Name: c.host(h, w + 'Workstation_Name'), Source_Network_Address: c.intIp(h, w + 'Source_Network_Address'), Logon_Type: '3', user: p.account(w + 'user'), dest: c.host(h, w + 'dest') } }), '\n'); }
    return out; },

  // CrowdStrike Falcon detections: a DetectionSummaryEvent of the streaming API (the SIEM connector's output).
  'general: CrowdStrike Falcon': c => { const k = c.k, w = 'general: CrowdStrike: ', a = k.pick(GEN_PEOPLE(c)), aid = k.hex(32), cid = k.hex(32), det = String(k.int(10000000000, 49999999999));
    return J({ metadata: { customerIDString: guid(c, cid, w + 'customerIDString'), offset: k.int(1000, 49999), eventType: 'DetectionSummaryEvent', eventCreationTime: 1794045662000 + k.int(0, 99999), version: '1.0' },
      event: { ProcessStartTime: 1794045600, ProcessEndTime: 0, ProcessId: 38695322123, ParentProcessId: 38694110022, ComputerName: c.host(0, w + 'ComputerName'), UserName: a.account(w + 'UserName'),
        DetectName: D('alert title', k.pick(['Credential Theft', 'Suspicious Activity', 'Malicious Document'])), Severity: 4, SeverityName: 'High', FileName: D('process name', 'rundll32.exe'),
        FilePath: '\\Device\\HarddiskVolume3\\Windows\\System32', CommandLine: C('rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump 624 C:\\Users\\', a.account(w + 'CommandLine profile path'), '\\AppData\\Local\\Temp\\out.dmp full'),
        SHA256String: D('file hash', k.hex(64)), MD5String: D('file hash', k.hex(32)), MachineDomain: c.nbV(w + 'MachineDomain'), SensorId: guid(c, aid, w + 'SensorId'),
        DetectId: C('ldt:', guid(c, aid, w + 'DetectId'), ':' + det), LocalIP: c.intIp(0, w + 'LocalIP'), MACAddress: c.at('MAC', c.mac.replace(/:/g, '-'), w + 'MACAddress', 'mac'),
        Tactic: 'Credential Access', Technique: 'OS Credential Dumping', PatternDispositionDescription: 'Detection, standard detection.',
        FalconHostLink: C('https://falcon.crowdstrike.com/activity/detections/detail/', guid(c, aid, w + 'FalconHostLink'), '/' + det) } }, 2); },

  // AWS CloudTrail: one record (an assumed role or an IAM user calling an API).
  'general: AWS CloudTrail': c => { const k = c.k, w = 'general: CloudTrail: ', a = c.req, acct = c.at('CLOUD', c.awsAcct, w + 'account id', 'awsacct'), role = N(k.pick(['SecOps-Admin', 'ReadOnly', 'PowerUser']));   // a role name: neutral (the engine's ARN rule masks it as CLOUD by design)
    const assumed = k.chance(0.5);
    const ident = assumed
      ? { type: 'AssumedRole', principalId: C(N('AROA' + k.alnum(17, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567')), ':', a.account(w + 'principalId')), arn: C('arn:aws:sts::', acct, ':assumed-role/', role, '/', a.account(w + 'assumed-role ARN')),
          accountId: acct, accessKeyId: sec(c, 'ASIA' + k.alnum(16, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'), w + 'accessKeyId'),
          sessionContext: { sessionIssuer: { type: 'Role', arn: C('arn:aws:iam::', acct, ':role/', role), accountId: acct, userName: role }, attributes: { creationDate: GEN_TIME(k) + 'Z', mfaAuthenticated: 'true' } } }
      : { type: 'IAMUser', principalId: N('AIDA' + k.alnum(17, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567')), arn: C('arn:aws:iam::', acct, ':user/', a.account(w + 'IAM user ARN')), accountId: acct,
          accessKeyId: sec(c, c.awsId, w + 'accessKeyId'), userName: a.account(w + 'userIdentity userName') };
    return J({ eventVersion: '1.08', userIdentity: ident, eventTime: GEN_TIME(k) + 'Z', eventSource: 'iam.amazonaws.com', eventName: D('schema name', 'CreateAccessKey'), awsRegion: 'us-east-1',
      sourceIPAddress: N(c.userIp), userAgent: D('user agent', GEN_UA[2]), requestParameters: { userName: c.col.account(w + 'requestParameters userName') },
      responseElements: { accessKey: { userName: c.col.account(w + 'responseElements userName'), status: 'Active', accessKeyId: sec(c, 'AKIA' + k.alnum(16, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'), w + 'new accessKeyId') } },
      requestID: guid(c, c.corrGuid, w + 'requestID'), eventID: guid(c, c.msgGuid, w + 'eventID'), readOnly: false, eventType: 'AwsApiCall', managementEvent: true, recipientAccountId: acct, eventCategory: 'Management' }, 2); },

  // Azure activity log: one event as the portal exports it (caller, httpRequest, authorization scope, resource id).
  'general: Azure activity log': c => { const k = c.k, w = 'general: Azure activity: ', a = c.req, vm = 'vm-' + c.slug.slice(0, 8) + '-' + k.pad(k.int(1, 20), 2);
    const sub = () => guid(c, c.subGuid, w + 'subscription'), rg = () => c.at('CLOUD', c.rg, w + 'resource group', 'rg'), vmv = () => c.at('CLOUD', vm, w + 'virtual machine', 'vm');
    const rid = () => C('/subscriptions/', sub(), '/resourceGroups/', rg(), '/providers/Microsoft.Compute/virtualMachines/', vmv());
    return J({ authorization: { action: 'Microsoft.Compute/virtualMachines/runCommand/action', scope: rid() }, caller: a.upn(w + 'caller'), channels: 'Operation',
      correlationId: guid(c, c.corrGuid, w + 'correlationId'), eventDataId: guid(c, c.objGuid, w + 'eventDataId'), eventName: { value: 'EndRequest', localizedValue: 'End request' },
      category: { value: 'Administrative' }, eventTimestamp: GEN_TIME(k) + '.0031234Z', level: 'Informational', operationName: { value: D('schema name', 'Microsoft.Compute/virtualMachines/runCommand/action'), localizedValue: 'Run Command on Virtual Machine' },
      resourceGroupName: rg(), resourceProviderName: { value: 'Microsoft.Compute' }, resourceId: rid(), status: { value: 'Succeeded' }, subscriptionId: sub(), tenantId: guid(c, c.tenantGuid, w + 'tenantId'),
      httpRequest: { clientRequestId: guid(c, c.agentGuid, w + 'clientRequestId'), clientIpAddress: N(c.userIp), method: 'POST' } }, 2); },

  // Google Cloud audit log: an Admin Activity entry (protoPayload, authenticationInfo, requestMetadata, resource labels).
  'general: Google Cloud audit': c => { const k = c.k, w = 'general: GCP audit: ', a = c.req, proj = c.slug.slice(0, 10) + '-prod-' + k.int(100, 499), inst = c.hosts[0].toLowerCase().replace(/[^a-z0-9-]/g, '-');
    const pj = () => c.at('CLOUD', proj, w + 'project id', 'gcpproj'), iv = () => c.at('HOST', inst, w + 'instance name', 'gcpinst');
    return J({ protoPayload: { '@type': 'type.googleapis.com/google.cloud.audit.AuditLog', status: {}, authenticationInfo: { principalEmail: a.email(w + 'principalEmail') },
      requestMetadata: { callerIp: N(c.userIp), callerSuppliedUserAgent: D('user agent', GEN_UA[0]) }, serviceName: 'compute.googleapis.com', methodName: D('schema name', 'v1.compute.instances.setMetadata'),
      resourceName: C('projects/', pj(), '/zones/us-central1-a/instances/', iv()), authorizationInfo: [{ permission: 'compute.instances.setMetadata', granted: true }] },
      insertId: k.alnum(12).toLowerCase(), resource: { type: 'gce_instance', labels: { instance_id: String(k.int(1000000000, 4999999999)) + k.pad(k.int(0, 999), 3), project_id: pj(), zone: 'us-central1-a' } },
      timestamp: GEN_TIME(k) + '.003Z', severity: 'NOTICE', logName: C('projects/', pj(), '/logs/cloudaudit.googleapis.com%2Factivity') }, 2); },

  // Okta System Log: one event (actor, client, outcome, target).
  'general: Okta System Log': c => { const k = c.k, w = 'general: Okta: ', a = c.req, t = c.col;
    return J({ actor: { id: N('00u' + k.alnum(17)), type: 'User', alternateId: a.upn(w + 'actor alternateId'), displayName: a.full(w + 'actor displayName') },
      client: { userAgent: { rawUserAgent: D('user agent', GEN_UA[0]), os: 'Windows 10', browser: 'CHROME' }, zone: 'null', device: 'Computer', ipAddress: N(c.userIp),
        geographicalContext: { city: c.cityV(w + 'client city'), country: N(c.country) } },
      displayMessage: k.pick(['Reset password for user', 'Add user to group membership', 'User login to Okta']), eventType: D('schema name', k.pick(['user.account.reset_password', 'group.user_membership.add', 'user.session.start'])),
      outcome: { result: 'SUCCESS', reason: null }, published: GEN_TIME(k) + '.003Z', severity: 'INFO', uuid: guid(c, c.msgGuid, w + 'uuid'), version: '0',
      transaction: { type: 'WEB', id: N(k.alnum(20)) }, target: [{ id: N('00u' + k.alnum(17)), type: 'User', alternateId: t.upn(w + 'target alternateId'), displayName: t.full(w + 'target displayName') }] }, 2); },

  // Google Workspace audit: an Admin SDK Reports activity (actor, ipAddress, events with parameters).
  'general: Google Workspace audit': c => { const k = c.k, w = 'general: Workspace: ', a = c.mgr, t = c.req, adminEvt = k.chance(0.5);
    return J({ kind: 'admin#reports#activity', id: { time: GEN_TIME(k) + '.003Z', uniqueQualifier: '-' + k.digits(18), applicationName: adminEvt ? 'admin' : 'login', customerId: N('C0' + k.alnum(7).toLowerCase()) },
      actor: { callerType: 'USER', email: a.email(w + 'actor email'), profileId: N(k.digits(21)) }, ipAddress: N(c.userIp),
      events: adminEvt
        ? [{ type: 'USER_SETTINGS', name: D('schema name', 'CHANGE_PASSWORD'), parameters: [{ name: 'USER_EMAIL', value: t.email(w + 'USER_EMAIL parameter') }] }]
        : [{ type: 'login', name: D('schema name', 'login_success'), parameters: [{ name: 'login_type', value: 'google_password' }, { name: 'is_suspicious', boolValue: false }] }] }, 2); },

  // Elastic Common Schema (ECS) JSON: host, user, source, agent, process; nested as Elasticsearch stores it, or flattened as Kibana shows it.
  'general: Elastic ECS': c => { const k = c.k, w = 'general: ECS: ', a = c.col, flatKeys = k.chance(0.5);
    const doc = { '@timestamp': GEN_TIME(k) + '.003Z', event: { kind: 'event', category: ['authentication'], action: D('schema name', 'logged-in'), outcome: 'success' },
      host: { name: c.host(1, w + 'host.name'), hostname: c.host(1, w + 'host.hostname'), ip: [c.intIp(1, w + 'host.ip')], mac: [c.at('MAC', c.mac.replace(/:/g, '-'), w + 'host.mac', 'mac')], os: { family: 'windows' } },
      user: { name: a.account(w + 'user.name'), domain: c.nbV(w + 'user.domain'), email: a.email(w + 'user.email'), full_name: a.full(w + 'user.full_name') },
      source: { ip: ioc(c.iocIps[0]), port: k.int(1024, 49999) }, agent: { id: guid(c, c.agentGuid, w + 'agent.id'), name: c.host(1, w + 'agent.name'), type: 'winlogbeat', version: '8.11.0' },
      process: { name: D('process name', k.pick(PROCS)), pid: k.int(1000, 9999) } };
    if (!flatKeys) return J(doc, 2);
    const flatDoc = {}; const walk = (o, pre) => { for (const [kk, v] of Object.entries(o)) { if (v && typeof v === 'object' && !Array.isArray(v) && !v.k) walk(v, pre + kk + '.'); else flatDoc[pre + kk] = v; } };
    walk(doc, ''); return J(flatDoc, 2); },

  // Palo Alto Networks firewall: a TRAFFIC or THREAT log as syslog (PAN-OS's comma-separated fields), or the web interface's CSV export with its header.
  // Since 1.15.10 (gaps of 24 Nov 2026, item 11) the device's serial number is a value, CLOUD, as FortiGate's devid (it was neutral text).
  'general: Palo Alto firewall': c => { const k = c.k, w = 'general: Palo Alto: ', a = k.pick(GEN_PEOPLE(c)), serial = '0' + k.digits(11), threat = k.chance(0.5);
    const user = () => [c.nbV(w + 'Source User'), '\\', a.account(w + 'Source User')];
    if (k.chance(0.5)) {
      const fields = ['1', '2026/11/07 10:0' + k.int(0, 9) + ':02', c.at('CLOUD', serial, w + 'serial field', 'paserial'), threat ? 'THREAT' : 'TRAFFIC', threat ? 'url' : 'end', '2561', '2026/11/07 10:0' + k.int(0, 9) + ':02', c.intIp(0, w + 'Source Address'), ioc(c.iocIps[0]),
        N(c.pubIp), ioc(c.iocIps[0]), 'Allow-Outbound', user(), '', D('schema name', threat ? 'web-browsing' : 'ssl'), 'vsys1', 'trust', 'untrust', 'ethernet1/2', 'ethernet1/1', 'Forward-Logs', '2026/11/07 10:01:02',
        k.digits(6), '1', String(k.int(1024, 49999)), '443', String(k.int(1024, 49999)), '443', '0x400019', 'tcp', threat ? 'alert' : 'allow'];
      if (threat) fields.push(['"', D('defanged IOC', c.attacker.replace(/\./g, '[.]') + '/verify/index.html'), '"'], '(9999)', 'phishing', 'informational', 'client-to-server');   // the URL field in quotes, as PAN-OS writes it
      else fields.push(String(k.int(1000, 49999)), String(k.int(100, 4999)), String(k.int(100, 49999)), '20', '2026/11/07 10:00:40', '20', 'any');
      fields.push('', '', '0', c.fwV(w + 'Device Name'));
      return [T`<14>${GEN_SYSLOG_TIME(k)} `, c.fwV(w + 'syslog host'), ' ', fields.flatMap((f, i) => [i ? ',' : '', f])];
    }
    const head = 'Receive Time,Serial #,Type,Source address,Destination address,NAT Source IP,Rule,Source User,Destination User,Application,Source Zone,Destination Zone,Action,Device Name\n';
    const out = [head];
    for (let i = 0, n = k.int(2, 4); i < n; i++) { const p = k.pick(GEN_PEOPLE(c)), h = k.int(0, 2);
      out.push('2026/11/07 10:0' + k.int(0, 9) + ':' + k.pad(k.int(0, 59), 2) + ',', c.at('CLOUD', serial, w + 'Serial # column', 'paserial'), ',TRAFFIC,', c.intIp(h, w + 'Source address column'), ',', ioc(c.iocIps[i % 2]), ',', N(c.pubIp), ',Allow-Outbound,',
        c.nbV(w + 'Source User column'), '\\', p.account(w + 'Source User column'), ',,', D('schema name', k.pick(['ssl', 'web-browsing', 'dns'])), ',trust,untrust,allow,', c.fwV(w + 'Device Name column'), '\n'); }
    return out; },

  // Fortinet FortiGate: a traffic log (key=value, quoted strings), the keys any FortiGate log shows.
  'general: Fortinet FortiGate': c => { const k = c.k, w = 'general: FortiGate: ', a = k.pick(GEN_PEOPLE(c)), dev = 'FG' + k.pick(['100F', '60F', '200E']) + 'TK' + k.digits(8);
    return T`date=2026-11-0${k.int(1, 9)} time=10:0${k.int(0, 9)}:02 devname="${c.fwV(w + 'devname')}" devid="${c.at('CLOUD', dev, w + 'devid', 'fgtdev')}" logid="0000000013" type="traffic" subtype="forward" level="notice" vd="root" srcip=${c.intIp(0, w + 'srcip')} srcname="${c.host(0, w + 'srcname')}" srcport=${k.int(1024, 49999)} srcintf="port2" srcintfrole="lan" dstip=${ioc(c.iocIps[0])} dstport=443 dstintf="wan1" dstintfrole="wan" sessionid=${k.digits(6)} proto=6 action="close" policyid=${k.int(1, 40)} service="HTTPS" trandisp="snat" transip=${N(c.pubIp)} duration=${k.int(1, 300)} sentbyte=${k.int(100, 49999)} rcvdbyte=${k.int(100, 49999)} user="${a.account(w + 'user')}" group="VPN-Users" authserver="LDAP-AD" srcmac="${c.at('MAC', c.mac.replace(/-/g, ':').toLowerCase(), w + 'srcmac', 'mac')}" osname="Windows" unauthuser="${a.account(w + 'unauthuser')}" unauthusersource="kerberos"`; },

  // Generic syslog: RFC 3164 and RFC 5424 lines from common daemons.
  'general: syslog': c => { const k = c.k, w = 'general: syslog: ', a = c.req, b = c.col;
    const lines = k.shuffle([
      T`<38>${GEN_SYSLOG_TIME(k)} ${c.host(2, w + 'RFC 3164 host')} sshd[${k.int(1000, 4999)}]: Accepted password for ${a.account(w + 'sshd Accepted')} from ${N(c.userIp)} port ${k.int(1024, 49999)} ssh2`,
      T`<86>${GEN_SYSLOG_TIME(k)} ${c.host(2, w + 'RFC 3164 host')} sudo: pam_unix(sudo:session): session opened for user root(uid=0) by ${a.account(w + 'sudo by')}(uid=1001)`,
      T`<165>1 ${GEN_TIME(k)}.003Z ${c.host(0, w + 'RFC 5424 host')}.${c.adDomV(w + 'RFC 5424 host')} postfix/smtpd ${k.int(1000, 4999)} - - ${N(k.hex(9).toUpperCase())}: client=unknown[${ioc(c.iocIps[1])}], sasl_method=LOGIN, sasl_username=${b.email(w + 'postfix sasl_username')}`,
      T`<134>1 ${GEN_TIME(k)}Z ${c.host(1, w + 'RFC 5424 host')} vpnd ${k.int(1000, 4999)} AUTH [meta sequenceId="${k.int(1, 999)}"] user=${b.account(w + 'user=')} result=success src=${c.intIp(1, w + 'src=')}`,
    ]);
    return lines.slice(0, k.int(3, 4)).map((l, i) => [i ? '\n' : '', l]); },

  // CEF (ArcSight Common Event Format): the standard extension keys.
  'general: CEF': c => { const k = c.k, w = 'general: CEF: ', a = c.req, b = c.col;
    return T`CEF:0|Example|Sensor|2.1|${k.int(1000, 4999)}|${D('alert title', k.pick(['Port scan detected', 'Brute force attempt', 'Malware detected']))}|7|rt=Nov 07 2026 10:0${k.int(0, 9)}:02 src=${c.intIp(0, w + 'src')} spt=${k.int(1024, 49999)} dst=${ioc(c.iocIps[0])} dpt=445 proto=TCP suser=${a.account(w + 'suser')} sntdom=${c.nbV(w + 'sntdom')} shost=${c.host(0, w + 'shost')} smac=${c.at('MAC', c.mac.replace(/-/g, ':'), w + 'smac', 'mac')} duser=${b.account(w + 'duser')} dntdom=${c.nbV(w + 'dntdom')} dhost=${c.host(2, w + 'dhost')} dvchost=${c.fwV(w + 'dvchost')} fname=${D('file name', k.alnum(8).toLowerCase() + '.exe')} filePath=C:\\Users\\${a.account(w + 'filePath profile')}\\Downloads cs1Label=Policy cs1=Default act=blocked`; },

  // LEEF (IBM QRadar's Log Event Extended Format): version 1.0 with tabs, or 2.0 with its own delimiter.
  'general: LEEF': c => { const k = c.k, w = 'general: LEEF: ', a = k.pick(GEN_PEOPLE(c)), v2 = k.chance(0.5), d = v2 ? '^' : '\t';
    const kv = [['devTime', 'Nov 07 2026 10:0' + k.int(0, 9) + ':02'], ['src', c.intIp(0, w + 'src')], ['dst', ioc(c.iocIps[0])], ['srcPort', String(k.int(1024, 49999))], ['dstPort', '443'],
      ['usrName', a.account(w + 'usrName')], ['domain', c.nbV(w + 'domain')], ['identSrc', c.intIp(0, w + 'identSrc')], ['identHostName', c.host(0, w + 'identHostName')],
      ['identNetBios', c.host(0, w + 'identNetBios')], ['identMAC', c.at('MAC', c.mac.replace(/:/g, '-'), w + 'identMAC', 'mac')], ['sev', '3'], ['cat', 'Authentication']];
    return [v2 ? 'LEEF:2.0|Example|NAC|3.1|UserLogon|^|' : 'LEEF:1.0|Example|NAC|3.1|UserLogon|', kv.flatMap(([kk, v], i) => [i ? d : '', kk + '=', v])]; },

  // Linux /var/log/auth.log: sshd, PAM, sudo, su, useradd, systemd-logind.
  'general: Linux auth.log': c => { const k = c.k, w = 'general: auth.log: ', a = c.req, b = c.col, h = () => c.host(2, w + 'syslog host'), pid = () => k.int(1000, 4999);
    const lines = [
      T`${GEN_SYSLOG_TIME(k)} ${h()} sshd[${pid()}]: Accepted publickey for ${a.account(w + 'sshd Accepted')} from ${N(c.userIp)} port ${k.int(1024, 49999)} ssh2: ED25519 SHA256:${N(k.alnum(43))}`,
      T`${GEN_SYSLOG_TIME(k)} ${h()} sshd[${pid()}]: pam_unix(sshd:session): session opened for user ${a.account(w + 'session opened for user')}(uid=1001) by (uid=0)`,
      T`${GEN_SYSLOG_TIME(k)} ${h()} sudo:     ${a.account(w + 'sudo user')} : TTY=pts/0 ; PWD=/home/${a.account(w + 'sudo PWD')} ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow`,
      T`${GEN_SYSLOG_TIME(k)} ${h()} su: (to root) ${a.account(w + 'su (to root)')} on pts/1`,
      T`${GEN_SYSLOG_TIME(k)} ${h()} useradd[${pid()}]: new user: name=${b.account(w + 'useradd new user')}, UID=1002, GID=1002, home=/home/${b.account(w + 'useradd home')}, shell=/bin/bash, from=/dev/pts/0`,
      T`${GEN_SYSLOG_TIME(k)} ${h()} systemd-logind[${pid()}]: New session ${k.int(2, 99)} of user ${a.account(w + 'systemd-logind of user')}.`,
      T`${GEN_SYSLOG_TIME(k)} ${h()} sshd[${pid()}]: Failed password for invalid user ${N(k.pick(['oracle', 'test', 'ubuntu']))} from ${ioc(c.iocIps[1])} port ${k.int(1024, 49999)} ssh2`,
      T`${GEN_SYSLOG_TIME(k)} ${h()} passwd[${pid()}]: pam_unix(passwd:chauthtok): password changed for ${b.account(w + 'password changed for')}`,
    ];
    return k.shuffle(lines).slice(0, k.int(5, 8)).map((l, i) => [i ? '\n' : '', l]); },

  // Web server access logs: Apache and nginx combined format with an authenticated user, or IIS in the W3C extended format.
  'general: web access log': c => { const k = c.k, w = 'general: web access: ', a = k.pick(GEN_PEOPLE(c));
    if (k.chance(0.5)) {
      const out = [];
      for (let i = 0, n = k.int(2, 4); i < n; i++) { const p = k.pick(GEN_PEOPLE(c));
        out.push(T`${c.ipOr(k.docIp(), i % 3, w + 'client IP')} - ${p.account(w + 'remote user')} [0${k.int(1, 9)}/Nov/2026:10:0${k.int(0, 9)}:02 +0200] "GET /hr/payroll/report?id=${k.int(100, 999)} HTTP/1.1" ${k.pick(['200', '302', '403'])} ${k.int(100, 49999)} "`,
          L('https://', Object.assign(c.at('DOMAIN', 'intranet.' + c.webDom, w + 'referer host', 'intranet'), { role: 'customer' }), '/home'), T`" "${D('user agent', GEN_UA[k.int(0, 1)])}"\n`); }
      return out; }
    const out = ['#Software: Microsoft Internet Information Services 10.0\n#Version: 1.0\n#Date: 2026-11-07 10:00:00\n#Fields: date time s-sitename s-computername s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) sc-status sc-substatus sc-win32-status time-taken\n'];
    for (let i = 0, n = k.int(2, 4); i < n; i++) { const p = k.pick(GEN_PEOPLE(c)), dom = k.chance(0.5);
      out.push(T`2026-11-07 10:0${k.int(0, 9)}:${k.pad(k.int(0, 59), 2)} W3SVC1 ${c.host(2, w + 's-computername')} ${c.intIp(2, w + 's-ip')} POST /owa/auth.owa - 443 `, dom ? [c.nbV(w + 'cs-username'), '\\'] : '', p.account(w + 'cs-username'),
        ' ', c.ipOr(k.docIp(), (i + 1) % 3, w + 'c-ip'), ' ', D('user agent', GEN_UA[0].replace(/ /g, '+')), ` ${k.pick(['200', '302', '401'])} 0 0 ${k.int(10, 999)}\n`); }
    return out; },

  // Windows events exported as XML (Event Viewer's XML view, wevtutil): a logon or a Sysmon process creation.
  'general: Windows event XML': c => { const k = c.k, w = 'general: event XML: ', a = c.req, nl = k.chance(0.5) ? '\n' : '', sp = s => nl ? s : '';
    const sys = (id, prov, chan) => [`<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">${nl}${sp('  ')}<System>${nl}${sp('    ')}<Provider Name="${prov}"/>${nl}${sp('    ')}<EventID>${id}</EventID>${nl}`,
      `${sp('    ')}<TimeCreated SystemTime="${GEN_TIME(k)}.0031234Z"/>${nl}${sp('    ')}<EventRecordID>${k.digits(6)}</EventRecordID>${nl}${sp('    ')}<Channel>${chan}</Channel>${nl}${sp('    ')}<Computer>`, c.host(0, w + '<Computer>'), '.', c.adDomV(w + '<Computer>'),
      `</Computer>${nl}${sp('    ')}<Security UserID="S-1-5-21-`, c.at('SID', c.sidDom, w + 'Security UserID', 'sid'), `-${c.rid}"/>${nl}${sp('  ')}</System>${nl}${sp('  ')}<EventData>${nl}`];
    const data = (n, v) => [sp('    '), `<Data Name="${n}">`, v, `</Data>${nl}`];
    if (k.chance(0.5)) return [sys(4624, 'Microsoft-Windows-Security-Auditing', 'Security'), data('SubjectUserSid', D('well-known SID', 'S-1-5-18')), data('SubjectUserName', [c.host(0, w + 'SubjectUserName'), '$']),
      data('SubjectDomainName', c.nbV(w + 'SubjectDomainName')), data('TargetUserName', a.account(w + 'TargetUserName')), data('TargetDomainName', c.nbV(w + 'TargetDomainName')), data('LogonType', '3'),
      data('WorkstationName', c.host(2, w + 'WorkstationName')), data('IpAddress', c.intIp(2, w + 'IpAddress')), data('IpPort', String(k.int(1024, 49999))), `${sp('  ')}</EventData>${nl}</Event>`];
    return [sys(1, 'Microsoft-Windows-Sysmon', 'Microsoft-Windows-Sysmon/Operational'), data('Image', D('process name', 'C:\\Windows\\System32\\' + k.pick(PROCS))),
      data('CommandLine', [D('process name', k.pick(PROCS)), ' -nop -w hidden -enc ', N(k.alnum(24))]), data('CurrentDirectory', ['C:\\Users\\', a.account(w + 'CurrentDirectory'), '\\']),
      data('User', [c.nbV(w + 'User'), '\\', a.account(w + 'User')]), data('LogonGuid', ['{', guid(c, c.corrGuid, w + 'LogonGuid'), '}']), data('Hashes', ['SHA256=', D('file hash', k.hex(64).toUpperCase())]),
      data('ParentImage', D('process name', 'C:\\Windows\\explorer.exe')), `${sp('  ')}</EventData>${nl}</Event>`]; },

  // Windows events exported as CSV: Event Viewer's "Save as CSV" (the message in the last column), or PowerShell's Export-Csv.
  'general: Windows event CSV': c => { const k = c.k, w = 'general: event CSV: ', a = c.req;
    const msg = ['"An account was successfully logged on.\n\nSubject:\n\tSecurity ID:\t\tS-1-5-18\n\tAccount Name:\t\t', c.host(0, w + 'Subject Account Name'), '$\n\tAccount Domain:\t\t', c.nbV(w + 'Account Domain'),
      '\n\tLogon ID:\t\t0x3E7\n\nNew Logon:\n\tSecurity ID:\t\tS-1-5-21-', c.at('SID', c.sidDom, w + 'Security ID', 'sid'), '-' + c.rid, '\n\tAccount Name:\t\t', a.account(w + 'New Logon Account Name'), '\n\tAccount Domain:\t\t', c.nbV(w + 'Account Domain'),
      '\n\nNetwork Information:\n\tWorkstation Name:\t', c.host(2, w + 'Workstation Name'), '\n\tSource Network Address:\t', c.intIp(2, w + 'Source Network Address'), '\n\tSource Port:\t\t' + k.int(1024, 49999) + '"'];
    if (k.chance(0.5)) return ['Level,Date and Time,Source,Event ID,Task Category\n', 'Information,11/7/2026 10:0' + k.int(0, 9) + ':02 AM,Microsoft-Windows-Security-Auditing,4624,Logon,', msg];
    return ['"TimeCreated","Id","LevelDisplayName","MachineName","UserId","Message"\n', '"11/7/2026 10:0' + k.int(0, 9) + ':02 AM","4624","Information","', c.host(0, w + 'MachineName'), '.', c.adDomV(w + 'MachineName'), '","S-1-5-18",', msg]; },

  // Kubernetes audit log: one event (audit.k8s.io/v1: user, sourceIPs, objectRef, responseStatus).
  // A secret's name is the customer's resource name: CLOUD, as the engine's Kubernetes rule masks it (redactCloud()).
  'general: Kubernetes audit': c => { const k = c.k, w = 'general: Kubernetes audit: ', a = c.col, ns = k.pick(['payments', 'billing', 'web', 'data']), secName = c.slug.slice(0, 8) + '-' + k.pick(['db', 'api', 'smtp']) + '-credentials';
    const secV = where => c.at('CLOUD', secName, w + where, 'k8ssecret');
    return J({ kind: 'Event', apiVersion: 'audit.k8s.io/v1', level: 'Metadata', auditID: guid(c, c.msgGuid, w + 'auditID'), stage: 'ResponseComplete', requestURI: C('/api/v1/namespaces/' + ns + '/secrets/', secV('requestURI secret name')),
      verb: 'get', user: { username: a.upn(w + 'user.username'), groups: ['system:authenticated', 'dev-team'] }, sourceIPs: [c.intIp(0, w + 'sourceIPs')], userAgent: D('user agent', GEN_UA[3]),
      objectRef: { resource: 'secrets', namespace: ns, name: secV('objectRef name'), apiVersion: 'v1' }, responseStatus: { metadata: {}, code: 200 },
      requestReceivedTimestamp: GEN_TIME(k) + '.003000Z', stageTimestamp: GEN_TIME(k) + '.009000Z', annotations: { 'authorization.k8s.io/decision': 'allow', 'authorization.k8s.io/reason': '' } }, 2); },
};
const GENERAL_SHAPE_NAMES = Object.keys(GENERAL_SHAPES);
function generalCases(seed, n) {
  const out = [];
  for (let i = 0; i < n; i++) {
    const name = GENERAL_SHAPE_NAMES[i % GENERAL_SHAPE_NAMES.length];
    for (let attempt = 0; ; attempt++) {
      const c = makeCase(seed + 49979687, i, attempt);
      c.id = 'k' + String(10000 + i);
      const paste = Object.assign(render(GENERAL_SHAPES[name](c)), { shape: name });
      if (!guardCleanPaste(paste)) { if (attempt < 20) continue; throw new Error('benchmark-gen: general formats case ' + c.id + ' keeps making text the real-data guard refuses: fix the generator'); }
      out.push({ id: c.id, pastes: [paste], attempt });
      break;
    }
  }
  return out;
}

// n cases from one seed. Case i gets two different shapes, so every shape is used about 2n / SHAPE_NAMES.length times.
function cases(seed, n) {
  const out = [];
  const S = SHAPE_NAMES.length;
  for (let i = 0; i < n; i++) {
    const a = i % S, b = (a + 1 + ((i * 7 + seed) % (S - 1))) % S;
    // A case whose text the real-data guard would refuse (a generated name pair that happens to be on the denylist)
    // is made again from the next sub-seed, so no generated text is ever one the guard refuses.
    for (let attempt = 0; ; attempt++) {
      const c = makeCase(seed, i, attempt);
      const pastes = [a, b].map(j => Object.assign(render(SHAPES[SHAPE_NAMES[j]](c)), { shape: SHAPE_NAMES[j] }));
      if (!pastes.every(guardCleanPaste)) { if (attempt < 20) continue; throw new Error('benchmark-gen: case ' + c.id + ' keeps making text the real-data guard refuses: fix the generator'); }
      out.push({ id: c.id, pastes, hostKinds: c.hostKinds, attempt });
      break;
    }
  }
  return out;
}

module.exports = { cases, fileCases, noteCases, orderCases, tidyCases, generalCases, GENERAL_SHAPES, GENERAL_SHAPE_NAMES, TIDY_SHAPES, TIDY_SHAPE_NAMES, ORDER_SHAPES, ORDER_SHAPE_NAMES, FILE_SHAPES, FILE_SHAPE_NAMES, NOTE_SHAPES, NOTE_SHAPE_NAMES, SHAPES, SHAPE_NAMES, render, V, D, N, J, CSVJ, L, C, T, guardClean, guardCleanPaste };
