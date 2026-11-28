"use strict";

/* =========================================================================
   Log De-Identification & Sanitization Engine  (vanilla JS, client-side)
   ========================================================================= */

// ---- DOM refs ----
const $ = id => document.getElementById(id);
const rawInput   = $('rawInput');
const outputArea = $('outputArea');
const mapBody    = $('mapBody');

// ---- Mapping state (deterministic) ----
// key = lowercased original value, value = { token, category, prefix, css, displayOriginal }
let mapping = new Map();
// per-prefix running counters (IP -> 5 means next is IP_06)
let counters = {};
// When true, the mapping is kept across pastes so identical values keep identical
// tokens (essential for correlating the same user/host/IP across many log batches).
let persistTokens = true;
// Cumulative lines processed across all pastes in the current case.
let cumulativeLines = 0;
// Session ignore list: values the analyst removed as false positives. The engine
// never re-tokenizes anything whose lowercased form is in here.
let ignoreSet = new Set();
let allowSet = new Set();   // user "never redact" list, rebuilt before each run
function rebuildAllowSet(){
  allowSet = new Set();
  const el = document.getElementById('allowList');
  if(!el) return;
  el.value.split(/\r\n|\r|\n/).forEach(line=>{ const t = line.trim(); if(t) allowSet.add(t.toLowerCase()); });
}

// ---- Licensing state ----
let isPro = false;
const FREE_WATCH_MAX = 5;       // free plan Watch List cap
const FREE_MAX_LINES = 400;     // free plan: max lines sanitized per run
const FREE_DAILY_SANITIZES = 10; // free plan: distinct logs you can sanitize per day (tune this)

// ---- Free daily-usage meter (client-side; no telemetry) ----
const USAGE_KEY = 'sanitizer_usage_v1';
let usage = { day:'', inputs:[] };
function usageToday(){ return new Date().toISOString().slice(0,10); }
function loadUsage(){ try{ const r = localStorage.getItem(USAGE_KEY); if(r) usage = JSON.parse(r); }catch(e){} if(!usage || usage.day !== usageToday()) usage = { day: usageToday(), inputs: [] }; }
function saveUsage(){ try{ localStorage.setItem(USAGE_KEY, JSON.stringify(usage)); }catch(e){} }
function dailyCount(){ if(usage.day !== usageToday()) usage = { day: usageToday(), inputs: [] }; return usage.inputs.length; }
function dailyLeft(){ return Math.max(0, FREE_DAILY_SANITIZES - dailyCount()); }
// Cheap stable hash so re-running the SAME log doesn't burn a second credit.
function inputHash(s){ s = (s||'').trim(); let h = 5381; for(let i=0;i<s.length;i++) h = ((h<<5) + h + s.charCodeAt(i)) | 0; return s.length + ':' + (h>>>0); }
// A valid license OR an active trial removes the daily cap.
function freeUnlimited(){ return isPro || trialActive(); }
// Built-in sample logs (SAMPLE / SAMPLES, defined further down) never burn a free
// daily credit — they're a try-before-you-paste-real-data demo, not real usage. Any
// edit to the text takes it out of this check, so it goes back to counting normally.
function isSampleText(t){
  t = (t || '').trim();
  if(!t) return false;
  if(typeof SAMPLE !== 'undefined' && t === SAMPLE.trim()) return true;
  if(typeof SAMPLES !== 'undefined'){ for(const k in SAMPLES){ if(SAMPLES[k].trim() === t) return true; } }
  return false;
}
let volumePromptShown = false;
let volumeCtx = null;   // last over-limit context, for value-rich upgrade prompts

// Category definitions: order = replacement precedence (most specific first)
const CATEGORIES = {
  GUID:        { prefix:'GUID',       label:'GUID / UUID',        css:'guid'   },
  MAC:         { prefix:'MAC',        label:'MAC Address',        css:'domain' },
  SID:         { prefix:'SID',        label:'Windows SID',        css:'sid'    },
  FQDN:        { prefix:'DOMAIN',     label:'Domain (FQDN)',      css:'domain' },
  EMAIL:       { prefix:'USER',       label:'User (Email)',       css:'user'   },
  DOMAIN_USER: { prefix:'USER',       label:'User (Domain\\User)',css:'user'   },
  DOMAIN:      { prefix:'DOMAIN',     label:'Domain / Realm',     css:'domain' },
  HOST:        { prefix:'HOST',       label:'Hostname',           css:'host'   },
  IP_INT:      { prefix:'IP_INT',     label:'IPv4 (Internal)',    css:'ip'     },
  IP_EXT:      { prefix:'IP_EXT',     label:'IPv4 (External)',    css:'ipx'    },
  USER_NAME:   { prefix:'USER',       label:'Username (field)',   css:'user'   },
  DOMAIN_NAME: { prefix:'DOMAIN',     label:'Domain (field)',     css:'domain' },
  ORG_NAME:    { prefix:'ORG',        label:'Organization',       css:'custom' },
  SECRET:      { prefix:'SECRET',     label:'Secret / Credential',css:'secret' },
  CARD:        { prefix:'CARD',       label:'Payment Card',       css:'secret' },
  SSN:         { prefix:'SSN',        label:'SSN / National ID',  css:'secret' },
  IP6_INT:     { prefix:'IP6_INT',    label:'IPv6 (Internal)',    css:'ip'     },
  IP6_EXT:     { prefix:'IP6_EXT',    label:'IPv6 (External)',    css:'ipx'    },
  CLOUD:       { prefix:'CLOUD',      label:'Cloud Resource ID',  css:'domain' },
  GEO:         { prefix:'GEO',        label:'Location / Geo',     css:'host'   },
  IBAN:        { prefix:'IBAN',       label:'IBAN / Bank Account', css:'secret' },
  PHONE:       { prefix:'PHONE',      label:'Phone Number',       css:'user'   },
  NAME:        { prefix:'NAME',       label:'Person Name',        css:'user'   },
  ADDRESS:     { prefix:'ADDRESS',    label:'Street Address',     css:'host'   },
  DATE:        { prefix:'DATE',       label:'Date',               css:'custom' },
  ZIP:         { prefix:'ZIP',        label:'Postal Code',        css:'host'   },
  // Identity / directory-report fields (AD exports, HR reports — incl. Hebrew values)
  DISPLAY_NAME:{ prefix:'NAME',       label:'Display Name (field)', css:'user' },
  DEPARTMENT:  { prefix:'DEPT',       label:'Department (field)', css:'custom' },
  JOB_TITLE:   { prefix:'TITLE',      label:'Title (field)',      css:'custom' },
  DESCRIPTION: { prefix:'DESC',       label:'Description (field)',css:'custom' },
  // AD machine accounts (AD01$) are computers, not people
  MACHINE_ACCT:{ prefix:'HOST',       label:'Machine Account ($)',css:'host'   },
  USER_TEXT:   { prefix:'USER',       label:'Username (log text)',css:'user'   },
  HOST_TEXT:   { prefix:'HOST',       label:'Hostname (log text)',css:'host'   }
};

// ---- Reserved token shapes ----
// Every token the engine emits looks like PREFIX_NN. These must never be fed back into
// the engine (re-tokenized, added to the Watch List, or stored as a mapping key) —
// doing so produced nested garbage like "DOMAIN_03" → "DOMAIN_02" and broke Restore.
const RESERVED_PREFIXES = new Set(['IP','TERM','ID', ...Object.values(CATEGORIES).map(c => c.prefix)]);
// Cached: rebuilt only when a new prefix appears (getToken), counters are reset, the Watch
// List changes, or a sanitize run starts — this is on the hot path of every token lookup.
let _pfxDirty = true, _pfxAlt = '';
function markPrefixesDirty(){ _pfxDirty = true; }
function tokenPrefixAlt(){
  if(!_pfxDirty) return _pfxAlt;
  const all = new Set(RESERVED_PREFIXES);
  for(const p in counters) all.add(p);
  // prefixes the user declared in the Watch List ("Contoso = CLIENT") are reserved too
  try{
    const ct = document.getElementById('customTerms');
    if(ct && ct.value) ct.value.replace(/=\s*([A-Za-z0-9]+)\s*$/gm, (m, p) => { all.add(p.toUpperCase()); return m; });
  }catch(e){}
  _pfxAlt = [...all].filter(Boolean).sort((a,b)=> b.length - a.length).map(p => p.replace(/[^A-Z0-9_]/g,'')).filter(Boolean).join('|');
  _pfxDirty = false;
  return _pfxAlt;
}
let _shieldCache = { key:'', re:null };
// Matches emitted tokens inside text (uppercase, 2+ digits). A trailing letter is allowed
// ("ORG_02Admin") but a trailing digit is not, so USER_1 never eats into USER_12.
function tokenShieldRegex(){
  const alt = tokenPrefixAlt();
  if(_shieldCache.key !== alt){
    const src = '(?<![A-Za-z0-9])(?:' + alt + ')_\\d{2,}(?!\\d)';
    _shieldCache = { key: alt, re: new RegExp(src, 'g'), test: new RegExp(src), whole: new RegExp('^(?:' + alt + ')_\\d+$', 'i') };
  }
  _shieldCache.re.lastIndex = 0;
  return _shieldCache.re;
}
// Is the WHOLE value a token (case-insensitive, so a typed "user_05" is caught too)?
function isReservedToken(v){
  const s = String(v == null ? '' : v).trim().replace(/\*$/, '').replace(/\$$/, '');
  if(!s) return false;
  tokenShieldRegex();
  return _shieldCache.whole.test(s);
}
// Does the value contain an emitted token anywhere (e.g. "DOMAIN_02\\jdoe")?
function containsToken(v){
  tokenShieldRegex();
  return _shieldCache.test.test(String(v || ''));
}
// Apply a replacement ONLY to the text between already-emitted tokens, so no detector
// can ever match inside (or across) USER_05 / DOMAIN_03 and corrupt the mapping.
// Split first (with a private regex copy) so the replacement callbacks — which create
// tokens and may rebuild the shared shield regex — can never disturb the scan.
function splitByTokens(text){
  const tre = new RegExp(tokenShieldRegex().source, 'g');
  const parts = []; let last = 0, m;
  while((m = tre.exec(text)) !== null){ parts.push([text.slice(last, m.index), m[0]]); last = m.index + m[0].length; }
  parts.push([text.slice(last), '']);
  return parts;
}
function transformOutsideTokens(text, fn){
  const parts = splitByTokens(text);
  if(parts.length === 1) return fn(text);
  let out = '';
  for(const [chunk, tok] of parts) out += (chunk ? fn(chunk) : '') + tok;
  return out;
}
// Single-regex version: scan the whole text once and simply refuse any match that
// overlaps a token span (much faster than replacing chunk by chunk on big logs).
function replaceOutsideTokens(text, re, fn){
  const tre = new RegExp(tokenShieldRegex().source, 'g');
  const starts = [], ends = []; let m;
  while((m = tre.exec(text)) !== null){ starts.push(m.index); ends.push(m.index + m[0].length); }
  if(!starts.length) return text.replace(re, fn);
  return text.replace(re, function(){
    const args = arguments, n = args.length;
    const off = typeof args[n - 1] === 'object' ? args[n - 3] : args[n - 2];
    const s = off, e = off + args[0].length;
    // binary search: last token starting before e
    let lo = 0, hi = starts.length - 1, k = -1;
    while(lo <= hi){ const mid = (lo + hi) >> 1; if(starts[mid] < e){ k = mid; lo = mid + 1; } else hi = mid - 1; }
    if(k >= 0 && ends[k] > s) return args[0];          // overlaps an existing token — leave it alone
    return fn.apply(null, args);
  });
}

// Structured-log field labels: the log tells us what each value is, e.g.
// "Source Host Name - WKSTN-0042" or "Customer Name: ACME". We read the label,
// then redact that value everywhere it appears in the whole log.
const FIELD_MAP = [
  ['HOST',        ['Source Host Name','Destination Host Name','Device Host Name','Original Agent Host Name','Agent Host Name','Host Name','Source Host','Hostname','Computer Name','Machine Name',
                   'Workstation Name','Source Workstation','Workstation','Client Name','Caller Computer Name','Target Server Name','Device Name','DNS Host Name',
                   'שם מחשב','שם תחנה']],
  ['USER_NAME',   ['Source User Name','Destination User Name','Target User Name','Subject User Name','Caller User Name','User Name','Account Name','Username','Source User','Logon Account',
                   'SAM Account Name','User Principal Name','שם משתמש']],
  ['DOMAIN_NAME', ['Source Nt Domain','Destination Nt Domain','Nt Domain','Account Domain','Target Domain Name','Subject Domain Name','Caller Domain','Logon Domain','Supplied Realm Name','Domain Name','Domain','Realm',
                   'דומיין']],
  ['ORG_NAME',    ['Customer Name','Customer','Company Name','Tenant Name','Organization','Company','ארגון','חברה','לקוח']],
  ['DISPLAY_NAME',['Display Name','User Display Name','Full Name','Given Name','First Name','Last Name','Surname','Manager','שם תצוגה','שם מלא','שם פרטי','שם משפחה','מנהל']],
  ['DEPARTMENT',  ['Department','Division','מחלקה','אגף','יחידה']],
  ['JOB_TITLE',   ['Job Title','Title','תפקיד','תואר']],
  ['DESCRIPTION', ['Description','תיאור']]
];
// Fields that describe free text rather than an identifier. Their values are only
// tokenized when they contain Hebrew (a report/profile field), so English alert titles
// and Windows event descriptions ("Description: A logon was attempted") stay readable.
const HEBREW_ONLY_CATS = new Set(['JOB_TITLE','DESCRIPTION']);
const HEBREW_RE = /[א-ת]/;
const LABEL_TO_CAT = {};
const ALL_LABELS = [];
// Normalise a label for lookup: case-, space-, underscore- and hyphen-insensitive, so
// "Account Domain", "account_domain", "AccountDomain" and "ACCOUNT-DOMAIN" are one key.
function normLabel(l){ return String(l).toLowerCase().replace(/[\s_\-]+/g, ''); }
FIELD_MAP.forEach(([cat, labels]) => labels.forEach(l => { LABEL_TO_CAT[normLabel(l)] = cat; ALL_LABELS.push(l); }));
ALL_LABELS.sort((a,b) => b.length - a.length); // longest label first so "Source Host Name" beats "Host Name"

// ---- Regex patterns ----
const RE = {
  GUID:  /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi,
  MAC:   /\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b/gi,
  // SIDs — only the identifying forms carry a per-account RID worth hiding: domain/local
  // accounts (S-1-5-21-…), service SIDs (S-1-5-80-…) and Azure AD (S-1-12-1-…). Well-known
  // SIDs (S-1-5-18/19/20, S-1-0-0, S-1-5-32-… builtin) are generic and stay readable.
  SID:   /\bS-1-(?:5-21|5-80|12-1)-\d+(?:-\d+)*\b/gi,
  // FQDN: a dotted name ending in a known domain suffix (catches fabrikam.local, corp.contoso.com, etc.)
  // Label class is a single fixed char-class (no nested quantifier) so the outer
  // (label\.)+ cannot backtrack catastrophically when the suffix fails to match.
  FQDN:  /\b(?:[a-zA-Z0-9][a-zA-Z0-9\-]{0,62}\.){1,12}(?:local|corp|internal|intranet|priv|dmz|lan|domain|ad|home|localdomain|com|net|org|io|gov|edu|mil|co|info|biz|il|uk|de|fr|nl|ru|jp|cn|au|ca|in|br|dev|app|ai|cloud|tech)\b/gi,
  EMAIL: /\b[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,255}\.[A-Za-z]{2,24}\b/gi,
  // domain\user  (NetBIOS style). A real account sits between field delimiters
  // (space, quote, =, (, etc.); group 1 captures that leading delimiter and is
  // re-emitted). Path segments like C:\WINDOWS\System32\x.exe are wedged between
  // path characters, so they never match — leaving file paths fully intact.
  DOMAIN_USER: /(^|[\s="',(\[{:;>|])([A-Za-z0-9][A-Za-z0-9._\-]{0,63})\\([A-Za-z0-9._$\-]{1,64})(?=$|[\s="',)\]}:;<>|])/gi,
  // Hostnames — Windows default names with a long random suffix (unambiguous prefix,
  // safe to match any suffix). Everything else goes through the smart role-code
  // detector (autoHostRedact) so multi-part names like abcd-ny-sql are caught too.
  HOST:  /\b(?:DESKTOP|LAPTOP|WKSTN|WRKSTN|WORKSTATION)-[A-Za-z0-9][A-Za-z0-9-]{2,}\b/gi,
  IPV4:  /\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/g
};

// ---- Helpers ----
function pad(n){ return String(n).padStart(2,'0'); }

// UNIFIED, DETERMINISTIC token assignment.
// Every value is keyed by its lowercased form, so the SAME value always gets the
// SAME token — no matter which detector found it (generic regex, field label, or
// custom term) or whether it appears in this paste or a later one. The `mapping`
// Map is NOT cleared between runs unless the user resets, giving consistent tokens
// across log-after-log pastes in the same session/case.
function getToken(value, prefix, label, css, displayOriginal){
  const key = value.toLowerCase();
  if(allowSet.has(key)) return value;           // allowlisted — always leave untouched
  if(ignoreSet.has(key)) return value;          // false positive the analyst removed — leave as-is
  if(prefix === 'HOST' && HOST_PROSE_DENY.has(key)) return value;  // "on-prem", "cloud-based" … prose, never a hostname
  const existing = mapping.get(key);
  if(existing) return existing.token;
  // Never mint a token FOR a token (or for a value with a token inside it) — that is
  // what created nested/mixed mappings like DOMAIN_03 → "DOMAIN_02" and broke Restore.
  if(isReservedToken(value) || containsToken(value)) return value;
  if(!(prefix in counters)) _pfxDirty = true;
  counters[prefix] = (counters[prefix] || 0) + 1;
  const token = prefix + '_' + pad(counters[prefix]);
  mapping.set(key, { token, category:label, prefix, css, displayOriginal: displayOriginal || value });
  return token;
}

// Get-or-create a deterministic token for a value matched by a generic pattern.
function tokenFor(original, categoryKey){
  const def = CATEGORIES[categoryKey];
  return getToken(original, def.prefix, def.label, def.css, original);
}

// Escape a literal string for safe use inside a RegExp.
function escapeRegExp(s){ return s.replace(/[.*+?^${}()|[\]\\]/g,'\\$&'); }

// Deterministic token for a user-supplied custom term.
function customToken(term, prefix, label){
  return getToken(term, prefix, label, 'custom', term);
}

// Parse the custom-terms textarea into {term, prefix, label} objects, longest term first.
function parseCustomTerms(text){
  const out = [];
  const seen = new Set();
  (text || '').split(/\r\n|\r|\n/).forEach(raw=>{
    let line = raw.trim();
    if(!line) return;
    let term = line, prefix = 'TERM', label = 'Custom Term';
    const eq = line.lastIndexOf('=');
    if(eq > 0){
      term = line.slice(0,eq).trim();
      const p = line.slice(eq+1).trim().toUpperCase().replace(/[^A-Z0-9]/g,'');
      if(p){ prefix = p; label = 'Custom (' + p + ')'; }
    }
    // Trailing "*" = wildcard: consume the whole connected identifier after the term
    // (e.g. "NetScaler*" turns "NetScaler_Gateway_01" into one token).
    let wildcard = false;
    if(term.endsWith('*')){ wildcard = true; term = term.slice(0, -1).trim(); }
    if(!term || seen.has(term.toLowerCase())) return;
    // System-reserved tokens (USER_05, HOST_XX, IP_INT_02 …) can never be watch terms —
    // they'd make the engine chase its own output. Ignored even if typed/imported.
    if(isReservedToken(term) || containsToken(term)) return;
    seen.add(term.toLowerCase());
    out.push({ term, prefix, label, wildcard });
  });
  // longest first so overlapping terms (fabrikamco vs fabrikam) resolve correctly
  out.sort((a,b)=> b.term.length - a.term.length);
  return out;
}

// Company / client names — auto-redacted as ORG (toggle: "Company names").
// IMPORTANT: keep this list EMPTY in the shipped app. Real client names must never
// be hard-coded into a public build. Users add their own roster via the Watch List
// / Custom Terms, which live only in their own browser (localStorage) and are never
// shipped or uploaded. Matched whole-word & case-insensitively; "soacme" (which
// merely contains "acme") would be left alone.
const COMPANY_NAMES = [];
function buildCompanyRE(){
  if(!COMPANY_NAMES.length) return null;
  const alt = COMPANY_NAMES.slice().sort((a,b)=> b.length - a.length)
                .map(s => s.replace(/[.*+?^${}()|[\]\\]/g,'\\$&')).join('|');
  return new RegExp('(?<![A-Za-z0-9])(' + alt + ')(?![A-Za-z0-9])', 'gi');
}
const COMPANY_RE = buildCompanyRE();

// Recognised device/role codes that appear as a segment of a hostname
// (site-unit-role or role-number conventions). Used by autoHostRedact.
const HOST_ROLE_CODES = new Set([
  'sql','mysql','mssql','ora','oracle','db','db2','pg','psql','mongo','redis',
  'dc','ad','adfs','adc','adds','ca','pki','nps','ldap','rodc',
  'web','www','iis','owa','app','api','wap','svc',
  'srv','server','host','node','vm','esx','esxi','vcsa','vc','hv','hyperv','kvm','xen',
  'gw','fw','fwl','utm','proxy','vpn','ras','ngfw',
  'dns','dhcp','ntp','ipam',
  'mail','smtp','exch','exchange','mx','mta','spam',
  'rds','rdsh','rdp','ctx','citrix','xa','xd','vdi','vda','pvs','hzn','uag',
  'nas','san','fs','file','stor','store','backup','bak','veeam','dpm','nbu',
  'prt','print','mon','siem','log','splunk','elk','graylog','av','edr','sccm','mecm','wsus','intune','sc',
  'dev','tst','test','qa','uat','stg','stage','prd','prod','poc',
  'pc','ws','wks','wkstn','dt','lt','lap','nb','kiosk','term',
  'clu','clst','cluster','lb','vip'
]);

// SMART hostname detection — no config needed. A hyphenated identifier is treated
// as a hostname when ONE of its segments is a known role/device code AND the token
// looks like a machine name (has a number somewhere, or has 3+ short segments) AND
// every segment is a short abbreviation, role code, or number. This catches
// abcd-ny-sql, NYC-DT-0234, SRV-CTX-GW01, SQL-01 … while leaving web-browsing,
// e-mail, real-time, CVE-2024-1234 and MITRE IDs untouched.
// All-caps technical tokens that share the "LETTERS+DIGITS" shape of asset-tag
// hostnames but are NOT hosts (crypto, RFCs, ISO standards, arch, OS versions…).
// Kept lowercase; the asset-tag detector below skips anything in here.
const HOST_TECH_DENY = new Set([
  'md4','md5','sha1','sha2','sha3','sha224','sha256','sha384','sha512','ripemd160','blake2','blake3',
  'aes128','aes192','aes256','des3','rc4','chacha20','curve25519','ed25519','x25519','p256','p384','p521',
  'secp256','secp384','secp521','rsa1024','rsa2048','rsa4096','hmac256','pbkdf2','argon2','bcrypt',
  'crc16','crc32','crc64','adler32','base32','base58','base64','utf7','utf8','utf16','utf32',
  'win32','win64','x86','x64','amd64','arm64','ppc64','mips64','riscv64',
  'x509','pkcs1','pkcs5','pkcs7','pkcs8','pkcs12','asn1',
  'rfc1918','rfc6598','rfc4291','rfc2119','rfc5322','rfc3339','rfc7231',
  'iso8601','iso27001','iso9001','iso3166','iso4217',
  'ipv4','ipv6','http1','http2','http3','tls10','tls11','tls12','tls13','ssl2','ssl3','dtls12',
  'oauth1','oauth2','saml2','ntlm1','ntlm2','kerberos5','ldap3','smb1','smb2','smb3',
  'win2000','win2003','win2008','win2012','win2016','win2019','win2022','win7','win8','win10','win11',
  'windows7','windows8','windows10','windows11','windows2000','windows2003','windows2008','windows2012','windows2016','windows2019','windows2022',
  'server2008','server2012','server2016','server2019','server2022','office365','exchange2019','exchange2016','sharepoint2019',
  'utf','sha','aes','rfc','iso','log4j2','ext4','ntfs','fat32','exfat'
]);
// ---- Multi-segment hyphenated hostnames (no role code needed), never dates ----------
// ABCD1-AP-XYZQW, CORP-FS-MAIN, FINSRV-DC01 … have no known role code, so the smart
// detector above misses them. This pass takes any 2–6-segment hyphenated identifier,
// then REJECTS it when every segment is date-like (negative lookahead) or when the
// shape belongs to something else (tickets, CVEs, MITRE ids, MACs, SIDs, regions …).
const _HH_MONTH = '(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)';
const _HH_WDAY  = '(?:mon(?:day)?|tue(?:s(?:day)?)?|wed(?:nesday)?|thu(?:r(?:s(?:day)?)?)?|fri(?:day)?|sat(?:urday)?|sun(?:day)?)';
// date segment: 16 / 2026 / 16th, month name, "16T08" (ISO datetime), Q3 / H1 / W38 / FY26, UTC / GMT
const _HH_DSEG  = '(?:\\d{1,4}(?:st|nd|rd|th)?|' + _HH_MONTH + '|\\d{1,2}t\\d{1,2}|q[1-4]|h[12]|w\\d{1,2}|fy\\d{2,4}|utc|gmt|z)';
const _HH_DATE_LOOKAHEAD = '(?!(?:' + _HH_WDAY + '-)?' + _HH_DSEG + '(?:-' + _HH_DSEG + ')+(?![A-Za-z0-9_]|-[A-Za-z0-9]))';
const HYPHEN_HOST_RE = new RegExp(
  '(?<![A-Za-z0-9._\\-\\\\/@])' + _HH_DATE_LOOKAHEAD +
  '[A-Za-z0-9]{1,15}(?:-[A-Za-z0-9]{1,15}){1,5}' +
  '(?![A-Za-z0-9_\\-]|\\.[A-Za-z0-9])', 'gi');
const _HH_DATE_WHOLE_RE = new RegExp('^(?:' + _HH_WDAY + '-)?' + _HH_DSEG + '(?:-' + _HH_DSEG + ')+$', 'i');
function isDateLikeToken(tok){ return _HH_DATE_WHOLE_RE.test(tok); }

const HH_ID_PREFIX_RE = /^(?:cve|cwe|ghsa|kb\d*|ms\d*|msrc|rfc|iso|sha|aes|tls|ssl|utf|rsa|ecdsa|ec|http|https|cvss|x|t\d{4}|ta\d{4}|s\d{4}|x86|x64|amd64|arm64|i386|win32|win64|inc|req|ritm|chg|prb|task|sr|case|tkt|ticket|jira|bug|issue|pr|mr|cr|alert|incident|evt|ref|order|po|inv|covid|sars|i|vol|sg|vpc|subnet|ami|eni|igw|rtb|acl|snap|sk|rk|pk|ghp|xox[a-z]|wpa\d?|ikev?\d?|pci|dss|nist|sp\d{3}|mfa|2fa|smbv?\d?|ntlmv?\d?|ipsec|l2tp|pptp|dot1x|lte|[345]g|mp[34]|h26[45]|hevc|usb\d?|pcie|ddr\d|cat\d|rj45|cpu|gpu|tcp|udp|rdp|ssh|dns|vpn|ssl|ipv[46]|oauth\d?|saml\d?|jwt|pgp|gpg|des3?|rc4|md5|sha\d*)$/i;
const HH_REGION_RE = /^(?:us|eu|ap|sa|ca|me|af|il|cn|mx)-(?:north|south|east|west|central|northeast|northwest|southeast|southwest)(?:-\d{1,2})?$|^us-gov-(?:east|west)-\d$/i;
// Vendor log message identifiers (Cisco/PAN mnemonics): %FACILITY-SEVERITY-MNEMONIC and its
// bare form (ASA-6-302013, %LINK-3-UPDOWN, %SEC_LOGIN-5-LOGIN_SUCCESS, FTD-1-430003). The
// middle segment is a single-digit severity. These share a hostname's hyphen shape but are
// message codes an analyst searches on — never redact them.
const VENDOR_MNEMONIC_RE = /^%?[A-Z][A-Z0-9_]{1,}-[0-7]-[A-Z0-9_]{2,}$/;
function isVendorMnemonic(tok){ return VENDOR_MNEMONIC_RE.test(tok) || VENDOR_MNEMONIC_RE.test('%' + tok); }
function isHyphenHostname(tok){
  if(isVendorMnemonic(tok)) return false;                                 // %ASA-6-302013, DHCP-6-ADDRESS
  const segs = tok.split('-');
  if(segs.length < 2 || segs.length > 6 || tok.length > 63) return false;
  if(!/[A-Za-z]/.test(tok)) return false;                                 // phone numbers, numeric dates
  if(isDateLikeToken(tok)) return false;                                  // belt-and-braces with the lookahead
  if(HH_ID_PREFIX_RE.test(segs[0]) || HOST_TECH_DENY.has(segs[0].toLowerCase())) return false; // CVE-…, SHA-256, INC-12345, x86-64
  if(HH_REGION_RE.test(tok)) return false;                                // us-east-1
  if(/^S-1-\d/i.test(tok)) return false;                                  // Windows SID (when the SID detector is off)
  if(segs.every(x => /^[0-9a-f]{2}$/i.test(x)) && segs.length === 6) return false;   // MAC 00-1A-2B-3C-4D-5E
  if(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(tok)) return false; // GUID
  if(/^[a-z]{3,}(?:-\d+)+$/.test(tok)) return false;                      // name-version: ubuntu-22-04, node-18
  const hasDigit = /\d/.test(tok), upper = tok === tok.toUpperCase();
  if(!hasDigit && !upper) return false;                                   // prose: real-time, e-mail, Outbound-Web
  if(segs.some(x => /^[A-Z][a-z]{2,}$/.test(x))) return false;           // Title-case words: Windows-Server-2019
  if(segs.length === 2){
    // Two segments are the riskiest (INC-12345, COVID-19, EN-US). Require one mixed
    // letters+digits segment AND another segment with letters: FINSRV-DC01, WS01-HR.
    // (DC-01 / SQL-01 are still caught by the role-code detector above.)
    const mixed = segs.findIndex(x => /[A-Za-z]/.test(x) && /\d/.test(x));
    if(mixed < 0) return false;
    if(!segs.some((x, i) => i !== mixed && /[A-Za-z]/.test(x))) return false;
  }
  return true;
}

// Infra/deployment descriptors that read like asset codes (hyphenated, technical-sounding)
// but are never actual hostnames — extremely common in security-alert prose ("cloud-based
// solution", "your on-premises Active Directory", "hybrid environments"). Checked once,
// centrally, in getToken() so the guard holds no matter which detector (free-text, field
// label, syslog header…) happened to find the phrase.
const HOST_PROSE_DENY = new Set([
  'on-prem','on-prems','on-premise','on-premises','off-prem','off-premise','off-premises',
  'cloud-based','cloud-native','cloud-first','cloud-only','cloud-hosted','cloud-managed',
  'hybrid-cloud','multi-cloud','cross-cloud','on-cloud',
  'self-hosted','self-managed','fully-managed','co-located','colocated',
  'multi-region','cross-region','multi-tenant','single-tenant','multi-factor',
  'web-based','browser-based','role-based','policy-based','risk-based','rule-based',
  'signature-based','behavior-based','behaviour-based','machine-learning','deep-learning',
  'always-on','real-time','near-real-time','out-of-band','in-band','end-to-end',
  'high-availability','always-available','open-source','third-party'
]);

const PRODUCT_ROLE_WORDS = new Set(['node','redis','mongo','mysql','postgres','oracle','splunk','graylog','elk','citrix','exchange','veeam','esxi','esx','vcsa','intune','sccm','mecm','wsus']);
function autoHostRedact(text){
  let out = text.replace(/\b[A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9]+){1,5}\b/g, (tok, off, str) => {
    const segs = tok.split('-');
    if(segs.length < 2) return tok;
    if(isDateLikeToken(tok)) return tok;                        // never a date, even with a role-ish segment
    if(isVendorMnemonic(tok)) return tok;                       // Cisco/PAN message id (%ASA-6-302013)
    // Cisco mnemonic truncated at "_" to FACILITY-SEV (%DHCP-6[-ADDRESS_ASSIGN]): the "%" prefix
    // or a trailing "-MNEMONIC" reveals it, so it is never a hostname.
    if(/^[A-Za-z][A-Za-z0-9]*-[0-7]$/.test(tok) && (str.charAt(off - 1) === '%' || /[-_][A-Za-z]/.test(str.slice(off + tok.length, off + tok.length + 2)))) return tok;
    // Product/version strings that merely contain a role word: node-18, redis-7, splunk-9-1
    if(/^[a-z]+$/i.test(segs[0]) && PRODUCT_ROLE_WORDS.has(segs[0].toLowerCase()) && segs.slice(1).every(x => /^[1-9]\d?$/.test(x))) return tok;
    // Title-case dictionary words that aren't role codes: Win-Server-2019, Windows-Server-2022
    if(segs.some(x => /^[A-Z][a-z]{2,}$/.test(x) && !HOST_ROLE_CODES.has(x.toLowerCase()))) return tok;
    const hasRole = segs.some(s => HOST_ROLE_CODES.has(s.toLowerCase()));
    if(!hasRole) return tok;
    const hasDigit = /\d/.test(tok);
    if(!(hasDigit || segs.length >= 3)) return tok;            // 2-segment word pairs (web-browsing) rejected
    const allHosty = segs.every(s => {
      const l = s.toLowerCase();
      return HOST_ROLE_CODES.has(l) || /^\d+$/.test(s) || s.length <= 6;
    });
    if(!allHosty) return tok;                                   // long dictionary segment -> not a host
    return tokenFor(tok, 'HOST');
  });

  // Multi-segment hyphenated hostnames without a role code (ABCD1-AP-XYZQW) — date-safe.
  out = out.replace(HYPHEN_HOST_RE, tok => isHyphenHostname(tok) ? tokenFor(tok, 'HOST') : tok);

  // Asset-tag hostnames: 2–8 letters directly followed by digits, any case
  // (ABCD0123, Abcd0123, abcd0123, NYCWKS042). Case decides how strict the number is:
  //   • ALL-UPPERCASE (ABCD0123, WEB01) → 2+ digits; all-caps is a strong host convention.
  //   • contains a lowercase letter (System32, Win32, file01, abcd0123) → 3+ digits.
  //     Mixed/lowercase letters+digits is common in paths and identifiers, so a longer
  //     number run is required — this alone drops System32, SysWOW64, Windows10, file01…
  //     while still catching real lowercase hosts like abcd0123 (which carry 3–4 digits).
  // All-caps technical constants that survive (SHA256, RFC1918…) are caught by the denylist.
  out = out.replace(/\b([A-Za-z]{2,8})([0-9]{2,6})\b/g, (tok, letters, digits) => {
    if(tok.length < 6) return tok;                             // too short/ambiguous (PC01, WS12)
    if(HOST_TECH_DENY.has(tok.toLowerCase())) return tok;      // known technical constant, not a host
    if(/[a-z]/.test(letters) && digits.length < 3) return tok; // mixed/lowercase needs a longer number
    return tokenFor(tok, 'HOST');
  });
  return out;
}

// Parse the "Host name patterns" field into a list of RegExps.
//  - A line wrapped in /slashes/ is treated as a raw regex (advanced).
//  - Any other line is a PREFIX; it matches that prefix plus a run of
//    letters/digits/hyphens that CONTAINS AT LEAST ONE DIGIT — enterprise hosts
//    almost always carry a number, and requiring a digit stops the prefix from
//    matching ordinary words (so "AB" catches AB1234-567 but not "ABOUT").
function parseHostPatterns(text){
  const out = [];
  (text || '').split(/\r\n|\r|\n/).forEach(raw=>{
    const line = raw.trim();
    if(!line) return;
    const rx = line.match(/^\/(.+)\/([a-z]*)$/i);
    try{
      if(rx){
        let flags = rx[2] || '';
        if(!flags.includes('g')) flags += 'g';
        if(!flags.includes('i')) flags += 'i';   // matchers are case-insensitive across the board
        out.push(new RegExp(rx[1], flags));
      } else {
        const p = escapeRegExp(line);
        out.push(new RegExp('\\b' + p + '(?=[A-Za-z0-9-]*\\d)[A-Za-z0-9][A-Za-z0-9-]*\\b', 'gi'));
      }
    }catch(e){ /* skip invalid pattern */ }
  });
  return out;
}

// Parse the "Custom Regex Patterns" field. Each line: <regex> => <TOKEN>
//   EMP-[0-9]{5} => USER      internal employee IDs -> USER_01…
//   srv-[a-z0-9]+ => HOST     internal server scheme -> HOST_01…
// The target token becomes the prefix (USER, HOST, ID, …). Matches are case-insensitive.
function parseCustomRegex(text){
  const out = [];
  (text || '').split(/\r\n|\r|\n/).forEach(raw=>{
    const line = raw.trim();
    if(!line || line.startsWith('#')) return;
    const idx = line.indexOf('=>');
    if(idx < 0) return;                       // must specify a target token
    const pat = line.slice(0, idx).trim();
    let cat = line.slice(idx + 2).trim().toUpperCase().replace(/[^A-Z0-9]/g,'');
    if(!pat) return;
    if(!cat) cat = 'ID';
    try{ out.push({ re: new RegExp(pat, 'gi'), prefix: cat, label: 'Custom (' + cat + ')' }); }
    catch(e){ /* invalid regex — skip */ }
  });
  return out;
}

// Deterministic token for a value auto-discovered from a structured field label.
function learnedToken(value, categoryKey){
  const def = CATEGORIES[categoryKey];
  return getToken(value, def.prefix, def.label, def.css, value);
}

// Trim quotes/brackets/trailing punctuation off a captured field value.
function cleanFieldValue(v){
  v = v.trim();
  const arr = v.match(/^\[\s*"?([^"\]]+?)"?\s*\]$/);   // ["value"] -> value
  if(arr) v = arr[1].trim();
  v = v.replace(/^["'\[\(<]+/, '').replace(/["'\]\)>]+$/, '').trim();
  v = v.replace(/[.,;]+$/, '').trim();
  return v;
}

// Reject values that aren't identifying (placeholders, enums, numbers, tokens, sentences).
// Well-known Windows principals / placeholders — not personal, not worth a token.
const WELL_KNOWN_PRINCIPALS = new Set(['nt authority','builtin','nt service','workgroup','system','local system',
  'local service','network service','anonymous logon','anonymous','iis apppool','window manager','font driver host',
  'administrator','administrators','guest','everyone','authenticated users','users','domain users','domain admins']);
function acceptLearned(v, cat){
  const heb = HEBREW_RE.test(v);
  if(v.length < (heb ? 2 : 3)) return false;
  if(/^\d+$/.test(v)) return false;                        // pure number (kept intact by policy)
  if(/^\d{1,3}(?:\.\d{1,3}){3}$/.test(v)) return false;    // IPv4 — handled by the IP pass, not as a host
  if(/^[0-9a-f:]+:[0-9a-f:]*$/i.test(v) && v.includes('::')) return false; // IPv6-ish
  if(isReservedToken(v) || containsToken(v)) return false; // already one of our tokens
  if(/^https?:\/\//i.test(v)) return false;                // URL
  if(/\s[\/|]\s/.test(v)) return false;                    // "SOC T1 / ... " assignee-style
  if(v.split(/\s+/).length > (heb ? 12 : 4)) return false; // sentence-like (Hebrew report fields may run longer)
  if(/^0x[0-9a-f]+$/i.test(v)) return false;               // logon ids / status codes
  if(cat && HEBREW_ONLY_CATS.has(cat) && !heb) return false;
  const skip = new Set(['n/a','na','none','null','not_exists','false','true','unknown','-','--','—',
                        'up_to_date','protected','excluded','blocked','allowed','success','failure']);
  if(skip.has(v.toLowerCase())) return false;
  if(WELL_KNOWN_PRINCIPALS.has(v.toLowerCase().replace(/\$$/, ''))) return false;
  return true;
}

// Map a learned (value, category) to what should actually be tokenized. AD machine
// accounts end in "$" (AD01$): they are computers, so they become HOST_XX. The "$" is
// kept OUTSIDE the token (AD01$ → HOST_01$), so the same machine seen as "AD01" in a
// Workstation Name field shares one token, and Restore round-trips exactly.
function normalizeLearned(val, cat){
  if(/\$$/.test(val) && /^[\p{L}\p{N}][\p{L}\p{N}._\-]*\$$/u.test(val) && (cat === 'USER_NAME' || cat === 'HOST' || cat === 'USER_TEXT' || cat === 'HOST_TEXT')){
    const name = val.slice(0, -1);
    return name.length >= 2 ? [name, 'MACHINE_ACCT'] : null;
  }
  return [val, cat];
}

let _labelReCache = null;
const GLUED_BEFORE_RE = /[\p{L}\p{N}_]/u;
function labelHitRegex(){
  if(_labelReCache) return _labelReCache;
  // Each label's words may be joined by space, "_", "-" or nothing (AccountDomain, account_domain).
  const alt = ALL_LABELS.map(l => l.split(/\s+/).map(escapeRegExp).join('[ _\\-]?')).join('|');
  // group1 = label, group2 = separator. A label must not be glued to a preceding letter
  // (so "SubDomain:" never matches "Domain"). Case-insensitive + Unicode (Hebrew labels).
  _labelReCache = new RegExp('(' + alt + ')["\']?([ \\t]*[:=][ \\t]*|[ \\t]*[-–][ \\t]*)', 'giu');
  return _labelReCache;
}

// Scan the text for "Label: value", "Label - value", "Label=value" fields we recognise —
// at the start of a line OR inline ("Account Name: jdoe Account Domain: CONTOSO") —
// and return a Map of value -> category so we can redact each value globally.
function extractLearnedFields(text){
  const re = labelHitRegex();
  const learned = new Map();
  const add = (raw, cat) => {
    let val = cleanFieldValue(raw);
    if(!cat || !val || !acceptLearned(val, cat)) return;
    const norm = normalizeLearned(val, cat); if(!norm) return;
    const [v, c] = norm;
    if(!learned.has(v)) learned.set(v, c);
  };
  // Collect every label hit first so a value can stop where the next label begins.
  const hits = []; let m; re.lastIndex = 0;
  while((m = re.exec(text)) !== null){
    // (checked here rather than as a leading lookbehind — that made the scan ~10× slower)
    if(m.index > 0 && GLUED_BEFORE_RE.test(text.charAt(m.index - 1))){ re.lastIndex = m.index + 1; continue; }
    const lineStart = text.lastIndexOf('\n', m.index - 1) + 1;
    const before = text.slice(lineStart, m.index);
    const atLineStart = /^[ \t>*#\-]*$/.test(before);
    const sep = m[2];
    if(/[-–]/.test(sep) && !atLineStart) continue;         // "x - y" dash form only at line start
    hits.push({ start: m.index, valStart: m.index + m[0].length, label: m[1], sep, atLineStart });
    if(m[0].length === 0) re.lastIndex++;
  }
  for(let i = 0; i < hits.length; i++){
    const h = hits[i];
    const cat = LABEL_TO_CAT[normLabel(h.label)];
    let eol = text.indexOf('\n', h.valStart); if(eol < 0) eol = text.length;
    let end = eol;
    if(hits[i+1] && hits[i+1].start < eol) end = hits[i+1].start;
    let raw = text.slice(h.valStart, end).replace(/\r$/, '');
    const q = raw.match(/^\s*(["'])(.*?)\1/);
    if(q){ add(q[2], cat); continue; }
    if(/=/.test(h.sep)){
      // key=value: the value is one token (quoted values handled above)
      const t = raw.match(/^\s*([^\s,;|"'}\]]+)/);
      if(t) add(t[1], cat);
      continue;
    }
    // "Label: value" — stop at a following generic "Other Label: " or a hard delimiter.
    raw = raw.replace(/\s+[\p{L}][\p{L}\p{N}_\-]*(?:\s[\p{L}\p{N}_\-]+){0,3}\s*[:=]\s.*$/u, '')
             .replace(/\s+\|\s.*$/, '')
             .replace(/[ \t]+$/, '');
    add(raw, cat);
  }
  return learned;
}

// Structured machine formats where the field NAME lives in an attribute or short kv key,
// not a "Label: value" pair: Windows EVTX/Sysmon XML, CEF/LEEF, auditd, syslog headers, CLF.
// Returns value → category, same shape as extractLearnedFields, so values are redacted
// globally and consistently by the combined learned-value matcher.
const XML_DATA_FIELD = {
  targetusername:'USER_NAME', subjectusername:'USER_NAME', samaccountname:'USER_NAME',
  accountname:'USER_NAME', callerusername:'USER_NAME', userprincipalname:'USER_NAME',
  targetdomainname:'DOMAIN_NAME', subjectdomainname:'DOMAIN_NAME',
  workstationname:'HOST', computername:'HOST', servicename:'HOST',
  targetservername:'HOST', sourcehostname:'HOST', destinationhostname:'HOST',
  displayname:'DISPLAY_NAME'
};
const KV_FIELD_PATTERNS = [
  [/(?:^|[\s|^\t])(?:suser|duser|sourceusername|destinationusername|usrname|accountname|acct|remoteuser|unauthuser|authuser|csusername|cs-username|user)\s*=("?)([^\s\t|^"',;()=]+)\1/gi, 'USER_NAME'],
  [/(?:^|[\s|^\t])(?:shost|dhost|dvchost|dvc|sourcehostname|destinationhostname|identhostname|srchostname|dsthostname|hostname|machinename)\s*=("?)([^\s\t|^"',;()=]+)\1/gi, 'HOST'],
  [/(?:^|[\s|^\t])(?:deviceexternalid|deviceserial|serialnumber|serial)\s*=("?)([^\s\t|^"',;()=]+)\1/gi, 'CLOUD']
];
const KV_VALUE_SKIP = new Set(['root','admin','administrator','system','guest','none','n/a','na','-','localhost','unknown','user']);
function extractStructuredFields(text, opt){
  const found = new Map();
  const add = (val, cat) => {
    if(val == null) return;
    val = cleanFieldValue(String(val));
    if(!val || KV_VALUE_SKIP.has(val.toLowerCase())) return;
    // Device serials / external ids are pure digits — accepted for the CLOUD category, which
    // acceptLearned would otherwise reject as "a number".
    if(cat === 'CLOUD' && /^\d{6,}$/.test(val)){ if(!found.has(val)) found.set(val, 'CLOUD'); return; }
    if(!acceptLearned(val, cat)) return;
    const norm = normalizeLearned(val, cat); if(!norm) return;
    if(!found.has(norm[0])) found.set(norm[0], norm[1]);
  };
  // Windows EVTX / Sysmon XML: <Data Name="TargetUserName">jdoe</Data>
  let m, re1 = /<Data\s+Name\s*=\s*"([^"]+)"\s*>([^<]*)<\/Data>/gi;
  while((m = re1.exec(text)) !== null){ const cat = XML_DATA_FIELD[m[1].toLowerCase().replace(/[^a-z]/g,'')]; if(cat) add(m[2], cat); }
  // <Computer>DC01.contoso.local</Computer>
  let re2 = /<Computer>([^<]+)<\/Computer>/gi;
  while((m = re2.exec(text)) !== null) add(m[1], 'HOST');
  // CEF / LEEF / auditd short kv fields.
  if(opt.users || opt.hosts){
    for(const [re, cat] of KV_FIELD_PATTERNS){
      if(cat === 'USER_NAME' && !opt.users) continue;
      if((cat === 'HOST' || cat === 'CLOUD') && !opt.hosts) continue;
      re.lastIndex = 0;
      while((m = re.exec(text)) !== null) add(m[2], cat);
    }
  }
  // Syslog header host:  "<PRI>Mon DD HH:MM:SS HOST proc" or RFC5424 "<PRI>1 ISO8601 HOST".
  if(opt.hosts){
    const sre = /^(?:<\d{1,3}>)?(?:\d\s+)?(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\S*|\d{4}-\d\d-\d\dT[\d:.+Zz\-]+)\s+([A-Za-z0-9][A-Za-z0-9._\-]{1,62})\s+\S/gm;
    while((m = sre.exec(text)) !== null){
      const h = m[1];
      if(KV_VALUE_SKIP.has(h.toLowerCase()) || /^\d{1,3}(?:\.\d{1,3}){3}$/.test(h)) continue;
      // A digit or a dot is a real hostname signal (SRV01, dc01.contoso.local); a hyphen
      // alone is not — "on-prem", "multi-region", "self-hosted" sit in this exact slot in
      // plenty of real log lines. Route hyphenated, non-digit tokens through the same
      // isHyphenHostname() gate the rest of the engine uses, instead of accepting any hyphen.
      const hostLike = /\d/.test(h) || (h.includes('-') ? isHyphenHostname(h) : /\./.test(h));
      if(hostLike) add(h, 'HOST');
    }
    // CLF remote user:  IP - USER [date]
    const cre = /^(\S+)\s+\S+\s+([A-Za-z][A-Za-z0-9._\-]{1,63})\s+\[/gm;
    while((m = cre.exec(text)) !== null){ if(m[2] !== '-') add(m[2], 'USER_NAME'); }
    // UNC host:  \\HOST\share  (skip IPs and admin shares handled elsewhere).
    const ure = /\\\\([A-Za-z][A-Za-z0-9._\-]{1,62})\\/g;
    while((m = ure.exec(text)) !== null){ if(!/^\d/.test(m[1])) add(m[1], 'HOST'); }
  }
  if(opt.users){
    // sshd/sudo/PAM phrasings the label detectors miss:
    //   "Accepted password for jdoe", "session opened for user root(uid=0) by jdoe(uid=1002)",
    //   "su: (to root) a.smith", "new user: name=contractor7"
    const put2 = (v) => { if(v && !KV_VALUE_SKIP.has(v.toLowerCase())) add(v, 'USER_NAME'); };
    let m2, r;
    r = /(?:Accepted|Failed)\s+(?:password|publickey)\s+for\s+(?:invalid\s+user\s+)?([a-z][a-z0-9._\-]{1,31})\b/gi;
    while((m2 = r.exec(text)) !== null) put2(m2[1]);
    r = /\bby\s+([a-z][a-z0-9._\-]{1,31})\(uid=/gi;
    while((m2 = r.exec(text)) !== null) put2(m2[1]);
    r = /\bsu:\s*\(to\s+\w+\)\s+([a-z][a-z0-9._\-]{1,31})\b/gi;
    while((m2 = r.exec(text)) !== null) put2(m2[1]);
    r = /\bnew user:\s*name=([a-z][a-z0-9._\-]{1,31})/gi;
    while((m2 = r.exec(text)) !== null) put2(m2[1]);
  }
  return found;
}

// Usernames embedded in profile paths: C:\Users\JSmith\…, /home/jsmith/…,
// /Users/jsmith/… . The path structure is a reliable username signal, so we can
// redact just the name segment while leaving the rest of the path intact.
function extractUserPaths(text){
  const re = /(?:[\\/]Users[\\/]|[\\/]home[\\/])([A-Za-z][A-Za-z0-9._\-]{1,63})(?=[\\/"'\s]|$)/gi;
  const skip = new Set(['public','default','defaultuser0','default user','all users',
                        'administrator','admin','guest','shared','system','user']);
  const found = new Map();
  let m;
  while((m = re.exec(text))){
    const name = m[1];
    if(name.length < 2 || skip.has(name.toLowerCase())) continue;
    if(!found.has(name)) found.set(name, 'USER_NAME');
  }
  return found;
}

// ---- System paths & binaries are never DOMAIN\USER ----
// "Windows\system32\lsass.exe", "System32\svchost.exe", "HKLM\SOFTWARE", "BUILTIN\Users"
// share the backslash shape of CONTOSO\jdoe. These are filesystem / registry paths or
// built-in principals — tokenizing them hides the process chain an analyst needs.
const SYS_PATH_SEGMENTS = new Set([
  'windows','winnt','system32','syswow64','sysnative','system','drivers','driverstore','filerepository','programdata',
  'progra~1','progra~2','program files','appdata','local','locallow','roaming','temp','tmp','users','microsoft','microsoft.net',
  'framework','framework64','winsxs','servicing','prefetch','tasks','config','spool','inetsrv','wbem','windowspowershell',
  'v1.0','logs','catroot','catroot2','fonts','assembly','softwaredistribution','installer','inf','debug','boot','efi','recovery',
  'globalroot','device','sysvol','netlogon','policies','scripts','startup','start menu','desktop','documents','downloads',
  'hklm','hkcu','hkcr','hku','hkcc','hkey_local_machine','hkey_current_user','hkey_classes_root','hkey_users','hkey_current_config',
  'software','currentcontrolset','controlset001','controlset002','services','classes','wow6432node','run','runonce','parameters',
  'builtin','authority','nt service','iis apppool','window manager','font driver host','$recycle.bin','system volume information'
]);
const FILE_EXT_RE = /\.(?:exe|dll|sys|drv|ocx|cpl|scr|bat|cmd|ps1|psm1|psd1|ps1xml|vbs|vbe|js|jse|wsf|wsh|hta|msi|msp|mst|msc|lnk|inf|ini|cfg|conf|config|log|evtx|etl|dat|db|tmp|txt|xml|json|ya?ml|manifest|mui|cat|efi|bin|img|iso|vhdx?|zip|cab|jar|py|sh|reg|pol|admx|adml|pdb|dmp|mdmp|pf|job|html?|aspx?|php|jsp|pem|cer|crt|pfx|p12|key|csv|docx?|xlsx?|pptx?|pdf|tlb|ax|mof)$/i;
function isSystemPathPair(dom, usr, before){
  const d = String(dom || '').toLowerCase(), u = String(usr || '').toLowerCase();
  if(FILE_EXT_RE.test(u)) return true;                              // …\lsass.exe, …\foo.dll
  if(SYS_PATH_SEGMENTS.has(d)) return true;                         // Windows\…, System32\…, HKLM\…
  if(/^harddiskvolume\d+$/.test(d) || /^controlset\d+$/.test(d)) return true;
  if(/^(?:system32|syswow64|drivers|windows)$/.test(u)) return true; // Windows\System32 (dir, no file)
  if(before && /\bNT\s*$/i.test(before) && (d === 'authority' || d === 'service')) return true; // NT AUTHORITY\SYSTEM
  return false;
}

// ---- Unstructured log sentences ----
// Usernames / hostnames that appear in free text rather than key-value pairs:
//   "User bwilson has made failed logins on FINSRV-DC01 from 10.1.2.4"
//   "Failed login for user jdoe from host WS-HR-11"
//   "Logon failure: user 'a.smith' on machine LAB-PC-003"
// Each pattern needs strong context (a keyword before AND a login verb, a quote, or an
// identifier-shaped value) so ordinary prose ("user interface", "machine learning") is left alone.
const FREE_STOP = new Set(('the a an has have had was were is are be been being from on at to for of with by in into via and or not no ' +
  'account accounts name names user users username host hosts hostname machine machines computer computers server servers workstation ' +
  'workstations device devices endpoint endpoints node nodes client clients logon login logins logons log failed failure failures ' +
  'successfully success successful attempt attempts attempted made tried trying locked unlocked unknown null none that this these those ' +
  'which who whose it its their his her our your session sessions id ids sid type types password passwords multiple several many some any ' +
  'all new same local remote domain network source target destination address ip port process service services system admin administrator ' +
  'root guest anonymous interface agent experience input mode rights profile profiles group groups object objects policy policies lockout ' +
  'management settings data info information details activity behavior behaviour context credentials credential permissions privileges ' +
  'role roles list directory store database count principal access enabled disabled expired control controls page screen prompt request ' +
  'requests token tokens key keys certificate portal script scripts audit audits event events report reports record records status state ' +
  'level attribute attributes option options flags flag guid template configuration config creation deletion modification change changes ' +
  'logoff logout signin signout lock unlock error errors warning side farm learning name logged signed authenticated could cannot can did ' +
  'does do will would may might must should also then than when where while after before during because since until unless if as so such ' +
  'here there now today yesterday again only just still even more most less least very own other another each every both either neither ' +
  'first last next previous one two three four five six seven eight nine ten times time same different specified provided given invalid ' +
  'bad wrong correct valid expired disabled lockedout itself himself herself themselves someone somebody anyone nobody everyone').split(/\s+/));
const USER_FOLLOW = /^\s*["'’”]?\s*(?:has|have|had|was|is|failed|made|attempted|tried|logged|signed|successfully|authenticated|could|cannot|did|from|on|at|via|locked|reset|changed|exceeded)\b/i;
const HOST_FOLLOW = /^\s*["'’”]?\s*(?:from|via|has|had|reported|failed|using|with\s+ip|\(\s*\d)/i;
function looksLikeHostId(v){
  if(v.length < 4 || HOST_TECH_DENY.has(v.toLowerCase())) return false;
  if(/\d/.test(v)) return true;                                     // FINSRV-DC01, web-prd-07, HRLAPTOP9
  if(/^[A-Z0-9]+(?:[-_][A-Z0-9]+)+$/.test(v)) return true;          // CORP-FS
  return false;
}
function extractFreeTextEntities(text, opt){
  const found = new Map();
  const ID  = '([\\p{L}][\\p{L}\\p{N}._\\-]{0,63}\\$?)';
  const HID = '([\\p{L}][\\p{L}\\p{N}_\\-]{0,62}\\$?)';
  const Q   = '(["\'‘“]?)';
  const END = '(?![\\p{L}\\p{N}_@\\\\/.\\-]*[\\p{L}\\p{N}_@\\\\/])';   // don't take a fragment of an email/path/FQDN
  const put = (val, cat) => {
    if(!val) return;
    val = val.replace(/[.\-]+$/, '');
    const low = val.toLowerCase().replace(/\$$/, '');
    if(low.length < 2 || FREE_STOP.has(low) || WELL_KNOWN_PRINCIPALS.has(low)) return;
    if(isReservedToken(val) || containsToken(val)) return;
    const norm = normalizeLearned(val, cat); if(!norm) return;
    if(!found.has(norm[0])) found.set(norm[0], norm[1]);
  };
  // Each pattern only runs over the lines that contain its trigger words (cheap non-Unicode
  // test), which keeps free-text detection fast on large logs.
  const lines = text.split(/\r\n|\r|\n/);
  const scan = (src, fn, kw) => {
    const hay = kw ? lines.filter(l => kw.test(l)).join('\n') : text;
    if(!hay) return;
    const re = new RegExp(src, 'giu'); let m;
    while((m = re.exec(hay)) !== null){ fn(m, hay.slice(m.index + m[0].length), hay); if(m[0].length === 0) re.lastIndex++; }
  };
  const KW_USER = /user|account|log[io]n|sam/i, KW_FAIL = /fail|invalid|bad|unsuccessful/i,
        KW_HOST = /host|machine|computer|workstation|server|device|endpoint|client/i,
        KW_CONN = /log[io]n|sign|auth|connection|access|rdp|ssh|smb|session/i;

  if(opt.users){
    // U1: "user X …", "account 'X'", "username: X" — keyword, then identifier with strong evidence.
    scan('(?:user(?:[ _\\-]?name)?|account(?:[ _\\-]?name)?|logon[ _\\-]?account|login[ _\\-]?(?:name|id)|sam[ _\\-]?account[ _\\-]?name)' +
         '(\\s*[:=]\\s*|\\s+)' + Q + ID + END, (m, after, hay) => {
      const sep = m[1], q = m[2], val = m[3];
      if(m.index > 0 && GLUED_BEFORE_RE.test(hay.charAt(m.index - 1))) return;   // "srcuser=", "userPrincipalName"
      if(/[\\@/:]/.test(after.charAt(0))) return;                     // CONTOSO\jdoe / jdoe@corp / arn:aws — other detectors own these
      const kv = /[:=]/.test(sep), quoted = !!q && after.startsWith(q === '‘' ? '’' : q === '“' ? '”' : q);
      const shaped = /[\d._$]/.test(val) || /-/.test(val);
      if(kv || quoted || shaped || USER_FOLLOW.test(after)) put(val, 'USER_TEXT');
    }, KW_USER);
    // U2: "X has made (N) failed logins" — no keyword, but an unmistakable verb phrase.
    scan('(?<=(?<![\\p{L}\\p{N}_.\\-\\\\@])' + ID + '\\s+)(?:has|have)\\s+(?:made|had|generated|triggered|exceeded)\\s+(?:\\d+\\s+|multiple\\s+|several\\s+|many\\s+|numerous\\s+|too\\s+many\\s+)?(?:failed|unsuccessful|invalid|bad)\\s+(?:log(?:in|on)|sign[ \\-]?in|authentication|password)',
      m => put(m[1], 'USER_TEXT'), KW_FAIL);
    // U3: "failed logins for/by (user) X"
    scan('(?:failed|unsuccessful|invalid|bad)\\s+(?:log(?:in|on)|sign[ \\-]?in|authentication|password)s?(?:\\s+attempts?)?\\s+(?:for|by|of)\\s+(?:the\\s+)?(?:user(?:name)?\\s+|account\\s+)?' + Q + ID + END,
      m => put(m[2], 'USER_TEXT'), KW_FAIL);
  }
  if(opt.hosts){
    // H1: "on host X", "machine: X", "from workstation 'X'"
    scan('(?:host(?:[ _\\-]?name)?|machine(?:[ _\\-]?name)?|computer(?:[ _\\-]?name)?|workstation(?:[ _\\-]?name)?|server(?:[ _\\-]?name)?|device(?:[ _\\-]?name)?|endpoint|client[ _\\-]?name)' +
         '(\\s*[:=]\\s*|\\s+)' + Q + HID + END, (m, after, hay) => {
      const sep = m[1], q = m[2], val = m[3];
      if(m.index > 0 && GLUED_BEFORE_RE.test(hay.charAt(m.index - 1))) return;   // "vserver=", "dvchost="
      if(/[\\@/.]/.test(after.charAt(0))) return;                     // FQDN / path — owned by other detectors
      const kv = /[:=]/.test(sep), quoted = !!q;
      if(/\$$/.test(val) || looksLikeHostId(val.replace(/\$$/, '')) || ((kv || quoted || HOST_FOLLOW.test(after)) && !FREE_STOP.has(val.toLowerCase()) && /^[\p{L}\p{N}_\-]{3,}$/u.test(val) && /[A-Z]{2}|\p{Script=Hebrew}/u.test(val)))
        put(val, 'HOST_TEXT');
    }, KW_HOST);
    // H2: "failed logins on FINSRV-DC01", "connection to DC01", "logon from HRLAPTOP9"
    scan('(?:log(?:in|on)|sign[ \\-]?in|authentication|connection|access|rdp|ssh|smb|session)s?(?:\\s+attempts?)?\\s+(?:on|to|at|against|from)\\s+' + Q + HID + END, (m, after) => {
      const val = m[2];
      if(/[\\@/.]/.test(after.charAt(0))) return;
      if(/\$$/.test(val) || looksLikeHostId(val)) put(val, 'HOST_TEXT');
    }, KW_CONN);
    // M1: bare AD machine accounts anywhere — "SQLNODE2$ authenticated". Not admin shares (C$, ADMIN$, IPC$).
    scan('(?<=(?<![\\p{L}\\p{N}_.\\-\\\\$%])([\\p{L}][\\p{L}\\p{N}_\\-]{1,19}))\\$(?![\\p{L}\\p{N}_$])', m => {
      if(/^(?:admin|ipc|print|sysvol|netlogon|[a-z])$/i.test(m[1])) return;
      put(m[1] + '$', 'HOST_TEXT');
    }, /\$/);
  }
  return found;
}

// Replace a learned value everywhere as a whole word: never inside a longer identifier
// ("AD01" must not hit "BAD01"), Unicode-aware, and allowing Hebrew one/two-letter
// prefixes (ו/ה/ב/ל/מ/ש/כ) so "לישראל ישראלי" is still caught. Tokens are shielded.
// Letters/digits of the scripts we see in logs, as a NON-Unicode-mode class: big value
// alternations compiled with the /u flag were several times slower on large logs.
const WORDCH = 'A-Za-z0-9\\u00C0-\\u024F\\u0370-\\u03FF\\u0400-\\u04FF\\u0590-\\u05FF\\u0600-\\u06FF';
const HEB_PREFIX_CLASS = '[\\u05D5\\u05D4\\u05D1\\u05DC\\u05DE\\u05E9\\u05DB]';
function learnedValuesRegex(vals){
  const sorted = vals.filter(Boolean).sort((a,b)=> b.length - a.length);
  const isHeb = v => /^[א-ת]/.test(v);
  const heb = sorted.filter(isHeb), lat = sorted.filter(v => !isHeb(v));
  const parts = [];
  if(lat.length) parts.push('(?<![' + WORDCH + '])(?<![' + WORDCH + ']\\.)(?:' + lat.map(escapeRegExp).join('|') + ')');
  if(heb.length) parts.push('(?<=(?:^|[^' + WORDCH + '])' + HEB_PREFIX_CLASS + '{0,2})(?:' + heb.map(escapeRegExp).join('|') + ')');
  if(!parts.length) return null;
  return new RegExp('(?:' + parts.join('|') + ')(?![' + WORDCH + '])(?!\\.[' + WORDCH + '])', 'gi');
}
function boundedValueRegex(val){ return learnedValuesRegex([val]); }

// Private / internal IPv4 detection (RFC1918 + loopback + link-local + CGNAT)
function isInternalIp(ip){
  const p = ip.split('.').map(Number);
  if(p.length!==4 || p.some(o=>isNaN(o)||o<0||o>255)) return false;
  const [a,b] = p;
  if(a===10) return true;                              // 10.0.0.0/8
  if(a===172 && b>=16 && b<=31) return true;           // 172.16.0.0/12
  if(a===192 && b===168) return true;                  // 192.168.0.0/16
  if(a===127) return true;                             // loopback
  if(a===169 && b===254) return true;                  // link-local
  if(a===100 && b>=64 && b<=127) return true;          // CGNAT 100.64/10
  if(a===0) return true;
  return false;
}

// Escape for building the "replace tokens back" nothing — not needed; we replace forward.
function escapeCsv(v){
  v = String(v);
  if(/[",\n\r]/.test(v)) return '"' + v.replace(/"/g,'""') + '"';
  return v;
}

// ---- The core sanitize routine ----
// Luhn checksum — validates real payment-card numbers so we don't redact random
// 13–19 digit ids, order numbers or timestamps.
function luhnValid(str){
  const d = str.replace(/[^\d]/g,'');
  if(d.length < 13 || d.length > 19) return false;
  let sum = 0, alt = false;
  for(let i = d.length - 1; i >= 0; i--){
    let n = +d[i];
    if(alt){ n *= 2; if(n > 9) n -= 9; }
    sum += n; alt = !alt;
  }
  return sum % 10 === 0;
}

// ---- Secrets & credentials ----
// API keys, tokens, JWTs, passwords, private keys, payment cards, SSNs.
// Runs BEFORE the identity passes so a whole high-entropy secret is captured
// as one unit rather than being partially eaten by e.g. the FQDN matcher.
function redactSecrets(text){
  let out = text;
  const isTokenVal = v => /^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*_\d+$/.test(v);
  const isCredPlaceholder = v => {
    const low = v.toLowerCase();
    if(['true','false','null','none','yes','no','undefined','enabled','disabled','required','redacted','n/a','na','root','admin'].includes(low)) return true;
    if(/^[*x•.]{2,}$/i.test(v)) return true;                          // ****** / xxxxxx
    if(/^<[^>]*>$/.test(v) || /^\$\{[^}]*\}$/.test(v) || /^\{\{.*\}\}$/.test(v) || /^%[A-Za-z0-9_]+%$/.test(v)) return true; // <token> ${VAR} {{ x }} %VAR%
    if(/^\$[A-Za-z_][A-Za-z0-9_]*$/.test(v)) return true;            // $PASS
    if(/^~?\/[^\s]*$/.test(v) || /^[A-Za-z]:\\/.test(v)) return true; // filesystem path (Unix PWD=/home/x, C:\…) — not a secret
    return false;
  };
  const credVal = v => (isTokenVal(v) || isCredPlaceholder(v)) ? null : tokenFor(v, 'SECRET');
  // A value only looks like a real credential (not a dictionary word after "Token"/"Bearer")
  // when it carries a digit, base64/hex punctuation, mixed case, or real length.
  const looksSecretish = v => v.length >= 20 || /[0-9]/.test(v) || /[+\/=_.~%${}<>\-]/.test(v) || (/[a-z]/.test(v) && /[A-Z]/.test(v));

  // 1) PEM private-key blocks -> one token.
  out = out.replace(/-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----/g,
                    m => tokenFor(m, 'SECRET'));

  // 2) JWTs (header.payload.signature; header base64 starts with "eyJ").
  out = out.replace(/\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b/g,
                    m => tokenFor(m, 'SECRET'));

  // 3) Known vendor key/token shapes.
  const VENDOR = [
    /\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|A3T[A-Z0-9])[A-Z0-9]{15,16}\b/g, // AWS access key id
    /\bAIza[0-9A-Za-z_\-]{35}\b/g,                                    // Google API key
    /\bGOCSPX-[A-Za-z0-9_\-]{20,}\b/g,                                // Google OAuth client secret
    /\bya29\.[A-Za-z0-9_\-]{20,}\b/g,                                 // Google OAuth access token
    /\bgh[pousr]_[A-Za-z0-9]{20,}\b/g,                                // GitHub token
    /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g,                              // GitHub fine-grained PAT
    /\bglpat-[A-Za-z0-9_\-]{16,}\b/g,                                 // GitLab PAT
    /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,                              // Slack token
    /\bxapp-\d-[A-Za-z0-9-]{10,}\b/g,                                 // Slack app token
    /\bsk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_\-]{16,}\b/g,         // OpenAI / Anthropic / sk- keys
    /\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}\b/g,                      // Stripe secret / restricted key
    /\bwhsec_[A-Za-z0-9]{16,}\b/g,                                    // Stripe webhook signing secret
    /\bSG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}\b/g,              // SendGrid API key
    /\bhvs\.[A-Za-z0-9_\-]{20,}\b/g,                                  // HashiCorp Vault token
    /\bhf_[A-Za-z0-9]{20,}\b/g,                                       // Hugging Face token
    /\bdapi[0-9a-f]{32,}\b/g,                                         // Databricks PAT
    /\b(?:shpat|shpss|shpca|shppa)_[0-9a-fA-F]{32}\b/g,               // Shopify access token
    /\bdckr_pat_[A-Za-z0-9_\-]{20,}\b/g,                              // Docker Hub PAT
    /\bnpm_[A-Za-z0-9]{20,}\b/g,                                      // npm token
    /\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}(?:\.[A-Za-z0-9_\-]{8,})?\b/g, // JWT-ish (2-3 parts)
  ];
  for(const re of VENDOR) out = out.replace(re, m => tokenFor(m, 'SECRET'));

  // 3b) Webhook URLs — keep the service host+path readable, redact only the secret token.
  out = out.replace(/(https:\/\/hooks\.slack\.com\/services\/)([A-Za-z0-9_\/\-]{20,})/gi,
                    (full, pre, tok) => pre + tokenFor(tok, 'SECRET'));
  out = out.replace(/(https:\/\/(?:discord|discordapp)\.com\/api\/webhooks\/\d+\/)([A-Za-z0-9_\-]{20,})/gi,
                    (full, pre, tok) => pre + tokenFor(tok, 'SECRET'));
  out = out.replace(/(https:\/\/[A-Za-z0-9.\-]+\.webhook\.office\.com\/)([A-Za-z0-9@%\/\-]{20,})/gi,
                    (full, pre, tok) => pre + tokenFor(tok, 'SECRET'));

  // 4) Authorization / credential schemes — keep the scheme word, redact the credential.
  //    Covers Bearer/Basic plus Okta SSWS, Kerberos Negotiate/NTLM, and API-key headers.
  out = out.replace(/\b(Bearer|Basic|SSWS|Negotiate|NTLM|Digest|Token|APIKey|ApiKey)[ \t]+([A-Za-z0-9._~+\/=$<>{}%\-]{6,})/g,
                    (full, scheme, cred) => { if(!looksSecretish(cred)) return full; const t = credVal(cred); return t ? scheme + ' ' + t : full; });

  // 4b) Credentials embedded in a URL / connection string (scheme://user:PASSWORD@host).
  out = out.replace(/([a-z][a-z0-9+.\-]{0,30}:\/\/[^\s:@\/]{1,255}:)([^\s\/]{1,255})@/gi,
                    (full, pre, pw) => pre + tokenFor(pw, 'SECRET') + '@');

  // 4c) CLI credential flags: curl -u user:PASS, mysql -pPASS, /p:PASS, sshpass -p PASS,
  //     -u/--user forms. Keeps the flag, redacts the secret.
  out = out.replace(/(\bcurl\b[^\n]*?-u\s+["']?)([^\s"':@]{1,64}:)([^\s"'@]{1,128})/gi,
                    (full, pre, userColon, pw) => { const t = credVal(pw); return t ? pre + userColon + t : full; });
  out = out.replace(/(--password)(\s+|=|:)(["']?)([^\s"']{3,128})\3/gi,
                    (full, flag, sep, q, pw) => { const t = credVal(pw); return t ? flag + sep + q + t + q : full; });
  out = out.replace(/(\/p:)(["']?)([^\s"']{3,128})\2/g,
                    (full, flag, q, pw) => flag + q + tokenFor(pw, 'SECRET') + q);
  // -p SPACE value: only a QUOTED value, or one with a password-special char and no ':' port
  // mapping — so docker "-p 8080:80" and ssh "-p 2222" stay readable.
  out = out.replace(/(-p)(\s+)(["'])([^"']{3,128})\3/g, (full, flag, sp, q, pw) => flag + sp + q + tokenFor(pw, 'SECRET') + q);
  out = out.replace(/(-p)(\s+)([^\s"':]*[@#$%!^&*][^\s"':]*)/g, (full, flag, sp, pw) => flag + sp + tokenFor(pw, 'SECRET'));
  out = out.replace(/\b(sshpass\s+-p|--token|--api-key|--client-secret|--secret|--pass(?:word)?)\s*[= ]\s*(["']?)([^\s"']{4,128})\2/gi,
                    (full, flag, q, pw) => flag + ' ' + q + tokenFor(pw, 'SECRET') + q);
  // mysql -pPASS (glued) — value must contain a non-digit so a port (-p3306) is left alone.
  out = out.replace(/(\s-p)([A-Za-z0-9@#$%!._\-]{4,64})(?=\s|$)/g,
                    (full, flag, pw) => /[A-Za-z@#$%!]/.test(pw) ? flag + tokenFor(pw, 'SECRET') : full);
  // domain/user:PASSWORD@host  (impacket, smbclient) — redact both the user and the password.
  out = out.replace(/([A-Za-z0-9.\-]+\/)([A-Za-z0-9_.\-]{1,64})(:)([^\s@\/"']{3,128})@/g,
                    (full, dom, user, colon, pw) => dom + tokenFor(user, 'USER_NAME') + colon + tokenFor(pw, 'SECRET') + '@');
  // net use … PASSWORD /user:  — the argument right before /user: is the password.
  out = out.replace(/([^\s\/\\]{6,64})(\s+\/user:)/gi,
                    (full, pw, post) => isCredPlaceholder(pw) ? full : tokenFor(pw, 'SECRET') + post);
  // auditd EXECVE:  a1="-u" a2="user:PASSWORD"  (curl/ftp credential split across argv)
  out = out.replace(/(a\d+="-[uUpP]"\s+a\d+=")([^"@:\s]{1,64}:)([^"]{3,128})(")/g,
                    (full, pre, uc, pw, q) => pre + uc + tokenFor(pw, 'SECRET') + q);

  // 5) key = value credentials, incl. XML tags. Broadened key list catches db_pass, User Id,
  //    ClientSecret, StorageKey, subscription keys, etc. Keeps the key, redacts the value.
  const CRED_KEY = '(?:password|passwd|passphrase|pwd|secret|api[_-]?key|apikey|access[_-]?key|access[_-]?token|auth[_-]?token|id[_-]?token|bearer[_-]?token|refresh[_-]?token|private[_-]?token|session[_-]?token|client[_-]?secret|connection[_-]?password|user[ _-]?id|account[_-]?key|shared[_-]?access[_-]?key|primary[_-]?key|secondary[_-]?key|subscription[_-]?key|[a-z][a-z0-9]{1,20}[_-](?:pass|passwd|password|secret|key|token)|token)';
  // 5a) XML element: <Password>X</Password>, <ClientSecret>X</ClientSecret>
  out = out.replace(new RegExp('<(' + CRED_KEY + ')>([^<>]{3,256})</\\1>', 'gi'),
    (full, key, val) => { const t = credVal(val.trim()); return t ? '<' + key + '>' + t + '</' + key + '>' : full; });
  // 5b) XML attribute pair: <add key="StoragePassword" value="X" />
  out = out.replace(/(\bkey\s*=\s*"[^"]*(?:password|secret|key|token)[^"]*"\s+value\s*=\s*")([^"]{3,256})(")/gi,
    (full, pre, val, post) => { const t = credVal(val.trim()); return t ? pre + t + post : full; });
  // 5c) connectionString="...Password=X;..." / "User Id=X;"
  out = out.replace(/((?:User\s*Id|Password|Pwd|AccountKey|SharedAccessKey)\s*=\s*)([^;"'<>\s]{3,256})/gi,
    (full, pre, val) => { const t = credVal(val.trim()); return t ? pre + t : full; });
  // 5d) generic key: value / key = value, quoted or bare (key may itself be quoted: 'db_pass')
  out = out.replace(
    new RegExp('(["\']?)\\b(' + CRED_KEY + ')\\b\\1(\\s*[:=]\\s*)(["\'])([^"\']{3,256})\\4', 'gi'),
    (full, kq, key, sep, q, val) => { const t = credVal(val); return t ? kq + key + kq + sep + q + t + q : full; });
  out = out.replace(
    new RegExp('\\b(' + CRED_KEY + ')\\b(\\s*[:=]\\s*)([^\\s"\',;<>&]{4,256})', 'gi'),
    (full, key, sep, val) => {
      if(/=/.test(val)) return full;                                 // ran into the next key=value
      const t = credVal(val); return t ? key + sep + t : full; });

  // 5e) Kerberos hashes / NTLM secretsdump lines — hex credentials that the entropy pass
  //     deliberately skips. Only in an unmistakable credential context, never a bare hash.
  out = out.replace(/\$krb5(?:tgs|asrep|pa)\$[0-9]+\$[^\s]{20,}/gi, m => tokenFor(m, 'SECRET'));
  out = out.replace(/\$2[aby]\$[0-9]{2}\$[A-Za-z0-9.\/]{40,}/g, m => tokenFor(m, 'SECRET')); // bcrypt
  out = out.replace(/\$[0-9]y?\$[^\s:]{8,}/g, m => tokenFor(m, 'SECRET'));                    // $6$…, $y$…
  // NTLM dump  user:rid:LMHASH:NTHASH:::  — redact the two 32-hex hashes, keep the layout.
  out = out.replace(/\b([A-Fa-f0-9]{32}):([A-Fa-f0-9]{32})(:::)/g,
                    (full, lm, nt, tail) => tokenFor(lm, 'SECRET') + ':' + tokenFor(nt, 'SECRET') + tail);

  // 6) Payment-card numbers (Luhn-validated).
  out = out.replace(/\b(?:\d[ -]?){13,19}\b/g, m => luhnValid(m) ? tokenFor(m.replace(/[ -]/g,''), 'CARD') : m);

  // 7) US Social Security numbers — with SSA validity rules (area 000/666/9xx, group 00 and
  //    serial 0000 were never issued), so ticket refs like 000-12-3456 stay readable.
  out = out.replace(/\b(\d{3})-(\d{2})-(\d{4})\b/g, (m, a, g, s) => {
    if(a === '000' || a === '666' || a[0] === '9') return m;
    if(g === '00' || s === '0000') return m;
    return tokenFor(m, 'SSN');
  });

  // 7b) Israeli Teudat Zehut (national ID): 8–9 digits with a Luhn-style checksum. Limited to
  //     8–9 digits so process ids / counters (sshd[21873]) are never mistaken for an ID.
  out = out.replace(/(?<![\d.\-\[])\d{8,9}(?![\d.\-\]])/g, m => isValidIsraeliID(m) ? tokenFor(m, 'SSN') : m);

  // 8) IBAN bank accounts (country code + 2 check digits + up to 30 alphanumerics).
  out = out.replace(/\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,3})?\b/g, m => {
    const compact = m.replace(/\s/g,'');
    if(compact.length < 15 || compact.length > 34) return m;   // IBAN length bounds
    if(!/\d/.test(compact.slice(4))) return m;                 // require some digits in the BBAN
    return tokenFor(compact, 'IBAN');
  });

  // 9) Phone numbers — international (+…), Israeli mobile/landline, NANP (US/CA), UK mobile.
  out = redactPhones(out);

  // 10) Cisco/Aruba dotted MAC (000c.29ab.cdef) and bare 12-hex MAC in a mac= field. Require a
  //     hex letter so all-decimal version strings (2024.1015.0001) are never mistaken for a MAC.
  out = out.replace(/\b[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}\b/gi, m => /[a-f]/i.test(m) ? tokenFor(m.toLowerCase(), 'MAC') : m);
  out = out.replace(/\b(mac|srcmac|dstmac|hwaddr|macaddress)(\s*[:=]\s*)([0-9a-f]{12})\b/gi,
                    (full, k, sep, hex) => k + sep + tokenFor(hex.toLowerCase(), 'MAC'));

  return out;
}

// Israeli ID checksum (Luhn over 9 zero-padded digits). Rejects sequences that fail, so
// ordinary 5–9 digit counters/ids are left alone. Also rejects all-same-digit sequences.
function isValidIsraeliID(str){
  if(!/^\d{5,9}$/.test(str)) return false;
  const id = str.padStart(9, '0');
  if(/^(\d)\1{8}$/.test(id)) return false;
  let sum = 0;
  for(let i = 0; i < 9; i++){
    let n = +id[i] * ((i % 2) + 1);
    if(n > 9) n -= 9;
    sum += n;
  }
  return sum % 10 === 0;
}

// Phone-number detection — conservative, validity-checked to avoid IPs/versions/IDs.
function redactPhones(text){
  let out = text;
  const ph = m => tokenFor(m.trim(), 'PHONE');
  // International, must start with + and be 8–15 digits.
  out = out.replace(/(?<![\w])\+\d(?:[\d\s().\-]{6,20}\d)/g, m => {
    const d = m.replace(/\D/g,''); return (d.length >= 8 && d.length <= 15) ? ph(m) : m; });
  // Israeli mobile 05X-XXX-XXXX / 05X-XXXXXXX and landline 0X-XXXXXXX. A separator is required
  // so a bare 9-digit ID (039337424) is never mistaken for a phone number.
  out = out.replace(/(?<![\d\w.\-])0(?:5\d[- ]\d{3}[- ]?\d{4}|5\d[- ]\d{7}|[2-489][- ]\d{3}[- ]?\d{4}|[2-489][- ]\d{7})(?![\d\w.\-])/g, ph);
  // NANP (US/CA): (AAA) EEE-XXXX / AAA-EEE-XXXX / AAA.EEE.XXXX with valid area+exchange [2-9]XX.
  out = out.replace(/(?<![\d\w.\-])(?:\(([2-9]\d\d)\)[ ]?|([2-9]\d\d)[.\- ])([2-9]\d\d)[.\- ](\d{4})(?![\d\w.\-])/g,
    m => { const d = m.replace(/\D/g,''); return d.length === 10 ? ph(m) : m; });
  // UK mobile 07XXX XXXXXX.
  out = out.replace(/(?<![\d\w.\-])07\d{3}[ ]?\d{6}(?![\d\w.\-])/g, ph);
  return out;
}

// ---- Document PII (names, addresses, dates, postal codes) ----
// All OFF by default (they'd wreck logs — timestamps, etc.). The "HIPAA / Documents"
// preset switches them on for de-identifying documents, records and datasets.
const FIRST_NAMES = new Set(('james john robert michael william david richard joseph thomas charles christopher daniel matthew anthony mark donald steven paul andrew joshua kenneth kevin brian george edward ronald timothy jason jeffrey ryan jacob gary nicholas eric jonathan stephen larry justin scott brandon benjamin samuel gregory alexander patrick frank raymond jack dennis jerry tyler aaron jose adam henry nathan douglas peter zachary kyle walter ethan jeremy harold carl keith roger gerald ethan arthur terry sean noah christian aaron mary patricia jennifer linda elizabeth barbara susan jessica sarah karen nancy lisa margaret betty sandra ashley dorothy kimberly emily donna michelle carol amanda melissa deborah stephanie rebecca laura sharon cynthia kathleen amy angela shirley anna brenda pamela nicole ruth katherine samantha christine emma catherine debra virginia rachel carolyn janet maria heather diane julie joyce victoria kelly christina lauren joan evelyn olivia judith megan cheryl martha andrea frances hannah jacqueline ann gloria jean kathryn alice teresa sara janice doris madison julia grace judy abigail marie denise beverly amber theresa marilyn danielle diana brittany natalie sophia rose isabella alexis kayla lori mohammed mohamed ahmed ali omar hassan ibrahim yusuf mahmoud wei li zhang chen liu yang huang zhao maria jose juan luis carlos jorge miguel rosa ana sofia elena naor daniel yael noa itai jane joe joseph tom tommy bob bobby jim jimmy bill billy dave davey steve chris chrisy dan danny mike mikey nick nicky rob robby ron ronny ted teddy fred freddy sam sammy ben benny tony gene hank walt vince matt max leo eve luke adam sara sarah kate katie sue susie liz lizzy meg peggy nan beth becky jen jenny amy abby gabe pete rick ricky greg jeff geoff phil stan curt kurt roy dean glenn wade cole seth ross reid neil dale kirk clark bruce grant scott todd chad brett drew blake wade') .split(/\s+/).filter(Boolean));
const NAME_TITLES = /\b(Mr|Mrs|Ms|Miss|Dr|Prof|Mx|Sir|Madam)\.?\s+([A-Z][a-z]+(?:\s+[A-Z][a-z]+){0,2})/g;
const MONTHS = 'Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:t)?(?:ember)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?';
const STREET_SUF = 'Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|Drive|Dr|Court|Ct|Way|Place|Pl|Terrace|Ter|Circle|Cir|Highway|Hwy|Parkway|Pkwy|Square|Sq|Trail|Trl|Close|Crescent';

function redactPersonal(text, opt){
  let out = text;

  // Names are handled by the person-name module (collectNameCandidates / applyPersonNames).

  // Street addresses: number + words + street suffix.
  if(opt.address){
    const re = new RegExp('\\b\\d{1,6}\\s+(?:[A-Za-z0-9.]+\\s+){0,4}(?:' + STREET_SUF + ')\\b\\.?', 'gi');
    out = out.replace(re, m => getToken(m.trim(), 'ADDRESS', 'Street Address', 'host', m.trim()));
  }

  // Postal codes: US ZIP+4, and UK-style postcodes.
  if(opt.zip){
    out = out.replace(/\b\d{5}-\d{4}\b/g, m => getToken(m, 'ZIP', 'Postal Code', 'host', m));
    out = out.replace(/\b[A-Z]{1,2}\d[A-Z\d]?\s+\d[A-Z]{2}\b/g, m => getToken(m, 'ZIP', 'Postal Code', 'host', m));
  }

  // Dates: ISO, US slash, and written forms. (OFF by default — eats log timestamps.)
  if(opt.date){
    out = out.replace(/\b\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?Z?)?\b/g, m => getToken(m, 'DATE', 'Date', 'custom', m));
    out = out.replace(/\b\d{1,2}\/\d{1,2}\/\d{2,4}\b/g, m => getToken(m, 'DATE', 'Date', 'custom', m));
    out = out.replace(new RegExp('\\b(?:' + MONTHS + ')\\.?\\s+\\d{1,2}(?:st|nd|rd|th)?,?\\s+\\d{4}\\b', 'gi'), m => getToken(m, 'DATE', 'Date', 'custom', m));
    out = out.replace(new RegExp('\\b\\d{1,2}(?:st|nd|rd|th)?\\s+(?:' + MONTHS + ')\\.?,?\\s+\\d{4}\\b', 'gi'), m => getToken(m, 'DATE', 'Date', 'custom', m));
  }

  return out;
}

// =====================================================================================
// PERSON NAMES — precision-first, one token per person
// -------------------------------------------------------------------------------------
// Evidence tiers (a name is only tokenized with real evidence, so prose survives):
//   A1  Label-anchored   "Assigned to X", "Cc: A; B", "Analysts: X, Y", "Name: X", "Dear X"
//   A2  Email-derived    jane.roe@… ⇒ "Jane Roe" (confirmed by a known first
//                        name or by the same surname appearing in a name elsewhere)
//   B   Dictionary pair  "<known first name> <Capitalised surname>" in free prose
//                        (Person names option / HIPAA preset only)
// Consistency: every confirmed person gets ONE token, and its variants map to it —
//   "Jane Roe", "Roe, Jane", "J. Roe", and (when unambiguous) "Roe"
//   or "Jane" alone — so the AI and the analyst see one actor, not five.
// Safety: replacement is span-exact (never splits/joins text, so line breaks are kept),
//   runs through the token shield, never touches emails/paths/dotted names, and skips
//   first names that are also common words (Will, Mark, Grant …) when they stand alone.
// =====================================================================================
const EXTRA_FIRST_NAMES = ('dana yossi yosef moshe avi avraham noa yael tamar michal shira maya roni ron omer oren eitan itai itay amit gal ' +
  'lior nir ofer ohad ori shai shay tal tomer uri yaniv yoni ziv adi hila inbar keren liat limor meirav merav orly osnat rina sigal sivan ' +
  'yifat efrat hadas idan eyal erez gilad hagai ilan kobi nadav nimrod rotem sagi shlomo yair yehuda yoav zohar avital batya chaim dror ' +
  'elad eli elior hadar lihi moran neta nili ofir oshrat reut rivka sarit shani shir tzvi yaara yehudit yitzhak yossef ' +
  'pieter jan hans klaus jurgen stefan lars sven anders henrik mikael johan willem dirk bart luc marc pierre francois nicolas olivier ' +
  'philippe laurent antoine julien sophie camille chloe lea giovanni giuseppe marco luca matteo francesco alessandro paolo roberto ' +
  'sergio pablo javier alejandro diego fernando rafael raj rahul priya anil sanjay vijay arjun deepak ravi suresh ramesh kiran neha pooja ' +
  'aisha fatima khalid tariq yasmin layla hamza karim nadia rania samir walid youssef dmitri ivan igor sergei olga natalia tatiana anastasia ' +
  'svetlana vladimir alexei mikhail andrei hiroshi takashi yuki kenji akira haruto sakura min jin seo hyun ji ' +
  'richard').split(/\s+/);
EXTRA_FIRST_NAMES.forEach(n => FIRST_NAMES.add(n));
// First names that are also everyday words: fine inside a full name, never matched alone.
const COMMON_WORD_NAMES = new Set(('will mark grant bill rose jack may june april august joy hope faith dawn amber crystal rich frank drew pat ' +
  'sue rob art max ray cole dean lance chase wade bob sam gene eve grace guy gal nick penny sky summer autumn iris violet lily daisy heather ' +
  'holly ivy jade pearl ruby sandy stone hunter mason taylor carter cooper parker bishop king noble royal young long short brown green white ' +
  'black gray grey mo al ed li min jin ji ron tal gal ori shir ben dan tom jim jan lea luc marc reid ross neil dale kirk clark bruce scott ' +
  'todd chad brett blake meg nan beth liz kate sara ana max leo luke adam').split(/\s+/));
// Capitalised words that are never part of a person's name in logs/tickets.
const NOT_NAME_WORD = new Set(('street st avenue ave road rd boulevard blvd lane ln drive dr court ct way place pl terrace circle highway ' +
  'parkway square trail close crescent server servers service services security center centre defender windows office team teams group ' +
  'groups admin administrator administrators manager management access account accounts directory cloud online portal gateway controller ' +
  'domain network system systems update updates policy policies console agent client user users login logon logins report reports alert ' +
  'alerts incident incidents ticket case event events log logs data database file files folder share drive disk edition version pro ' +
  'enterprise standard premium plus mail email exchange outlook excel word powerpoint azure amazon aws google microsoft apple linux ubuntu ' +
  'inc ltd llc corp corporation company co bank university college school hospital clinic department dept foundation institute association ' +
  'holdings partners solutions technologies technology labs studio park hill valley river lake mountain beach city county state north south ' +
  'east west monday tuesday wednesday thursday friday saturday sunday january february march april june july august september october ' +
  'november december day night morning evening time zone protocol engine framework library module script task job queue worker node ' +
  'cluster host hosts machine device endpoint firewall router switch proxy scanner sensor monitor dashboard workspace workbook notebook code ' +
  'store market pay card wallet key keys vault secret token certificate authority trust shield guard protection detection response hunting ' +
  'threat threats malware virus ransomware phishing spam attack attacker actor campaign rule rules signature indicator analysis analyst ' +
  'analysts investigation review summary status priority severity high medium low critical info information warning error success failure ' +
  'failed blocked allowed detected resolved closed open new pending active inactive enabled disabled true false yes no none null unknown ' +
  'other test demo sample example hello hi dear thanks regards best kind team all everyone support help desk helpdesk soc noc it hr ' +
  'finance legal sales marketing operations ops dev devops engineering the a an and or of for to in on at by from with via per mr mrs ms ' +
  'dr prof sir madam suspicious unusual multiple daily weekly monthly backup restore block allow deny login sign signin signout global ' +
  'local remote internal external primary secondary default custom general public private shared personal corporate').split(/\s+/));
const PROSE_NOUN_SUFFIX_RE = /(?:tion|sion|ment|ness|ies|ity|ance|ence|able|ible|ology|ware|less|ful|ship|hood|ics|ism)$/i;
const PLACE_WORDS = new Set('station garden gardens hotel airport mall plaza tower towers bridge hall stadium arena square harbor harbour port bay island islands valley springs heights village town county district region province lodge resort museum library church cathedral palace castle theater theatre cinema market'.split(' '));
const NAME_PARTICLES = new Set(['van','von','de','der','den','del','della','da','di','du','dos','das','le','la','ben','bin','bat','al','el','abu','ibn','ter','ten']);
const NAME_WORD_RE = /^[A-Z][a-z]+(?:['’\-][A-Z]?[a-z]+)*$/;          // Jane, O'Brien, Smith-Jones
const NAME_CAPS_RE = /^[A-Z]{3,}(?:['’\-][A-Z]+)*$/;                  // ROE (anchored contexts only)
function isNameWord(w, allowCaps){
  if(!w) return false;
  const l = w.toLowerCase();
  if(NOT_NAME_WORD.has(l) || FREE_STOP.has(l)) return false;
  return NAME_WORD_RE.test(w) || (!!allowCaps && NAME_CAPS_RE.test(w));
}
function capName(w){ return w.split(/(['’\-])/).map(p => /^[A-Za-z]/.test(p) ? p.charAt(0).toUpperCase() + p.slice(1).toLowerCase() : p).join(''); }

// Parse one list item ("Jane Roe", "Roe, Jane", "J. Roe", "Sarah").
function parseNameItem(raw){
  let item = String(raw).replace(/^[\s"'“‘(<\[*•\-]+/, '').replace(/[\s"'”’)>\]]+$/, '');
  if(!item) return null;
  let m = item.match(/^([A-Z][A-Za-z'’\-]+),[ \t]*([A-Z][A-Za-z'’\-]+)\.?$/);
  if(m && isNameWord(m[1], true) && isNameWord(m[2], true)) return { first: capName(m[2]), last: capName(m[1]) };
  m = item.match(/^([A-Z])\.[ \t]*([A-Z][A-Za-z'’\-]+)(?![A-Za-z])/);
  if(m && isNameWord(m[2], true)) return { initial: m[1], last: capName(m[2]) };
  const words = item.split(/[ \t]+/), seq = [];
  for(let i = 0; i < words.length && seq.length < 5; i++){
    let w = words[i], stop = false;
    if(/[.,;:!?]$/.test(w) && !/^[A-Z]\.$/.test(w)){ w = w.replace(/[.,;:!?]+$/, ''); stop = true; }
    if(isNameWord(w, true)) seq.push(capName(w));
    else if(seq.length && NAME_PARTICLES.has(w) && i + 1 < words.length) seq.push(w);
    else if(seq.length === 1 && /^[A-Z]\.$/.test(w)) continue;          // middle initial "Jane M. Roe"
    else break;
    if(stop) break;
  }
  while(seq.length && NAME_PARTICLES.has(seq[seq.length - 1])) seq.pop();
  if(!seq.length) return null;
  if(seq.length === 1) return { single: seq[0] };
  let li = seq.length - 1; while(li > 1 && NAME_PARTICLES.has(seq[li - 1])) li--;
  return { first: seq[0], last: seq.slice(li).join(' ') };
}

// Labels that introduce people. STRONG: any well-formed name is accepted.
// WEAK ("Name:" at the start of a line/field): the first name must be a known given name.
const NAME_LABEL_STRONG = /(?:^|[\s,;|(\[>])(assigned[ \t]+to|assignee|escalated[ \t]+(?:to|by)|reported[ \t]+by|requested[ \t]+by|approved[ \t]+by|created[ \t]+by|modified[ \t]+by|updated[ \t]+by|handled[ \t]+by|submitted[ \t]+by|opened[ \t]+by|closed[ \t]+by|owned[ \t]+by|investigated[ \t]+by|contacted|owner|reporter|requester|requestor|analysts?|investigators?|engineers?|approvers?|authors?|senders?|recipients?|attendees?|participants?|technicians?|supervisors?|employee|caller|contact|from|to|cc|bcc|dear|hi|hello|attn|thanks|regards|signed|full[ \t_]?name|display[ \t_]?name|contact[ \t_]?name|employee[ \t_]?name)(?![A-Za-z])[ \t]*(:?)[ \t]*(,?[ \t]*\r?\n?[ \t]*)/gi;
const NAME_LABEL_WEAK = /(?:^|[\r\n,;|]|[.!?][ \t]+)[ \t>*•\-]*(name)[ \t]*:[ \t]*/gi;
const VERB_LABEL_RE = /^(?:assigned|escalated|reported|requested|approved|created|modified|updated|handled|submitted|opened|closed|owned|investigated|contacted|dear|hi|hello|attn|thanks|regards|signed)/i;

function nameListItems(value){
  value = value.split(/[(<\[|\t]|[ \t]{2,}|\s[A-Za-z][A-Za-z \t]{0,20}:\s/)[0];
  // ";" separates people when present; within a part, "," separates people unless the part
  // is exactly "Last, First" (two single words, the second a known first name).
  const out = [];
  for(const part of value.split(';')){
    const two = part.split(',');
    const lastFirst = two.length === 2 && /^[ \t]*[A-Z][A-Za-z'’\-]+[ \t]*$/.test(two[0]) && /^[ \t]*[A-Z][A-Za-z'’\-]+\.?[ \t]*$/.test(two[1])
       && FIRST_NAMES.has(two[1].trim().replace(/\.$/, '').toLowerCase()) && !FIRST_NAMES.has(two[0].trim().toLowerCase());
    if(lastFirst) out.push(part);
    else out.push(...part.split(/,|[ \t]+and[ \t]+|[ \t]+&[ \t]+/));
  }
  return out.map(p => p.trim()).filter(Boolean);
}

// Collect person evidence from the RAW text (before any token exists).
function collectNameCandidates(text, opt){
  const c = { persons: [], singles: [], initials: [], emails: [] };
  const take = (p, strong) => {
    if(!p) return;
    if(p.single){ if(FIRST_NAMES.has(p.single.toLowerCase())) c.singles.push(p.single); return; }
    if(p.initial){ c.initials.push(p); return; }
    if(!strong && !FIRST_NAMES.has(p.first.toLowerCase())) return;
    c.persons.push(p);
  };
  const lineOf = i => { const e = text.indexOf('\n', i); return text.slice(i, e < 0 ? text.length : e); };
  let m;
  NAME_LABEL_STRONG.lastIndex = 0;
  while((m = NAME_LABEL_STRONG.exec(text)) !== null){
    const label = m[1], colon = m[2];
    // noun labels need a colon ("Owner: X"); verb/greeting labels don't ("assigned to X")
    if(!colon && !VERB_LABEL_RE.test(label)) continue;
    const start = m.index + m[0].length;
    for(const it of nameListItems(lineOf(start))) take(parseNameItem(it), true);
  }
  NAME_LABEL_WEAK.lastIndex = 0;
  while((m = NAME_LABEL_WEAK.exec(text)) !== null){
    for(const it of nameListItems(lineOf(m.index + m[0].length))) take(parseNameItem(it), false);
  }
  if(opt.name){
    // Titles: "Dr. Jane Roe", "Mr Smith"
    const tre = /(?<![A-Za-z])(?:Mr|Mrs|Ms|Miss|Dr|Prof|Mx|Sir|Madam)\.?[ \t]+([A-Z][a-z]+(?:[ \t]+[A-Z][a-z]+){0,2})/g;
    while((m = tre.exec(text)) !== null){ const p = parseNameItem(m[1]); if(p && p.single) c.persons.push({ first: '', last: p.single, titled: true }); else take(p, true); }
    // Dictionary pairs in prose
    const pre = new RegExp('(?<![A-Za-z0-9.@\'’\\-])([A-Z][a-z]+)[ \\t]+([A-Z][a-z]+(?:[\'’\\-][A-Z]?[a-z]+)*)(?![A-Za-z0-9@\\-])(?![ \\t]+(?:' + STREET_SUF + '|Inc|Ltd|LLC|Corp|Group|Team|Server|Center|Centre|Bank|University|Hospital)\\b)(?!\\.[A-Za-z0-9])', 'g');
    while((m = pre.exec(text)) !== null){
      // prose needs more care than labels: no word-like first names (Rose, Max) and no
      // noun-shaped "surnames" (Station, Retries, Management, Gardens …)
      if(FIRST_NAMES.has(m[1].toLowerCase()) && !COMMON_WORD_NAMES.has(m[1].toLowerCase()) && isNameWord(m[1]) && isNameWord(m[2])
         && !FIRST_NAMES.has(m[2].toLowerCase()) && !PROSE_NOUN_SUFFIX_RE.test(m[2]) && !PLACE_WORDS.has(m[2].toLowerCase()))
        c.persons.push({ first: m[1], last: m[2] });
      pre.lastIndex = m.index + m[1].length;            // allow overlapping "Jane Ann Roe" scans
    }
  }
  // Email-derived: first.last@ / first_last@
  const ere = /(?<![A-Za-z0-9._%+\-])([A-Za-z]{2,20})[._]([A-Za-z]{2,30})@[A-Za-z0-9.\-]+\.[A-Za-z]{2,24}/g;
  while((m = ere.exec(text)) !== null){
    const first = capName(m[1]), last = capName(m[2]);
    if(NOT_NAME_WORD.has(m[1].toLowerCase()) || NOT_NAME_WORD.has(m[2].toLowerCase())) continue;
    c.emails.push({ email: m[0].toLowerCase(), first, last });
  }
  return c;
}

// Resolve evidence into persons + variants, mint tokens, and replace span-exactly.
function applyPersonNames(text, cand){
  const persons = new Map();   // "first last" (lower) → { first, last, token }
  const addPerson = (first, last) => {
    const full = first + ' ' + last, k = full.toLowerCase();
    if(persons.has(k)) return persons.get(k);
    const tok = getToken(full, 'NAME', CATEGORIES.NAME.label, 'user', full);
    if(tok === full) return null;                                   // allowlisted / ignored / refused
    const info = mapping.get(k);
    if(info){ info.person = { first, last }; if(![...mapping.values()].some(v => v !== info && v.token === info.token && v.canonical)) info.canonical = true; }
    const p = { first, last, token: tok }; persons.set(k, p); return p;
  };
  // Persons remembered from earlier pastes in this case keep their tokens.
  for(const info of mapping.values()) if(info.person && info.person.last && info.canonical)
    persons.set((info.person.first + ' ' + info.person.last).toLowerCase(), { first: info.person.first, last: info.person.last, token: info.token });
  for(const p of cand.persons) if(p.first && p.last) addPerson(p.first, p.last);
  const knownLast = new Set([...persons.values()].map(p => p.last.toLowerCase()));
  for(const e of cand.emails){
    if(FIRST_NAMES.has(e.first.toLowerCase()) || knownLast.has(e.last.toLowerCase())){
      const p = addPerson(e.first, e.last);
      if(p) e.token = p.token;
    }
  }
  const list = [...persons.values()];
  const count = (f) => list.filter(f).length;
  const variants = new Map();   // normalised variant text (lower) → { text, token }
  const addVariant = (textV, tok) => {
    const k = textV.toLowerCase();
    if(allowSet.has(k) || ignoreSet.has(k) || isReservedToken(textV)) return;
    const ex = mapping.get(k);
    if(ex && ex.token !== tok) return;                              // already a different entity — never re-point it
    variants.set(k, { text: textV, token: tok });
  };
  for(const p of list){
    addVariant(p.first + ' ' + p.last, p.token);
    addVariant(p.last + ', ' + p.first, p.token);
    addVariant(p.first.charAt(0) + '. ' + p.last, p.token);
    const lastUnique = count(q => q.last.toLowerCase() === p.last.toLowerCase()) === 1;
    const firstUnique = count(q => q.first.toLowerCase() === p.first.toLowerCase()) === 1;
    if(lastUnique && p.last.length >= 3 && !COMMON_WORD_NAMES.has(p.last.toLowerCase()) && !FIRST_NAMES.has(p.last.toLowerCase())) addVariant(p.last, p.token);
    if(firstUnique && p.first.length >= 3 && !COMMON_WORD_NAMES.has(p.first.toLowerCase())) addVariant(p.first, p.token);
  }
  for(const ini of cand.initials){
    const hits = list.filter(p => p.last.toLowerCase() === ini.last.toLowerCase() && p.first.charAt(0) === ini.initial);
    if(hits.length === 1) addVariant(ini.initial + '. ' + ini.last, hits[0].token);
  }
  for(const s of cand.singles){
    const low = s.toLowerCase();
    const hits = list.filter(p => p.first.toLowerCase() === low);
    if(hits.length === 1){ if(!COMMON_WORD_NAMES.has(low)) addVariant(s, hits[0].token); }
    else if(!hits.length && !COMMON_WORD_NAMES.has(low) && s.length >= 3){
      const tok = getToken(s, 'NAME', CATEGORIES.NAME.label, 'user', s);
      if(tok !== s){ const info = mapping.get(low); if(info){ info.person = { first: s, last: '' }; info.canonical = true; } addVariant(s, tok); }
    }
  }
  // Register variants in the mapping (sweep + input highlight stay consistent with output).
  for(const [k, v] of variants){
    if(!mapping.has(k)) mapping.set(k, { token: v.token, category: CATEGORIES.NAME.label + ' (variant)', prefix: 'NAME', css: 'user', displayOriginal: v.text, canonical: false });
  }
  // Email ↔ person link for the legend / table.
  for(const e of cand.emails){ if(e.token){ const info = mapping.get(e.email); if(info && !info.related) info.related = e.token; } }
  // Account-name ↔ person link: jroe, jane.roe, jroe@… , CONTOSO\jroe
  if(list.length){
    const handles = new Map();
    for(const p of list){
      const f = p.first.toLowerCase().replace(/[^a-z]/g, ''), l = p.last.toLowerCase().replace(/[^a-z]/g, '');
      if(!f || l.length < 3) continue;
      // Includes firstname+lastinitial styles (jane + r -> "janer" / "jane.r") — a very
      // common UPN/AD convention — alongside the existing firstinitial+lastname ones.
      for(const h of [f.charAt(0) + l, f + '.' + l, f + '_' + l, f + l, l + f.charAt(0), f + l.charAt(0), f + '.' + l.charAt(0)]) handles.set(h, handles.has(h) ? null : p.token);
    }
    for(const [k, info] of mapping){
      if(info.related || info.prefix !== 'USER') continue;
      const h = k.split('\\').pop().split('@')[0];
      const tok = handles.get(h);
      if(tok) info.related = tok;
    }
  }
  if(!variants.size) return text;
  // One combined, longest-first matcher. Spaces match any run of spaces/tabs (never a
  // newline); a name is never matched inside an email, path, dotted name or identifier.
  const keys = [...variants.keys()].sort((a, b) => b.length - a.length);
  // "roe, jane" → roe,[ \t]*jane ; "j. roe" → j\.[ \t]*roe ; spaces → [ \t]+
  const pat = k => k.split(/(, |\. | )/).map(part => part === ', ' ? ',[ \\t]*' : part === '. ' ? '\\.[ \\t]*' : part === ' ' ? '[ \\t]+' : escapeRegExp(part)).join('');
  const alt = keys.map(pat).join('|');
  const re = new RegExp('(?<![' + WORDCH + '@._\\-\\\\/])(?:' + alt + ')(?![' + WORDCH + '@_\\-\\\\/])(?!\\.[' + WORDCH + '])', 'gi');
  return replaceOutsideTokens(text, re, m => {
    const norm = m.replace(/,[ \t]*/g, ', ').replace(/\.[ \t]*/g, '. ').replace(/[ \t]+/g, ' ').toLowerCase();
    const v = variants.get(norm);
    if(!v) return m;
    return v.token;
  });
}

// Normalizes an account handle for comparison: lowercase, letters/digits only — so
// "jane.r", "janer" and "Jane_R" all compare equal regardless of separators.
function normalizeHandle(s){ return String(s).toLowerCase().replace(/[^a-z0-9]/g, ''); }
// Cross-links USER-category entries (emails, domain\user, bare usernames from labelled
// fields) that normalize to the same account handle, e.g. "janer@contoso.com" and
// "jane.r" both -> "janer". Sets .related so the Mappings table can offer a one-click
// Merge — same effect as applyPersonNames' handle linking above, but works even when
// Person Names is off, since it only compares USER entries to each other. Conservative:
// exact match after normalizing, 4+ characters, never re-tokenizes anything on its own.
function linkIdentityHandles(){
  const byHandle = new Map();
  for(const [key, info] of mapping){
    if(info.prefix !== 'USER' || info.related) continue;
    const raw = info.displayOriginal || key;
    const handle = String(raw).split('\\').pop().split('@')[0];
    const norm = normalizeHandle(handle);
    if(norm.length < 4) continue;
    if(!byHandle.has(norm)) byHandle.set(norm, []);
    byHandle.get(norm).push(key);
  }
  for(const keys of byHandle.values()){
    if(keys.length < 2) continue;
    const primary = mapping.get(keys[0]);
    for(let i = 1; i < keys.length; i++){
      const info = mapping.get(keys[i]);
      if(info && info.token !== primary.token) info.related = primary.token;
    }
  }
}

// ---- IPv6 ----
// Comprehensive matcher for full and compressed forms. Boundaries use lookarounds
// (not \b) because ':' is not a word char. Classifies ULA (fc00::/7), link-local
// (fe80::/10) and loopback (::1) as internal; everything else external.
const RE_IPV6 = /(?<![:.\w])(?:(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}|(?:[0-9A-Fa-f]{1,4}:){1,7}:|(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4}|(?:[0-9A-Fa-f]{1,4}:){1,5}(?::[0-9A-Fa-f]{1,4}){1,2}|(?:[0-9A-Fa-f]{1,4}:){1,4}(?::[0-9A-Fa-f]{1,4}){1,3}|(?:[0-9A-Fa-f]{1,4}:){1,3}(?::[0-9A-Fa-f]{1,4}){1,4}|(?:[0-9A-Fa-f]{1,4}:){1,2}(?::[0-9A-Fa-f]{1,4}){1,5}|[0-9A-Fa-f]{1,4}:(?::[0-9A-Fa-f]{1,4}){1,6}|:(?:(?::[0-9A-Fa-f]{1,4}){1,7}|:))(?:%[0-9A-Za-z]+)?(?![:.\w])/g;
function isInternalIp6(ip){
  const s = ip.toLowerCase();
  if(s === '::1') return true;                       // loopback
  if(/^fe[89ab][0-9a-f]:/.test(s) || s.startsWith('fe80:')) return true; // link-local
  if(/^f[cd][0-9a-f]{2}:/.test(s)) return true;      // unique local (fc00::/7)
  return false;
}
function redactIPv6(text, opt){
  return text.replace(RE_IPV6, m => {
    if(!/:/.test(m) || m.split(':').length < 3) return m;   // need real IPv6 shape
    const internal = isInternalIp6(m);
    if(internal && !opt.ipInternal) return m;
    if(!internal && !opt.ipExternal) return m;
    return tokenFor(m, internal ? 'IP6_INT' : 'IP6_EXT');
  });
}

// ---- Cloud resource identifiers ----
// AWS ARNs and distinctive typed resource ids (i-…, vol-…, sg-…, vpc-…). Azure/GCP
// subscription & tenant ids are GUIDs and are already handled by the GUID pass.
function redactCloud(text){
  let out = text;
  // S3 ARNs — redact the bucket, keep the object-key path readable.
  out = out.replace(/(arn:aws:s3:::)([A-Za-z0-9][A-Za-z0-9.\-]{1,62})/gi,
                    (full, pre, bucket) => pre + tokenFor(bucket, 'CLOUD'));
  // Other ARNs (not s3, handled above) — keep "arn:service:region:" + the resource-type word,
  // redact the account id and each identifier segment after the type. Skips number-only and
  // already-tokenized segments so nothing is double-processed.
  out = out.replace(/\b(arn:aws[a-z0-9\-]*:(?!s3:)[a-z0-9\-]*:[a-z0-9\-]*:)(\d{0,12})(:)([A-Za-z0-9\-]+)([\/:])([^\s"',<>|]+)/gi,
    (full, pre, acct, c1, type, sep, tail) => {
      const at = (acct && !containsToken(acct)) ? tokenFor(acct, 'CLOUD') : acct;
      const redTail = tail.split('/').map(s => (s && !/^\d+$/.test(s) && !containsToken(s)) ? tokenFor(s, 'CLOUD') : s).join('/');
      return pre + at + c1 + type + sep + redTail;
    });
  // Typed AWS resource ids (8 or 17 hex).
  out = out.replace(/\b(?:i|vol|sg|vpc|vpce|subnet|ami|eni|igw|nat|rtb|acl|eip|fs|efs|snap|tgw|pcx|dopt|cgw|vgw|lt|fl|wsvpc|rtb)-(?:[0-9a-f]{8}|[0-9a-f]{17})\b/g,
                    m => tokenFor(m, 'CLOUD'));
  // AWS account id (12 digits) — only next to an unmistakable AWS marker, so ordinary
  // 12-digit numbers (order ids, byte counts) are left alone.
  out = out.replace(/(accountId"?\s*[:=]\s*"?|recipientAccountId"?\s*[:=]\s*"?|\baccount\s+|:assumed-role\/|:role\/|:user\/)(\d{12})\b/gi,
                    (full, pre, id) => pre + tokenFor(id, 'CLOUD'));
  out = out.replace(/\b(\d{12})(\.dkr\.ecr\.|\.signin\.aws|\.console\.aws)/gi,
                    (full, id, suf) => tokenFor(id, 'CLOUD') + suf);
  out = out.replace(/(sqs\.[a-z0-9\-]+\.amazonaws\.com\/)(\d{12})(\/)([A-Za-z0-9._\-]{1,80})/gi,
                    (full, pre, id, slash, q) => pre + tokenFor(id, 'CLOUD') + slash + tokenFor(q, 'CLOUD'));
  // Object-store buckets (s3 ARNs are handled above).
  out = out.replace(/\b(s3:\/\/|gs:\/\/)([A-Za-z0-9][A-Za-z0-9.\-]{1,62})/gi,
                    (full, pre, bucket) => containsToken(bucket) ? full : pre + tokenFor(bucket, 'CLOUD'));
  out = out.replace(/(bucketName"?\s*[:=]\s*"?)([A-Za-z0-9][A-Za-z0-9.\-]{1,62})/gi,
                    (full, pre, bucket) => pre + tokenFor(bucket, 'CLOUD'));
  out = out.replace(/(\/buckets\/)([A-Za-z0-9][A-Za-z0-9.\-_]{1,62})/gi,
                    (full, pre, bucket) => pre + tokenFor(bucket, 'CLOUD'));
  // ECR image repo:  ACCT.dkr.ecr.REGION.amazonaws.com/REPO:tag  → redact REPO (acct handled above).
  out = out.replace(/(\.dkr\.ecr\.[a-z0-9\-]+\.amazonaws\.com\/)([A-Za-z0-9][A-Za-z0-9._\/\-]{0,80}?)(:[\w.\-]+)?(?=\s|"|$)/g,
                    (full, pre, repo, tag) => pre + (repo ? tokenFor(repo, 'CLOUD') : '') + (tag || ''));
  // GCP project ids and resource paths.
  out = out.replace(/(project_id"?\s*[:=]\s*"?|--project=|\bprojects\/)([a-z][a-z0-9\-]{4,28}[a-z0-9])/gi,
                    (full, pre, proj) => pre + tokenFor(proj, 'CLOUD'));
  out = out.replace(/(secrets\/)([A-Za-z0-9][A-Za-z0-9._\-]{1,62})(\/versions\/)/g,
                    (full, pre, name, post) => pre + tokenFor(name, 'CLOUD') + post);
  // Azure storage account (AccountName=X; and the X in X.blob/table/queue/file.core.windows.net).
  out = out.replace(/(AccountName\s*=\s*)([A-Za-z0-9][A-Za-z0-9\-]{2,62})/gi,
                    (full, pre, acct) => pre + tokenFor(acct, 'CLOUD'));
  out = out.replace(/\b([a-z0-9][a-z0-9\-]{2,62})(\.(?:blob|table|queue|file|dfs)\.core\.windows\.net)/gi,
                    (full, acct, suf) => tokenFor(acct, 'CLOUD') + suf);
  // Kubernetes secret / configmap names.
  out = out.replace(/(kubectl\s+(?:get|describe|delete)\s+secret\s+)([A-Za-z0-9][A-Za-z0-9.\-]{1,62})/gi,
                    (full, pre, name) => pre + tokenFor(name, 'CLOUD'));
  out = out.replace(/(kubectl\s+create\s+secret\s+\w+\s+)([A-Za-z0-9][A-Za-z0-9.\-]{1,62})/gi,
                    (full, pre, name) => pre + tokenFor(name, 'CLOUD'));
  out = out.replace(/("resource"\s*:\s*"(?:secrets|configmaps)"[^}]*?"name"\s*:\s*")([A-Za-z0-9][A-Za-z0-9.\-]{1,62})/gi,
                    (full, pre, name) => pre + tokenFor(name, 'CLOUD'));
  // Okta object ids (users 00u, groups 00g, apps 0oa, tokens 00T, etc.).
  out = out.replace(/\b0(?:0[a-z]|oa|au|ub|1p|0i)[a-zA-Z0-9]{15,}\b/g, m => tokenFor(m, 'CLOUD'));
  // Azure resource names inside a resourceId path — but not the operation verb after a type
  // ("virtualMachines/delete"): require the name to carry a hyphen or digit.
  out = out.replace(/(resourceGroups\/|virtualMachines\/|\/sites\/|\/serverfarms\/|\/databases\/|\/storageAccounts\/|\/vaults\/|\/managedClusters\/|\/servers\/|\/namespaces\/)([A-Za-z0-9][A-Za-z0-9._\-]{1,62})/gi,
                    (full, pre, name) => /[-\d]/.test(name) ? pre + tokenFor(name, 'CLOUD') : full);
  // GCP service-account key ids.
  out = out.replace(/(["']?private_key_id["']?\s*[:=]\s*["']?)([0-9a-f]{32,})/gi, (f, pre, v) => pre + tokenFor(v, 'SECRET'));
  out = out.replace(/(["']?client_id["']?\s*[:=]\s*["']?)(\d{18,})/gi, (f, pre, v) => pre + tokenFor(v, 'CLOUD'));
  return out;
}

// ---- Geolocation PII ----
// City/region names and lat/long that pin a person: "city":"Haifa", geo.city_name=Herzliya,
// "latitude":32.0853. Country codes/names are intentionally kept (low-risk context).
function redactGeo(text){
  let out = text;
  // "city":"Haifa"  /  city_name=Herzliya  /  "state":"Center District"
  out = out.replace(/("?(?:city|city_name|region_name)"?\s*[:=]\s*)("?)([A-Za-zÀ-ɏ][A-Za-zÀ-ɏ .'\-]{1,48}?)\2(?=[\s,}\]]|$)/gi,
    (full, pre, q, name) => {
      if(/^[A-Z]{2,3}$/.test(name.trim())) return full;            // "IL", "USA" — country code, keep
      return pre + q + getToken(name.trim(), 'GEO', 'Location / Geo', 'host', name.trim()) + q;
    });
  // coordinates: "latitude":32.0853  lat=32.16  geo.location.lon=34.84
  out = out.replace(/((?:"?(?:latitude|longitude|lat|lon|lng)"?|geo\.location\.(?:lat|lon|lng))\s*[:=]\s*)(-?\d{1,3}\.\d{2,7})/gi,
    (full, pre, num) => pre + getToken(num, 'GEO', 'Location / Geo', 'host', num));
  return out;
}

// ---- High-entropy catch-all ----
// Safety net for UNKNOWN secrets that match no known vendor shape: long, random,
// mixed-class strings. Conservative to avoid eating hashes, ids and plain words.
function shannon(s){
  const freq = {};
  for(const c of s) freq[c] = (freq[c] || 0) + 1;
  let h = 0; const n = s.length;
  for(const k in freq){ const p = freq[k] / n; h -= p * Math.log2(p); }
  return h;
}
// Base64 blobs that are IOCs an analyst needs to decode, not secrets to hide: PowerShell
// -EncodedCommand / -enc payloads and FromBase64String literals. Collected before the
// entropy sweep so those exact spans are left readable.
function encodedIocSpans(text){
  const spans = []; let m;
  const re = /(?:-e(?:nc|ncodedcommand)?\s+|FromBase64String\(\s*['"])([A-Za-z0-9+\/]{16,}={0,2})/gi;
  while((m = re.exec(text)) !== null){ const s = m.index + m[0].length - m[1].length; spans.push([s, s + m[1].length]); }
  return spans;
}
function redactHighEntropy(text){
  const iocs = encodedIocSpans(text);
  const inIoc = (idx, len) => iocs.some(([s,e]) => idx < e && idx + len > s);
  return text.replace(/[A-Za-z0-9+\/_\-]{24,}={0,2}/g, (m, idx) => {
    if(inIoc(idx, m.length)) return m;                            // PowerShell EncodedCommand IOC — keep
    const core = m.replace(/=+$/, '');                            // drop base64 padding for the checks
    if(/^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*_\d+$/.test(core)) return m;   // our own tokens
    if(/^[0-9]+$/.test(core)) return m;                          // pure numbers
    if(/^[A-Fa-f0-9]+$/.test(core)) return m;                    // hex hashes / shas / guids
    if(/^[A-Za-z]+$/.test(core) && core.length <= 40) return m;  // a single alphabetic word (StorageConnectionPassword) — an identifier, not a secret
    if(/^[A-Za-z0-9]+(?:[._\-][A-Za-z0-9]+)+$/.test(core) && !/[A-Za-z0-9]{20,}/.test(core.replace(/[._\-]/g,' ')) && shannon(core) < 4.3) return m; // kebab/snake/dotted identifier with no long random run (Ocp-Apim-Subscription-Key)
    if(/\//.test(core) && core.split('/').every(s => s === '' || (s.length <= 40 && (/^[A-Za-z]/.test(s) || /^\d+$/.test(s))))) return m; // URL/resource path (com/win/2004/08/…, Compute/virtualMachines, port/ActiveListModification.aspx)
    if(/^[a-z][a-z0-9]*(?:[_-][a-z0-9]+)+$/i.test(core) && shannon(core) < 3.9) return m;  // readable snake/kebab identifiers (e.g. config_name=)
    const classes = (/[a-z]/.test(core)?1:0) + (/[A-Z]/.test(core)?1:0) +
                    (/[0-9]/.test(core)?1:0) + (/[+\/_\-]/.test(core)?1:0);
    if(classes < 2) return m;                                     // needs real mixing
    if(shannon(core) < 3.5) return m;                             // needs real randomness
    return tokenFor(core, 'SECRET');                             // redact whole match incl. == padding
  });
}

// ---- Known-value matcher (shared) --------------------------------------------
// Every value already in the mapping is a value we've CONFIRMED sensitive on some
// earlier paste. This builds one regex over all of them so the exact same matching
// drives BOTH the final sanitize sweep (below) and the left-pane input highlight —
// which is what guarantees they can never disagree ("left marked, right leaked").
//
// Boundaries: a value only matches when it is NOT flanked by more identifier
// characters ([\w.@\-\\]). That stops two failure modes at once:
//   • corruption  — "sam" (a known user) must not fire inside "sample"
//   • fragmenting — "gwhost1" (known) must not half-redact "gwhost1-sql-01"
// so we only ever re-mask a whole, standalone occurrence of the known value.
const _IDFLANK_CHARS  = WORDCH + '_.@\\-\\\\';   // script-aware (Hebrew letters are word chars too)
const _IDFLANK_BEFORE = '(?<![' + _IDFLANK_CHARS + '])';
const _IDFLANK_AFTER  = '(?![' + _IDFLANK_CHARS + '])';
// Hebrew attaches one/two-letter prefixes (ו ה ב ל מ ש כ) to words — "לדנה" is "to Dana".
const _HEB_PREFIX_BEFORE = '(?<=(?:^|[^' + _IDFLANK_CHARS + '])[והבלמשכ]{1,2})(?=[א-ת])';
function knownValueRegex(){
  const vals = [...mapping.keys()]
    .filter(k => k && !allowSet.has(k) && !ignoreSet.has(k))
    .sort((a,b)=> b.length - a.length);   // longest first so overlaps resolve safely
  if(!vals.length) return null;
  const alt = vals.map(escapeRegExp).join('|');
  const hasHeb = vals.some(v => HEBREW_RE.test(v));
  const before = hasHeb ? '(?:' + _IDFLANK_BEFORE + '|' + _HEB_PREFIX_BEFORE + ')' : _IDFLANK_BEFORE;
  return new RegExp(before + '(' + alt + ')' + _IDFLANK_AFTER, 'gi');
}
// Final safety net: re-mask any known value a context-specific detector missed on
// THIS paste (e.g. an org name introduced via a field label last time, appearing as
// a bare word now). Without this, a value could sit tokenized in the case yet leak
// in plaintext on a later paste — the exact "left sanitized, right isn't" bug.
function sweepKnownValues(text){
  const re = knownValueRegex();
  if(!re) return text;
  return replaceOutsideTokens(text, re, (m)=>{
    const info = mapping.get(m.toLowerCase());
    return info ? info.token : m;
  });
}

// Original value behind a token (canonical one for merged tokens), or null.
function originalForToken(token){
  let fallback = null;
  for(const [k, info] of mapping){
    if(info.token !== token) continue;
    if(info.canonical) return info.displayOriginal || k;
    if(fallback == null) fallback = info.displayOriginal || k;
  }
  return fallback;
}

// Public / well-known service domains. These are NOT customer identifiers — redacting them
// (s3.amazonaws.com, core.windows.net, schemas.microsoft.com) only removes the context an
// analyst needs, and the *customer-specific* label in front of them (a storage account,
// an S3 bucket) is caught by the dedicated cloud rules + the known-value sweep instead.
const PUBLIC_DOMAIN_SUFFIX_RE = /(?:^|\.)(?:amazonaws\.com|amazonaws\.com\.cn|aws\.amazon\.com|amazon\.com|awsstatic\.com|cloudfront\.net|windows\.net|microsoft\.com|microsoftonline\.com|windows\.com|azure\.com|azureedge\.net|azurewebsites\.net|office\.com|office365\.com|outlook\.com|live\.com|sharepoint\.com|googleapis\.com|google\.com|gstatic\.com|googleusercontent\.com|gcr\.io|appspot\.com|cloudfunctions\.net|github\.com|githubusercontent\.com|githubassets\.com|gitlab\.com|bitbucket\.org|slack\.com|slack-edge\.com|atlassian\.net|atlassian\.com|okta\.com|oktapreview\.com|oktacdn\.com|cloudflare\.com|cloudflare\.net|akamai\.net|akamaihd\.net|akamaiedge\.net|fastly\.net|w3\.org|ietf\.org|salesforce\.com|force\.com|apple\.com|icloud\.com|mozilla\.org|digicert\.com|verisign\.com|entrust\.net|sectigo\.com|letsencrypt\.org|gravatar\.com|gstatic\.com|jsdelivr\.net|cdnjs\.cloudflare\.com|unpkg\.com|npmjs\.org|pypi\.org|docker\.io|docker\.com|redhat\.com|ubuntu\.com|debian\.org|centos\.org|kernel\.org|example\.com|example\.org|example\.net|example\.test|kubernetes\.io|k8s\.io|cluster\.local|svc\.cluster\.local|elastic\.co|splunk\.com|sentry\.io|datadoghq\.com|pagerduty\.com|1e100\.net|discord\.com|discordapp\.com|hooks\.slack\.com|webhook\.office\.com)$/i;
function isPublicDomain(host){ return PUBLIC_DOMAIN_SUFFIX_RE.test(host.replace(/\.$/, '')); }
// .NET namespaces and similar dotted identifiers that end in a "TLD" but aren't domains.
const FQDN_DENY_RE = { test: m => isPublicDomain(m) || /^(?:system|microsoft|asp|ado|vb|windows)\./i.test(m) || /\.(?:Net|Com|Org|Io|Co|Info|Biz|Local|Internal)$/.test(m) };

// =====================================================================================
// WATCH-LIST TERMS — boundary-safe, structure-aware matching
// -------------------------------------------------------------------------------------
// Old behaviour: a plain case-insensitive SUBSTRING replace, run first. "ACME = ORG" turned
// soc@acmesoc.com into soc@ORG_03soc.com: glued, unreadable, and — worse — no longer a
// valid email, so the email detector skipped it and the "soc" local part leaked.
//
// Now, per term:
//   Phase A (before detectors)  bounded matches only, and NOT inside an email / URL /
//                               dotted name — those are left for their detectors.
//   Phase B (after detectors)   1. bounded leftovers → spliced   (ACME-IL → ORG_01-IL)
//                               2. glued identifiers → promoted to their own token of the
//                                  same category, linked to the term (SubACMETeam → ORG_02)
//                                  — only when safe (see gluedIsSafe), else reported
//   After the run               compounds that contain the term (DOMAIN_02 = acmesoc.com)
//                               get a "related" link to ORG_01 for the legend/table.
// Boundaries are script-aware letters/digits, so "_", "-", ".", "\", "/", "@" all separate.
// =====================================================================================
const TERM_COMPOUND_RE = new RegExp([
  '[a-z][a-z0-9+.\\-]{1,20}://[^\\s"\'<>]+',                                // URLs
  '[A-Za-z0-9._%+\\-]{1,64}@[A-Za-z0-9.\\-]{1,255}\\.[A-Za-z]{2,24}',        // emails
  '(?<![A-Za-z0-9.\\-])[A-Za-z0-9][A-Za-z0-9\\-]*(?:\\.[A-Za-z0-9\\-]+)+(?![A-Za-z0-9\\-])' // dotted names / files
].join('|'), 'gi');
let watchLeftovers = [];   // glued occurrences not promoted this run → leak banner
function compoundSpans(text){
  const starts = [], ends = []; let m; TERM_COMPOUND_RE.lastIndex = 0;
  while((m = TERM_COMPOUND_RE.exec(text)) !== null){ starts.push(m.index); ends.push(m.index + m[0].length); }
  return { starts, ends };
}
function overlapsSpans(sp, s, e){
  let lo = 0, hi = sp.starts.length - 1, k = -1;
  while(lo <= hi){ const mid = (lo + hi) >> 1; if(sp.starts[mid] < e){ k = mid; lo = mid + 1; } else hi = mid - 1; }
  return k >= 0 && sp.ends[k] > s;
}
function isWholeSpan(sp, s, e){   // the term IS the whole compound ("acme.com = ORG", "10.1.2.3 = HOST")
  let lo = 0, hi = sp.starts.length - 1;
  while(lo <= hi){ const mid = (lo + hi) >> 1; if(sp.starts[mid] < s) lo = mid + 1; else if(sp.starts[mid] > s) hi = mid - 1; else return sp.ends[mid] === e; }
  return false;
}
function boundedTermRegex(term){
  return new RegExp('(?<![' + WORDCH + '])' + escapeRegExp(term) + '(?![' + WORDCH + '])', 'gi');
}
function wildcardTermRegex(term){
  // Term at an identifier boundary, then the rest of the connected identifier ([\w.-])
  return new RegExp('(?<![\\w.\\-])' + escapeRegExp(term) + '[\\w.\\-]*', 'gi');
}
function applyWatchTermsPhaseA(text, terms){
  let out = text;
  for(const {term, prefix, label, wildcard} of terms){
    if(wildcard){ out = replaceOutsideTokens(out, wildcardTermRegex(term), m => customToken(m, prefix, label)); continue; }
    const sp = compoundSpans(out);
    out = replaceOutsideTokens(out, boundedTermRegex(term), function(m){
      const a = arguments, off = a[a.length - 2];
      if(overlapsSpans(sp, off, off + m.length) && !isWholeSpan(sp, off, off + m.length)) return m;   // inside an email/URL/dotted name → phase B
      return customToken(term, prefix, label);
    });
  }
  return out;
}
// A glued occurrence may be promoted to its own token only when that can't hit ordinary
// words: long terms (≥4 chars), or a visible case/digit boundary at the join
// (SubACMETeam, ACME2024, NetACME). "acmeology" for a 4-letter "acme" is left alone.
function gluedIsSafe(term, run, idx){
  // Hebrew: one/two attached prefix letters (ו ה ב ל מ ש כ) are grammar, not a new word.
  if(/^[\u05D0-\u05EA]/.test(term) && idx > 0 && idx <= 2 && idx + term.length === run.length && /^[\u05D5\u05D4\u05D1\u05DC\u05DE\u05E9\u05DB]+$/.test(run.slice(0, idx))) return 'prefix';
  if(term.length >= 4) return true;
  const hit = run.substr(idx, term.length);
  if(hit !== term && hit !== term.toUpperCase()) return false;    // must match the case as written / all-caps
  const before = run.charAt(idx - 1), after = run.charAt(idx + term.length);
  const upperHit = /^[^a-z]*$/.test(hit);
  const okBefore = !before || /\d/.test(before) || (upperHit ? /[a-z]/.test(before) : /[a-z]/.test(before) && /^[A-Z]/.test(hit));
  const okAfter  = !after  || /\d/.test(after)  || (upperHit ? /[A-Z]/.test(after) : /[A-Z]/.test(after));
  return okBefore && okAfter;
}
function isWordLikeTerm(term){ return /^[A-Za-z\u00C0-\u024F\u0370-\u03FF\u0400-\u04FF\u0590-\u05FF\u0600-\u06FF]+(?: [A-Za-z\u00C0-\u024F\u0370-\u03FF\u0400-\u04FF\u0590-\u05FF\u0600-\u06FF]+)*$/.test(term); }
function applyWatchTermsPhaseB(text, terms){
  let out = text;
  for(const {term, prefix, label, wildcard} of terms){
    if(wildcard) continue;
    // 1) bounded leftovers (deferred compounds that no detector claimed, e.g. acme.co.il)
    out = replaceOutsideTokens(out, boundedTermRegex(term), () => customToken(term, prefix, label));
    // 2) glued identifiers: the whole letter/digit run that contains the term. Only for
    //    word-like terms — "10.1.2.3" glued to a digit is a DIFFERENT value (10.1.2.30).
    if(!isWordLikeTerm(term)) continue;
    const re = new RegExp('[' + WORDCH + ']*' + escapeRegExp(term) + '[' + WORDCH + ']*', 'gi');
    out = replaceOutsideTokens(out, re, run => {
      const idx = run.toLowerCase().indexOf(term.toLowerCase());
      if(run.length === term.length) return customToken(term, prefix, label);
      const safe = gluedIsSafe(term, run, idx);
      if(safe === 'prefix') return run.slice(0, idx) + customToken(term, prefix, label);
      if(!safe){ watchLeftovers.push({ value: run, prefix }); return run; }
      const parent = customToken(term, prefix, label);
      const t = getToken(run, prefix, label + ' · contains term', 'custom', run);
      const info = mapping.get(run.toLowerCase());
      if(info && t !== run && parent !== term && !info.related) info.related = parent;
      return t;
    });
  }
  return out;
}
// Link every mapped compound (email, domain, host, promoted identifier …) that contains a
// watch term to that term's token — context for the analyst/AI without revealing values.
function linkRelatedTerms(terms){
  for(const {term, wildcard} of terms){
    if(wildcard) continue;
    const parent = mapping.get(term.toLowerCase());
    if(!parent) continue;
    const low = term.toLowerCase();
    for(const [k, info] of mapping){
      if(info === parent || info.related || info.token === parent.token) continue;
      const bre = boundedTermRegex(term);
      if(isWordLikeTerm(term) ? k.includes(low) : bre.test(k)) info.related = parent.token;
    }
  }
}

function sanitize(text){
  watchLeftovers = [];
  // In "consistent tokens" mode (default) the mapping persists across pastes so the
  // same value keeps the same token. Only start fresh when persistence is off.
  if(!persistTokens){ mapping = new Map(); counters = {}; }
  markPrefixesDirty();
  rebuildAllowSet();

  const opt = getOptions();
  let out = text;
  // Every pass below runs through the token shield: text that is already a token
  // (USER_05, DOMAIN_03 …) is never re-matched, re-tokenized or split.
  const pass = (re, fn) => { out = replaceOutsideTokens(out, re, fn); };
  const passFn = (fn) => { out = transformOutsideTokens(out, fn); };

  // 0) Custom user-supplied terms FIRST — names, company, project codes that no
  //    generic pattern could safely infer. Case-insensitive, matches substrings too.
  //    Terms match on WORD BOUNDARIES only (never glued inside "acmesoc"), and occurrences
  //    inside structured compounds (emails, URLs, dotted names) are deferred to phase B so
  //    the email/FQDN detectors can tokenize the whole compound first.
  const customTerms = opt.custom ? parseCustomTerms($('customTerms').value) : [];
  // Person evidence is read from the RAW text, before any token exists.
  const nameCand = (opt.fields || opt.name) ? collectNameCandidates(text, opt) : null;
  if(customTerms.length) out = applyWatchTermsPhaseA(out, customTerms);

  // 0a2) Enterprise custom regex patterns (PRO). Options → "Custom Regex Patterns".
  //      e.g.  EMP-[0-9]{5} => USER   or   srv-[a-z0-9]+ => HOST
  if(isPro){
    for(const {re, prefix, label} of parseCustomRegex($('customRegex').value)){
      pass(re, m => getToken(m, prefix, label, cssForPrefix(prefix), m));
    }
  }

  // 0b) Field-label auto-detection — the log labels its own values
  //     ("Source Host Name - X", "Account Domain: X", "Display Name: …"), plus
  //     usernames/hostnames stated in free-text sentences and AD machine accounts.
  //     Read them, then redact each value everywhere it appears (longest first).
  {
    const learnedMap = opt.fields ? extractLearnedFields(out) : new Map();
    if(opt.fields){
      for(const [name, cat] of extractUserPaths(out)){   // usernames from \Users\X\ paths
        if(!learnedMap.has(name)) learnedMap.set(name, cat);
      }
    }
    const ft = extractFreeTextEntities(out, { users: opt.fields || opt.domainUser, hosts: opt.hostname });
    for(const [name, cat] of ft){ if(!learnedMap.has(name)) learnedMap.set(name, cat); }
    if(opt.fields){
      const sf = extractStructuredFields(out, { users: true, hosts: opt.hostname });
      for(const [name, cat] of sf){ if(!learnedMap.has(name)) learnedMap.set(name, cat); }
    }
    // One combined, longest-first matcher for all learned values (a pass per value was
    // O(values × text) and slow on big logs).
    const byLow = new Map();
    for(const [val, cat] of learnedMap){ const k = val.toLowerCase(); if(!byLow.has(k)) byLow.set(k, [val, cat]); }
    const re = learnedValuesRegex([...byLow.values()].map(v => v[0]));
    if(re) pass(re, m => { const hit = byLow.get(m.toLowerCase()); return hit ? learnedToken(hit[0], hit[1]) : m; });
  }

  // 0c) Secrets & credentials — API keys, tokens, JWTs, passwords, private keys,
  //     payment cards, SSNs. Runs before identity passes so whole secrets are grabbed.
  if(opt.secret) passFn(redactSecrets);

  // 0d) Cloud resource identifiers (ARNs, i-…, vol-…) before GUID so ARNs stay whole.
  if(opt.cloud) passFn(redactCloud);

  // 0d2) Geolocation PII (city / coordinates) — with the labelled fields so it is on by default.
  if(opt.fields) passFn(redactGeo);

  // 0e) Document PII (names, addresses, dates, postal codes) — all OFF by default.
  if(opt.address || opt.date || opt.zip) passFn(t => redactPersonal(t, opt));

  // 1) GUIDs (before anything else)
  if(opt.guid) pass(RE.GUID, m => tokenFor(m, 'GUID'));

  // 2) MAC addresses (colon/dash separated) — before IPv4 so octets aren't mistaken.
  if(opt.mac) pass(RE.MAC, m => tokenFor(m.toLowerCase(), 'MAC'));

  // 3) SIDs (S-1-5-21-...). Must run before generic number handling.
  if(opt.sid) pass(RE.SID, m => tokenFor(m, 'SID'));

  // 4) Emails -> USER token (before FQDN so email domains aren't split off)
  if(opt.email) pass(RE.EMAIL, m => {
    // Don't swallow an already-emitted token as an email local-part, e.g. a
    // connection-string password we just redacted: "svc:SECRET_01@host.com".
    if(/^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*_\d+@/.test(m)) return m;
    return tokenFor(m.toLowerCase(), 'EMAIL');
  });

  // 4b) URL-encoded emails in query strings (email=jane.roe%40contoso.com). Redact whole,
  //     preserving the %40 so the value round-trips exactly.
  if(opt.email) pass(/\b[A-Za-z0-9._%+\-]{1,64}%40[A-Za-z0-9.\-]{1,255}\.[A-Za-z]{2,24}\b/gi,
                     m => tokenFor(m, 'EMAIL'));

  // 5) domain\user  -> DOMAIN token + USER token, preserving the backslash.
  //    Runs BEFORE FQDN so "acme.priv\AB1234-567" is captured as one domain+host unit.
  //    • System paths / binaries / registry keys / built-in principals are skipped.
  //    • A side that is ALREADY a token is reused, never re-tokenized (no DOMAIN_03 → "DOMAIN_02").
  //    • Machine accounts (CONTOSO\AD01$) become HOST tokens.
  const domOrig = new Map();   // token → original domain, memoised for this run
  if(opt.domainUser) out = out.replace(RE.DOMAIN_USER, (full, pre, dom, usr, offset, str) => {
    const before = str.slice(Math.max(0, offset - 16), offset + pre.length);
    if(isSystemPathPair(dom, usr, before)) return full;
    const domIsTok = isReservedToken(dom);
    const usrIsTok = isReservedToken(usr);
    if(domIsTok && usrIsTok) return full;
    const dOut = domIsTok ? dom : tokenFor(dom, 'DOMAIN');
    if(usrIsTok) return pre + dOut + '\\' + usr;
    if(/\$$/.test(usr) && usr.length > 2){                        // machine account → HOST_XX$
      const name = usr.slice(0, -1);
      const t = learnedToken(name, 'MACHINE_ACCT');
      return pre + dOut + '\\' + (t === name ? usr : t + '$');
    }
    const origDom = domIsTok ? (domOrig.has(dom) ? domOrig.get(dom) : (domOrig.set(dom, originalForToken(dom)), domOrig.get(dom))) : dom;
    // Key includes the domain (users stay distinct per domain), but the ORIGINAL recorded
    // for Restore is only the user part — the domain has its own token right before the
    // backslash. (Recording "CONTOSO\jsmith" restored as "CONTOSO\CONTOSO\jsmith".)
    const du = CATEGORIES.DOMAIN_USER, key = origDom ? origDom + '\\' + usr : '';
    let uOut = key ? getToken(key, du.prefix, du.label, du.css, usr) : usr;
    if(!key || uOut === key) uOut = tokenFor(usr, 'USER_NAME');
    return pre + dOut + '\\' + uOut;   // re-emit the leading delimiter we captured
  });

  // 6) FQDN domains (fabrikam.local, corp.contoso.com, acme.priv …) -> DOMAIN token.
  if(opt.fqdn) pass(RE.FQDN, m => FQDN_DENY_RE.test(m) ? m : tokenFor(m.toLowerCase(), 'FQDN'));

  // 7) Hostnames. (a) org-specific "Host name patterns" the user declared,
  //    (b) Windows default DESKTOP-/LAPTOP- names, (c) smart role-code detection
  //    that needs no config (abcd-ny-sql, NYC-DT-0234, SQL-01 …).
  if(opt.hostname){
    if(isPro){   // custom host-name patterns are a PRO feature
      for(const hre of parseHostPatterns($('hostPatterns').value)){
        pass(hre, m => tokenFor(m, 'HOST'));
      }
    }
    pass(RE.HOST, m => tokenFor(m, 'HOST'));   // built-in detection stays free
    passFn(autoHostRedact);
  }

  // 7b) Built-in company / client names -> ORG token (runs after host/FQDN so a
  //     domain like acme.com is caught as a domain, and the bare name as ORG).
  if(opt.company && COMPANY_RE){
    pass(COMPANY_RE, m => tokenFor(m, 'ORG_NAME'));
  }

  // 7c) Watch terms, phase B — whatever is left after the structured detectors: bounded
  //     segments ("ACME-IL", "C:\ACME\agent") are spliced; glued identifiers ("SubACMETeam")
  //     are promoted to their own linked token when that is safe; the rest is reported.
  if(customTerms.length) out = applyWatchTermsPhaseB(out, customTerms);

  // 7d) Person names — after emails/domains/hosts are whole tokens, so a name can never be
  //     spliced into jane.roe@… ; variants share the person's single token.
  if(nameCand) out = applyPersonNames(out, nameCand);

  // 7d2) Cross-link same-identity USER entries by account handle (email local-part,
  //      domain\user, bare username) even when Person Names is off — see function doc.
  linkIdentityHandles();

  // 8) IPv4 addresses — internal and external gated independently. External IPs are
  //    often IOCs worth keeping visible, so each side can be turned off on its own.
  pass(RE.IPV4, m => {
    const internal = isInternalIp(m);
    if(internal && !opt.ipInternal) return m;   // leave untouched
    if(!internal && !opt.ipExternal) return m;  // leave untouched (IOC)
    return tokenFor(m, internal ? 'IP_INT' : 'IP_EXT');
  });

  // 9) IPv6 addresses (same internal/external gating as IPv4).
  passFn(t => redactIPv6(t, opt));

  // 10) High-entropy catch-all — unknown secrets that matched no known pattern. Last.
  if(opt.entropy) passFn(redactHighEntropy);

  // 11) SWEEP — re-mask any already-known value the passes above missed in THIS text,
  //     so a value tokenized on an earlier paste can never resurface in plaintext.
  //     Only meaningful with consistent tokens on (mapping carries across pastes).
  if(persistTokens) out = sweepKnownValues(out);

  if(customTerms.length) linkRelatedTerms(customTerms);
  return out;
}

// Read the "What to Sanitize" checkboxes into a plain options object.
function getOptions(){
  const on = id => { const el = $(id); return el ? el.checked : true; };
  return {
    ipInternal: on('optIpInt'),
    ipExternal: on('optIpExt'),
    guid:       on('optGuid'),
    mac:        on('optMac'),
    sid:        on('optSid'),
    email:      on('optEmail'),
    fqdn:       on('optFqdn'),
    domainUser: on('optDomainUser'),
    hostname:   on('optHost'),
    fields:     on('optFields'),
    company:    on('optCompany'),
    custom:     on('optCustom'),
    secret:     on('optSecret'),
    cloud:      on('optCloud'),
    entropy:    on('optEntropy'),
    name:       $('optName') ? $('optName').checked : false,
    address:    $('optAddress') ? $('optAddress').checked : false,
    date:       $('optDate') ? $('optDate').checked : false,
    zip:        $('optZip') ? $('optZip').checked : false
  };
}

// ---- Stats ----
// Unique counts reflect the whole accumulated mapping (the case), not just this paste.
function computeStats(){
  let ips=0, hosts=0, guids=0;
  const seenTok = new Set();
  for(const {prefix, token} of mapping.values()){
    if(seenTok.has(token)) continue; seenTok.add(token);
    if(prefix==='IP' || prefix==='IP_INT' || prefix==='IP_EXT') ips++;
    else if(prefix==='HOST') hosts++;
    else if(prefix==='GUID') guids++;
  }
  return { ips, hosts, guids };
}

function animateCount(el, target){
  const start = parseInt(el.textContent.replace(/,/g,''),10) || 0;
  const diff = target - start;
  const steps = 14;
  let i = 0;
  clearInterval(el._iv);
  el._iv = setInterval(()=>{
    i++;
    const v = Math.round(start + diff*(i/steps));
    el.textContent = v.toLocaleString();
    if(i>=steps){ el.textContent = target.toLocaleString(); clearInterval(el._iv); }
  }, 16);
}

// ---- Render mapping table ----
let catFilter = null;   // {prefixes:[...], label:''} set by clicking a summary chip
let mergeSel = new Set();   // mapping keys selected for merging into one token
function updateMergeBtn(){
  const btn = $('btnMerge'); if(!btn) return;
  const n = [...mergeSel].filter(k=>mapping.has(k)).length;
  btn.hidden = n < 2;
  const c = $('mergeCount'); if(c) c.textContent = n;
}
// Merge the selected rows so every one of them maps to a single token — e.g. an
// email, a full name and a first/last name for the same person all become USER_01.
function mergeSelected(){
  const keys = [...mergeSel].filter(k => mapping.has(k));
  if(keys.length < 2){ toast('Tick at least two rows to merge them.'); return; }
  const entries = keys.map(k => ({ k, info: mapping.get(k) }));
  // Primary (the value shown on Restore): prefer a full-name-like value (letters +
  // a space, e.g. "Jane Roe"), then the longest, then the lowest token number.
  const nameLike = v => /^[\p{L}][\p{L}.'’-]*(?:\s+[\p{L}][\p{L}.'’-]*)+$/u.test(String(v).trim()) ? 1 : 0;
  entries.sort((a,b) => {
    const av = a.info.displayOriginal||a.k, bv = b.info.displayOriginal||b.k;
    return (nameLike(bv) - nameLike(av))
      || (String(bv).length - String(av).length)
      || a.info.token.localeCompare(b.info.token, undefined, {numeric:true});
  });
  const token = entries[0].info.token;
  const canonicalVal = entries[0].info.displayOriginal || entries[0].k;
  for(const {info} of entries){ info.token = token; info.canonical = false; }
  entries[0].info.canonical = true;   // this original wins on Restore
  mergeSel.clear(); updateMergeBtn();
  refreshAfterMappingChange();
  toast('Merged ' + keys.length + ' values into ' + token + ' — restores as “' + canonicalVal + '”.');
}
// One-click version of the above: merges a row straight into the identity the engine
// already flagged it as related to (the clickable "↔ TOKEN" badge), no checkboxes needed.
function mergeWithRelated(orig){
  const info = mapping.get(orig);
  if(!info || !info.related) return;
  const keys = [...mapping.keys()].filter(k => { const i = mapping.get(k); return i.token === info.token || i.token === info.related; });
  if(keys.length < 2) return;
  mergeSel = new Set(keys);
  mergeSelected();
}
function renderTable(filter=''){
  const rows = [...mapping.entries()];
  const f = filter.trim().toLowerCase();
  const disp = (orig,info)=> info.displayOriginal || orig;
  const shown = rows.filter(([orig,info]) =>
    (!f || disp(orig,info).toLowerCase().includes(f) || info.token.toLowerCase().includes(f) || info.category.toLowerCase().includes(f))
    && (!catFilter || catFilter.prefixes.includes(info.prefix))
  );

  if(shown.length===0){
    mapBody.innerHTML = '<tr class="empty-row"><td colspan="4">' + (rows.length===0
      ? '<div class="empty-hero"><div class="eh-ico"><svg class="ico" aria-hidden="true"><use href="#i-shield"/></svg></div><div class="eh-title">No protected values yet</div>'
        + '<div class="eh-sub">Paste or load logs and press <strong>Sanitize</strong> — every secret, host, IP and identifier is listed here with its token. The same value always gets the same token, and <strong>Restore</strong> reverses it in one click.</div></div>'
      : 'No mappings match your filter.') + '</td></tr>';
  } else {
    // Sort by the active column (default: token prefix then number for readability).
    const dv = (o,i)=> (i.displayOriginal||o);
    shown.sort((a,b)=>{
      let r;
      if(mapSort.col==='orig')      r = dv(a[0],a[1]).localeCompare(dv(b[0],b[1]), undefined, {sensitivity:'base'});
      else if(mapSort.col==='cat')  r = (a[1].category||'').localeCompare(b[1].category||'') || a[1].token.localeCompare(b[1].token, undefined, {numeric:true});
      else                          r = a[1].token.localeCompare(b[1].token, undefined, {numeric:true});
      return r * mapSort.dir;
    });
    // Build the whole body as ONE HTML string and assign once — far faster than
    // createElement + per-row listeners when there are hundreds/thousands of rows
    // (this now re-renders on every live re-sanitize). Interactions are delegated below.
    let html = '';
    for(const [orig, info] of shown){
      const key = escHtml(orig), val = escHtml(disp(orig, info)), tok = escHtml(info.token);
      html += '<tr class="map-row" data-orig="' + key + '" data-token="' + tok + '" title="Click to find this in the output">'
        + '<td class="orig"><input type="checkbox" class="merge-cb" data-orig="' + key + '"' + (mergeSel.has(orig) ? ' checked' : '') + ' title="Select rows that are the same thing, then Merge into one token"><span>' + val + '</span></td>'
        + '<td class="token" title="Click to copy this token">' + tok + '</td>'
        + '<td><span class="cat ' + info.css + '">' + escHtml(info.category) + '</span>' + (info.related ? ' <button type="button" class="rel-tag" data-orig="' + key + '" title="Looks like the same identity as ' + escHtml(info.related) + ' — click to merge into one token">↔ ' + escHtml(info.related) + '</button>' : '') + '</td>'
        + '<td class="wdel"><button class="row-x" data-orig="' + key + '" title="False positive — remove this mapping and stop redacting it">✕</button></td>'
        + '</tr>';
    }
    mapBody.innerHTML = html;
  }
  $('mapCount').textContent = new Set(rows.map(([,i]) => i.token)).size;   // distinct tokens (variants share one)
  if(typeof syncMapBar === 'function') syncMapBar();
  updateMergeBtn();
}
// Delegated interactions — attached ONCE, so re-rendering the table (even thousands of
// rows, every live-sanitize) wires up zero new listeners.
mapBody.addEventListener('click', e => {
  if(e.target.closest('.merge-cb')){ e.stopPropagation(); return; }         // toggle handled on 'change'
  const del = e.target.closest('.row-x'); if(del){ e.stopPropagation(); removeMapping(del.dataset.orig); return; }
  const rel = e.target.closest('.rel-tag'); if(rel){ e.stopPropagation(); mergeWithRelated(rel.dataset.orig); return; }
  const tokCell = e.target.closest('td.token'); if(tokCell){ e.stopPropagation(); copyToken(tokCell); return; }
  const row = e.target.closest('tr.map-row'); if(row){ locateToken(row.dataset.token); }
});
// Click a token cell to copy just that token — handy for pasting one placeholder into a ticket.
async function copyToken(cell){
  const t = (cell.textContent||'').trim(); if(!t) return;
  try{ await navigator.clipboard.writeText(t); }
  catch(e){ const tmp=document.createElement('textarea'); tmp.value=t; tmp.style.position='fixed'; tmp.style.opacity='0'; document.body.appendChild(tmp); tmp.select(); document.execCommand('copy'); document.body.removeChild(tmp); }
  cell.classList.add('copied'); setTimeout(()=> cell.classList.remove('copied'), 700);
  toast('Copied ' + t + ' to clipboard.', true);
}
// ---- Sortable mapping columns ----
let mapSort = { col:'token', dir:1 };   // col: orig | token | cat ; dir: 1 asc / -1 desc
function updateSortIndicators(){
  document.querySelectorAll('#mappingView th.th-sort').forEach(th=>{
    const ind = th.querySelector('.sort-ind'); if(!ind) return;
    ind.textContent = (th.dataset.sort === mapSort.col) ? (mapSort.dir>0?'▲':'▼') : '';
  });
}
document.querySelector('#mappingView thead').addEventListener('click', e=>{
  const th = e.target.closest('th.th-sort'); if(!th) return;
  const col = th.dataset.sort;
  if(mapSort.col === col) mapSort.dir = -mapSort.dir; else { mapSort.col = col; mapSort.dir = 1; }
  updateSortIndicators();
  renderTable($('mapFilter').value);
});
updateSortIndicators();
mapBody.addEventListener('change', e => {
  const cb = e.target.closest('.merge-cb'); if(!cb) return;
  if(cb.checked) mergeSel.add(cb.dataset.orig); else mergeSel.delete(cb.dataset.orig);
  updateMergeBtn();
});

// Remove a mapping the analyst flagged as a false positive: drop it, add it to the
// session ignore list (so the engine won't re-tag it), and un-redact it live.
let undoStack = [];
function removeMapping(key){
  const info = mapping.get(key);
  undoStack.push({ key, info });        // remember so it can be undone
  mapping.delete(key);
  ignoreSet.add(key);
  refreshAfterMappingChange();
  toast('Removed "' + (key.length>28?key.slice(0,28)+'…':key) + '" — won\'t be redacted again. Press Ctrl+Z to undo.');
}
function undoRemove(){
  if(!undoStack.length){ toast('Nothing to undo.'); return; }
  const { key, info } = undoStack.pop();
  ignoreSet.delete(key);
  if(info) mapping.set(key, info);
  refreshAfterMappingChange();
  toast('Undo — "' + (key.length>28?key.slice(0,28)+'…':key) + '" will be redacted again.');
}
function refreshAfterMappingChange(){
  if(rawInput.value.trim()){ runSanitize(); }
  else {
    renderTable($('mapFilter').value);
    const s = computeStats();
    $('statIps').textContent = s.ips; $('statHosts').textContent = s.hosts; $('statGuids').textContent = s.guids;
    buildDetectSummary();
  }
  updateOutputButtons();   // reflect Undo availability
}

// ---- Line counters ----
function updateLineCounts(){
  const r = rawInput.value ? rawInput.value.split(/\r\n|\r|\n/).length : 0;
  const o = outputArea.value ? outputArea.value.split(/\r\n|\r|\n/).length : 0;
  $('rawLineCount').textContent = r + (r===1?' line':' lines');
  $('outLineCount').textContent = o + (o===1?' line':' lines');
}

// ---- Toast ----
let toastTimer;
function toast(msg, ok, action){
  const t = $('toast');
  t.classList.toggle('ok', !!ok);
  let html = (ok ? '<span class="t-tick">✓</span>' : '') + '<span class="t-msg">' + escHtml(msg) + '</span>';
  if(action && action.label) html += '<button class="t-action" type="button">' + escHtml(action.label) + '</button>';
  html += '<button class="t-close" type="button" aria-label="Dismiss">✕</button>';
  t.innerHTML = html;
  if(action && action.label){
    const btn = t.querySelector('.t-action');
    if(btn) btn.addEventListener('click', ()=>{ try{ action.fn(); }catch(e){} t.classList.remove('show'); });
  }
  const cb = t.querySelector('.t-close');
  if(cb) cb.addEventListener('click', ()=> t.classList.remove('show'));
  t.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(()=> t.classList.remove('show'), action ? 6000 : 4000);
}
// Briefly recolor a button to confirm its action landed (Sanitize / Copy).
function pulseButton(el, cls){
  if(!el) return;
  el.classList.add(cls);
  setTimeout(()=> el.classList.remove(cls), 550);
}

// ---- Download helpers ----
function download(filename, content, type){
  const blob = new Blob([content], {type});
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = filename;
  document.body.appendChild(a); a.click();
  document.body.removeChild(a);
  setTimeout(()=>URL.revokeObjectURL(url), 1000);
}

function buildJson(){
  const stamp = new Date().toISOString();
  const arr = [...mapping.entries()].map(([orig,info])=>({
    original_value: info.displayOriginal || orig,
    anonymized_token: info.token,
    category: info.category,
    ...(info.related ? { related_token: info.related } : {}),
    ...(info.canonical ? { canonical: true } : {})
  })).sort((a,b)=>a.anonymized_token.localeCompare(b.anonymized_token,undefined,{numeric:true}));
  return JSON.stringify({
    tool: 'Log De-Identification & Sanitization',
    generated_at: stamp,
    total_mappings: arr.length,
    note: 'CONFIDENTIAL — for internal audit / re-identification only. Do not distribute alongside the sanitized output.',
    mappings: arr
  }, null, 2);
}

function buildCsv(){
  const rows = [['Original Value','Anonymized Token','Category']];
  [...mapping.entries()]
    .sort((a,b)=>a[1].token.localeCompare(b[1].token,undefined,{numeric:true}))
    .forEach(([orig,info])=> rows.push([info.displayOriginal || orig, info.token, info.category]));
  return rows.map(r=>r.map(escapeCsv).join(',')).join('\r\n');
}

// Map a token prefix back to a chip colour (used when importing a saved mapping).
function cssForPrefix(prefix){
  const m = { IP:'ip', IP_INT:'ip', IP_EXT:'ipx', IP6_INT:'ip', IP6_EXT:'ipx', DOMAIN:'domain', HOST:'host', USER:'user', GUID:'guid', MAC:'domain', SID:'sid', ORG:'custom', SECRET:'secret', CARD:'secret', SSN:'secret', CLOUD:'domain', IBAN:'secret', PHONE:'user', NAME:'user', ADDRESS:'host', DATE:'custom', ZIP:'host', DEPT:'custom', TITLE:'custom', DESC:'custom', GEO:'host', ASSET:'host' };
  return m[prefix] || 'custom';
}

// Rebuild the mapping + counters from previously exported records so a case can
// resume with identical tokens across sessions/files.
function loadMappingRecords(records){
  let added = 0;
  for(const r of (records || [])){
    const val = String(r.original_value ?? '').trim();
    const token = String(r.anonymized_token ?? '').trim();
    if(!val || !token || token.indexOf('_') < 0) continue;
    const key = val.toLowerCase();
    const prefix = token.slice(0, token.lastIndexOf('_'));
    const num = parseInt(token.slice(token.lastIndexOf('_') + 1), 10) || 0;
    if(!mapping.has(key)){
      mapping.set(key, { token, category: r.category || ('Imported (' + prefix + ')'),
                         prefix, css: cssForPrefix(prefix), displayOriginal: val,
                         ...(r.related_token ? { related: String(r.related_token) } : {}),
                         ...(r.canonical ? { canonical: true } : {}),
                         ...(r.person && typeof r.person === 'object' ? { person: { first: String(r.person.first || ''), last: String(r.person.last || '') } } : {}) });
      added++;
    }
    counters[prefix] = Math.max(counters[prefix] || 0, num);
    markPrefixesDirty();
  }
  return added;
}

function resetCase(){
  mapping = new Map();
  counters = {};
  cumulativeLines = 0;
  ignoreSet = new Set();
  undoStack = [];                 // no "ghost" undo can resurrect a mapping into a fresh case
  rebuildAllowSet();
  markPrefixesDirty();
  { const mf = $('mapFilter'); if(mf) mf.value = ''; }
  try{ hideSelPopup(); hideTokenCardNow(); closeTokenMenu(); }catch(e){}
  outputArea.value = ''; { const st=document.querySelector('.stats'); if(st) st.hidden=true; } updateOutputButtons();
  ['statLines','statIps','statHosts','statGuids'].forEach(id=>$(id).textContent='0'); { const cv=$('statCov'); if(cv) cv.textContent='0%'; }
  catFilter = null;
  mergeSel = new Set(); updateMergeBtn();
  const lb = $('leakBanner'); if(lb){ lb.hidden = true; lb.innerHTML=''; }
  const ds = $('detectSummary'); if(ds){ ds.hidden = true; ds.innerHTML=''; }
  if($('outHighlight')){ $('outHighlight').hidden = true; outputArea.hidden = false; }
  renderTable();
  updateLineCounts();
}

// ---- Main run ----
function runSanitize(){
  let text = rawInput.value;
  if(!text.trim()){
    toast('Nothing to sanitize — input is empty.');
    return;
  }
  pushRecent(text);   // remember this log for quick reload (in-memory, this session only)
  // Reverse trial: the very first sanitize silently starts the free 7-day Pro trial, so
  // every new user gets a full, unlimited week to build the habit BEFORE the daily limit
  // ever appears. No card, no click — they just get more. (Skipped once trial/ license exist.)
  if(!isPro && !trialUsed() && !(license && license.valid)){
    if(startTrial()) setTimeout(()=> toast('You’re on a free 7-day Pro trial — unlimited, no card.'), 350);
  }
  // If a trial lapsed while the app stayed open, drop back to free before running.
  if(isPro && !(license && license.valid) && trialUsed() && !trialActive()) applyEffectivePro();

  // Free plan (after the trial): a daily limit on how many distinct logs you can sanitize. Toggling
  // options / re-running the SAME log is free (it's the same input); each NEW log
  // counts once. Pro (or an active trial) is unlimited. This is the point where a
  // daily, real workload converts to Pro. Built-in sample logs are exempt — trying the
  // product out shouldn't spend the free allowance meant for real logs.
  if(!freeUnlimited() && !isSampleText(text)){
    const h = inputHash(text);
    if(!usage.inputs.includes(h)){
      if(dailyCount() >= FREE_DAILY_SANITIZES){
        outputArea.value = `You've reached today's free limit of ${FREE_DAILY_SANITIZES} sanitized logs.\n\n`
          + `Upgrade to Pro for unlimited daily sanitizing — or start a free 7-day trial (no card).\n`
          + `Your limit resets tomorrow. Restoring tokens and everything else stays available.`;
        updateOutputButtons(); refreshHighlight();
        openUpgrade('daily');
        return;
      }
      usage.inputs.push(h); saveUsage();
      const left = dailyLeft();
      if(left <= 2) setTimeout(()=> toast(left > 0
        ? `${left} free sanitize${left===1?'':'s'} left today — Pro is unlimited.`
        : 'That was your last free sanitize today — upgrade or start a free trial for unlimited.'), 400);
    }
  }

  // Free plan: cap the number of lines processed per run. Real logs exceed this,
  // which is the nudge to upgrade; small snippets stay fully free.
  const allLines = text.split(/\r\n|\r|\n/);
  let capped = 0;
  if(!isPro && allLines.length > FREE_MAX_LINES){
    capped = allLines.length;
    text = allLines.slice(0, FREE_MAX_LINES).join('\n');
  }

  const distinctTokens = () => new Set([...mapping.values()].map(v => v.token)).size;   // variants share a token
  const before = distinctTokens();
  const clean = sanitize(text);
  outputArea.value = clean + (capped
    ? `\n\n──────────── FREE LIMIT ────────────\nSanitized the first ${FREE_MAX_LINES.toLocaleString()} of ${capped.toLocaleString()} lines. Upgrade to Pro to sanitize the whole log.`
    : '');

  if(capped){
    volumeCtx = { total: capped };
    // Show the upgrade prompt only once per session; after that, a gentle toast only.
    if(!volumePromptShown){ volumePromptShown = true; openUpgrade('volume'); }
    else toast(`Sanitized ${FREE_MAX_LINES.toLocaleString()} of ${capped.toLocaleString()} lines — Pro removes the limit.`);
  }

  refreshHighlight();
  buildDetectSummary();
  renderLeakBanner();
  { const cv = $('statCov'); if(cv) cv.textContent = computeCoverage(text) + '%'; }
  { const st = document.querySelector('.stats'); if(st) st.hidden = false; }
  updateOutputButtons();
  updateEmptyState();   // there is input now — make sure the empty-state pills are hidden

  const runLines = text.split(/\r\n|\r|\n/).length;
  cumulativeLines = persistTokens ? cumulativeLines + runLines : runLines;
  const s = computeStats();
  animateCount($('statLines'), cumulativeLines);
  animateCount($('statIps'),   s.ips);
  animateCount($('statHosts'), s.hosts);
  animateCount($('statGuids'), s.guids);

  renderTable($('mapFilter').value);
  updateLineCounts();
  const total = distinctTokens(), added = Math.max(0, total - before);
  // Same person, different tokens (a name + their email + their AD username, say) —
  // let them know there's a one-click Merge waiting in the Mappings table below.
  const relatedPairs = new Set();
  for(const info of mapping.values()) if(info.related){ const a = info.token, b = info.related; relatedPairs.add(a < b ? a+'|'+b : b+'|'+a); }
  const relatedHint = relatedPairs.size ? ` · ${relatedPairs.size} look${relatedPairs.size===1?'s':''} like the same identity — click ↔ in Mappings to merge` : '';
  toast(persistTokens
    ? `Sanitized ${runLines.toLocaleString()} lines · ${added} new value${added===1?'':'s'} protected · ${total} total in case — safe to paste.${relatedHint}`
    : `Sanitized ${runLines.toLocaleString()} lines · ${total} value${total===1?'':'s'} protected — safe to paste.${relatedHint}`,
    true, { label:'Copy ⧉', fn:()=> $('btnCopy').click() });
  pulseButton($('btnSanitize'), 'did');
  scheduleAutosave();   // persist this case to local History (Pro/trial + "Remember on")
  if(!freeUnlimited()) renderProSlot();   // keep the "N/5 today" meter current
  if(typeof isNarrow === 'function' && isNarrow()) setMobileTab('output');   // side panel: jump to the clean output
  if(typeof advanceTip === 'function') advanceTip();   // a fresh tip after real use, not just on load
}

// ---- Sample data ----
const SAMPLE = String.raw`2026-09-11T08:14:22.113Z AzureAD SignInLogs userPrincipalName=jsmith@contoso.com ipAddress=190.188.165.183 clientApp="Microsoft Office" deviceId=3f2504e0-4f89-41d3-9a0c-0305e82c3301 tenantId=9188040d-6c67-4c5b-b112-36a304b66dad ResultType=0 status=Success userAgent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
2026-09-11T08:14:23.041Z AzureAD SignInLogs userPrincipalName=jsmith@contoso.com ipAddress=190.188.165.183 clientApp="Microsoft Office" deviceId=3f2504e0-4f89-41d3-9a0c-0305e82c3301 tenantId=9188040d-6c67-4c5b-b112-36a304b66dad ResultType=50126 status=Failure userAgent="Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
2026-09-11T08:15:01.884Z Windows Security EventID=4624 host=DESKTOP-4F1KQ9A account=CONTOSO\jsmith sid=S-1-5-21-3623811015-3361044348-30300820-1013 LogonType=10 sourceIp=10.20.5.44
2026-09-11T08:15:47.226Z Windows Security EventID=4625 host=DESKTOP-4F1KQ9A account=CONTOSO\administrator sid=S-1-5-21-3623811015-3361044348-30300820-500 LogonType=3 sourceIp=45.133.1.77 status=0xC000006D
2026-09-11T08:16:12.500Z PaloAlto TRAFFIC srcuser=contoso\mgarcia src=10.20.5.44 dst=203.0.113.55 app=ssl action=allow rule="Outbound-Web" sessionid=884412 bytes=15233
2026-09-11T08:16:59.070Z PaloAlto THREAT srcuser=contoso\mgarcia src=10.20.5.44 dst=185.220.101.34 app=web-browsing action=deny rule="Block-Malicious" threatid=91882 severity=high
2026-09-11T08:17:33.918Z Citrix NetScaler AAA user=mgarcia@contoso.com client_ip=190.188.165.183 vserver=SRV-CTX-GW01 result=success app="Citrix Workspace"
2026-09-11T08:18:04.442Z Azure AppService appId=00001111-aaaa-2222-bbbb-3333cccc4444 host=SRV-WEB-PRD02 status=200 ResultType=0 clientIp=198.51.100.23 userAgent="Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)"
2026-09-11T08:18:41.007Z Windows Security EventID=4624 host=LAPTOP-9Z2M0X account=CONTOSO\bwilson sid=S-1-5-21-3623811015-3361044348-30300820-1145 LogonType=2 sourceIp=192.168.10.15
2026-09-11T08:19:15.330Z PaloAlto TRAFFIC srcuser=contoso\bwilson src=192.168.10.15 dst=8.8.8.8 app=dns action=allow rule="Allow-DNS" sessionid=884998 bytes=210
2026-09-11T08:20:02.771Z AzureAD AuditLogs initiatedBy=admin@contoso.com targetResource=00001111-aaaa-2222-bbbb-3333cccc4444 operation="Add member to role" result=success roleId=62e90394-69f5-4237-9190-012177145e10
2026-09-11T08:21:19.660Z Citrix VDA session host=DESKTOP-4F1KQ9A user=CONTOSO\jsmith clientIp=190.188.165.183 published_app="Microsoft Excel" state=Active
2026-09-11T08:22:05.310Z AppDeploy env=prod DB_CONN="postgres://svc_app:P@ssw0rd!2026@SRV-DB-PRD01:5432/orders" AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE api_key=sk-live-9f2Ab7Qk3Rt8Zx1Wm4Yn6Uv
2026-09-11T08:22:41.882Z ApiGateway GET /v1/orders Authorization="Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzdmNfYXBwIiwiaWF0IjoxNzE4In0.Kf3x9AbCdEfGhIjKlMnOpQ" client_secret=GOCSPX-Ab12Cd34Ef56Gh78Ij90Kl status=200`;

// ---- Wire up events ----
$('btnSample').addEventListener('click', ()=>{
  rawInput.value = SAMPLE;
  updateLineCounts(); updateEmptyState();
  toast('Sample multi-vendor log set loaded.');
});

// ---- Targeted quick-load samples (empty-state pills) ----
const SAMPLES = {
  azure: String.raw`2026-01-14T08:14:22Z AzureAD SignInLogs userPrincipalName=jsmith@contoso.com ipAddress=190.188.165.183 deviceId=3f2504e0-4f89-41d3-9a0c-0305e82c3301 appDisplayName="Microsoft 365" status=Success
2026-01-14T08:14:23Z AzureAD SignInLogs userPrincipalName=jsmith@contoso.com ipAddress=45.133.1.77 status=Failure errorCode=50126
2026-01-14T08:16:02Z AzureAD SignInLogs userPrincipalName=mgarcia@contoso.com ipAddress=198.51.100.23 deviceId=00001111-aaaa-2222-bbbb-3333cccc4444 conditionalAccess=mfaRequired
2026-01-14T08:20:41Z AzureAD AuditLogs initiatedBy=admin@contoso.com operation="Add member to role" targetUser=bwilson@contoso.com`,
  palo: String.raw`2026-01-14 08:16:12 PaloAlto TRAFFIC srcuser=contoso\mgarcia src=10.20.5.44 dst=203.0.113.55 app=ssl action=allow rule="Outbound-Web" sessionid=884412 bytes=15233
2026-01-14 08:16:59 PaloAlto THREAT srcuser=contoso\mgarcia src=10.20.5.44 dst=185.220.101.34 app=web-browsing action=deny rule="Block-Malicious" threatid=91882 severity=high
2026-01-14 08:19:15 PaloAlto TRAFFIC srcuser=contoso\bwilson src=192.168.10.15 dst=8.8.8.8 app=dns action=allow sessionid=884998
2026-01-14 08:21:07 PaloAlto SYSTEM device=PA-VM-01 admin=fwadmin action=commit client=Web from=10.20.5.9`,
  aws: String.raw`2026-01-14T08:22:05Z CloudTrail eventName=ConsoleLogin userIdentity.arn=arn:aws:iam::123456789012:user/deploy-bot sourceIPAddress=52.95.110.1 awsRegion=us-east-1
2026-01-14T08:22:41Z app=prod DB_CONN="postgres://svc_app:P@ssw0rd!2026@srv-db-prd01:5432/orders"
2026-01-14T08:22:42Z AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
2026-01-14T08:22:43Z ApiGateway GET /v1/orders Authorization="Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzdmNfYXBwIn0.Kf3x9AbCdEf" client_secret=GOCSPX-Ab12Cd34Ef56Gh78Ij90Kl`
};
const SAMPLE_LABELS = { azure:'Azure AD sign-ins', palo:'Palo Alto firewall', aws:'AWS CloudTrail / secrets' };
function loadSampleText(kind){
  const t = SAMPLES[kind]; if(!t) return;
  if(appMode === 'restore') switchMode('sanitize');
  rawInput.value = t;
  updateLineCounts(); updateEmptyState();
  toast('Loaded sample: ' + (SAMPLE_LABELS[kind] || kind) + '.');
  autoRun(0);   // sanitize immediately so the result is visible in one click
}
{ const ep = $('emptyPills'); if(ep) ep.addEventListener('click', e=>{
  const b = e.target.closest('.ep[data-sample]'); if(!b) return;
  loadSampleText(b.getAttribute('data-sample'));
}); }
// Show the quick-load pills only when the input is empty in Sanitize mode. When they
// show, blank the native placeholder so the two don't overlap — the pills ARE the
// empty state. switchMode re-sets the placeholder whenever it's needed again.
function updateEmptyState(){
  const ep = $('emptyPills'); if(!ep) return;
  const show = !rawInput.value.trim() && appMode === 'sanitize';
  ep.hidden = !show;
  if(show) rawInput.placeholder = '';
}
// Allowlist entries added from the UI during THIS session ("Keep original", "Keep (allowlist)").
// Clear removes them again, so they can't linger as ghost exceptions in the next case.
// Entries typed into Options → Allowlist are configuration and are left alone.
let sessionAllowAdds = new Set();
function removeSessionAllowEntries(){
  const ta = $('allowList'); if(!ta || !sessionAllowAdds.size) return;
  ta.value = ta.value.split(/\r\n|\r|\n/).filter(l => !sessionAllowAdds.has(l.trim().toLowerCase())).join('\n').replace(/\s+$/, '');
  sessionAllowAdds = new Set();
  rebuildAllowSet();
  try{ saveConfig(); }catch(e){}
}
// Clear (Sanitize mode) = a full session reset: input, output, token mapping, counters,
// ignore list, undo stack, merge selection, filters, session allowlist entries and pending
// timers. One toast offers Undo in case it was a mis-click.
// In Restore mode Clear only empties the panes — the mapping IS the key needed to restore.
function clearSession(){
  clearTimeout(_autoT); clearTimeout(_autosaveT);
  if(appMode === 'restore'){
    rawInput.value = ''; outputArea.value = '';
    refreshHighlight(); updateOutputButtons(); updateLineCounts(); updateEmptyState();
    rawInput.focus();
    toast('Cleared — token mapping kept so you can restore the next AI reply.');
    return;
  }
  const snap = {
    raw: rawInput.value, out: outputArea.value,
    mapping: new Map([...mapping].map(([k, v]) => [k, Object.assign({}, v)])),
    counters: Object.assign({}, counters), ignore: new Set(ignoreSet), undo: undoStack.slice(),
    allow: $('allowList') ? $('allowList').value : '', allowAdds: new Set(sessionAllowAdds),
    caseId: currentCaseId, lines: cumulativeLines
  };
  removeSessionAllowEntries();
  currentCaseId = null;            // the next sanitize starts a new case; History keeps the old one
  resetCase();
  rawInput.value = ''; outputArea.value = '';
  refreshHighlight(); updateOutputButtons(); updateLineCounts(); updateEmptyState();
  refreshAfterMappingChange();
  rawInput.focus();
  if(!snap.raw.trim() && !snap.mapping.size){ toast('Session cleared.'); return; }
  toast('Session cleared — input, output and ' + snap.mapping.size + ' token mapping' + (snap.mapping.size===1?'':'s') + ' wiped.', true, { label:'Undo', fn: ()=>{
    mapping = snap.mapping; counters = snap.counters; markPrefixesDirty(); ignoreSet = snap.ignore; undoStack = snap.undo;
    if($('allowList')) $('allowList').value = snap.allow;
    sessionAllowAdds = snap.allowAdds; rebuildAllowSet(); try{ saveConfig(); }catch(e){}
    currentCaseId = snap.caseId; cumulativeLines = snap.lines;
    rawInput.value = snap.raw; outputArea.value = snap.out;
    updateLineCounts(); updateEmptyState();
    if(snap.raw.trim()) runSanitize(); else refreshAfterMappingChange();
    toast('Session restored.', true);
  }});
}
$('btnClear').addEventListener('click', clearSession);
// Run with a brief "Working…" state so large logs never look frozen. The engine
// is synchronous; yielding a frame first lets the button repaint before it runs.
let running = false;
function runCurrentMode(){
  if(running) return;
  const fn = appMode === 'restore' ? runRestore : runSanitize;
  const text = rawInput.value;
  const big = text.length > 200000 || (text.match(/\n/g)||[]).length > 2000;
  if(!big){ fn(); return; }
  running = true;
  const btn = $('btnSanitize'), lbl = $('btnSanitizeLabel');
  const prev = lbl ? lbl.textContent : '';
  if(lbl) lbl.textContent = 'Working…';
  if(btn) btn.disabled = true;
  requestAnimationFrame(()=> requestAnimationFrame(()=>{
    try { fn(); } finally { running = false; if(lbl) lbl.textContent = prev; if(btn) btn.disabled = false; }
  }));
}
$('btnSanitize').addEventListener('click', runCurrentMode);

// ---- Live update ----
// Re-run automatically after a paste / file load / drop, and whenever a detection option,
// preset, custom term or allowlist changes — so the output always matches the current
// settings without hunting for the Sanitize button. Debounced; only in Sanitize mode.
let _autoT = null;
// Mode-aware auto-run (used for paste / file load) — runs Sanitize or Restore, whichever mode.
function autoRun(delay){
  clearTimeout(_autoT);
  _autoT = setTimeout(()=>{ if(rawInput.value.trim()) runCurrentMode(); }, delay == null ? 200 : delay);
}
// Config-change auto-run — only meaningful in Sanitize mode.
function autoSanitize(delay){
  clearTimeout(_autoT);
  _autoT = setTimeout(()=>{ if(appMode === 'sanitize' && rawInput.value.trim()) runCurrentMode(); }, delay == null ? 200 : delay);
}
// Whole-page copies (Ctrl/Cmd+A on a ticket, an alert, a chat transcript…) routinely bring
// along long runs of blank lines from stripped-out nav/layout — you end up scrolling
// through empty space to find the next real line. Squeeze any run of 3+ blank lines down
// to a single one; 1–2 blank lines (normal paragraph spacing) are left alone.
function collapseBlankGaps(text){
  return text.replace(/\r?\n(?:[ \t]*\r?\n){3,}/g, '\n\n');
}
// Pasting into the input runs immediately (value updates just after the event) — in either mode,
// so pasting the AI's reply in Restore mode de-tokenizes it without a click.
rawInput.addEventListener('paste', ()=>{
  setTimeout(()=>{
    const collapsed = collapseBlankGaps(rawInput.value);
    if(collapsed !== rawInput.value) rawInput.value = collapsed;
    autoRun(0);
  }, 0);
});

// Persistence toggle
$('chkPersist').addEventListener('change', e=>{
  persistTokens = e.target.checked;
  toast(persistTokens
    ? 'Consistent tokens ON — same value keeps the same token across pastes.'
    : 'Consistent tokens OFF — each run starts fresh.');
});

// Reset the whole case (wipe tokens)
$('btnReset').addEventListener('click', ()=>{
  if(mapping.size>0 && !window.confirm('Reset all '+mapping.size+' tokens and start a fresh case? Export the mapping first if you still need it.')) return;
  currentCaseId = null;   // next sanitize opens a new case; History keeps the old one
  resetCase();
  toast('Case reset — token mapping cleared.');
});

// Import a saved mapping JSON to continue a case with identical tokens
$('btnImport').addEventListener('click', ()=> $('fileImport').click());
$('fileImport').addEventListener('change', e=>{
  const file = e.target.files && e.target.files[0];
  if(!file) return;
  const reader = new FileReader();
  reader.onload = ()=>{
    try{
      const data = JSON.parse(reader.result);
      const records = Array.isArray(data) ? data : (data.mappings || []);
      if(!records.length){ toast('No mappings found in that file.'); return; }
      const added = loadMappingRecords(records);
      renderTable($('mapFilter').value);
      const s = computeStats();
      animateCount($('statIps'), s.ips); animateCount($('statHosts'), s.hosts); animateCount($('statGuids'), s.guids);
      toast(`Imported ${added} mapping${added===1?'':'s'} — new pastes will reuse these tokens.`);
    }catch(err){
      toast('Could not read that file — expected a mapping JSON.');
    }
  };
  reader.readAsText(file);
  e.target.value = '';  // allow re-importing the same file
});

// Share of input characters that ended up redacted — a quick confidence signal.
function computeCoverage(inputText){
  if(!inputText) return 0;
  const vals = [...mapping.keys()].filter(Boolean).sort((a,b)=> b.length - a.length);
  if(!vals.length) return 0;
  const re = new RegExp('(' + vals.map(escapeRegExp).join('|') + ')', 'gi');
  let red = 0, m; re.lastIndex = 0;
  while((m = re.exec(inputText)) !== null){ red += m[0].length; if(m[0].length === 0) re.lastIndex++; }
  return Math.min(100, Math.round(red / inputText.length * 100));
}

// ---- Post-sanitization leak scan ----
// Warn the analyst if high-risk values slipped through into the output (usually
// because the matching detector was toggled off).
const LEAK_MAX_SHOWN = 60;   // cap values listed per category so the banner never explodes
function scanLeaks(text){
  const found = [];
  const push = (arr, label, fixOpt, prefix) => {
    if(!arr || !arr.length) return;
    const vals = [...new Set(arr)];               // unique
    found.push({ label, count:vals.length, values:vals.slice(0, LEAK_MAX_SHOWN), more:Math.max(0, vals.length - LEAK_MAX_SHOWN), fixOpt, prefix });
  };
  push(text.match(/\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3})\b/g), 'internal IP', 'optIpInt', 'IP');
  push(text.match(/\bS-1-5-21-\d[\d-]+\b/gi), 'Windows SID', 'optSid', 'SID');
  // domain\user leaks — but never system paths/binaries (Windows\system32\lsass.exe) or token pairs,
  // so "Redact all" can't turn a process path into a USER token.
  { const du = []; const re = /(^|[^\\\w.$\-])([A-Za-z][\w.\-]*)\\([A-Za-z][\w.$\-]*)(?![\w\\])/g; let m;
    while((m = re.exec(text)) !== null){
      if(isSystemPathPair(m[2], m[3], text.slice(Math.max(0, m.index - 16), m.index + m[1].length))) continue;
      if(isReservedToken(m[2]) || isReservedToken(m[3]) || containsToken(m[0])) continue;
      du.push(m[2] + '\\' + m[3]);
    }
    push(du, 'domain\\user', 'optDomainUser', 'USER'); }
  push((text.match(/\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b/gi) || []).filter(x => !containsToken(x)), 'email', 'optEmail', 'USER');
  // Watch terms seen glued inside a longer word that wasn't safe to auto-promote
  // ("acmeagent", "ACMEs" for a 4-letter "ACME") — the analyst decides, one click each.
  { const byPrefix = new Map();
    for(const w of watchLeftovers){
      if(!boundedTermRegex(w.value).test(text)) continue;         // no longer in the output
      if(!byPrefix.has(w.prefix)) byPrefix.set(w.prefix, []);
      byPrefix.get(w.prefix).push(w.value);
    }
    for(const [pfx, vals] of byPrefix) push(vals, 'partial watch-term match', 'optCustom', pfx); }
  push(text.match(/\b(?:AKIA[A-Z0-9]{16}|ghp_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9_\-]{16,})\b/g), 'secret/key', 'optSecret', 'SECRET');
  return found;
}
let leakExpanded = false;
function renderLeakBanner(){
  const el = $('leakBanner'); if(!el) return;
  const out = (outputArea.value || '').split('\n──────────── FREE LIMIT')[0];
  const found = out.trim() ? scanLeaks(out) : [];
  if(!found.length){ el.hidden = true; el.innerHTML = ''; return; }
  const parts = found.map(f => '<b>' + f.count + '</b> ' + f.label + (f.count>1?'s':''));

  el.hidden = false;
  el.innerHTML =
    '<div class="lk-top">' +
      '<span class="lk-msg"><svg class="ico" aria-hidden="true"><use href="#i-alert"/></svg> Possible leak in output — ' + parts.join(', ') + ' left unmasked.</span>' +
      '<button class="lk-toggle" type="button" aria-expanded="' + leakExpanded + '">' + (leakExpanded ? 'Hide list ▲' : 'Show list ▾') + '</button>' +
      '<button class="lk-fix" type="button" title="Turn on detection for all of these categories and re-sanitize">Redact all</button>' +
      '<button class="lk-x" type="button" title="Dismiss">✕</button>' +
    '</div>' +
    '<div class="lk-detail"' + (leakExpanded ? '' : ' hidden') + '></div>';

  // Detail list — build with DOM so any characters in the values are safe.
  const det = el.querySelector('.lk-detail');
  found.forEach(f => {
    const grp = document.createElement('div'); grp.className = 'lk-grp';
    const lbl = document.createElement('span'); lbl.className = 'lk-lbl';
    lbl.textContent = f.label + (f.count>1?'s':''); grp.appendChild(lbl);
    f.values.forEach(v => {
      const b = document.createElement('button');
      b.type = 'button'; b.className = 'lk-val'; b.textContent = v;
      b.title = 'Redact this value everywhere and re-sanitize';
      b.addEventListener('click', () => redactLeakValue(v, f.prefix));
      grp.appendChild(b);
    });
    if(f.more > 0){ const m = document.createElement('span'); m.className = 'lk-more'; m.textContent = '+' + f.more + ' more'; grp.appendChild(m); }
    det.appendChild(grp);
  });

  el.querySelector('.lk-toggle').onclick = () => { leakExpanded = !leakExpanded; renderLeakBanner(); };
  el.querySelector('.lk-fix').onclick = () => {
    found.forEach(f => { const cb = $(f.fixOpt); if(cb) cb.checked = true; });
    // Partial watch-term matches aren't fixed by a toggle — add each whole word as its own term.
    const partial = found.filter(f => f.label === 'partial watch-term match');
    if(partial.length){
      const seen = new Set();
      for(const w of watchLeftovers){ const k = w.value.toLowerCase(); if(seen.has(k) || isReservedToken(w.value)) continue; seen.add(k); upsertWatchTerm(w.value, w.prefix, false); }
      renderWatch();
    }
    saveConfig(); runSanitize();
  };
  el.querySelector('.lk-x').onclick = () => { el.hidden = true; };
}
// Force-redact one specific leaked value (regardless of its category toggle) and re-sanitize.
function redactLeakValue(val, prefix){
  const ta = $('customTerms'); if(!ta) return;
  { const bad = reservedTermMessage(val); if(bad){ toast(bad); return; } }
  const line = val + ' = ' + prefix;
  const existing = ta.value.split(/\r\n|\r|\n/).map(l => l.trim().toLowerCase());
  if(!existing.includes(line.toLowerCase())){
    ta.value = (ta.value.trim() ? ta.value.replace(/\s+$/,'') + '\n' : '') + line;
  }
  const oc = $('optCustom'); if(oc) oc.checked = true;   // ensure custom terms are applied
  if(typeof renderWatch === 'function') renderWatch();
  leakExpanded = true;                                    // keep the list open after re-sanitize
  runSanitize();                                          // re-runs renderLeakBanner with this value now gone
  const shown = val.length > 30 ? val.slice(0,30) + '…' : val;
  toast('Redacted "' + shown + '" everywhere.');
}

// ---- Detection summary ----
// A compact, color-coded breakdown of what was found — shows the user the value
// the tool just delivered, at a glance.
function buildDetectSummary(){
  const el = $('detectSummary');
  if(!el) return;
  const groups = [
    { css:'secret', label:'secrets',  prefixes:['SECRET','CARD','SSN','IBAN'] },
    { css:'ip',     label:'internal IPs', prefixes:['IP','IP_INT','IP6_INT'] },
    { css:'ipx',    label:'external IPs', prefixes:['IP_EXT','IP6_EXT'] },
    { css:'host',   label:'hosts',    prefixes:['HOST'] },
    { css:'user',   label:'users',    prefixes:['USER','PHONE'] },
    { css:'user',   label:'names',    prefixes:['NAME'] },
    { css:'custom', label:'profile fields', prefixes:['DEPT','TITLE','DESC'] },
    { css:'host',   label:'addresses',prefixes:['ADDRESS','ZIP'] },
    { css:'custom', label:'dates',    prefixes:['DATE'] },
    { css:'domain', label:'domains',  prefixes:['DOMAIN','MAC'] },
    { css:'guid',   label:'GUIDs',    prefixes:['GUID'] },
    { css:'sid',    label:'SIDs',     prefixes:['SID'] },
    { css:'domain', label:'cloud IDs',prefixes:['CLOUD'] },
    { css:'custom', label:'custom',   prefixes:['ORG','TERM'] }
  ];
  // Count distinct TOKENS, not mapping rows — name variants and merged values share a token
  // ("Jane Roe", "Roe, Jane", "J. Roe" are one person, not three).
  const counts = {}, seenTok = new Set();
  for(const v of mapping.values()){ if(seenTok.has(v.token)) continue; seenTok.add(v.token); counts[v.prefix] = (counts[v.prefix]||0) + 1; }
  let total = 0, chips = '';
  const activeP = catFilter ? catFilter.prefixes.join(',') : '';
  for(const g of groups){
    let n = 0;
    for(const p of g.prefixes) n += counts[p] || 0;
    if(n){
      total += n;
      const pfx = g.prefixes.join(',');
      const on = pfx === activeP ? ' active' : '';
      chips += `<button type="button" class="chip ${g.css}${on}" data-prefixes="${pfx}" data-label="${g.label}" title="Show the ${g.label} that were redacted"><i class="cdot"></i><b>${n}</b> ${g.label}</button>`;
    }
  }
  const known = new Set(groups.flatMap(g=>g.prefixes));
  let other = 0, otherP = [];
  for(const p in counts){ if(!known.has(p)){ other += counts[p]; otherP.push(p); } }
  if(other){
    total += other;
    const pfx = otherP.join(',');
    const on = pfx === activeP ? ' active' : '';
    chips += `<button type="button" class="chip custom${on}" data-prefixes="${pfx}" data-label="other"><i class="cdot"></i><b>${other}</b> other</button>`;
  }

  if(!total){ el.hidden = true; el.innerHTML=''; return; }
  el.hidden = false;
  const clearer = catFilter ? `<button type="button" class="chip clearchip" id="chipClear">✕ clear filter</button>` : '';
  const lead = `<span class="lead"><svg class="ico" aria-hidden="true"><use href="#i-check"/></svg><span class="safe">Safe to paste</span> <span class="muted">${total} value${total===1?'':'s'} protected</span></span>`;
  el.innerHTML = lead + chips + clearer;
}

// ---- Interactive summary  ↔  mapping table  ↔  highlighted output ----
function applyCategoryFilter(prefixes, label){
  const same = catFilter && catFilter.prefixes.join(',') === prefixes.join(',');
  catFilter = same ? null : { prefixes, label };
  showBottomTab('mapping');
  renderTable($('mapFilter').value);
  buildDetectSummary();          // refresh active states + clear chip
  const wrap = document.querySelector('.maptable-wrap');
  if(wrap && !same) wrap.scrollIntoView({behavior:'smooth', block:'nearest'});
}
$('detectSummary').addEventListener('click', (e)=>{
  const clr = e.target.closest('#chipClear');
  if(clr){ catFilter = null; renderTable($('mapFilter').value); buildDetectSummary(); return; }
  const chip = e.target.closest('.chip[data-prefixes]');
  if(!chip) return;
  applyCategoryFilter(chip.getAttribute('data-prefixes').split(','), chip.getAttribute('data-label'));
});

// Locate a token in the highlighted output: turn on Highlight, scroll to it, flash.
function locateToken(token){
  if(!diffMode){ diffMode = true; $('btnHighlight').classList.add('on'); refreshHighlight(); }
  const pane = $('outHighlight');
  if(!pane) return;
  const marks = [...pane.querySelectorAll('mark')].filter(m => m.textContent === token);
  if(!marks.length){ toast('That value isn’t in the current output view.'); return; }
  marks.forEach(m => { m.classList.remove('flash'); void m.offsetWidth; m.classList.add('flash'); });
  marks[0].scrollIntoView({behavior:'smooth', block:'center'});
  queueAlign(pane);
}

// ---- Load a log file (client-side; never uploaded) ----
function loadTextFile(file){
  if(!file) return;
  if(file.size > 25 * 1024 * 1024){ toast('That file is over 25 MB — try a smaller slice.'); return; }
  const reader = new FileReader();
  reader.onload = e => {
    rawInput.value = String(e.target.result || '');
    updateLineCounts();
    autoRun(0);
    toast(`Loaded ${file.name} — sanitized.`);
  };
  reader.onerror = () => toast('Could not read that file.');
  reader.readAsText(file);
}
$('btnOpenFile').addEventListener('click', ()=> $('fileInput').click());
$('fileInput').addEventListener('change', e => { loadTextFile(e.target.files && e.target.files[0]); e.target.value=''; });

// Drag & drop onto the input pane.
(function(){
  const pane = rawInput.closest('.pane');
  if(!pane) return;
  let depth = 0;
  const stop = e => { e.preventDefault(); e.stopPropagation(); };
  pane.addEventListener('dragenter', e => { stop(e); depth++; pane.classList.add('dragging'); });
  pane.addEventListener('dragover', stop);
  pane.addEventListener('dragleave', e => { stop(e); if(--depth<=0){ depth=0; pane.classList.remove('dragging'); } });
  pane.addEventListener('drop', e => {
    stop(e); depth=0; pane.classList.remove('dragging');
    const f = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
    if(f) loadTextFile(f);
  });
})();

// Keyboard: ⌘/Ctrl+Enter runs the current mode.
document.addEventListener('keydown', e => {
  if((e.metaKey || e.ctrlKey) && e.key === 'Enter'){
    e.preventDefault();
    runCurrentMode();
  }
  // Cmd/Ctrl+Shift+V: read clipboard → sanitize → write result back to clipboard.
  if((e.metaKey || e.ctrlKey) && e.shiftKey && (e.key === 'v' || e.key === 'V')){
    e.preventDefault();
    pasteSanitizeCopy();
  }
  // Cmd/Ctrl+Shift+O: read clipboard → restore tokens → write result back to clipboard.
  if((e.metaKey || e.ctrlKey) && e.shiftKey && (e.key === 'o' || e.key === 'O')){
    e.preventDefault();
    pasteRestoreCopy();
  }
  // Cmd/Ctrl+Shift+C: copy the sanitized output to the clipboard.
  if((e.metaKey || e.ctrlKey) && e.shiftKey && (e.key === 'c' || e.key === 'C')){
    e.preventDefault();
    if(outputArea.value && outputArea.value.trim()) $('btnCopy').click();
    else toast('Nothing to copy yet — sanitize a log first.');
  }
  // Single-key shortcuts — only when not typing in a field and no modifier held.
  if(!e.metaKey && !e.ctrlKey && !e.altKey){
    const tag = e.target && e.target.tagName;
    if(tag !== 'TEXTAREA' && tag !== 'INPUT' && tag !== 'SELECT'){
      if(e.key === 'h' || e.key === 'H'){ e.preventDefault(); $('btnHighlight').click(); }
      else if(e.key === 'r' || e.key === 'R'){ e.preventDefault(); document.querySelector('[data-mode="' + (appMode==='restore'?'sanitize':'restore') + '"]').click(); }
      else if(e.key === 'f' || e.key === 'F'){ e.preventDefault(); toggleZen(); }
      else if(e.key === '?'){ e.preventDefault(); openShortcuts(); }
      else if(e.key === '/'){ e.preventDefault(); const fi = $('findInput'); if(fi){ fi.focus(); fi.select(); } }
      // Space maximizes too (rekordbox-style) — but never on a button/link, so it can't double-fire a click.
      else if((e.key === ' ' || e.code === 'Space') && tag !== 'BUTTON' && tag !== 'A'){ e.preventDefault(); toggleZen(); }
    }
  }
  // Esc closes the shortcuts overlay, then leaves focus mode.
  if(e.key === 'Escape'){
    if(!$('shortcutsModal').hidden){ closeShortcuts(); }
    else if(document.body.classList.contains('zen')){ toggleZen(false); }
  }
  // Ctrl/Cmd+Z undoes the last false-positive removal (unless typing in a field).
  if((e.metaKey || e.ctrlKey) && (e.key === 'z' || e.key === 'Z') && !e.shiftKey){
    const t = e.target, tag = t && t.tagName;
    if(tag !== 'TEXTAREA' && tag !== 'INPUT' && undoStack.length){ e.preventDefault(); undoRemove(); }
  }
});

// ---- Keyboard shortcuts overlay ----
const IS_MAC = /Mac|iPhone|iPad/.test((navigator.platform||'') + ' ' + (navigator.userAgent||''));
const MOD = IS_MAC ? '⌘' : 'Ctrl';
const SHORTCUTS = [
  { keys:[MOD,'Enter'], lbl:'Sanitize / Restore (current mode)' },
  { keys:[MOD,'⇧','C'], lbl:'Copy sanitized output' },
  { keys:[MOD,'⇧','V'], lbl:'Paste → Sanitize → Copy (one shot)' },
  { keys:[MOD,'⇧','O'], lbl:'Paste → Restore → Copy (one shot)' },
  { keys:[MOD,'Z'], lbl:'Undo last removed value' },
  { keys:['H'], lbl:'Toggle change highlighting' },
  { keys:['R'], lbl:'Switch Sanitize / Restore' },
  { keys:['/'], lbl:'Find in either pane' },
  { keys:['F'], lbl:'Focus (maximize) mode' },
  { keys:['Esc'], lbl:'Exit focus mode / close dialog' },
  { keys:['?'], lbl:'Show this shortcut list' }
];
function buildShortcuts(){
  const g = $('scGrid'); if(!g) return;
  g.innerHTML = SHORTCUTS.map(s =>
    '<div class="sc-row"><span class="sc-lbl">' + escHtml(s.lbl) + '</span><span class="sc-keys">'
    + s.keys.map(k => '<span class="kb">' + escHtml(k) + '</span>').join('') + '</span></div>'
  ).join('');
}
function openShortcuts(){ buildShortcuts(); $('shortcutsModal').hidden = false; }
function closeShortcuts(){ $('shortcutsModal').hidden = true; }
$('btnShortcuts').addEventListener('click', openShortcuts);
$('scClose').addEventListener('click', closeShortcuts);
$('shortcutsModal').addEventListener('click', e=>{ if(e.target.id === 'shortcutsModal') closeShortcuts(); });

// ---- Accessibility: text size + high contrast (persisted) ----
const A11Y_KEY = 'sanitizer_a11y';
let a11y = { fs:0, hc:false };
try{ const r = localStorage.getItem(A11Y_KEY); if(r) a11y = Object.assign(a11y, JSON.parse(r)); }catch(e){}
function applyA11y(){
  document.body.classList.remove('fs-1','fs-2');
  if(a11y.fs === 1) document.body.classList.add('fs-1');
  else if(a11y.fs >= 2) document.body.classList.add('fs-2');
  document.body.classList.toggle('hc', !!a11y.hc);
  const cb = $('hcToggle'); if(cb) cb.checked = !!a11y.hc;
  try{ refreshHighlight && refreshHighlight(); }catch(e){}
}
function saveA11y(){ try{ localStorage.setItem(A11Y_KEY, JSON.stringify(a11y)); }catch(e){} }
$('btnA11y').addEventListener('click', e=>{ e.stopPropagation(); const p = $('a11yPop'); p.hidden = !p.hidden; });
document.addEventListener('click', e=>{ const p = $('a11yPop'); if(p && !p.hidden && !e.target.closest('#a11yPop') && !e.target.closest('#btnA11y')) p.hidden = true; });
$('fsUp').addEventListener('click', ()=>{ a11y.fs = Math.min(2, a11y.fs+1); applyA11y(); saveA11y(); });
$('fsDown').addEventListener('click', ()=>{ a11y.fs = Math.max(0, a11y.fs-1); applyA11y(); saveA11y(); });
$('fsReset').addEventListener('click', ()=>{ a11y.fs = 0; applyA11y(); saveA11y(); });
$('hcToggle').addEventListener('change', e=>{ a11y.hc = e.target.checked; applyA11y(); saveA11y(); });
applyA11y();

// ---- Recent inputs (this session only — never written to disk) ----
// A quick way to flip back to a log you pasted a few minutes ago. Kept in memory
// only (not localStorage) so raw logs are never persisted — cleared on reload.
let recentInputs = [];
function pushRecent(text){
  if(!text || !text.trim()) return;
  if(recentInputs[0] && recentInputs[0].text === text) return;   // same as last — skip
  recentInputs = recentInputs.filter(r => r.text !== text);
  const firstLine = (text.split(/\r\n|\r|\n/)[0] || '').trim().slice(0, 64);
  const lines = text.split(/\r\n|\r|\n/).length;
  recentInputs.unshift({ text, preview: firstLine || '(blank first line)', lines });
  if(recentInputs.length > 8) recentInputs.length = 8;
  const b = $('btnRecent'); if(b) b.hidden = recentInputs.length === 0;
}
function renderRecentMenu(){
  const m = $('recentMenu'); if(!m) return;
  if(!recentInputs.length){ m.innerHTML = '<div class="rc-empty">No recent logs yet this session.</div>'; return; }
  m.innerHTML = '<div class="rc-hd">Recent logs · this session only</div>' + recentInputs.map((r,i)=>
    '<button class="rc-item" data-i="'+i+'"><span class="rc-prev">'+escHtml(r.preview)+'…</span><span class="rc-meta">'+r.lines+' ln</span></button>'
  ).join('');
}
$('btnRecent').addEventListener('click', e=>{ e.stopPropagation(); renderRecentMenu(); const m=$('recentMenu'); m.hidden = !m.hidden; });
$('recentMenu').addEventListener('click', e=>{
  const it = e.target.closest('.rc-item'); if(!it) return;
  const r = recentInputs[parseInt(it.dataset.i, 10)]; if(!r) return;
  rawInput.value = r.text; $('recentMenu').hidden = true; updateLineCounts(); rawInput.focus();
  runCurrentMode();
});
document.addEventListener('click', e=>{ const m=$('recentMenu'); if(m && !m.hidden && !e.target.closest('.menu-wrap')) m.hidden = true; });

// ---- Resizable input/output panes (horizontal splitter) ----
(function(){
  const SPLIT_KEY = 'sanitizer_split_ratio';
  const split = document.querySelector('.split');
  const hs = document.getElementById('hsplit');
  if(!split || !hs) return;
  let ratio = 0.5;
  try { const r = parseFloat(localStorage.getItem(SPLIT_KEY)); if(r >= 0.2 && r <= 0.8) ratio = r; } catch(e){}
  function apply(){
    const w = split.clientWidth;
    if(w <= 0){ return; }
    const lpx = Math.round(Math.max(0.2, Math.min(0.8, ratio)) * w);
    split.style.setProperty('--lcol', lpx + 'px');
    hs.style.left = lpx + 'px';
  }
  apply();
  requestAnimationFrame(apply);   // width is 0 until laid out on first paint
  let dragging = false;
  hs.addEventListener('pointerdown', e => {
    dragging = true; hs.classList.add('drag'); try{ hs.setPointerCapture(e.pointerId); }catch(_){}
    document.body.style.userSelect = 'none'; e.preventDefault();
  });
  hs.addEventListener('pointermove', e => {
    if(!dragging) return;
    const rect = split.getBoundingClientRect();
    ratio = Math.max(0.2, Math.min(0.8, (e.clientX - rect.left) / rect.width));
    apply();
  });
  const end = () => {
    if(!dragging) return; dragging = false; hs.classList.remove('drag'); document.body.style.userSelect = '';
    try{ localStorage.setItem(SPLIT_KEY, ratio.toFixed(3)); }catch(e){}
  };
  hs.addEventListener('pointerup', end);
  hs.addEventListener('pointercancel', end);
  hs.addEventListener('dblclick', () => { ratio = 0.5; apply(); try{ localStorage.removeItem(SPLIT_KEY); }catch(e){} });
  window.addEventListener('resize', apply);
})();

// ---- Resizable mapping panel + focus (maximize) mode ----
(function(){
  const MAP_KEY = 'sanitizer_map_h';
  const wrap = document.querySelector('.maptable-wrap');
  const vs = document.getElementById('vsplit');
  const clampH = h => { const max = Math.round(window.innerHeight * 0.72); return Math.max(120, Math.min(max, h)); };

  // restore a previously dragged height
  try { const saved = parseInt(localStorage.getItem(MAP_KEY), 10); if(saved) wrap.style.height = clampH(saved) + 'px'; } catch(e){}

  let dragging = false, startY = 0, startH = 0;
  vs.addEventListener('pointerdown', e => {
    dragging = true; startY = e.clientY; startH = wrap.getBoundingClientRect().height;
    vs.classList.add('drag'); try{ vs.setPointerCapture(e.pointerId); }catch(_){}
    document.body.style.userSelect = 'none'; e.preventDefault();
  });
  vs.addEventListener('pointermove', e => {
    if(!dragging) return;
    wrap.style.height = clampH(startH + (startY - e.clientY)) + 'px';   // drag up → taller panel
  });
  const endDrag = () => {
    if(!dragging) return; dragging = false; vs.classList.remove('drag'); document.body.style.userSelect = '';
    try{ localStorage.setItem(MAP_KEY, String(Math.round(wrap.getBoundingClientRect().height))); }catch(e){}
  };
  vs.addEventListener('pointerup', endDrag);
  vs.addEventListener('pointercancel', endDrag);
  vs.addEventListener('dblclick', () => { wrap.style.height = '230px'; try{ localStorage.removeItem(MAP_KEY); }catch(e){} });
  window.addEventListener('resize', () => { if(wrap.style.height) wrap.style.height = clampH(parseInt(wrap.style.height,10)) + 'px'; });

  // Focus / maximize mode
  const zbtn = document.getElementById('btnZen');
  window.toggleZen = function(force){
    const on = (force === undefined) ? !document.body.classList.contains('zen') : force;
    document.body.classList.toggle('zen', on);
    if(zbtn){
      zbtn.classList.toggle('on', on);
      zbtn.title = on ? 'Exit focus mode (Esc)' : 'Maximize the workspace (F · Space when not typing · Esc to exit)';
    }
  };
  if(zbtn) zbtn.addEventListener('click', () => window.toggleZen());
})();

// ---- Highlight (diff) view ----
// Renders the sanitized output with every replaced token colored + hover-to-see
// original, so the user can visually confirm what changed and spot any miss.
let diffMode = false;
function escHtml(s){ return s.replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c])); }
// Wrap each mapping token in the OUTPUT text with a colored, cross-linkable mark.
function buildOutputHTML(text){
  let html = escHtml(text);
  const toks = [...mapping.values()].map(v => v.token).filter(Boolean).sort((a,b)=> b.length - a.length);
  if(!toks.length) return html;
  const cssByTok = {}, origByTok = {};
  for(const v of mapping.values()){ cssByTok[v.token] = v.css || 'custom'; origByTok[v.token] = v.displayOriginal || ''; }
  const re = new RegExp('\\b(' + toks.map(escapeRegExp).join('|') + ')\\b', 'g');
  return html.replace(re, (m)=>{
    const css = cssByTok[m] || 'custom';
    const orig = escHtml(String(origByTok[m] || '')).replace(/"/g,'&quot;');
    return `<mark class="${css}" data-token="${m}" title="was: ${orig}">${m}</mark>`;
  });
}
// Wrap each ORIGINAL value in the INPUT text with the SAME colored, cross-linkable mark.
function buildInputHTML(text){
  // Uses the SAME matcher as the output sweep, so every value marked here is exactly
  // the set of values the output has replaced — the two panes are consistent by design.
  const re = knownValueRegex();
  if(!re) return escHtml(text);
  let out = '', last = 0, m;
  while((m = re.exec(text)) !== null){
    out += escHtml(text.slice(last, m.index));
    const info = mapping.get(m[0].toLowerCase());
    if(info){
      out += `<mark class="${info.css||'custom'}" data-token="${info.token}" title="→ ${escHtml(info.token)}">${escHtml(m[0])}</mark>`;
    } else out += escHtml(m[0]);
    last = m.index + m[0].length;
    if(m[0].length === 0) re.lastIndex++;
  }
  return out + escHtml(text.slice(last));
}
// Above this size, building a colored <mark> for every token would create tens of
// thousands of DOM nodes and stall the browser — so Highlight auto-yields to the fast
// plain textareas for very large output. Everything else (Copy/Export/Restore) is unaffected.
const HL_MAX_CHARS = 250000, HL_MAX_LINES = 4000;
let _hlLargeNotified = false;
function highlightTooLarge(){
  const t = outputArea.value || '';
  if(t.length > HL_MAX_CHARS) return true;
  // cheap line-count estimate without building an array
  let n = 0, i = -1; while((i = t.indexOf('\n', i + 1)) !== -1){ if(++n > HL_MAX_LINES) return true; }
  return false;
}
function refreshHighlight(){
  const out = $('outHighlight'), inp = $('inHighlight');
  if(!out) return;
  // Only show the read-only overlays once there's sanitized output — so with Highlight
  // ON by default the input still starts as an editable box you can paste into.
  const hasOut = !!(outputArea.value && outputArea.value.trim());
  if(!diffMode || !hasOut || highlightTooLarge()){
    out.hidden = true; outputArea.hidden = false;
    if(inp){ inp.hidden = true; rawInput.hidden = false; }
    if(diffMode && hasOut && highlightTooLarge() && !_hlLargeNotified){
      _hlLargeNotified = true; toast('Highlight paused for very large output — everything else works as normal.');
    }
    return;
  }
  if(typeof hideTokenCardNow === 'function') hideTokenCardNow();   // marks are about to be rebuilt
  outputArea.hidden = true; out.hidden = false;
  out.innerHTML = buildOutputHTML(outputArea.value);
  if(inp){ rawInput.hidden = true; inp.hidden = false; inp.innerHTML = buildInputHTML(rawInput.value); }
}
// Cross-highlight: hovering a token in either pane lights up its twin in the other.
function wireCrossHover(pane){
  if(!pane) return;
  pane.addEventListener('mouseover', e=>{
    const mk = e.target.closest('mark'); if(!mk) return;
    const tok = mk.getAttribute('data-token'); if(!tok) return;
    document.querySelectorAll('#inHighlight mark[data-token="'+CSS.escape(tok)+'"], #outHighlight mark[data-token="'+CSS.escape(tok)+'"]').forEach(x=>x.classList.add('xhi'));
  });
  pane.addEventListener('mouseout', e=>{
    const mk = e.target.closest('mark'); if(!mk) return;
    document.querySelectorAll('mark.xhi').forEach(x=>x.classList.remove('xhi'));
  });
}
wireCrossHover($('outHighlight'));
wireCrossHover($('inHighlight'));
$('btnHighlight').addEventListener('click', ()=>{
  diffMode = !diffMode;
  $('btnHighlight').classList.toggle('on', diffMode);
  refreshHighlight();
});
// The LEFT pane is for input: clicking its read-only Highlight overlay reveals the editable
// textarea so you can edit or paste a new batch — without turning Highlight off (the output
// stays highlighted, and the next Sanitize rebuilds the input highlight automatically).
if($('inHighlight')) $('inHighlight').addEventListener('mousedown', ()=>{
  if($('inHighlight').hidden) return;
  const place = panePlace($('inHighlight'));   // keep the reader's place across the swap
  $('inHighlight').hidden = true; rawInput.hidden = false;
  goToPlace(rawInput, place);
  setTimeout(()=>rawInput.focus({ preventScroll: true }), 0);   // focus alone jumps to the caret
});

// ---- Synchronized split-pane scrolling ----
let syncScroll = false;
// Each side of the split shows one pane at a time, and which one keeps changing: Highlight
// swaps the text boxes for read-only overlays, a click on the left overlay swaps it back,
// Find and leak-locate reveal the plain output, Restore has its Formatted view. Panes used to
// be wired in fixed pairs, and a pair only works while both of its panes are the ones on
// screen: any other combination (left box + right overlay, after one click) left Sync dead
// with the button still on, and Sync off/on could not help because it only realigned a pair
// that was hidden. So nothing here is paired: each scroll asks what each side shows right now.
const SYNC_LEFT  = [$('inHighlight'), rawInput].filter(Boolean);
const SYNC_RIGHT = [$('outHighlight'), $('outRestored'), outputArea].filter(Boolean);
const sideOf = el => SYNC_LEFT.includes(el) ? SYNC_LEFT : SYNC_RIGHT;
const shownPane = side => side.find(el => !el.hidden) || side[side.length - 1];
// Echo guard: remember the exact position our own write left a pane at. The next scroll event
// on that pane reads the record and drops it: if the pane is still exactly there, the event
// is the echo of that write; if not, it is a real move. A write that did not move the pane
// fires no event, but its record can only match a pane sitting where we put it, so it cannot
// hide a real scroll later, which is how every earlier version of this guard failed.
const _syncWrote = new WeakMap();
// A place is a fraction of the pane's own range; null means this pane cannot scroll that way.
function panePlace(el){
  const v = el.scrollHeight - el.clientHeight, h = el.scrollWidth - el.clientWidth;
  return { y: v > 0 ? el.scrollTop / v : null, x: h > 0 ? el.scrollLeft / h : null };
}
function goToPlace(el, place){
  if(place.y !== null) el.scrollTop = place.y * (el.scrollHeight - el.clientHeight);
  if(place.x !== null) el.scrollLeft = place.x * (el.scrollWidth - el.clientWidth);
  _syncWrote.set(el, { top: el.scrollTop, left: el.scrollLeft });
}
// Brings the other side to wherever `lead`'s side is showing.
function alignPanes(lead){
  const side = sideOf(lead);
  goToPlace(shownPane(side === SYNC_LEFT ? SYNC_RIGHT : SYNC_LEFT), panePlace(shownPane(side)));
}
function mirrorScroll(src){
  const w = _syncWrote.get(src);
  _syncWrote.delete(src);
  if(w && w.top === src.scrollTop && w.left === src.scrollLeft) return;
  if(syncScroll && src === shownPane(sideOf(src))) alignPanes(src);
}
[...SYNC_LEFT, ...SYNC_RIGHT].forEach(el => el.addEventListener('scroll', ()=> mirrorScroll(el)));
// A pane that comes back from hidden silently returns to the offset it left with, and no
// scroll event says so. So every swap, from any code path, is followed by one alignment in
// the next frame: from the side that did not change, or from the left when both did. Code
// that moves a pane on purpose (Find, locate) names it as the lead.
const _swappedSides = new Set();
let _syncLead = null, _alignQueued = false;
function queueAlign(lead){
  if(lead) _syncLead = lead;
  if(_alignQueued) return;
  _alignQueued = true;
  requestAnimationFrame(()=>{
    _alignQueued = false;
    const onlyLeft = _swappedSides.has(SYNC_LEFT) && !_swappedSides.has(SYNC_RIGHT);
    const from = _syncLead || (onlyLeft ? SYNC_RIGHT[0] : SYNC_LEFT[0]);
    _syncLead = null; _swappedSides.clear();
    if(syncScroll) alignPanes(from);
  });
}
{ const swaps = new MutationObserver(records => {
    records.forEach(r => _swappedSides.add(sideOf(r.target)));
    queueAlign();
  });
  [...SYNC_LEFT, ...SYNC_RIGHT].forEach(el => swaps.observe(el, { attributes: true, attributeFilter: ['hidden'] }));
}
$('btnSync').addEventListener('click', ()=>{
  syncScroll = !syncScroll;
  $('btnSync').classList.toggle('on', syncScroll);
  if(syncScroll) alignPanes(rawInput);
});
// Visible Undo (same stack as Ctrl/⌘+Z) — reverses the last un-redact / un-mask / removal.
if($('btnUndo')) $('btnUndo').addEventListener('click', ()=> undoRemove());

// Highlight and Sync are ON by default — analysts almost always want to see the diff
// and keep the panes aligned. Reflect that in the toggle state on load.
diffMode = true;   $('btnHighlight').classList.add('on');
syncScroll = true; $('btnSync').classList.add('on');

// ---- Word wrap (both panes) ----
let wrapOn = false;
$('btnWrap').addEventListener('click', ()=>{
  wrapOn = !wrapOn;
  $('btnWrap').classList.toggle('on', wrapOn);
  [rawInput, outputArea, $('outHighlight'), $('inHighlight')].forEach(el => el && el.classList.toggle('wrap', wrapOn));
  queueAlign();   // wrapping changes the row count of each side differently
});

// ---- Find (searches whichever pane you last worked in — input or output) ----
let findMatches = [], findIdx = -1, findTarget = null;
rawInput.addEventListener('focus', ()=>{ findTarget = rawInput; });
outputArea.addEventListener('focus', ()=>{ findTarget = outputArea; });
function findPane(){
  // default to output when it has content, else the input
  if(findTarget && findTarget.value !== undefined) return findTarget;
  return (outputArea.value && outputArea.value.trim()) ? outputArea : rawInput;
}
function runFind(){
  const q = $('findInput').value;
  const pane = findPane();
  const hay = pane.value || '';
  findMatches = [];
  if(q){
    const ql = q.toLowerCase(), hl = hay.toLowerCase();
    let i = hl.indexOf(ql);
    while(i !== -1){ findMatches.push(i); i = hl.indexOf(ql, i + Math.max(1, ql.length)); }
  }
  findIdx = findMatches.length ? 0 : -1;
  updateFind(false);   // typing: update count + scroll, but DON'T steal focus from the search box
}
function updateFind(focusPane){
  const c = $('findCount');
  if(!$('findInput').value){ c.textContent=''; return; }
  c.textContent = findMatches.length ? (findIdx+1) + '/' + findMatches.length : '0/0';
  if(findIdx < 0) return;
  const pane = findPane();
  const start = findMatches[findIdx], len = $('findInput').value.length;
  // make sure the target textarea is the visible one (drop its Highlight overlay if needed)
  if(pane === outputArea){ outputArea.hidden = false; if($('outHighlight')) $('outHighlight').hidden = true; }
  else { rawInput.hidden = false; if($('inHighlight')) $('inHighlight').hidden = true; }
  const before = pane.value.slice(0, start).split('\n').length - 1;
  pane.scrollTop = Math.max(0, before * 20 - pane.clientHeight/2);
  queueAlign(pane);
  if(focusPane){ pane.focus(); pane.setSelectionRange(start, start + len); }
}
function stepFind(d){ if(!findMatches.length) return; findIdx = (findIdx + d + findMatches.length) % findMatches.length; updateFind(true); }
$('findInput').addEventListener('input', runFind);
$('findInput').addEventListener('keydown', e=>{ if(e.key==='Enter'){ e.preventDefault(); stepFind(e.shiftKey?-1:1); } });
$('findNext').addEventListener('click', ()=> stepFind(1));
$('findPrev').addEventListener('click', ()=> stepFind(-1));
// Click a highlighted token -> jump to its row in the mapping table.
// ---- Token action menu (click a highlighted token to revert / re-tag / locate) ----
let tmToken = null;
function keysForToken(token){ return [...mapping.entries()].filter(([,v]) => v.token === token).map(([k]) => k); }
function openTokenMenu(token, x, y){
  tmToken = token;
  const menu = $('tokenMenu'); if(!menu) return;
  $('tmTitle').textContent = token;
  menu.hidden = false;
  const w = menu.offsetWidth || 240, h = menu.offsetHeight || 120;
  menu.style.left = Math.max(8, Math.min(x, window.innerWidth - w - 10)) + 'px';
  let top = y + 10; if(top + h > window.innerHeight - 10) top = y - h - 10;
  menu.style.top = Math.max(8, top) + 'px';
}
function closeTokenMenu(){ const m = $('tokenMenu'); if(m) m.hidden = true; tmToken = null; }
function tmLocate(){
  const token = tmToken; closeTokenMenu(); if(!token) return;
  catFilter = null; $('mapFilter').value = token; showBottomTab('mapping'); renderTable(token); buildDetectSummary();
  const wrap = document.querySelector('.maptable-wrap'); if(wrap) wrap.scrollIntoView({behavior:'smooth', block:'nearest'});
  const row = [...mapBody.querySelectorAll('tr')].find(r => r.querySelector('.token') && r.querySelector('.token').textContent === token);
  if(row){ row.classList.remove('flash'); void row.offsetWidth; row.classList.add('flash'); }
}
function tmUnmask(){
  const token = tmToken, keys = keysForToken(token); closeTokenMenu();
  if(!keys.length) return;
  keys.forEach(k => { const info = mapping.get(k); undoStack.push({ key:k, info }); mapping.delete(k); ignoreSet.add(k); });
  refreshAfterMappingChange();
  toast('Un-masked ' + token + ' — its value is shown again. Ctrl+Z to undo.');
}
function tmRetag(newPrefix){
  const token = tmToken, keys = keysForToken(token); closeTokenMenu();
  if(!keys.length) return;
  keys.forEach(k => {
    const info = mapping.get(k); const orig = (info && info.displayOriginal) || k;
    mapping.delete(k);
    upsertWatchTerm(orig, newPrefix, false);
  });
  $('optCustom').checked = true;
  renderWatch();
  refreshAfterMappingChange();
  toast('Re-tagged ' + token + ' as ' + newPrefix + '.');
}
$('outHighlight').addEventListener('click', (e)=>{
  const mk = e.target.closest('mark'); if(!mk) return;
  openTokenMenu(mk.getAttribute('data-token') || mk.textContent, e.clientX, e.clientY);
});
$('tokenMenu').addEventListener('click', (e)=>{
  const act = e.target.closest('[data-act]'); const recat = e.target.closest('[data-recat]');
  if(act){ if(act.getAttribute('data-act')==='find') tmLocate(); else if(act.getAttribute('data-act')==='unmask') tmUnmask(); }
  else if(recat){ tmRetag(recat.getAttribute('data-recat')); }
});
document.addEventListener('mousedown', e=>{
  const m = $('tokenMenu');
  if(m && !m.hidden && !m.contains(e.target) && !(e.target.closest && e.target.closest('#outHighlight mark'))) closeTokenMenu();
});

// ---- Token hover-inspection card (Highlight mode) ----
const SCOPE_LABEL = {
  IP:'IPv4', IP_INT:'IPv4 · Internal (RFC1918)', IP_EXT:'IPv4 · External',
  IP6_INT:'IPv6 · Internal', IP6_EXT:'IPv6 · External',
  SECRET:'Secret / API key · high entropy', CARD:'Payment card', SSN:'SSN', IBAN:'IBAN',
  HOST:'Hostname', USER:'User / account', NAME:'Person name', PHONE:'Phone number',
  GUID:'GUID / UUID', SID:'Windows SID', DOMAIN:'Domain (FQDN)', MAC:'MAC address',
  CLOUD:'Cloud resource ID', ORG:'Organization', ADDRESS:'Street address', ZIP:'Postal code', DATE:'Date',
  DEPT:'Department', TITLE:'Job title', DESC:'Description'
};
const SECRET_PREFIXES = new Set(['SECRET','CARD','SSN','IBAN','TOKEN']);
let tcToken = null, tcReveal = false, tcHideT = null;
function tcInfoFor(token){
  const keys = (typeof keysForToken === 'function') ? keysForToken(token) : [];
  if(!keys.length) return null;
  const info = mapping.get(keys[0]); if(!info) return null;
  return { orig: info.displayOriginal || keys[0], category: info.category, prefix: info.prefix };
}
function renderTcOrig(){
  const card = $('tokenCard'); const secret = card.dataset.secret === '1';
  $('tcOrig').textContent = (secret && !tcReveal) ? '••••••••' : (card.dataset.orig || '');
}
function showTokenCard(mark){
  const token = mark.getAttribute('data-token') || mark.textContent;
  const info = tcInfoFor(token); if(!info) return;
  clearTimeout(tcHideT);
  tcToken = token; tcReveal = false;
  const card = $('tokenCard'), secret = SECRET_PREFIXES.has(info.prefix);
  $('tcToken').textContent = token;
  $('tcCat').textContent = SCOPE_LABEL[info.prefix] || info.category || info.prefix;
  card.dataset.orig = info.orig; card.dataset.secret = secret ? '1' : '';
  renderTcOrig();
  const eye = $('tcEye'); eye.hidden = !secret; eye.innerHTML = '<svg class="ico" aria-hidden="true"><use href="#i-eye"/></svg>';
  card.hidden = false;
  const r = mark.getBoundingClientRect(), w = card.offsetWidth || 240, h = card.offsetHeight || 110;
  let left = Math.max(8, Math.min(r.left, window.innerWidth - w - 10));
  let top = r.bottom + 8; if(top + h > window.innerHeight - 8) top = r.top - h - 8;
  card.style.left = left + 'px'; card.style.top = Math.max(8, top) + 'px';
}
function hideTokenCardSoon(){ clearTimeout(tcHideT); tcHideT = setTimeout(()=>{ $('tokenCard').hidden = true; tcToken = null; }, 180); }
// Immediate hide — used when the content under the card moves (scroll) or is rebuilt
// (re-sanitize), so the fixed-position card can never end up floating over unrelated
// text still pointing at a token that has scrolled away.
function hideTokenCardNow(){ clearTimeout(tcHideT); const c = $('tokenCard'); if(c){ c.hidden = true; } tcToken = null; }
function bindTokenHover(pane){
  if(!pane) return;
  pane.addEventListener('mouseover', e=>{ const mk = e.target.closest('mark'); if(mk) showTokenCard(mk); });
  pane.addEventListener('mouseout', e=>{ if(e.target.closest('mark')) hideTokenCardSoon(); });
}
bindTokenHover($('outHighlight')); bindTokenHover($('inHighlight'));
// Dismiss the hover card the instant the content beneath it moves, so it never lingers
// as a stale overlay over the wrong line.
[$('outHighlight'), $('inHighlight')].forEach(p => p && p.addEventListener('scroll', hideTokenCardNow, {passive:true}));
window.addEventListener('resize', hideTokenCardNow);
{ const card = $('tokenCard');
  card.addEventListener('mouseenter', ()=> clearTimeout(tcHideT));
  card.addEventListener('mouseleave', hideTokenCardSoon);
  $('tcEye').addEventListener('click', ()=>{ tcReveal = !tcReveal; renderTcOrig(); $('tcEye').innerHTML = tcReveal ? '<svg class="ico" aria-hidden="true"><use href="#i-eye-off"/></svg>' : '<svg class="ico" aria-hidden="true"><use href="#i-eye"/></svg>'; });
  $('tcKeep').addEventListener('click', ()=>{ const t = tcToken; card.hidden = true; if(t) keepOriginal(t); });
}
function keepOriginal(token){
  const keys = (typeof keysForToken === 'function') ? keysForToken(token) : [];
  if(!keys.length) return;
  const info = mapping.get(keys[0]); const val = (info && (info.displayOriginal || keys[0])) || token;
  const ta = $('allowList');
  if(ta){
    const cur = ta.value.replace(/\s+$/,''); const lines = cur ? cur.split(/\r?\n/) : [];
    if(!lines.some(l => l.trim().toLowerCase() === String(val).toLowerCase())){ ta.value = (cur ? cur + '\n' : '') + val; sessionAllowAdds.add(String(val).trim().toLowerCase()); }
    try{ saveConfig(); }catch(e){}
  }
  keys.forEach(k => { const i = mapping.get(k); if(i){ undoStack.push({ key:k, info:i }); mapping.delete(k); } ignoreSet.add(k); });
  refreshAfterMappingChange();
  const shown = String(val).length > 26 ? String(val).slice(0,26) + '…' : val;
  toast('Keeping “' + shown + '” — added to allowlist. Ctrl+Z to undo.', true);
}

// One-shot: read clipboard → sanitize → copy the result back. Bound to Cmd/Ctrl+Shift+V.
async function pasteSanitizeCopy(){
  let txt;
  try{ txt = await navigator.clipboard.readText(); }
  catch(e){ toast('Clipboard read blocked — paste into the box manually, then press ⌘/Ctrl+Enter.'); return; }
  if(!txt || !txt.trim()){ toast('Clipboard is empty — copy some logs first.'); return; }
  if(appMode === 'restore'){ document.querySelector('[data-mode="sanitize"]').click(); }
  rawInput.value = txt;
  runSanitize();
  try{
    await navigator.clipboard.writeText(exportText());
    toast('Pasted, sanitized and copied back to your clipboard.', true);
  }catch(e){
    toast('Sanitized — but couldn’t write to clipboard. Click “Copy Sanitized Logs”.');
  }
}

// One-shot: read clipboard → restore tokens → copy the result back. Bound to Cmd/Ctrl+Shift+O.
// Mirrors pasteSanitizeCopy() for the reverse direction (an AI's tokenized reply → real values).
async function pasteRestoreCopy(){
  let txt;
  try{ txt = await navigator.clipboard.readText(); }
  catch(e){ toast('Clipboard read blocked — paste into the box manually, then press ⌘/Ctrl+Enter.'); return; }
  if(!txt || !txt.trim()){ toast('Clipboard is empty — copy the AI’s reply first.'); return; }
  if(mapping.size === 0){ toast('No mapping in this session — sanitize a log or Import a mapping first.'); return; }
  if(appMode === 'sanitize'){ document.querySelector('[data-mode="restore"]').click(); }
  rawInput.value = txt;
  runRestore();
  try{
    await navigator.clipboard.writeText(exportText());
    toast('Pasted, restored and copied back to your clipboard.', true);
  }catch(e){
    toast('Restored — but couldn’t write to clipboard. Click “Copy”.');
  }
}

// ---- Chrome extension: process a right-click "Sanitize & Copy" selection ----
function inExtension(){ return typeof chrome !== 'undefined' && chrome.storage && (chrome.storage.session || chrome.storage.local) && chrome.runtime && chrome.runtime.id; }
function pendingStore(){ return (typeof chrome!=='undefined' && chrome.storage) ? (chrome.storage.session || chrome.storage.local) : null; }
function readPending(){ return new Promise(res=>{ const s=pendingStore(); if(!s) return res({}); try{ s.get(['pendingSelection','pendingSelectionAt'], res); }catch(e){ res({}); } }); }
function clearPending(){ const s=pendingStore(); if(s){ try{ s.remove(['pendingSelection','pendingSelectionAt']); }catch(e){} } }
function categorySummary(){
  const label={SECRET:'secrets',CARD:'secrets',SSN:'secrets',IP:'IPs',IP_INT:'IPs',IP_EXT:'IPs',IP6_INT:'IPs',IP6_EXT:'IPs',HOST:'hosts',USER:'users',NAME:'names',GUID:'GUIDs',SID:'SIDs',DOMAIN:'domains',MAC:'domains',CLOUD:'cloud IDs',ORG:'orgs',DEPT:'profile fields',TITLE:'profile fields',DESC:'profile fields'};
  const names=[], seen=new Set();
  for(const v of mapping.values()){ const l=label[v.prefix]; if(l&&!seen.has(l)){ seen.add(l); names.push(l); } if(names.length>=3) break; }
  return names.join(', ');
}
async function handlePendingSelection(){
  if(!inExtension()) return;
  const got = await readPending();
  const sel = got && got.pendingSelection;
  if(!sel || !String(sel).trim()) return;
  if(got.pendingSelectionAt && (Date.now() - got.pendingSelectionAt) > 120000){ clearPending(); return; }
  clearPending();
  if(appMode === 'restore'){ const s = document.querySelector('[data-mode="sanitize"]'); if(s) s.click(); }
  rawInput.value = String(sel);
  updateLineCounts(); updateEmptyState();
  runSanitize();
  if(typeof setMobileTab === 'function') setMobileTab('output');
  let copied = false;
  try{ await navigator.clipboard.writeText(exportText()); copied = true; }catch(e){}
  const n = mapping.size, summary = categorySummary();
  try{ chrome.runtime.sendMessage({ type:'ds-notify', count:n, summary }); }catch(e){}
  toast(copied ? `Sanitized ${n} value${n===1?'':'s'} from the page — copied to clipboard.`
              : `Sanitized ${n} value${n===1?'':'s'} — click Copy Sanitized.`, true);
}
if(inExtension()){
  handlePendingSelection();
  try{ chrome.storage.onChanged.addListener((changes, area)=>{
    if((area==='session' || area==='local') && changes.pendingSelection && changes.pendingSelection.newValue) handlePendingSelection();
  }); }catch(e){}
}

// ---- Narrow / side-panel responsive controls (single-pane tabs, drawer, overflow) ----
function isNarrow(){ try{ return window.matchMedia('(max-width:520px)').matches; }catch(e){ return false; } }
function setMobileTab(which){
  const out = which === 'output';
  document.body.classList.toggle('mtab-output', out);
  document.body.classList.toggle('mtab-input', !out);
  document.querySelectorAll('#mtTabs .mt-tab').forEach(b=> b.classList.toggle('active', b.getAttribute('data-mtab') === which));
}
setMobileTab('input');
{ const t = $('mtTabs'); if(t) t.addEventListener('click', e=>{ const b = e.target.closest('.mt-tab'); if(b) setMobileTab(b.getAttribute('data-mtab')); }); }
{ const pb = $('btnPasteSan'); if(pb) pb.addEventListener('click', async ()=>{ await pasteSanitizeCopy(); setMobileTab('output'); }); }
// overflow menu (collapsed header tools)
{ const ov = $('btnOverflow'); if(ov) ov.addEventListener('click', e=>{ e.stopPropagation(); document.body.classList.toggle('hdr-open'); }); }
document.addEventListener('click', e=>{ if(document.body.classList.contains('hdr-open') && !e.target.closest('#hdrTools') && !e.target.closest('#btnOverflow')) document.body.classList.remove('hdr-open'); });
// mappings drawer
function setMapDrawer(open){ document.body.classList.toggle('map-open', !!open); const mb = $('mapBar'); if(mb) mb.setAttribute('aria-expanded', open ? 'true' : 'false'); }
function syncMapBar(){ const c = $('mapBarCount'), m = $('mapCount'); if(c && m) c.textContent = m.textContent; }
{ const mb = $('mapBar'); if(mb) mb.addEventListener('click', ()=> setMapDrawer(!document.body.classList.contains('map-open'))); }
{ const sc = $('mapScrim'); if(sc) sc.addEventListener('click', ()=> setMapDrawer(false)); }
document.addEventListener('keydown', e=>{ if(e.key === 'Escape'){ if(document.body.classList.contains('map-open')) setMapDrawer(false); document.body.classList.remove('hdr-open'); } });

// Dim Copy/Export while there's nothing to act on (avoids a prominent no-op button).
function updateOutputButtons(){
  const has = !!(outputArea.value && outputArea.value.trim());
  ['btnCopy','btnExport'].forEach(id => { const b = $(id); if(b) b.disabled = !has; });
  // Review controls only make sense once there's output — reveal them then.
  ['btnSync','btnWrap','btnHighlight'].forEach(id => { const b = $(id); if(b) b.hidden = !has; });
  // Find stays available even before sanitizing, so you can search the raw input too.
  const ub = $('btnUndo'); if(ub) ub.hidden = !undoStack.length;
}

// Build the text to hand off — optionally prefixed with an AI prompt header that
// tells the model these are stable placeholder tokens to preserve.
// ---- Attribution signature (a truthful one-line note, not a tracker) ----
//   Free        → always on (light growth loop), in both Sanitize and Restore output
//   Trial       → on by default, can be switched off in Options
//   Paid Pro    → OFF by default, can be switched on
const ATTRIB_PREF_KEY = 'sanitizer_attribution_v1';   // 'on' | 'off' — the Pro/trial user's explicit choice
const SIG_SANITIZED = '[Context: entities tokenized for privacy via datasanitizer.app — tokens are deterministic and reversible.]';
const SIG_RESTORED  = '— Sanitized & restored locally via datasanitizer.app';
function attributionOn(){
  if(!freeUnlimited()) return true;
  let pref = null; try{ pref = localStorage.getItem(ATTRIB_PREF_KEY); }catch(e){}
  if(pref === 'on') return true;
  if(pref === 'off') return false;
  return !(license && license.valid);                 // default: paid Pro off, trial on
}
function syncAttributionToggle(){
  const ca = $('chkAttribution'); if(!ca) return;
  ca.disabled = !freeUnlimited();
  ca.checked = attributionOn();
}
function exportText(){
  const body = outputArea.value;
  if(!body.trim()) return body;
  // Restore output is the final, real-value text — no AI header, just the short signature.
  if(appMode === 'restore') return attributionOn() ? body.replace(/\s+$/, '') + '\n\n' + SIG_RESTORED : body;
  // The prompt header is guidance for the AI you paste INTO — sanitized output only.
  if(appMode === 'sanitize' && $('chkPromptHeader') && $('chkPromptHeader').checked){
    const footer = attributionOn() ? '\n\n' + SIG_SANITIZED : '';
    return 'The following logs have been sanitized: real values were replaced with '
      + 'consistent placeholder tokens (e.g. HOST_01, USER_01, IP_INT_01, SECRET_01). '
      + 'Each token is a stable identifier — the same token always refers to the same '
      + 'original value. Keep these tokens unchanged in your analysis and reference them '
      + 'by name; do not invent real values for them.\n\n----- SANITIZED LOGS -----\n' + body
      + footer;
  }
  return body;
}
// Flip the Copy button's label to "Copied ✓" for a moment so the action self-confirms.
function flashCopied(){
  const lbl = $('btnCopyLabel'); if(!lbl) return;
  if(lbl.dataset.orig == null) lbl.dataset.orig = lbl.textContent;
  lbl.textContent = 'Copied ✓';
  pulseButton($('btnCopy'), 'did-ok');
  clearTimeout(flashCopied._t);
  flashCopied._t = setTimeout(()=>{ if(lbl.dataset.orig != null){ lbl.textContent = lbl.dataset.orig; } }, 1300);
}
$('btnCopy').addEventListener('click', async ()=>{
  if(!outputArea.value){ toast('Nothing to copy — run the sanitizer first.'); return; }
  const txt = exportText();
  // The exact moment someone is about to leave with sanitized text is the moment to
  // point at Restore — but only until they've actually completed the round trip once;
  // after that they know, and repeating it on every copy would just be noise.
  let restoreLearned = true; try{ restoreLearned = localStorage.getItem(RESTORE_USED_KEY) === '1'; }catch(e){}
  const restoreHint = (appMode === 'sanitize' && !restoreLearned) ? ' Paste the AI\'s reply into Restore to get the real values back.' : '';
  function afterCopy(){
    flashCopied();
    if(restoreHint){
      const restoreBtn = document.querySelector('#modeSeg button[data-mode="restore"]');
      if(restoreBtn) pulseButton(restoreBtn, 'nudge');
    }
  }
  try{
    await navigator.clipboard.writeText(txt);
    toast('Sanitized logs copied to clipboard.' + restoreHint, true); afterCopy();
  }catch(e){
    // fallback for file:// where clipboard API may be restricted
    const tmp = document.createElement('textarea'); tmp.value = txt;
    tmp.style.position='fixed'; tmp.style.opacity='0'; document.body.appendChild(tmp);
    tmp.select(); const ok = document.execCommand('copy'); document.body.removeChild(tmp);
    if(ok){ toast('Sanitized logs copied to clipboard.' + restoreHint, true); afterCopy(); }
    else toast('Copy failed — select text manually (Cmd+A, Cmd+C).');
  }
});

$('btnExport').addEventListener('click', ()=>{
  if(!outputArea.value){ toast('Nothing to export — run the sanitizer first.'); return; }
  const stamp = new Date().toISOString().slice(0,19).replace(/[:T]/g,'-');
  download('sanitized-logs-' + stamp + '.txt', exportText(), 'text/plain');
  toast('Sanitized logs downloaded.');
});

$('btnJson').addEventListener('click', ()=>{
  if(mapping.size===0){ toast('No mappings to export — run the sanitizer first.'); return; }
  download('deidentification-mapping.json', buildJson(), 'application/json');
  toast('Mapping exported as JSON.');
});
$('btnCsv').addEventListener('click', ()=>{
  if(mapping.size===0){ toast('No mappings to export — run the sanitizer first.'); return; }
  download('deidentification-mapping.csv', buildCsv(), 'text/csv');
  toast('Mapping exported as CSV.');
});

$('mapFilter').addEventListener('input', e=>{ if(catFilter){ catFilter = null; buildDetectSummary(); } renderTable(e.target.value); });
// Empty input ⇒ empty output, instantly (select-all + delete, cut, backspace…). The token
// mapping is untouched; only the now-stale right pane and its warnings are reset.
function syncEmptyInput(){
  clearTimeout(_autoT);
  outputArea.value = '';
  const lb = $('leakBanner'); if(lb){ lb.hidden = true; lb.innerHTML = ''; }
  try{ hideSelPopup(); hideTokenCardNow(); closeTokenMenu(); }catch(e){}
  refreshHighlight(); updateOutputButtons();
}
rawInput.addEventListener('input', ()=>{
  if(!rawInput.value.trim() && outputArea.value) syncEmptyInput();
  updateLineCounts(); updateEmptyState();
});

// ---- Quick-sanitize: select text in the raw input, pick a category ----
const selPopup = $('selPopup');
let selText = '';

function hideSelPopup(){ selPopup.hidden = true; selText = ''; const w=$('spWildcard'); if(w) w.checked=false; }

function showSelPopup(x, y){
  selPopup.hidden = false;
  // clamp within the viewport
  const w = selPopup.offsetWidth || 260, h = selPopup.offsetHeight || 70;
  let left = Math.min(x, window.innerWidth  - w - 10);
  let top  = y + 12;
  if(top + h > window.innerHeight - 10) top = y - h - 12;   // flip above if no room below
  selPopup.style.left = Math.max(10, left) + 'px';
  selPopup.style.top  = Math.max(10, top)  + 'px';
}

function onSelectFrom(el, e){
  // let the selection settle before reading it
  setTimeout(()=>{
    const s = el.selectionStart, en = el.selectionEnd;
    if(s == null || s === en){ hideSelPopup(); return; }
    const raw = el.value.slice(s, en).trim();
    if(appMode !== 'sanitize' || !raw || raw.length < 2 || raw.length > 200){ hideSelPopup(); return; }
    selText = raw;
    showSelPopup(e.clientX, e.clientY);
  }, 0);
}
// Works in BOTH the raw input and the sanitized output (catch a leaked value there).
[rawInput, outputArea].forEach(el=>{
  el.addEventListener('mouseup',  e=> onSelectFrom(el, e));
  el.addEventListener('dblclick', e=> onSelectFrom(el, e));
});
// Also works in the Highlight (diff) pane, which is a <pre>, not a textarea.
const _hlPane = $('outHighlight');
if(_hlPane){
  const onHlSelect = (e)=> setTimeout(()=>{
    const sel = window.getSelection();
    const raw = sel ? sel.toString().trim() : '';
    if(appMode !== 'sanitize' || !raw || raw.length < 2 || raw.length > 200){ hideSelPopup(); return; }
    selText = raw;
    showSelPopup(e.clientX, e.clientY);
  }, 0);
  _hlPane.addEventListener('mouseup',  onHlSelect);
  _hlPane.addEventListener('dblclick', onHlSelect);
}

// ---- Watch List helpers ----
// Is this term acceptable as a watch term? Rejects system-reserved tokens (USER_05, HOST_XX,
// IP_INT_02 …) and text that still contains tokens, with a clear message instead of a silent
// no-op or an engine that keeps chasing its own output.
function reservedTermMessage(term){
  markPrefixesDirty();
  if(isReservedToken(term)) return '“' + term + '” is a system token — tokens can’t be added to the Watch List.';
  if(containsToken(term)) return 'That selection contains tokens (e.g. USER_05) — select only the original text.';
  return '';
}
// Turn tokens inside a snippet back into their originals ("DOMAIN_02\\USER_05" → "CONTOSO\\jdoe").
function detokenize(text){
  const rev = buildRestoreMap(); if(!rev.size) return text;
  return String(text).replace(restoreRegex(rev), t => rev.get(t.toUpperCase()) || t);
}
// Add or UPDATE a watch term. If the term already exists (any category, with or without *),
// its line is replaced — so re-assigning a category actually takes effect.
function upsertWatchTerm(term, prefix, wildcard){
  const ta = $('customTerms');
  const low = term.trim().toLowerCase();
  const kept = ta.value.split(/\r\n|\r|\n/).filter(l => {
    const t = l.trim(); if(!t) return false;
    const eq = t.lastIndexOf('=');
    return (eq > 0 ? t.slice(0, eq) : t).trim().replace(/\*$/, '').trim().toLowerCase() !== low;
  });
  kept.push((wildcard ? term + '*' : term) + ' = ' + prefix);
  ta.value = kept.join('\n');
  markPrefixesDirty();
}
// Forget any token already minted for this value, so a NEW category gets a fresh token on
// the immediate re-run instead of the old one being reused from the mapping.
function forgetValue(term, wildcard){
  const low = term.toLowerCase();
  for(const k of [...mapping.keys()]){
    if(k === low || (wildcard && k.startsWith(low))) mapping.delete(k);
  }
  ignoreSet.delete(low);
  const al = $('allowList');
  if(al && al.value){
    const before = al.value;
    al.value = before.split(/\r\n|\r|\n/).filter(l => l.trim().toLowerCase() !== low).join('\n');
    if(al.value !== before){ sessionAllowAdds.delete(low); rebuildAllowSet(); }
  }
}

// Apply a manual category from the selection menu: add/update "<selection> = PREFIX" in the
// Watch List and re-run the engine IMMEDIATELY — no extra click on Sanitize.
function manualSanitize(prefix){
  let term = selText.trim();
  hideSelPopup();
  if(!term) return;
  // Selected an existing token in the output? Re-tag the value behind it instead.
  const asTok = term.replace(/\$$/, '').toUpperCase();
  if(isReservedToken(term) && keysForToken(asTok).length){
    tmToken = asTok; tmRetag(prefix); return;
  }
  if(containsToken(term)) term = detokenize(term).trim();
  const bad = reservedTermMessage(term);
  if(bad){ toast(bad); return; }
  const wild = $('spWildcard') && $('spWildcard').checked;
  const exists = watchTermExists(term);
  if(!exists && !isPro && watchTermCount() >= FREE_WATCH_MAX){ openUpgrade('watchlist'); return; }
  upsertWatchTerm(term, prefix, wild);
  forgetValue(term, wild);
  $('optCustom').checked = true;   // make sure custom terms are applied
  renderWatch();
  const shown = term.length > 28 ? term.slice(0,28) + '…' : term;
  if(appMode !== 'sanitize' || !rawInput.value.trim()){
    try{ saveConfig(); }catch(e){}
    toast('Added "' + shown + '" to the Watch List as ' + prefix + ' — it applies on the next sanitize.');
    return;
  }
  runSanitize();
  toast('Sanitized "' + shown + '"' + (wild?' (whole identifier)':'') + ' as ' + prefix + (exists ? ' — category updated.' : '. Added to Watch List.'), true);
}

// Add the current selection to the allowlist (never redact) straight from the popup.
function manualAllow(){
  let term = selText.trim();
  hideSelPopup();
  if(!term) return;
  const asTok = term.replace(/\$$/, '').toUpperCase();
  if(isReservedToken(term) && keysForToken(asTok).length){ keepOriginal(asTok); return; }
  if(containsToken(term)) term = detokenize(term).trim();
  const bad = reservedTermMessage(term);
  if(bad){ toast(bad); return; }
  const ta = $('allowList');
  if(ta){
    const lines = ta.value.split(/\r\n|\r|\n/).map(l=>l.trim().toLowerCase());
    if(!lines.includes(term.toLowerCase())){
      ta.value = (ta.value.trim() ? ta.value.replace(/\s+$/,'') + '\n' : '') + term;
      sessionAllowAdds.add(term.toLowerCase());
    }
  }
  mapping.delete(term.toLowerCase());   // drop any existing token for it
  try{ saveConfig(); }catch(e){}
  if(appMode === 'sanitize' && rawInput.value.trim()) runSanitize(); else refreshAfterMappingChange();
  const shown = term.length > 28 ? term.slice(0,28) + '…' : term;
  toast('“' + shown + '” added to the allowlist — it will never be redacted.');
}

// ---- Bottom-panel tabs + Watch List (editable list of terms to always redact) ----
function showBottomTab(which){
  const tabs = ['mapping','watch','history'];
  if(!tabs.includes(which)) which = 'mapping';
  $('tabMapping').classList.toggle('active', which==='mapping');
  $('tabWatch').classList.toggle('active', which==='watch');
  $('tabHistory').classList.toggle('active', which==='history');
  $('mapControls').hidden   = which!=='mapping';
  $('watchControls').hidden = which!=='watch';
  $('historyControls').hidden = which!=='history';
  $('mappingView').hidden   = which!=='mapping';
  $('watchView').hidden     = which!=='watch';
  $('historyView').hidden   = which!=='history';
  if(which==='watch'){ renderWatch(); $('watchInput').focus(); }
  if(which==='history'){ renderHistory(); }
}
$('tabMapping').addEventListener('click', ()=> showBottomTab('mapping'));
$('tabWatch').addEventListener('click', ()=> showBottomTab('watch'));
$('tabHistory').addEventListener('click', ()=> showBottomTab('history'));

// Render the watch list from the (shared) custom-terms store.
function renderWatch(){
  const terms = parseCustomTerms($('customTerms').value);
  const body = $('watchBody');
  body.innerHTML = '';
  $('watchCount').textContent = terms.length;
  if(!terms.length){
    body.innerHTML = '<tr class="empty-row"><td colspan="3">No watch terms yet — add words/phrases above, or select text in the logs to add them here.</td></tr>';
    return;
  }
  const frag = document.createDocumentFragment();
  for(const {term, prefix, label} of terms){
    const tr = document.createElement('tr');
    const td1 = document.createElement('td'); td1.className='orig'; td1.textContent = term;
    const td2 = document.createElement('td'); td2.className='wcat';
    // Category menu per row: picking a new category re-sanitizes right away.
    const sel = document.createElement('select'); sel.className = 'wcat-sel cat ' + cssForPrefix(prefix);
    sel.title = label + ' — change the category';
    const opts = [...document.querySelectorAll('#watchCat option')].map(o => [o.value, o.textContent]);
    if(!opts.some(([v]) => v === prefix)) opts.unshift([prefix, label]);
    for(const [v, txt] of opts){ const o = document.createElement('option'); o.value = v; o.textContent = txt; if(v === prefix) o.selected = true; sel.appendChild(o); }
    sel.addEventListener('change', ()=> setWatchTermCategory(term, sel.value));
    td2.appendChild(sel);
    const td3 = document.createElement('td'); td3.className='wdel';
    const x = document.createElement('button'); x.className='row-x'; x.textContent='✕'; x.title='Remove from watch list';
    x.addEventListener('click', ()=> removeWatchTerm(term));
    td3.appendChild(x);
    tr.append(td1, td2, td3);
    frag.appendChild(tr);
  }
  body.appendChild(frag);
}

function watchTermExists(term){
  return parseCustomTerms($('customTerms').value).some(t => t.term.toLowerCase() === term.toLowerCase());
}
function watchTermCount(){ return parseCustomTerms($('customTerms').value).length; }

function addWatchTerm(term, prefix){
  term = term.trim();
  if(!term) return;
  let wild = false;
  if(term.endsWith('*')){ wild = true; term = term.slice(0, -1).trim(); if(!term) return; }
  const bad = reservedTermMessage(term);
  if(bad){ toast(bad); return; }
  const existing = parseCustomTerms($('customTerms').value).find(t => t.term.toLowerCase() === term.toLowerCase());
  if(existing && existing.prefix === prefix && existing.wildcard === wild){ toast('"' + term + '" is already in the watch list.'); return; }
  if(!existing && !isPro && watchTermCount() >= FREE_WATCH_MAX){ openUpgrade('watchlist'); return; }
  upsertWatchTerm(term, prefix, wild);
  forgetValue(term, wild);
  $('optCustom').checked = true;
  renderWatch();
  if(appMode === 'sanitize' && rawInput.value.trim()) runSanitize();
  toast((existing ? 'Updated "' : 'Added "') + (term.length>28?term.slice(0,28)+'…':term) + '" in the watch list as ' + prefix + '.');
}
// Change the category of an existing watch term from its row menu — re-runs immediately.
function setWatchTermCategory(term, prefix){
  const t = parseCustomTerms($('customTerms').value).find(x => x.term.toLowerCase() === term.toLowerCase());
  if(!t || t.prefix === prefix) return;
  upsertWatchTerm(t.term, prefix, t.wildcard);
  forgetValue(t.term, t.wildcard);
  $('optCustom').checked = true;
  renderWatch();
  if(appMode === 'sanitize' && rawInput.value.trim()) runSanitize();
  toast('"' + (t.term.length>28?t.term.slice(0,28)+'…':t.term) + '" is now ' + prefix + '.', true);
}

function removeWatchTerm(term){
  const ta = $('customTerms');
  const kept = ta.value.split(/\r\n|\r|\n/).filter(l=>{
    const s = l.trim();
    if(!s) return false;
    const eq = s.lastIndexOf('=');
    const t = (eq > 0 ? s.slice(0, eq) : s).trim().toLowerCase();
    return t !== term.toLowerCase();
  });
  ta.value = kept.join('\n');
  renderWatch();
  if(rawInput.value.trim()) runSanitize();
}

$('btnWatchAdd').addEventListener('click', ()=>{
  const v = $('watchInput').value.trim();
  if(!v){ toast('Type a word or phrase first.'); return; }
  addWatchTerm(v, $('watchCat').value);
  $('watchInput').value = '';
  $('watchInput').focus();
});
$('watchInput').addEventListener('keydown', e=>{
  if(e.key === 'Enter'){ e.preventDefault(); $('btnWatchAdd').click(); }
});

selPopup.querySelectorAll('button[data-prefix]').forEach(b=>{
  b.addEventListener('click', ()=> manualSanitize(b.getAttribute('data-prefix')));
});
if($('spAllow')) $('spAllow').addEventListener('click', manualAllow);
// keep the selection/popup alive when clicking a popup button
selPopup.addEventListener('mousedown', e=> e.preventDefault());
// click anywhere else closes the popup
document.addEventListener('mousedown', e=>{
  if(!selPopup.hidden && !selPopup.contains(e.target) && e.target !== rawInput && e.target !== outputArea && e.target !== $('outHighlight') && !($('outHighlight') && $('outHighlight').contains(e.target))) hideSelPopup();
});
window.addEventListener('scroll', ()=>{ if(!selPopup.hidden) hideSelPopup(); }, true);

// custom-terms panel show/hide
const customPanel = $('customPanel');
const customToggleBtn = $('btnCustomToggle');
function setCustomPanel(open){
  customPanel.hidden = !open;
  customToggleBtn.classList.toggle('pill-on', open);
  if(open){ setOptionsPanel(false); }   // only one floating panel at a time
}
customToggleBtn.addEventListener('click', ()=> setCustomPanel(customPanel.hidden));
$('btnCustomClose').addEventListener('click', ()=> setCustomPanel(false));

// options panel show/hide + All/None
const optionsPanel = $('optionsPanel');
const optionsToggleBtn = $('btnOptionsToggle');
const OPT_IDS = ['optSecret','optEntropy','optCloud','optIpInt','optIpExt','optGuid','optMac','optSid','optEmail','optFqdn','optDomainUser','optHost','optFields','optCompany','optCustom','optName','optAddress','optDate','optZip'];
// Live "N of M detectors on" readout in the options panel, plus the AI-Safe "recommended"
// affordance — so the panel reads as a considered product, not a bare checkbox list.
function updateOptMeta(){
  const cnt = $('optCount'); if(!cnt) return;
  const on = OPT_IDS.filter(id => { const el = $(id); return el && el.checked; }).length;
  const total = OPT_IDS.length;
  const rec = $('profileSelect') && $('profileSelect').value === 'aisafe';
  cnt.textContent = rec ? `${on} of ${total} detectors on · AI Safe` : `${on} of ${total} detectors on`;
  cnt.classList.toggle('rec', !!rec);
  const sel = $('profileSelect'); if(sel) sel.classList.toggle('recommended', !!rec);
}
function setOptionsPanel(open){
  optionsPanel.hidden = !open;
  optionsToggleBtn.classList.toggle('pill-on-blue', open);
  if(open){ setCustomPanel(false); }   // only one floating panel at a time
}
optionsToggleBtn.addEventListener('click', ()=> setOptionsPanel(optionsPanel.hidden));
$('btnOptClose').addEventListener('click', ()=> setOptionsPanel(false));
$('btnOptAll').addEventListener('click', ()=>{ OPT_IDS.forEach(id=>$(id).checked=true); $('profileSelect').value=''; updateOptMeta(); saveConfig(); autoSanitize(); toast('All categories enabled.'); });
$('btnOptNone').addEventListener('click', ()=>{ OPT_IDS.forEach(id=>$(id).checked=false); $('profileSelect').value=''; updateOptMeta(); saveConfig(); autoSanitize(); toast('All categories disabled.'); });

// ---- Detection presets ----
// Each profile is the set of option ids to ENABLE; everything else is disabled.
const PROFILES = {
  balanced: ['optSecret','optEntropy','optCloud','optIpInt','optGuid','optMac','optSid','optEmail','optFqdn','optDomainUser','optHost','optFields','optCompany','optCustom'],
  // Strict = every technical identifier incl. external IPs, but NOT document PII
  // (names/addresses/dates/postal) — those would redact log timestamps. Use HIPAA for PII.
  strict:   ['optSecret','optEntropy','optCloud','optIpInt','optIpExt','optGuid','optMac','optSid','optEmail','optFqdn','optDomainUser','optHost','optFields','optCompany','optCustom'],
  secrets:  ['optSecret','optEntropy','optCustom'],
  cloud:    ['optSecret','optEntropy','optCloud','optIpInt','optIpExt','optGuid','optEmail','optFqdn','optHost','optFields','optCustom'],
  windows:  ['optSecret','optSid','optDomainUser','optHost','optFqdn','optGuid','optMac','optIpInt','optFields','optCompany','optCustom'],
  webapp:   ['optSecret','optEntropy','optCloud','optEmail','optIpInt','optHost','optFqdn','optGuid','optCustom'],
  // HIPAA Safe Harbor–style: the document PII identifiers (names, addresses, dates,
  // postal codes) plus emails, phones, SSNs, cards, IBANs, IPs, GUIDs, SIDs.
  hipaa:    ['optSecret','optEmail','optName','optAddress','optDate','optZip','optIpInt','optIpExt','optSid','optGuid','optCustom'],
  // --- Operational presets (analyst workflows) ---
  // AI Safe Mode: aggressive scrub of everything technical (incl. external IPs) before
  // pasting into an AI. Leaves document PII (names/dates) off — use HIPAA for that.
  aisafe:   ['optSecret','optEntropy','optCloud','optIpInt','optIpExt','optGuid','optMac','optSid','optEmail','optFqdn','optDomainUser','optHost','optFields','optCompany','optCustom'],
  // Threat Hunting / IOC preservation: keep external IPs, external domains, base64
  // payloads and hashes visible; scrub ONLY internal hosts + identities.
  threat:   ['optIpInt','optHost','optDomainUser','optEmail','optSid','optGuid','optFields','optCustom'],
  // Internal Case Wrap-up: strip customer/tenant + internal assets to generic labels;
  // process paths stay intact automatically.
  casewrap: ['optSecret','optCompany','optCustom','optHost','optDomainUser','optEmail','optFqdn','optGuid','optSid','optIpInt','optMac','optFields']
};
$('profileSelect').addEventListener('change', (e)=>{
  // HIPAA / Documents preset is Pro-gated — high-value clinical/records de-identification.
  if(e.target.value === 'hipaa' && !freeUnlimited()){
    e.target.value = '';
    updateOptMeta();
    openUpgrade('hipaa');
    return;
  }
  const p = PROFILES[e.target.value];
  if(!p) return;
  const on = new Set(p);
  OPT_IDS.forEach(id => { if($(id)) $(id).checked = on.has(id); });
  updateOptMeta();
  saveConfig();
  autoSanitize();
  toast('Preset applied: ' + e.target.selectedOptions[0].textContent + '.');
});

// ---- Save / Open a whole case (mapping + rules in one file) ----
function currentCase(){
  const records = [...mapping.entries()].map(([orig, info]) => ({
    original_value: info.displayOriginal || orig,
    anonymized_token: info.token,
    category: info.category,
    ...(info.related ? { related_token: info.related } : {}),
    ...(info.canonical ? { canonical: true } : {}),
    ...(info.person ? { person: info.person } : {})
  }));
  return { kind:'data-sanitizer-case', version:1, savedAt:new Date().toISOString(),
           mapping: records, config: collectConfig() };
}
$('btnSaveCase').addEventListener('click', ()=>{
  if(mapping.size === 0){ toast('Nothing to save yet — sanitize something first.'); return; }
  download('data-sanitizer-case.json', JSON.stringify(currentCase(), null, 2), 'application/json');
  toast('Case saved — mapping + rules in one file.');
});
$('btnMerge').addEventListener('click', mergeSelected);
// Export / Case dropdown
$('btnExportMenu').addEventListener('click', (e)=>{ e.stopPropagation(); $('exportMenu').hidden = !$('exportMenu').hidden; });
$('exportMenu').addEventListener('click', ()=> setTimeout(()=>{ $('exportMenu').hidden = true; }, 0));
document.addEventListener('click', (e)=>{ if(!$('exportMenu').hidden && !e.target.closest('.menu-wrap')) $('exportMenu').hidden = true; });
// Copy the token → category legend (no real values) for pasting with an AI prompt.
async function copyLegend(){
  if(mapping.size === 0){ toast('No tokens yet — run the sanitizer first.'); return; }
  const seen = new Map();
  for(const v of mapping.values()){
    if(!seen.has(v.token)) seen.set(v.token, (v.category || v.prefix) + (v.related ? ' (related to ' + v.related + ')' : ''));
    else if(v.related && !/related to/.test(seen.get(v.token))) seen.set(v.token, seen.get(v.token) + ' (related to ' + v.related + ')');
  }
  const lines = [...seen.entries()].sort((a,b)=> a[0].localeCompare(b[0], undefined, {numeric:true})).map(([t,c]) => t + ' = ' + c);
  const text = 'Token legend — each placeholder maps to a category (no real values are shared):\n' + lines.join('\n');
  try{ await navigator.clipboard.writeText(text); toast('Token legend copied — paste it alongside your prompt.'); }
  catch(e){ const tmp=document.createElement('textarea'); tmp.value=text; tmp.style.position='fixed'; tmp.style.opacity='0'; document.body.appendChild(tmp); tmp.select(); document.execCommand('copy'); document.body.removeChild(tmp); toast('Token legend copied.'); }
}
$('btnLegend').addEventListener('click', copyLegend);
$('btnOpenCase').addEventListener('click', ()=> $('fileCase').click());
$('fileCase').addEventListener('change', (e)=>{
  const file = e.target.files && e.target.files[0];
  if(!file) return;
  const r = new FileReader();
  r.onload = ev => {
    try{
      const c = JSON.parse(String(ev.target.result||''));
      if(c.config) applyConfig(c.config);
      const recs = c.mapping || c.records || (Array.isArray(c) ? c : []);
      const added = loadMappingRecords(recs);
      renderTable(); updateLineCounts(); buildDetectSummary();
      toast('Case loaded — ' + added + ' mapping' + (added===1?'':'s') + ' restored. Paste a log to continue with the same tokens.');
    }catch(err){ toast('That doesn’t look like a valid case file.'); }
  };
  r.readAsText(file);
  e.target.value='';
});

// ================= CASE HISTORY (local, Pro) =================
// Auto-saves each investigation as a "case" in IndexedDB — the token mapping plus
// your rules — so a daily analyst can reopen yesterday's case and keep the SAME
// tokens (HOST_03 stays HOST_03). 100% local to this device, never uploaded.
// Gated to Pro / active trial, and only persisted when "Remember on this browser"
// is on — the same consent that already governs saved settings.
const HIST_DB = 'datasanitizer', HIST_STORE = 'cases';
let _histDbP = null;
function histDB(){
  if(_histDbP) return _histDbP;
  _histDbP = new Promise((resolve, reject)=>{
    let req; try{ req = indexedDB.open(HIST_DB, 1); }catch(e){ return reject(e); }
    req.onupgradeneeded = ()=>{ const db = req.result; if(!db.objectStoreNames.contains(HIST_STORE)) db.createObjectStore(HIST_STORE, {keyPath:'id'}); };
    req.onsuccess = ()=> resolve(req.result);
    req.onerror = ()=> reject(req.error);
  }).catch(()=> null);
  return _histDbP;
}
function histReq(mode, run){
  return histDB().then(db => db ? new Promise((resolve, reject)=>{
    const tx = db.transaction(HIST_STORE, mode);
    const rq = run(tx.objectStore(HIST_STORE));
    tx.oncomplete = ()=> resolve(rq ? rq.result : undefined);
    tx.onerror = ()=> reject(tx.error);
    tx.onabort = ()=> reject(tx.error);
  }).catch(()=> null) : null);
}
function histGetAll(){ return histReq('readonly', s=> s.getAll()); }
function histPut(rec){ return histReq('readwrite', s=> s.put(rec)); }
function histDelete(id){ return histReq('readwrite', s=> s.delete(id)); }
function histClearAll(){ return histReq('readwrite', s=> s.clear()); }

let currentCaseId = null;
function historyEnabled(){ return freeUnlimited(); }                                   // Pro or active trial
function historyPersists(){ return historyEnabled() && $('chkRemember') && $('chkRemember').checked; }
function defaultCaseName(ts){
  const d = new Date(ts);
  return 'Case · ' + d.toLocaleDateString(undefined,{month:'short',day:'numeric'}) + ' ' +
         d.toLocaleTimeString(undefined,{hour:'2-digit',minute:'2-digit'});
}

// Debounced auto-save — runSanitize fires on every keystroke/toggle, so coalesce.
let _autosaveT = null;
function scheduleAutosave(){ clearTimeout(_autosaveT); _autosaveT = setTimeout(autosaveCase, 700); }
async function autosaveCase(){
  if(!historyPersists() || mapping.size === 0) return;
  const now = Date.now();
  if(!currentCaseId){ currentCaseId = 'case-' + now.toString(36) + Math.random().toString(36).slice(2,6); }
  let existing = null;
  try{ const all = await histGetAll(); existing = (all||[]).find(c=> c.id === currentCaseId); }catch(e){}
  const s = computeStats();
  const rec = {
    id: currentCaseId,
    name: (existing && existing.name) || defaultCaseName(now),
    createdAt: (existing && existing.createdAt) || now,
    updatedAt: now,
    stats: { total: mapping.size, ips:s.ips, hosts:s.hosts, guids:s.guids },
    data: currentCase()
  };
  await histPut(rec);
  await refreshHistCount();
  if(!$('historyView').hidden) renderHistory();
}
async function refreshHistCount(){
  const el = $('histCount'); if(!el) return;
  let n = 0; try{ const all = await histGetAll(); n = (all||[]).length; }catch(e){}
  el.textContent = n;
}
async function loadCase(id){
  let all; try{ all = await histGetAll(); }catch(e){ return; }
  const rec = (all||[]).find(c=> c.id === id);
  if(!rec){ toast('That case is no longer available.'); return; }
  currentCaseId = null;               // avoid resetCase's downstream re-saving under the old id
  resetCase();
  try{ if(rec.data && rec.data.config) applyConfig(rec.data.config); }catch(e){}
  const added = loadMappingRecords((rec.data && rec.data.mapping) || []);
  currentCaseId = id;
  renderTable(); updateLineCounts(); buildDetectSummary();
  renderHistory();
  toast(`Opened “${rec.name}” — ${added} token${added===1?'':'s'} restored. Paste a log to continue with the same tokens.`, true);
}
async function deleteCase(id){
  await histDelete(id);
  if(currentCaseId === id) currentCaseId = null;
  await refreshHistCount();
  renderHistory();
  toast('Case deleted.');
}
async function renderHistory(){
  const box = $('histList'); if(!box) return;
  if(!historyEnabled()){
    box.innerHTML = '<div class="hist-locked">'
      + '<div class="hl-ico"><svg class="ico" aria-hidden="true"><use href="#i-archive"/></svg></div>'
      + '<div class="hl-title">Case history is a Pro feature</div>'
      + '<div class="hl-sub">Save every investigation on this device and reopen it any time — with the same tokens, so yesterday’s <b>HOST_03</b> is still <b>HOST_03</b> today. Nothing is ever uploaded.</div>'
      + '<button class="hl-cta" id="histUpsell">Unlock with Pro — or start a free 7-day trial</button>'
      + '</div>';
    const up = $('histUpsell'); if(up) up.addEventListener('click', ()=> openUpgrade('history'));
    return;
  }
  let all; try{ all = await histGetAll(); }catch(e){ all = []; }
  all = (all||[]).sort((a,b)=> b.updatedAt - a.updatedAt);
  if(!all.length){
    box.innerHTML = '<div class="hist-empty">No saved cases yet. Sanitize a log and it’s saved here automatically — reopen it any time to keep the same tokens.</div>';
    return;
  }
  box.innerHTML = all.map(c=>{
    const st = c.stats || {};
    const when = new Date(c.updatedAt).toLocaleString(undefined,{month:'short',day:'numeric',hour:'2-digit',minute:'2-digit'});
    const cur = c.id === currentCaseId;
    const chips = [];
    if(st.ips)   chips.push('<span class="hi-chip">'+st.ips+' IP</span>');
    if(st.hosts) chips.push('<span class="hi-chip">'+st.hosts+' host</span>');
    if(st.guids) chips.push('<span class="hi-chip">'+st.guids+' GUID</span>');
    return '<div class="hist-item'+(cur?' current':'')+'" data-id="'+escHtml(c.id)+'">'
      + '<div class="hi-main">'
      +   '<div class="hi-name"><span class="hi-nametext" title="Click to rename">'+escHtml(c.name)+'</span>'+(cur?'<span class="hi-cur">current</span>':'')+'</div>'
      +   '<div class="hi-meta"><span class="hi-count">'+(st.total||0)+' value'+(st.total===1?'':'s')+' protected</span><span>·</span><span>'+when+'</span>'+chips.join('')+'</div>'
      + '</div>'
      + '<div class="hi-actions"><button class="hi-load" data-act="load">Open</button><button class="hi-del" data-act="del" title="Delete this case">✕</button></div>'
      + '</div>';
  }).join('');
}
$('histList').addEventListener('click', (e)=>{
  const item = e.target.closest('.hist-item'); if(!item) return;
  const id = item.getAttribute('data-id');
  const act = e.target.closest('[data-act]');
  if(act){
    if(act.getAttribute('data-act')==='load') loadCase(id);
    else if(act.getAttribute('data-act')==='del') deleteCase(id);
    return;
  }
  const nameEl = e.target.closest('.hi-nametext');
  if(nameEl) startRenameCase(item, id, nameEl.textContent);
});
function startRenameCase(item, id, current){
  const holder = item.querySelector('.hi-name');
  if(holder.querySelector('input')) return;
  holder.innerHTML = '<input type="text" maxlength="80" value="'+escHtml(current)+'">';
  const inp = holder.querySelector('input'); inp.focus(); inp.select();
  let done = false;
  const commit = async ()=>{
    if(done) return; done = true;
    const name = inp.value.trim() || current;
    let all; try{ all = await histGetAll(); }catch(e){ return renderHistory(); }
    const rec = (all||[]).find(c=> c.id === id);
    if(rec){ rec.name = name; await histPut(rec); }
    renderHistory();
  };
  inp.addEventListener('keydown', ev=>{ if(ev.key==='Enter'){ ev.preventDefault(); commit(); } else if(ev.key==='Escape'){ done = true; renderHistory(); } });
  inp.addEventListener('blur', commit);
}
$('btnHistNew').addEventListener('click', ()=>{
  currentCaseId = null;
  resetCase();
  toast('Started a fresh case — your previous case is saved in History.');
});
$('btnHistClear').addEventListener('click', async ()=>{
  const all = await histGetAll();
  if(!all || !all.length){ toast('No saved cases to clear.'); return; }
  if(!window.confirm('Delete all '+all.length+' saved case'+(all.length===1?'':'s')+' on this device? This cannot be undone.')) return;
  await histClearAll();
  currentCaseId = null;
  await refreshHistCount();
  renderHistory();
  toast('Case history cleared.');
});

// ================= RESTORE MODE (reverse de-anonymization) =================
const RESTORE_USED_KEY = 'sanitizer_restore_used_v1';   // has this browser ever completed the round trip?
let appMode = 'sanitize';
// Panes of each tab, parked while the other tab is open — so switching back and forth
// never throws away what you pasted, on either side of the round trip.
let _sanitizeStash = null;
let _restoreStash = null;
function switchMode(mode){
  if(mode === appMode) return;
  const prev = appMode;
  appMode = mode;
  const restore = (mode === 'restore');
  clearTimeout(_autoT);
  try{ hideSelPopup(); hideTokenCardNow(); closeTokenMenu(); }catch(e){}
  if(restore){
    // Leaving Sanitize: park it so switching back brings it right back. Bring back
    // whatever was mid-restore before; only start blank the first time this session.
    _sanitizeStash = { raw: rawInput.value, out: outputArea.value };
    if(_restoreStash){ rawInput.value = _restoreStash.raw; outputArea.value = _restoreStash.out; _restoreStash = null; }
    else { rawInput.value = ''; outputArea.value = ''; }
    const lb = $('leakBanner'); if(lb){ lb.hidden = true; lb.innerHTML = ''; }
  } else if(prev === 'restore'){
    // Leaving Restore: park it the same way, then bring back Sanitize's own content.
    _restoreStash = { raw: rawInput.value, out: outputArea.value };
    if(_sanitizeStash){ rawInput.value = _sanitizeStash.raw; outputArea.value = _sanitizeStash.out; _sanitizeStash = null; }
  }
  document.querySelectorAll('#modeSeg button').forEach(b=> b.classList.toggle('active', b.getAttribute('data-mode')===mode));
  // relabel panes + primary button
  $('rawPaneTitle').textContent = restore ? 'AI response (with tokens)' : 'Input';
  $('outPaneTitle').textContent = restore ? 'Restored' : 'Sanitized output';
  $('btnSanitizeLabel').textContent = restore ? 'Restore' : 'Sanitize';
  rawInput.placeholder = restore
    ? 'Paste the LLM analysis/response containing tokens (USER_01, HOST_03, DOMAIN_02 …). It will be restored using the current mapping.'
    : 'Paste raw logs here (Azure AD sign-ins, Palo Alto traffic, Citrix, Windows events, syslog…) or click "Load Sample".';
  outputArea.placeholder = restore ? 'Restored text will appear here.' : 'Sanitized output will appear here after you run the engine.';
  document.querySelectorAll('.sel-tip').forEach(t=> t.style.display = restore ? 'none' : '');
  // The AI prompt header only makes sense for sanitized output you paste into an AI.
  { const ph = $('chkPromptHeader'); const lbl = ph && ph.closest('.wrap-toggle'); if(lbl) lbl.style.display = restore ? 'none' : ''; }
  $('btnCopyLabel').textContent = 'Copy';
  refreshHighlight(); updateOutputButtons(); updateLineCounts();
  if(!restore && outputArea.value.trim()) renderLeakBanner();
  updateEmptyState();
  if(restore && !isNarrow()) setTimeout(()=> rawInput.focus(), 0);
}
document.querySelectorAll('#modeSeg button').forEach(b=>{
  b.addEventListener('click', ()=> switchMode(b.getAttribute('data-mode')));
});

// token → original (for merged tokens, the canonical original wins)
function buildRestoreMap(){
  const rev = new Map(), canon = {};
  for(const info of mapping.values()){ if(info.canonical) canon[info.token] = info.displayOriginal; }
  for(const info of mapping.values()) rev.set(info.token, canon[info.token] || info.displayOriginal);
  return rev;
}
// Leading \b keeps a token from matching inside a word (e.g. IP_1 inside SKIP_10).
// The trailing guard is (?!\d) rather than \b so a token still restores when an LLM
// glued it to the next word ("ORG_02computerAdmin") — while a following DIGIT still
// blocks it, so USER_1 never swallows part of USER_12. Case-insensitive: an AI that
// writes "host_03" still restores.
function restoreRegex(rev){
  const tokens = [...rev.keys()].sort((a,b)=> b.length - a.length);   // longest first: USER_10 before USER_1
  if(!tokens.length) return /(?!)/g;
  return new RegExp('\\b(' + tokens.map(escapeRegExp).join('|') + ')(?!\\d)', 'gi');
}
function runRestore(){
  const text = rawInput.value;
  if(!text.trim()){ toast('Paste the tokenized text to restore.'); return; }
  if(mapping.size === 0){ toast('No mapping in this session — sanitize a log or Import a mapping first.'); return; }
  const rev = buildRestoreMap();
  const re = restoreRegex(rev);
  let hits = 0;
  outputArea.value = text.replace(re, t => { const v = rev.get(t.toUpperCase()); if(v != null){ hits++; return v; } return t; });
  updateOutputButtons();
  // Restore shows real values — always use the plain textarea, not the highlight pane.
  if($('outHighlight')){ $('outHighlight').hidden = true; outputArea.hidden = false; }
  updateLineCounts();
  toast(hits ? ('Restored ' + hits + ' token' + (hits===1?'':'s') + ' to original values.') : 'No known tokens found in that text.');
  // Once someone has actually completed the round trip, they've learned it — stop
  // nudging them toward Restore after every copy (see btnCopy below).
  if(hits){ try{ localStorage.setItem(RESTORE_USED_KEY, '1'); }catch(e){} }
}

// ================= CONFIG PERSISTENCE (localStorage + export/import) =================
// Only rules & settings are stored here — never the mapping (that is the sensitive key).
const CFG_KEY = 'sanitizer_config_v1';
function collectConfig(){
  return {
    version: 1,
    watchList:   $('customTerms').value,
    allowList:   ($('allowList') ? $('allowList').value : ''),
    hostPatterns:$('hostPatterns').value,
    customRegex: $('customRegex').value,
    options: OPT_IDS.reduce((o,id)=>{ o[id] = $(id).checked; return o; }, {}),
    persistTokens: $('chkPersist').checked
  };
}
function applyConfig(c){
  if(!c || typeof c !== 'object') return;
  if(typeof c.watchList === 'string')    $('customTerms').value = c.watchList;
  if(typeof c.allowList === 'string' && $('allowList')) $('allowList').value = c.allowList;
  if(typeof c.hostPatterns === 'string') $('hostPatterns').value = c.hostPatterns;
  if(typeof c.customRegex === 'string')  $('customRegex').value = c.customRegex;
  if(c.options) for(const id of OPT_IDS){ if(id in c.options && $(id)) $(id).checked = !!c.options[id]; }
  if(typeof c.persistTokens === 'boolean'){ $('chkPersist').checked = c.persistTokens; persistTokens = c.persistTokens; }
  renderWatch(); updateRegexCount(); updateOptMeta();
}
function saveConfig(){
  if(!$('chkRemember') || !$('chkRemember').checked) return;
  try{ localStorage.setItem(CFG_KEY, JSON.stringify(collectConfig())); }catch(e){ /* storage unavailable */ }
}
function loadConfig(){
  try{
    const raw = localStorage.getItem(CFG_KEY);
    if(raw) applyConfig(JSON.parse(raw));
  }catch(e){ /* ignore */ }
}
function updateRegexCount(){
  const n = parseCustomRegex($('customRegex').value).length;
  $('regexCount').textContent = n;
}

// autosave on any rule/setting change
['customTerms','allowList','hostPatterns','customRegex'].forEach(id=> $(id) && $(id).addEventListener('input', ()=>{ if(id==='customRegex') updateRegexCount(); saveConfig(); autoSanitize(400); }));
OPT_IDS.forEach(id=> $(id).addEventListener('change', ()=>{ $('profileSelect').value=''; updateOptMeta(); saveConfig(); autoSanitize(); }));
$('chkPersist').addEventListener('change', saveConfig);
$('chkRemember').addEventListener('change', ()=>{
  if($('chkRemember').checked){ saveConfig(); toast('Settings will be remembered on this browser.'); }
  else { try{ localStorage.removeItem(CFG_KEY); }catch(e){} toast('Stopped remembering settings on this browser.'); }
});
// also save after watch add/remove & manual sanitize (they mutate #customTerms without an input event)
['btnWatchAdd'].forEach(id=> $(id).addEventListener('click', ()=> setTimeout(saveConfig,0)));

// Export / Import config
$('btnExportCfg').addEventListener('click', ()=>{
  if(!isPro){ openUpgrade('config'); return; }
  download('sanitizer-config.json', JSON.stringify(collectConfig(), null, 2), 'application/json');
  toast('Config exported.');
});
$('btnImportCfg').addEventListener('click', ()=>{ if(!isPro){ openUpgrade('config'); return; } $('fileCfg').click(); });
$('fileCfg').addEventListener('change', e=>{
  const file = e.target.files && e.target.files[0];
  if(!file) return;
  const r = new FileReader();
  r.onload = ()=>{ try{ applyConfig(JSON.parse(r.result)); saveConfig(); if(rawInput.value.trim() && appMode==='sanitize') runSanitize(); toast('Config imported.'); }
                   catch(err){ toast('Could not read that config file.'); } };
  r.readAsText(file);
  e.target.value = '';
});

// keep watch-list & config in sync after manual sanitize / removals
const _origRenderWatch = renderWatch;
renderWatch = function(){ _origRenderWatch(); saveConfig(); };

// ================= LICENSING (Lemon Squeezy — Merchant of Record) =================
// Checkout links come from config.js (edit that one file). Fallback keeps the app
// working before it's configured.
const LICENSING = (window.SANITIZER_CONFIG && window.SANITIZER_CONFIG.checkout)
  ? { checkout: window.SANITIZER_CONFIG.checkout }
  : { checkout: { monthly:'', yearly:'', lifetime:'' } };
const LS_API = 'https://api.lemonsqueezy.com/v1/licenses';
const LIC_KEY = 'sanitizer_license_v1';
let license = null;

// ---- 7-day Pro trial (no card, local to this browser) ----
const TRIAL_KEY = 'sanitizer_trial_v1';
// The "Reset trial state (testing)" link is for local testing only — never shown to real
// users (it would let anyone restart the trial forever). Enable with ?dev=1 on localhost/file.
const DEV_MODE = (()=>{ try{ return /[?&]dev=1\b/.test(location.search) && /^(localhost|127\.0\.0\.1|)$/.test(location.hostname); }catch(e){ return false; } })();
const TRIAL_DAYS = 7;
let trial = null;
function loadTrial(){ try{ const r = localStorage.getItem(TRIAL_KEY); if(r) trial = JSON.parse(r); }catch(e){} }
function trialUsed(){ return !!(trial && trial.start); }
function trialActive(){ return !!(trial && trial.start && (Date.now() - trial.start) < TRIAL_DAYS*86400000); }
function trialDaysLeft(){ if(!trialActive()) return 0; return Math.max(1, Math.ceil((TRIAL_DAYS*86400000 - (Date.now() - trial.start)) / 86400000)); }
function startTrial(){
  if(trialUsed() || (license && license.valid)) return false;
  trial = { start: Date.now() };
  try{ localStorage.setItem(TRIAL_KEY, JSON.stringify(trial)); }catch(e){}
  applyEffectivePro();
  return true;
}
// Effective Pro = a valid license OR an active trial.
function applyEffectivePro(){ applyProState((license && license.valid) || trialActive()); }

const FEATURE_NAMES = { regex:'Custom Regex Patterns', hostpatterns:'Custom Host-Name Patterns',
                        daily:'Unlimited daily sanitizing', history:'Case History',
                        hipaa:'HIPAA / Documents preset', attribution:'Remove the attribution line',
                        config:'Config Export / Import', watchlist:'Unlimited Watch List',
                        volume:'Unlimited log size' };

function deviceId(){
  let id; try{ id = localStorage.getItem('sanitizer_device_id'); }catch(e){}
  if(!id){ id = 'dev-' + Math.random().toString(36).slice(2) + Date.now().toString(36);
           try{ localStorage.setItem('sanitizer_device_id', id); }catch(e){} }
  return id;
}
function loadLicense(){
  try{ const raw = localStorage.getItem(LIC_KEY); if(raw) license = JSON.parse(raw); }catch(e){}
  loadTrial();
  applyEffectivePro();
  // Gentle one-time note when a trial has ended and no license is active.
  if(trialUsed() && !trialActive() && !(license && license.valid)){
    let shown; try{ shown = localStorage.getItem('sanitizer_trial_end_note'); }catch(e){}
    if(!shown){ try{ localStorage.setItem('sanitizer_trial_end_note','1'); }catch(e){}
      setTimeout(()=> toast('Your Pro trial has ended — thanks for trying it! Upgrade any time to keep the Pro features.'), 1200); }
  }
}
function persistLicense(){
  try{ license ? localStorage.setItem(LIC_KEY, JSON.stringify(license)) : localStorage.removeItem(LIC_KEY); }catch(e){}
}
async function lsPost(path, params){
  const res = await fetch(LS_API + path, {
    method:'POST',
    headers:{ 'Accept':'application/json', 'Content-Type':'application/x-www-form-urlencoded' },
    body: new URLSearchParams(params)
  });
  return res.json();
}
async function activateLicense(key){
  key = (key||'').trim();
  if(!key) return { ok:false, msg:'Enter your license key.' };
  try{
    const d = await lsPost('/activate', { license_key:key, instance_name: deviceId() });
    if(d.activated){
      license = { key, instanceId: d.instance && d.instance.id,
                  status: (d.license_key && d.license_key.status) || 'active', valid:true, ts:Date.now() };
      persistLicense(); applyProState(true);
      return { ok:true, msg:'Pro activated — thank you!' };
    }
    return { ok:false, msg: d.error || 'Activation failed. Check the key or your activation limit.' };
  }catch(e){ return { ok:false, msg:'Could not reach the license server. Check your connection.' }; }
}
async function validateLicense(){
  if(!license || !license.key) return;
  try{
    const params = { license_key: license.key };
    if(license.instanceId) params.instance_id = license.instanceId;
    const d = await lsPost('/validate', params);
    if(typeof d.valid === 'boolean'){
      license.valid = d.valid;
      license.status = (d.license_key && d.license_key.status) || license.status;
      license.ts = Date.now();
      persistLicense(); applyEffectivePro();
    }
  }catch(e){ /* offline: keep cached Pro state as a grace period */ }
}
function deactivateLicense(){
  if(license && license.key && license.instanceId){
    lsPost('/deactivate', { license_key:license.key, instance_id:license.instanceId }).catch(()=>{});
  }
  license = null; persistLicense(); applyEffectivePro();
}

function applyProState(on){
  isPro = !!on;
  renderProSlot();
  document.querySelectorAll('[data-pro]').forEach(el => el.classList.toggle('locked', !isPro));
  document.querySelectorAll('.lock').forEach(l => l.hidden = isPro);
  // Attribution signature: Free can't disable it; trial defaults on, paid Pro defaults off.
  syncAttributionToggle();
  try{ renderWatch(); }catch(e){}
  try{ refreshHistCount(); if($('historyView') && !$('historyView').hidden) renderHistory(); }catch(e){}
}
function renderProSlot(){
  const slot = $('proSlot'); if(!slot) return;
  slot.innerHTML = '';
  if(isPro){
    const onTrial = trialActive() && !(license && license.valid);
    const b = document.createElement('span'); b.className='pro-badge' + (onTrial?' trial':'');
    b.textContent = onTrial ? ('PRO TRIAL · ' + trialDaysLeft() + 'D') : 'PRO';
    b.title = onTrial ? ('Pro trial — ' + trialDaysLeft() + ' days left. Click to upgrade.') : 'Pro active — click to manage your license';
    b.addEventListener('click', ()=>openUpgrade());
    slot.appendChild(b);
  } else {
    // After the trial ends, the 10/day free limit is in effect — show a live meter so
    // the wall never surprises the analyst (and doubles as a one-click upgrade path).
    if(trialUsed() && !trialActive()){
      const left = dailyLeft();
      const meter = document.createElement('span');
      meter.className = 'daily-meter' + (left<=1 ? ' low' : '');
      meter.textContent = dailyCount() + '/' + FREE_DAILY_SANITIZES + ' today';
      meter.title = left>0
        ? (left + ' free sanitize' + (left===1?'':'s') + ' left today · Pro is unlimited')
        : 'Daily free limit reached — resets tomorrow · Pro is unlimited';
      meter.addEventListener('click', ()=> openUpgrade('daily'));
      slot.appendChild(meter);
    }
    const b = document.createElement('button'); b.className='hdr-btn upgrade'; b.textContent='Upgrade to Pro';
    b.addEventListener('click', ()=>openUpgrade()); slot.appendChild(b);
  }
}
function openUpgrade(feature){
  const m = $('upgradeModal'); m.hidden = false;
  $('btnDeactivate').hidden = !isPro;
  const s = $('licStatus');
  if(isPro){
    const onTrial = trialActive() && !(license && license.valid);
    s.className='lic-status ok';
    const k = (license && license.key) || '';
    const masked = k ? (k.slice(0,4) + '••••••' + k.slice(-4)) : '';
    const when = (license && license.ts) ? new Date(license.ts).toLocaleString() : '';
    s.innerHTML = (onTrial
        ? '✓ Pro trial active — <b>' + trialDaysLeft() + ' day' + (trialDaysLeft()===1?'':'s') + '</b> left. Buy below to keep Pro after it ends.'
        : '✓ Pro is active on this device' + (license && license.status ? ' (' + license.status + ')' : '') + '.')
      + (masked ? '<div class="lic-meta">License ' + masked + ' · device ' + deviceId().slice(0,8) + '… · last verified ' + when + '</div>' : '')
      + (onTrial ? '' : '<button id="btnRecheck" class="lic-mini" type="button">↻ Re-check status</button>')
      + ((onTrial && DEV_MODE) ? '<br><a href="#" id="trialReset" class="trial-reset">Reset trial state (testing)</a>' : '');
    const rc = document.getElementById('btnRecheck');
    if(rc) rc.addEventListener('click', async ()=>{
      rc.textContent = 'Checking…'; rc.disabled = true;
      await validateLicense();
      rc.disabled = false;
      openUpgrade();   // re-render with fresh status
    });
    const rl2 = document.getElementById('trialReset');
    if(rl2) rl2.addEventListener('click', (e)=>{ e.preventDefault(); resetTrialForTesting(); });
  }
  else {
    // Value-rich framing: say what the user would GAIN, not just "locked".
    s.className='lic-status';
    let msg = '';
    if(feature === 'daily'){
      msg = `You've sanitized <b>${FREE_DAILY_SANITIZES} logs today</b> — the free daily limit. <b>Pro is unlimited</b>, every day. Start a free 7-day trial below (no card), or upgrade — it's the price of a coffee and it runs entirely on your machine.`;
    } else if(feature === 'volume' && volumeCtx && volumeCtx.total){
      msg = `You just pasted <b>${volumeCtx.total.toLocaleString()} lines</b> — the free tier sanitized the first ${FREE_MAX_LINES.toLocaleString()}. <b>Pro sanitizes the whole log</b>, every time.`;
    } else if(feature === 'watchlist'){
      msg = `You've filled all ${FREE_WATCH_MAX} free watch-list slots. <b>Pro gives you an unlimited watch list</b> so every term you care about is always redacted.`;
    } else if(feature === 'regex'){
      msg = `<b>Pro custom regex</b> lets you redact your own internal IDs, ticket numbers and naming schemes automatically — no more manual cleanup.`;
    } else if(feature === 'hostpatterns'){
      msg = `<b>Pro custom host patterns</b> teach the engine your exact server-naming scheme, so nothing slips through.`;
    } else if(feature === 'config'){
      msg = `<b>Pro config export/import</b> lets you set up your rules once and share them across your whole team in one file.`;
    } else if(feature === 'hipaa'){
      msg = `De-identify clinical records, patient names, dates and addresses with our <b>HIPAA Safe Harbor preset</b> — available on Pro.`;
    } else if(feature === 'attribution'){
      msg = `Copied and exported text carries a short “via datasanitizer.app” signature on the free tier. <b>Pro turns it off by default</b>, plus unlocks everything below.`;
    } else if(feature && FEATURE_NAMES[feature]){
      msg = `Unlock <b>${FEATURE_NAMES[feature]}</b> and every other Pro feature below.`;
    }
    // Offer the free trial when it hasn't been used yet.
    if(!trialUsed()){
      msg += (msg?'<br>':'') + `<button id="btnStartTrial" class="lic-trial" type="button">Start a 7-day Pro trial — free, no card</button>`;
    } else if(trialActive()){
      msg += (msg?'<br>':'') + `<span class="lic-meta">Pro trial active — ${trialDaysLeft()} day${trialDaysLeft()===1?'':'s'} left. Upgrade below to keep it.</span>`;
    } else {
      msg += (msg?'<br>':'') + `<span class="lic-meta">Your free trial has ended. Upgrade below to restore Pro.</span>`;
    }
    // Dev/testing helper: reset trial state so the email-capture flow can be re-tested
    // without clearing browser storage by hand (handy in Safari especially).
    if(DEV_MODE && trialUsed() && !(license && license.valid)){
      msg += `<br><a href="#" id="trialReset" class="trial-reset">Reset trial state (testing)</a>`;
    }
    s.innerHTML = msg;
    const tb = document.getElementById('btnStartTrial');
    if(tb) tb.addEventListener('click', ()=> showTrialEmailForm(tb));
    const rl = document.getElementById('trialReset');
    if(rl) rl.addEventListener('click', (e)=>{ e.preventDefault(); resetTrialForTesting(); });
  }
}
// Clear all trial state → back to Free, then re-render the modal for another test run.
function resetTrialForTesting(){
  ['sanitizer_trial_v1','sanitizer_trial_email','sanitizer_trial_end_note'].forEach(k=>{ try{ localStorage.removeItem(k); }catch(e){} });
  trial = null;
  applyEffectivePro();          // drops to Free unless a real license is active
  toast('Trial state reset — you’re back on Free.');
  openUpgrade();     // re-render so the "Start trial" form is testable again
}
function closeUpgrade(){ $('upgradeModal').hidden = true; }

// ---- Free-trial email capture (close the "ghost trial" lead gap) ----
// Clicking "Start trial" asks for an email first, then unlocks Pro locally with zero
// friction. The email is stored locally; if a webhook is configured it's POSTed too —
// only the email, never any log data.
function validEmail(e){ return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(String(e||'').trim()); }
function showTrialEmailForm(btn){
  const wrap = document.createElement('div'); wrap.className = 'trial-email';
  wrap.innerHTML =
      '<div class="te-lead">Enter your email to activate your 7 days of unlimited Pro:</div>'
    + '<div class="te-row"><input type="email" id="trialEmail" placeholder="name@company.com" autocomplete="email" spellcheck="false" autocorrect="off" autocapitalize="off">'
    + '<button type="button" id="btnTrialGo" class="lic-trial">Activate Pro Trial →</button></div>'
    + '<div class="te-note">Only your email — never your logs. Used for your trial and occasional product updates.</div>'
    + '<div class="lic-status" id="trialErr"></div>';
  btn.replaceWith(wrap);
  const inp = wrap.querySelector('#trialEmail'); if(inp) inp.focus();
  const go = ()=> submitTrialEmail(inp && inp.value, wrap.querySelector('#trialErr'));
  wrap.querySelector('#btnTrialGo').addEventListener('click', go);
  if(inp) inp.addEventListener('keydown', e=>{ if(e.key === 'Enter'){ e.preventDefault(); go(); } });
}
function submitTrialEmail(email, errEl){
  email = String(email||'').trim();
  if(!validEmail(email)){ if(errEl){ errEl.className='lic-status err'; errEl.textContent='Please enter a valid email address.'; } return; }
  try{ localStorage.setItem('sanitizer_trial_email', email); }catch(e){}
  // Non-blocking lead capture — sends ONLY the email (never any log data) to the
  // configured Formspree endpoint. The trial unlocks locally regardless of the result.
  const webhook = (window.SANITIZER_CONFIG && window.SANITIZER_CONFIG.trial_webhook);
  if(webhook){
    try{
      fetch(webhook, {
        method: 'POST',
        headers: { 'Accept': 'application/json', 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, source: '7day_pro_trial', timestamp: new Date().toISOString() })
      }).catch(err => console.warn('Lead capture deferred:', err));
    }catch(e){ /* never blocks the trial */ }
  }
  startTrial();
  toast('Pro trial activated for 7 days.', true);
  closeUpgrade();
}

// wire modal
$('btnUpgradeClose').addEventListener('click', closeUpgrade);
$('upgradeModal').addEventListener('click', e=>{ if(e.target === $('upgradeModal')) closeUpgrade(); });
document.querySelectorAll('#upgradeModal [data-buy]').forEach(b=>{
  b.addEventListener('click', ()=>{
    const url = LICENSING.checkout[b.getAttribute('data-buy')];
    if(url && url.indexOf('REPLACE') < 0){ window.open(url, '_blank', 'noopener'); }
    else { toast('Checkout link not configured yet — see GO-LIVE.md Step 2.'); }
  });
});
$('btnActivate').addEventListener('click', async ()=>{
  const s = $('licStatus'); s.className='lic-status'; s.textContent = 'Activating…';
  const r = await activateLicense($('licInput').value);
  s.className = 'lic-status ' + (r.ok ? 'ok' : 'err'); s.textContent = r.msg;
  if(r.ok){ $('licInput').value=''; setTimeout(closeUpgrade, 1000); }
});
$('btnDeactivate').addEventListener('click', ()=>{
  deactivateLicense(); const s=$('licStatus'); s.className='lic-status'; s.textContent='Pro deactivated on this device.';
});
// clicking a locked section or any 🔒 opens the upgrade modal
document.addEventListener('click', e=>{
  const lock = e.target.closest('.lock');
  if(lock){ e.preventDefault(); e.stopPropagation(); openUpgrade(lock.getAttribute('data-feature')); return; }
  const gated = e.target.closest('.gated.locked');
  if(gated){ e.preventDefault(); openUpgrade(gated.getAttribute('data-feature')); }
}, true);

// ---- Light / dark theme ----
const THEME_KEY = 'sanitizer_theme';
function applyTheme(t){
  if(t === 'light') document.documentElement.setAttribute('data-theme','light');
  else document.documentElement.removeAttribute('data-theme');
  const btn = $('btnTheme'); if(btn) btn.innerHTML = (t === 'light') ? '<svg class="ico" aria-hidden="true"><use href="#i-moon"/></svg><span>Dark theme</span>' : '<svg class="ico" aria-hidden="true"><use href="#i-sun"/></svg><span>Light theme</span>';
}
(function initTheme(){
  let t; try{ t = localStorage.getItem(THEME_KEY); }catch(e){}
  applyTheme(t || 'dark');
  $('btnTheme').addEventListener('click', ()=>{
    const next = document.documentElement.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
    applyTheme(next);
    try{ localStorage.setItem(THEME_KEY, next); }catch(e){}
  });
})();

// =====================================================================================
// FIRST-RUN GUIDED TOUR — a spotlight walkthrough of the REAL UI (no screenshots to
// maintain). Runs once automatically; replayable anytime from the ⋯ menu ("Take the
// tour") or right after Options → "Show rotating tips" is switched back on.
// =====================================================================================
const TOUR_STEPS = [
  { sel:'#rawInput', title:'Paste anything here', body:'Logs, stack traces, config dumps, code — or drop a file. Detection runs the instant you paste. Nothing ever leaves your browser.' },
  { sel:'#optionsPanel', title:'Choose what gets redacted', body:'Toggle detectors on or off, or pick a preset — <b>Threat hunting</b>, <b>Windows/AD</b>, <b>HIPAA</b> — for common log types.',
    before:()=>{ _tourPanelWasHidden = optionsPanel.hidden; if(_tourPanelWasHidden) setOptionsPanel(true); },
    after:()=>{ if(_tourPanelWasHidden) setOptionsPanel(false); } },
  { sel:'#btnSanitize', title:'Run it', body:'Click <b>Sanitize</b> — or just paste, it runs on its own. <code>⌘/Ctrl+Shift+V</code> sanitizes <b>and</b> copies the result in one shortcut.' },
  { sel:'#tabMapping', title:'Every value becomes a consistent token', body:'Same value, same token, every time — <code>USER_01</code>, <code>HOST_01</code>… An AI can still follow the story without ever seeing the real data. Click any row to inspect, rename or merge it.' },
  { sel:'#modeSeg', title:'Bring the real values back', body:'Paste the AI\'s reply in <b>Restore</b> mode (or press <code>⌘/Ctrl+Shift+O</code>) and every token flips back to the original — instantly, one click.' },
  { sel:'#btnShortcuts', title:'You\'re set', body:'Press <code>?</code> anytime to see every keyboard shortcut — the fastest way to work once this feels familiar. This tour is always one click away from the ⋯ menu.' }
];
let _tourStep = 0, _tourEls = null, _tourOnDone = null, _tourPanelWasHidden = false;

function tourEnsure(){
  if(_tourEls) return _tourEls;
  const spot = document.createElement('div'); spot.className = 'tour-spot';
  const tip = document.createElement('div'); tip.className = 'tour-tip'; tip.setAttribute('role','dialog'); tip.setAttribute('aria-live','polite');
  document.body.appendChild(spot); document.body.appendChild(tip);
  _tourEls = { spot, tip };
  return _tourEls;
}
function tourPosition(){
  const { spot, tip } = tourEnsure();
  const step = TOUR_STEPS[_tourStep];
  const el = step && document.querySelector(step.sel);
  const r = el && el.getBoundingClientRect();
  if(!el || (r.width < 2 && r.height < 2)){ tourAdvance(); return; }   // hidden in this layout — skip gracefully
  const pad = 8;
  Object.assign(spot.style, {
    top: (r.top - pad) + 'px', left: (r.left - pad) + 'px',
    width: (r.width + pad*2) + 'px', height: (r.height + pad*2) + 'px'
  });
  const tipW = 320;
  let tipTop = r.bottom + 16, tipLeft = Math.min(Math.max(r.left, 12), window.innerWidth - tipW - 12);
  if(tipTop + 170 > window.innerHeight) tipTop = Math.max(r.top - 16 - 170, 12);
  tip.style.top = tipTop + 'px'; tip.style.left = tipLeft + 'px'; tip.style.width = tipW + 'px';
  const dots = TOUR_STEPS.map((_,i)=> '<span class="' + (i===_tourStep?'on':'') + '"></span>').join('');
  tip.innerHTML = '<h3>' + step.title + '</h3><p>' + step.body + '</p>'
    + '<div class="tour-foot"><div class="tour-dots">' + dots + '</div><div>'
    + '<button type="button" class="tour-skip" id="tourSkip">Skip</button>'
    + '<button type="button" class="tour-next" id="tourNextBtn">' + (_tourStep === TOUR_STEPS.length-1 ? 'Done' : 'Next') + '</button>'
    + '</div></div>';
  $('tourSkip').addEventListener('click', tourEnd);
  $('tourNextBtn').addEventListener('click', tourAdvance);
  el.scrollIntoView({ block:'center', behavior:'smooth' });
}
function tourAdvance(){
  const step = TOUR_STEPS[_tourStep];
  if(step && step.after) try{ step.after(); }catch(e){}
  _tourStep++;
  if(_tourStep >= TOUR_STEPS.length){ tourEnd(); return; }
  const next = TOUR_STEPS[_tourStep];
  if(next.before) try{ next.before(); }catch(e){}
  requestAnimationFrame(tourPosition);
}
function tourEnd(){
  const step = TOUR_STEPS[_tourStep];
  if(step && step.after) try{ step.after(); }catch(e){}
  if(_tourEls){ _tourEls.spot.remove(); _tourEls.tip.remove(); _tourEls = null; }
  window.removeEventListener('resize', tourPosition);
  window.removeEventListener('scroll', tourReposition, true);
  document.removeEventListener('keydown', tourKeydown);
  const cb = _tourOnDone; _tourOnDone = null;
  if(cb) try{ cb(); }catch(e){}
}
function tourKeydown(e){
  const tag = ((e.target && e.target.tagName) || '').toLowerCase();
  if(e.key === 'Escape'){ e.stopPropagation(); tourEnd(); return; }
  if(tag === 'input' || tag === 'textarea' || tag === 'select') return;
  if(e.key === 'Enter'){ e.preventDefault(); e.stopPropagation(); tourAdvance(); }
}
function startTour(onDone){
  _tourStep = 0; _tourOnDone = onDone || null;
  const first = TOUR_STEPS[0];
  if(first.before) try{ first.before(); }catch(e){}
  tourEnsure();
  requestAnimationFrame(tourPosition);
  window.addEventListener('resize', tourPosition);
  window.addEventListener('scroll', tourReposition, true);
  document.addEventListener('keydown', tourKeydown);
}
let _tourRepoT = null;
function tourReposition(){ clearTimeout(_tourRepoT); _tourRepoT = setTimeout(tourPosition, 60); }
$('btnTour').addEventListener('click', ()=>{ document.body.classList.remove('hdr-open'); startTour(); });

// =====================================================================================
// ROTATING POWER-USER TIPS — same banner slot as the old static intro, but ongoing:
// one short tip at a time (shortcuts, lesser-known features), amber so it reads as a
// passing tip rather than another alert. Advances on load and after each sanitize.
// =====================================================================================
const TIPS_OFF_KEY = 'sanitizer_tips_off';
const TIP_IDX_KEY = 'sanitizer_tip_idx';
const TIPS = [
  '<code>⌘/Ctrl+Shift+V</code> sanitizes the input <b>and</b> copies it — one shortcut, no clicking.',
  '<code>⌘/Ctrl+Shift+O</code> restores an AI\'s reply and copies it back — the round-trip in one shot.',
  '<code>⌘/Ctrl+Enter</code> runs whichever mode you\'re in — no need to reach for the mouse.',
  'Press <code>?</code> anytime for the full keyboard shortcut list.',
  'Same value, same token — every time. <code>USER_01</code> today is <code>USER_01</code> tomorrow, across the whole case.',
  'Click any row in <b>Mappings</b> to reveal, rename, or merge that token.',
  'Spot the same person under two tokens (an email and a <code>domain\\user</code>, say)? Click the ↔ badge in Mappings to merge them.',
  'Add names, hosts or project codes you always want caught to the <b>Watch List</b> tab — they\'ll be redacted from then on.',
  'Presets at the top of <b>Detectors</b> set sane toggles in one click — try "Threat hunting" to keep IOCs like external IPs visible.',
  'Drop a whole log file straight onto the input — no need to open and copy it first.',
  'Select a word in the input and a quick popup lets you sanitize just that value.',
  'Export the token mapping as JSON to keep a case consistent across a whole investigation.',
  'Turn off "Consistent tokens" if you\'d rather each paste start with a fresh set of tokens.'
];
function tipsEnabled(){ try{ return localStorage.getItem(TIPS_OFF_KEY) !== '1'; }catch(e){ return true; } }
function tipsDismissedThisSession(){ try{ return sessionStorage.getItem('sanitizer_tips_dismissed_session')==='1'; }catch(e){ return false; } }
function showTip(advance){
  const el = $('hdrTip'), textEl = $('hdrTipText');
  if(!el || !textEl || !tipsEnabled() || tipsDismissedThisSession()) { if(el) el.hidden = true; return; }
  let idx = -1; try{ idx = parseInt(localStorage.getItem(TIP_IDX_KEY) || '-1', 10); }catch(e){}
  idx = advance || idx < 0 ? (idx + 1) % TIPS.length : idx % TIPS.length;
  try{ localStorage.setItem(TIP_IDX_KEY, String(idx)); }catch(e){}
  textEl.style.opacity = 0;
  setTimeout(()=>{ textEl.innerHTML = TIPS[idx]; textEl.style.opacity = 1; }, advance ? 180 : 0);
  el.hidden = false;
}
function advanceTip(){ if(tipsEnabled() && !tipsDismissedThisSession()) showTip(true); }
setInterval(()=>{ if($('hdrTip') && !$('hdrTip').hidden && document.visibilityState === 'visible') showTip(true); }, 25000);

function dismissTip(){
  try{ sessionStorage.setItem('sanitizer_tips_dismissed_session','1'); }catch(e){}
  const el = $('hdrTip'); if(el) el.hidden = true;
}
$('hdrTipClose').addEventListener('click', dismissTip);
$('chkTips').addEventListener('change', e=>{
  try{ localStorage.setItem(TIPS_OFF_KEY, e.target.checked ? '0' : '1'); }catch(e){}
  try{ sessionStorage.removeItem('sanitizer_tips_dismissed_session'); }catch(e){}
  if(e.target.checked) showTip(false); else { const el=$('hdrTip'); if(el) el.hidden = true; }
});

// ---- First-run: tour for a new visitor, straight to tips for a returning one ----
const ONBOARD_KEY = 'sanitizer_onboarded_v1';
(function initOnboarding(){
  try{ $('chkTips').checked = tipsEnabled(); }catch(e){}
  let seen = false; try{ seen = localStorage.getItem(ONBOARD_KEY)==='1'; }catch(e){}
  if(seen){ showTip(false); return; }
  setTimeout(()=>{
    try{ localStorage.setItem(ONBOARD_KEY,'1'); }catch(e){}
    startTour(()=> showTip(false));
  }, 900);
})();

// ================= ANONYMOUS USAGE ANALYTICS (privacy-first) =================
// Purpose: learn which features are used and where detection falls short, so the product
// gets better. Hard rules, enforced here in one place:
//   • NEVER any text the user typed or pasted, and NEVER any original value or token map.
//   • Only event names, feature names, category prefixes (HOST, USER…) and BUCKETED counts.
//   • Random install id (not the license device id); no cookies; no IP stored (PostHog
//     project must have "Discard client IP data" on — see ANALYTICS.md).
//   • Off when: no key configured, user unticks "Share anonymous usage stats", or the
//     browser sends Global Privacy Control / Do Not Track.
// Every payload is visible in DevTools → Network, so anyone can verify the rules above.
//
// DO NOT replace this with the real posthog-js SDK/snippet, and don't load it alongside
// this either. This hand-rolled client POSTs straight to PostHog's HTTP batch API and never
// pulls in the SDK's autocapture (clicks/pageviews/DOM context — exactly the free-text
// leakage this product exists to prevent) or its session-replay (rrweb) code. That means
// session recording is structurally impossible from this app, not just a disabled setting —
// keep it that way. See ANALYTICS.md's "Do NOT install the PostHog snippet" section.
const APP_VERSION = '1.12.2';
const USAGE_PREF_KEY = 'sanitizer_usage_stats_v1';
const ANON_ID_KEY = 'sanitizer_anon_id_v1';
const Telemetry = (()=>{
  const cfg = (window.SANITIZER_CONFIG && window.SANITIZER_CONFIG.analytics) || {};
  const configured = !!(cfg.key && cfg.host);
  const privacySignal = (()=>{ try{ return navigator.globalPrivacyControl === true || navigator.doNotTrack === '1' || window.doNotTrack === '1'; }catch(e){ return false; } })();
  let queue = [], timer = null;
  const surface = inExtension() ? 'extension' : (window.matchMedia && matchMedia('(display-mode: standalone)').matches ? 'pwa_installed' : 'web');
  const version = (()=>{ try{ return (chrome && chrome.runtime && chrome.runtime.getManifest) ? chrome.runtime.getManifest().version : APP_VERSION; }catch(e){ return APP_VERSION; } })();
  function pref(){ try{ const v = localStorage.getItem(USAGE_PREF_KEY); return v == null ? !privacySignal : v === '1'; }catch(e){ return !privacySignal; } }
  function enabled(){ return configured && pref(); }
  function anonId(){
    let id; try{ id = localStorage.getItem(ANON_ID_KEY); }catch(e){}
    if(!id){ id = 'anon-' + (crypto.randomUUID ? crypto.randomUUID() : Math.random().toString(36).slice(2) + Date.now().toString(36)); try{ localStorage.setItem(ANON_ID_KEY, id); }catch(e){} }
    return id;
  }
  function plan(){ try{ return (license && license.valid) ? 'pro' : (trialActive() ? 'trial' : 'free'); }catch(e){ return 'unknown'; } }
  // Only primitives with safe shapes survive: short identifiers, numbers, booleans.
  function clean(props){
    const out = {};
    for(const [k, v] of Object.entries(props || {})){
      if(typeof v === 'number' || typeof v === 'boolean') out[k] = v;
      else if(typeof v === 'string' && /^[A-Za-z0-9_.:+\-\/ ]{0,40}$/.test(v)) out[k] = v;
      else if(v && typeof v === 'object' && !Array.isArray(v)) out[k] = clean(v);
      else if(Array.isArray(v)) out[k] = v.filter(x => typeof x === 'string' && /^[A-Za-z0-9_\-]{0,24}$/.test(x)).slice(0, 30);
    }
    return out;
  }
  function flush(useBeacon){
    if(!queue.length || !enabled()) { queue = []; return; }
    const batch = queue.splice(0, queue.length);
    const body = JSON.stringify({ api_key: cfg.key, batch });
    const url = cfg.host.replace(/\/+$/, '') + '/batch/';
    try{
      if(useBeacon && navigator.sendBeacon){ navigator.sendBeacon(url, new Blob([body], { type: 'text/plain' })); return; }
      fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body, keepalive: true, credentials: 'omit' }).catch(()=>{});
    }catch(e){ /* analytics must never break the app */ }
  }
  function track(event, props){
    if(!enabled()) return;
    queue.push({
      event,
      timestamp: new Date().toISOString(),
      properties: Object.assign(clean(props), {
        distinct_id: anonId(), $process_person_profile: false, $lib: 'datasanitizer',
        app_version: version, surface, plan: plan(), narrow: (typeof isNarrow === 'function' && isNarrow()) || false
      })
    });
    clearTimeout(timer);
    timer = setTimeout(()=> flush(false), queue.length >= 20 ? 0 : 5000);
  }
  document.addEventListener('visibilitychange', ()=>{ if(document.visibilityState === 'hidden') flush(true); });
  window.addEventListener('pagehide', ()=> flush(true));
  return { track, enabled, configured, pref, privacySignal,
    setPref(on){ try{ localStorage.setItem(USAGE_PREF_KEY, on ? '1' : '0'); }catch(e){} if(!on) queue = []; } };
})();
const bucket = n => n <= 0 ? '0' : n === 1 ? '1' : n <= 5 ? '2-5' : n <= 20 ? '6-20' : n <= 100 ? '21-100' : n <= 500 ? '101-500' : '500+';
const lineBucket = n => n <= 1 ? '1' : n <= 10 ? '2-10' : n <= 50 ? '11-50' : n <= 400 ? '51-400' : n <= 2000 ? '401-2000' : '2000+';

// ---- Instrumentation (wrappers; the functions keep their exact behaviour) ----
let _sanTrigger = 'auto', _lastSanHash = '', _lastLeakSig = '';
rawInput.addEventListener('paste', ()=>{ _sanTrigger = 'paste'; });
$('btnSanitize').addEventListener('click', ()=>{ _sanTrigger = 'button'; }, true);
$('fileInput').addEventListener('change', ()=>{ _sanTrigger = 'file'; }, true);
document.addEventListener('keydown', e=>{ if((e.metaKey || e.ctrlKey) && e.key === 'Enter') _sanTrigger = 'shortcut'; }, true);
{
  const _orig = runSanitize;
  runSanitize = function(){
    const text = rawInput.value || '';
    const before = new Set(mapping.keys()), t0 = performance.now();
    const r = _orig.apply(this, arguments);
    try{
      const h = inputHash(text);
      if(text.trim() && h !== _lastSanHash){          // one event per NEW log, not per re-run
        _lastSanHash = h;
        const byCat = {};
        for(const [k, v] of mapping){ if(!before.has(k)) byCat[v.prefix] = (byCat[v.prefix] || 0) + 1; }
        const cats = {}; for(const p in byCat) cats[p] = bucket(byCat[p]);
        const lines = text.split(/\r\n|\r|\n/).length;
        Telemetry.track('sanitize', {
          trigger: _sanTrigger, lines: lineBucket(lines), new_values: bucket(Object.values(byCat).reduce((a, b)=> a + b, 0)),
          case_values: bucket(mapping.size), categories: cats, preset: ($('profileSelect') && $('profileSelect').value) || 'custom',
          detectors_on: OPT_IDS.filter(id => $(id) && $(id).checked).length, watch_terms: bucket(watchTermCount()),
          capped: !isPro && lines > FREE_MAX_LINES, ms: bucket(Math.round((performance.now() - t0) / 10)) + 'x10'
        });
      }
    }catch(e){}
    _sanTrigger = 'auto';
    return r;
  };
}
{
  const _orig = runRestore;
  runRestore = function(){
    const r = _orig.apply(this, arguments);
    try{ const m = /Restored (\d+)/.exec(($('toast').textContent || '')); Telemetry.track('restore', { tokens: bucket(m ? +m[1] : 0) }); }catch(e){}
    return r;
  };
}
const _wrapCat = (name, fn, propsFn) => function(){ try{ Telemetry.track(name, propsFn.apply(null, arguments)); }catch(e){} return fn.apply(this, arguments); };
// Detection-gap signals: which CATEGORY users had to fix by hand (never the value).
manualSanitize      = _wrapCat('manual_category', manualSanitize, p => ({ category: p, source: 'selection' }));
addWatchTerm        = _wrapCat('manual_category', addWatchTerm, (t, p) => ({ category: p, source: 'watch_list' }));
setWatchTermCategory= _wrapCat('manual_category', setWatchTermCategory, (t, p) => ({ category: p, source: 'watch_row' }));
tmRetag             = _wrapCat('manual_category', tmRetag, p => ({ category: p, source: 'retag', from: (tmToken || '').replace(/_\d+$/, '') }));
redactLeakValue     = _wrapCat('leak_fix', redactLeakValue, (v, p) => ({ category: p }));
removeMapping       = _wrapCat('false_positive', removeMapping, k => ({ category: (mapping.get(k) || {}).prefix || 'unknown', source: 'table' }));
keepOriginal        = _wrapCat('false_positive', keepOriginal, t => ({ category: String(t).replace(/_\d+$/, ''), source: 'keep_original' }));
tmUnmask            = _wrapCat('false_positive', tmUnmask, () => ({ category: (tmToken || '').replace(/_\d+$/, ''), source: 'unmask' }));
switchMode          = _wrapCat('mode_switch', switchMode, m => ({ mode: m }));
openUpgrade         = _wrapCat('upgrade_view', openUpgrade, f => ({ feature: f || 'header' }));
startTrial          = _wrapCat('trial_start', startTrial, () => ({}));
{
  const _orig = renderLeakBanner;
  renderLeakBanner = function(){
    const r = _orig.apply(this, arguments);
    try{
      const out = (outputArea.value || '').split('\n──────────── FREE LIMIT')[0];
      const cats = out.trim() ? scanLeaks(out).map(f => f.prefix + ':' + bucket(f.count)) : [];
      const sig = cats.join(',');
      if(sig && sig !== _lastLeakSig) Telemetry.track('leak_warning', { found: cats.map(c => c.replace(/[^A-Za-z0-9_\-]/g, '_')) });
      _lastLeakSig = sig;
    }catch(e){}
    return r;
  };
}
{
  const _orig = activateLicense;
  activateLicense = async function(){ const r = await _orig.apply(this, arguments); Telemetry.track('license_activate', { ok: !!(r && r.ok) }); return r; };
}
// Feature clicks (by element id — ids are fixed strings, never content)
const FEATURE_CLICKS = { btnCopy:'copy_output', btnExport:'export_text', btnJson:'export_mapping_json', btnCsv:'export_mapping_csv', btnLegend:'copy_legend',
  btnSaveCase:'case_save', btnOpenCase:'case_open', btnImport:'mapping_import', btnMerge:'merge_tokens', btnClear:'clear_session', btnReset:'reset_case',
  btnHighlight:'toggle_highlight', btnSync:'toggle_sync', btnWrap:'toggle_wrap', btnUndo:'undo', btnSample:'load_sample', btnOpenFile:'open_file',
  btnPasteSan:'paste_sanitize_copy', btnZen:'focus_mode', btnTheme:'toggle_theme', btnShortcuts:'shortcuts', btnA11y:'accessibility',
  tabWatch:'tab_watch', tabHistory:'tab_history', btnHistNew:'history_new', spAllow:'selection_allow', btnExportCfg:'config_export', btnImportCfg:'config_import',
  btnCustomToggle:'panel_custom', btnOptionsToggle:'panel_options', btnRecent:'recent_logs', onboardTry:'onboarding_try' };
document.addEventListener('click', e=>{
  const el = e.target.closest && e.target.closest('button, a, [data-buy], [data-sample], .chip[data-prefixes], .lk-fix');
  if(!el) return;
  try{
    if(el.id && FEATURE_CLICKS[el.id]) Telemetry.track('feature', { name: FEATURE_CLICKS[el.id] });
    else if(el.hasAttribute('data-buy')) Telemetry.track('checkout_click', { plan: el.getAttribute('data-buy') });
    else if(el.hasAttribute('data-sample')) Telemetry.track('feature', { name: 'sample_' + el.getAttribute('data-sample') });
    else if(el.classList.contains('lk-fix')) Telemetry.track('leak_fix_all', {});
    else if(el.matches('.chip[data-prefixes]')) Telemetry.track('feature', { name: 'summary_filter' });
  }catch(err){}
}, true);
$('profileSelect').addEventListener('change', e=> Telemetry.track('preset', { name: e.target.value || 'custom' }));
OPT_IDS.forEach(id => $(id) && $(id).addEventListener('change', e=> Telemetry.track('detector_toggle', { id, on: e.target.checked })));
window.addEventListener('error', e=>{ try{ Telemetry.track('js_error', { name: (e.error && e.error.name) || 'Error', at: String(e.lineno || 0) + ':' + String(e.colno || 0) }); }catch(_){} });

// Usage-stats toggle (Options panel)
{
  const cb = $('chkUsage'), row = $('usageRow');
  if(cb){
    cb.checked = Telemetry.pref();
    if(!Telemetry.configured && row) row.hidden = true;           // nothing to opt out of
    cb.addEventListener('change', ()=>{
      if(!cb.checked) Telemetry.track('usage_stats_off', {});
      Telemetry.setPref(cb.checked);
      toast(cb.checked ? 'Thanks — anonymous usage stats help us improve detection.' : 'Usage stats off. Nothing is sent.');
    });
  }
}

// ================= SHARE =================
function shareUrl(source){ const base = (window.SANITIZER_CONFIG && window.SANITIZER_CONFIG.site_url) || 'https://datasanitizer.app/'; return base + '?utm_source=' + source + '&utm_medium=app_share&utm_campaign=referral'; }
const SHARE_TEXT = 'Data Sanitizer redacts secrets, IPs, hosts and users from logs before you paste them into ChatGPT or Claude — reversibly, 100% in the browser.';
function openShare(){
  $('shUrl').value = shareUrl('copy');
  $('shLinkedIn').href = 'https://www.linkedin.com/sharing/share-offsite/?url=' + encodeURIComponent(shareUrl('linkedin'));
  $('shX').href = 'https://twitter.com/intent/tweet?text=' + encodeURIComponent(SHARE_TEXT) + '&url=' + encodeURIComponent(shareUrl('x'));
  $('shReddit').href = 'https://www.reddit.com/submit?url=' + encodeURIComponent(shareUrl('reddit')) + '&title=' + encodeURIComponent('Data Sanitizer — redact logs before pasting into AI');
  $('shMail').href = 'mailto:?subject=' + encodeURIComponent('A tool for pasting logs into AI safely') + '&body=' + encodeURIComponent(SHARE_TEXT + '\n\n' + shareUrl('email'));
  $('shNative').hidden = !navigator.share;
  $('shareModal').hidden = false;
  Telemetry.track('share_open', {});
}
$('btnShare').addEventListener('click', openShare);
$('shClose').addEventListener('click', ()=> $('shareModal').hidden = true);
$('shareModal').addEventListener('click', e=>{ if(e.target.id === 'shareModal') $('shareModal').hidden = true; });
$('shCopy').addEventListener('click', async ()=>{
  const u = $('shUrl').value;
  try{ await navigator.clipboard.writeText(u); }catch(e){ $('shUrl').select(); document.execCommand('copy'); }
  toast('Link copied — thanks for sharing!', true); Telemetry.track('share', { method: 'copy' });
});
['shLinkedIn','shX','shReddit','shMail'].forEach(id => $(id).addEventListener('click', ()=> Telemetry.track('share', { method: id.slice(2).toLowerCase() })));
$('shNative').addEventListener('click', async ()=>{
  try{ await navigator.share({ title: 'Data Sanitizer', text: SHARE_TEXT, url: shareUrl('native') }); Telemetry.track('share', { method: 'native' }); }catch(e){}
});

// ================= FEEDBACK / BUG REPORT =================
let fbKind = 'bug';
function diagnostics(){
  const cats = {}; for(const v of mapping.values()) cats[v.prefix] = (cats[v.prefix] || 0) + 1;
  return {
    app_version: (()=>{ try{ return chrome.runtime.getManifest().version; }catch(e){ return APP_VERSION; } })(),
    surface: inExtension() ? 'extension' : 'web', plan: (license && license.valid) ? 'pro' : (trialActive() ? 'trial' : 'free'),
    browser: (navigator.userAgent || '').replace(/\s+/g, ' ').slice(0, 160), language: navigator.language || '',
    screen: window.innerWidth + 'x' + window.innerHeight, mode: appMode,
    preset: ($('profileSelect') && $('profileSelect').value) || 'custom',
    detectors_on: OPT_IDS.filter(id => $(id) && $(id).checked).join(','),
    input_lines: rawInput.value ? rawInput.value.split(/\r\n|\r|\n/).length : 0,
    token_counts_by_category: cats, watch_terms: watchTermCount()
  };
}
function openFeedback(kind){
  fbKind = kind || 'bug';
  document.querySelectorAll('#fbTabs button').forEach(b => b.classList.toggle('on', b.dataset.kind === fbKind));
  $('fbStatus').textContent = ''; $('fbStatus').className = 'fb-status';
  $('fbDiagPreview').textContent = JSON.stringify(diagnostics(), null, 1);
  $('fbDiagPreview').hidden = !$('fbDiag').checked;
  try{ const e = localStorage.getItem('sanitizer_trial_email'); if(e && !$('fbEmail').value) $('fbEmail').value = e; }catch(e){}
  $('feedbackModal').hidden = false;
  setTimeout(()=> $('fbText').focus(), 0);
  Telemetry.track('feedback_open', { kind: fbKind });
}
$('btnFeedback').addEventListener('click', ()=> openFeedback('bug'));
$('fbClose').addEventListener('click', ()=> $('feedbackModal').hidden = true);
$('feedbackModal').addEventListener('click', e=>{ if(e.target.id === 'feedbackModal') $('feedbackModal').hidden = true; });
$('fbTabs').addEventListener('click', e=>{ const b = e.target.closest('button[data-kind]'); if(!b) return; fbKind = b.dataset.kind; document.querySelectorAll('#fbTabs button').forEach(x => x.classList.toggle('on', x === b)); });
$('fbDiag').addEventListener('change', ()=> $('fbDiagPreview').hidden = !$('fbDiag').checked);
$('fbSend').addEventListener('click', async ()=>{
  const text = $('fbText').value.trim(), email = $('fbEmail').value.trim(), st = $('fbStatus');
  if(text.length < 5){ st.className = 'fb-status err'; st.textContent = 'Please describe what happened.'; return; }
  if(email && !validEmail(email)){ st.className = 'fb-status err'; st.textContent = 'That email doesn’t look right (or leave it empty).'; return; }
  const C = window.SANITIZER_CONFIG || {};
  const payload = { _subject: 'Data Sanitizer — ' + fbKind.replace('_', ' '), kind: fbKind, message: text.slice(0, 4000), email: email || undefined,
                    source: 'in_app_feedback', diagnostics: $('fbDiag').checked ? diagnostics() : undefined };
  const btn = $('fbSend'); btn.disabled = true; st.className = 'fb-status'; st.textContent = 'Sending…';
  let ok = false;
  if(C.feedback_webhook){
    try{
      const res = await fetch(C.feedback_webhook, { method: 'POST', headers: { 'Accept': 'application/json', 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
      ok = res.ok;
    }catch(e){ ok = false; }
  }
  btn.disabled = false;
  Telemetry.track('feedback_sent', { kind: fbKind, ok, with_diagnostics: $('fbDiag').checked, with_email: !!email });
  if(ok){
    st.className = 'fb-status ok'; st.textContent = 'Thank you — received. ' + (email ? 'We’ll reply by email.' : '');
    $('fbText').value = '';
    setTimeout(()=> $('feedbackModal').hidden = true, 1600);
  } else {
    // Fallback: open the user's mail client with the same content.
    const to = C.support_email || 'support@datasanitizer.app';
    const body = text + ($('fbDiag').checked ? '\n\n--- diagnostics ---\n' + JSON.stringify(diagnostics(), null, 1) : '');
    location.href = 'mailto:' + to + '?subject=' + encodeURIComponent(payload._subject) + '&body=' + encodeURIComponent(body.slice(0, 1800));
    st.className = 'fb-status err'; st.textContent = 'Couldn’t send from here — opened your email app instead.';
  }
});
document.addEventListener('keydown', e=>{ if(e.key === 'Escape'){ ['feedbackModal','shareModal'].forEach(id => { const m = $(id); if(m) m.hidden = true; }); } });
// app_open waits for the license/trial state to load, so `plan` is accurate.
setTimeout(()=> Telemetry.track('app_open', { theme: document.documentElement.getAttribute('data-theme') || 'dark', lang: (navigator.language || '').slice(0, 5), usage_default: !Telemetry.privacySignal }), 1500);

// Attribution toggle (Options): remember the Pro/trial user's choice.
{ const ca = $('chkAttribution');
  if(ca) ca.addEventListener('change', ()=>{
    if(!freeUnlimited()){ syncAttributionToggle(); openUpgrade('attribution'); return; }
    try{ localStorage.setItem(ATTRIB_PREF_KEY, ca.checked ? 'on' : 'off'); }catch(e){}
    toast(ca.checked ? 'Signature on — copied text ends with “via datasanitizer.app”.' : 'Signature off — copied text has no attribution line.', true);
  });
  syncAttributionToggle(); }

// ---- Design v2: header menu, collapsible mapping panel, shortcut hint ----
{ const k = $('sanKbd'); if(k) k.textContent = IS_MAC ? '⌘↵' : 'Ctrl↵'; }
// Close the header ⋯ menu after choosing an item (the chosen action opens its own UI).
{ const tools = $('hdrTools'); if(tools) tools.addEventListener('click', e=>{ if(e.target.closest('.menu-item')) setTimeout(()=> document.body.classList.remove('hdr-open'), 0); }, true); }   // capture: runs before an item re-renders itself
// Mapping panel: collapsed by default on desktop so the logs get the space; remembered.
const MAP_COLLAPSE_KEY = 'sanitizer_map_collapsed_v1';
function setMapCollapsed(on, remember){
  document.body.classList.toggle('map-collapsed', !!on);
  const b = $('btnMapCollapse'); if(b){ b.setAttribute('aria-expanded', on ? 'false' : 'true'); b.title = on ? 'Show the mapping panel' : 'Hide the mapping panel'; }
  if(remember){ try{ localStorage.setItem(MAP_COLLAPSE_KEY, on ? '1' : '0'); }catch(e){} }
}
{ let saved = null; try{ saved = localStorage.getItem(MAP_COLLAPSE_KEY); }catch(e){}
  setMapCollapsed(saved == null ? true : saved === '1', false); }
$('btnMapCollapse').addEventListener('click', ()=> setMapCollapsed(!document.body.classList.contains('map-collapsed'), true));
{ const _orig = showBottomTab;
  showBottomTab = function(which){ if(document.body.classList.contains('map-collapsed')) setMapCollapsed(false, true); return _orig.apply(this, arguments); }; }

// initial state — both extra panels start collapsed and out of the way
setCustomPanel(false);
setOptionsPanel(false);
loadConfig();          // restore saved rules/settings for this browser
loadUsage();           // restore today's free-usage meter
loadLicense();         // restore Pro state, then re-verify in the background
validateLicense();
updateRegexCount();
updateLineCounts();
updateOptMeta();
updateEmptyState();
renderTable();
renderWatch();
refreshHistCount();
  updateOutputButtons();
// gentle one-time discoverability nudge
// (once per browser — not on every launch)
{ let tipSeen = false; try{ tipSeen = localStorage.getItem('sanitizer_tip_select_v1') === '1'; }catch(e){}
  if(!tipSeen){ setTimeout(()=> toast('Tip: select any value in the logs to sanitize it instantly.'), 900); try{ localStorage.setItem('sanitizer_tip_select_v1','1'); }catch(e){} } }

// ===== PWA: service worker for offline use + automatic updates =====
// The service worker serves the app network-first, so an online launch always
// gets the newest version (auto-update), and falls back to cache when offline.
if('serviceWorker' in navigator){
  window.addEventListener('load', ()=>{
    navigator.serviceWorker.register('./sw.js').then(reg=>{
      let refreshing = false;
      navigator.serviceWorker.addEventListener('controllerchange', ()=>{
        if(refreshing) return; refreshing = true;
      });
      reg.addEventListener('updatefound', ()=>{
        const nw = reg.installing;
        if(!nw) return;
        nw.addEventListener('statechange', ()=>{
          if(nw.state === 'installed' && navigator.serviceWorker.controller){
            toast('New version installed — it will apply next time you open the app.');
          }
        });
      });
      // check for updates periodically while the app stays open
      setInterval(()=> reg.update().catch(()=>{}), 60*60*1000);
    }).catch(()=>{});
  });
}
