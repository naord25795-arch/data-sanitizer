#!/usr/bin/env node
'use strict';
// The benchmark (release R9, 1.14.6): how well the engine does, by category, on synthetic texts with ground truth
// (tests/benchmark-gen.js). Runs the engine alone in plain Node (src/pwa/app/engine.js), default settings, in seconds.
// docs/TESTS.md, "Benchmark", says how to read it and how to add a shape.
//
//   node tests/benchmark.js                 the fixed set (seed 9, 1,000 cases, 2,000 texts): the score table, then a
//                                           comparison with tests/baseline/benchmark-baseline.json; exit 1 when a score
//                                           drops below the baseline by more than the tolerance (a step of run-all.js)
//   node tests/benchmark.js --misses 20     also the 20 worst misses, each with a synthetic example
//   node tests/benchmark.js --misses 20 --part general   the 20 worst misses of one part (main, files, order, tidy, general)
//   node tests/benchmark.js --verbose       also recall by shape, and NAME recall by first-name origin
//   node tests/benchmark.js --fresh         new random seeds, for exploring (no comparison); --seed N to repeat one
//   node tests/benchmark.js --update        record the scores as the new baseline (write in NOTES.md why)
//   node tests/benchmark.js --self-test     the scorer's own checks only (also run before every benchmark)
//   --engine FILE, --cases N, --json FILE   another engine file, another size, the full result as JSON
//   node tests/benchmark.js --resolver      the same with the resolver of R15 on (behind its switch, off by default: 1.15.5),
//                                           compared with the resolver's own baseline (the "resolver" part of the baseline file):
//                                           its order part must stay where the resolver puts it (review round 1 of R15)
//   node tests/benchmark.js --resolver --update   records the resolver's baseline only (the default engine's stays)
// Since 1.14.12 (release R11c) it also scores the page's leak banner (scanLeaks() of src/pwa/app/index.html, run beside the
// engine): how many of the engine's misses it lists, and how many of the values it lists are sensitive.
const fs = require('fs');
const path = require('path');
const ROOT = path.resolve(__dirname, '..');
const gen = require('./benchmark-gen');

const FIXED = { seed: 9, cases: 1000, files: 80, noteCases: 600, orderCases: 160, tidyCases: 140, generalCases: 380 };   // generalCases: the general formats part (R19, 1.15.8), 20 of each of its 19 shapes   // tidyCases: the paste cleanup part (R17, 1.15.6), 20 of each shape (7 shapes since 1.15.9)   // orderCases: the order part (R15, 1.15.5), 20 of each order shape   // files: the file part's cases (R11b), 20 of each file shape; noteCases: the token notes' part (R13b), 100 of each notes shape
const BASELINE = path.join(__dirname, 'baseline', 'benchmark-baseline.json');
const TOLERANCE = 0.005;        // half a point, for a score below 100%
// No tolerance at all for a score that is at 100% in the baseline, nor for what docs/RULES.md rule 9 wants byte for
// byte (Fixture 2, IOCs, a link on a public service, file hashes) or the structure the output must keep: the set is
// fixed and deterministic, so every drop is a real change.
const ZERO_TOLERANCE = new Set(['decoy.Fixture 2 line', 'decoy.IOC IP', 'decoy.defanged IOC', 'decoy.public link', 'decoy.file hash',
  'structure.aligned', 'structure.json', 'structure.csvjson', 'structure.links', 'structure.oneWay', 'structure.around', 'structure.restoreTokens', 'structure.restoreLate',
  // R13b: a wrong token note is worse than none, and a note never holds a real value.
  'notes.precision', 'notes.clean', 'notes.set.precision', 'notes.set.clean']);
// A false-positive or structure score the baseline does not have (a token prefix that had no tokens) starts from 100%.
// The banner's scores (R11c) are not false positives of the engine: a new one is only recorded.
const STARTS_PERFECT = k => !/^(?:files\.)?banner\./.test(k) && /\.precision$|^decoy\.|^structure\.|^notes\.(?:set\.)?clean$/.test(k);
function compare(base, cur) {
  const drops = [], ups = [], gone = [], added = [];
  const tolOf = (k, b) => b >= 1 - 1e-9 || ZERO_TOLERANCE.has(k) ? 0 : (base.tolerance != null ? base.tolerance : TOLERANCE);
  for (const [k, b] of Object.entries(base.gated)) {
    const c = cur[k];
    if (!c) { gone.push(k); continue; }
    const tol = tolOf(k, b.value);
    if (c.value < b.value - tol - 1e-12) drops.push(`${k} ${pct(b.value).trim()} -> ${pct(c.value).trim()}`);
    else if (c.value > b.value + 1e-12) ups.push(k);
  }
  for (const [k, c] of Object.entries(cur)) {
    if (base.gated[k]) continue;
    if (STARTS_PERFECT(k) && c.value < 1 - 1e-12) drops.push(`${k} (new) ${pct(c.value).trim()}, expected 100%`);
    else added.push(k);
  }
  return { drops, ups, gone, added };
}

// Expected token prefixes per category (a masked value with another prefix still counts for recall).
const PREFIXES = { NAME: ['NAME'], ORG: ['ORG'], USER: ['USER'], EMAIL: ['USER'], HOST: ['HOST'], DOMAIN: ['DOMAIN'], IP: ['IP_EXT', 'IP_INT', 'IP6_EXT', 'IP6_INT'], IP_INT: ['IP_INT'],
  GUID: ['GUID'], SID: ['SID'], SECRET: ['SECRET'], ID_REF: ['ID_REF'], GEO: ['GEO'], PHONE: ['PHONE'], CARD: ['CARD'], SSN: ['SSN'], IBAN: ['IBAN'], CLOUD: ['CLOUD'], MAC: ['MAC'] };
const ONE_WAY_CATS = new Set(['SECRET', 'CARD', 'SSN', 'IBAN']);   // docs/RULES.md rule 3: these values never restore and are never stored
const CAT_OF_PREFIX = { NAME: 'NAME', ORG: 'ORG', USER: 'USER', HOST: 'HOST', DOMAIN: 'DOMAIN', IP_EXT: 'IP', IP_INT: 'IP_INT', IP6_EXT: 'IP', IP6_INT: 'IP_INT', GUID: 'GUID', SID: 'SID',
  SECRET: 'SECRET', ID_REF: 'ID_REF', GEO: 'GEO', PHONE: 'PHONE', CARD: 'CARD', SSN: 'SSN', IBAN: 'IBAN', CLOUD: 'CLOUD', MAC: 'MAC' };
const CAT_ORDER = ['NAME', 'ORG', 'USER', 'EMAIL', 'HOST', 'DOMAIN', 'IP', 'IP_INT', 'GUID', 'SID', 'SECRET', 'ID_REF', 'GEO', 'PHONE', 'CARD', 'SSN', 'IBAN', 'CLOUD', 'MAC'];

// ---- what "any part stays readable" means, per category -------------------------------------------------------
// parts: ranges of the value that each must not stay readable; run:N: no readable run of N letters or digits;
// digits:N: no N digits readable.
const GENERIC = {
  ORG: new Set(['ltd', 'inc', 'gmbh', 'llc', 'sas', 'plc', 'group', 'b', 'v', 'co', 'corp', 'corporation', 'company', 'limited', 'sa', 'ag', 'bv']),
  USER: new Set(['adm', 'svc', 'admin']),
  EMAIL: new Set(['example', 'com', 'net', 'org', 'onmicrosoft', 'ext', 'mail', 'adm', 'svc']),
  DOMAIN: new Set(['local', 'corp', 'internal', 'lan', 'ad', 'com', 'net', 'org', 'de', 'co', 'il', 'onmicrosoft', 'example']),
  HOST: new Set(['desktop', 'laptop', 'kiosk', 'jumpbox', 'reception', 'desk']),
  CLOUD: new Set(['rg', 'law', 'sentinel', 'prod', 'sec', 'soc', 'infra', 'backups', 'arn', 'aws', 'iam', 'user']),
};
function rangesOf(text, re, keep) { const out = []; for (const m of text.matchAll(re)) if (keep(m[0])) out.push([m.index, m.index + m[0].length]); return out; }
function leakRule(cat, text) {
  const words = /[\p{L}\p{M}][\p{L}\p{M}'’]*/gu, runs = /[\p{L}][\p{L}\d]*/gu;
  switch (cat) {
    case 'NAME': case 'GEO': return { parts: rangesOf(text, words, w => w.length >= 2) };
    case 'ORG': { const p = rangesOf(text, words, w => !GENERIC.ORG.has(w.toLowerCase())); return { parts: p.length ? p : [[0, text.length]] }; }
    case 'USER': case 'EMAIL': { const p = rangesOf(text, runs, w => w.length >= 3 && !GENERIC[cat].has(w.toLowerCase())); return { parts: p.length ? p : [[0, text.length]] }; }
    case 'DOMAIN': { const p = rangesOf(text, /[^.]+/g, w => !GENERIC.DOMAIN.has(w.toLowerCase())); return { parts: p.length ? p : [[0, text.length]] }; }
    case 'HOST': return { parts: [[0, text.length], ...rangesOf(text, /[^-_.]+/g, w => w.length >= 4 && !GENERIC.HOST.has(w.toLowerCase()) && !/^(sql|dc|fs|app|web|exch|vpn|rds|srv)\d*$/i.test(w))] };
    case 'CLOUD': { const p = rangesOf(text, /[^-_.:/]+/g, w => (w.length >= 3 && !GENERIC.CLOUD.has(w.toLowerCase()))); return { parts: p.length ? p : [[0, text.length]] }; }
    case 'SID': return { parts: rangesOf(text, /\d+/g, () => true) };
    case 'GUID': case 'MAC': return { run: 6 };
    case 'SECRET': return { run: 5 };
    case 'PHONE': case 'CARD': case 'IBAN': return { digits: 4 };
    default: return { parts: [[0, text.length]] };   // IP, ID_REF, SSN
  }
}
function isLeaked(rule, kept, s, e, text) {
  if (rule.parts) return rule.parts.some(([a, b]) => { for (let i = s + a; i < s + b; i++) if (!kept[i]) return false; return true; });
  if (rule.run) { let n = 0; for (let i = s; i < e; i++) { if (kept[i] && /[\p{L}\d]/u.test(text[i])) { if (++n >= rule.run) return true; } else n = 0; } return false; }
  if (rule.digits) { let n = 0; for (let i = s; i < e; i++) if (kept[i] && /\d/.test(text[i])) n++; return n >= rule.digits; }
  return false;
}

// ---- alignment: which input characters the output kept, and what each token replaced -----------------------
// The engine only replaces spans with tokens. Each token is matched to one of its originals in the mapping; when none
// fits there (an encoded form, a composite), it takes whatever lies before the next piece that does fit.
function tokenIndex(entries) {
  const idx = new Map();
  for (const [key, info] of entries) {
    if (!info || !info.token) continue;
    let t = idx.get(info.token);
    if (!t) idx.set(info.token, t = { prefix: info.prefix || info.token.replace(/_\d+$/, ''), oneWay: info.css === 'secret', originals: new Set() });
    if (info.css === 'secret') t.oneWay = true;
    t.originals.add(String(key).toLowerCase());
    if (info.displayOriginal) t.originals.add(String(info.displayOriginal).toLowerCase());
  }
  for (const t of idx.values()) t.list = [...t.originals].filter(Boolean).sort((a, b) => b.length - a.length);
  return idx;
}
const escRe = s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
function segment(out, idx) {
  const toks = [...idx.keys()].sort((a, b) => b.length - a.length);
  if (!toks.length) return [{ tok: false, text: out, out: [0, out.length] }];
  const re = new RegExp('(?:' + toks.map(escRe).join('|') + ')(?!\\d)', 'g');
  const segs = []; let last = 0;
  for (const m of out.matchAll(re)) { if (m.index > last) segs.push({ tok: false, text: out.slice(last, m.index) }); segs.push({ tok: true, text: m[0] }); last = m.index + m[0].length; }
  if (last < out.length) segs.push({ tok: false, text: out.slice(last) });
  let o = 0; for (const s of segs) { s.out = [o, o + s.text.length]; o += s.text.length; }
  return segs;
}
function align(input, out, idx) {
  const segs = segment(out, idx), n = segs.length, L = input.length;
  const low = input.toLowerCase().length === L ? input.toLowerCase() : null;
  const at = (p, o) => low ? low.startsWith(o, p) : input.substr(p, o.length).toLowerCase() === o;
  const origs = s => (idx.get(s.text) || { list: [] }).list;
  const starts = (j, from) => {          // where segment j can start, from position `from` on
    if (j === n) return [L];
    const s = segs[j], res = [];
    if (!s.tok) { let q = input.indexOf(s.text, from); while (q >= 0 && res.length < 60) { res.push(q); q = input.indexOf(s.text, q + 1); } return res; }
    for (let q = from; q < Math.min(L, from + 400) && res.length < 60; q++) if (origs(s).some(o => at(q, o))) res.push(q);
    return res;
  };
  const dead = new Set(), path = new Array(n);
  let steps = 0;
  const go = (i, p) => {
    if (i === n) return p === L;
    const key = i * (L + 1) + p; if (dead.has(key) || ++steps > 400000) return false;
    const s = segs[i];
    if (!s.tok) {
      if (input.startsWith(s.text, p) && go(i + 1, p + s.text.length)) { path[i] = [p, p + s.text.length]; return true; }
      // The one character an engine may add (R17, 1.15.6): a space between a token and a digit right after it, where the input had
      // none (NAME_01 2026-11-10 for "Jane Roe2026-11-10"), since a token glued to a digit cannot be read or restored.
      if (i > 0 && segs[i - 1].tok && /^ \d/.test(s.text) && input.startsWith(s.text.slice(1), p) && go(i + 1, p + s.text.length - 1)) { path[i] = [p, p + s.text.length - 1]; s.spaced = true; return true; }
      // ... and a space between a word and a token right after it (Device name HOST_01 for "Device nameWS-FIN-07").
      if (i + 1 < n && segs[i + 1].tok && /[\p{L}\p{N}_] $/u.test(s.text) && input.startsWith(s.text.slice(0, -1), p) && go(i + 1, p + s.text.length - 1)) { path[i] = [p, p + s.text.length - 1]; return true; }
      dead.add(key); return false;
    }
    const tried = new Set();
    for (const o of origs(s)) { const q = p + o.length; if (o && !tried.has(q) && at(p, o)) { tried.add(q); if (go(i + 1, q)) { path[i] = [p, q]; return true; } } }
    for (const q of starts(i + 1, p + 1)) { if (tried.has(q)) continue; tried.add(q); if (go(i + 1, q)) { path[i] = [p, q]; s.loose = true; return true; } }
    dead.add(key); return false;
  };
  if (!go(0, 0)) return null;
  const kept = new Uint8Array(L), tokens = [];
  segs.forEach((s, i) => { s.in = path[i]; if (s.tok) tokens.push({ token: s.text, start: s.in[0], end: s.in[1], loose: !!s.loose, seg: s }); else kept.fill(1, s.in[0], s.in[1]); });
  // Input position -> output position, for the start (side 0) or the end (side 1) of a span.
  const mapPos = (p, side) => {
    for (const s of segs) {
      const [a, b] = s.in;
      if (side === 0 ? (p >= a && p < b) : (p > a && p <= b)) return s.tok ? s.out[side] : s.out[0] + (s.spaced ? 1 : 0) + (p - a);
    }
    return side === 0 ? (segs.length ? segs[segs.length - 1].out[1] : 0) : 0;
  };
  return { segs, kept, tokens, mapPos };
}

// ---- one paste --------------------------------------------------------------------------------------------
const linkShape = s => ({ scheme: (s.match(/^[a-z]+:\/\//i) || [''])[0].toLowerCase(), skel: s.replace(/[^/?&=#:@]/g, ''), keys: [...s.matchAll(/[?&]([^=&#]+)=/g)].map(m => m[1]).join('&') });
function parseJsonGroup(group, s) {
  try { JSON.parse(group === 'csvjson' ? s.replace(/^"|"$/g, '').replace(/""/g, '"') : s); return true; } catch (e) { return false; }
}
// Every spelling of one value in a case, lower case, and the words they are made of: its entity; for a person, every
// form (the name and its parts, the account, UPN, address, guest UPN), since the engine merges a person's spellings and
// the local part of the address into one NAME token and links or merges the account forms (rule 6);
// for the customer's domain names (NetBIOS, AD domain, tenant) all of them, since they fold by their first label
// (docs/ENGINE.md, "Identity and merging").
function entGroup(ent) {
  const m = String(ent).match(/^(k\d+:(?:req|col|mgr|an1|an2|pm|heb|rcp\d+)):[A-Z]+\d*$/); if (m) return m[1];   // a person: name, accounts, addresses
  const d = String(ent).match(/^(k\d+):dom:/); if (d) return d[1] + ':DOMAINS';
  return ent;
}
const wordsOf = t => t.toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '').split(/[^\p{L}\p{N}]+/u).filter(Boolean);
function spellings(spans, ent) {
  const key = entGroup(ent), cache = spans.__sp || (spans.__sp = new Map());
  if (!cache.has(key)) {
    const vs = spans.filter(x => x.k === 'v' && entGroup(x.ent) === key);
    cache.set(key, { texts: new Set(vs.map(x => x.text)), nameWords: new Set(vs.filter(x => x.cat === 'NAME').map(x => x.text).flatMap(wordsOf)) });
  }
  return cache.get(key);
}
// A restored text is a spelling of the value when it is one of the value's spellings in the case, as written (letter
// case, spaces and punctuation included); or the domain\user form of one; or, for a person's NAME token, a name made
// only of the words of that person's names (the full name a tag's first and last name restore as).
const NAME_SHAPE = /^[\p{L}\p{M}]+(?:(?:['’.-]| |, )[\p{L}\p{M}]+)*$/u;   // words with one separator between them, nothing around
function isSpelling(sp, got, prefix) {
  if (sp.texts.has(got)) return true;
  if (got.includes('\\') && sp.texts.has(got.slice(got.lastIndexOf('\\') + 1))) return true;
  return prefix === 'NAME' && NAME_SHAPE.test(got) && wordsOf(got).length > 0 && wordsOf(got).every(w => sp.nameWords.has(w));
}
function scorePaste(paste, out, entries, restored, revMap, pairs) {
  const input = paste.text, idx = tokenIndex(entries), al = align(input, out, idx);
  const res = { shape: paste.shape, aligned: !!al, values: [], tokens: [], decoys: [], json: [], links: [], restore: false };
  const spans = paste.spans;
  if (!al) {   // never expected: the engine changed text beyond replacing values. Count every value whose text shows.
    for (const sp of spans) if (sp.k === 'v') res.values.push({ cat: sp.cat, ent: sp.ent, at: sp.at, text: sp.text, start: sp.start, end: sp.end, leaked: out.includes(sp.text), masked: !out.includes(sp.text), token: null, typeOk: false });
    for (const sp of spans) if (sp.k === 'd') res.decoys.push({ kind: sp.kind, text: sp.text, ok: out.includes(sp.text), start: sp.start });
    return res;
  }
  const owner = new Int32Array(input.length).fill(-1);
  spans.forEach((sp, i) => owner.fill(i, sp.start, sp.end));
  for (const t of al.tokens) {
    const hit = { v: new Set(), d: new Set(), n: 0, st: 0, al: 0 };
    // st: template characters the token took (any, a space too: "card CARD_01exp" lost the space); al: letters or digits among them.
    for (let i = t.start; i < t.end; i++) { const o = owner[i]; if (o < 0) { hit.st++; if (/[\p{L}\d]/u.test(input[i])) hit.al++; } else if (spans[o].k === 'v') hit.v.add(o); else if (spans[o].k === 'd') hit.d.add(o); else hit.n++; }
    const info = idx.get(t.token);
    t.prefix = info ? info.prefix : t.token.replace(/_\d+$/, '');
    if (hit.v.size) { t.kind = 'tp'; t.wide = hit.st > 0 || hit.d.size > 0; t.at = spans[[...hit.v][0]].at; }
    else if (hit.d.size) { t.kind = 'fp'; t.over = 'decoy: ' + spans[[...hit.d][0]].kind; t.overText = spans[[...hit.d][0]].text; }
    else if (hit.al) { t.kind = 'fp'; t.over = 'template text'; t.overText = input.slice(t.start, t.end); }
    else t.kind = 'neutral';
    res.tokens.push(t);
  }
  for (const sp of spans) {
    if (sp.k === 'd') { let ok = true; for (let i = sp.start; i < sp.end; i++) if (!al.kept[i]) { ok = false; break; } res.decoys.push({ kind: sp.kind, text: sp.text, ok, start: sp.start, end: sp.end }); continue; }
    if (sp.k !== 'v') continue;
    const rule = leakRule(sp.cat, sp.text), leaked = isLeaked(rule, al.kept, sp.start, sp.end, input);
    const cover = new Map();
    for (const t of res.tokens) { const ov = Math.min(t.end, sp.end) - Math.max(t.start, sp.start); if (ov > 0) cover.set(t.token, (cover.get(t.token) || 0) + ov); }
    const token = [...cover.entries()].sort((a, b) => b[1] - a[1])[0];
    const prefix = token ? (idx.get(token[0]) || {}).prefix || token[0].replace(/_\d+$/, '') : null;
    // A secret, card, SSN or IBAN must be under one-way tokens only (rule 3): a restorable token would carry it into
    // exports, case files and History.
    const oneWayOk = !ONE_WAY_CATS.has(sp.cat) || !cover.size ? null : [...cover.keys()].every(t => (idx.get(t) || {}).oneWay);
    res.values.push({ cat: sp.cat, ent: sp.ent, at: sp.at, sub: sp.sub, first: sp.first, text: sp.text, start: sp.start, end: sp.end, leaked, masked: !!token, token: token ? token[0] : null, prefix, typeOk: !!token && (PREFIXES[sp.cat] || []).includes(prefix), oneWayOk });
  }
  for (const g of paste.groups) {
    const a = al.mapPos(g.start, 0), b = al.mapPos(g.end, 1), o = out.slice(a, b), s = input.slice(g.start, g.end);
    if (g.group === 'link') { const x = linkShape(s), y = linkShape(o); res.links.push({ ok: x.scheme === y.scheme && x.skel === y.skel && x.keys === y.keys, start: g.start, in: s, out: o }); }
    else { if (!parseJsonGroup(g.group, s)) throw new Error('benchmark-gen made invalid JSON in ' + paste.shape); res.json.push({ group: g.group, ok: parseJsonGroup(g.group, o), start: g.start }); }
  }
  // Restore: every token back to its value, one-way tokens kept as tokens (docs/TOKENS.md, "Restore rules").
  let expect = '';
  for (const s of al.segs) expect += s.tok && (idx.get(s.text) || {}).oneWay ? s.text : input.slice(s.in[0], s.in[1]);
  res.restore = restored === expect;
  res.restoreDiff = res.restore ? null : firstDiff(expect, restored);
  // Token by token: each token over a value gives back what it replaced, or another spelling of the same value. One
  // person, account or GUID shares one token on purpose (rule 6), so a first name that restores as the full name, an
  // account that restores as its domain\user form or a truncated GUID that restores whole is a spelling of the same
  // value; anything else (another person, a broken value, no value) is not.
  res.restoreBad = []; res.restoreTokens = 0; res.restoreTokensOk = 0;
  // A token inside a pair Restore replaces as one (R13: DOMAIN_01\USER_02, user=USER_01 in a link's query; R5: USER_05@domain) gives back
  // its part of the pair.
  const pairGot = s => {
    const m = (pairs || []).find(x => x.start <= s.out[0] && x.end >= s.out[1] && x.text.length > s.text.length);
    if (!m) return undefined;
    const bs = /^[A-Za-z0-9_]+?(\\{1,2})[A-Za-z0-9_]+$/.exec(m.text);
    if (bs) { const i = m.value.indexOf(bs[1]); return i < 0 ? undefined : s.out[0] === m.start ? m.value.slice(0, i) : m.value.slice(i + bs[1].length); }
    // user=USER_01 in a link's query (R13 review round 2): the token gives back what follows the "=".
    const eq = /^[A-Za-z0-9_.\-]+=/.exec(m.text);
    if (eq) return s.out[0] === m.start + eq[0].length ? m.value.slice(m.value.indexOf('=') + 1) : undefined;
    const at = /@|%40/i.exec(m.text);
    if (at && s.out[0] === m.start) { const j = m.value.toLowerCase().lastIndexOf(at[0].toLowerCase()); return j > 0 ? m.value.slice(0, j) : undefined; }
    return undefined;
  };
  for (const s of al.segs) {
    if (!s.tok || (idx.get(s.text) || {}).oneWay) continue;
    const under = []; for (let i = s.in[0]; i < s.in[1]; i++) { const o = owner[i]; if (o >= 0 && spans[o].k === 'v' && !under.includes(o)) under.push(o); }
    if (!under.length) continue;
    res.restoreTokens++;
    const pg = revMap ? pairGot(s) : undefined;
    const want = input.slice(s.in[0], s.in[1]), got = revMap ? (pg !== undefined ? pg : revMap.get(s.text.toUpperCase())) : want;
    if (got === want) { res.restoreTokensOk++; continue; }
    const g = (got || '').toLowerCase(), wl = want.toLowerCase(), prefix = s.text.replace(/_\d+$/, '');
    const firstLabel = x => x.toLowerCase().split(/[.\\]/)[0];
    // CONTOSO, contoso.local, contoso.onmicrosoft.com share one DOMAIN token: a spelling of the customer's domains in
    // this case, as written, with the same first label.
    const same = got != null && (under.some(o => isSpelling(spellings(paste.allSpans || spans, spans[o].ent), got, prefix))
      || (prefix === 'DOMAIN' && (paste.caseText || input).includes(got) && firstLabel(got) === firstLabel(want)));
    if (same) res.restoreTokensOk++;
    const why = got == null ? 'nothing' : g === wl ? 'another letter case' : g.includes(wl) ? 'the whole value for a part of it' : wl.includes(g) ? 'a part of the value for the whole' : same ? 'another spelling' : 'another text';
    if (!res.restore || !same) res.restoreBad.push({ prefix: s.text.replace(/_\d+$/, ''), why, want, got, same, start: s.in[0] });
  }
  res.al = al;
  return res;
}
function firstDiff(a, b) { let i = 0; while (i < a.length && a[i] === b[i]) i++; return { at: i, expect: a.slice(Math.max(0, i - 20), i + 30), got: (b || '').slice(Math.max(0, i - 20), i + 30) }; }

// ---- the token notes (R13b) -----------------------------------------------------------------------------------
// tokenNotes() of the engine gives a hint per token of the output (the "Token notes" of the AI prompt header). Each note is judged against
// the ground truth: the role a piece of the generator carries (`role`: a host's role, an account's kind, a lookalike domain with the
// change it was made by, an internal IP). A note is right when what it says is true of every value of its token: a host's role, or
// "server" for any server and "workstation" for a Windows default name; an account's kind; a guest UPN, with the guest's own address
// when it names one; a domain that imitates the customer's (never the customer's own, an employee's address or an unrelated name) by the
// change it names, measured here on the names themselves; internal IPs that do share their /24. Precision: right notes out of all
// (a wrong hint is worse than none). Coverage: the values with such a role whose token got a right note. Clean: no note holds a real value
// of the case whole, and every word of a note is a token or a word of the engine's phrases (docs/RULES.md rule 3 of R13b, "never a real
// value or any piece of one").
const NOTE_HOST = { 'domain controller': ['dc'], 'SQL server': ['sql'], 'Exchange server': ['exchange'], 'file server': ['file'], 'ADFS server': ['adfs'],
  'certificate authority': ['ca'], 'web server': ['web'], 'server': ['dc', 'sql', 'exchange', 'file', 'adfs', 'ca', 'web', 'server', 'vpn gateway', 'jump server', 'Windows Server'],
  'workstation': ['workstation', 'winDefault', 'developer laptop'], 'personal machine (Windows default name)': ['winDefault'] };
const NOTE_ACCOUNT = { 'service account': ['service', 'admin service'], 'admin account': ['admin'], 'admin service account': ['admin service'], 'shared mailbox': ['mailbox'] };
const NOTE_WORTHY = new Set(['dc', 'sql', 'exchange', 'file', 'adfs', 'ca', 'web', 'server', 'workstation', 'winDefault', 'service', 'admin', 'admin service', 'mailbox', 'guest', 'lookalike']);
const NOTE_KIND = { 'one character changed': 'changed', 'one character added': 'added', 'one character missing': 'missing', 'a hyphen added': 'hyphen', 'a word added': 'word', 'another top-level domain': 'tld' };
const TOKEN_RE = /[A-Z][A-Z0-9]*(?:_[A-Z]+)*_\d{2,}(?!\d)/g;
const safeDecode = v => { try { return decodeURIComponent(v); } catch (e) { return v; } };
// The registrable name and ending of a domain, by the judge's own reading (two labels for co.il, co.uk…).
function judgeDomain(d) {
  const l = String(d).toLowerCase().split('.');
  if (l.length < 2) return { name: l[0], tld: null };
  const n = l.length >= 3 && l[l.length - 1].length === 2 && ['co', 'com', 'org', 'net', 'ac', 'gov'].includes(l[l.length - 2]) ? 2 : 1;
  return { name: l[l.length - n - 1], tld: l.slice(-n).join('.') };
}
// The change that makes `b` into `a`, from the note's list, measured directly (one edit, or a word before or after the whole name).
function editKind(a, b) {
  if (!a || !b || a === b) return null;
  if (a.length === b.length) { let d = 0; for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) d++; return d === 1 ? 'changed' : null; }
  if (a.length === b.length + 1) { for (let i = 0; i < a.length; i++) if (a.slice(0, i) + a.slice(i + 1) === b) return a[i] === '-' ? 'hyphen' : 'added'; return null; }
  if (a.length + 1 === b.length) { for (let i = 0; i < b.length; i++) if (b.slice(0, i) + b.slice(i + 1) === a) return 'missing'; return null; }
  const extra = a.startsWith(b) ? a.slice(b.length) : a.endsWith(b) ? a.slice(0, a.length - b.length) : null;
  return extra != null && /^-?[a-z]{2,}[0-9]*-?$/.test(extra) && !/^-.*-$/.test(extra) ? 'word' : null;
}
// The names a reference token stands for: a domain's registrable name with its ending, a NetBIOS name, a tenant, an organization's name
// without a legal suffix (letters and digits).
function refNames(t) {
  const out = [];
  for (const o of t.originals) {
    const ten = /(?:^|\.)([a-z0-9-]+)\.onmicrosoft\.(?:com|us)$/.exec(o);
    if (ten) out.push({ name: ten[1], tld: null });
    else if (o.includes('.')) out.push(judgeDomain(o));
    else out.push({ name: o.replace(/[\s,]+(?:ltd|inc|gmbh|llc|sas|b\.v\.|plc|group|corp|corporation|limited|sa|ag|bv)\.?$/i, '').replace(/[^a-z0-9]/g, ''), tld: null });
  }
  return out;
}
function scoreNotes(paste, out, notes, entries, truth, phrases) {
  const idx = tokenIndex(entries), res = { given: notes.length, right: 0, wrong: [], coverable: 0, covered: 0, clean: 0, kinds: {} };
  const rolesOf = tok => { const t = idx.get(tok), spans = []; if (!t) return spans;
    for (const o of t.originals) for (const c of new Set([o, o.split('\\').pop(), safeDecode(o).toLowerCase()])) for (const sp of truth.get(c) || []) spans.push(sp);
    return spans; };
  const ipOf = tok => { const t = idx.get(tok); return t ? [...t.originals].find(o => /^\d+\.\d+\.\d+\.\d+$/.test(o)) : null; };
  const net = ip => ip ? ip.split('.').slice(0, 3).join('.') : null;
  const ipTokens = [...idx.entries()].filter(([, t]) => t.prefix === 'IP_INT').map(([k]) => k);
  const judge = (tok, part) => {
    const spans = rolesOf(tok), roles = spans.map(s => s.role);
    if (NOTE_HOST[part]) return roles.length > 0 && roles.every(r => NOTE_HOST[part].includes(r));
    if (NOTE_ACCOUNT[part]) return roles.length > 0 && spans.every(s => NOTE_ACCOUNT[part].includes(s.role) || (part === 'shared mailbox' && s.mailbox));
    // Without the link only when the case holds no token for the guest's own address (review round 1: a dropped link is a lost hint).
    if (part === 'guest account (#EXT#)') return roles.length > 0 && spans.every(s => s.role === 'guest' && !(s.home && [...idx.values()].some(t => t.originals.has(String(s.home).toLowerCase()))));
    let m = /^guest account \(#EXT#\) of (\S+)$/.exec(part);
    if (m) { const h = idx.get(m[1]); return roles.length > 0 && spans.every(s => s.role === 'guest' && h && h.originals.has(String(s.home).toLowerCase())); }
    m = /^(address at a domain that )?resembles (the name of )?(\S+) \((.+)\)$/.exec(part);
    if (m) {
      const kind = NOTE_KIND[m[4]], ref = idx.get(m[3]), t = idx.get(tok);
      if (!kind || !ref || !t || !roles.length || roles.some(r => r === 'customer' || r === 'personal' || r == null)) return false;
      // The reference must be the customer's (review round 1): an organization, NetBIOS domain, tenant or domain of the customer's.
      if (!rolesOf(m[3]).some(s => s.role === 'customer')) return false;
      const doms = [...t.originals].map(o => m[1] ? (safeDecode(o).includes('@') ? safeDecode(o).slice(safeDecode(o).lastIndexOf('@') + 1) : null) : o).filter(Boolean);
      return doms.length > 0 && doms.every(d => { const a = judgeDomain(d);
        return refNames(ref).some(b => kind === 'tld' ? !m[2] && a.name === b.name && b.tld && a.tld !== b.tld : editKind(a.name, b.name) === kind && (m[2] || (b.tld && a.tld === b.tld))); });
    }
    m = /^same \/24 subnet as (.+?)(?: and (\d+) more)?$/.exec(part);
    if (m) {
      const listed = m[1].split(', '), mine = net(ipOf(tok));
      if (!mine || !listed.every(x => net(ipOf(x)) === mine && x !== tok)) return false;
      const all = ipTokens.filter(x => x !== tok && net(ipOf(x)) === mine).length;
      return m[2] == null ? (listed.length === all || listed.length === 1) : listed.length + Number(m[2]) === all;
    }
    return false;
  };
  // The words a note may hold besides tokens, and the real values it must never hold.
  const vocab = new Set(Object.values(phrases).join(' ').toLowerCase().split(/[^a-z0-9#]+/).filter(Boolean));
  // Compared on letters and digits only, separators removed and the letter case folded (review round 1: SQL-SERVER and "SQL server").
  const fold = v => String(v).toLowerCase().normalize('NFKD').replace(/[^\p{L}\p{N}]+/gu, '');
  const real = new Set();
  for (const sp of paste.allSpans || paste.spans) if (sp.k === 'v' && fold(sp.text).length >= 3) real.add(fold(sp.text));
  for (const t of idx.values()) for (const o of t.originals) if (fold(o).length >= 3) real.add(fold(o));
  const noted = new Map();
  const outTokens = new Set(out.match(TOKEN_RE) || []);
  for (const n of notes) {
    noted.set(n.token, n.note);
    // A note for a token the copied text does not hold is wrong (review round 1: the AI never sees that token there).
    // A value named by its role words alone (SQL-SERVER, admin.account) must get no note: it would spell the value (scored as not clean).
    const ok = outTokens.has(n.token) && n.note.split('; ').every(part => judge(n.token, part));
    const spells = rolesOf(n.token).some(sp => sp.spells);
    if (ok) res.right++; else res.wrong.push({ token: n.token, note: n.note, values: [...((idx.get(n.token) || {}).originals || [])], roles: rolesOf(n.token).map(s => s.role) });
    const kindKey = n.note.split('; ').map(x => x.replace(TOKEN_RE, 'T').replace(/T(?:, T)+/, 'T').replace(/ and \d+ more$/, '')).join('; ');
    const kd = res.kinds[kindKey] || (res.kinds[kindKey] = { given: 0, right: 0 }); kd.given++; if (ok) kd.right++;
    // Clean: words, then whole values.
    const bare = n.note.replace(TOKEN_RE, ' ').replace(/\band \d+ more\b/g, ' and more ').replace(/\/24\b/g, ' 24 ');
    const words = bare.toLowerCase().split(/[^a-z0-9#]+/).filter(Boolean);
    let clean = !spells && words.every(w => vocab.has(w));
    for (let i = 0; i < words.length && clean; i++) for (let j = i + 1; j <= Math.min(words.length, i + 8) && clean; j++) if (real.has(fold(words.slice(i, j).join('')))) clean = false;
    if (clean) res.clean++; else res.wrong.push({ token: n.token, note: n.note, unclean: true });
  }
  // Coverage: every token of the output whose values carry a role a note is meant to give back.
  const inOut = new Set((out.match(TOKEN_RE) || []).filter(t => idx.has(t)));
  for (const tok of inOut) {
    const roles = rolesOf(tok).map(s => s.role);
    if (rolesOf(tok).some(sp => sp.spells)) continue;   // a note would spell it: none is meant
    let worthy = roles.some(r => NOTE_WORTHY.has(r));
    if (!worthy && idx.get(tok).prefix === 'IP_INT') { const mine = net(ipOf(tok)); worthy = !!mine && ipTokens.some(x => x !== tok && net(ipOf(x)) === mine); }
    if (!worthy) continue;
    res.coverable++;
    if (noted.has(tok) && noted.get(tok).split('; ').every(part => judge(tok, part))) res.covered++;
    else (res.uncovered || (res.uncovered = [])).push({ token: tok, note: noted.get(tok) || null, roles: [...new Set(roles)], values: [...idx.get(tok).originals] });
  }
  return res;
}

// ---- the leak banner (R11c) ----------------------------------------------------------------------------------
// Every place of the output where a value the banner lists stands (bounded by letters and digits, any letter case, outside
// tokens: where "Mask everywhere" would mask it), mapped back to the input.
//   A missed value (leaked) is shown (the gated recall) when the listed values of a compatible category cover it whole:
//   nothing that made it a leak stays readable once their places are masked. A listed part of it ("Joy" for "Joy Roe") or
//   a listing under another category ("lab-box" as an ID number) touches it but does not show it; both are counted.
//   A listed value is right when one of its places overlaps a sensitive value of the ground truth, and its category is
//   right when the value's category accepts its prefix; a false alarm has places only over decoys, template text or
//   neutral text (what the product leaves readable on purpose: job titles, countries, an attacker's domain).
// Review round 1 of 1.14.12: a banner that listed only first words, all as ID numbers, scored as one that listed them right.
const BANNER_COMPAT = { NAME: ['NAME'], ORG: ['ORG'], USER: ['USER'], EMAIL: ['USER'], HOST: ['HOST'], DOMAIN: ['DOMAIN', 'HOST'], IP: ['IP', 'IP_EXT', 'IP6_EXT'],
  IP_INT: ['IP', 'IP_INT', 'IP6_INT'], GUID: ['GUID'], SID: ['SID'], SECRET: ['SECRET'], ID_REF: ['ID_REF'], GEO: ['GEO'], PHONE: ['PHONE'], CARD: ['CARD'], SSN: ['SSN'],
  IBAN: ['IBAN'], CLOUD: ['CLOUD'], MAC: ['MAC'] };
const bannerCompatible = (cat, prefix) => (BANNER_COMPAT[cat] || [cat]).includes(prefix);
// A value glued to a capital after it (a name before a Runner button: "May SharmaCopy") is a place too: the Watch List
// promotes such a glued word with the term in it (gluedIsSafe() in the engine), so Mask everywhere masks it.
function bannerPlaces(out, al, value) {
  const re = new RegExp('(?<![\\p{L}\\p{N}])' + escRe(value), 'giu'), places = [], glue = /\p{Ll}$/u.test(value);
  for (const m of out.matchAll(re)) {
    const a = m.index, b = a + m[0].length, next = out[b] || '';
    if (/[\p{L}\p{N}]/u.test(next) && !(glue && /\p{Lu}/u.test(next))) continue;
    for (const s of al.segs) {
      if (s.tok || s.out[1] <= a || s.out[0] >= b) continue;
      const x = Math.max(a, s.out[0]), y = Math.min(b, s.out[1]);
      places.push([s.in[0] + (x - s.out[0]), s.in[0] + (y - s.out[0])]);
    }
  }
  return places;
}
function scoreBanner(paste, out, res, found) {
  res.banner = { items: [], shown: 0 };
  if (!res.aligned || !res.al) return;
  const input = paste.text, L = input.length, spans = paste.spans;
  const flagged = new Uint8Array(L), byPrefix = new Map();   // every listed place, and the places per listed category
  const owner = new Int32Array(L).fill(-1);
  spans.forEach((sp, i) => owner.fill(i, sp.start, sp.end));
  for (const f of found) for (const v of f.values) {
    const places = bannerPlaces(out, res.al, v);
    let mark = byPrefix.get(f.prefix); if (!mark) byPrefix.set(f.prefix, mark = new Uint8Array(L));
    let over = null, cat = null;
    for (const [a, b] of places) {
      flagged.fill(1, a, b); mark.fill(1, a, b);
      for (let i = a; i < b && over !== 'value'; i++) {
        const o = owner[i], k = o < 0 ? (/[\p{L}\d]/u.test(input[i]) ? 't' : '') : spans[o].k;
        if (k === 'v') { over = 'value'; cat = spans[o].cat; }
        else if (k === 'd') over = 'decoy: ' + spans[o].kind;
        else if (k === 't' && (!over || over === 'neutral')) over = 'template text';
        else if (k === 'n' && !over) over = 'neutral text';
      }
    }
    res.banner.items.push({ label: f.label, prefix: f.prefix, value: v, over: over || 'nothing', start: places.length ? places[0][0] : -1,
      kind: over === 'value' ? 'tp' : !over ? 'none' : 'fp', catOk: over === 'value' ? bannerCompatible(cat, f.prefix) : null, cat });
  }
  const masked = arr => { const k = res.al.kept.slice(); for (let i = 0; i < L; i++) if (arr[i]) k[i] = 0; return k; };
  const afterAll = masked(flagged), compatCache = new Map();
  for (const v of res.values) {
    if (!v.leaked) continue;
    let touched = false;
    for (let i = v.start; i < v.end && !touched; i++) if (res.al.kept[i] && flagged[i] && /[\p{L}\d]/u.test(input[i])) touched = true;
    if (!compatCache.has(v.cat)) {
      const u = new Uint8Array(L);
      for (const [p, mark] of byPrefix) if (bannerCompatible(v.cat, p)) for (let i = 0; i < L; i++) if (mark[i]) u[i] = 1;
      compatCache.set(v.cat, masked(u));
    }
    const rule = leakRule(v.cat, v.text);
    v.bannerTouched = touched;
    v.bannerFixed = !isLeaked(rule, afterAll, v.start, v.end, input);                  // whole, under any category
    v.bannerShown = !isLeaked(rule, compatCache.get(v.cat), v.start, v.end, input);   // whole, under a compatible category
    if (v.bannerShown) res.banner.shown++;
  }
}

// ---- the engine in Node, with the page's Restore --------------------------------------------------------------
// buildRestoreMap() and restoreRegex() live in the page (index.html); both are plain functions of the mapping, so they
// are read from the page's source and run beside the engine. The replace below is the one runRestore() makes; its
// paragraph recovery for flattened AI replies (recoverFlattenedBreaks) only adds line breaks and is left out.
function pageFunction(html, name) {
  const s = html.indexOf('\nfunction ' + name + '(');
  if (s < 0) throw new Error('benchmark: ' + name + '() not found in index.html');
  const e = html.indexOf('\n}\n', s);
  return html.slice(s + 1, e + 3);
}
// The leak banner (R11c): scanLeaks() and the two finders it calls, with the page's LEAK_MAX_SHOWN, read from the page the
// same way. They read only the output text and the engine's lists and state (allowSet, ignoreSet, watchLeftovers).
function pageConst(html, name) {
  const m = html.match(new RegExp('\\nconst ' + name + ' = [^;\\n]+;'));
  if (!m) throw new Error('benchmark: const ' + name + ' not found in index.html');
  return m[0].slice(1);
}
function openEngine(engineFile) {
  const { loadEngine, settingsFor } = require('./engine-node');
  const eng = loadEngine(engineFile);
  const html = fs.readFileSync(path.join(ROOT, 'src/pwa/app/index.html'), 'utf8');
  eng.run(pageFunction(html, 'buildRestoreMap') + '\n' + pageFunction(html, 'restoreRegex'));
  // findLikelyMisses() is new in 1.14.12: a page from before it (measured with a copy of this file) has scanLeaks() without it.
  eng.run(pageConst(html, 'LEAK_MAX_SHOWN') + '\n' + ['findLikelyLeftovers', 'findLikelyMisses', 'scanLeaks'].filter(n => n !== 'findLikelyMisses' || html.includes('\nfunction ' + n + '(')).map(n => pageFunction(html, n)).join('\n'));
  eng.banner = text => { eng.context.__t = text; try { return JSON.parse(eng.run('JSON.stringify(scanLeaks(__t.split("\\n──────────── FREE LIMIT")[0]))')); } finally { delete eng.context.__t; } };
  eng.restore = text => { eng.context.__t = text; try { return eng.run('(() => { const rev = buildRestoreMap(); const re = restoreRegex(rev); return __t.replace(re, t => { const v = rev.get(t.toUpperCase()); return v != null ? v : t; }); })()'); } finally { delete eng.context.__t; } };
  eng.restoreMap = () => new Map(JSON.parse(eng.run('JSON.stringify([...buildRestoreMap().entries()])')));
  // The pairs Restore replaces as one (R13): DOMAIN_01\USER_02, and an address shown with its domain (USER_05@domain, R5), with
  // where they stand in the output and what they give back.
  eng.restorePairs = text => { eng.context.__t = text; try { return JSON.parse(eng.run('(() => { const rev = buildRestoreMap(); const re = restoreRegex(rev); const res = []; for (const m of __t.matchAll(re)) { const k = m[1] || m[0]; if (!/[\\\\@%=]/.test(k)) continue; const v = rev.get(k.toUpperCase()); if (v != null) res.push({ start: m.index + m[0].length - k.length, end: m.index + m[0].length, text: k, value: v }); } return JSON.stringify(res); })()')); } finally { delete eng.context.__t; } };
  eng.settings = settingsFor(eng, { id: 'default' });
  eng.entries = () => [...eng.get('mapping').entries()];
  // The token notes (R13b): an engine before 1.15.2 has none.
  eng.notes = text => { eng.context.__t = text; try { return JSON.parse(eng.run('JSON.stringify(typeof tokenNotes === "function" ? tokenNotes(__t) : [])')); } finally { delete eng.context.__t; } };
  eng.notePhrases = JSON.parse(eng.run('JSON.stringify(typeof TOKEN_NOTE_PHRASES === "object" ? TOKEN_NOTE_PHRASES : {})'));
  return eng;
}

// ---- the run ------------------------------------------------------------------------------------------------
function runBenchmark(opts) {
  const t0 = Date.now();
  const eng = openEngine(opts.engine);
  const set = gen.cases(opts.seed, opts.cases);
  const results = [], fileResults = [];
  // Restore after the case's last paste (R13 review round 1): an AI reply about an earlier paste is restored later in the case, so every
  // token an earlier paste gave out must still restore once the case's last paste is in (a merge must never orphan one).
  const lateCheck = pastes => {
    const rev = eng.restoreMap(), oneWay = new Set(eng.entries().filter(([, i]) => i.css === 'secret').map(([, i]) => i.token));
    for (const r of pastes) {
      const toks = new Set((r.output.match(/\b[A-Z][A-Z0-9]*(?:_[A-Z]+)?_\d{2,}(?!\d)/g) || []).filter(t => !r.input.includes(t)));
      r.lateOrphans = [...toks].filter(t => !rev.has(t) && !oneWay.has(t));
    }
  };
  const runCase = (c, into) => {
    eng.reset();
    const pastes = [], all = c.pastes.flatMap(p => p.spans), caseText = c.pastes.map(p => p.text).join('\n');
    for (const p of c.pastes) {
      p.allSpans = all; p.caseText = caseText;
      const out = eng.sanitize(p.text, eng.settings);
      const r = scorePaste(p, out, eng.entries(), eng.restore(out), eng.restoreMap(), eng.restorePairs(out));
      scoreBanner(p, out, r, eng.banner(out));
      r.input = p.text; r.output = out;
      r.tidy = JSON.parse(eng.run('JSON.stringify(typeof lastPasteTidy === "undefined" ? null : lastPasteTidy)'));   // the paste cleanup (R17)
      pastes.push(r);
    }
    lateCheck(pastes);
    into.push({ id: c.id, pastes });
  };
  // The file part (R11b): whole exports, each sanitized as one paste of its own case, as the page does with an opened file.
  for (const c of gen.fileCases(opts.seed, opts.files == null ? FIXED.files : opts.files)) runCase(c, fileResults);
  // The order part (R15, 1.15.5): short pastes where the order of the passes decides what is masked, each its own case.
  const orderResults = [];
  if (gen.orderCases) for (const c of gen.orderCases(opts.seed, opts.orderCases == null ? FIXED.orderCases : opts.orderCases)) runCase(c, orderResults);
  // The paste cleanup part (R17, 1.15.6): copies from a web page that lost part of their layout, each its own case.
  const tidyResults = [];
  if (gen.tidyCases) for (const c of gen.tidyCases(opts.seed, opts.tidyCases == null ? FIXED.tidyCases : opts.tidyCases)) runCase(c, tidyResults);
  // The general formats part (R19, 1.15.8): the formats of other common security and IT tools, each paste its own case.
  const generalResults = [];
  if (gen.generalCases) for (const c of gen.generalCases(opts.seed, opts.generalCases == null ? FIXED.generalCases : opts.generalCases)) runCase(c, generalResults);
  // The ground truth of the token notes (R13b): every piece of the case with a role, by its text in lower case.
  const truthOf = c => { const m = new Map(); for (const p of c.pastes) for (const sp of p.spans) if (sp.role !== undefined && (sp.k === 'v' || sp.k === 'n')) { const k = sp.text.toLowerCase(); if (!m.has(k)) m.set(k, []); m.get(k).push(sp); } return m; };
  for (const c of set) {
    eng.reset();
    const pastes = [], all = c.pastes.flatMap(p => p.spans), caseText = c.pastes.map(p => p.text).join('\n'), truth = truthOf(c);
    for (const p of c.pastes) {
      p.allSpans = all; p.caseText = caseText;
      const out = eng.sanitize(p.text, eng.settings);
      const r = scorePaste(p, out, eng.entries(), eng.restore(out), eng.restoreMap(), eng.restorePairs(out));
      scoreBanner(p, out, r, eng.banner(out));
      r.notes = scoreNotes(p, out, eng.notes(out), eng.entries(), truth, eng.notePhrases);
      r.input = p.text; r.output = out;
      pastes.push(r);
    }
    lateCheck(pastes);
    results.push({ id: c.id, pastes });
  }
  // The token notes' part (R13b): short pastes with known roles and near misses, scored for the notes only.
  const noteResults = [];
  for (const c of gen.noteCases(opts.seed, opts.noteCases == null ? FIXED.noteCases : opts.noteCases)) {
    eng.reset();
    const all = c.pastes.flatMap(p => p.spans), truth = truthOf(c), pastes = [];
    for (const p of c.pastes) {
      p.allSpans = all;
      const out = eng.sanitize(p.text, eng.settings);
      pastes.push({ shape: p.shape, input: p.text, output: out, notes: scoreNotes(p, out, eng.notes(out), eng.entries(), truth, eng.notePhrases) });
    }
    noteResults.push({ id: c.id, pastes });
  }
  const firstNames = new Set(JSON.parse(eng.run('JSON.stringify([...FIRST_NAMES])')).map(fold));
  // Whether the engine ran with the resolver of R15 on (1.15.5): read from the engine itself, so --resolver never passes on an engine
  // that ignored it.
  const resolver = eng.run('typeof resolverMode !== "undefined" && resolverMode === true && !!resolverRun.last');
  return { results, fileResults, orderResults, tidyResults, generalResults, noteResults, ms: Date.now() - t0, seed: opts.seed, cases: opts.cases, firstNames, resolver };
}

// ---- scores -------------------------------------------------------------------------------------------------
const rate = (a, n) => n ? a / n : null;
const fold = s => String(s).normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase();
function summarize(run) {
  let loose = 0, tokens = 0;
  const cat = {}, pre = {}, dec = {}, st = { json: [0, 0], csvjson: [0, 0], links: [0, 0], restore: [0, 0], restoreTokens: [0, 0], restoreLate: [0, 0], oneWay: [0, 0], around: [0, 0], aligned: [0, 0] };
  const C = k => cat[k] || (cat[k] = { values: 0, leaked: 0, masked: 0, typeOk: 0, ents: 0, consistent: 0 });
  const P = k => pre[k] || (pre[k] = { tp: 0, fp: 0 });
  const shape = {}, origin = {};
  const ban = { cat: {}, tp: 0, fp: 0, none: 0, fpDecoy: 0, fpTemplate: 0, fpNeutral: 0, catOk: 0, misses: 0, shown: 0, touched: 0, fixed: 0, textsLeak: 0, textsLeakShown: 0, textsClean: 0, textsCleanQuiet: 0 };
  for (const c of run.results) {
    const ents = new Map();
    for (const p of c.pastes) {
      if (p.banner) {
        for (const it of p.banner.items) {
          if (it.kind === 'tp') { ban.tp++; if (it.catOk) ban.catOk++; }
          else if (it.kind === 'fp') { ban.fp++; if (/^decoy/.test(it.over)) ban.fpDecoy++; else if (it.over === 'neutral text') ban.fpNeutral++; else ban.fpTemplate++; }
          else ban.none++;
        }
        const leaks = p.values.filter(v => v.leaked);
        for (const v of leaks) {
          const x = ban.cat[v.cat] || (ban.cat[v.cat] = { misses: 0, shown: 0, touched: 0, fixed: 0 }); x.misses++; ban.misses++;
          if (v.bannerShown) { x.shown++; ban.shown++; } if (v.bannerTouched) { x.touched++; ban.touched++; } if (v.bannerFixed) { x.fixed++; ban.fixed++; }
        }
        // Per text: a text with a leak should show the banner; a text with none should keep "Safe to paste".
        if (leaks.length) { ban.textsLeak++; if (p.banner.items.length) ban.textsLeakShown++; }
        else { ban.textsClean++; if (!p.banner.items.some(it => it.kind === 'fp')) ban.textsCleanQuiet++; }
      }
      st.aligned[1]++; if (p.aligned) st.aligned[0]++;
      st.restore[1]++; if (p.restore) st.restore[0]++;
      st.restoreTokens[1] += p.restoreTokens || 0; st.restoreTokens[0] += p.restoreTokensOk || 0;
      if (p.lateOrphans) { st.restoreLate[1]++; if (!p.lateOrphans.length) st.restoreLate[0]++; }
      for (const j of p.json) { st[j.group][1]++; if (j.ok) st[j.group][0]++; }
      for (const l of p.links) { st.links[1]++; if (l.ok) st.links[0]++; }
      for (const t of p.tokens) {
        tokens++; if (t.loose) loose++;
        if (t.kind === 'neutral') continue;
        const k = CAT_OF_PREFIX[t.prefix] || t.prefix;
        if (t.kind === 'tp') { P(k).tp++; st.around[1]++; if (!t.wide) st.around[0]++; } else P(k).fp++;
      }
      for (const d of p.decoys) { const x = dec[d.kind] || (dec[d.kind] = [0, 0]); x[1]++; if (d.ok) x[0]++; }
      const sh = shape[p.shape] || (shape[p.shape] = { values: 0, leaked: 0 });
      for (const v of p.values) {
        const x = C(v.cat); x.values++; sh.values++;
        if (v.leaked) { x.leaked++; sh.leaked++; }
        if (v.masked) x.masked++; if (v.typeOk) x.typeOk++;
        if (v.oneWayOk != null) { st.oneWay[1]++; if (v.oneWayOk) st.oneWay[0]++; }
        for (const o of [v.sub && v.cat + ' · ' + v.sub, v.cat === 'NAME' && v.first && ('NAME · first name ' + (run.firstNames.has(fold(v.first)) ? (/everyday word$/.test(v.sub || '') ? 'in the engine\'s list, also a word' : 'in the engine\'s list') : 'not in the engine\'s list'))]) {
          if (!o) continue; const y = origin[o] || (origin[o] = { values: 0, leaked: 0 }); y.values++; if (v.leaked) y.leaked++; }
        // Consistency counts the places a value got a token of its own kind; a value swallowed into another kind's
        // token (a NetBIOS name inside a USER token) shows in the type column instead.
        if (v.typeOk) { const e = ents.get(v.ent) || { cat: v.cat, tokens: new Set(), n: 0 }; e.tokens.add(v.token); e.n++; ents.set(v.ent, e); }
      }
    }
    for (const e of ents.values()) if (e.n >= 2) { const x = C(e.cat); x.ents++; if (e.tokens.size === 1) x.consistent++; }
  }
  const rows = {};
  for (const k of new Set([...CAT_ORDER.filter(k => cat[k]), ...Object.keys(pre)])) {
    const x = cat[k] || { values: 0, leaked: 0, masked: 0, typeOk: 0, ents: 0, consistent: 0 };
    const pk = PREFIXES[k] ? CAT_OF_PREFIX[PREFIXES[k][0]] : k, p = pre[pk] || { tp: 0, fp: 0 };
    rows[k] = { values: x.values, recall: rate(x.values - x.leaked, x.values), leaked: x.leaked, precision: rate(p.tp, p.tp + p.fp), tp: p.tp, fp: p.fp,
      consistency: rate(x.consistent, x.ents), ents: x.ents, type: rate(x.typeOk, x.masked), masked: x.masked };
  }
  const decoys = {}; for (const [k, [a, n]] of Object.entries(dec)) decoys[k] = { kept: a, total: n, rate: rate(a, n) };
  const structure = {}; for (const [k, [a, n]] of Object.entries(st)) structure[k] = { ok: a, total: n, rate: rate(a, n) };
  const texts = run.results.reduce((s, c) => s + c.pastes.length, 0);
  const files = run.fileResults && run.fileResults.length ? summarize({ results: run.fileResults, firstNames: run.firstNames, seed: run.seed, cases: run.fileResults.length }) : null;
  const order = run.orderResults && run.orderResults.length ? summarize({ results: run.orderResults, firstNames: run.firstNames, seed: run.seed, cases: run.orderResults.length }) : null;
  const tidy = run.tidyResults && run.tidyResults.length ? summarize({ results: run.tidyResults, firstNames: run.firstNames, seed: run.seed, cases: run.tidyResults.length }) : null;
  if (tidy) {   // how many of its pastes the engine tidied, and how many it read as they are because the tidied output could not be laid over
    const ps = run.tidyResults.flatMap(c => c.pastes);
    tidy.tidied = ps.filter(p => p.tidy && p.tidy.edits).length; tidy.fallback = ps.filter(p => p.tidy && p.tidy.fallback).length;
  }
  const general = run.generalResults && run.generalResults.length ? summarize({ results: run.generalResults, firstNames: run.firstNames, seed: run.seed, cases: run.generalResults.length }) : null;
  const banner = { recall: rate(ban.shown, ban.misses), precision: rate(ban.tp, ban.tp + ban.fp), category: rate(ban.catOk, ban.tp), touchedRate: rate(ban.touched, ban.misses), fixedRate: rate(ban.fixed, ban.misses), ...ban };
  const notes = summarizeNotes(run.results), notesSet = run.noteResults && run.noteResults.length ? summarizeNotes(run.noteResults) : null;
  return { seed: run.seed, cases: run.cases, texts, rows, decoys, structure, shape, origin, loose, tokens, files, order, tidy, general, banner, notes, notesSet };
}
// The token notes (R13b), over the pastes that were scored for them.
function summarizeNotes(results) {
  const n = { given: 0, right: 0, coverable: 0, covered: 0, clean: 0, kinds: {}, texts: 0 };
  for (const c of results) for (const p of c.pastes) {
    if (!p.notes) continue;
    n.texts++; n.given += p.notes.given; n.right += p.notes.right; n.coverable += p.notes.coverable; n.covered += p.notes.covered; n.clean += p.notes.clean;
    for (const [k, v] of Object.entries(p.notes.kinds)) { const x = n.kinds[k] || (n.kinds[k] = { given: 0, right: 0 }); x.given += v.given; x.right += v.right; }
  }
  return Object.assign(n, { precision: rate(n.right, n.given), coverage: rate(n.covered, n.coverable), cleanRate: rate(n.clean, n.given) });
}
// The gated scores, flat: "NAME.recall" -> { value, n }.
function gated(sum) {
  const g = {};
  for (const [k, r] of Object.entries(sum.rows)) {
    if (r.recall != null) g[k + '.recall'] = { value: r.recall, n: r.values };
    if (r.precision != null && PREFIXES[k] && k !== 'EMAIL' || r.precision != null && !PREFIXES[k]) g[k + '.precision'] = { value: r.precision, n: r.tp + r.fp };
    if (r.consistency != null) g[k + '.consistency'] = { value: r.consistency, n: r.ents };
    if (r.type != null) g[k + '.type'] = { value: r.type, n: r.masked };
  }
  for (const [k, d] of Object.entries(sum.decoys)) g['decoy.' + k] = { value: d.rate, n: d.total };
  for (const [k, s] of Object.entries(sum.structure)) if (s.total) g['structure.' + k] = { value: s.rate, n: s.total };
  // The leak banner (R11c): the engine's misses it lists, and the listed values that are sensitive.
  if (sum.banner) {
    if (sum.banner.recall != null) g['banner.recall'] = { value: sum.banner.recall, n: sum.banner.misses };
    if (sum.banner.precision != null) g['banner.precision'] = { value: sum.banner.precision, n: sum.banner.tp + sum.banner.fp };
    if (sum.banner.category != null) g['banner.category'] = { value: sum.banner.category, n: sum.banner.tp };
  }
  // The token notes (R13b): precision and "never a real value" at any drop, coverage like the rest; the main set and the notes' part.
  for (const [pre, x] of [['notes.', sum.notes], ['notes.set.', sum.notesSet]]) {
    if (!x || !x.texts) continue;
    if (x.precision != null) g[pre + 'precision'] = { value: x.precision, n: x.given };
    if (x.coverage != null) g[pre + 'coverage'] = { value: x.coverage, n: x.coverable };
    if (x.cleanRate != null) g[pre + 'clean'] = { value: x.cleanRate, n: x.given };
  }
  // The file part (R11b): the same scores, prefixed "files".
  if (sum.files) for (const [k, v] of Object.entries(gated(sum.files))) g['files.' + k] = v;
  // The order part (R15): recall, precision, consistency and type, the decoys and the structure, prefixed "order" (no banner, no notes).
  if (sum.order) for (const [k, v] of Object.entries(gated(sum.order))) if (!/^banner\.|^notes\./.test(k)) g['order.' + k] = v;
  // The paste cleanup part (R17): the same, prefixed "tidy".
  if (sum.tidy) for (const [k, v] of Object.entries(gated(sum.tidy))) if (!/^banner\.|^notes\./.test(k)) g['tidy.' + k] = v;
  // The general formats part (R19): the same, prefixed "gen".
  if (sum.general) for (const [k, v] of Object.entries(gated(sum.general))) if (!/^banner\.|^notes\./.test(k)) g['gen.' + k] = v;
  return g;
}

// ---- printing -----------------------------------------------------------------------------------------------
const pct = x => x == null ? '   —  ' : (100 * x).toFixed(1).padStart(5) + '%';
const STRUCT_LABEL = { json: 'JSON stays valid', csvjson: 'JSON in a CSV cell stays valid', links: 'Links keep their shape', restore: 'Restore gives back the text exactly',
  restoreTokens: 'Restore, token by token (rule 6)', restoreLate: 'Restore after the case\'s last paste', oneWay: 'Secrets, cards, SSN, IBAN one-way', around: 'Text around values kept', aligned: 'Output aligned with input' };
function printTable(sum, base) {
  const bg = base ? base.gated : null;
  const delta = key => { if (!bg || !bg[key]) return ''; const cur = gated(sum)[key]; if (!cur) return ''; const d = cur.value - bg[key].value; return Math.abs(d) < 0.0005 ? '' : (d > 0 ? ' +' : ' ') + (100 * d).toFixed(1); };
  const L = [];
  L.push('Category   values   recall   precision  consistency    type');
  for (const [k, r] of Object.entries(sum.rows)) {
    L.push(`${k.padEnd(9)} ${String(r.values).padStart(6)}   ${pct(r.recall)}${delta(k + '.recall').padEnd(6)} ${pct(r.precision)}${(PREFIXES[k] && k !== 'EMAIL' || !PREFIXES[k] ? delta(k + '.precision') : '').padEnd(6)}  ${pct(r.consistency)}${delta(k + '.consistency').padEnd(6)}  ${pct(r.type)}${delta(k + '.type')}`);
  }
  L.push('(precision is per token prefix: EMAIL and USER share the USER tokens)');
  L.push('', 'Decoys (must stay byte for byte)        kept / total');
  for (const [k, d] of Object.entries(sum.decoys).sort()) L.push(`  ${k.padEnd(28)} ${String(d.kept).padStart(6)} / ${String(d.total).padEnd(6)} ${pct(d.rate)}${delta('decoy.' + k)}`);
  L.push('', 'Structure                                    ok / total');
  for (const [k, s] of Object.entries(sum.structure)) L.push(`  ${STRUCT_LABEL[k].padEnd(34)} ${String(s.ok).padStart(6)} / ${String(s.total).padEnd(6)} ${pct(s.rate)}${delta('structure.' + k)}`);
  L.push(...bannerLines(sum.banner, k => delta(k)));
  L.push(...noteLines(sum, k => delta(k)));
  if (sum.files) {
    const f = sum.files, fd = key => delta('files.' + key);
    L.push('', `Files (R11b): ${f.texts} whole exports, CSV with a comma, a semicolon or a tab, and JSON`);
    L.push('Category   values   recall   precision  consistency    type');
    for (const [k, r] of Object.entries(f.rows)) L.push(`${k.padEnd(9)} ${String(r.values).padStart(6)}   ${pct(r.recall)}${fd(k + '.recall').padEnd(6)} ${pct(r.precision)}${(PREFIXES[k] && k !== 'EMAIL' || !PREFIXES[k] ? fd(k + '.precision') : '').padEnd(6)}  ${pct(r.consistency)}${fd(k + '.consistency').padEnd(6)}  ${pct(r.type)}${fd(k + '.type')}`);
    L.push('  Decoys kept: ' + Object.entries(f.decoys).sort().map(([k, d]) => `${k} ${d.kept}/${d.total}${fd('decoy.' + k)}`).join(', '));
    L.push('  Structure: ' + Object.entries(f.structure).filter(([, x]) => x.total).map(([k, x]) => `${STRUCT_LABEL[k]} ${x.ok}/${x.total}${fd('structure.' + k)}`).join(', '));
    const b = f.banner;
    if (b && b.misses + b.tp + b.fp) L.push(`  Leak banner: shows ${b.shown} of ${b.misses} misses whole and under their category ${pct(b.recall).trim()}${fd('banner.recall')} (touched ${b.touched}), ${b.tp} of ${b.tp + b.fp} listed values sensitive ${pct(b.precision).trim()}${fd('banner.precision')}, ${b.catOk} of ${b.tp} under their category ${pct(b.category).trim()}${fd('banner.category')}`);
  }
  if (sum.order) {
    const o = sum.order, od = key => delta('order.' + key);
    L.push('', `Order (R15): ${o.texts} short pastes where the order of the passes decides what is masked (${gen.ORDER_SHAPE_NAMES ? gen.ORDER_SHAPE_NAMES.length : '?'} shapes)`);
    L.push('Category   values   recall   precision  consistency    type');
    for (const [k, r] of Object.entries(o.rows)) L.push(`${k.padEnd(9)} ${String(r.values).padStart(6)}   ${pct(r.recall)}${od(k + '.recall').padEnd(6)} ${pct(r.precision)}${(PREFIXES[k] && k !== 'EMAIL' || !PREFIXES[k] ? od(k + '.precision') : '').padEnd(6)}  ${pct(r.consistency)}${od(k + '.consistency').padEnd(6)}  ${pct(r.type)}${od(k + '.type')}`);
    L.push('  Decoys kept: ' + Object.entries(o.decoys).sort().map(([k, d]) => `${k} ${d.kept}/${d.total}${od('decoy.' + k)}`).join(', '));
    L.push('  Structure: ' + Object.entries(o.structure).filter(([, x]) => x.total).map(([k, x]) => `${STRUCT_LABEL[k]} ${x.ok}/${x.total}${od('structure.' + k)}`).join(', '));
  }
  if (sum.tidy) {
    const o = sum.tidy, od = key => delta('tidy.' + key);
    L.push('', `Paste cleanup (R17): ${o.texts} copies from a web page that lost part of their layout (${gen.TIDY_SHAPE_NAMES ? gen.TIDY_SHAPE_NAMES.length : '?'} shapes); tidied ${o.tidied}, read as pasted after a failed lay-over ${o.fallback}`);
    L.push('Category   values   recall   precision  consistency    type');
    for (const [k, r] of Object.entries(o.rows)) L.push(`${k.padEnd(9)} ${String(r.values).padStart(6)}   ${pct(r.recall)}${od(k + '.recall').padEnd(6)} ${pct(r.precision)}${(PREFIXES[k] && k !== 'EMAIL' || !PREFIXES[k] ? od(k + '.precision') : '').padEnd(6)}  ${pct(r.consistency)}${od(k + '.consistency').padEnd(6)}  ${pct(r.type)}${od(k + '.type')}`);
    L.push('  Decoys kept: ' + Object.entries(o.decoys).sort().map(([k, d]) => `${k} ${d.kept}/${d.total}${od('decoy.' + k)}`).join(', '));
    L.push('  Structure: ' + Object.entries(o.structure).filter(([, x]) => x.total).map(([k, x]) => `${STRUCT_LABEL[k]} ${x.ok}/${x.total}${od('structure.' + k)}`).join(', '));
    L.push('  Recall by shape: ' + Object.entries(o.shape).sort().map(([k, x]) => `${k.replace(/^tidy: /, '')} ${pct(rate(x.values - x.leaked, x.values)).trim()}`).join(', '));
  }
  if (sum.general) {
    const o = sum.general, od = key => delta('gen.' + key);
    L.push('', `General formats (R19): ${o.texts} pastes in the formats of other common security and IT tools (${gen.GENERAL_SHAPE_NAMES ? gen.GENERAL_SHAPE_NAMES.length : '?'} shapes, field names from each tool's public documentation)`);
    L.push('Category   values   recall   precision  consistency    type');
    for (const [k, r] of Object.entries(o.rows)) L.push(`${k.padEnd(9)} ${String(r.values).padStart(6)}   ${pct(r.recall)}${od(k + '.recall').padEnd(6)} ${pct(r.precision)}${(PREFIXES[k] && k !== 'EMAIL' || !PREFIXES[k] ? od(k + '.precision') : '').padEnd(6)}  ${pct(r.consistency)}${od(k + '.consistency').padEnd(6)}  ${pct(r.type)}${od(k + '.type')}`);
    L.push('  Decoys kept: ' + Object.entries(o.decoys).sort().map(([k, d]) => `${k} ${d.kept}/${d.total}${od('decoy.' + k)}`).join(', '));
    L.push('  Structure: ' + Object.entries(o.structure).filter(([, x]) => x.total).map(([k, x]) => `${STRUCT_LABEL[k]} ${x.ok}/${x.total}${od('structure.' + k)}`).join(', '));
    L.push('  Recall by shape: ' + Object.entries(o.shape).sort().map(([k, x]) => `${k.replace(/^general: /, '')} ${pct(rate(x.values - x.leaked, x.values)).trim()}`).join(', '));
  }
  return L.join('\n');
}
// The token notes' table (R13b).
function noteLines(sum, delta) {
  const L = [];
  for (const [label, pre, x] of [['main set', 'notes.', sum.notes], ['notes part', 'notes.set.', sum.notesSet]]) {
    if (!x || !x.texts) continue;
    if (!L.length) L.push('', 'Token notes (R13b): hints in the AI prompt header        right / given, covered / with a role');
    L.push(`  ${(label + ', notes that are right').padEnd(40)} ${String(x.right).padStart(6)} / ${String(x.given).padEnd(6)} ${pct(x.precision)}${delta(pre + 'precision')}`);
    L.push(`  ${(label + ', values with a role, noted right').padEnd(40)} ${String(x.covered).padStart(6)} / ${String(x.coverable).padEnd(6)} ${pct(x.coverage)}${delta(pre + 'coverage')}`);
    L.push(`  ${(label + ', notes with no real value').padEnd(40)} ${String(x.clean).padStart(6)} / ${String(x.given).padEnd(6)} ${pct(x.cleanRate)}${delta(pre + 'clean')}`);
  }
  if (sum.notesSet && sum.notesSet.texts) {
    L.push('  by note (both parts):');
    const all = {};
    for (const x of [sum.notes, sum.notesSet]) for (const [k, v] of Object.entries((x && x.kinds) || {})) { const y = all[k] || (all[k] = { given: 0, right: 0 }); y.given += v.given; y.right += v.right; }
    for (const [k, v] of Object.entries(all).sort((a, b) => b[1].given - a[1].given)) L.push(`    ${k.padEnd(72)} ${String(v.right).padStart(5)} / ${v.given}`);
  }
  return L;
}
// The leak banner's table (R11c).
function bannerLines(b, delta) {
  if (!b) return [];
  const L = ['', 'Leak banner (R11c): the engine\'s misses it lists       shown / misses   (touched; masked whole under any category)'];
  for (const k of CAT_ORDER) { const x = b.cat[k]; if (x) L.push(`  ${k.padEnd(32)} ${String(x.shown).padStart(6)} / ${String(x.misses).padEnd(6)} ${pct(rate(x.shown, x.misses))}   (${x.touched}; ${x.fixed})`); }
  L.push(`  ${'all misses, whole and right category'.padEnd(32)} ${String(b.shown).padStart(6)} / ${String(b.misses).padEnd(6)} ${pct(b.recall)}${delta('banner.recall')}   (${b.touched}, ${pct(b.touchedRate).trim()}; ${b.fixed}, ${pct(b.fixedRate).trim()})`);
  L.push(`  ${'listed values that are sensitive'.padEnd(32)} ${String(b.tp).padStart(6)} / ${String(b.tp + b.fp).padEnd(6)} ${pct(b.precision)}${delta('banner.precision')}   (false alarms: ${b.fpDecoy} on decoys, ${b.fpTemplate} on template text, ${b.fpNeutral} on neutral text)`);
  L.push(`  ${'...listed under their category'.padEnd(32)} ${String(b.catOk).padStart(6)} / ${String(b.tp).padEnd(6)} ${pct(b.category)}${delta('banner.category')}`);
  L.push(`  ${'texts with a miss: banner shown'.padEnd(32)} ${String(b.textsLeakShown).padStart(6)} / ${String(b.textsLeak).padEnd(6)} ${pct(rate(b.textsLeakShown, b.textsLeak))}`);
  L.push(`  ${'texts with no miss: no alarm'.padEnd(32)} ${String(b.textsCleanQuiet).padStart(6)} / ${String(b.textsClean).padEnd(6)} ${pct(rate(b.textsCleanQuiet, b.textsClean))}`);
  return L;
}
function printVerbose(sum) {
  const L = ['', 'Recall by shape                 values   recall'];
  for (const [k, s] of Object.entries(sum.shape).sort()) L.push(`  ${k.padEnd(28)} ${String(s.values).padStart(6)}   ${pct(rate(s.values - s.leaked, s.values))}`);
  L.push('', 'Recall by kind of value         values   recall');
  for (const [k, s] of Object.entries(sum.origin).sort()) L.push(`  ${k.padEnd(44)} ${String(s.values).padStart(6)}   ${pct(rate(s.values - s.leaked, s.values))}`);
  L.push('', `Tokens matched to their place by the text around them (no original fits there): ${sum.loose} of ${sum.tokens}`);
  return L.join('\n');
}

// ---- misses -------------------------------------------------------------------------------------------------
// Internal IPs (RFC 1918, measured since R10) are never printed or written: every example, note and diff shows them masked.
const INTERNAL_IP_RE = /(?<![\d.])(?:10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}(?!\d|\.\d)/g;
const maskIp = s => String(s).replace(INTERNAL_IP_RE, '<internal IP>');
function lineAt(text, p) { const a = text.lastIndexOf('\n', p - 1) + 1, b = text.indexOf('\n', p); return [a, b < 0 ? text.length : b]; }
function example(p, start) {
  const [a, b] = lineAt(p.input, start);
  const inLine = p.input.slice(a, b);
  const outLine = p.al ? p.output.slice(p.al.mapPos(a, 0), p.al.mapPos(b, 1)) : '';
  const cut = s => { s = maskIp(s); return s.length > 220 ? s.slice(0, 217) + '…' : s; };
  return { input: cut(inLine), output: cut(outLine) };
}
// part (optional, --part): the misses of one part only: main, files, order, tidy or general (R19: the general formats part's own 20 worst).
function misses(run, part) {
  const groups = new Map();
  let where = '';
  const add = (key, kind, ex) => { const g = groups.get(key) || { key, kind, count: 0, texts: new Set(), ex }; g.count++; g.texts.add(where); groups.set(key, g); };
  // A wrong token note (R13b), or one that holds a real value or a word outside the engine's phrases: listed with the leaks.
  const noteMisses = (p, c) => { for (const w of (p.notes && p.notes.wrong) || []) add(maskIp(`token note ${w.unclean ? 'holds a real value or a word outside its phrases' : 'wrong'}: "${w.note.replace(TOKEN_RE, 'T')}" on ${[...new Set(w.roles || [])].join('/') || 'a value with no known role'}`), 'notes',
    { case: c.id, input: maskIp('values: ' + (w.values || []).join(', ')), output: maskIp(w.token + ': ' + w.note) }); };
  const PARTS = { main: run.results, files: run.fileResults || [], order: run.orderResults || [], tidy: run.tidyResults || [], general: run.generalResults || [] };
  if (part && !PARTS[part]) throw new Error('--part: one of ' + Object.keys(PARTS).join(', '));
  if (!part) for (const c of run.noteResults || []) c.pastes.forEach((p, pi) => { where = c.id + '/' + pi; noteMisses(p, c); });
  for (const c of part ? PARTS[part] : run.results.concat(run.fileResults || [], run.orderResults || [], run.tidyResults || [], run.generalResults || [])) {   // and the general formats part (R19)   // and the paste cleanup part (R17)   // the file part (R11b) and the order part (R15) too
    const ents = new Map();
    c.pastes.forEach((p, pi) => {
      where = c.id + '/' + pi;
      for (const v of p.values) {
        if (v.leaked) add(`${v.cat} left readable: ${v.at}`, 'leak', Object.assign({ case: c.id }, example(p, v.start)));
        if (v.typeOk) { const e = ents.get(v.ent) || { cat: v.cat, by: new Map() }; if (!e.by.has(v.token)) e.by.set(v.token, { at: v.at, p, start: v.start }); ents.set(v.ent, e); }
        if (v.masked && !v.typeOk) add(`${v.cat} masked as ${v.prefix}: ${v.at}`, 'wrong type', Object.assign({ case: c.id }, example(p, v.start)));
        if (v.oneWayOk === false) add(`${v.cat} under a restorable ${v.prefix} token (not one-way): ${v.at}`, 'one-way', Object.assign({ case: c.id }, example(p, v.start)));
      }
      for (const t of p.tokens) if (t.kind === 'tp' && t.wide) add(`${t.prefix} token also takes the text next to a value: ${t.at || p.shape}`, 'structure', Object.assign({ case: c.id }, example(p, t.start)));
      for (const t of p.tokens) if (t.kind === 'fp') add(maskIp(`${t.prefix} token over ${t.over === 'template text' ? 'template text "' + t.overText.slice(0, 40) + '"' : t.over.slice(7) + ' "' + t.overText.slice(0, 40) + '"'}`), 'false positive', Object.assign({ case: c.id }, example(p, t.start)));
      for (const d of p.decoys) if (!d.ok && !p.tokens.some(t => t.kind === 'fp' && t.start < d.end && t.end > d.start)) add(maskIp(`${d.kind} swallowed into a value's token: "${d.text.slice(0, 40)}"`), 'false positive', Object.assign({ case: c.id }, example(p, d.start)));
      for (const j of p.json) if (!j.ok) add(`JSON broken: ${p.shape}`, 'structure', Object.assign({ case: c.id }, example(p, j.start)));
      for (const l of p.links) if (!l.ok) add(`link shape changed: ${p.shape}`, 'structure', Object.assign({ case: c.id }, example(p, l.start)));
      {
        const seen = new Set();
        for (const b of p.restoreBad || []) { const key = b.same ? `Restore not exact (rule 6, a spelling of the same value): a ${b.prefix} token gives back ${b.why}` : `Restore wrong: a ${b.prefix} token gives back ${b.why}`; if (seen.has(key)) continue; seen.add(key);
          add(key, b.same ? 'restore, rule 6' : 'restore', Object.assign({ case: c.id }, example(p, b.start), { note: maskIp('"' + b.want + '" restores as "' + b.got + '"') })); }
        if (!p.restore && !seen.size && p.restoreDiff) add(`Restore not exact: ${p.shape}`, 'structure', { case: c.id, input: maskIp('expected …' + p.restoreDiff.expect.replace(/\n/g, '⏎') + '…'), output: maskIp('restored …' + p.restoreDiff.got.replace(/\n/g, '⏎') + '…') });
      }
      if (!p.aligned) add(`output not aligned with input: ${p.shape}`, 'structure', { case: c.id, input: '', output: '' });
      if (p.lateOrphans && p.lateOrphans.length) add(`a token of this paste no longer restores after the case's last paste: ${p.shape}`, 'structure', { case: c.id, input: '', output: p.lateOrphans.join(' ') });
      noteMisses(p, c);
      // The leak banner (R11c): a listed value over a decoy or template text only.
      for (const it of (p.banner && p.banner.items) || []) {
        if (it.kind === 'fp' && it.start >= 0) add(maskIp(`banner lists a ${it.label} over ${it.over}: "${it.value.slice(0, 40)}"`), 'banner', Object.assign({ case: c.id }, example(p, it.start)));
        if (it.kind === 'tp' && !it.catOk) add(`banner lists a ${it.cat} value as a ${it.label} (${it.prefix})`, 'banner', Object.assign({ case: c.id }, example(p, it.start)));
      }
    });
    where = c.id + '/both';
    for (const e of ents.values()) if (e.by.size > 1) {
      const by = [...e.by.entries()].sort((a, b) => a[1].at.localeCompare(b[1].at)).slice(0, 2);
      add(`${e.cat} gets ${e.by.size} tokens: ${by.map(([, x]) => x.at).join(' and ')}`, 'inconsistent', Object.assign({ case: c.id }, example(by[1][1].p, by[1][1].start), { other: example(by[0][1].p, by[0][1].start).output }));
    }
  }
  // The type column is informational, so a wrong prefix is listed after every leak, false positive and break.
  // Ranked by how many texts it hits (a value repeated in one text counts once), then by how often. A Restore that
  // gives back another spelling of the same value (rule 6: one token per person, account, domain) comes after every
  // leak, false positive and break, and a wrong prefix (the type column) last.
  // A false alarm of the leak banner (R11c) comes after them and before those.
  const rank = k => k === 'wrong type' ? 3 : k === 'restore, rule 6' ? 2 : k === 'banner' ? 1 : 0;
  return [...groups.values()].map(g => Object.assign(g, { texts: g.texts.size }))
    .sort((a, b) => rank(a.kind) - rank(b.kind) || b.texts - a.texts || b.count - a.count || a.key.localeCompare(b.key));
}
function printMisses(list, n) {
  const L = ['', `The ${Math.min(n, list.length)} worst misses (of ${list.length} kinds), by the number of texts they hit`];
  list.slice(0, n).forEach((m, i) => {
    L.push(`${String(i + 1).padStart(2)}. [${m.kind}] ${m.key}  (${m.texts} text${m.texts === 1 ? '' : 's'}${m.count !== m.texts ? ', ' + m.count + ' times' : ''})`);
    if (m.ex.input) L.push('      in:  ' + m.ex.input.replace(/\t/g, '⇥'));
    if (m.ex.output) L.push('      out: ' + m.ex.output.replace(/\t/g, '⇥'));
    if (m.ex.other) L.push('      and: ' + m.ex.other.replace(/\t/g, '⇥'));
    if (m.ex.note) L.push('      ' + m.ex.note);
  });
  return L.join('\n');
}

// ---- the scorer's own checks --------------------------------------------------------------------------------
function selfTest() {
  const { V, D, N, J, L: Lk, T, render } = gen;
  const fails = [];
  const ok = (name, cond, info) => { if (!cond) fails.push(name + (info ? ': ' + info : '')); };
  const info = (token, css) => ({ token, prefix: token.replace(/_\d+$/, ''), css: css || 'user', displayOriginal: '' });
  const doc = render([T`Requester\n${V('NAME', 'Jane Roe', { ent: 'p', at: 't: req' })} (${V('GEO', 'Harbor', { ent: 'g', at: 't: site' })})\nHi ${V('NAME', 'Jane', { ent: 'p', at: 't: hi' })},\n${D('button', 'Copy message')}\n`,
    J({ id: V('GUID', '1a2b3c4d-1a2b-4c3d-8a1b-2c3d4a1b2c3d', { at: 't: id' }), key: V('SECRET', 'Xq7Rt2Lp9Wz4', { at: 't: pw' }) }), '\nURL ', Lk('https://app.', V('DOMAIN', 'contoso.com', { at: 't: link' }), '/a?x=1&y=2')]);
  doc.shape = 'self';
  const ent = [['jane roe', info('NAME_01')], ['jane', info('NAME_01')], ['harbor', info('GEO_01')], ['1a2b3c4d-1a2b-4c3d-8a1b-2c3d4a1b2c3d', info('GUID_01', 'guid')], ['xq7rt2lp9wz4', info('SECRET_01', 'secret')], ['contoso.com', info('DOMAIN_01', 'domain')]];
  const restoreOf = out => out.replace(/NAME_01/g, 'Jane Roe').replace(/GEO_01/g, 'Harbor').replace(/GUID_01/g, '1a2b3c4d-1a2b-4c3d-8a1b-2c3d4a1b2c3d').replace(/DOMAIN_01/g, 'contoso.com');
  const good = doc.text.replace('Jane Roe', 'NAME_01').replace('Hi Jane', 'Hi NAME_01').replace('Harbor', 'GEO_01').replace('1a2b3c4d-1a2b-4c3d-8a1b-2c3d4a1b2c3d', 'GUID_01').replace('Xq7Rt2Lp9Wz4', 'SECRET_01').replace('contoso.com', 'DOMAIN_01');
  let r = scorePaste(doc, good, ent, restoreOf(good));
  ok('perfect output aligns', r.aligned);
  ok('perfect output: nothing leaked', r.values.every(v => !v.leaked), JSON.stringify(r.values.filter(v => v.leaked).map(v => v.text)));
  ok('perfect output: types right', r.values.every(v => v.typeOk));
  ok('perfect output: decoy kept, no false positive', r.decoys.every(d => d.ok) && r.tokens.every(t => t.kind === 'tp'));
  ok('perfect output: JSON and link ok', r.json.every(j => j.ok) && r.links.every(l => l.ok) && r.json.length === 1 && r.links.length === 1);
  ok('one token for two spellings: Restore not exact', r.restore === false, 'the greeting restores to "Jane Roe", not "Jane"');
  const ent2 = ent.slice(); ent2[1] = ['jane', info('NAME_02')];
  const good2 = good.replace('Hi NAME_01', 'Hi NAME_02');
  r = scorePaste(doc, good2, ent2, good2.replace(/NAME_02/g, 'Jane').replace(/NAME_01/g, 'Jane Roe').replace(/GEO_01/g, 'Harbor').replace(/GUID_01/g, '1a2b3c4d-1a2b-4c3d-8a1b-2c3d4a1b2c3d').replace(/DOMAIN_01/g, 'contoso.com'));
  ok('restore exact when every token gives back its own spelling', r.restore, JSON.stringify(r.restoreDiff));
  ok('two tokens for one person are seen', new Set(r.values.filter(v => v.ent === 'p').map(v => v.token)).size === 2);
  r = scorePaste(doc, good.replace('Requester\nNAME_01', 'Requester\nNAME_01 Roe'), [['jane', info('NAME_01')], ...ent.slice(2)], '');
  ok('a surname left readable is a leak', r.aligned && r.values.find(v => v.at === 't: req').leaked, JSON.stringify(r.values[0]));
  ok('the greeting is not a leak', r.values.find(v => v.at === 't: hi') && !r.values.find(v => v.at === 't: hi').leaked);
  const fp = good.replace('Copy message', 'NAME_03 message');
  r = scorePaste(doc, fp, [...ent, ['copy', info('NAME_03')]], '');
  ok('a decoy tokenized is a false positive', !r.decoys[0].ok && r.tokens.some(t => t.kind === 'fp' && t.prefix === 'NAME'));
  r = scorePaste(doc, good.replace('SECRET_01', 'Xq7RtSECRET_01'), [...ent.slice(0, 4), ['2lp9wz4', info('SECRET_01', 'secret')], ent[5]], '');
  ok('five readable characters of a secret are a leak', r.values.find(v => v.cat === 'SECRET').leaked);
  r = scorePaste(doc, good.replace('{"id":"GUID_01"', '{"id":GUID_01"'), ent, '');
  ok('broken JSON is seen', r.json.length === 1 && !r.json[0].ok);
  r = scorePaste(doc, good.replace('/a?x=1&y=2', '/a?x=SECRET_02=2'), [...ent, ['1&y', info('SECRET_02', 'secret')]], '');
  ok('a link whose separator went into a token is seen', r.links.length === 1 && !r.links[0].ok);
  ok('an engine that deletes text is not aligned', !scorePaste(doc, good.replace('&y=2', 'y=2'), ent, '').aligned);
  // A token whose original is not in the mapping (an encoded form) still aligns, by the text after it.
  r = scorePaste(doc, good, [['zzz', info('NAME_01')], ...ent.slice(2)], '');
  ok('loose alignment without the original', r.aligned && r.values.every(v => !v.leaked));
  // Glued tokens (ORG_01ORG_01) align.
  const d2 = render([T`${V('ORG', 'Contoso', { ent: 'o' })}${V('ORG', 'Contoso', { ent: 'o' })} - ${V('NAME', 'Dana Levi')}Pending`]); d2.shape = 'self';
  r = scorePaste(d2, 'ORG_01ORG_01 - NAME_01Pending', [['contoso', info('ORG_01')], ['dana levi', info('NAME_01')]], 'ContosoContoso - Dana LeviPending');
  ok('glued tokens align and restore', r.aligned && r.values.every(v => v.masked && !v.leaked) && r.restore);
  // R17: a space between a token and a digit right after it aligns; any other added text does not.
  { const d2 = render(['Seen ', V('NAME', 'Jane Roe', { ent: 'p' }), '2026-11-10 by ', V('USER', 'jroe', { ent: 'u' })]), e2 = [['jane roe', { token: 'NAME_01', prefix: 'NAME' }], ['jroe', { token: 'USER_01', prefix: 'USER' }]];
    ok('a space between a token and a digit aligns', scorePaste(d2, 'Seen NAME_01 2026-11-10 by USER_01', e2, '').aligned);
    ok('a space anywhere else does not', !scorePaste(d2, 'Seen NAME_012026-11-10  by USER_01', e2, '').aligned);
    const d3 = render(['Device name', V('HOST', 'ws-fin-07', { ent: 'h' }), '\n']), e3 = [['ws-fin-07', { token: 'HOST_01', prefix: 'HOST' }]];
    ok('a space between a word and a token aligns', scorePaste(d3, 'Device name HOST_01\n', e3, '').aligned);
    ok('two spaces there do not', !scorePaste(d3, 'Device name  HOST_01\n', e3, '').aligned); }
  // From the independent review of 1.14.6:
  const d3 = render([T`net user ${V('USER', 'jroe', { ent: 'k1:req:USER' })} ${V('SECRET', 'Autumn2025', { ent: 's' })}! /domain\ncard ${V('CARD', '4111 1111 1111 1111', { ent: 'c' })} exp 12/29\nHi ${V('NAME', 'Dana', { ent: 'k1:req:NAME' })}, ${V('NAME', 'Dana Levi', { ent: 'k1:req:NAME' })} and ${V('NAME', 'Omer Katz', { ent: 'k1:col:NAME' })}`]); d3.shape = 'self';
  const e3 = [['jroe', info('USER_01')], ['autumn2025', info('HOST_01', 'host')], ['4111 1111 1111 1111', info('CARD_01', 'secret')], ['dana', info('NAME_01')], ['dana levi', info('NAME_01')], ['omer katz', info('NAME_02')]];
  const o3 = 'net user USER_01 HOST_01! /domain\ncard CARD_01exp 12/29\nHi NAME_01, NAME_01 and NAME_02';
  r = scorePaste(d3, o3, e3, '', new Map([['USER_01', 'jroe'], ['HOST_01', 'Autumn2025'], ['NAME_01', 'Dana Levi'], ['NAME_02', 'Omer Katz']]));
  ok('a password under a restorable token is not one-way', r.values.find(v => v.cat === 'SECRET').oneWayOk === false);
  ok('a card under a one-way token is one-way', r.values.find(v => v.cat === 'CARD').oneWayOk === true);
  ok('a space taken by a one-way token is seen', r.tokens.find(t => t.token === 'CARD_01').wide === true);
  ok('a first name that restores as the full name is a spelling of the same value', r.restoreTokens === 5 && r.restoreTokensOk === 5, r.restoreTokensOk + '/' + r.restoreTokens);
  r = scorePaste(d3, o3, e3, '', new Map([['USER_01', 'jroe'], ['HOST_01', 'Autumn2025'], ['NAME_01', 'Omer Katz'], ['NAME_02', 'Omer Katz']]));
  ok('a token that restores as another person is not', r.restoreTokensOk === 3 && r.restoreBad.some(b => !b.same && b.why === 'another text'), JSON.stringify(r.restoreBad));
  r = scorePaste(d3, o3, e3, '', new Map([['USER_01', 'JROE'], ['HOST_01', 'Autumn2025'], ['NAME_01', 'Dana Levi '], ['NAME_02', 'Omer Katz']]));
  ok('token by token, letter case and spaces count', r.restoreTokensOk === 2, r.restoreTokensOk + ': ' + JSON.stringify(r.restoreBad));
  ok('the gate has no tolerance for text taken around a value', compare({ tolerance: 0.005, gated: { 'structure.around': { value: 0.991 } } }, { 'structure.around': { value: 0.989 } }).drops.length === 1);
  const cmp = compare({ tolerance: 0.005, gated: { 'NAME.recall': { value: 0.8 }, 'PHONE.recall': { value: 1 }, 'decoy.Fixture 2 line': { value: 1 } } },
    { 'NAME.recall': { value: 0.797 }, 'PHONE.recall': { value: 0.998 }, 'decoy.Fixture 2 line': { value: 1 }, 'DEPT.precision': { value: 0 }, 'NEW.recall': { value: 0.5 } });
  ok('the gate: a small drop under 100% passes, any drop from 100% fails, a new prefix with false positives fails',
    cmp.drops.length === 2 && cmp.drops.some(d => d.startsWith('PHONE.recall')) && cmp.drops.some(d => d.startsWith('DEPT.precision')) && cmp.added.join() === 'NEW.recall', JSON.stringify(cmp));
  ok('leak rules', isLeaked(leakRule('HOST', 'DESKTOP-AB12CD3'), Uint8Array.from('000000001111111', Number), 0, 15, 'DESKTOP-AB12CD3') && !isLeaked(leakRule('ORG', 'Contoso Ltd'), Uint8Array.from('00000001111', Number), 0, 11, 'Contoso Ltd')
    && isLeaked(leakRule('PHONE', '050-123-4567'), Uint8Array.from('000011111111', Number), 0, 12, '050-123-4567') && !isLeaked(leakRule('SID', '1-22-333'), Uint8Array.from('01000000', Number), 0, 8, '1-22-333'));
  // R10: internal IPs are measured but never printed or written. Built from numbers, as the generator builds them.
  { const a = [10, 1, 2, 3].join('.'), b = [172, 20, 0, 9].join('.'), c = [192, 168, 4, 5].join('.'), notInt = [172, 32, 0, 9].join('.');
    const shown = maskIp(`src=${a} dst=${b} ${c}:443 ${notInt} 203.0.113.9 v10.1.2.3.4`);
    ok('internal IPs are masked in what is printed', shown === `src=<internal IP> dst=<internal IP> <internal IP>:443 ${notInt} 203.0.113.9 v10.1.2.3.4`, shown);
    const d4 = render([T`Private IP: ${V('IP_INT', a, { at: 't: ip' })}\n`]);
    ok('the guard check of a text skips its internal IPs only', gen.guardCleanPaste(d4) && !gen.guardClean(d4.text) && !gen.guardCleanPaste({ text: d4.text, spans: [] }));
    r = scorePaste(Object.assign(d4, { shape: 'self' }), 'Private IP: IP_INT_01\n', [[a, info('IP_INT_01', 'ip')]], 'Private IP: ' + a + '\n', new Map([['IP_INT_01', a]]));
    ok('an internal IP is scored in its own row, IP_INT', r.values.length === 1 && r.values[0].cat === 'IP_INT' && r.values[0].typeOk && !r.values[0].leaked && r.tokens[0].kind === 'tp'); }
  // R11c: the leak banner's scores. A listed value over a readable value is shown (and masked by Mask everywhere when it
  // covers what made it a leak); one over a decoy or template text is a false alarm; a match inside a token is no place.
  { const d5 = render([T`To: ${V('NAME', 'Joy Roe', { ent: 'p5', at: 't: to' })}, ${V('NAME', 'Dana Levi', { ent: 'p6', at: 't: to2' })}\n${D('button', 'Copy message')} now\n`]); d5.shape = 'self';
    const o5 = 'To: Joy Roe, NAME_01\nCopy message now\n';
    r = scorePaste(d5, o5, [['dana levi', info('NAME_01')]], '');
    scoreBanner(d5, o5, r, [{ label: 'likely name', prefix: 'NAME', values: ['Joy'] }, { label: 'likely account', prefix: 'USER', values: ['message', 'now'] }, { label: 'likely name', prefix: 'NAME', values: ['NAME'] }]);
    const joy = r.values.find(v => v.at === 't: to'), it = k => r.banner.items.find(x => x.value === k);
    ok('banner: a listed part of a missed value touches it but does not show it', joy.leaked && joy.bannerTouched && !joy.bannerShown && !joy.bannerFixed, JSON.stringify(joy));
    ok('banner: a listed value over a decoy or template text is a false alarm', it('message').kind === 'fp' && /^decoy/.test(it('message').over) && it('now').kind === 'fp' && it('now').over === 'template text', JSON.stringify(r.banner.items));
    ok('banner: a match inside a token is no place', it('NAME').kind === 'none' && it('NAME').start === -1, JSON.stringify(it('NAME')));
    scoreBanner(d5, o5, r, [{ label: 'likely name', prefix: 'NAME', values: ['Joy Roe'] }]);
    ok('banner: the whole value listed under its category shows it', r.values.find(v => v.at === 't: to').bannerShown && r.values.find(v => v.at === 't: to').bannerFixed && r.banner.items[0].kind === 'tp' && r.banner.items[0].catOk === true);
    // Review round 1 of 1.14.12: a whole value under another category is masked by Mask everywhere, but not shown right.
    scoreBanner(d5, o5, r, [{ label: 'likely ID number', prefix: 'SSN', values: ['Joy Roe'] }]);
    ok('banner: the whole value under another category is not shown, and its category is wrong', !r.values.find(v => v.at === 't: to').bannerShown && r.values.find(v => v.at === 't: to').bannerFixed && r.banner.items[0].catOk === false);
    const d6 = render([T`Title: ${N('Payroll Specialist')} for ${V('NAME', 'Joy Roe', { ent: 'p7', at: 't: x' })}\n`]); d6.shape = 'self';
    const o6 = 'Title: Payroll Specialist for NAME_01\n';
    r = scorePaste(d6, o6, [['joy roe', info('NAME_01')]], '');
    scoreBanner(d6, o6, r, [{ label: 'likely organization', prefix: 'ORG', values: ['Payroll Specialist'] }]);
    ok('banner: a listed value over neutral text only is a false alarm', r.banner.items[0].kind === 'fp' && r.banner.items[0].over === 'neutral text', JSON.stringify(r.banner.items)); }
  // R13b: the token notes' judge. A note is right only when true of every value of its token; a lookalike's kind is measured on the names;
  // a note with a real value or a word outside the phrases is not clean.
  { const P = { dc: 'domain controller', server: 'server', workstation: 'workstation', admin: 'admin account', mailbox: 'shared mailbox', resembles: 'resembles', changed: 'one character changed', added: 'one character added', subnet: 'same /24 subnet as', and: 'and', more: 'more', resemblesName: 'resembles the name of', address: 'address at a domain that' };
    const a = [10, 1, 2, 3].join('.'), b = [10, 1, 2, 9].join('.'), c2 = [10, 1, 3, 9].join('.');
    const d7 = render([T`Host: ${Object.assign(V('HOST', 'DC01', { ent: 'h1' }), { role: 'dc' })} and ${Object.assign(V('HOST', 'fw01', { ent: 'h2' }), { role: 'firewall' })}\nUser: ${Object.assign(V('USER', 'adm-roe', { ent: 'u1' }), { role: 'admin' })}\n`,
      T`Customer: ${Object.assign(V('ORG', 'Contoso', { ent: 'o' }), { role: 'customer' })} ${Object.assign(V('DOMAIN', 'contoso.com', { ent: 'd1' }), { role: 'customer' })} ${Object.assign(V('DOMAIN', 'c0ntoso.com', { ent: 'd2' }), { role: 'lookalike', kind: 'changed' })}\n`,
      T`ip ${Object.assign(V('IP_INT', a, { ent: 'i1' }), { role: 'internal IP' })} ${Object.assign(V('IP_INT', b, { ent: 'i2' }), { role: 'internal IP' })} ${Object.assign(V('IP_INT', c2, { ent: 'i3' }), { role: 'internal IP' })}\n`]); d7.shape = 'self';
    const ent7 = [['dc01', info('HOST_01')], ['fw01', info('HOST_02')], ['adm-roe', info('USER_01')], ['contoso', info('ORG_01')], ['contoso.com', info('DOMAIN_01')], ['c0ntoso.com', info('DOMAIN_02')], [a, info('IP_INT_01')], [b, info('IP_INT_02')], [c2, info('IP_INT_03')]];
    const truth7 = new Map(); for (const sp of d7.spans) if (sp.role) truth7.set(sp.text.toLowerCase(), [sp]);
    const out7 = 'Host: HOST_01 and HOST_02\nUser: USER_01\nCustomer: ORG_01 DOMAIN_01 DOMAIN_02\nip IP_INT_01 IP_INT_02 IP_INT_03\n';
    const judge7 = notes => scoreNotes(d7, out7, notes, ent7, truth7, P);
    let n = judge7([{ token: 'HOST_01', note: 'domain controller' }, { token: 'USER_01', note: 'admin account' }, { token: 'DOMAIN_02', note: 'resembles DOMAIN_01 (one character changed)' }, { token: 'IP_INT_01', note: 'same /24 subnet as IP_INT_02' }]);
    ok('notes: right notes are right and clean', n.right === 4 && n.clean === 4, JSON.stringify(n));
    ok('notes: coverage counts the values with a role, the firewall aside', n.coverable === 5 && n.covered === 4, JSON.stringify(n));
    n = judge7([{ token: 'HOST_02', note: 'server' }, { token: 'HOST_01', note: 'workstation' }, { token: 'DOMAIN_02', note: 'resembles DOMAIN_01 (one character added)' }, { token: 'DOMAIN_01', note: 'resembles DOMAIN_02 (one character changed)' }, { token: 'IP_INT_01', note: 'same /24 subnet as IP_INT_03' }, { token: 'IP_INT_01', note: 'same /24 subnet as IP_INT_02 and 3 more' }]);
    ok('notes: a firewall as a server, a domain controller as a workstation, the wrong change, the customer\'s own domain, another /24 and a wrong count are all wrong', n.right === 0, JSON.stringify(n.wrong));
    n = judge7([{ token: 'DOMAIN_02', note: 'resembles the name of ORG_01 (one character changed)' }, { token: 'HOST_01', note: 'domain controller dc01' }, { token: 'HOST_01', note: 'domain controller of Contoso' }]);
    ok('notes: measured on the organization\'s name; a note with a real value or another word is not clean', n.right === 1 && n.clean === 1, JSON.stringify(n)); }
  return fails;
}

// ---- main ---------------------------------------------------------------------------------------------------
function main() {
  const argv = process.argv.slice(2);
  const arg = (name, def) => { const i = argv.indexOf(name); return i >= 0 && argv[i + 1] && !argv[i + 1].startsWith('--') ? argv[i + 1] : def; };
  const has = name => argv.includes(name);
  const fails = selfTest();
  if (fails.length) { console.log('benchmark self-test FAILED:\n  ' + fails.join('\n  ')); process.exit(1); }
  if (has('--self-test')) { console.log('benchmark self-test: all checks passed'); return; }
  const fresh = has('--fresh');
  const seed = Number(arg('--seed', fresh ? String(Math.floor(Math.random() * 1e9)) : FIXED.seed));
  const ncases = Number(arg('--cases', FIXED.cases));
  const engineArg = arg('--engine', null);
  if (has('--engine') && !engineArg) { console.log('--engine needs a file'); process.exit(2); }
  if (has('--json') && !arg('--json', null)) { console.log('--json needs a file to write'); process.exit(2); }
  if (has('--update') && engineArg) { console.log('--update records the scores of src/pwa/app/engine.js only (no --engine)'); process.exit(2); }
  if (has('--resolver')) process.env.SANITIZER_RESOLVER = '1';   // tests/engine-node.js turns the resolver on in the engine it loads
  const engine = engineArg ? path.resolve(process.cwd(), engineArg) : path.join(ROOT, 'src/pwa/app/engine.js');
  const run = runBenchmark({ engine, seed, cases: ncases });
  const sum = summarize(run);
  const isFixed = seed === FIXED.seed && ncases === FIXED.cases;
  const file = fs.existsSync(BASELINE) ? JSON.parse(fs.readFileSync(BASELINE, 'utf8')) : null;
  // With the resolver on, its own baseline (R15, 1.15.5): the scores the resolver reached, the order part above all.
  const base = isFixed && !has('--update') && file ? (has('--resolver') && file.resolver ? Object.assign({}, file.resolver, { version: file.resolver.version + ' with the resolver on' }) : file) : null;
  if (has('--resolver') && !run.resolver) { console.log('--resolver: the engine did not run with the resolver on (tests/engine-node.js, SANITIZER_RESOLVER)'); process.exit(1); }
  console.log(`Data Sanitizer benchmark: ${path.relative(ROOT, engine)}${run.resolver ? ' with the resolver on (R15)' : ''}, default settings, seed ${seed}, ${ncases} cases, ${sum.texts} texts, ${(run.ms / 1000).toFixed(1)} s` + (base ? ` (deltas vs the baseline of ${base.version})` : ''));
  console.log('');
  console.log(printTable(sum, base));
  if (has('--verbose')) console.log(printVerbose(sum));
  const nm = has('--misses') ? Number(arg('--misses', '20')) : 0;
  const list = nm || has('--json') ? misses(run, arg('--part', null)) : null;
  if (nm) console.log(printMisses(list, nm));
  if (has('--json')) fs.writeFileSync(arg('--json'), JSON.stringify({ summary: sum, gated: gated(sum), misses: list.slice(0, 100) }, null, 1));
  if (has('--update')) {
    if (!isFixed) { console.log('\n--update records the fixed set only (no --seed, --cases or --fresh)'); process.exit(2); }
    const version = (fs.readFileSync(path.join(ROOT, 'src/pwa/app/index.html'), 'utf8').match(/const APP_VERSION = '([^']+)'/) || [])[1];
    const engineSha256 = require('crypto').createHash('sha256').update(fs.readFileSync(engine)).digest('hex');
    if (has('--resolver')) {   // the resolver's part only; the default engine's scores stay as recorded
      if (!file) { console.log('\n--resolver --update needs the default baseline first (--update)'); process.exit(2); }
      file.resolver = { note: 'The scores with the resolver of R15 on (node tests/benchmark.js --resolver --update).', version, engineSha256, gated: gated(sum) };
      fs.writeFileSync(BASELINE, JSON.stringify(file, null, 1) + '\n');
      console.log(`\nresolver baseline written: ${path.relative(ROOT, BASELINE)} (${version})`);
      return;
    }
    fs.writeFileSync(BASELINE, JSON.stringify({ note: 'Benchmark baseline (docs/TESTS.md, "Benchmark"). Written by node tests/benchmark.js --update; say why in the release NOTES.md.', version, engineSha256, seed, cases: ncases, tolerance: TOLERANCE, gated: gated(sum), summary: { rows: sum.rows, decoys: sum.decoys, structure: sum.structure },
      ...(file && file.resolver ? { resolver: file.resolver } : {}) }, null, 1) + '\n');
    console.log(`\nbaseline written: ${path.relative(ROOT, BASELINE)} (${version})`);
    return;
  }
  if (!isFixed) { console.log(`\n${fresh ? 'fresh seeds' : 'custom set'}: no comparison with the baseline (repeat with --seed ${seed}${ncases !== FIXED.cases ? ' --cases ' + ncases : ''})`); return; }
  if (!base) { console.log('\nno baseline yet: record one with --update'); process.exit(1); }
  const { drops, ups, gone, added } = compare(base, gated(sum));
  if (ups.length) console.log(`\nabove the baseline: ${ups.join(', ')} (record with --update and say why in NOTES.md)`);
  if (added.length) console.log(`new scores not in the baseline: ${added.join(', ')} (record with --update)`);
  if (drops.length || gone.length) {
    console.log(`\nbenchmark FAILED: ${drops.length + gone.length} score(s) below the baseline of ${base.version}:\n  ` + drops.concat(gone.map(k => k + ' missing')).join('\n  '));
    console.log('A drop needs a fix, or a written reason in NOTES.md and --update.');
    process.exit(1);
  }
  console.log(`\nbenchmark: ${Object.keys(base.gated).length} scores at or above the baseline of ${base.version}, passed`);
}

if (require.main === module) main();
module.exports = { runBenchmark, summarize, gated, misses, scorePaste, align, leakRule, isLeaked, selfTest };
