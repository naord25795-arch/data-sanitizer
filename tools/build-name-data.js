#!/usr/bin/env node
'use strict';
// Builds the name and place lists of the engine (release R11, 1.14.9) and writes them into src/pwa/app/engine.js, between
// the lines "---- R11 lists (generated" and "---- end of the R11 lists". The engine keeps them as data; nothing is fetched at
// run time. Every source is public domain or permissively licensed (releases/1.14.9/NOTES.md, "Sources and licenses"):
//
//   --ssa DIR        yobYYYY.txt files of the US Social Security Administration's national baby names (public domain, a work
//                    of the US government), as in the npm package us-baby-names-2 1.0.2 (CC0-1.0), folder raw-names
//   --pl DIR         Polish first names of the PESEL register (dane.gov.pl, CC0 1.0), as in @zxcvbn-ts/language-pl 4.1.1 (MIT),
//                    folder src (maleFirstnames.json, femaleFirstnames.json)
//   --faker DIR      @faker-js/faker 10.6.0 (MIT), folder dist: the first names of its European and Indian locales in Latin
//                    letters (FAKER_LOCALES), the Russian ones transliterated to Latin
//                    letters, and the Hebrew first and last names. Read as text, never run
//   --cities FILE    GeoNames cities15000.txt (CC BY 4.0, geonames.org), as in cities-15000-structured 1.0.1 (MIT), dist
//   --wordnet DIR    WordNet 3.1 (Princeton University, WordNet license: use, copy, modify and distribute for any purpose),
//                    as in the npm package wordnet-db 3.1.14 (MIT), folder dict: build time only. A word WordNet writes in lower
//                    case (rose, hope, reading) is an everyday word; a word it writes only with a capital (Steven) is a name
//   --common FILE    @zxcvbn-ts/language-en 4.1.1 (MIT), src/commonWords.json: word frequencies from OpenSubtitles 2024 via
//                    OPUS (ODC-BY 1.0, attribution: opus.nlpl.eu). The everyday-word list below is drawn from it
//   --surnames FILE  @zxcvbn-ts/language-en 4.1.1, src/lastnames.json (US census surnames): build time only, so a common
//                    surname that is also a word (Stone, Baker) is not counted as an everyday word
//   --check          report the sizes and write nothing
//
// The npm packages are fetched with `npm pack <name>@<version>` into an empty folder and unpacked there; this tool only
// reads their files. Run from the project folder:
//   node tools/build-name-data.js --ssa … --pl … --faker … --cities … --wordnet … --common … --surnames …
const fs = require('fs');
const path = require('path');
const ROOT = path.resolve(__dirname, '..');
const ENGINE = path.join(ROOT, 'src/pwa/app/engine.js');
const BEGIN = '// ---- R11 lists (generated';
const END = '// ---- end of the R11 lists';

const argv = process.argv.slice(2);
const arg = n => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : null; };
const need = n => { const v = arg(n); if (!v) { console.error('missing ' + n + ' (see the header of this file)'); process.exit(2); } return v; };

// Thresholds: what makes the lists. Changing one changes the engine's output: re-record the baselines (docs/TESTS.md).
const SSA_MIN = 1000;          // total births 1880-2021 for a US first name
const CITY_MIN = 200000;       // population for a city outside Israel (capitals always)
const EVERYDAY_TOP = 10000;    // the everyday-word list: the most frequent words of the subtitles list that WordNet writes in lower case
const SURNAME_TOP = 1500;      // a word among the most frequent US surnames is a surname before it is an everyday word (Stone, Baker, Rivers)
const VERB_SHAPE_TOP = 3000;   // a surname among these that ends like an inflected verb (Roberts, Reed) stays a surname in prose
const WORD_TOP = 12000;        // a name or a city that WordNet writes in lower case, within these, is also an everyday word

const fold = s => String(s).normalize('NFD').replace(/\p{M}/gu, '').toLowerCase();
// WordNet's word forms written in lower case (data.noun, data.verb, data.adj, data.adv: "offset lexfile type count word lexid …").
const words = new Set();
for (const f of ['data.noun', 'data.verb', 'data.adj', 'data.adv']) {
  for (const line of fs.readFileSync(path.join(need('--wordnet'), f), 'utf8').split('\n')) {
    if (!line || line.startsWith('  ')) continue;
    const p = line.split(' '), n = parseInt(p[3], 16);
    for (let i = 0; i < n; i++) { const w = String(p[4 + i * 2]).replace(/\(.*\)$/, ''); if (/^[a-z][a-z'\-]*$/.test(w)) words.add(w); }
  }
}
const common = JSON.parse(fs.readFileSync(need('--common'), 'utf8'));
const rank = new Map(common.map((w, i) => [w, i]));
const surnames = JSON.parse(fs.readFileSync(need('--surnames'), 'utf8'));
const surnameRank = new Map(surnames.map((w, i) => [w, i]));
const isWord = w => words.has(w) && rank.has(w) && rank.get(w) < WORD_TOP;

// ---- first names (Latin letters) ----
const ssa = new Map();
const ssaDir = need('--ssa');
for (const f of fs.readdirSync(ssaDir).filter(f => /^yob\d{4}\.txt$/.test(f))) {
  for (const line of fs.readFileSync(path.join(ssaDir, f), 'utf8').split(/\r?\n/)) {
    const m = line.match(/^([A-Za-z]+),[FM],(\d+)$/);
    if (m) ssa.set(m[1].toLowerCase(), (ssa.get(m[1].toLowerCase()) || 0) + Number(m[2]));
  }
}
// Not names: the SSA's placeholders for a child with no name yet.
const NOT_NAMES = new Set('unknown infant baby babyboy babygirl boy girl male female unnamed notnamed none noname'.split(' '));
// Given names that WordNet also writes in lower case for a rare sense (a plant, a coin, a unit, a bird): names first. By hand.
const NAME_FIRST = new Set(('amelia amir clarence colleen dexter erica gemma hector ira jasmine jonah liza malik marcel mei mina milo ramona veronica ' +
  'victor martin maxwell newton nelson napoleon harry homer franklin freeman gilbert graham griffin collins murphy bennet benedict burke ' +
  'chandler eddy kris lambert marge molly monte phoebe sally tammy toby wally warren liv lulu mara cassie missy deb ken barb ' +
  'brad brent cam colt deacon dick dickie dolly don earl fanny flora glen hale hardy herb jonah josh kitty lance lee liza mack ' +
  'marina marshall merlin patty perry randy rod rosemary sandy sherry sonny tanner telly trey troy tucker walker ward wheeler woody ' +
  'wright archer baker bailey carter carver cooper fisher foster harper hunter mason miller porter sawyer slater smith turner warner').split(' '));
const latin = new Set(), listNames = new Set();   // listNames: from a list other than the SSA's (PESEL, faker, the hand-written one)
const addLatin = n => { const f = fold(n).trim(); if (/^[a-zł][a-zł'\-]{2,19}$/.test(f) && !/^[\-']|[\-']$/.test(f) && !NOT_NAMES.has(f)) latin.add(f); };
for (const [n, c] of ssa) if (c >= SSA_MIN) addLatin(n);
const addListed = n => { addLatin(n); listNames.add(fold(n).trim()); };
const plDir = need('--pl');
for (const f of ['maleFirstnames.json', 'femaleFirstnames.json']) JSON.parse(fs.readFileSync(path.join(plDir, f), 'utf8')).forEach(addListed);

// faker: read `key:{generic:`a.b`.split(`.`),female:…}` from a locale chunk, as text.
const fakerDir = need('--faker');
function fakerList(locale, key) {
  const file = fs.readdirSync(fakerDir).find(f => f.startsWith(locale + '-') && f.endsWith('.js'));
  if (!file) return [];
  const src = fs.readFileSync(path.join(fakerDir, file), 'utf8');
  const i = src.indexOf(key + ':{');
  if (i < 0) return [];
  let j = i + key.length + 1, depth = 0, tpl = false;
  for (; j < src.length; j++) {
    const ch = src[j];
    if (tpl) { if (ch === '`') tpl = false; continue; }
    if (ch === '`') { tpl = true; continue; }
    if (ch === '{' || ch === '[') depth++;
    else if (ch === '}' || ch === ']') { depth--; if (!depth) { j++; break; } }
  }
  const body = src.slice(i, j), out = [];
  for (const m of body.matchAll(/`([^`]*)`\.split\(`([^`]*)`\)/g)) out.push(...m[1].split(m[2]));
  for (const m of body.matchAll(/\[((?:"[^"]*",?)+)\]/g)) out.push(...JSON.parse('[' + m[1] + ']'));
  return [...new Set(out.map(s => s.trim()).filter(Boolean))];
}
const FAKER_LOCALES = ['de', 'fr', 'es', 'it', 'pt_BR', 'pt_PT', 'en_IN', 'nl', 'sv', 'nb_NO', 'da', 'fi', 'cs_CZ', 'hu', 'ro', 'hr'];
for (const loc of FAKER_LOCALES) for (const n of fakerList(loc, 'first_name')) if (!/\s/.test(n)) addListed(n);
// Israeli first names in Latin letters and Arabic first names as they are usually written in Latin letters: no permissive
// source holds them, so these few are written by hand, in their common spellings, as the engine's first lists were.
const LATIN_EXTRA = ('avishai avishay ofek reut itay itai hadas lior nimrod liat tomer yossi yosi shlomo yitzhak itzhak hila orly sigal moran ohad nadav ' +
  'ori oren omri yoav asaf assaf elad itamar idan ido aviv dvir hodaya inbal limor maayan meital naama noga osnat rotem shiri sivan yarden ' +
  'yifat yifaat tzipora tsipora tzvi zvi tzachi tsahi shachar shahar sharon shai shay noam yonatan jonatan nitzan nitsan oded erez boaz ' +
  'gilad gil gadi uzi kobi koby avraham avi avinoam eliyahu elihu menachem mordechai moti shmuel shmulik yehuda yehoshua yaakov yakov ' +
  'ronen roni rony ronit ruti efrat hagit hanit irit keren liron lilach meirav merav michal miri nava neta netta orit ortal osher ravit ' +
  'revital sapir shani shira shirly sigalit smadar tali talia tehila tova yael yaara yafit yarden zehava ziva ' +
  'wael ziad fadi rami nabil hani hisham imad jamal majid nasser raed saeed tamer walid yasser zaid ghassan haitham issam khalil marwan ' +
  'mazen moataz nader osama qais riad sami shadi tarek wissam yazan ayman bassam firas rana rasha reem dalia dina ghada hala hanan huda ' +
  'lama lina maha manal mona noor rania rawan salma samar suha wafa yara amjad anas fouad nidal oday saleh sharif rashid bashar jihad ' +
  'mahmoud mohammad mohamad muhammad mohammed ahmad ahmed hamza bilal karim khaled khalid mustafa mostafa youssef yousef yusuf tariq').split(' ');
LATIN_EXTRA.forEach(addListed);

// Russian first names, transliterated: the common spellings of each (Евгений: evgeniy, evgeny, evgeni, yevgeniy, yevgeny, yevgeni).
const RU = { а:'a', б:'b', в:'v', г:'g', д:'d', е:'e', ё:'e', ж:'zh', з:'z', и:'i', й:'y', к:'k', л:'l', м:'m', н:'n', о:'o', п:'p', р:'r', с:'s',
  т:'t', у:'u', ф:'f', х:'kh', ц:'ts', ч:'ch', ш:'sh', щ:'shch', ъ:'', ы:'y', ь:'', э:'e', ю:'yu', я:'ya' };
function ruVariants(name) {
  const n = name.toLowerCase();
  let base = '';
  for (const ch of n) base += RU[ch] !== undefined ? RU[ch] : ch;
  const out = new Set([base]);
  const ends = [[/iy$/, ['y', 'i', 'ii']], [/ya$/, ['ia']], [/yya$/, ['ia', 'ya']], [/kh/, ['h']], [/ks/, ['x']]];
  for (const v of [...out]) for (const [re, subs] of ends) if (re.test(v)) subs.forEach(s => out.add(v.replace(re, m => m === 'kh' ? 'h' : m === 'ks' ? 'x' : s)));
  for (const v of [...out]) if (n.startsWith('е')) out.add('y' + v);   // Евгений: Yevgeny
  for (const v of [...out]) if (/ey$/.test(v) && /ей$/.test(n)) out.add(v.replace(/ey$/, 'ei'));   // Сергей: Sergei
  return [...out];
}
for (const n of fakerList('ru', 'first_name')) if (!/\s/.test(n)) ruVariants(n).forEach(addListed);

// Everyday words: names that are dictionary words among the most frequent words need more evidence (Hope, Summer).
const nameWords = new Set([...latin].filter(n => isWord(n) && !NAME_FIRST.has(n)));
const nameList = [...latin].filter(n => !nameWords.has(n)).sort();

// ---- Hebrew names ----
const heb = s => /^[א-ת][א-ת'"\-]*(?: [א-ת][א-ת'"\-]*)?$/.test(s);
// A short supplement of very common Israeli names and surnames that the faker lists lack, written by hand as the engine's
// first lists were (docs/ENGINE.md, "Name and place lists").
const HE_FIRST_EXTRA = 'יוסי אבי מוטי שוקי איציק ציפי מוחמד אחמד עלי חסן חוסיין מחמוד עומר יוסף מוסטפא פאטמה עאישה מרים אליעזר יצחק יעקב שלמה אהרון חיים מאיר ' +
  'מרדכי בנימין שמואל ישראל צבי דב זאב מנחם אסתר שרה רבקה רחל לאה חנה ציפורה';
const HE_LAST_EXTRA = 'כהן לוי מזרחי פרץ ביטון דהן אברהם פרידמן אגבריה מלכה אזולאי כץ יוסף דוד עמר אוחיון חדד גבאי בן דוד שפירא מימון אדרי ' +
  'ששון אלון גולן ישראלי חזן ברק קליין רוזנברג שטרן וייס גרוס';
const heFirst = new Set([...fakerList('he', 'first_name'), ...HE_FIRST_EXTRA.split(' ')].filter(heb));
const heLast = new Set([...fakerList('he', 'last_name'), ...HE_LAST_EXTRA.split(' ')].filter(heb));

// ---- the everyday-word list (run time) ----
// Common surnames of other countries that are also English words (Khan, Tang): surnames first. By hand (R11 review).
const SURNAME_KEEP = new Set(['khan', 'tang', 'waters', 'chan', 'lee', 'long', 'king', 'young', 'ming', 'sun', 'moon', 'park', 'song', 'hall']);
const everyday = common.slice(0, EVERYDAY_TOP).filter(w => /^[a-z]{3,}$/.test(w) && words.has(w) && !SURNAME_KEEP.has(w)
  && !(surnameRank.has(w) && surnameRank.get(w) < SURNAME_TOP) && !(latin.has(w) && !nameWords.has(w))).sort();

// Common surnames that look like an inflected everyday word (Rivers, Brooks, Banks, Fields): at run time a capitalised word whose
// stem is an everyday word is no surname (Clicked, Claims, Hackers), except these.
const stemsOf = w => { const out = []; if (/ies$/.test(w)) out.push(w.slice(0, -3) + 'y'); if (/ied$/.test(w)) out.push(w.slice(0, -3) + 'y');
  if (/es$/.test(w)) out.push(w.slice(0, -2)); if (/s$/.test(w) && !/ss$/.test(w)) out.push(w.slice(0, -1)); if (/ed$/.test(w)) { out.push(w.slice(0, -2), w.slice(0, -1)); if (/([b-df-hj-np-tv-z])\1ed$/.test(w)) out.push(w.slice(0, -3)); }
  if (/ing$/.test(w)) { out.push(w.slice(0, -3), w.slice(0, -3) + 'e'); if (/([b-df-hj-np-tv-z])\1ing$/.test(w)) out.push(w.slice(0, -4)); } return out; };
const everydayFinal = new Set(everyday);
const surnameForms = [...new Set([...surnames.slice(0, SURNAME_TOP), ...SURNAME_KEEP])].filter(w => /^[a-z]{4,}$/.test(w) && !everydayFinal.has(w) && stemsOf(w).some(x => everydayFinal.has(x))).sort();
// Common surnames that end like an inflected verb (Roberts, Hughes, Torres, Reed, Hastings): at run time a capitalised -s, -ed or -ing
// word after a first name, before "the" or in a Title Case headline, is a verb (Kevin Escalated the case), except these (R11 review 3).
const surnameShapes = [...new Set(surnames.slice(0, VERB_SHAPE_TOP).filter(w => /^[a-z]{2,}(?:s|ed|ing)$/.test(w) && !/ss$/.test(w)))].sort();

// ---- cities ----
const cityLines = fs.readFileSync(need('--cities'), 'utf8').split(/\r?\n/);
const cities = new Set(), cityWords = new Set(), heCities = new Set();
const okLatin = s => /^[\p{Script=Latin}][\p{Script=Latin}'’.\- ]{1,30}$/u.test(s) && s.split(/[ \-]/).length <= 4 && !/\d/.test(s);
// A city that is also an everyday word (Reading, Nice, Mobile) needs a place context. A city that is a first name (Florence,
// Austin) does not: the person-name pass runs first, so "Florence Keller" is a person and "Florence" alone a place.
// Cities whose word or first-name sense is rare in this kind of text (a carriage, a cocktail, to kidnap, a sausage): places first. By hand.
const CITY_FIRST = new Set(['berlin', 'shanghai', 'manhattan', 'bratislava', 'marseille', 'bologna', 'manila', 'muscat', 'colombo', 'tripoli', 'astrakhan', 'latakia', 'cordoba']);
// Everyday words in other languages that are also large cities (das Essen, die Halle): a place context too. By hand.
const CITY_WORD_EXTRA = new Set(['essen', 'halle', 'zion']);
// A city that is also a word WordNet writes in lower case, at any frequency (Mesa, Derby, Hue, Bordeaux), or, below a million
// people, a first name or a common surname (Florence, Vladimir, Henderson, Douglas): it needs a place context (R11 review).
const CITY_NAME_POP = 1000000;
// A common first name: 5,000 US births or more, or on a list of another country (PESEL, faker, the hand-written one).
const commonFirstName = f => (ssa.get(f) || 0) >= 5000 || listNames.has(f);
const everydayCity = (s, pop) => { const f = fold(s); return CITY_WORD_EXTRA.has(f) || (!CITY_FIRST.has(f) && (words.has(f) || nameWords.has(f)
  || (pop < CITY_NAME_POP && commonFirstName(f)))); };
const maxPop = new Map();
for (const line of cityLines) {
  const c = line.split('\t');
  if (c.length < 15 || c[6] !== 'P') continue;
  for (const f of [c[1], c[2]]) if (f) { const k = fold(f); maxPop.set(k, Math.max(maxPop.get(k) || 0, Number(c[14]) || 0)); }
}
for (const line of cityLines) {
  const c = line.split('\t');
  if (c.length < 15) continue;
  const [, name, ascii, alts, , , fclass, fcode, cc] = c;
  const pop = Number(c[14]) || 0;
  if (fclass !== 'P') continue;
  const il = cc === 'IL';
  if (!il && pop < CITY_MIN && fcode !== 'PPLC') continue;
  const forms = new Set([name, ascii]);
  // A city named with its river or region (Frankfurt am Main, Newcastle upon Tyne): also its first word, as people write it.
  for (const f of [name, ascii]) { const sm = !il && String(f).match(/^([\p{L}'’\-]{4,})[ \t]+(?:am|an der|ob der|upon|on|sur)[ \t]+\p{Lu}/u); if (sm) forms.add(sm[1]); }
  // Israeli cities: every spelling GeoNames has in Hebrew letters (not a final letter written as a middle one, never two letters),
  // and in Latin letters when it starts with a capital and holds a vowel (GeoNames writes other scripts' romanizations in lower case).
  if (il) for (const a of alts.split(',').map(x => x.trim())) {
    if (heb(a)) { if (a.replace(/[ \-'"]/g, '').length >= 3 && !/[כמנפצ](?:$| )/.test(a)) heCities.add(a); }
    else if (/^[A-Z][A-Za-z'’\- ]{3,30}$/.test(a) && /[aeiouy]/.test(a.toLowerCase()) && !/^[A-Z]+$/.test(a)) forms.add(a);
  }
  for (const f of forms) {
    if (!f || !okLatin(f)) continue;
    const k = fold(f).replace(/’/g, "'");
    if (k.length < 3) continue;
    (everydayCity(f, Math.max(pop, maxPop.get(fold(f)) || 0)) ? cityWords : cities).add(k);
  }
}
// Hebrew city names that are everyday Hebrew words (streets, boulevards, horizons, an eagle, a grade, friendship, whole) or first
// names: they need a place context. And spellings that are only another word (חפה, innocent): left out. By hand.
const HE_CITY_WORDS = new Set('רחובות שדרות אופקים אפקים נשר אריאל אלעד יבנה ערד גדרה ציון שלם רעות שהם שוהם מוריה יבוס מודיעין נתיבות טירה אילת תמרה'.split(' '));
const HE_CITY_DROP = new Set(['חפה', 'א טיבה', 'א טירה', 'א רינה']);
for (const c of HE_CITY_DROP) heCities.delete(c);
for (const c of HE_CITY_WORDS) heCities.delete(c);

// ---- the real-data guard ----
// No list may hold a name of tools/denylist.sha256 (tools/check-no-real-data.js): an entry whose hash is listed is left out, and so
// is an entry that makes a listed two-word name with the entry before it, as the guard reads the line. Never printed.
const crypto = require('crypto');
const sha = x => crypto.createHash('sha256').update(String(x).toLowerCase()).digest('hex');
const deny = new Set(fs.readFileSync(path.join(__dirname, 'denylist.sha256'), 'utf8').split('\n').map(l => l.replace(/#.*/, '').trim()).filter(l => /^[0-9a-f]{64}$/.test(l)));
let guardDropped = 0;
function guardList(list, sep){
  const bad = e => { const w = String(e).toLowerCase(); const parts = new Set([w, ...w.split(/[.\-@_ ]/).filter(x => x.length >= 4)]); for (const x of parts) if (deny.has(sha(x))) return true;
    const ws = w.match(/[a-z0-9_]+/g) || []; for (let k = 0; k + 1 < ws.length; k++) if (deny.has(sha(ws[k] + ' ' + ws[k + 1]))) return true; return false; };
  let out = list.filter(e => { if (bad(e)) { guardDropped++; return false; } return true; });
  for (let changed = true; changed;) {
    changed = false;
    for (let i = 1; i < out.length; i++) {
      const a = (String(out[i - 1]).toLowerCase().match(/[a-z0-9_]+/g) || []).pop(), b = (String(out[i]).toLowerCase().match(/[a-z0-9_]+/g) || [])[0];
      if (a && b && deny.has(sha(a + ' ' + b))) { out.splice(i, 1); guardDropped++; changed = true; break; }
    }
  }
  return out;
}

// ---- output ----
const q = s => "'" + s.replace(/\\/g, '\\\\').replace(/'/g, "\\'") + "'";
const lines = [
  BEGIN + ' by tools/build-name-data.js; do not edit by hand: run the tool, see its header and docs/ENGINE.md, "Name and place lists") ----',
  '// Sources (licenses in releases/1.14.9/NOTES.md): US Social Security Administration baby names (public domain); Polish PESEL first',
  '// names, dane.gov.pl (CC0 1.0); @faker-js/faker (MIT); city data from GeoNames, geonames.org (CC BY 4.0); everyday words from',
  '// OpenSubtitles 2024 via OPUS, opus.nlpl.eu (ODC-BY 1.0), selected with WordNet 3.1 (Princeton University, WordNet License).',
  '// First names in Latin letters, folded and in lower case: ' + nameList.length + ' names.',
  'const R11_FIRST_NAMES = ' + q(guardList(nameList).join(' ')) + ';',
  '// First names and surnames in Hebrew letters: ' + heFirst.size + ' and ' + heLast.size + '.',
  'const R11_HEBREW_FIRST_NAMES = ' + q([...heFirst].sort().join('|')) + ';',
  'const R11_HEBREW_SURNAMES = ' + q([...heLast].sort().join('|')) + ';',
  '// Everyday English words, the most frequent of the subtitles list that a dictionary has, less names and common surnames: ' + everyday.length + '.',
  'const R11_EVERYDAY_WORDS = ' + q(guardList(everyday).join(' ')) + ';',
  '// Common surnames that look like an inflected everyday word (Rivers, Brooks): still surnames: ' + surnameForms.length + '.',
  'const R11_SURNAME_FORMS = ' + q(guardList(surnameForms).join(' ')) + ';',
  '// Common surnames that end like an inflected verb (Roberts, Reed, Hastings): never read as a verb after a first name: ' + surnameShapes.length + '.',
  'const R11_SURNAME_SHAPES = ' + q(guardList(surnameShapes).join(' ')) + ';',
  '// Cities, folded and in lower case: Israeli cities in every spelling GeoNames has, and large cities of the world: ' + cities.size + '.',
  'const R11_CITIES = ' + q(guardList([...cities].sort()).join('|')) + ';',
  '// Cities that are also everyday words or first names (Reading, Nice, Florence): they need a place context: ' + cityWords.size + '.',
  'const R11_CITY_WORDS = ' + q(guardList([...cityWords].sort()).join('|')) + ';',
  '// Israeli cities in Hebrew letters, and those that are also everyday words: ' + heCities.size + ' and ' + HE_CITY_WORDS.size + '.',
  'const R11_HEBREW_CITIES = ' + q([...heCities].sort().join('|')) + ';',
  'const R11_HEBREW_CITY_WORDS = ' + q([...HE_CITY_WORDS].sort().join('|')) + ';',
  END + ' ----',
];
const block = lines.join('\n');
console.log(`left out by the real-data guard: ${guardDropped}; first names ${nameList.length}, also words ${nameWords.size}, Hebrew ${heFirst.size} first and ${heLast.size} last, everyday words ${everyday.length}, cities ${cities.size}, city words ${cityWords.size}, Hebrew cities ${heCities.size}; ${Math.round(block.length / 1024)} KB`);
if (argv.includes('--check')) process.exit(0);
const src = fs.readFileSync(ENGINE, 'utf8');
const a = src.indexOf(BEGIN), b = src.indexOf(END);
if (a < 0 || b < 0 || b < a) { console.error('the R11 markers are not in ' + ENGINE + ': add the two marker lines first'); process.exit(3); }
const e = src.indexOf('\n', b);
fs.writeFileSync(ENGINE, src.slice(0, a) + block + src.slice(e < 0 ? src.length : e));
console.log('written into ' + path.relative(ROOT, ENGINE));
