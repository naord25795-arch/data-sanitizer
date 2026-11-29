#!/usr/bin/env node
'use strict';
// The landing page (src/pwa/index.html) and the site config, in plain Node, no browser.
//   node tests/site.test.js
// 1. The Chrome extension is retired (removed from the Chrome Web Store on 7 Nov 2026): no file the site serves links
//    to the store, no page offers an extension (visible text, shown attributes, structured data), and the config
//    no longer holds its address. The one page that names an extension is the privacy policy (since 1.15.16): it
//    describes the lite extension (src/extension-lite/) for the Chrome Web Store review, still with no store link.
// 2. The FAQ's structured data (JSON-LD) parses, and lists the same questions as the visible FAQ.
const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..');
const SITE = path.join(ROOT, 'src/pwa');
let pass = 0, fail = 0;
function check(label, ok, detail) {
  if (ok) { pass++; console.log('  ok   ' + label); }
  else { fail++; console.log('  FAIL ' + label + (detail !== undefined ? '  -> ' + JSON.stringify(detail).slice(0, 300) : '')); }
}

// Every file the site serves: src/pwa without the internal documents that tools/release.sh leaves out.
const INTERNAL = new Set(['ANALYTICS.md', 'GO-LIVE.md', 'LAUNCH-KIT.md', 'README.md'].map(f => path.join(SITE, f)));
const served = [];
(function walk(dir) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) walk(p); else if (!INTERNAL.has(p) && e.name !== '.DS_Store') served.push(p);
  }
})(SITE);
const isText = p => /\.(html?|js|mjs|json|webmanifest|xml|txt|css|svg|md)$|(^|\/)_headers$/.test(p);
const pages = served.filter(p => /\.html?$/.test(p));
const rel = p => path.relative(ROOT, p);
const decode = t => t.replace(/&nbsp;|&#160;|&#xa0;/gi, ' ').replace(/&amp;/g, '&').replace(/&#(\d+);/g, (m, n) => String.fromCharCode(+n))
  .replace(/&#x([0-9a-f]+);/gi, (m, n) => String.fromCharCode(parseInt(n, 16))).replace(/&[a-z]+;/gi, ' ');
// What a reader can meet: the visible text, the text of attributes a page shows or announces, and the FAQ's
// structured data. Scripts, styles and comments are left out: the app's code names its old extension path.
function readable(html) {
  const attrs = [...html.matchAll(/\s(?:content|title|alt|aria-label|placeholder)\s*=\s*"([^"]*)"/gi)].map(m => m[1]);
  const ld = [...html.matchAll(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/g)].map(m => m[1]);
  const body = html.replace(/<!--[\s\S]*?-->/g, ' ').replace(/<script[\s\S]*?<\/script>|<style[\s\S]*?<\/style>/g, ' ').replace(/<[^>]+>/g, ' ');
  return decode([body, ...attrs, ...ld].join(' ')).replace(/\s+/g, ' ');
}
const text = html => decode(html.replace(/<[^>]+>/g, ' ')).replace(/\s+/g, ' ');
const OFFER = /chrome\s+extension|browser\s+extension|web\s+store|add\s+to\s+chrome|chrome\s+add-?on/i;
const STORE = /chromewebstore(\.|&#46;|&#x2e;)google|chrome\.google\.com\/webstore|chrome_web_store/i;

console.log('1. The retired extension');
for (const p of served.filter(isText)) {
  const raw = fs.readFileSync(p, 'utf8');
  const hits = (raw.match(new RegExp(STORE.source, 'gi')) || []).length;
  check(`${rel(p)}: no link to the Chrome Web Store`, hits === 0, hits);
}
const PRIVACY = path.join(SITE, 'legal/privacy.html');
for (const p of pages.filter(p => p !== PRIVACY)) {
  const words = readable(fs.readFileSync(p, 'utf8'));
  check(`${rel(p)}: offers no extension`, !OFFER.test(words), (words.match(new RegExp('.{0,60}(' + OFFER.source + ').{0,60}', 'i')) || [])[0]);
}
// The privacy policy describes the lite extension (it handles the text you select) and says what it sends: nothing.
const privacy = readable(fs.readFileSync(PRIVACY, 'utf8'));
const extPart = (privacy.match(/The Chrome extension[\s\S]*?(?=\b2\. Anonymous usage)/) || [''])[0];
check('privacy page: a section on the Chrome extension', extPart.length > 0);
check('privacy page: the extension reads only the text you select', /only the text you select/i.test(extPart), extPart.slice(0, 200));
check('privacy page: the extension sends no network request', /no network request/i.test(extPart), extPart.slice(0, 200));
check('privacy page: the extension\'s session storage is named', /session storage/i.test(extPart) && /browser closes/i.test(extPart), extPart.slice(0, 200));
check('privacy page: usage statistics are the web app\'s only', /Anonymous usage statistics \(web app only\)/.test(privacy) && !/web \/ extension/.test(privacy));
const landing = fs.readFileSync(path.join(SITE, 'index.html'), 'utf8');
const words = readable(landing);
check('landing page: no right-click "Sanitize & Copy" or toolbar offer', !/sanitize & copy|right-click|toolbar/i.test(words),
  (words.match(/.{0,60}(sanitize & copy|right-click|toolbar).{0,60}/i) || [])[0]);
const config = fs.readFileSync(path.join(SITE, 'config.js'), 'utf8');
check('src/pwa/config.js: no extension address', !/extension|chromewebstore/i.test(config.replace(/\/\*[\s\S]*?\*\//g, '')));

console.log('2. The FAQ and its structured data');
const blocks = [...landing.matchAll(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/g)].map(m => m[1]);
let parsed = [];
const bad = [];
for (const b of blocks) { try { parsed.push(JSON.parse(b)); } catch (e) { bad.push(String(e).slice(0, 120)); } }
check(`every JSON-LD block parses (${blocks.length})`, blocks.length > 0 && !bad.length, bad);
const faq = parsed.flatMap(d => [].concat(d['@graph'] || d)).find(d => d && d['@type'] === 'FAQPage');
const ldQs = faq ? faq.mainEntity.map(q => q.name) : [];
const norm = s => s.replace(/[“”"]/g, '').replace(/\s+/g, ' ').trim().toLowerCase();
const htmlQs = [...landing.matchAll(/<div[^>]*\bclass="[^"]*\bqa\b[^"]*"[^>]*>\s*<h3[^>]*>([\s\S]*?)<\/h3>/g)].map(m => text(m[1]).trim());
check('the FAQ structured data has questions', ldQs.length > 0, ldQs.length);
check('the structured data and the visible FAQ list the same questions, in order',
  ldQs.length === htmlQs.length && ldQs.every((q, i) => norm(q) === norm(htmlQs[i])), { ld: ldQs, html: htmlQs });
check('no question about an extension', !ldQs.concat(htmlQs).some(q => /extension/i.test(q)), ldQs.concat(htmlQs).filter(q => /extension/i.test(q)));

console.log(`TOTAL ${pass}/${pass + fail} passed`);
process.exit(fail ? 1 : 0);
