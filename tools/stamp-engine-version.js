#!/usr/bin/env node
'use strict';
// Writes the engine's version from the page's (release R10b, 1.14.8).
//   node tools/stamp-engine-version.js           set ENGINE_VERSION in src/pwa/app/engine.js to APP_VERSION of src/pwa/app/index.html
//   node tools/stamp-engine-version.js --check   change nothing; exit 1 when they differ
// APP_VERSION is the one number bumped by hand. The page refuses to run when engine.js carries another version (an older
// engine from a cache), so tools/release.sh and tests/run-all.js run this first: there is no second number to bump.
// Exit 0 when the two match (after writing), 1 when --check finds them different, 2 when either line is missing.
const fs = require('fs');
const path = require('path');
const ROOT = path.resolve(__dirname, '..');
const PAGE = path.join(ROOT, 'src/pwa/app/index.html');
const ENGINE = path.join(ROOT, 'src/pwa/app/engine.js');
const APP_RE = /^const APP_VERSION = '([0-9]+(?:\.[0-9]+){1,3})';/m;
const ENG_RE = /^const ENGINE_VERSION = '([^'\r\n]*)';/m;

const page = fs.readFileSync(PAGE, 'utf8');
const app = page.match(APP_RE);
if (!app) { console.log('REFUSED: no APP_VERSION line (const APP_VERSION = \'x.y.z\';) in src/pwa/app/index.html'); process.exit(2); }
const engine = fs.readFileSync(ENGINE, 'utf8');
const eng = engine.match(ENG_RE);
if (!eng || (engine.match(new RegExp(ENG_RE.source, 'gm')) || []).length !== 1) {
  console.log('REFUSED: src/pwa/app/engine.js needs exactly one line const ENGINE_VERSION = \'x.y.z\';');
  process.exit(2);
}
if (eng[1] === app[1]) { console.log(`engine version ${app[1]}: matches the page, nothing written`); process.exit(0); }
if (process.argv.includes('--check')) { console.log(`engine version ${eng[1]} differs from the page's ${app[1]}`); process.exit(1); }
fs.writeFileSync(ENGINE, engine.replace(ENG_RE, `const ENGINE_VERSION = '${app[1]}';`));
console.log(`engine version stamped: ${eng[1]} -> ${app[1]}`);
