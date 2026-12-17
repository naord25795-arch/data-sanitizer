'use strict';
// Runs the real-data guard, the docs check, the engine file checks, the engine tests, the regression fixtures (in plain
// Node and in the browser), the benchmark's scores against its baseline (since 1.14.6), the page tests on the site (files
// in and out since 1.14.10, the leak banner since 1.14.12, daily use and Report a miss since 1.15.3), the byte-identical baseline, and
// since 1.15.4 the huge pastes (the engine in a Web Worker, byte for byte) and the timing harness's gate, and since 1.15.5 the resolver
// of R15 both ways (behind its switch, off by default), since 1.15.6 the paste cleanup of R17, since 1.15.7 the quality meter of R18, and
// since 1.15.8 the AI reply area of R20.
//   node tests/run-all.js            all of it; exit 1 when anything fails
//   node tests/run-all.js --pwa      the same (still accepted): the Chrome extension is retired and frozen
//                                    (src/extension/FROZEN.md), so no step tests it any more
const { spawnSync } = require('child_process');
const path = require('path');
const ROOT = path.resolve(__dirname, '..');
const steps = [
  // First, so the page and its engine carry one version (R10b, 1.14.8): the page refuses an engine of another version.
  ['engine version from APP_VERSION', ['tools/stamp-engine-version.js']],
  ['real-data guard', ['tools/check-no-real-data.js']],
  ['release block', ['tests/release-guard.test.js']],
  ['docs match code', ['tests/docs.test.js']],
  ['landing page and config', ['tests/site.test.js']],
  ['engine file', ['tests/engine-file.test.js']],
  ['fixtures in Node (no browser)', ['tests/fixtures.test.js', 'src/pwa/app/engine.js']],
  ['benchmark (Node)', ['tests/benchmark.js']],
  // Since 1.15.5 (release R15): the resolver behind its switch, both ways (the switch is off by default; docs/TESTS.md, "The resolver").
  ['resolver both ways (Node)', ['tests/resolver.test.js']],
  ['engine tests (PWA)', ['tests/engine.test.js']],
  ['fixtures (PWA)', ['tests/fixtures.test.js', 'src/pwa/app/index.html']],
  ['sync scrolling (PWA)', ['tests/sync.test.js', 'src/pwa/app/index.html']],
  ['watch list (PWA)', ['tests/watchlist.test.js', 'src/pwa/app/index.html']],
  ['known gaps (PWA)', ['tests/known-gaps.test.js', 'src/pwa/app/index.html']],
  ['files in and out (PWA)', ['tests/files.test.js', 'src/pwa/app/index.html']],
  // Since 1.14.12 (release R11c): the leak banner's likely misses, Locate and Mask everywhere.
  ['leak banner (PWA)', ['tests/leak-banner.test.js', 'src/pwa/app/index.html']],
  ['cases sidebar (PWA)', ['tests/cases-sidebar.test.js', 'src/pwa/app/index.html']],
  // Since 1.15.21: case numbers, automatic names, search and the date filter (Naor's brief of 30 Nov 2026).
  ['case search (PWA)', ['tests/case-search.test.js', 'src/pwa/app/index.html']],
  // Since 1.15.26: the case hub (Naor's brief of 2 Dec 2026): a paste filed by its bundle code, the case's timeline, Restore picking the
  // case by code or by tokens, #case=<code> without a reload, the one-shot copy stopped by the leak banner (1.15.27: copies again and names the leaks).
  ['case hub (PWA)', ['tests/case-hub.test.js', 'src/pwa/app/index.html']],
  // Since 1.15.3 (release R13c): daily use (N, every category, re-tag where you look, back through a case's copies) and
  // Report a miss (the block, the look-alikes, the guard, the reports tray).
  ['daily use (PWA)', ['tests/daily-use.test.js', 'src/pwa/app/index.html']],
  ['report a miss (PWA)', ['tests/report-miss.test.js', 'src/pwa/app/index.html']],
  // Since 1.15.30: the Mistakes list (Naor, 7 Dec 2026) and the leak panel of the suite's brief of 7 Dec (counts, group actions, folding),
  // and one Data Sanitizer tab (the same brief): the newest tab takes over, unsaved work stays where it is.
  ['mistakes list (PWA)', ['tests/mistakes.test.js', 'src/pwa/app/index.html']],
  ['one tab (PWA)', ['tests/one-tab.test.js', 'src/pwa/app/index.html']],
  ['version and update notice (PWA)', ['tests/version.test.js', 'src/pwa/app/index.html']],
  ['byte-identical baseline (PWA and Node)', ['tests/baseline.test.js', 'src/pwa/app/index.html']],
  // Since 1.15.4 (release R13d): a huge paste without a freeze. The engine in a Web Worker gives the page's bytes and mapping (the whole
  // baseline corpus), the one-pass readings give what the patterns gave, Cancel changes nothing; and the timing harness's gate.
  ['huge pastes (Node and PWA)', ['tests/huge-paste.test.js', 'src/pwa/app/index.html']],
  ['timing gate (Node and PWA)', ['tests/timing.test.js', 'src/pwa/app/index.html']],
  // Since 1.15.31 (Naor, 10 Dec 2026: a 320,000-character log could not be sanitized): long runs with no break (spaces, hex, digits…)
  // at 320,000 and 1,000,000 characters in Node inside a budget; three log shapes pasted, copied, restored and opened as a file.
  ['big logs (Node and PWA)', ['tests/big-log.test.js', 'src/pwa/app/index.html']],
  // Since 1.15.6 (release R17): the paste cleanup. The rules and their near misses, the output keeping the paste's text outside the
  // tokens, going back to the paste as it is when the tokens cannot be laid over it, the note over the input, the worker.
  ['paste cleanup (Node and PWA)', ['tests/paste-cleanup.test.js', 'src/pwa/app/index.html']],
  // Since 1.15.7 (release R18): the quality meter. What is counted per paste, what is stored (the day and numbers only, never a value
  // or a piece of text), "Remember on this browser" and Clear history, the header figure and its detail, nothing sent.
  ['quality meter (PWA)', ['tests/quality-meter.test.js', 'src/pwa/app/index.html']],
  // Since 1.15.8 (release R20): the AI reply under the panes. Restored as Restore does, words shaped like tokens that are not of the case
  // marked, Copy and REAL-DATA- downloads, never saved, the reply moving with the case, a long reply in slices without a freeze.
  ['AI reply (PWA)', ['tests/reply.test.js', 'src/pwa/app/index.html']],
  // Since 1.15.15: the extra trial week for an email, a first visit with nothing on top of the empty screen, the install nudge's wait.
  ['trial and first visit (PWA)', ['tests/trial-extend.test.js', 'src/pwa/app/index.html']],
  // Since 1.15.33 (Naor, 16 Dec 2026: Remove in the mapping table was laggy): the ✕ answers at once, quick removals are one re-run.
  ['mapping table Remove (PWA)', ['tests/table-remove.test.js', 'src/pwa/app/index.html']],
  // Since 28 Nov 2026: the lite Chrome extension (src/extension-lite/), built and loaded in Chromium.
  ['lite extension (Chromium)', ['tests/extension-lite.test.js']],
];
let failed = 0;
for (const [name, args] of steps) {
  const r = spawnSync(process.execPath, args, { cwd: ROOT, encoding: 'utf8' });
  const tail = (r.stdout || '').trim().split('\n').filter(l => /TOTAL|passed|findings/.test(l)).slice(-1)[0] || '';
  console.log(`${r.status === 0 ? 'PASS' : 'FAIL'}  ${name}  ${tail.trim()}`);
  if (r.status !== 0) failed++;
}
console.log(failed ? `\n${failed} step(s) failed` : '\nall steps passed');
process.exit(failed ? 1 : 0);
