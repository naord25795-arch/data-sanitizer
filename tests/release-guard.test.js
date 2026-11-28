'use strict';
// A release must be refused when a denylisted name is in the source, in any text file, even inside a comment.
// Runs on a throwaway copy with a made-up probe word, so no real name appears here.
const { spawnSync } = require('child_process');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const ROOT = path.resolve(__dirname, '..');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ds-release-'));
const PROBE = 'zzprobecustomer';
let failed = 0;
const check = (name, ok, extra) => { console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${ok ? '' : '  ' + (extra || '')}`); if (!ok) failed++; };
const sh = (cmd, args) => spawnSync(cmd, args, { cwd: tmp, encoding: 'utf8' });
const write = (rel, text) => { const p = path.join(tmp, rel); fs.mkdirSync(path.dirname(p), { recursive: true }); fs.writeFileSync(p, text); };
try {
  fs.mkdirSync(path.join(tmp, 'tools'));
  for (const f of ['check-no-real-data.js', 'denylist.sha256', 'public-constants.sha256', 'pack.sh', 'release.sh']) fs.copyFileSync(path.join(ROOT, 'tools', f), path.join(tmp, 'tools', f));
  write('src/pwa/app/index.html', "<script>\nconst APP_VERSION = '9.9.9';\n// a clean comment\n</script>\n");
  write('src/pwa/index.html', '<h1>landing</h1>\n');
  write('src/pwa/app/engine.js', '"use strict";\nconst ENGINE_VERSION = \'0.0.1\';\nfunction sanitize(text, settings){ return text; }\n');   // the engine's own file since 1.14.5 (R8)
  for (const f of ['stamp-engine-version.js']) fs.copyFileSync(path.join(ROOT, 'tools', f), path.join(tmp, 'tools', f));
  write('src/extension/app.js', "const APP_VERSION = '9.9.9';\n");
  const clean = sh('bash', ['tools/release.sh']);
  check('clean source builds a release', clean.status === 0 && fs.existsSync(path.join(tmp, 'releases/9.9.9/datasanitizer-site-9.9.9.zip')), clean.stdout + clean.stderr);
  // 1.14.2: the site only (the extension is retired), and app/version.json written from APP_VERSION, in the source and the archive.
  check('the extension is not built', !fs.readdirSync(path.join(tmp, 'releases')).some(d => /^extension-/.test(d)) && !/extension/.test(clean.stdout), clean.stdout);
  const vj = path.join(tmp, 'src/pwa/app/version.json');
  check('version.json is written from APP_VERSION', fs.existsSync(vj) && fs.readFileSync(vj, 'utf8').trim() === '{"version":"9.9.9"}', fs.existsSync(vj) ? fs.readFileSync(vj, 'utf8') : 'missing');
  const inZip = sh('unzip', ['-p', 'releases/9.9.9/datasanitizer-site-9.9.9.zip', 'app/version.json']);
  check('version.json is in the archive', inZip.status === 0 && inZip.stdout.trim() === '{"version":"9.9.9"}', inZip.stdout + inZip.stderr);
  // 1.14.5 (R8): the engine is a file of its own beside the page, and the archive carries it as it is.
  const engZip = sh('unzip', ['-p', 'releases/9.9.9/datasanitizer-site-9.9.9.zip', 'app/engine.js']);
  check('engine.js is in the archive, unchanged', engZip.status === 0 && engZip.stdout === fs.readFileSync(path.join(tmp, 'src/pwa/app/engine.js'), 'utf8'), engZip.stdout + engZip.stderr);
  // 1.14.8 (R10b): ENGINE_VERSION is written from APP_VERSION before the build, in the source and so in the archive.
  check('ENGINE_VERSION is stamped from APP_VERSION, in the source and the archive', /^const ENGINE_VERSION = '9\.9\.9';$/m.test(fs.readFileSync(path.join(tmp, 'src/pwa/app/engine.js'), 'utf8')) && /^const ENGINE_VERSION = '9\.9\.9';$/m.test(engZip.stdout), engZip.stdout.slice(0, 120));
  write('src/pwa/app/index.html', "<script>\nconst APP_VERSION = '9.9.10';\n</script>\n");
  const bumped = sh('bash', ['tools/release.sh']);
  check('a new version rewrites version.json', bumped.status === 0 && fs.readFileSync(vj, 'utf8').trim() === '{"version":"9.9.10"}', bumped.stdout + bumped.stderr);
  check('…and the engine\'s version', /^const ENGINE_VERSION = '9\.9\.10';$/m.test(fs.readFileSync(path.join(tmp, 'src/pwa/app/engine.js'), 'utf8')), bumped.stdout);
  // An engine with no ENGINE_VERSION line cannot be stamped: no release, and no archive.
  const engSrc = fs.readFileSync(path.join(tmp, 'src/pwa/app/engine.js'), 'utf8');
  write('src/pwa/app/engine.js', '"use strict";\nfunction sanitize(text, settings){ return text; }\n');
  fs.rmSync(path.join(tmp, 'releases/9.9.10'), { recursive: true, force: true });
  const noVer = sh('bash', ['tools/release.sh']);
  check('refused: an engine with no ENGINE_VERSION line', noVer.status === 6 && /ENGINE_VERSION/.test(noVer.stdout) && !fs.existsSync(path.join(tmp, 'releases/9.9.10/datasanitizer-site-9.9.10.zip')), noVer.stdout + noVer.stderr);
  write('src/pwa/app/engine.js', engSrc);
  write('src/pwa/app/index.html', "<script>\nconst APP_VERSION = '9.9.9\"};x';\n</script>\n");
  const odd = sh('bash', ['tools/release.sh']);
  check('refused: a version that is not a dotted number', odd.status === 2, odd.stdout + odd.stderr);
  write('src/pwa/app/index.html', "<script>\nconst APP_VERSION = '9.9.9';\n// a clean comment\n</script>\n");

  fs.appendFileSync(path.join(tmp, 'tools/denylist.sha256'), '\n' + crypto.createHash('sha256').update(PROBE).digest('hex') + '\n');
  for (const [where, rel, text] of [
    ['a comment in the app', 'src/pwa/app/index.html', `<script>\nconst APP_VERSION = '9.9.9';\n// seen at ${PROBE}.local\n</script>\n`],
    ['a comment in the engine', 'src/pwa/app/engine.js', `"use strict";\n// seen at ${PROBE}.local\n`],
    ['the extension', 'src/extension/app.js', `const APP_VERSION = '9.9.9';\n// ${PROBE}\n`],
    ['a page of the site', 'src/pwa/blog/post.html', `<p>${PROBE}</p>\n`],
    ['a README', 'src/pwa/README.md', `${PROBE}\n`],
  ]) {
    const before = fs.existsSync(path.join(tmp, rel)) ? fs.readFileSync(path.join(tmp, rel), 'utf8') : null;
    write(rel, text);
    const r = sh('bash', ['tools/release.sh']);
    check(`refused: name in ${where}`, r.status === 4 && /denylisted-name/.test(r.stdout), r.stdout);
    check(`never prints the name: ${where}`, !(r.stdout + r.stderr).includes(PROBE));
    const p = sh('bash', ['tools/pack.sh', path.join(tmp, 'out.tgz')]);
    check(`pack refused too: ${where}`, p.status === 4, p.stdout);
    if (before === null) fs.unlinkSync(path.join(tmp, rel)); else fs.writeFileSync(path.join(tmp, rel), before);
  }
  const again = sh('bash', ['tools/release.sh']);
  check('clean again after the name is removed', again.status === 0, again.stdout);

  const real = spawnSync(process.execPath, ['tools/check-no-real-data.js'], { cwd: ROOT, encoding: 'utf8' });
  check('the real source holds no denylisted name', real.status === 0 && !/denylisted-name/.test(real.stdout), (real.stdout.match(/denylisted-name/g) || []).length + ' lines');
} finally { fs.rmSync(tmp, { recursive: true, force: true }); }
console.log(`\nTOTAL ${failed ? 'FAILED ' + failed : 'all passed'}`);
process.exit(failed ? 1 : 0);
