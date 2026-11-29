'use strict';
// The engine host. engine.js (the site's engine, copied at build time) and restore.js (the page's Restore functions and the header
// parts, taken from src/pwa/app/index.html at build time by tools/build-extension-lite.js) are loaded before this file.
// The token map lives here, in memory, until the browser closes or "New case" resets it. Nothing is sent anywhere.

const MAX_LINES = 400;   // as the site's free plan: longer logs go to the full app
// The site's AI prompt header (exportText() in src/pwa/app/index.html, free plan, header on), word for word: tests/extension-lite.test.js
// compares the two copies on the same text.
const PROMPT_HEADER = 'The following logs have been sanitized: real values were replaced with '
  + 'consistent placeholder tokens (e.g. HOST_01, USER_01, IP_INT_01, SECRET_01). '
  + 'Each token is a stable identifier — the same token always refers to the same '
  + 'original value. Keep these tokens unchanged in your analysis and reference them '
  + 'by name; do not invent real values for them.\n\n';

const settings = () => ({ options: Object.assign({}, DEFAULT_ENGINE_OPTIONS), watchList: '', allowList: '', publicDomains: '',
  hostPatterns: '', customRegex: '', pro: false, keepOrgTokens: false });
const FRESH = structuredClone(engineStateSnapshot());   // a new case, as the engine starts
const tokenCount = () => new Set([...mapping.values()].map(v => v.token)).size;

function doSanitize(text){
  text = String(text || '');
  const lines = text.split('\n');
  let cut = 0;
  if(lines.length > MAX_LINES){ cut = lines.length; text = lines.slice(0, MAX_LINES).join('\n'); }
  const before = tokenCount();
  const body = sanitize(text, settings());
  const copy = PROMPT_HEADER + tokenNotesPart(body) + '----- SANITIZED LOGS (Data Sanitizer ' + ENGINE_VERSION + ') -----\n' + body
    + '\n\n' + SIG_SANITIZED;
  return { body, copy, cut, newTokens: tokenCount() - before, tokens: tokenCount() };
}
function doRestore(text){
  const r = restoreText(String(text || ''), buildRestoreMap());
  return { text: r.text, hits: r.hits, copy: r.text.replace(/\s+$/, '') + '\n\n' + SIG_RESTORED };
}
function doReset(){ installEngineState(structuredClone(FRESH)); }
function copyText(s){
  const ta = document.getElementById('clip');
  ta.value = s; ta.select();
  let ok = false; try{ ok = document.execCommand('copy'); }catch(e){ ok = false; }
  ta.value = '';
  return ok;
}

chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  if(!msg || msg.target !== 'offscreen') return;
  try{
    if(msg.type === 'sanitize'){ const r = doSanitize(msg.text); if(msg.copy) r.copied = copyText(r.copy); reply(Object.assign({ ok: true }, r)); }
    else if(msg.type === 'restore'){ const r = doRestore(msg.text); if(msg.copy) r.copied = copyText(r.copy); reply(Object.assign({ ok: true }, r)); }
    else if(msg.type === 'copy'){ reply({ ok: copyText(String(msg.text || '')) }); }
    else if(msg.type === 'reset'){ doReset(); reply({ ok: true, tokens: 0 }); }
    else if(msg.type === 'stats'){ reply({ ok: true, tokens: tokenCount(), version: ENGINE_VERSION }); }
    else reply({ ok: false, error: 'unknown request' });
  }catch(e){ reply({ ok: false, error: String(e && e.message || e) }); }
  return true;
});
