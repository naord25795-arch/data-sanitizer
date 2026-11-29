'use strict';
// The popup: Sanitize (paste → tokens, copied with the AI prompt header) and Restore (the AI's answer → real values), both through
// the engine in the offscreen document, by way of the service worker. It shows the last right-click result when it is recent.

const $ = id => document.getElementById(id);
let mode = 'sanitize';
const TOKEN_RE = /\b[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*_\d{2,}\b/g;

const engine = payload => chrome.runtime.sendMessage({ target: 'background', payload });

function showOutput(text, highlight){
  const pre = $('output');
  pre.textContent = '';
  if(highlight){
    let last = 0; const s = String(text);
    for(const m of s.matchAll(TOKEN_RE)){
      pre.append(s.slice(last, m.index));
      const b = document.createElement('span'); b.className = 'tok'; b.textContent = m[0]; pre.append(b);
      last = m.index + m[0].length;
    }
    pre.append(s.slice(last));
  } else pre.textContent = text;
  pre.hidden = false; $('outRow').hidden = false;
}
function status(text, cls){ const s = $('status'); s.textContent = text; s.className = cls || ''; }
let lastCopy = '';

function setMode(m){
  mode = m;
  $('tabSanitize').classList.toggle('on', m === 'sanitize'); $('tabSanitize').setAttribute('aria-selected', String(m === 'sanitize'));
  $('tabRestore').classList.toggle('on', m === 'restore'); $('tabRestore').setAttribute('aria-selected', String(m === 'restore'));
  $('run').textContent = m === 'sanitize' ? 'Sanitize & copy' : 'Restore & copy';
  $('input').placeholder = m === 'sanitize' ? 'Paste here…' : 'Paste the AI’s answer here…';
  $('input').setAttribute('aria-label', m === 'sanitize' ? 'Text to sanitize' : 'Answer to restore');
  $('hint').innerHTML = m === 'sanitize'
    ? 'Paste a log, alert or ticket. Hosts, users, IPs and secrets become tokens like <code>HOST_01</code>. Or select text on any page, right-click, <b>Sanitize selection and copy</b>.'
    : 'Paste the AI’s answer. Every token of this browser session turns back into its real value, here on your device.';
  $('input').value = ''; $('output').hidden = true; $('outRow').hidden = true; $('cut').hidden = true; $('realNote').hidden = true; status('');
  $('input').focus();
}

async function run(){
  const text = $('input').value;
  if(!text.trim()){ status('Nothing to ' + (mode === 'sanitize' ? 'sanitize' : 'restore') + ' yet.', 'err'); return; }
  status('Working…');
  const r = await engine({ type: mode, text, copy: true });
  if(!r || !r.ok){ status('Something went wrong: ' + ((r && r.error) || 'no answer'), 'err'); return; }
  if(mode === 'sanitize'){
    lastCopy = r.copy;
    showOutput(r.body, true);
    $('cut').hidden = !r.cut;
    $('meta').textContent = r.newTokens + ' new token' + (r.newTokens === 1 ? '' : 's') + ' · ' + r.tokens + ' in this case';
    status(r.copied ? 'Copied, with a short note for the AI.' : 'Done. Copy did not work: use Copy again.', r.copied ? 'ok' : 'err');
  } else {
    lastCopy = r.copy;
    showOutput(r.text, false);
    $('realNote').hidden = !r.hits;
    $('meta').textContent = r.hits + ' value' + (r.hits === 1 ? '' : 's') + ' restored';
    status(r.hits ? (r.copied ? 'Copied with your real values.' : 'Done. Copy did not work: use Copy again.') : 'No token of this session was found in it.', r.hits ? (r.copied ? 'ok' : 'err') : 'err');
  }
}

async function copyAgain(){
  if(!lastCopy) return;
  const r = await engine({ type: 'copy', text: lastCopy });
  status(r && r.ok ? 'Copied.' : 'Copy did not work.', r && r.ok ? 'ok' : 'err');
}

async function reset(){
  await engine({ type: 'reset' });
  lastCopy = ''; $('output').hidden = true; $('outRow').hidden = true; $('cut').hidden = true; $('realNote').hidden = true;
  try{ await chrome.storage.session.remove('last'); }catch(e){}
  status('New case: every token was forgotten.', 'ok');
}

async function init(){
  $('tabSanitize').addEventListener('click', () => setMode('sanitize'));
  $('tabRestore').addEventListener('click', () => setMode('restore'));
  $('run').addEventListener('click', run);
  $('copy').addEventListener('click', copyAgain);
  $('reset').addEventListener('click', reset);
  $('input').addEventListener('keydown', e => { if(e.key === 'Enter' && (e.metaKey || e.ctrlKey)){ e.preventDefault(); run(); } });
  try{ const s = await engine({ type: 'stats' }); if(s && s.ok) $('ver').textContent = 'engine ' + s.version; }catch(e){}
  // The last right-click result, when it is from the last 2 minutes.
  try{
    const { last } = await chrome.storage.session.get('last');
    if(last && Date.now() - last.at < 120000){
      lastCopy = last.copy || '';
      showOutput(last.body || '', true);
      $('cut').hidden = !last.cut;
      $('meta').textContent = 'From your right-click · ' + last.tokens + ' tokens in this case';
      status(last.copied ? 'Copied. Paste it into your AI chat.' : 'Copy did not work: use Copy again.', last.copied ? 'ok' : 'err');
    }
  }catch(e){}
  $('input').focus();
}
init();
