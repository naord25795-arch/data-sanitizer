'use strict';
// Data Sanitizer (lite) — the service worker. It makes no network request.
// Right-click "Sanitize selection and copy" (or Alt+Shift+S) reads the selection of the page you clicked in, has the engine replace
// its sensitive values with tokens, and copies the result with the AI prompt header. The engine runs in the offscreen document
// (offscreen.html: engine.js, copied from the site at build time), which keeps the token map in memory for the browser session, so
// the popup's Restore can bring the real values back. Nothing is stored but the last sanitized text (chrome.storage.session, cleared
// when the browser closes), which the popup shows.

const OFFSCREEN = 'offscreen.html';
const MENU_ID = 'ds-sanitize-selection';

async function ensureOffscreen(){
  if(chrome.offscreen.hasDocument && await chrome.offscreen.hasDocument()) return;
  try{
    await chrome.offscreen.createDocument({ url: OFFSCREEN, reasons: ['CLIPBOARD'],
      justification: 'Runs the sanitizer engine locally and writes the sanitized text to the clipboard.' });
  }catch(e){
    if(!/single offscreen|only a single|already/i.test(String(e && e.message || e))) throw e;   // a second caller won the race
  }
}
async function toEngine(msg){
  await ensureOffscreen();
  return chrome.runtime.sendMessage(Object.assign({ target: 'offscreen' }, msg));
}

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({ id: MENU_ID, title: 'Sanitize selection and copy', contexts: ['selection'] });
  });
});

// The selection as the page has it (line breaks kept). Pages scripts cannot run on (the Web Store, chrome:// pages) throw here.
async function selectionOf(tab){
  const [r] = await chrome.scripting.executeScript({ target: { tabId: tab.id }, func: () => String(window.getSelection ? window.getSelection() : '') });
  return (r && r.result) || '';
}

async function flash(text, color){
  try{
    await chrome.action.setBadgeBackgroundColor({ color });
    await chrome.action.setBadgeText({ text });
    setTimeout(() => { chrome.action.setBadgeText({ text: '' }).catch(() => {}); }, 4000);
  }catch(e){}
}

async function sanitizeAndCopy(text){
  text = String(text || '');
  if(!text.trim()){ await flash('?', '#7a7f87'); return { ok: false, error: 'empty' }; }
  const r = await toEngine({ type: 'sanitize', text, copy: true });
  if(r && r.ok){
    await chrome.storage.session.set({ last: { at: Date.now(), body: r.body, copy: r.copy, tokens: r.tokens, newTokens: r.newTokens, cut: r.cut, copied: !!r.copied } });
  }
  await flash(r && r.ok && r.copied ? '✓' : '!', r && r.ok && r.copied ? '#2e9e5b' : '#c0392b');
  return r;
}

async function runOnTab(tab, fallbackText){
  let text = '';
  try{ text = await selectionOf(tab); }catch(e){ text = ''; }
  if(!text.trim() && fallbackText) text = fallbackText;   // the menu's own copy of the selection (its line breaks may be lost)
  return sanitizeAndCopy(text);
}

chrome.contextMenus.onClicked.addListener((info, tab) => {
  if(info.menuItemId !== MENU_ID || !tab) return;
  runOnTab(tab, info.selectionText || '');
});
chrome.commands.onCommand.addListener((cmd, tab) => {
  if(cmd !== 'sanitize-selection' || !tab) return;
  runOnTab(tab, '');
});

// The popup talks to the engine through here, so the offscreen document always exists first.
chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  if(!msg || msg.target !== 'background') return;
  toEngine(msg.payload).then(reply, e => reply({ ok: false, error: String(e && e.message || e) }));
  return true;
});

// For tests: the flows the menu and the shortcut run, callable from the worker.
globalThis.__ds = { runOnTab, sanitizeAndCopy, toEngine };
