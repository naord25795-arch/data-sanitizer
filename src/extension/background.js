/* Data Sanitizer — MV3 background service worker
 * - Toolbar icon opens the side panel.
 * - Right-click "Sanitize & Copy" stashes the selection, opens the panel, and the
 *   panel (which owns the single sanitization engine) processes it, copies the clean
 *   text, and messages back so we can fire a desktop notification.
 *
 * Why the panel does the work: in MV3 the service worker has no DOM, no clipboard
 * (navigator.clipboard is unavailable here), and not the engine — which is coupled to
 * the panel UI (detector toggles, watch list, mapping). Running one engine in the panel
 * avoids a second, drifting copy and keeps every detection test authoritative.
 */

const MENU_ID = 'sanitize-selection';

function ensureMenu() {
  try {
    chrome.contextMenus.removeAll(() => {
      chrome.contextMenus.create({
        id: MENU_ID,
        title: 'Data Sanitizer — Sanitize & Copy',
        contexts: ['selection']
      });
    });
  } catch (e) { /* menus unavailable */ }
}

chrome.runtime.onInstalled.addListener(ensureMenu);
chrome.runtime.onStartup.addListener(ensureMenu);

// Toolbar click opens the side panel (plus the setting, for Chrome versions that honor it).
chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: true }).catch(() => {});
chrome.action.onClicked.addListener(async (tab) => {
  try { await chrome.sidePanel.open({ windowId: tab.windowId }); } catch (e) {}
});

// Context-menu click → stash the selection, open the panel, let it do the work.
chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  if (info.menuItemId !== MENU_ID || !info.selectionText) return;
  try {
    await chrome.storage.session.set({
      pendingSelection: info.selectionText,
      pendingSelectionAt: Date.now()
    });
  } catch (e) {
    // storage.session may be unavailable in older Chrome — fall back to local.
    try { await chrome.storage.local.set({ pendingSelection: info.selectionText, pendingSelectionAt: Date.now() }); } catch (_) {}
  }
  try {
    if (tab && tab.windowId != null) await chrome.sidePanel.open({ windowId: tab.windowId });
  } catch (e) {}
});

// The panel reports back after it sanitizes a context-menu selection so we can notify.
chrome.runtime.onMessage.addListener((msg) => {
  if (!msg || msg.type !== 'ds-notify') return;
  const n = typeof msg.count === 'number' ? msg.count : 0;
  const summary = msg.summary ? ' (' + msg.summary + ')' : '';
  try {
    chrome.notifications.create({
      type: 'basic',
      iconUrl: 'icons/icon-128.png',
      title: 'Data Sanitizer',
      message: 'Sanitized ' + n + ' entit' + (n === 1 ? 'y' : 'ies') + summary + ' — copied to clipboard.',
      priority: 1
    });
  } catch (e) { /* notifications unavailable */ }
});
