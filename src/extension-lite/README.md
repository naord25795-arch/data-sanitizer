# Data Sanitizer (lite) — Chrome extension

A small doorway to Data Sanitizer, added on 28 Nov 2026 at Naor's request ("do what you think", after the plan "Data Sanitizer: getting it in front of people"): the Chrome Web Store is where people look for this kind of tool. It is not the retired extension (`src/extension/`, frozen at 1.12.2): it holds no engine of its own and no copy of the page.

## What it does

- Right-click a selection on any page, **Sanitize selection and copy** (or **Alt+Shift+S**): the selection (line breaks kept) is sanitized and copied with the site's AI prompt header and signature.
- The popup: **Sanitize** (paste, sanitize and copy) and **Restore** (the AI's answer back to real values, for this browser session's tokens), **New case**, a link to the full app.
- Up to 400 lines at a time (the site's free plan); longer logs: the full app.
- No network request at all: no analytics, no license, no account. The token map lives in memory in the offscreen document until the browser closes or New case. `chrome.storage.session` keeps only the last sanitized text, for the popup.

## How it is built

- `background.js` (service worker): the menu, the shortcut, reading the selection (`activeTab` + `scripting`, only on a click or the shortcut), the badge.
- `offscreen.html` / `offscreen.js`: the engine host. Loads `engine.js` and `restore.js`, sanitizes with the engine's default options (as the site's free plan), restores, copies (`CLIPBOARD`).
- `popup.html` / `popup.js` / `popup.css`.
- `tools/build-extension-lite.js` copies the site's `src/pwa/app/engine.js` as it is and takes the page's Restore functions and the header parts from `src/pwa/app/index.html` into `restore.js`. Rebuild after every site release; the version of the engine shows in the popup's footer.
- Test: `tests/extension-lite.test.js` (a step of `run-all.js`) loads the build in Chromium: the popup's output and copied text are the site's, byte for byte, on the same text; Restore; New case; the 400-line cut; the right-click flow with the clipboard; no network request.

## Release

```bash
node tools/build-extension-lite.js      # releases/extension-lite-<version>/unpacked/ and data-sanitizer-lite-<version>.zip
```

Bump `version` in `manifest.json` for every upload. Try it first: chrome://extensions → Developer mode → Load unpacked → the `unpacked` folder.

## Chrome Web Store listing

Upload the zip yourself (Chrome does not let extensions act on Web Store pages). Category: Developer Tools.

**Description**

Paste security alerts, logs and tickets into ChatGPT, Claude or Gemini without handing over your customer's data.

Select text on any page and right-click "Sanitize selection and copy" (or press Alt+Shift+S). Hostnames, usernames, internal IPs, emails, GUIDs and secrets are replaced with consistent tokens such as HOST_01 and USER_01, and the result is copied with a short note that tells the AI to keep the tokens as they are. The same value always gets the same token, so the AI can still follow an investigation across several pastes.

When the answer comes back, paste it into the popup's Restore tab: every token turns back into its real value, on your device.

Built by a SOC analyst and tuned on security logs: Microsoft Sentinel and Defender alerts, CrowdStrike detections, Entra ID sign-in and audit logs. Public indicators you need readable, such as attacker IPs, hashes and detection names, stay readable.

Privacy: everything runs in your browser. The extension makes no network requests at all: no analytics, no account. The token map stays in memory until you close the browser or click New case.

It handles up to 400 lines at a time. For longer logs, saved cases and custom rules, use the full app at datasanitizer.app.

**Single purpose**: Replace sensitive values in selected or pasted text with tokens before it is shared with an AI tool, and put the real values back into the answer.

**Permissions**
- contextMenus: adds "Sanitize selection and copy" to the right-click menu.
- activeTab, scripting: when you click that menu item or press the shortcut, reads the selected text of that tab only, so its line breaks are kept.
- offscreen: runs the sanitizer engine and writes to the clipboard in an offscreen document.
- clipboardWrite: copies the sanitized text.
- storage: keeps the last sanitized result for the popup, in session storage that is cleared when the browser closes.

**Data usage**: collects and transmits no user data. All processing is local.

Screenshots (1280×800): made from the real popup with synthetic data.
