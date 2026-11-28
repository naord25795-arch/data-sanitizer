# Log & Data Privacy Sanitizer — PWA

> **Selling it?** See **[GO-LIVE.md](./GO-LIVE.md)** for the full freemium launch
> runbook: Lemon Squeezy setup, pricing, checkout wiring, deploy, test purchase, and
> launch. `index.html` is the sales page, the app is `app/`; `legal/` holds Privacy/Terms/Refund templates.


A 100% client-side tool to redact and tokenize sensitive values (users, hosts, IPs,
domains, GUIDs, company names, custom patterns…) in logs, code snippets, stack
traces and config dumps **before** pasting them into an AI chat — and to restore
the original values in the AI's response afterward.

Nothing is ever uploaded. All processing happens in your browser.

## Why a PWA (and not an extension or a desktop app)

| Goal | How the PWA delivers it |
|---|---|
| **Zero-effort updates** | You push new files to the host; every user gets the update on their next launch. No app-store review, no reinstall. |
| **Spacious UX** | Installs as its own resizable app window (or runs as a full browser tab) — never a cramped popup. Snap it beside your AI chat. |
| **100% client-side** | The host only serves static files; the service worker adds offline support. No server ever sees your data. |
| **Cross-platform** | One codebase runs on Windows, macOS and Linux in any modern browser (Chrome, Edge, Brave, Firefox, Safari). |
| **Lowest maintenance** | Static files + a one-command deploy. No build step, no signing certificates, no update servers. |

A Chrome extension could dock into a side panel, but **every update would wait for
Web Store review** — which conflicts with zero-effort updates. The PWA avoids that
entirely while still installing as a standalone window.

## Files

```
src/pwa/                     ← the whole site, as deployed
├── index.html               ← landing page (datasanitizer.app/)
├── app/
│   ├── index.html           ← the app's page (HTML + CSS + the page's JS)
│   ├── engine.js            ← the detection engine, loaded by index.html (its own file since 1.14.5)
│   ├── manifest.webmanifest ← PWA metadata (name, icons, standalone window)
│   ├── sw.js                ← service worker (offline + automatic updates)
│   └── icons/
├── config.js                ← checkout links (Lemon Squeezy)
├── _headers                 ← security headers, CSP and cache rules (read by Cloudflare Workers static assets)
├── assets/, blog/, legal/   ← site pages, fonts, demo video
└── README.md, GO-LIVE.md, LAUNCH-KIT.md, ANALYTICS.md  ← internal notes, never in the site zip
```

---

## 1. Test it locally right now (2 minutes)

A service worker needs `http://localhost` or HTTPS — it will **not** run from a
`file://` path. Serve the folder with any static server:

**Option A — Node (no install):**
```bash
cd src/pwa
npx serve -l 5173 .
# open http://localhost:5173/app/
```

**Option B — Python (built in):**
```bash
cd src/pwa
python3 -m http.server 5173
# open http://localhost:5173/app/
```

Then in Chrome/Edge:
1. Open `http://localhost:5173/app/`.
2. Click the **install icon** in the address bar (or ⋮ menu → *Install / Add to
   Apps*) to launch it as its own window.
3. DevTools → **Application → Service Workers** should show it *activated*. Tick
   *Offline* and reload — the app still works.

---

## 2. Deploy (Cloudflare Worker, static assets)

The live site is the Cloudflare **Worker** `data-sanitizer`, static assets only (no
Worker code runs), served at datasanitizer.app and its workers.dev address. It is not a
Cloudflare Pages project. There is no Git repository: every deployment is a manual upload
of a release zip. Deploying is Naor's call.

1. Build the zip from the project root: `bash tools/release.sh --pwa`. It writes
   `releases/<version>/datasanitizer-site-<version>.zip`, leaves these internal notes out,
   and refuses a build that holds a denylisted name.
2. **dash.cloudflare.com → Workers & Pages → `data-sanitizer` → New deployment**, upload
   the zip, check the file count, **Deploy**. Every user gets the update on their next launch.
3. Preview URLs are **off**, so old versions are not public. Keep them off.
4. To roll back, deploy an earlier release zip the same way. `docs/STATUS.md` names the
   rollback target.

`_headers` works on Workers static assets the same way as on Cloudflare Pages: it sets the
security headers, the Content-Security-Policy and the no-cache rules below.

---

## 3. How auto-update works

`sw.js` serves the app **network-first**: when online, every launch fetches the
latest files, so a new deploy is picked up automatically; when offline, it serves the
last cached copy. `_headers` marks `index.html` / `sw.js` / `manifest.webmanifest`
and `app/engine.js` as `no-cache` so the CDN never pins an old version (Cloudflare's
default for static assets, `public, max-age=0, must-revalidate`, revalidates too). There is
nothing for the user to download or reinstall.

If you ever remove or rename a cached file, bump `CACHE = 'sanitizer-cache-v1'` in
`sw.js` to `-v2` to guarantee old caches are purged. Adding a file needs no bump: the
new worker adds it to the same cache at install (`engine.js`, 1.14.5).

---

## 4. Privacy properties (unchanged from the single file)

- Your content never leaves the browser. Optional anonymous usage events (feature names + bucketed counts, never content) can be switched off in Options — see ANALYTICS.md.
- The Content-Security-Policy in `_headers` blocks all cross-origin connections.
- Logs are never stored, and nothing is uploaded. Your **rules/settings** (Watch List,
  patterns, toggles) are saved to `localStorage` only if "Remember on this browser" is
  enabled. The re-identification **mapping** is kept in the browser only by Case History
  (Pro or trial, with "Remember on this browser"), optionally encrypted with a passphrase
  (`docs/RULES.md` and `docs/UI_AND_STORAGE.md` in the project folder).
- Export/Import Config lets teams share detection rules without sharing any data.
