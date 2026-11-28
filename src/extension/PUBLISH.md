# Publishing Data Sanitizer to the Chrome Web Store

This folder is a complete, ready-to-upload **Manifest V3** extension. It bundles
the exact same sanitizer app you deploy on datasanitizer.app — Free/Pro, license
activation, the daily free-sanitize cap, the tour, and rotating tips all work
identically.

**If you already tried to submit this and it was rejected**, do not start a new
item in the dashboard — find the existing (rejected) draft under your developer
account and upload the new zip as an update to *that* item. You keep the same
listing URL and Google usually treats a resubmission faster than a first review.
See "Likely cause of the earlier rejection" below before you resubmit.

## What's in the box

| File | Purpose |
|---|---|
| `manifest.json` | MV3 manifest (side panel, toolbar action, context menu, storage, clipboard, notifications, 3 host permissions) |
| `sidepanel.html` | The app UI (loaded in Chrome's side panel) |
| `app.js` | The app logic — externalized from the inline script (MV3 forbids inline `<script>`) |
| `config.js` | Checkout links (Lemon Squeezy) + webhook URLs (Formspree) |
| `background.js` | Service worker — opens the panel, registers the right-click menu, fires the copy-confirmation notification |
| `icons/` | 16 / 32 / 48 / 128 (store + toolbar) + 192 / 512 |

### What the extension adds over the website
- **Toolbar icon** → opens the sanitizer in Chrome's **side panel**, docked next to any AI chat tab.
- **Right-click → "Data Sanitizer — Sanitize & Copy"** → sends the highlighted text straight into the panel, sanitizes it, copies it, and fires a desktop notification. This real, page-integrated feature is what satisfies Google's "minimum functionality" policy — a plain website wrapper would be rejected.

---

## Likely cause of the earlier rejection

An older version of this doc told you to declare **"does NOT collect user data"**
in the Privacy Practices tab. That's no longer true, and if it was still true
when you first submitted, this is the single most common reason Google rejects
(or later removes) an otherwise-working extension: **the store listing's data
declaration has to match what the code actually does**, and a reviewer can see
your network calls.

As of this version, the extension makes calls to three third-party domains
(see `host_permissions` in `manifest.json`):

1. **`eu.i.posthog.com`** — anonymous product analytics (a hand-rolled client,
   not the posthog-js SDK — see `app.js`, the `Telemetry` object). It sends
   event names, feature names, and bucketed counts only — never anything you
   typed, any original value, or a token mapping. Users can opt out in Options.
2. **`formspree.io`** — two user-initiated flows: the email you type in to
   start a free trial, and the "Report a problem / feedback" form (message +
   optional email + optional diagnostics). Nothing is sent here unless the
   user deliberately submits one of those forms.
3. **`api.lemonsqueezy.com`** — Pro license key validation. Sends a license
   key + random device id only; never user content.

**When you fill in the Privacy Practices tab this time:** do NOT check "does
not collect user data." Instead:
- Declare **Analytics** (PostHog) and **Personally identifiable information /
  User communications** (the trial email + feedback form) as data collected.
- Check that none of it is sold, and that it's used only for the stated
  purpose (product improvement / support).
- Link the privacy policy, which already discloses all three flows accurately:
  `https://datasanitizer.app/legal/privacy.html`
- If your account's dashboard still shows the old draft with the old (now
  inaccurate) declaration, you must edit it — an unchanged stale declaration
  next to new network calls is worse than fixing it, since it now
  contradicts your own privacy policy page.

If you still have Google's original rejection email, that names the *exact*
policy clause they cited — worth checking before resubmitting, since it may
point to something else entirely (permissions, screenshots, functionality).

## 1. Test it locally first (2 min)
1. Open `chrome://extensions`.
2. Toggle **Developer mode** on (top-right).
3. Click **Load unpacked** and select this `data-sanitizer-extension` folder.
4. Pin the icon, click it → the side panel opens. Highlight text on any page → right-click → **Data Sanitizer — Sanitize & Copy**.
5. Test a Pro feature + your test license key to confirm activation still works.

## 2. Create the upload zip
Zip the **contents** of this folder (not the folder itself) — `manifest.json` must be at the zip root.
```
cd data-sanitizer-extension
zip -r ../data-sanitizer-extension.zip . -x '*.DS_Store' 'PUBLISH.md'
```
(`PUBLISH.md` doesn't need to be in the store build — it's just this guide. Chrome ignores it if you leave it in, but no reason to.)

## 3. Register as a developer
- Go to the **Chrome Web Store Developer Dashboard**: https://chrome.google.com/webstore/devconsole
- You already paid the one-time **$5 USD** registration fee for your other extension (Zendesk Notifier) — reuse that same account, no new fee.

## 4. Create (or update) the listing
- **New item** (or open the existing draft) → upload the zip.
- **Store listing** fields:
  - **Name:** Data Sanitizer — Redact logs before AI
  - **Summary (132 char):** Redact IPs, hostnames, users, emails & secrets in logs before pasting into AI. 100% in your browser — nothing is uploaded.
  - **Category:** Developer Tools (or Productivity)
  - **Description:** Reuse your landing-page copy. Emphasize *client-side / nothing leaves the browser for the text you sanitize*, and briefly mention the optional anonymous analytics so there's no surprise.
  - **Screenshots (required, 1280×800 or 640×400):** capture the side panel with a before/after sanitize, the watch list, the tour/spotlight, and the upgrade modal. At least one; five is better.
  - **Icon:** the 128px icon is picked up automatically.
- **Privacy practices** tab (this is where most rejections happen — be precise, and see the section above):
  - Single purpose: *"Redact and tokenize sensitive values in text before the user shares it with third-party AI tools."*
  - Justify each permission:
    - `sidePanel` — the app runs in the side panel.
    - `contextMenus` — the "Sanitize & Copy" right-click action.
    - `storage` — saves the user's settings, watch list, mapping and license locally, on-device.
    - `clipboardRead` — the "Paste & Sanitize" / "Paste & Copy" buttons read the clipboard on an explicit user click, so the user doesn't have to focus the textarea and paste manually.
    - `clipboardWrite` — "Copy" buttons and the context-menu action write the sanitized/restored text back to the clipboard.
    - `notifications` — confirms the context-menu "Sanitize & Copy" action completed (Chrome's side panel isn't guaranteed visible when you right-click on a page).
    - `host_permissions: api.lemonsqueezy.com` — validating the Pro license key. No user text is ever sent — only a license key + a random device id.
    - `host_permissions: eu.i.posthog.com` — anonymous, opt-out product analytics. Event names and bucketed counts only.
    - `host_permissions: formspree.io` — delivers the trial-signup email and the optional in-app feedback form. Only sent when the user fills in one of those forms.
  - **Data usage:** see "Likely cause of the earlier rejection" above — declare Analytics + User communications, do not claim zero data collection. Link the privacy policy: `https://datasanitizer.app/legal/privacy.html`.

## 5. Cross-promote from your existing extension
Once approved:
- Add a line + link in Zendesk Notifier's listing description and/or its UI ("From the same developer … try Data Sanitizer").
- Link both ways so your existing weekly users discover it.

## 6. Keep it in sync with the website
The extension and the website share `app.js` logic and `config.js`. When you change the app:
1. Re-export the inline script of `app/index.html` into `app.js` (or keep editing `app.js` directly and mirror back).
2. Bump `"version"` in `manifest.json` (e.g. `1.13.0`).
3. Re-zip and upload a new version. Reviews for updates are usually faster than the first submission.

## Notes
- First review typically takes a few hours to a few days; resubmissions of a
  previously-rejected item are often faster once the flagged issue is fixed.
- If rejected for "functionality," point to the side panel + context menu
  (already implemented) in your reply — don't just wrap the URL.
- If rejected for "data usage" / privacy again, reply directly quoting the
  exact clause they cited, and point to the privacy policy URL above, which
  already discloses all three network calls this version makes.
- The extension works fully offline except license validation, the optional
  analytics ping, and the two user-initiated webhook forms.
