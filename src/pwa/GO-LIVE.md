# GO-LIVE Runbook — from files to a paid product

This takes you from the code in this folder to a **live, revenue-earning freemium
product**. Model: **feature-gated free tier + Pro** (Monthly $8, Yearly $69,
Lifetime $99), payments via **Lemon Squeezy** (Merchant of Record — it handles
global sales tax/VAT for you).

Everything stays 100% client-side. The app's network calls carry no log data: the
Lemon Squeezy license check, the trial and feedback forms (Formspree) and optional
anonymous usage events (PostHog EU). `docs/RULES.md` rule 1 in the project folder lists them.

Estimated time to first live sale: **~3–4 hours**, most of it account setup.

---

## Stage 0 — What's already built (nothing to do)

- `app/index.html` — the app, with Pro gating wired in (Custom Regex, Custom Host
  Patterns, Config Export/Import, and Watch List > 5 are Pro; everything else is free).
- In-app **Upgrade modal** with the 3 plans + a **license-key activation** box.
- `index.html` — the landing page, with pricing + checkout buttons.
- `legal/privacy.html`, `legal/terms.html`, `legal/refund.html` — fill-in templates.
- `sw.js`, `manifest.webmanifest`, `_headers` — PWA + auto-update + security headers
  (CSP already allows `api.lemonsqueezy.com`).

You will (a) create the Lemon Squeezy products, (b) paste 3 checkout URLs into 2
files, (c) fill in legal placeholders, (d) deploy, (e) test a purchase, (f) flip live.

---

## Stage 1 — Decide final pricing (5 min)

Recommended launch pricing (edit anytime in Lemon Squeezy + in the two `CHECKOUT`/
`LICENSING` blocks):

| Plan | Price | Type |
|---|---|---|
| Free | $0 | — |
| Pro Monthly | **$8 / mo** | subscription |
| Pro Yearly | **$69 / yr** | subscription (~28% off) |
| Pro Lifetime | **$99** | one-time |

Tip: consider a launch discount (e.g. Lifetime **$69** for the first 2 weeks) via a
Lemon Squeezy discount code.

---

## Stage 2 — Lemon Squeezy setup (the core, ~60–90 min)

### 2.1 Create the account & store
1. Sign up at **https://app.lemonsqueezy.com** and create a **Store** (pick a name,
   e.g. `datasanitizer`). Your checkout domain becomes `datasanitizer.lemonsqueezy.com`.
2. Complete **Store → Settings**: business/individual details, and connect a payout
   method (Stripe and/or PayPal). You can build products before this is finished, but
   you must finish it to go **live**.

### 2.2 Create the Pro product with 3 variants
1. **Products → New Product**. Name it `Data Sanitizer Pro`. Add a short description
   and an icon (reuse `app/icons/icon-512.png`).
2. Add three **variants** (Products let you add variants with different pricing):
   - **Monthly** — pricing model *Subscription*, interval *Monthly*, **$8**.
   - **Yearly** — pricing model *Subscription*, interval *Yearly*, **$69**.
   - **Lifetime** — pricing model *Single payment*, **$99**.
3. On **each** variant, open its settings and **enable "Generate license keys."**
   - **Activation limit:** e.g. **3** (how many devices one key can activate).
   - **License length:** for the two subscription variants set it to *follow the
     subscription* (so the key stops validating if the subscription lapses); for
     Lifetime, set **no expiry**.
4. Save/publish the product.

### 2.3 Grab the 3 checkout URLs
For each variant: **Share → Checkout link** (or the "Buy" URL). They look like:
```
https://datasanitizer.lemonsqueezy.com/buy/ab12cd34-...   (monthly)
https://datasanitizer.lemonsqueezy.com/buy/ef56gh78-...   (yearly)
https://datasanitizer.lemonsqueezy.com/buy/ij90kl12-...   (lifetime)
```

### 2.4 Paste them into `config.js` (ONE file)
Open **`config.js`** and replace the three placeholder URLs:
```js
window.SANITIZER_CONFIG = {
  checkout: {
    monthly:  'PASTE MONTHLY URL',
    yearly:   'PASTE YEARLY URL',
    lifetime: 'PASTE LIFETIME URL'
  }
};
```
Both the app (`app/index.html`) and the landing page (`index.html`) read from this file,
so this is the **only** place you edit. That's the entire integration — the app's
**Activate** box and the validate/deactivate calls use Lemon Squeezy's public License
API and need **no API key** in your files.

> The License API endpoints the app calls (`/v1/licenses/activate`, `/validate`,
> `/deactivate`) are designed to be called from client apps and require no secret.
> Nothing sensitive is embedded in your static files.

---

## Stage 3 — Fill in the legal + support details (20 min)

1. Pick a **support email** (e.g. `support@yourdomain.com` or a Gmail to start).
2. In `legal/privacy.html`, `legal/terms.html`, `legal/refund.html`, replace every
   `[BRACKET]` placeholder: `[DATE]`, `[YOUR LEGAL NAME / COMPANY]`, `[COUNTRY]`,
   `[SUPPORT EMAIL]`, `[YOUR JURISDICTION]`.
3. Have a professional glance at them if you can — they're solid templates, but not
   legal advice.

---

## Stage 4 — Deploy to the Cloudflare Worker (15 min)

The site is already laid out for selling: the landing page is `index.html` at the root
and the app is under `app/` (its own `index.html`, `engine.js`, `sw.js`, `manifest.webmanifest`,
`icons/`), so the PWA scope is `/app/`.

It is deployed as the Cloudflare **Worker** `data-sanitizer` with static assets only, not
as a Cloudflare Pages project. There is no Git repository: each deployment is a manual
upload.

1. From the project root: `bash tools/release.sh --pwa` → `releases/<version>/datasanitizer-site-<version>.zip`.
2. **dash.cloudflare.com → Workers & Pages → `data-sanitizer` → New deployment**, upload
   the zip, check the file count, **Deploy**.
3. The Worker answers at datasanitizer.app (custom domain) and at its workers.dev address.
   Preview URLs are off, so old versions are not public. Keep them off.
4. To roll back, deploy an earlier release zip (`docs/STATUS.md` names the target).

`_headers` is read by Workers static assets as it is by Cloudflare Pages: security headers, the CSP
and the no-cache rules for `index.html`, `sw.js`, `manifest.webmanifest` and `app/engine.js`.

---

## Stage 5 — Test a real purchase in TEST MODE (20 min)

1. In Lemon Squeezy, toggle **Test mode** (top of dashboard).
2. Open your deployed app → **Upgrade to Pro** → click a plan → complete checkout with
   the test card **4242 4242 4242 4242**, any future expiry, any CVC.
3. You'll receive a **license key** (on the success page + by email).
4. Back in the app → **Upgrade → paste the key → Activate.** You should see:
   - the header flips to **★ PRO**,
   - the 🔒 badges disappear,
   - Custom Regex / Host Patterns / Config buttons unlock,
   - the Watch List no longer caps at 5.
5. Test **Deactivate this device** (frees an activation slot), and re-activate.
6. Refresh the page — Pro should persist (it re-validates in the background).

If activation fails: confirm the variant has **license keys enabled**, and that you're
in the same **mode** (test key ↔ test mode).

---

## Stage 6 — Flip to LIVE (10 min)

1. Finish **payout + tax details** in Lemon Squeezy (required for live).
2. Turn **Test mode OFF**.
3. Do one **real** low-price purchase yourself (buy Monthly, then refund it from the
   dashboard) to confirm the live flow + license activation end-to-end.
4. You're on air. 🎉

---

## Stage 7 — Launch & first users (ongoing)

- **Product Hunt** launch (Tuesday–Thursday). Lead with the privacy angle + the
  before/after demo from the landing page.
- Post where the audience is: r/devops, r/sysadmin, r/selfhosted, r/netsec,
  Hacker News ("Show HN"), dev.to, LinkedIn.
- Add a one-line pitch to your email signature and GitHub profile.
- Ask 5 early users for feedback; ship a visible improvement (your auto-update makes
  this instant and is itself a selling point).
- Optional analytics that respect the privacy promise: a **privacy-first, cookieless**
  counter like Plausible/Umami **on the landing page only** (never in the app). If you
  add it, allow its domain in the landing page's headers, and keep the app itself with
  zero third-party calls.

---

## Quick reference — what to edit

| File | Edit |
|---|---|
| `config.js` | your 3 Lemon Squeezy buy URLs (the only checkout edit) |
| `legal/*.html` | replace `[BRACKET]` placeholders |
| `manifest.webmanifest` | (optional) tweak app name/short_name |
| `sw.js` | bump `sanitizer-cache-v1` → `-v2` only if you change the cached file list |

## Private AI Assist (on-device model) — ⚠️ PLANNED, NOT YET BUILT

**Status check (2026-09-23): this section describes a feature that does not exist in
the code yet.** There is no `AI Assist` UI, no `#aiModel` control, and no WebLLM/webgpu
code anywhere in `index.html`, and the CSP in `_headers` (below) does not allow Hugging
Face or jsDelivr/esm.run — none of the groundwork for it has been laid. Do not use the
"Testing" steps below as a go-live checklist and don't promise this feature in launch
copy (Product Hunt, HN, blog posts) until it actually ships — treat everything below as
a spec for future work, not documentation of a shipped feature.

The design intent, preserved for whoever builds it: a Pro **✦ AI Assist** feature that
runs a small language model **in the user's browser via WebGPU** to catch things the
patterns can't (person names, secrets in free text, addresses), surfacing candidates
the user approves before anything is redacted.

- **Privacy (once built):** the user's text never leaves the browser. Only the model
  *weights* would be downloaded once (from Hugging Face) and the WebLLM *library*
  (from jsDelivr/esm.run) — the CSP would need `connect-src`/`script-src` entries added
  for exactly those hosts, which it does not currently have.
- **Requirements:** a WebGPU browser (recent Chrome/Edge/Brave on desktop) and enough
  memory; unsupported browsers would need a friendly fallback message.
- **Cost:** $0 to run (no API bills) — a local model, not an API call.

## Guarantees preserved

- No server processes your data; the app is static files.
- CSP (`_headers`) currently allows only: the Lemon Squeezy license API (activation),
  Formspree, and PostHog EU (anonymous events). If/when AI Assist ships, its model and
  library hosts must be added here — and only then, scoped to when a user opens it.
- Only rules/settings + license status live in `localStorage`. Logs are never stored; the
  mapping is kept only by Case History (Pro or trial, "Remember on this browser"),
  optionally encrypted.
