# Anonymous usage analytics — setup (10 minutes)

The app and the extension send **anonymous usage events** to PostHog (EU cloud) — feature
names and bucketed counts only, never content. It stays **completely off** until you add a key.

## ⚠️ Do NOT install the PostHog snippet, wizard, or `posthog-js` SDK

PostHog's own onboarding page (and the `npx @posthog/wizard` command it offers) will tell you
to paste the standard `<script>` snippet or install `posthog-js`. **Don't.** This project already
ships its own minimal client (`Telemetry`, in the app's script — see "What is sent" below) that
POSTs curated, pre-sanitized events straight to PostHog's HTTP batch API. Adding the real SDK on
top of it would:
- **Risk session recording.** `posthog-js` bundles session replay (rrweb). If "Record user
  sessions" is ever toggled on for this project — by default on some plans, or by a teammate
  later — its mere presence on the page starts recording. Our hand-rolled client never loads
  that code at all, so recording is structurally impossible from this app, not just disabled
  by a setting. Keep it that way — don't add the SDK "just for testing."
- **Autocapture everything.** The SDK's defaults capture clicks, pageviews and exceptions with
  their surrounding page/DOM context — exactly the free-text leakage this product exists to
  prevent. `Telemetry.clean()` only lets short identifiers and bucketed numbers through; the
  real SDK has no such filter.
- **Double-count / diverge.** Two different `distinct_id` schemes writing to the same project
  will muddy every funnel in "Dashboards worth building first" below.
- **Grant a third-party wizard GitHub write access.** The `self-driving` wizard connects your
  GitHub account so an agent can open pull requests on its own — unnecessary exposure for a
  four-file static site.

The PostHog dashboard's "Waiting for events" checker doesn't care how an event arrives — it
just watches for anything landing under the project's API key. Once the key is deployed (see
below) and someone loads the app, `Telemetry`'s automatic `app_open` event (fired ~1.5s after
load) satisfies it on its own. To verify the key/host are wired correctly before deploying, POST
a one-off test event straight to the batch endpoint from a terminal with real internet access:
```bash
curl -X POST "https://eu.i.posthog.com/batch/" -H "Content-Type: application/json" -d '{
  "api_key": "phc_vS3HH3EBqKkcP4NxdSKyHui7qKmtQJx8zoe8NKBGp3wD",
  "batch": [{ "event": "integration_check", "properties": {
    "distinct_id": "anon-setup-verification", "$process_person_profile": false, "note": "manual-verification" } }]
}'
```
A `{"status":1}` response means it landed — check the PostHog Activity tab for `integration_check`
and ignore/delete it there. **Belt and suspenders:** in the PostHog dashboard, check Settings →
Project → Recordings and confirm "Record user sessions" is OFF, so that even a future accidental
SDK install wouldn't start recording by default.

## 1. Create the project
1. Sign up at https://eu.posthog.com (EU region — Frankfurt). Free tier: 1M events/month.
2. Create a project "Data Sanitizer".
3. **Project settings → Project → "Discard client IP data" → ON.** (Required — the privacy policy promises it.)
4. Settings → Project → copy the **Project API key** (starts with `phc_`). It is a public, write-only key; safe in client code.

## 2. Turn it on
In `config.js` (both the site and the extension copy):
```js
analytics: { provider: 'posthog', host: 'https://eu.i.posthog.com', key: 'phc_XXXXXXXX' },
```
Deploy the site. The CSP in `_headers` already allows `https://eu.i.posthog.com`.

## 3. Chrome Web Store (before uploading the extension update)
Developer Dashboard → your item → **Privacy practices**: tick **"User activity"** (interaction
analytics), certify you don't sell data / use it for unrelated purposes, and link
`https://datasanitizer.app/legal/privacy.html`. The update will be rejected without this.

## What is sent
| Event | Properties (never content) |
|---|---|
| `app_open` | theme, language |
| `sanitize` | trigger (paste/button/file/shortcut/auto), lines bucket, new values bucket, **categories** `{HOST:'2-5', USER:'1'}`, preset, detectors on, watch-term count bucket, capped, duration bucket — once per *new* log |
| `restore` | tokens restored bucket |
| `manual_category` | category + source (selection / watch list / retag) → **where detection missed** |
| `false_positive` | category + source (table ✕ / keep original / un-mask) → **where detection over-reaches** |
| `leak_warning`, `leak_fix`, `leak_fix_all` | category:count buckets |
| `feature` | fixed feature id (copy_output, export_mapping_json, merge_tokens, case_save, toggle_highlight …) |
| `preset`, `detector_toggle` | preset name / option id + on |
| `mode_switch`, `upgrade_view`, `checkout_click`, `trial_start`, `trial_extend`, `license_activate` | mode / feature / plan / ok (`trial_extend`, since 1.15.15: the extra week was given; no property, never the email) |
| `share_open`, `share`, `feedback_open`, `feedback_sent` | method / kind / ok |
| `usage_stats_off` | — (the last event before opting out) |
| `js_error` | error name + line:col |

Every event also has: `app_version`, `surface` (web / pwa_installed / extension), `plan`
(free / trial / pro), `narrow`, a random `distinct_id` (`anon-…`), `$process_person_profile: false`.
A sanitizer in `Telemetry.clean()` drops any string that isn't a short identifier, so free text can't slip in.

## Dashboards worth building first
1. **Activation funnel:** `app_open` → `sanitize` → `feature(copy_output)` → `restore`.
2. **Detection gaps:** `manual_category` broken down by `category` + `source` (what users fix by hand).
3. **Over-redaction:** `false_positive` by `category`.
4. **Monetisation:** `upgrade_view` by `feature` → `checkout_click` by `plan` → `license_activate`.
5. **Surfaces:** `sanitize` by `surface` (web vs extension) and `lines` (log size mix).
6. **Launch attribution:** Cloudflare Web Analytics → referrers/UTM (`utm_source=linkedin|producthunt|share`).

Opt-out: Options → "Share anonymous usage stats". Global Privacy Control / Do Not Track ⇒ off by default.
