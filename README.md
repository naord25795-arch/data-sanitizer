# Data Sanitizer

**Live at [datasanitizer.app](https://datasanitizer.app)**

![Data Sanitizer: paste a log, get tokens, ask the AI, restore the answer](src/pwa/demo.gif)

Redact and tokenize sensitive values in logs, alerts, tickets, code and config dumps **before** you paste them into an AI chat, then restore the real values in the AI's answer. Everything runs in the browser: nothing you paste is uploaded.

## What it does

- **Tokenizes, not just masks.** Each sensitive value becomes a stable token (`USER_01`, `HOST_03`, `IP_INT_02`, `DOMAIN_01`, `SECRET_01`…), so the AI can still reason about which user did what on which machine. The same value always gets the same token within a case.
- **Restores the answer.** Paste the AI's reply back and every token turns into its original value again, locally.
- **Knows security data.** Accounts in every form (`DOMAIN\user`, UPNs, emails), hosts and FQDNs, internal and external IPv4/IPv6, SIDs, GUIDs, cloud resource ids, secrets and keys, people, organizations, phone numbers, addresses and more. Public indicators that an analyst needs readable (malware and detection names, hashes, vendor consoles, ticket numbers) stay readable.
- **Shows what it might have missed.** A leak banner flags values that look sensitive but were left as is, with one click to locate or mask them.
- **Cases.** Token maps can be kept per case in the browser, so follow-up pastes of the same investigation reuse the same tokens.
- **Installs as an app** (PWA) and works offline.

## Privacy model

The site is static files only; there is no server-side processing. The Content-Security-Policy (`src/pwa/_headers`) limits the page's network calls to:

- license activation and validation (a license key and a random device id),
- optional anonymous usage analytics (feature names and bucketed counts, never content),
- feedback the user chooses to send.

## How it is built

- **Engine**: `src/pwa/app/engine.js`, plain JavaScript with no dependencies. It runs in the page, in a Web Worker for very large pastes, and in Node for tests. The pass-by-pass design is in [docs/ENGINE.md](docs/ENGINE.md); every token type is in [docs/TOKENS.md](docs/TOKENS.md).
- **Tests**: over 1,100 regression fixtures, a byte-identical output baseline, a benchmark that scores detection per category on 2,000 synthetic texts, and page tests in headless Chromium. See [docs/TESTS.md](docs/TESTS.md).
- **Synthetic data only.** `tools/check-no-real-data.js` fails the build if docs, tests or release notes contain real-looking IPs, emails, ticket numbers or GUIDs, or any name from a local, hashed denylist of real customers (the denylist itself is not in this repository).

## Layout

| Path | What it is |
| --- | --- |
| `src/pwa/` | The site as deployed: landing page, `app/` (the app and its engine), legal pages |
| `src/extension/` | The retired Chrome extension, frozen at 1.12 |
| `tests/` | Engine, fixture, benchmark and page tests |
| `tools/` | Release build and the real-data guard |
| `docs/` | Engine, tokens, UI and storage, and tests reference |
| `CHANGELOG.md` | Every release, newest first |

## Run it locally

```bash
python3 -m http.server -d src/pwa 8080     # then open http://localhost:8080/app/
node tests/fixtures.test.js src/pwa/app/engine.js   # the fixtures on the engine alone, no browser
npm i -D playwright && node tests/run-all.js        # everything, with headless Chromium
```

## License

© 2026 Naor Daniel. All rights reserved. The source is published for transparency and review; it is not licensed for reuse or redistribution.
