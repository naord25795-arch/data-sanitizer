# Data Sanitizer — Launch Kit

Everything you need to reach a bigger audience, ready to copy-paste. Work top to bottom.
The strategy: **don't chase the word "data sanitizer" — show up in the moment people are about
to paste something risky into AI.** That moment happens in browsers, editors, search, and
communities. Go to all of them.

---

## 0. Before you launch (1–2 days ahead)

- [ ] Confirm the live site shows the latest build (hard-refresh / Incognito).
- [ ] Finish Stripe/Lemon Squeezy so checkout works end-to-end (test one real purchase).
- [ ] Google Search Console + Bing Webmaster: submitted ✅ — also **request indexing** for `/`, `/blog/` and each blog post.
- [ ] Take 3–5 screenshots (1280×800) for stores/Product Hunt: the app mid-sanitize, the Highlight view, the detection summary, the HIPAA preset.
- [ ] Record a 20–30s screen capture (paste → sanitize → highlight → restore) — you can reuse it on Product Hunt, X and the Chrome listing.
- [ ] Have the Chrome extension approved (submit early — review takes days).

---

## 1. Product Hunt

Launch **Tuesday–Thursday, 12:01am Pacific**. Reply to every comment for 24h.

**Name:** Data Sanitizer
**Tagline (60 char):** Redact secrets & PII before you paste into AI — 100% local
**Topics:** Privacy, Developer Tools, Artificial Intelligence, Security

**Description:**
> I kept pasting logs and configs into ChatGPT and realized I was leaking API keys, internal IPs, hostnames and customer data every time. So I built Data Sanitizer.
>
> It automatically redacts secrets (API keys, JWTs, passwords, private keys), infrastructure (IPv4/IPv6, hostnames, cloud IDs), identities (emails, users, GUIDs) and PII (names, addresses, dates, SSNs) — and replaces them with consistent tokens so the AI can still reason about your data. When the AI answers, one click restores the real values.
>
> Everything runs **100% in your browser** — no server, no account, and your text never leaves the browser. Open DevTools and check: the only calls are tiny anonymous usage events (feature names + counts, never content), and you can turn those off.
>
> Free tier is generous; Pro is $8/mo, $69/yr, or $99 once. There's also a Chrome extension. Would love your feedback 🙏

**First comment (post it yourself right after launch):**
> Maker here 👋 Built this because every "sanitize your data" tool I found either uploaded my data to clean it (defeating the point) or only handled emails and phone numbers. This one runs entirely client-side and catches the stuff engineers actually leak — API keys, hostnames, cloud ARNs — while staying reversible. Happy to answer anything about how the detection works.

---

## 2. Hacker News — "Show HN"

Post **weekday morning US Eastern**. Title must start with `Show HN:`.

**Title:** Show HN: Data Sanitizer – redact secrets before pasting into AI, then restore the real values back (client-side)

**Body:**
> I built a browser tool that redacts sensitive data out of text before you paste it into ChatGPT/Claude/Copilot — and, the part I actually built it for, restores the AI's reply back to the real values afterward. It detects API keys (AWS/Google/GitHub/Stripe/OpenAI), JWTs, passwords, private keys, IPv4/IPv6, hostnames, cloud resource IDs, GUIDs/SIDs, emails, and — optionally — document PII like names, addresses and dates. Values are swapped for deterministic tokens (same input → same token every time), so the model can still reason about relationships between them. When it replies, you paste that reply into Restore mode and every token flips back to the real value in one click — nothing to remember, no manual find-and-replace.
>
> Everything runs in the browser — no backend, no account, and nothing you paste (or the AI's reply) is ever sent anywhere. Open the Network tab and you'll see no request carrying your data — the only call is a license check when activating Pro. The token↔value mapping that makes restore possible lives only in your browser's local storage.
>
> Tech: single self-contained HTML/JS app, ~45-case regression test suite for the detection engine, deployed as static files on Cloudflare + a PWA + a Chrome extension.
>
> Try it: https://datasanitizer.app  — feedback welcome, especially on detection false negatives/positives.

*HN loves: honesty, technical detail, "here's how it works," and responsiveness. Don't oversell. Expect hard questions about detection accuracy — answer them straight and point to the test suite.*

---

## 3. Reddit

Read each sub's self-promo rules first; lead with value, not a pitch. One per day, not all at once.

**r/sysadmin / r/devops / r/msp** (title):
> Made a free browser tool to redact logs before pasting them into ChatGPT (client-side, nothing uploaded)

Body:
> Got tired of manually scrubbing IPs, hostnames and keys out of logs before asking AI for help — and worried about what I'd miss. Built a tool that does it automatically in the browser: internal IPs, hostnames by naming convention, API keys, cloud ARNs, domain\\user, etc., all replaced with consistent tokens you can restore afterward. 100% local. Free tier + open to feedback on what it misses.

**r/cybersecurity / r/netsec** — angle: data-loss prevention for the AI era. Emphasize client-side, verifiable (DevTools), reversible.

**r/ChatGPT / r/artificial** — angle: "how I use ChatGPT with work data without leaking it." Link the blog post, not just the tool.

**r/privacy / r/selfhosted** — angle: no server, no account, works offline, you can self-host the static files.

---

## 4. X / Twitter (build-in-public thread)

> 1/ Every time you paste a log into ChatGPT, you might be leaking:
> 🔑 API keys
> 🌐 internal IPs & hostnames
> 👤 emails & usernames
> 🪪 customer PII
>
> I built a free tool that redacts all of it — in your browser, before it ever leaves your machine. 🧵

> 2/ It replaces each sensitive value with a consistent token (IP_INT_01, SECRET_02…) so the AI still understands the structure — then restores the real values in its answer with one click.

> 3/ 100% client-side. No server, no account — your text never leaves the browser. Open DevTools → Network and check it yourself. You don't have to trust me — you can verify it.

> 4/ Catches API keys (AWS/Google/GitHub/Stripe/OpenAI), JWTs, IPv4/IPv6, cloud ARNs, GUIDs, SIDs, emails — plus optional HIPAA/PII mode for names, addresses & dates.

> 5/ Free to use. Chrome extension too. Try it 👉 https://datasanitizer.app

*Tag relevant people, post the demo GIF in tweet 1. Repost with new angles weekly.*

---

## 5. LinkedIn (for the compliance / higher-paying audience)

> If your team uses ChatGPT or Copilot, someone has already pasted customer data into it.
>
> Not maliciously — just to get help faster. But that data can end up in a third party's logs.
>
> I built Data Sanitizer to close that gap: it redacts secrets and PII from text before it's shared with any AI, and it runs entirely in the browser — nothing is uploaded, so there's no processor agreement and no transfer to log. There's a one-click HIPAA/PII mode for regulated teams.
>
> Free to try: https://datasanitizer.app

*Post from your personal profile; tag no one. Great for reaching IT managers, security leads, healthcare/legal ops.*

---

## 6. Directories & listings (submit once, rank forever)

Each of these both drives traffic and gives you a backlink (which helps you rank for the searches you can't win on-page).

- [ ] **AlternativeTo** — list as an alternative to datasanitizer.net and to manual redaction tools
- [ ] **SaaSHub**
- [ ] **Slant.co** ("best tools to anonymize data for AI")
- [ ] **Product Hunt** (also stays as an evergreen listing)
- [ ] **G2** and **Capterra** — free vendor listings
- [ ] **Chrome Web Store** (extension) + **Edge Add-ons** + **Firefox Add-ons** (port later)
- [ ] **awesome-* GitHub lists**: awesome-privacy, awesome-selfhosted, awesome-devtools, awesome-security — open a PR
- [ ] **There's An AI For That** and similar AI-tool directories
- [ ] **BetaList / Uneed / Toolfolio / Fazier** (indie launch directories)
- [ ] **Dev.to** and **Hashnode** — republish the blog posts (canonical back to your site)

---

## 7. Content engine (the compounding channel)

Three posts are live on `/blog/`. Keep publishing one every 1–2 weeks targeting the *fear/intent*, not the category name:

- ✅ How to safely use ChatGPT with company data
- ✅ How to redact logs before pasting them into AI
- ✅ HIPAA and ChatGPT: what you can (and can't) paste
- [ ] "Is it safe to paste code into ChatGPT?"
- [ ] "How to anonymize a CSV before AI analysis"
- [ ] "GDPR and AI tools: a practical checklist"
- [ ] "Redacting data before GitHub Copilot"

Each ranks for queries your competitors ignore, and each ends with a CTA into the app.

---

## 8. Loops (free, ongoing)

- [ ] **Cross-promote from your existing extension** (200 weekly users) — a line + link in its listing/UI. Warm audience, day one.
- [ ] Add a subtle "Sanitized with datasanitizer.app" note option on export.
- [ ] Ask early users for reviews on the Chrome store and a testimonial for the landing page.
- [ ] Answer "how do I anonymize data for ChatGPT?" questions on Reddit/Stack Overflow/Discords — link only when it genuinely helps.

---

## The one rule

You're not competing for a keyword. You're competing to be present at the **moment of risk** —
in the browser, in the editor, in the search for the fear, in the community thread. Show up in
enough of those moments and the "niche" disappears.


---

## Launch-day links (use these exact URLs — they show up as sources in analytics)
- LinkedIn post: `https://datasanitizer.app/?utm_source=linkedin&utm_medium=social&utm_campaign=launch`
- LinkedIn first comment: `https://datasanitizer.app/app/?utm_source=linkedin&utm_medium=comment&utm_campaign=launch`
- Product Hunt listing website: `https://datasanitizer.app/?utm_source=producthunt&utm_medium=launch&utm_campaign=ph_launch`
- X / Reddit / HN: `…?utm_source=x` / `reddit` / `hackernews` (same pattern)
- Chrome extension (secondary): `https://chromewebstore.google.com/detail/ejcebfipklopomlfmjllegiapddaklee`

Before posting on LinkedIn: paste the URL into https://www.linkedin.com/post-inspector/ so the preview image refreshes.

## Product Hunt — tomorrow checklist
1. At 00:01 PT (10:01 Israel time) the listing goes live → copy its URL into `config.js → launch_banner.url` and deploy. The orange banner appears on the site automatically for 24h.
2. Post the maker comment below within the first minutes.
3. Reply to every comment in the first 2 hours; share the listing on LinkedIn/X with "we're live".

## Product Hunt — first (maker) comment
> Hey Product Hunt 👋 I'm Naor, the maker.
>
> I kept wanting to paste logs into ChatGPT or Claude — and kept stopping to hand-scrub IPs, hostnames, usernames and keys first, knowing I'd eventually miss one.
>
> **Data Sanitizer** does that in one paste, right in your browser:
> • Replaces secrets, IPs, hosts, users, emails, SIDs, names (incl. Hebrew) with **consistent tokens** — `USER_01` is the same person in every line, so the AI can still reason about the incident.
> • **Restore** puts the real values back into the AI's answer with one click.
> • Understands real-world logs: Windows events, AD machine accounts (`AD01$`), free-text “user X failed logins on HOST”, multi-segment hostnames — without touching dates or `lsass.exe` paths.
> • Nothing you paste ever leaves your browser. No account, works offline.
>
> Free to use; Pro adds unlimited volume, case history, custom patterns and the HIPAA preset.
>
> I'd love your feedback — especially **anything it missed or over-redacted** (there's a 🐞 button in the app for exactly that). What logs do you paste into AI today?
