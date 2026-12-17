# Changelog

## 1.15.33 (16 Dec 2026), Remove in the mapping table answers at once

At Naor's request ("removing from here is so laggy"), built by the "Fix laggy remove in mappings table" thread (`releases/1.15.33/NOTES.md`). Not deployed. Page only; the engine, token formats, the header, interfaces, storage and billing unchanged.

- **Remove (✕)**: every click re-ran the whole engine on the paste inside the click (about 0.2 s on a 60 KB paste, 0.4 s plus drawing on 150 KB; a 200 KB+ paste showed the progress overlay on each click). Now the row leaves and the toast shows at once; the re-run comes once the clicks stop (400 ms), one run for a burst of removals, with the same output and mapping as before. Any other click or key runs it first, so Copy and every other action see the up-to-date output. Ctrl/⌘+Z and Undo join the burst.
- **Tests**: tests/table-remove.test.js (15, a run-all step).

## 1.15.32 (16 Dec 2026), query column lists and function names stay readable

At Naor's request, built by the "Fix false CLOUD and HOST tokens" thread (`releases/1.15.32/NOTES.md`): Naor's mistakes report of 16 Dec 2026 (19 false positives). Not deployed. Engine only; token formats, the header, interfaces, storage and billing unchanged.

- **Column lists**: a Kusto list several names a line, indented with trailing commas under `| project` and similar, is no CSV table any more (a column name under `ResourceGroup` was a CLOUD token).
- **Function names**: a Watch List term or a value the case holds stays readable as a function's name on a Kusto operator line (`| where tolower(x)`), outside quotes and comments; masked as before everywhere else.
- **Not changed**: a host name in a CSV's Domain column keeps the token an earlier paste of the case gave it (same value, same token).
- **Tests**: 10 fixtures in "Mistakes report of 16 Dec 2026"; two independent review rounds, their findings fixed with fixtures.

## 1.15.31 (10 Dec 2026), big logs no longer hang; the suite's customer code stays readable

At Naor's request, built by the "Fix 320K-character log" thread (`releases/1.15.31/NOTES.md`): Naor's brief of 10 Dec 2026 (a 320,000-character log could not be sanitized) and the SOC audit's brief of the same day (the suite's `cust-xxxx` code). Not deployed. Engine and the page's leak scan; token formats, header, interfaces, storage and billing unchanged.

- **Big logs**: a long run with no break (padding spaces, hex, digits, dotted labels, capitalised words…) was read again from every character by 15 engine patterns and 2 of the leak scan (10,000 spaces took 139 s). Each run is read once now: 320,000 characters of any shape tried in under 2.5 s in Node, 1 to 3.5 s in the page with Copy, Restore and the file path. Byte-identical baseline unchanged.
- **Customer code**: `code: cust-` + 4 to 6 small letters or digits stays readable on the bundle's Family line (at a line's start or after `·`, `•`, `|`, `,`, `;`; not when the paste names the same code elsewhere); the organization before it no longer takes the " ·" into its token.
- **Tests**: tests/big-log.test.js (66, a run-all step), 8 fixtures in "Customer code of 10 Dec 2026"; two independent review rounds, their findings fixed with tests.

## 1.15.30 (8 Dec 2026), the Mistakes list; one Data Sanitizer tab

At Naor's request, built by the leak-panel thread (`releases/1.15.30/NOTES.md`): part C of the leak-panel plan and the Zendesk SOC Suite's brief of 7 Dec 2026. A page release, not deployed; the engine is unchanged. Storage: the new key `sanitizer_mistakes_v1` (approved by Naor, 7 Dec 2026: the list is kept after the tab closes).

- **The Mistakes list**: every mistake pointed out (Report a miss, Mask everywhere / Mask selected and Not a leak in the leak panel, "Should not be masked" and a re-tag on a token) in one list, with Export report (.txt) and Copy report. Synthetic blocks only, checked again by the guard at export; a false alarm's word only when ticked and confirmed. Each Undo takes its entry off.
- **Token menu**: "Should not be masked" (Un-mask plus an entry) and "… and the N other <category> tokens" for a whole category, one entry, one Undo.
- **Leak panel (the brief of 7 Dec)**: a count per value (×N) and per group, "Select all N" (ticks only) and "Not a leak for all N" (one Undo), the list folds once every row is decided, a Mistakes tab.
- **One Data Sanitizer tab (the brief of 7 Dec)**: the newest tab takes over; an older tab hands over its cases' text and closes, or shows "Moved to your newer Data Sanitizer tab"; work not saved in Cases stays where it is. Inside the browser only (BroadcastChannel), nothing stored.
- **Not built**: reporting a value through the feedback form (a network change, Naor's call); the export is the way to report.
- **Tests**: tests/mistakes.test.js (75), tests/one-tab.test.js (27); one independent review round, its ten bugs and one risk fixed, each with a test.

## 1.15.29 (8 Dec 2026), KQL column lists stay readable; the suite's MTE leaks

At Naor's request, built by the leak-panel thread (`releases/1.15.29/NOTES.md`): part B of the leak-panel plan and the Zendesk SOC Suite's brief of 8 Dec 2026. An engine release, not deployed. No change to token formats, the header, interfaces or storage.

- **KQL**: a `project`/`extend` list one column per line is no CSV header row (no more USER/GEO on column names); `tostring(InitiatedBy.app)` is no domain.
- **Glued card rows and leak tables**: `Login pageportal…`, `Matched term…`, `emailj.doe77@…<TAB>domain…` are split in the paste cleanup, so each value gets the token it has elsewhere.
- **The customer's short name glued by an underscore** (`SocMonitor_Contoso`, `Contoso_devices_keepalive`) is its ORG token; `portal.contoso.com` vouches for the name.
- **A vendor's link to the customer's account**: the organization's and the alert's numbers are ID_REF (`/org/48213/alerts/99812`), also as references elsewhere.
- **Tests**: fixture groups K and M (1346/1346 in Node), paste-cleanup cases, a benchmark shape; one independent review round, its four bugs and two risks fixed.

## 1.15.28 (7 Dec 2026), the leak panel becomes a review panel

At Naor's request, built by the leak-panel chat (`releases/1.15.28/NOTES.md`). A page release, not deployed; the engine is unchanged. Storage: the new key `sanitizer_notleak_v1` (approved by Naor, 7 Dec 2026).

- **No change on a stray click**: a click on a listed value only locates it; Mask everywhere and Not a leak each have Undo (row and toast); rows keep their place during a paste.
- **"Redact all" replaced** by ticking values and "Mask selected", which asks first and names each value; "Hide for this paste" changes nothing.
- **"Not a leak"**: never listed again on this browser, managed in the panel's tab and in Rules → Not a leak; output and engine unchanged; never a one-way value.
- **Less noise**: a short Watch List term inside an ordinary word is no longer a partial watch-term match; those matches are a folded "Low confidence" group.
- **Tests**: leak-banner part 6 (29 checks); one independent review round, its two Undo bugs fixed.

## 1.15.27 (3 Dec 2026), ⌘/Ctrl+Shift+V copies again past the leak banner

At Naor's request (the 1.15.26 stop was a regression for him), built by the SOC audit chat (`releases/1.15.27/NOTES.md`). A page release, deployed on 3 Dec 2026 at Naor's request; the engine is unchanged.

- **⌘/Ctrl+Shift+V** copies again when the leak banner lists a value, as up to 1.15.25; the banner shows and the toast names the count.
- **Free limit:** the one-shot copy no longer copies the daily-limit notice over the clipboard (found by the independent review).
- **Tests**: case-hub part 5 rewritten, a free-limit check added (84/84); one independent review round.

## 1.15.26 (3 Dec 2026), the case hub

Built by the unattended build run from Naor's brief of 2 Dec 2026, the case hub (`releases/1.15.26/NOTES.md`). A page release, deployed on 3 Dec 2026 at Naor's request. Storage: a saved case keeps its bundle code and its timeline (approved by Naor, 2 Dec 2026). No token-format or output-header change; the engine is unchanged.

- **A paste is filed in the case of its bundle code** by itself (a new case for a new code); no code stays in the open case and says so; two codes stop; unsaved work is never wiped.
- **The case's timeline**: one line per paste or restore (kind, time, console, token count, never a value), in a strip over the output, saved with the case.
- **Restore picks the case**: by its code, else the one case holding every token; none or several: the page asks. Also in the AI reply area and ⌘/Ctrl+Shift+O.
- **`#case=<bundle code>`** opens that case without a reload.
- **⌘/Ctrl+Shift+V** no longer copies while the leak banner lists a value.
- **Tests**: `tests/case-hub.test.js` (82 checks); two independent review rounds, their findings fixed.

## 1.15.25 (1 Dec 2026), query literals and SOC Console Tools copies

Built by the unattended build run from the SOC audit's brief of 30 Nov 2026 on query code and console copies (`releases/1.15.25/NOTES.md`). An engine release, not deployed. No token-format change.

- **A query's literal compared with an account or a host column** is its token, also every item of an `in` list over several lines, XQL and Lucene columns; identifiers, tables, functions and aliases stay.
- **SOC Console Tools copies**: header, sections, END line and table headers stay; values by field and column (guards for Cortex XDR, IronScales, Sentinel, Kibana, Blink).
- **Tests**: 12 fixtures in "Query code and console copies of 30 Nov 2026"; two independent review rounds, their findings fixed.

## 1.15.24 (1 Dec 2026), file and script names stay file names

Built by the unattended build run from the SOC audit's brief of 1 Dec 2026 on file names (`releases/1.15.24/NOTES.md`). An engine release, not deployed. No token-format change: the FILE token the brief asks for waits for Naor.

- **A file or script name made of words** is never a SECRET or a HOST token (`Get-MailboxPermissionsReport.ps1`, `TOOLVIEW64.EXE`).
- **A file name under a Name column** (`Payroll_Update.htm`) is no person.
- **A known person, customer or internal host inside a file name** keeps its token; a random stem ending like a file is still a secret.
- **Tests**: 11 fixtures in "File names of 1 Dec 2026"; two independent review rounds, their findings fixed.

## 1.15.23 (1 Dec 2026), the SOC audit's afternoon gaps of 30 Nov 2026

Built by the unattended build run from the SOC audit's afternoon gap list of 30 Nov 2026 (`releases/1.15.23/NOTES.md`). An engine release, not deployed. No token-format change.

- **Identity Protection's risk properties** and a **Multi-stage** incident title are no account; an **ELK JSON label key** is no secret.
- **An email-security list's people** (Sender, Recipient, First reporter) are NAME; product senders stay readable.
- **A Relationship Assessment line** gives TITLE and DEPT tokens.
- **Azure resource groups and child resources** (queues, containers, shares, tables, Cosmos DB…) are CLOUD tokens, consistently; everyday words stay.
- **The suite's `Recovered host contextEXSRV01`** gives `Recovered host context HOST_01`.
- **Tests**: 23 fixtures in "Afternoon gaps of 30 Nov 2026"; two independent review rounds, their findings fixed. Rows a, f, i did not reproduce (guards).

## 1.15.22 (1 Dec 2026), the SOC audit's gaps of 1 Dec 2026

Built by the unattended build run from the SOC audit's gap list of 1 Dec 2026 (`releases/1.15.22/NOTES.md`). An engine release, not deployed. No token-format change.

- **A Hebrew description or department with a note in brackets** is one token, the bracket inside it.
- **One customer with and without a business word** (`Northwind Traders`, `Northwind`) is one ORG token (`ORG_01 Traders`).
- **Identity attributes**: an employee id and an immutable id are ID_REF, a street address ADDRESS; Entra's `RequestType` inside JSON no longer breaks the object.
- **A VPN gateway's Vserver and NatIP** addresses are the customer's IP_EXT.
- **The suite's RAW marker** further down a pasted-back copy, before a bundle heading, is dropped.
- **Tests**: 28 fixtures in "Gaps of 1 Dec 2026"; two independent review rounds, their findings fixed. Rows 1, 2, 4, 5, 7, 12 did not reproduce (guards); row 6 (unknown signers) and the doubled header of row 11 wait for Naor.

## 1.15.21 (30 Nov 2026), case numbers, automatic names and search

Built by the unattended build run from Naor's brief of 30 Nov 2026 (`releases/1.15.21/NOTES.md`). A page release. Approved by Naor: the storage change (a case number, an automatic name) and the case line in the AI prompt header (its first sentence unchanged).

- **Case numbers**: C-0001, C-0002 … in the sidebar, never reused; older cases numbered oldest first.
- **Automatic names** from the first sanitized paste: ticket number and bundle code, or an alert's name of tokens and security words, or the date.
- **Search** (Ctrl+K or Cmd+K) by number, name, ticket, token or a real value (the token shown, never the value), Enter opens, Esc clears; **a date filter** (Today, This week, All).
- **AI prompt header**: `Case C-0042` on its own line for a saved case.
- **Tests**: `tests/case-search.test.js`, 43 checks, a new step of run-all; two independent review rounds, their findings fixed.

## 1.15.20 (30 Nov 2026), a Zendesk ticket page copied whole

Built by the unattended build run from the Zendesk SOC Suite's brief of 28 Nov 2026 (`releases/1.15.20/NOTES.md`). An engine release. No change to token formats, the output header, a public interface or billing.

- **A tab title's customer subgroup** (`acme_widgets_eu | … - 160385681` in the tab bar) is ORG, its alert id ID_REF.
- **The organization glued to the next word** (`ACME_ItalyACME Dana Levi`, `ItalyGLOBEX`) is its token, with a space so Restore reads it.
- **The team's own address in the SOC's signature** is one token with External domains off; a lure's or a webmail address keeps its domain.
- **Not built**: ticket numbers in the tab bar (item 1) stay readable, by Naor's decision of 24 Nov 2026, until he decides otherwise.
- **Tests**: 17 fixtures in "Zendesk page of 28 Nov 2026"; two independent review rounds, their findings fixed.

## 1.15.19 (30 Nov 2026), the SOC audit's gaps of 29 Nov 2026

Built by the unattended build run from the SOC audit's gap list of 29 Nov 2026 (`releases/1.15.19/NOTES.md`). An engine release. No change to token formats, the output header, a public interface or billing.

- **The customer in a scheduled report's title** (`Cortex XDR Report - ACME - …`) is ORG everywhere in the paste, never a report word.
- **A one-time code in a download link** is one SECRET; **a sender in capitals** after `from` in a forwarded subject is NAME.
- **Hosts**: a `Connector Server:` host name, and a server name with a capital after its number (`ABSRV0001X`), never a model or a constant.
- **Tests**: 18 fixtures in "Gaps of 29 Nov 2026"; two independent review rounds, their findings fixed.

## 1.15.18 (30 Nov 2026), the SOC audit's gaps of 30 Nov 2026

Built by the unattended build run from the SOC audit's gap list of 30 Nov 2026 (`releases/1.15.18/NOTES.md`). An engine release. No change to token formats, the output header, a public interface, storage or billing.

- **Leaks closed**: a first name glued to the team code (`SOC-Dana`), a login after `Attached by` and `Created By` and its kin, a domain with escaped dots in a regex, a SIEM active list's customer path and server-like string values, an account glued between an XDR timeline's time and process.
- **Over-tokenisation fixed**: method calls (`Path.home()`), a program's folder with its version (`Python311`), a WAF rule id, coordinates with fifteen decimals (one GEO token each, no card).
- **Not built**: item 5 (a name inside a script file name; needs Naor's choice of how it restores); item 1 did not reproduce with real-looking surnames.
- **Tests**: 24 fixtures in "Gaps of 30 Nov 2026"; two independent review rounds, their findings fixed.

## 1.15.17 (30 Nov 2026), the customer's own domains and the SOC's tool hosts are tokens whatever External domains says

Built by the unattended build run from the SOC audit's brief of 30 Nov 2026 (`releases/1.15.17/NOTES.md`). An engine release. No change to token formats, the output header, a public interface, storage or billing.

- **Own domains**: the domains of an `Own domains:` or `Customer domains:` line (also bulleted, bold, counted, a table row, one a line) are DOMAIN tokens whatever External domains and FQDN say, one token on the list, in prose, in links and at the end of dotted names; an address at one is one USER token.
- **The SOC's tool hosts**: the host of a `Helper Link:` and of a named automation tool's `Execution URL:` is a token; port, path and query stay.
- **External domains off** keeps every other domain readable as before (a sender's domain, an alert's execution link, prose).
- **Tests**: 17 fixtures in "Own domains of 30 Nov 2026"; two independent review rounds, their findings fixed.

## 1.15.16 (28 Nov 2026), the privacy page covers the lite extension, site only

Built by the promotion chat at Naor's request (`releases/1.15.16/NOTES.md`). The app and the engine are unchanged apart from the version.

- **Privacy policy**: a section on the Chrome extension (the selected text only, no network request, session storage cleared when the browser closes), for the Web Store review; usage statistics are the web app's only.
- **Tests**: `tests/site.test.js` lets the privacy page name the extension and checks what it says (46/46); no other page offers it and no file links to the store yet.

## Extension (lite) 1.0.0 (28 Nov 2026), right-click Sanitize & copy and a small popup, no site change

Built by the promotion chat at Naor's request (`src/extension-lite/README.md`). A new, small Chrome extension, not the retired one (`src/extension/` stays frozen): it holds no engine of its own. `tools/build-extension-lite.js` copies the site's `engine.js` and takes the page's Restore functions and header parts into `restore.js`; rebuild after every site release.

- **Right-click "Sanitize selection and copy"** (or Alt+Shift+S): the selection, line breaks kept, sanitized with the engine's default options and copied with the site's AI prompt header and signature; a ✓ on the toolbar icon.
- **Popup**: Sanitize and Restore for this browser session's tokens, New case, a link to the full app; up to 400 lines at a time.
- **No network request**: no analytics, no license, no account. The token map stays in memory in the offscreen document until the browser closes.
- **Tests**: `tests/extension-lite.test.js`, 21/21, a new step of `run-all.js`: the popup's output and copied text are the site's, byte for byte.
- **Not yet in the Web Store**: Naor uploads `releases/extension-lite-1.0.0/data-sanitizer-lite-1.0.0.zip`; the listing text and the store screenshots are in the release folder. The site does not offer it yet (`tests/site.test.js` still guards that); link it once it is approved.

## 1.15.15 (28 Nov 2026), 7 more Pro days for an email when the trial ends; a calmer first visit

Built by the promotion chat at Naor's request (`releases/1.15.15/NOTES.md`). No change to token formats, the output header, a public interface or the engine.

- **The extra week**: when the trial has ended (no license), the trial-ended note, the Upgrade dialog and the daily-limit text offer 7 more days of Pro for an email, once. Only the email, a source and a time go to the trial's Formspree form, never log text. `sanitizer_trial_v1` gains `ext`. A new event `trial_extend`, no property. The privacy policy says so.
- **A calmer first visit**: no tour, rotating tip or selection toast on a first visit; a "New here? Take the 30-second tour" link in the empty screen; tips from the next visit. The install / bookmark nudge waits 6 hours after the trial started.
- **Tests**: `tests/trial-extend.test.js`, 33/33, a new step of `run-all.js`.

## 1.15.14 (28 Nov 2026), three SOC pages and a SOC home page title, site only

Built by the promotion chat at Naor's request (`releases/1.15.14/NOTES.md`). A site release: the app and the engine are unchanged apart from the version.

- **Three pages for SOC and IR analysts**, each with a made-up alert and the real 1.15.13 engine output on it: a Sentinel / Defender XDR incident (`blog/sentinel-defender-alert-ai.html`), a CrowdStrike Falcon detection (`blog/crowdstrike-detection-ai.html`) and Entra ID sign-in rows (`blog/entra-signin-logs-ai.html`).
- **Home page**: the title, the description, the Open Graph and Twitter text and the hero's kicker speak to SOC analysts. The headline and the FAQ are unchanged.
- **Blog index and sitemap**: the new pages listed first and added.
- **Found while writing**: a Log Analytics workspace name after `Workspace:` stays readable (docs/STATUS.md, gaps table).

## 1.15.13 (27 Nov 2026), bundle code, Restore and the token grammar, query constants, the gaps of 25-26 Nov

The request of 26 Nov 2026, items 3, 4, 2 and 5 in its order (`releases/1.15.13/NOTES.md`). Item 1 (one case per ticket) is the next update. An engine release: no token-format, output-header, public-interface, storage, network or billing change.

- **The bundle code stays readable**: `cfc-ab12cd` after `Bundle:` in a bundle's first line was a HOST token; now it stays as written (never when a domain or an address is glued to it).
- **Restore and the token grammar**: Restore of a sanitized bundle already gave every value back and changed nothing else; now locked by a test. The token grammar (one regular expression, a made-up example per prefix) was written up as a separate spec for integrations.
- **Query code**: a Windows device setup or interface class GUID under its own key (`action_device_class_guid = "36fc9e60-…"`) stays, so the query still runs; the query's values are still tokens. The other query shapes did not reproduce (guards).
- **Leaks closed**: bare Israeli mobiles (`0541234567`) and every bare landline on a line that names a phone, in English or Hebrew, never an id after its label, after `=` or in a link; a first name in quotes after a verb of contact (`call "Dana"`); an address with `&` or `&amp;`; CrowdStrike's `aid` written with a space; `Login domain EXAMPLECORP`; an IPv4 address glued to words in prose (`from<internal IP>to`); the customer's name as a folder of a file path.
- **Wrong type**: a compiler's error code (`error CS0103:`) is no longer an ADDRESS or a HOST; a French postal box `CS 4567` still is an address.
- **Tests**: a new fixture group (36 cases, 21 fail on 1.15.12); `tests/huge-paste.test.js` carries the new piece of engine state. Byte-identical baseline: no corpus output changed; 3 recorded fixture outputs changed, all intended. Benchmark: no score moved.
- **Independent review**: four rounds by a separate agent: 16, 9, 6 findings and a confirmation; every leak and regression fixed with a case, one round-2 fix undone in round 3; what is left is listed in the NOTES.

## 1.15.12 (27 Nov 2026), indicators readable and consistent, the gaps of 27 Nov 2026, the raw-bundle marker

Three briefs (`releases/1.15.12/NOTES.md`): an IOC brief with its 17-row gap list, and a raw-marker brief. Naor's answers of 27 Nov 2026: "External domains" stays on by default; with it off, a domain shown readable stays readable in the case. An engine release: no token-format, output-header, public-interface, storage, network or billing change.

- **Malware and detection names stay whole**: `Trojan:Win32/Examplebot.AI!ml` no longer becomes `Trojan:Win32/DOMAIN_05!ml`; Defender's, ESET's, Kaspersky's and the dotted vendor forms are shielded, never an address, an account or host field's value, or a host in capitals.
- **External domains off, one value, one treatment**: a domain readable in one paste stays readable in the case's later pastes, though a later paste holds an account that is a word of it; a later label of the customer's own (UPN, account domain, host, NetBIOS name, tenant, a labelled organization), an earlier token or the Watch List still make it a token. In memory only.
- **Leaks closed**: a defanged Cortex XDR, SentinelOne or Splunk Cloud console link's tenant; an 8.3 short profile name; a OneDrive folder's organization (Windows and macOS); paths and hosts inside a UTF-16 `-EncodedCommand`; the customer's name as a path segment of a link (defanged too); the organization glued into a group's name; coordinates in a map link.
- **Wrong type**: an Azure workspace, storage account or key vault in a portal link is CLOUD, as in the plain path (a VM stays HOST).
- **Raw-bundle marker**: a `=== RAW BUNDLE: … ===` first line is dropped from the output; anywhere else it stays.
- **Not reproduced** (guards): GUID types, one account's two token families, two accounts on one token, a partial display name, Exchange operations, UNC and exception-list hosts, signatures, an app registration, an alert word and `v1.0`, an Entities JSON, a sender IP.
- **Tests**: fixture group "Gaps of 27 Nov 2026" (64 cases); `tests/huge-paste.test.js` carries the two new pieces of engine state. Byte-identical baseline: 730 corpus runs changed (a workspace CLOUD, a SECRET's padding inside its token, and the token numbers they shift). Benchmark: CLOUD type 60 % → 100 %, nothing dropped.
- **Independent review**: three rounds by a separate agent: 15, 13 and 6 findings; every leak and regression fixed with a case; what is left is listed in the NOTES.
- **Questions for Naor** (two, in the NOTES and docs/ROADMAP.md): `%2C` as a token separator (a token-format change), and a customer named like a vendor's brand.

## 1.15.11 (24 Nov 2026), Naor's answers to the questions of 1.15.10

Naor's four answers of 24 Nov 2026 (`releases/1.15.11/NOTES.md`): a brand alone without the customer's domain stays readable and a JSON incident number stays a string (both kept as built); the two others built here. No token-format, output-header, public-interface, storage, network or billing change.

- **A Zendesk ticket number always stays readable**, also when it equals an incident number of the paste: never swept after a ticket or Zendesk label (with or without punctuation, each number of a list), after a Zendesk status title (`Pending Incident #4711`), or in a Zendesk ticket table's ID column (tab, comma or markdown, any column position, any length). The incident keeps its ID_REF in its own contexts.
- **An Azure resource group is CLOUD in an encoded ARM id as in a plain path** (it was HOST there): one value, one token. A group named with a protected word or a number alone keeps a host's token, so it is never swept into prose.
- **Restore mode restores a token right after `%2F`** (an encoded portal link came back with its tokens in it; found by the independent review, the same in 1.15.10).
- **Tests**: fixture group "Naor's answers of 24 Nov 2026" (7 cases; the 4 from the answers fail on 1.15.10); `tests/huge-paste.test.js` compares Restore's two readings after `%2F`. Byte-identical baseline: no corpus output changed; 2 recorded fixture outputs changed (the resource group, intended). Benchmark: no score moved.
- **Independent review**: one round, 6 findings: a regression of the first build (a group named `Sentinel` or `4625` swept as CLOUD) fixed, four pre-existing gaps fixed (Restore after `%2F`, ticket labels with punctuation, Zendesk tables in other shapes, `Pending Incident #`), one left (a JSON-escaped portal link is not read as a link).

## 1.15.10 (24 Nov 2026), the gaps of 24 Nov 2026

The 26 "Sanitizer:" notes from daily use on 1.15.9, fixed in Naor's order: privacy leaks first, then wrong token types, inconsistent tokens and broken structure (`releases/1.15.10/NOTES.md`; the gaps table of `docs/STATUS.md`). An engine release: no token-format, output-header, public-interface, storage, network or billing change. Naor's answers of 24 Nov 2026 applied: the organization in an application's name is ORG (no new prefix), a job title stays readable, a Sentinel or Defender incident number is ID_REF everywhere and Zendesk ticket numbers stay readable.

- **Privacy leaks closed**: the organization of a portal header or a browser title (`Microsoft Defender | Contoso Pflege e.V.`), its Owner field and closing comment, and its brand where the paste shows it as the customer's; a Sentinel incident link's `%2F`-encoded ARM id; Sentinel's Entities list in every copy shape (name then type, glued `ltq9x2vbnmHost`, tab, plural header); a host named after a Watch List organization kept whole in host fields; an application's name with the organization; a sign-in location's town and district; a requester site (`Contoso Oslo IT`, `Contoso Service Desk`); an analyst's initials beside the name; other customers in a script body (customer lists, regex alternations, quoted lists, customers' folders); a profile folder with a space in it; a firewall's serial number (CLOUD); a WordPress site's folder and database; the Entra Connect sync account's server and suffix; Sentinel and Defender incident numbers in text, fields, lists and table columns.
- **Wrong token types**: a WindowsApps package's version and publisher id never another value's token; flattened audit columns (`Target1UserPrincipalName`) no SECRET, a group in a display-name column no NAME; `CompromisedEntity` after its label, on the next line, in a column, as a JSON key and glued to its value.
- **Consistent tokens**: `CORP\jdoe` and `jdoe@contoso.example` in one alert one USER token (two customer domains stay two accounts); a domain under a country ending (`.kr`, `.om`, `.ch`, `.at`…) or an Azure hosting suffix the same DOMAIN token bare and in a link; a host's FQDN under a DnsDomain of the case as `HOST_01.DOMAIN_01`.
- **Structure kept**: `co.kr`, `com.om` whole; `SECRET_01/GUID_01` where a secret and a GUID meet at a slash; a password with no closing quote, an escaped quote or JSON escapes one SECRET with the next lines and the JSON intact; a Watch List term inside a site's folder no longer turns the rest of the path into a SECRET.
- **Not reproduced** (guards): Entra Connect Sync as NAME, emptied account entities, a machine account against its device's token, an emptied firewall cell.
- **Tests**: fixture group "Gaps of 24 Nov 2026" (79 cases: 46 from the notes, 32 failing on 1.15.9, and 33 from the two review rounds); a paste cleanup near miss; the benchmark's generator expects a Palo Alto serial as CLOUD. Byte-identical baseline: 8 corpus outputs changed (a Watch List term inside an Azure resource group's name no longer turns the rest of the path into a SECRET), the rest of the corpus identical (a flag of the case's AD domains in memory), and the recorded fixture outputs the release meant to change. Benchmark: no score dropped; rises recorded.
- **Independent review**: two rounds by a separate agent on synthetic text: 23 findings in round 1 and 19 in round 2 (on the fixes); each fixed with a test, except the shapes 1.15.9 shares (listed in the NOTES).
- **Questions for Naor** (four, in the NOTES and docs/ROADMAP.md): a brand alone with no domain of the customer in the paste, a Zendesk ticket number equal to an incident number, the resource group of an encoded ARM id (HOST) against a plain one (CLOUD), a JSON incident number restored as a string.

## 1.15.9 (23 Nov 2026), the gaps of 9 to 23 Nov 2026

Two weeks of "Sanitizer:" notes from daily use (builds 1.15.0 to 1.15.8), grouped by Naor and fixed in his order: privacy leaks first, then wrong or inconsistent tokens, then broken structure (`releases/1.15.9/NOTES.md`; the gaps table of `docs/STATUS.md`). An engine release; the paste cleanup's note names one new kind. No token-format, output-header, storage, network or billing change.

- **One cause behind several notes**: line breaks written as literal `\n` (an export, a ticket API's text). `tshaked\nHost: …` was `DOMAIN\user` with the n swallowed, so a word or an executable before a `\n` became DOMAIN and the label after it USER. The paste cleanup now reads such `\n`, `\r\n` and `\t` as line breaks and tabs for the engine's reading; the output keeps the paste's `\n`; a path's folder, `CONTOSO\nsmith` and a JSON string's own escapes stay.
- **Privacy leaks closed**: a ticket work note's author line (`2026-11-12 09:14 - Name (Work notes)`); every name of a viewing or viewers list; the bare handle of a `DOMAIN\user` account alone (a process row's brackets, a tag, a list after `Logged on users:`) and a person's account in brackets (`Name (handle)`, linked); greetings in Hebrew, Danish, Dutch and others, names with ø, æ and å; `Managed by <Org>`; a signature's company line and a pipe-separated signature; the quoted values of KQL, XQL and Lucene filters and a tenant's name in a script; a device named after its owner (`tshaked-mbp`); agent, host and endpoint id hashes and the PUID (GUID); a postal address in a signature or a footer (ADDRESS and ZIP on default settings, as a French address); a tenant in front of a SaaS suffix (SharePoint, OneDrive, Okta, Atlassian, Salesforce, Slack, Zendesk…) and the UPN in a OneDrive personal path; a storage account or a key vault after its label (CLOUD).
- **Wrong token types**: a OneDrive or SharePoint sharing link keeps its shape (UPN USER, sharing id SECRET, the rest readable); Dropbox, WeTransfer and Google Drive links are public links; a Signer, Publisher or certificate issuer field's vendor stays readable; an internet message id is one GUID token inside its brackets.
- **Not reproduced** (the gaps table lists the shapes tried): executable, product and form words as tokens, share ids as HOST, task paths, GUIDs as NAME or HOST, seconds as SECRET, a Privileges field, the same host or incident id as two tokens, drifting tokens between pastes, cut paths, quotes, JSON and user agents, shifted columns, truncated roles; each needs a Report a miss block. "[object Object]" is the source export's.
- **Tests**: fixture group "Gaps of 9 to 23 Nov 2026" (31 cases, 21 fail on 1.15.8); three paste cleanup rules and two near misses; a seventh paste cleanup benchmark shape ("tidy: escaped export", 140 pastes in the part). Byte-identical baseline: no corpus output changed, 3 recorded fixture outputs changed (intended), 34 new calls. Benchmark: no score dropped; rises recorded.
- **Questions for Naor** (five, in the NOTES and docs/ROADMAP.md): the readable RID of a SID, one domain as several DOMAIN tokens (`mail.`, `vpn.`), the signature address on default settings, a service principal's display name, the Hebrew greeting.

## 1.15.8 (11 Nov 2026), formats beyond Microsoft and the round trip in one screen (releases R19 and R20)

Releases R19 and R20 of `docs/ROADMAP.md`, shipped as one release (Naor's decision of 11 Nov 2026, 20:34), built the same night by two agents in sequence: R19 (the engine), then R20 (the page), and rebuilt at the same version on 12 Nov 2026 after its independent review (below). Naor deploys each release as soon as it is built. No change to token formats, the output header, the engine settings or any other public interface, storage, the network or billing. Details: `releases/1.15.8/NOTES.md`.

- **R19, formats beyond Microsoft** (the engine; Naor's direction of 10 Nov 2026: key names and layouts any user of each tool sees, never one organization's): a fifth benchmark part, "General formats" (380 synthetic pastes, 19 shapes: Splunk CSV and JSON, CrowdStrike Falcon, AWS CloudTrail, Azure activity logs, Google Cloud audit logs, Okta, Google Workspace, Elastic ECS, Palo Alto, FortiGate, syslog RFC 3164 and 5424, CEF, LEEF 1.0 and 2.0, Linux auth.log, web access logs, Windows events as XML and CSV, Kubernetes audit), scored on 1.15.7 first (USER 92.8%, HOST 91.0%, DOMAIN 86.2%, GUID 78.8% recall; SECRET precision 73.5%), then fixed through the field dictionary and the existing detectors (CEF `sntdom`/`dntdom`, Falcon `MachineDomain`, `SensorId`, `customerIDString`, FortiGate `devname`/`srcname`/`devid`, LEEF `identNetBios` and its caret, a W3C log's `#Fields:` line, RFC 5424's host, Splunk's `host`/`dest`, JSON keys named by their path such as `user.name`, an AWS assumed role's session as USER, a Compute Engine instance as HOST, `DOMAIN\user` in an account column, Linux account phrases; false positives removed: cloud regions and zones, a Google type URL, a `.domain` key, four security vendors' consoles, a Windows path in JSON as a UNC host, a PAM tag as a password, a millisecond time or a 64-bit id as a card, a firewall's direction): 100% recall in every category of the part, HOST, DOMAIN and SECRET precision 100%, every other benchmark row identical.
- **Two leftover leaks fixed** (R19 part): `User: Grace Baker logged on` is one NAME token (`USER_01 Baker` before; the gaps row of 11 Nov 2026); a date-stamped value after `Source:`, `Target:` or `Destination:` is HOST when what follows its date head is host-shaped ("For Naor" 8 of 1.15.7, answered).
- **R20, the round trip in one screen** (the page): an "AI reply" bar under the two panes in Sanitize mode; opened, the AI's answer on the left and the same answer restored on the right for the open case, with Restore mode's own matching, each restored value marked. A word shaped like a token that is not a token of this case is marked and not restored, with a note that the AI may have invented it; a one-way token is kept. Copy gives the restored text as Restore's Copy does; Download is `REAL-DATA-restored-…`. The restored text is kept nowhere but on screen; the reply (tokens only) moves with the case's text in the tab's memory; Clear (with Undo) and Reset empty it; the Restore guard applies. A long reply is restored in slices without a freeze (at most 0.8 s without input at 20 MB, where Restore mode blocks 6.9 s). Restore mode unchanged; Copy's hint in Sanitize mode now points at the area.
- **Tests**: fixture groups "R19 formats beyond Microsoft" (16) and "R19 leftover leaks" (4); the benchmark's general formats part (58 new gated scores, `--part`); `tests/reply.test.js` (74 checks, a new run-all step). Byte-identical baseline: 1 recorded fixture output changed (an assumed role's session, now USER) and 21 new calls, re-recorded in the R19 part; nothing changed by R20.
- **Independent review** (12 Nov 2026, one round, synthetic text only; every finding fixed with a test that fails on the first build): values 1.15.7 masked that the first build showed: a customer's tenant under a security vendor's domain (an XSIAM or Cortex tenant under `paloaltonetworks.com`, any label under `fortinet.com` or `crowdstrike.com`: the four domains had been made public as suffixes; now only the vendors' own consoles and sites are public), a Falcon console link's sensor and customer ids (now GUID tokens), a UNC host after a label's colon (`Object Name:\\nas07\backup`), a password that starts with a PAM word and a bracket (`Password: session)…`), a domain written as a JSON key ending in `.domain`, and a Luhn number under a card label that no issuer uses. In the AI reply area: a reply that lost its line breaks now gets Restore mode's paragraph breaks, so its text and Copy are Restore mode's; finding where a long reply's slices end no longer reads back to the text's start (about 0.5 s at 20 MB on one line). Also, the same in 1.15.7: `User:` or `Account:` before a name with a particle, a hyphenated first name or a time after it is one NAME token; public field names of the same tools that the benchmark's generator does not write (the Common Information Model's `src_user`, `dest_user` and NT domains, FortiGate's `dstname`, Palo Alto's `srcuser`/`dstuser` with no domain, Elastic's `user.target.name` and kin, sshd's "Disconnected from user"). Fixture group "1.15.8 independent review" (9 cases), 3 new checks in `tests/reply.test.js` (77); the byte-identical baseline and the benchmark unchanged by the fixes (10 new fixture calls recorded). One question added (13: a plain-word account under a JSON `user` key).
- **Questions for Naor**: thirteen, in the NOTES (R19: an assumed role's session as USER, the `Source:` date-stamped rule, the vendor consoles, the card issuer rule, JSON `host`/`dest` keys, `DOMAIN\user` after a label; R20: the area closed on load, the attribution line on Copy, Reset emptying the reply, the Copy hint, Restore mode's warning, a Formatted view; the review: a plain-word account under a JSON `user` key).

## 1.15.7 (11 Nov 2026), a quality meter from real use (release R18)

Release R18 of `docs/ROADMAP.md`: first a false positive from Naor's Report a miss of 11 Nov 2026 and what Report a miss names as the cause (items 0 and 0b), then a quality meter that counts on this browser how often the analyst corrects the engine (items 1 to 3; counts only, never a value or a piece of text, approved by Naor on 10 Nov 2026). Built on 11 Nov 2026 and rebuilt at the same version after its independent review (below); Naor deploys each release as soon as it is built. Details: `releases/1.15.7/NOTES.md`.

- **A date-stamped label is no host by its shape** (item 0): `2023-05-05-kestrel-lantern-1` (synthetic), a value that starts with a date head (`2023-05-05-`, `2023-5-5-`, `20230505-`) and goes on with more parts, stays readable; 1.15.6 masked it as HOST with no Watch List. A role-code name or an asset tag after the head is still a host inside it (`2023-05-05-HOST_01`), as in 1.15.6. Still a host in a host field, a host column, after a label or word that names a machine (`Host:`, `host=`, `dhost=`, `Server Name:`, `Hosts:`, `VM:`, "the host"…), in a list after one, before its IP in brackets, and with the Watch List.
- **Report a miss names what masks the value now** (item 0b): its "Detector or field" line and first line name what masks the look-alike when the example runs with no rule of the analyst, and the case row's category only as "first masked as" when it differs; a token that came from the analyst's own rule and does not reproduce says so (block, panel, tray) instead of "the look-alike changed the outcome". The look-alike of a date-stamped label keeps a valid date head of its form.
- **The quality meter** (items 1 to 3): per paste, values masked by hand, Mask everywhere, re-tags, Keep original (and Unmask), reports and the banner's finds, by category; stored as the day and numbers only (`sanitizer_quality_v1`), only with "Remember on this browser", cleared by Clear history; a small "misses/paste" figure in the header over the last 30 pastes with its trend, a click for the detail by kind, category and week; nothing is sent.
- **Tests**: the fixture group "R18 date-stamped labels" (7 cases), a benchmark decoy (75/75; 0/75 with the 1.15.6 engine), `tests/report-miss.test.js` part 11, `tests/quality-meter.test.js` (a new run-all step). Byte-identical baseline: no output changed, 7 new fixture calls recorded. Every other benchmark row identical.
- **Found on the way, not fixed**: `User: Grace Baker logged on` gives `USER_01 Baker` (1.15.6 too); in the gaps table.
- **Independent review (11 Nov 2026), one round, its findings fixed, each with a test:** as first built, a role-code host or an asset tag after a date head was readable, so a host the paste tokenizes was readable inside a dump or triage file's name (`2023-05-05-ws-fin-07.dmp`; masked in 1.15.6); a date-stamped host after `Server Name:`, a plural (`Hosts:`, "the hosts"), `VM:`, `Asset:`, `Node`, `Agent`, `Instance`, `Sensor`, `Client`, `src=`/`dst=`, in a list after one or a host field, or before its IP in brackets was readable (masked in 1.15.6); Report a miss said "the look-alike changed the outcome" for a token an earlier paste of the case gave and for a host name pattern, and "a rule of the analyst" for a Watch List term that is gone: it now reads the cause on the example's real lines in the tab's memory (the look-alike, a rule of the analyst, or this case); Clear history in one tab was undone by another open tab's next paste (the meter's counts); the deploy status of 1.15.7 in the docs. Fixtures 10 in "R18 date-stamped labels", `tests/report-miss.test.js` part 12, `tests/quality-meter.test.js` part 7. Benchmark and byte-identical baseline unchanged (4 fixture calls new).

## 1.15.6 (10 Nov 2026), paste cleanup inside the site (release R17)

Release R17 of `docs/ROADMAP.md`: before the passes, the engine reads a tidied copy of a paste copied from a web page, and the output keeps the paste's own text and layout outside the tokens. Sources are read by traits any user of the tool has (ticket systems in general, the Microsoft Defender, Entra and Sentinel portals, Cortex XSIAM, mail, plain logs), never one organization's page (Naor's direction of 10 Nov 2026). No token-format, output-header, storage, network or billing change. Built, not deployed; independent review done on 11 Nov 2026 (below), the build remade at the same version.

- **The paste cleanup** (`tidyPaste()`, `tidyProject()`; the passes are now `sanitizePipeline()`): menu words and message times glued to a name at the end of a line are unglued (`Dana BrennerInternal note`, `Dana Brenner10 Nov 2026, 09:12`); labels glued to their values (`Device nameWS-FIN-07`, `UserCONTOSO\jroe`) or on lines of their own (a portal's side panel) are read as fields; a lost line break between fields (`Host Name: ws-fin-07Public IP: …`, mail headers) or after a glued sentence (an address before `.Thanks`) is restored; a format character inside a value is dropped from the reading. Keys written in one word, `Key:Value` lists, products, versions, JSON, tables and long log lines stay as they are. The tokens are laid back over the paste as pasted; where one would touch a glued word, one space between them (`Device name HOST_01`, `NAME_01 10 Nov 2026`), the only character the output adds. When the tokens cannot be laid over the paste, the paste is read as it is, as in 1.15.5.
- **A note over the input** (`#tidyNote`): what was recognized and what was tidied, by kind; nothing when nothing was tidied, in Restore mode, after Clear. In the tab only.
- **Format characters inside a value** are now inside its token (1.15.0 to 1.15.5 wrote them after it), and values with one inside are masked (`User: jr`+U+200B+`oe` was readable). 3 recorded fixture outputs changed (the invisible character only).
- **Fix: `User: Grace Baker`** (also `Account:`, `Primary user:`) is one NAME token; 1.15.5 gave `USER_01 Baker`, the surname readable.
- **Benchmark**: a fourth part, the paste cleanup (120 page copies in 6 shapes, `tidy.` scores): NAME recall 48.5% → 95.9%, USER 30.0% → 76.4%, EMAIL 90.0% → 100%, HOST 72.1% → 94.6%, the customer's IP 0% → 100%. Every other row identical. The scorer's alignment allows the one added space.
- **Tests**: `tests/paste-cleanup.test.js` (a step of run-all), the fixture group "R17 paste cleanup" (13 cases), a structured clone in `tests/engine-node.js`, `tests/docs.test.js` and `tests/timing.test.js` read `sanitizePipeline()`. The byte-identical baseline re-recorded: every corpus output identical, 3 fixture calls changed (format characters), the R17 fixtures new.
- **Independent review (11 Nov 2026), its findings fixed:** a glued sentence inside a JSON string, a CSV, semicolon or table row (and in a line over 600 characters) got a line break in the reading that broke the whole object or row, so its account and host, masked in 1.15.5, were readable: no sentence break there now; a value whose end looks like a time or a date was cut (`Password: Qwerty12:34` gave `SECRET_01 12:34`, `Host: Fileserver10:02` readable): only a line that is a name of two to four words is an author glued to a time now; `User: Dana Brenner (dbrenner@…)` (and `<…>`, a pipe, a comma, a semicolon, a full stop after the name) still left the surname readable: one NAME token now; the note no longer stays over an earlier copy put back with ◀. Four fixtures (the group "R17 paste cleanup" has 17) and eleven checks in `tests/paste-cleanup.test.js` (72); the benchmark identical; the byte-identical baseline identical, the new fixture calls recorded.

## 1.15.5 (10 Nov 2026), one resolver, behind a switch that is off (release R15)

Release R15 of `docs/ROADMAP.md`: detectors propose spans and one resolver chooses, instead of passes replacing text in turn. Built behind an engine-internal switch, OFF by default, because Naor reviews the result before it becomes the default (R15 item 4): users see nothing of the resolver, and the page never turns the switch on. Six leaks of the default engine are fixed in the default engine (below), two found by the comparison and four by the independent review, the only change users see; the benchmark's main part is the one of 1.15.4 row by row. The switch is no engine setting, nothing stores it and nothing shows it; the tests and the benchmark turn it on in Node. No token-format, output-header, storage, network or billing change. Version 1.15.5, not 2.0.0: 2.0.0 is left for the release that makes the resolver the default. Built in the night run of 10 Nov, not yet deployed; independent review rounds 1 and 2 done, their findings fixed (below).

- **Default-engine fix: an ARN's AWS account id.** It gets its CLOUD token whatever follows it. An ARN whose resource a field had already tokenized (`"userName":"svc-scan"` then `arn:aws:iam::<account>:user/svc-scan`, a learned host as a Lambda function or EC2 instance) or that ends with a bare principal (`:root`) kept its 12-digit account readable: 71 of 124 ARNs in the baseline corpus's large log. An AWS-managed policy (`arn:aws:iam::aws:…`) and other numbers stay as written.
- **Default-engine fix: non-ASCII letters in an account.** `CONT\lucía.peretz` is `DOMAIN_01\USER_01` (it stayed readable whole), a key=value `FABR\ångström` is split like an ASCII account, and a profile folder `C:\Users\Zoë\` is the account; accented folders in a path, a mutex and a registry key stay as written. The byte-identical baseline was re-recorded for these two fixes: 3 of 2,251 corpus outputs changed (the large log under three settings), every recorded fixture call identical.
- **Default-engine fix (review): non-ASCII letters in an address.** `lucía.peretz@cont.example` is one `USER` token (it was `lucíUSER_01`, its start readable), the same as its account `CONT\lucía.peretz`; Greek and Cyrillic local parts too; an accented word before an address stays a word. A Hebrew prefix glued to an address, with or without a hyphen or maqaf (`ל-jroe@…`), stays outside its token, as in 1.15.4 (review round 2: round 1 had given it a token of its own).
- **Default-engine fix (review): a JSON escape is never `DOMAIN\user`.** Inside a JSON string, `note\nPassword=…` kept its label (it was `DOMAIN_01\USER_01=…`, the password still one-way) and the JSON stays valid; `\t`, `\r` and `\u` stay as written. Under a key the field dictionary types as an account or a user, a one-backslash `DOMAIN\user` (`{"Account":"CONT\nadia"}`) is still the account, one USER token, the JSON valid (review round 2: prefer tokenizing).
- **Default-engine fix (review round 2): an accented account's bare form.** With `lucía.peretz@cont.example` in the paste, a bare `lucía.peretz` in prose is the person's NAME token, as `lucia.peretz` is (it stayed readable). No corpus output changed in round 2.
- **Default-engine fix (review): a card after another number.** `Amount 7 4111 1111 1111 1111` is `Amount 7 CARD_01` (the card stayed readable): the longest grouped, Luhn-valid card whatever digit stands before it, also right after a SID or a GUID; a longer number with the same grouping, an IBAN and digits inside a GUID or a SID stay as before. The byte-identical baseline was re-recorded for these three: 6 outputs changed (one input with an accented address, under four settings and two sequential runs) and the mapping of 316 later sequential runs by that one entry; every recorded fixture call identical.
- **A test that failed now and then**: `tests/known-gaps.test.js` waited for the encrypted History with an async predicate that Playwright did not await; it now polls for the state its checks read (10 of 10 runs pass).
- **The resolver** (with the switch on), for the passes from the learned values (1.6) to IPv6 (19): each detector proposes spans on the same text with its own pattern and checks, run dry (nothing is minted, and the plan checks that on every run); one resolver chooses non-overlapping spans: a one-way secret first, then the longest, then context and structure over shape, then the old order, a secret's label proposed with its value; an address and a dotted name only guards, never hiding an identifier inside them; a span that is one part of a winner's structure (the user of `DOMAIN\user`) chosen with it; then the passes run in their order and mint, each winner of a later pass held from every earlier pass.
- **Old order bugs it removes** (with the switch on; each a fixture that fails with the switch off): a learned name inside a password left part of it restorable and the rest readable; a learned host named like a GUID's group broke the GUID; a learned organization inside an Azure resource group's name mangled its path, with a piece one-way (and a learned resource name hid an ARN, now fixed with the switch off too); a MAC token inside an IPv6 address; a device id's digits were listed for review as an ID number; `DOMAIN\user` took a secret's label after a literal `\n` in plain text; a SID whose sub-authorities look like an SSN gave an `SSN` token inside the SID. A card right after a SID or a GUID and an address starting with an accented letter, which the resolver fixed first, are now fixed with the switch off too. The two the roadmap names (the card rule before SIDs, learned values inside emails) pass both ways: their old fixes are in place.
- **Independent review, round 1**: besides the three default fixes above, the secret's label and the guards (switch on only), the switch out of the engine state so an undo point never holds it, and a new order part of the benchmark (8 shapes, 160 pastes, 34 gated scores, with a baseline of its own for the switch on) that each of 9 sabotaged resolvers fails; round 2 added two fixtures so that the quick resolver test alone catches each of them too.
- **Both ways, measured**: every fixture (892 in Node, 922 in the page) and every row of the benchmark's main part pass with the switch on, and every score of its order part is 100% with it on (GUID 75%, SID type 0%, IOC IP decoys 0/20 with it off); on the byte-identical corpus 2,225 of 2,243 Node runs are identical, 15 differ only in the review queue's kept numbers and 3 only in token numbers; a paste takes 1.17 to 1.45 times as long with the switch on depending on its kind (1 MB, measured by the review; 20 MB mixed: 46 s off, 56 s on, in Node).
- **Not yet the default**: the bar of R15 item 3 is met on fixtures, Fixture 2 and the benchmark, but not on speed, and the passes before 1.6 and from 14 to 16 take no part yet (the Watch List, the links, the command-line passwords, the field readers, the person and place passes); `applyPersonNames()`, `linkIdentityHandles()` and `domainAliasToken()` are not replaced. The questions for Naor are in `releases/1.15.5/NOTES.md`.

## 1.15.4 (10 Nov 2026), huge pastes without a freeze (release R13d)

Release R13d of `docs/ROADMAP.md`, Naor's request of 9 Nov 2026 (a very large paste made the page hiccup, or Chrome offer to "Wait"), approved with its progress indicator and Cancel. No change in what is masked: the byte-identical baseline passes as it is, the benchmark is the one of 1.15.3 row by row, and the engine in its Web Worker gives the page's bytes and mapping on the whole baseline corpus. No token-format, output-header, storage, network or billing change: the worker runs the same `engine.js`, from the same origin. Built in the night run of 10 Nov, not yet deployed; independent review rounds 1 and 2 done and their seven findings fixed.

- **Measured first**: a timing harness (`tests/timing.test.js --measure`) on synthetic pastes of 1, 5 and 20 MB in the shapes Naor pastes. Before: the page blocked for 3.4 s, 16 s and 77 s in one stretch; after: 0.37 s, 1.8 s and 6.7 s. Restore of the 20 MB output: 116 s before, 13 s after.
- **The engine in a Web Worker** for a big paste (over 200,000 characters or 2,000 lines) and a large file: the page stays responsive, the overlay shows the share done and Cancel (or Esc), and Cancel changes nothing. Where a worker cannot start (a `file://` copy, an old browser), the page runs the engine itself, as before.
- **The slow paths**, each read in one pass with the old result: Restore (a 1 MB user export's output: 119 s in Node, now 0.4 s), the names glued to a ticket status word (146 s of a 20 MB paste), the review gutter's kept numbers, one leak scan per run instead of two, the mapping table's sort.
- **Drawn in steps** after a run in the worker: the output first, then the checks.
- **Review round 1**: a big paste is no longer thrown away when the case is saved for the first time during its run, and a result not used keeps its message up; Clear, Reset, + New case, opening or deleting a case and Clear history drop the worker and the case it held; a file chosen during a run is not opened beside it; the page's own re-runs of a big paste (Mask everywhere, Redact all, a re-tag, Mask it) run in the worker too (Mask everywhere on 5 MB: a 9.4 s block, now 0.6 s); every piece of engine state is tested through the worker.
- **Review round 2**: an action that changes the case and re-runs a big paste (a re-tag, Remove, Mask everywhere, Mask it, Redact all, a Watch List change) is all or nothing: Cancel undoes it and says nothing changed (before, Esc during a re-tag's re-run left a token with no row); a re-run asked for during a run is refused as busy.
- **Tests**: `tests/huge-paste.test.js` (the worker against the page on the corpus, the one-pass readings against the old ones, Cancel, the fallbacks) and the timing gate, two new steps of `run-all`.

## 1.15.3 (9 Nov 2026), daily use and report a miss (release R13c)

Release R13c of `docs/ROADMAP.md`, Naor's request of 9 Nov 2026 with his decisions, one build. Page only: the engine is that of 1.15.2 (its stamped version aside), so the byte-identical baseline passes as it is and the benchmark is unchanged. No token-format, output-header, storage, network or billing change; the copy history and the reports tray live in the tab's memory only. Built in the night run of 9 Nov, not yet deployed; independent review rounds 1 to 3 done and their thirteen findings fixed.

- **N** starts a new case, exactly as + New case, outside text fields and dialogs; listed in the "?" dialog.
- **Every category in the menus**: the selection menu, the token menu, review mode and a new category picker offer every token category the engine mints and the Watch List accepts, the common ones first (Name, User, Host, Org, Domain, IP, Place) and the rest behind More; Secret, Card, SSN and IBAN ask before the value goes into the Watch List.
- **Re-tag where you look**: a picker on each row of the Mapping tab and in the token card; right-click on a token opens the token menu.
- **Back through a case's copies**: every Copy records a step; ◀ ▶ with "3 of 7" puts a step back in the panes of its mode, and Copy copies it again; the last 20 per case, each case its own list.
- **Report a miss**: from the selection menu (a leak) or the token menu (a false positive, a wrong type, two tokens for one value), a ready "Sanitizer:" block with the version, the kind, the data type, the location, what the engine did and what was expected, the detector, the settings, whether it reproduces, and a synthetic example that keeps only common words, labels and structure, with every other word, every real value of the case and every number of four digits or more a look-alike of the same class (first names by list, made-up names, everyday words, Hebrew, host patterns, ticket prefixes and digit counts, defanged links kept defanged, reserved domain names only, internal IPs as `${ip4(…)}`, documentation IPs, checksums kept; one real value, one look-alike in every spelling). The example runs through the engine to say "Reproduces on 1.15.3: yes" or "no"; a guard refuses to copy a block that holds a real value of the case, a word of one, six digits of a real number or a word the tool neither knows nor made.
- **Reports tray** per case: a counter, Copy all (each block checked again), Remove.
- **Tests:** `tests/daily-use.test.js` (84) and `tests/report-miss.test.js` (176: 1,232 blocks checked by a second, stricter checker, a sabotaged look-alike refused, fourteen of today's misses reproduced, and the review's generator with recorded truth: 0 of 413 copyable blocks hold a value, none refused, 97.6% reproduce). **For Naor** (NOTES): ID ref in the menus needs the Watch List syntax to keep an underscore; confirm the one-way question in every menu; confirm reserved domain names only (overtaken by review round 1).
- **Independent review round 1** (five findings, all fixed): copyable blocks holding a value 108 of 330 before, 0 of 402 after; refused 72 of 402 before, 0 after; one look-alike per value in every spelling; ticket prefixes and defanged links kept; reserved names only and no `allow-real-looking` advice.
- **Independent review round 2** (five findings, all fixed): the field labels of ten languages stay, and a label still replaced is named as such in the Location line; dates are look-alike dates and numbers inside words look-alikes (T4821, KB, a dotted phone), read by the guard; capitalised common words that name a customer, a site or a place (Site: Harbor, the Beacon office) and a user's folder are look-alikes (0 of 40 kept per slot, 11 before; reproduction 239 to 238 of 278); two capitals are a look-alike unless known; a false positive reproduces only in its category.
- **Independent review round 3** (three findings, all fixed): every date form is shifted (`dd.mm.yy`, written months) and the guard checks dates (4 leaky blocks before, 0 after); a value the case knows, the names after a customer or site label included, is replaced wherever it stands even when it is a vocabulary word (customers kept 31 of 106 before, 0 after); `Event ID 4625` stays and the block is copyable.

## 1.15.2 (9 Nov 2026), token notes (release R13b)

Release R13b of `docs/ROADMAP.md`, approved by Naor on 8 Nov 2026 including the change to the copied output. The AI prompt header gains a "Token notes" part; the engine gains a read-only `tokenNotes()` and its pattern data and, from independent review round 1, a narrower domain fold (outputs change in token numbers only; the byte-identical and benchmark baselines re-recorded, every change read). No token-format, storage-key, network or billing change. Built in the night run of 9 Nov, not yet deployed; independent review round 1 done, its ten findings fixed (a lookalike note on the customer's own domains, a guard comparing spaces only, role words inside other words or beside device words and other scripts, any `DESKTOP-` name a default one, account kinds from any service or admin word, time growing with names times domains, the domain fold, benchmark cases written with the patterns); round 2 done, its two findings fixed (the round-1 fix hid the classic BEC lookalike, `LAPTOP-` and eight not a default name); round 3 done, its finding fixed (a character added or missing only against a customer name of six letters or more). All examples synthetic. Details in `releases/1.15.2/NOTES.md`.

- **Token notes in the AI prompt header**: between the instruction and the separator line, one `TOKEN: note` line per token of the output that a name pattern gives a hint, introduced as hints from name patterns ("they may be wrong, and they contain no real values"). Only with the header on and in Sanitize mode; with no hint the header is the one of 1.15.1, byte for byte; at most 200 lines.
- **The hints**: a host's role (domain controller, SQL, Exchange, file and ADFS server, certificate authority, web server, server, workstation, a Windows default name, Windows' 15-character shape `DESKTOP-` and seven or `LAPTOP-` and eight random characters, as a personal machine), only when no other word of the name says it is something else (a device, a service, an everyday word, another script); an account's conventional kind (`svc` first or last, `adm`/`admin` first or last beside a handle, shared mailbox, guest `#EXT#`, "of USER_nn" when the case holds the guest's own address); a domain or an address that resembles the customer's (one character changed, a word added, a hyphen added, another top-level domain, and one character added or missing as decided at Naor's request on 9 Nov 2026, against a name of six letters or more; never the letters; never on a domain a customer-domain label names, but always on the classic BEC sender: the employee's handle at a lookalike, whatever account shares it or a UPN shows); internal IPs in one /24. Read from the real values through the R13 entity groups, through an index (linear time); each pattern unambiguous or no note.
- **Never a real value**: a note holds only fixed phrases, tokens, the subnet size and a count; a note that would spell a real value of the case whole, compared on letters and digits only, is dropped (`SQL-SERVER` gets no "SQL server").
- **Domain folding** (review round 1): only the NetBIOS name, internal endings, the Entra tenant and a public domain labelled as the customer's share a DOMAIN token by their first label; an attacker's `contoso.co`, `contoso.com.login-verify.co` or `contoso.fabrikam.com` gets its own token instead of the customer's (in 1.15.1 they restored as the customer's domain), and an address there no longer merges into the employee's account. Same value, same token for a saved case. Corpus: 194 outputs changed, token numbers only, 0 readable characters.
- **Tests:** a fixture group "R13b token notes" (60 cases, each pattern both ways, 27 from the review rounds, 4 from that decision) and a check over every note of every fixture case; the copied header in the page (`tests/version.test.js` part 3b); the docs check of the phrase table; a timing guard for `tokenNotes()`; 21 sabotaged engines each fail a fixture or the benchmark. **Benchmark:** the generator carries each value's role (the texts unchanged), a notes part of 600 cases with near misses written apart from the patterns and BEC senders; notes right 100% (2,120 main set, 1,501 notes part), values with a role noted right 95.5% and 94.9%, notes with no real value 100%; every earlier score unchanged.
- **Decided at Naor's request** (9 Nov 2026, by the run's chat): one character added or missing is a lookalike kind; the phrasings beside "resembles DOMAIN_01" and the 200-line cap stay. **For Naor** (NOTES): a confirm of the narrower domain fold (the NetBIOS name and an unlabelled public domain are two tokens now). **Open question**: with no label, an attacker's `jroe` at `contoso.co` still joins `CONTOSO\jroe` (as in 1.15.1); R14's customer profiles were the planned answer.

## 1.15.1 (9 Nov 2026), one entity layer (release R13)

Release R13 of `docs/ROADMAP.md`. An engine release, measured by the benchmark (the byte-identical and benchmark baselines re-recorded, every change read); the page changes in Restore (`buildRestoreMap()` reads the engine's `restoreForms()`) and when it loads a mapping. No token-format, output-header, storage-key, network or billing change. Built in the night run of 9 Nov, not yet deployed; independent review rounds 1 and 2 done, their eight findings fixed (speed, a company's name capturing other values, one account on two tokens, Restore of a `DOMAIN\user` taken whole, a token given out earlier no longer restoring; a retired token handed out again, the suffix going into the token on a second paste, an encoded address restoring as the bare account). All examples synthetic. Details in `releases/1.15.1/NOTES.md`.

- **One token per entity** (Naor's principle of 9 Nov 2026): before a token is minted, `getToken()` asks whether the value is another spelling of an entity the case holds (`entityEntryFor()`, `entityKeyOf()`), and if so gives it that token. The groups are reachable from the mapping (`entityGroups()`, `entityOf()`), for R13b's token notes; nothing new is saved.
- **A company with and without its legal suffix** is one ORG token, and the suffix stays readable after it (`ORG_01 B.V.`), so both spellings restore. The value with its suffix is the key (category " (suffix readable)"), so the name alone joins the company only where it is the company (a company slot, prose in the same letter case not after a title or first name); a person-named or everyday-phrase company (`Fischer GmbH`, `Cloud Services Inc`) keeps its whole value; two suffixes of one company share its token on a distinctive name (`Adatum Corporation`, `Adatum Ltd`).
- **An address URL-encoded and plain, a guest UPN encoded and plain, one MAC with colons, dashes or dots, one IPv6 address compressed and full**: one token each (Restore gives back the plain address, and a MAC's first spelling).
- **`CONTOSO\jroe` and `jroe@contoso.example`**: the pair `DOMAIN_01\USER_02` restores as written, the domain in its own letter case, and the token alone as the address (`restoreForms()`, `noteDomainSpellings()`); Restore and the hover card agree. **A token once given out keeps restoring for the rest of the case**: a merge keeps the older token, and a retired token an earlier paste gave out keeps a row (" (earlier token)") whose value later pastes give the surviving token. A second paste of the same text gives the same output. `user=USER_01` in a link's query restores with the encoded address as written.
- **One account is one handle**: `h.moreau` and `hmoreau` are linked, never merged. **A first name or surname two people of a case share** gets its own token also across pastes, and never becomes the first person's canonical (`Clicked by: Hoffmann` restored for Mariana Hoffmann). `Display Name: Roe, Jane` is the same person as `Jane Roe`. **An older case's `name (IP)` rows** fold into the name's entity (`foldLegacyEntities()`), their old token still restoring.
- **Tests:** a fixture group "R13 one entity layer" (54 cases, 21 from the review rounds) and "R13 entity groups" (4); the Node fixtures run the Restore checks too, and `lateRoundTrip` restores earlier pastes after the last one; the benchmark judges a token inside a Restore pair by its part and gains a gated row, "Restore after the case's last paste"; a linearity timing guard for large files. **Benchmark:** ORG consistency 91.1% → 100%, EMAIL consistency 92.9% → 100%, ORG recall 88.4% → 88.7%, Restore token by token 12 wrong → 8 (99.9% → 100.0%), Restore after the case's last paste 99.1% → 100%, Restore exact 75.6% → 75.8%; no score dropped. Speed: the first build's fourteen-fold slowdown on large files is fixed (a 3 MB CSV about 7 s, 1.15.0 6.5 s).

## 1.15.0 (9 Nov 2026), one field dictionary for every format (release R12)

Release R12 of `docs/ROADMAP.md`, item 8 first. An engine release, measured by the benchmark (the byte-identical and benchmark baselines re-recorded, every change read); the page differs only by its version. No token-format, output-header, storage-key, network or billing change. Built in the night run of 9 Nov, not yet deployed; the independent review is pending. All examples synthetic. Details in `releases/1.15.0/NOTES.md`.

- **Invisible format characters** (U+200B to U+200D, the word joiner U+2060 the Defender portal puts after an entity link, U+FEFF, the soft hyphen U+00AD) are never part of a value or a mapping key: a value ends where one starts, and it stays in the output outside the token (`cutAtFormatChar()`, `formatSafeToken()`). `Source Host Name - PC07-ABCD (<IP>)` with a joiner is one host token and one IP token, the bare name the same host.
- **MDI alert labels written with " - "**: `User on source device`, `Source account`, `Target account` (USER); `Source device`, `Destination device`, `Target device`, `Source computer`, `Destination computer`, `Domain controller` (HOST).
- **One field dictionary**, `FIELD_DICTIONARY`: every key the engine reads a value by, in every format, with its type; every reader takes its keys from it (the derived lists are the same as before), and docs/ENGINE.md lists it as a table that `tests/docs.test.js` checks. New keys: Advanced Hunting's account and device columns, ticket columns (Opened By, Reporter, Submitter, Creator, Analyst, Recipient…), a token's family_name and preferred_username, a host entity's NetBiosName.
- **A structure layer** (`readStructure()`, `extractDictionaryFields()`, pass 1.51): JSON at any depth (also in a JSON string and in a CSV cell): entity objects by their type (a Sentinel incidents JSON's entity names, USER), person-or-account keys (`assignedTo`), a token's claims; every table of a paste, not only the first; markdown and HTML tables and two-column rows; XML `<Data Name="Hostname">`. It adds what the per-format readers miss; no rule was taken away.
- **The repros of 1.14.11:** an entity list with no entity numbers (a host with an IP note, then an account), `Name:jroe, Type:account`, a pipe glued before a label, a host in stars before its IP note, two labels in one IP note; and a Host row above labels the dictionary does not know (the labels were host tokens).
- **Benchmark:** HOST recall 94.4% → 96.6%, USER 97.3% → 97.5%, NAME 96.2% → 96.5%, files USER 82.5% → 100%, files NAME 96.6% → 100%; the generator's MDI and Defender shapes carry word joiners (the old engine scores HOST consistency 83.0% and IP_INT type 83.4% on them; 1.15.0 100%). The leak banner's recall 81.2% → 79.2%, because the engine now masks 56 values the banner used to list.
- **Tests:** a fixture group "R12 one field dictionary" (each format character, the MDI labels, the structure layer, the repros, tables and JSON that must stay); a docs check of the dictionary; sabotaged engine copies each fail a step.
- **Not in this release:** the command-line parts of items 5 and 6, a link inside a defanged SafeLinks wrapper, phone numbers a label does not vouch for (NOTES, "Not in this release").
- **Review round 1 (separate agent):** a structure-layer name now becomes a person so one person gets one NAME token (finding 1); a format character inside a value masks the whole value, not just the part before it (finding 2, the project rule wins); team, queue, tier and product values in the new columns stay readable (finding 3); a files performance regression in `redactHeaderBarMailboxes()` is gated to texts with a header bar (finding 4, 33.9 s → 0.35 s); `;`-separated and `Type`-first entity lists and a joiner before an MDI label's dash are read (finding 5); four structure sabotages now fail the benchmark via a new `structure-only` generator shape (finding 6). The baseline was re-recorded; corpus changes are mapping-metadata only.
- **Review round 2 (separate agent):** a format character followed by text on the line ends the value again (a round-1 regression); a person read from a plain CSV table, from JSON claims beside a prose mention, or written surname first in a later To line keeps one NAME token; role, queue and product words (`on-call`, `all-staff`, `logic-app`, Power Automate) and prose after an MDI label stay readable, while real accounts in the same places are still masked.
- **Review round 3 (separate agent):** a format character other than the portal's word joiner no longer ends a value (a Hebrew full name with a ZWNJ before the space, `Jane`+ZWSP+` Roe`, is one NAME token again).
- **Item 8 tail:** a host or display-name value ends where it would end without a format character, and without one too (1.14.12 ran it to the end of the line): `Hostname: PC07-ABCD is offline` and `Display Name: Jane Roe (Finance)` mask the host or the name alone, the words after it stay readable, the bare name shares the token.

## 1.14.12 (9 Nov 2026), a visible safety net (release R11c), PWA only

Release R11c of `docs/ROADMAP.md`. A page release: the engine is unchanged (the byte-identical baseline holds on every recorded call), with no token-format, output-header, storage-key, network or billing change. Built in the night run of 9 Nov, not yet deployed; three independent-review rounds, every finding fixed with a test. All examples synthetic.

- **The leak banner lists likely misses** (`findLikelyMisses()`, read from the output text only): a name-like pair (before an address, in a name field or a To line, after a greeting, an everyday-word first name with a surname, before "confirmed" or "reported", after "ask", the other half of a split name, a `pm_first_last` tag, the name line after a closing), a host (after a host label, beside an IP when named by its device or with a digit, named like a server, after "session to", in KQL, after `schtasks /s`), the local part of an email, an account (after a user or account label, after "sign-in for", an entity Name in a JSON export), an organization (`<org>_integration` tag, signature company, "the X helpdesk", an author line), a place ("the X office", "from X reported", a requester's parenthesis), a long number after an ID label. Never a single everyday word (Mask everywhere on "May" would mask the verb everywhere), a domain, a product, a field name (`src_host`), an assistant or anything inside a defanged indicator (also `[dot]`, `(.)`, `{.}`), nor the middle of an XSIAM title; a host name in Title Case only with a role or device part (`Reception-PC`, `Fin-Srv-02`). Values on the allowlist or kept for the case are never listed. The layer never masks anything by itself.
- **Locate and Mask everywhere** for every value: Locate (the eye) selects the whole word in the output; Mask everywhere (also a click on the value, as before) adds it to the Watch List with its category and sanitizes again, within the free plan's Watch List limit (before, a click on a value in the banner added it past the limit). An ID number is Locate only and never saved; a key of the older "secret/key" group is saved after a question. A large file's preview has Mask everywhere too, masks the value in its copy at once, and counts each value once.
- **Honest wording:** the sanitize toast says "safe to paste" only when the banner lists nothing; "Redact all" shows only for groups it can fix. The banner's usage count sends what it sent before.
- **Benchmark:** a new table, "Leak banner", strict since the review (a miss is shown only when listed whole under a compatible category): the engine's misses it shows 0.7% (1.14.11's banner) → 81.2%, in files 0% → 100%; listed values that are sensitive 100%, under their category 99.6%; gated as `banner.recall`, `banner.precision`, `banner.category`. The engine's scores are unchanged.
- **Tests:** new `tests/leak-banner.test.js` (143 checks: every shape, 55 clean texts that stay quiet, Locate, Mask everywhere, the free limit, one-way values, the preview, speed), a run-all step; 6 new scorer self-checks.
- **The app:** `APP_VERSION` 1.14.12.

Notes: `releases/1.14.12/NOTES.md`.

## 1.14.11 (8 Nov 2026), a host or account field written "name (IP)", PWA only

From Naor's mapping-table screenshot of 8 Nov 2026 (evening): one host as four rows. An engine fix on 1.14.10; no token-format, header, storage, network or billing change.

- **One host, one token:** a field value with an IP note after the name (`PC01 (IP)`, `[IP]`, ` - IP`, `/IP`, `, IP`, `(IP: …)`, `(Source IP Address: …)`, a list of IPs, IPv6, a port, a cut closing bracket, a full stop) is the name alone, in every field reader (labels, CSV/TSV/semicolon columns, JSON, XML, key=value) and in host columns read by position. Also for accounts, names, domains and organizations; `name$ (IP)` is the host with the `$` outside the token. Any other note stays inside the value as before.
- **The IP keeps its own token:** cut off a host field it is the customer's address (`IP_EXT`/`IP6_EXT` by default, as an XDR host-info "Public IP:"; inside the value it was hidden before); cut off an account, name, domain or organization field it follows "user-context external IPs" (off by default: an external one stays readable, as everywhere). Internal IPs follow the internal checkbox.
- **Where a field value ends:** a pipe after the value (`Hostname: PC01 | Severity: High`) and a bold markdown label (`- **Hostname:** PC01`) no longer become part of the value (found by the independent review; the name written alone was a second token or readable).
- Tests: 26 fixtures "Gaps of 8 Nov: name (IP) in a field" (13 from the review); the byte-identical baseline unchanged on all 2,251 corpus runs and every recorded call (40 new calls recorded); benchmark unchanged. Two independent-review rounds.

## 1.14.10 (8 Nov 2026), files in and out (release R11b) and the gaps of 8 Nov, PWA only

Release R11b of `docs/ROADMAP.md` (Naor, 8 Nov 2026, after a sanitized CSV file left almost everything readable), with the four gaps of Naor's Sanitizer block of the same evening and their patch. An engine and page release; no token-format, output-header, storage-key, network or billing change. Download file names change (Naor's decision). All examples synthetic.

- **Restore never passes raw text through:** a paste or a file with no token of the case (standing alone, any letter case), or fewer than one per 400 lines, is not shown, copied, exported or downloaded; a notice offers "Sanitize it instead". ⌘/Ctrl+Shift+O leaves the clipboard as it was.
- **No blind download:** a large file opens a read-only preview (a 200-line window, counts by category, the leak scan in chunks with Locate, the coverage check) and downloads only on "Download sanitized file", once the checks are done. A small file gets a report over the panes with its own download (its line ends kept).
- **Coverage per CSV/TSV column:** columns of identifiers left mostly readable are flagged, with "Mask this column" (tokens in this run and in the mapping; no new kind of rule saved) and a warning before the download.
- **CSV shapes in the engine:** semicolon delimiter, Excel's `sep=` line, quoted cells over several lines (a stray quote hides nothing), headers by meaning (User, Account, Owner, Assigned To…).
- **File names:** `sanitized-<case name>-<time>.<ext>`, never the original file name; `REAL-DATA-` for the Restore download, Export in Restore, the mappings, the case file and the settings.
- **Unreadable files refused:** binary formats (xlsx, docx, PDF, images, archives), NUL bytes, UTF-16 with no byte order mark, failed decodings: "Save it as CSV (UTF-8) and open that".
- **Gaps of 8 Nov (the patch, tightened by the review):** servers under the customer's own public domain are `HOST.DOMAIN` under a customer-domain label; an FQDN in a host field is `HOST.DOMAIN` so the bare name shares the host token; Defender, TVM and MDI field names are no longer SECRET, while passphrases and random keys still are.
- **Tests:** fixtures 639 → 682 (groups "R11b files" and "Gaps of 8 Nov"), new `tests/files.test.js` (114 checks), a file part in the benchmark (80 exports: USER recall in files 42.5% → 82.5%, NAME 91.0% → 96.6%, HOST, DOMAIN and GEO 100%); the main benchmark unchanged. Three independent-review rounds, every find a test.
- **The app:** `APP_VERSION` 1.14.10.

Notes: `releases/1.14.10/NOTES.md`.

## 1.14.9 (8 Nov 2026), names and places (release R11), PWA only

Release R11 of `docs/ROADMAP.md` (the first half of the old R11; the safety net is R11b). An engine release (the byte-identical and benchmark baselines move); no token-format, output-header, storage, network or billing change. All examples synthetic.

- **Larger first-name lists, kept as data in the engine** (about 17,000 names in Latin letters: US SSA, Polish PESEL, faker's European and Indian locales, Russian transliterations, a hand-written Israeli and Arabic list), written by the new `tools/build-name-data.js`; first names that are also everyday words still need more evidence. **Names in Hebrew letters** after a name label or as a listed first name and surname (`נועה כהן`).
- **Names in prose and message bodies** on default settings (`proseNames()`): "handed to Pavel Abergil", "Ian Rivers confirms"; never products, tools, actors, brands, verbs or places; such a person gets its full name replaced, never a single word. `end-user task` no longer makes `task` a USER.
- **The MDR's name** in a subject tag (`[Northwind MDR]`, `[Northwind MDR - SOC]`, `[Northwind-MDR]`) is ORG.
- **Shared first names and surnames:** each full name its own token; the shared word alone a NAME token of its own (not for everyday words, countries or cities); "Levi Dana", "Noa Bendavid" and `noa.bendavid@` link to the known person; a column's display name counts as a person (closes a 1.14.8 leak: "invoice for Solène Moreau").
- **Places from a city list** (GeoNames: Israeli cities in Hebrew and English, world cities of 200,000 or more and capitals; new pass 15.5, `redactPlaces()`): GEO wherever a listed city stands alone with a capital, everyday-word cities only in a place context, a Hebrew one-letter prefix kept outside the token; never in hosts, links, thing names, time zones, after a title or as a person's name.
- **R10b leftovers:** listed cities in every letter case from a label; unlisted label places only in place slots; `Building 7` after an office label; `wmic /node:` and `cmdkey /add:` targets are HOST; a short `DeviceToken` is one-way.
- **From four independent-review rounds:** surnames alone and particles as in 1.14.8, persons named like cities, verbs and Title Case headlines, brand pairs, cities in thing names and time zones, Hebrew phrases and greetings, and more, each a fixture (`releases/1.14.9/NOTES.md`).
- **Benchmark:** NAME recall 79.4% → 96.2%, GEO 58.6% → 89.7%, ORG 83.2% → 88.8%, names in Hebrew letters 0% → 100%; NAME consistency 99.4% → 98.8% by design (a shared first name's own token); precision 100% and every decoy kept. Fixtures 550 → 639.
- **Sources and licenses** (public domain, CC0, MIT, CC BY 4.0 for GeoNames, ODC-BY for the subtitles word list): in NOTES and in `engine.js`.
- **The app:** `APP_VERSION` 1.14.9.

No token-format, output-header, storage, network or billing change. Notes: `releases/1.14.9/NOTES.md`.

## 1.14.8 (8 Nov 2026), structured fields and links (release R10b), PWA only

Release R10b of `docs/ROADMAP.md`, planned on 7 Nov 2026 (item 9 added on 8 Nov 2026). An engine release (the byte-identical baseline moves); no token-format, output-header, storage, network or billing change. All examples synthetic.

- **Guest UPNs** (`jane.doe_fabrikam.example#EXT#@contoso.onmicrosoft.com`) are one USER token everywhere, linked to the guest's own address (`redactGuestUpns`, new pass 0.38; `linkGuestUpns`, new pass 25).
- **User tables:** Office, Physical Delivery Office Name and City are GEO, Mobile, Telephone and Phone PHONE, a sign-in CSV's City column GEO; a label is never a token; values that name no place or phone stay; a place found by a label is replaced elsewhere only in its own letter case.
- **CSV-escaped JSON** (`""displayName"":""Jane Demo""`) is NAME, as in plain JSON, the cell's JSON still valid.
- **Bracket-defanged Microsoft console links** (`security[.]microsoft[.]com/incidents/…?tid=…`, `portal[.]azure[.]com`) get the hXXps treatment with `[.]` kept; IOCs and look-alikes stay whole (Naor's decision of 7 Nov 2026).
- **XSIAM:** `caseId=` on its own is `ID_REF`; the title's organization is ORG when the paste names it elsewhere (not guessed from the title: threat and tool names sit there too).
- **The header bar** ending at the status word is masked (the R8 corpus case).
- **Engine version check:** `engine.js` carries `ENGINE_VERSION`, written from `APP_VERSION` by `tools/stamp-engine-version.js` (run by `release.sh` and `run-all`); the page stops when they differ; `release.sh` refuses a build where they do.
- **Gaps backlog:** every open row of docs/STATUS.md rerun; fixed, closed or kept open (the `pm_` row).
- **R10 leftovers:** more password shapes one-way (`/user: <acct> <pw>`, `-AsPlainText` first, a piped string, `$` in cmd), accounts in `net user "Jane Roe"`, `net user /add`, `net use /user:` and a DN after `-Identity`; Microsoft and Atlassian service hosts readable in host fields.
- **From three independent-review rounds:** no XSIAM organization guessed from the title; place values must look like places and keep their case; nothing inside a defanged IOC touched; `/user:` outside `net use` needs a symbol and never after `runas`; dates, versions and timestamps are no phones; DNs read only for user and computer cmdlets; and more, each a fixture (`releases/1.14.8/NOTES.md`).
- **Benchmark:** EMAIL recall 91.4% → 100%, GUID 95.1% → 100%, ID_REF 66.5% → 100%, GEO 9.5% → 58.6%, NAME 77.3% → 79.4%; no score dropped. Fixtures 486 → 550.
- **The app:** `APP_VERSION` 1.14.8.

No token-format, output-header, storage, network or billing change. Notes: `releases/1.14.8/NOTES.md`.

## 1.14.7 (7 Nov 2026), rule breaks and command lines (release R10), PWA only

Release R10 of `docs/ROADMAP.md`, planned by Naor on 7 Nov 2026: eight items from the R9 benchmark's worst misses. An engine release (the byte-identical baseline moves); no token-format, output-header, storage, network or billing change. All examples synthetic.

- **Passwords on command lines are one-way:** `net user <account> <password>`, `net use /user: … <password>`, `schtasks /p` and `/rp`, `psexec -p`, a `-u/-p` or `-U/-P` pair, `cmdkey /pass:`, `ConvertTo-SecureString "…"` (so a PSCredential, `-NewPassword`, `-AccountPassword`), and `-Password`/`-NewPassword`/`-OldPassword`/`-AccountPassword` all become a one-way `SECRET`, found before any pass could keep the password as a reversible host (`redactCommandSecrets`, new pass 0.75). A command counts only where it starts on its line, so prose about a switch stays.
- **Accounts and hosts in commands** become their token, the same as that account elsewhere in the case: `-Identity`, `-SamAccountName`, `-UserPrincipalName`, `-Members`, the positional `Get-ADUser jroe`, `SamAccountName` in `-Filter`/`-LDAPFilter`, a PSCredential's user, `net user`/`net group` members, `psexec -u`, `schtasks /u`/`/ru`, `runas /user:`, a credential tool's `-u`, the psexec target (`extractCommandAccounts`, new pass 1.38).
- **`DOMAIN\user` in key=value and CEF** (`suser=WOODG\arjunw`) is `DOMAIN_01\USER_01`, the same USER as the account alone; one backslash or the two CEF and JSON escape it with are both kept.
- **MAC letter case** is kept, so Restore gives it back as written; the same MAC in either case is one token.
- **The space after a one-way token** stays (`CARD_01 exp`); a card followed by more digits is the longest grouped Luhn-valid card; an IBAN never takes a following word in capitals.
- **Alert titles** stay readable: an organization read as a person never gives its single words away.
- **Public domains in host fields** stay readable (`dhost=docs.google.com`, `Host Name: github.com`, service hosts), so a public link in a later paste stays whole (Naor's decision of 7 Nov 2026: rule 9 wins); a customer's host under a public suffix stays a HOST token.
- **Internal IPs are measured** by the benchmark (row `IP_INT`, from a second random stream, never written to a file).
- **From two independent-review rounds:** a command is read only where it starts on its line; a bare password needs real evidence or a switch after it, and is never a number, a port, shell punctuation, a placeholder, a protected word, the account, or an `option=value`; a generic `-u/-p` value needs evidence unless the line names a credential tool; an account value must be followed by the end of its command; punctuation after a value stays outside the token; a plain-word password is replaced where found, never swept into prose; the Windows virtual principals (`Window Manager\…`) and customer hosts under public suffixes stay. Residual gaps (the same as 1.14.6) are in `releases/1.14.7/NOTES.md`.
- **Benchmark** (the baseline re-recorded for the new `IP_INT` row and the risen scores): USER recall 90.2% → 97.3%, SECRET recall 93.9% → 99.8% and type 73.3% → 100%, DOMAIN recall 95.7% → 100%, secrets one-way 78.4% → 100%, text-around-values 99.1% → 100%; full table in NOTES.
- **The app:** `APP_VERSION` 1.14.7.

No token-format, output-header, storage, network or billing change. Notes: `releases/1.14.7/NOTES.md`.

## 1.14.6 (7 Nov 2026), the benchmark (release R9), PWA only

Release R9 of `docs/ROADMAP.md`, planned by Naor on 7 Nov 2026. No change to the engine.

- **`node tests/benchmark.js`**: scores per category on 2,000 synthetic texts with ground truth (seed 9, 1,000 cases of two pastes), in about 6 seconds in plain Node: recall (any part readable is a leak), precision, consistency across the text and a second paste, type, decoys kept byte for byte, and structure (JSON, links, Restore exact and token by token, secrets one-way, the text around values). `--misses`, `--verbose`, `--fresh`, `--update`, `--engine`.
- **The generator**, `tests/benchmark-gen.js`: 26 shapes from the Runner page to Entra, MDI, XDR, Sentinel, Defender, PowerShell, command lines, CSV, JSON and prose; names in eleven origins; decoys; every text passes the real-data guard.
- **The baseline of 1.14.5**, `tests/baseline/benchmark-baseline.json` (99 scores), and a run-all step that fails when a score drops. The 20 worst misses are candidates for later releases (`releases/1.14.6/NOTES.md`), not fixed here.
- **From the independent review:** the gate catches new false positives, drops from 100% and wrong token types; secrets under restorable tokens and spaces taken by a token are counted; Restore is also scored token by token.
- **The app** is unchanged except its version, `v1.14.6`.

No detection, token-format, output-header, storage, network or billing change. Notes: `releases/1.14.6/NOTES.md`.

## 1.14.5 (7 Nov 2026), the engine in its own file (release R8), PWA only

Release R8 of `docs/ROADMAP.md`, planned by Naor on 7 Nov 2026: steps 1 to 3 of `docs/SHARED_ENGINE_PROPOSAL.md`, for the site only. No change in behaviour.

- **The engine is `src/pwa/app/engine.js`**, cut out of `index.html` by line ranges (`tools/split-engine.js`, 4,468 lines). Against 1.14.4, 11 of those lines changed (where the engine read the page) and the settings code is new; the rest moved as it was. The page loads it with a script tag right before its own script; the service worker caches it for offline use; `_headers` revalidates it; the release zip carries it.
- **The engine reads nothing from the page.** It gets one settings object (options, Watch List, allowlist, public domains, host patterns, custom regex, Pro, the tenant registry flag), built by the page (`buildEngineSettings()`). `sanitize(text)` works in the page as before, and `sanitize(text, settings)` works with no page at all. `mapping`, `counters` and `ignoreSet` are still the page's globals.
- **Proved byte-identical:** the output and the whole mapping of 2,251 runs of a new synthetic corpus (320 SOC-style inputs under 5 settings, two long cases, a log of more than 400,000 characters, the built-in samples) and of all 500 `sanitize()` calls of the fixtures and engine tests are the ones recorded from 1.14.4, in the browser and in plain Node. Every `sanitize()` call of the whole browser suite (635) matched too.
- **New tests:** `tests/baseline.test.js` (the byte-identical baseline, permanent), `tests/engine-file.test.js` (the engine file and its loading, caching and isolation), the fixtures in plain Node (`node tests/fixtures.test.js src/pwa/app/engine.js`, 395 checks in about a second, no browser). `run-all.js` has 14 steps.
- **From the independent review:** a second argument to `sanitize()` that is not a plain object is ignored again (`[...].map(sanitize)` passes an index), and a partial settings object keeps the rest of the screen; each setting is read when the run first needs it, as 1.14.4 read the page; the service worker answers a failed `engine.js` with a network error instead of the page (it used to answer every failed request with `index.html`); if `engine.js` does not load, the page says so and stops.
- **The app** is unchanged except its version, `v1.14.5`, and that message, which shows only when `engine.js` fails to load; open 1.14.4 tabs will offer to reload.

No detection, token-format, output-header, storage, network or billing change. Notes: `releases/1.14.5/NOTES.md`.

## 1.14.4 (7 Nov 2026), names, organizations and hosts, round 2 (release R7), PWA only

Release R7 of `docs/ROADMAP.md`, planned by Naor on 7 Nov 2026.

- **Subgroups:** `Subgroup Delivery` / `Ticket subgroup:` values such as `Fabrikam_NorthwindGermany` become `ORG_01_ORG_02Germany` in the field, the title and the tag; the brand is ORG everywhere, later pastes included; the country stays.
- **Label lines with a known org:** a brand and a site in the parenthesis (`(ORG_02-GEO_01)`), three-part labels (`ORG_01 - ORG_02 Germany - NAME_01`), Requester/Author prefixes, en and em dashes, names of three or four words; titles and places are never shape-only people.
- **Runner button glued to a name** (`…LindqvistCopy as close note`): the name is NAME, the button text stays.
- **Signatures:** more closings (Thanks and regards, Mit freundlichen Grüßen, Best…); a first-name line takes the person's token; the company of a title and company line is ORG, the title stays; a company name never runs across a line break.
- **Greetings:** `Hello Lukas,` takes the token of the person with that first name, and confirms that person.
- **A name after a role:** `jbrenner | Domain Admin - Lukas Brenner`, with the account linked to the person.
- **Shared-mailbox requester:** one USER token in the field, To lines and the header bar (`ORG_01USER_01Open Incident #123456`).
- **`account.reset`** with a lost line break stays readable, also against a map saved by 1.14.3.
- **Internal server names:** `abcde1srv042.corp.local` is `HOST_01.DOMAIN_01`, and the bare name shares the host token; Restore stays exact.
- **Host names by position:** a Host-type column or `Host:` beside `IP:` (strong), or the field between a command line and an IP in two rows (weak, low confidence, to the review queue).
- **Also:** prose compounds are refused as hosts by the value gate; the sweep replaces a value at the end of a sentence; a program after a timestamp is not a host; NetBIOS Domain labels; a refused learned value no longer rewrites prose in its spelling; McDonald/O'Brien-style surnames; Restore reads a token right after `_`.

New fixture group "R7 names, organizations and hosts", 75 cases: 37 from the brief, all failing on 1.14.3, and 38 from an independent review in two rounds, each failing on the build reviewed. Fixtures 425/425; every step of `run-all.js` passes.

No token-format, output-header, storage, network or billing change; no new prefix. One new category label, "Hostname (by position)". Notes: `releases/1.14.4/NOTES.md`.

## 1.14.3 (7 Nov 2026), the landing page no longer offers the Chrome extension, PWA only

Asked by Naor on 7 Nov 2026, after the extension was removed from the Chrome Web Store.

- **Landing page:** the FAQ question "Is there a Chrome extension?" (on the page and in its structured data), the "Prefer the toolbar? Get the Chrome extension." sentence and the footer link are gone.
- **Site config:** the unused `chrome_extension_url` key is gone.
- **The app** is unchanged except its version, `v1.14.3`; open 1.14.2 tabs will offer to reload.
- Release R7 moves to 1.14.4.

New `tests/site.test.js`, 35 checks, a step of `run-all.js`. An independent review found the first version of that test too narrow (it caught 3 of 16 ways the extension could come back); it now catches all 16.

No engine, header, token-format, storage, network or billing change. Notes: `releases/1.14.3/NOTES.md`.

## 1.14.2 (7 Nov 2026), the version on screen, an update notice, the extension retired (release R6), PWA only

Release R6 of `docs/ROADMAP.md`, planned by Naor on 7 Nov 2026.

- **Version on screen:** `v1.14.2` in the header, small and muted, at every width, with no extra height. From 601 to 820px the name next to the logo hides to make room; on a phone the mode switch drops its Restore icon.
- **Update notice:** when the tab regains focus and every 15 minutes, the page reads `app/version.json` (same site, no cookies, no referrer, nothing sent; approved). A newer version shows a slim strip under the header, "Version X is available. Reload to use it. Reloading clears the text in both panes; saved cases stay in History.", with Reload and ✕. It never reloads by itself; Reload asks first where it would lose cases (History for this session only, or locked). Offline: nothing. The service worker never caches the file, and a new worker triggers the check in place of its old toast.
- **Version in the copied text:** the AI prompt header's separator line is now `----- SANITIZED LOGS (Data Sanitizer 1.14.2) -----` (approved).
- **`tools/release.sh`** writes `src/pwa/app/version.json` from `APP_VERSION` and builds the site only.
- **The Chrome extension is retired** (removed from the store on 7 Nov 2026): `src/extension/` is frozen with `FROZEN.md`, no longer built or tested; `tests/docs.test.js` no longer reads its manifest.
- **Docs:** R6 and R7 in the roadmap (R1 to R5 deployed), the live and rollback lines and a gaps row in the status, two checklist rules (independent review; live and rollback lines at every release).

New `tests/version.test.js`, 124 checks, a step of `run-all.js`; five new checks in `tests/release-guard.test.js`. An independent review in two rounds found nine problems (the header at 601 to 770px, Reload losing cases in some History settings, the Reload button's contrast and focus, the live region, a slow older answer, the old service-worker toast); all are fixed.

The engine is unchanged (same output, mapping and Restore as 1.14.1). One approved header change and one approved same-site request; no token-format, storage-key, record or billing change. Notes: `releases/1.14.2/NOTES.md`.

## 1.14.1 (7 Nov 2026), External domains readable during an investigation (release R5), PWA only

Release R5 of `docs/ROADMAP.md`, as Naor decided on 6 Nov 2026.

- **"External domains" checkbox** in the options panel, on by default: every domain is tokenized, as in 1.14.0 (same output, mapping and Restore). Every preset turns it on.
- **Off, during an investigation:** a domain that is not the customer's stays readable. An address at one keeps its domain, `USER_05@phish-verify.example` (approved token-format change; the token stands for the whole address, so one address keeps one token on and off). A link on an external host stays whole, like a link on a public service, while secrets in its query, emails, GUIDs, Watch List terms and known values are still replaced.
- **The customer's domains stay tokenized** whatever it says, read from the whole paste and the case before the passes: its accounts' and hosts' domains (UPNSuffix, DnsDomain, Account Domain, `domain\user`, UPNs and labelled accounts, host fields, `on host`, `<name>$`), their spellings and subdomains, names of its organizations and people and its NetBIOS name inside a domain (glued too), values of the case as labels, internal endings, tenant hosts, the Watch List. A domain loaded from a saved case or a file counts as the customer's.
- **Sweep and Restore:** a domain tokenized with the checkbox on in the open case stays readable once off, and still restores. `USER_05@phish-verify.example` restores to the address once; an external address is never merged into an internal account. The left pane marks an external address up to its `@`.

New fixture group "External domains": 43 cases and 7 page checks (fixtures 350/350). With the checkbox on, 266 inputs give 1.14.0's output, mapping and Restore. An independent review in two rounds found ten problems (host fields, customer domains from earlier and reopened pastes, merges by first label, hosts and known values as labels, organizations from CSV columns and legal suffixes, two-word Watch List terms, glued NetBIOS names, role-code hosts, dotted user names), all fixed before this build, each a fixture. Test fixes: `tests/fixtures.test.js` ends with `process.exitCode` (run-all lost its TOTAL line); `tests/cases-sidebar.test.js` waits for the list after + New case (a race that failed about one run in two, on 1.14.0 too).

No header, record, case-file, storage-key or billing change; the saved config holds the new option like every detector. No new network data. Extension 1.12.2 is not changed. Not deployed. Notes: `releases/1.14.1/NOTES.md`.

## 1.14.0 (6 Nov 2026), the Cases sidebar (release R4), PWA only

Release R4 of `docs/ROADMAP.md`: the Cases sidebar of `docs/CASES_SIDEBAR_PLAN.md`, with known gap 6 of `docs/RULES.md`.

- **Cases sidebar:** on the left, from under the header to the bottom. "+ New case" at the top, the saved cases newest first with the open one marked, each with its name, time and number of protected values. The History tab of the bottom panel is gone. Settings (retention, Wipe on tab close, Encrypt history, Clear history) behind an icon; the unlock bar sits in the sidebar and covers no button.
- **Switching cases:** a click opens a case with its tokens and, while the tab is open, its text (both modes) and its one-way values, from memory only. After a reload only the tokens come back. A waiting save starts at the switch with the right case's snapshot, so no case's tokens are saved under another.
- **Known gap 6:** opening a case, from the sidebar or a case file, restores its mapping only and never replaces the Watch List or the other rules. Records and case files still carry the rules.
- **+ New case** empties the text too; Undo when the work it leaves is not saved in Cases (Naor's decision). Clear and Reset keep their jobs; in Sanitize mode they also drop the old case's parked Restore panes.
- **Rename and delete:** a click on the open case's name renames it, a click on another case opens it (Naor's decision). Names: ticket number or alert type, not customer.
- **Collapse:** to a thin strip, remembered in the new key `sanitizer_cases_collapsed_v1` (approved); collapsed by default on the free plan, open on Pro (Naor's decisions). A drawer at 1100px and narrower; on phones its button takes the logo's place.
- When a pane's toolbar is narrower than 680px, Sync, Wrap and Highlight show icons only, so both panes' text starts at the same height.

New `tests/cases-sidebar.test.js`, 213 checks in 12 parts, a step of `run-all.js`. `tests/known-gaps.test.js` reaches the History controls through the sidebar. Both now load the build over http on 127.0.0.1 (`serveBuild` in `tests/harness.js`): on file:// headless Chromium handed about one reload in three a stale localStorage, the cause of the flaky encrypted-history step.

An independent review of the first build found 11 problems (review mode across cases, a deleted case coming back from a waiting save, rename against delete, Restore panes after Clear and Reset, Undo, case-file tokens not saved, a secret's token after a switch, keyboard, 821–900px, wording), all fixed before this build, each a check in part 12.

Token formats, the header text, record and case-file shapes and billing are unchanged. No new network data. Extension 1.12.2 is not changed. Not deployed. Notes: `releases/1.14.0/NOTES.md`.

## 1.13.14 (6 Nov 2026), the known gaps (release R3), PWA only

Release R3 of `docs/ROADMAP.md`: known gaps 1 to 5 of `docs/RULES.md`, in the directions Naor approved.

- **Large files:** a file over 250,000 characters now goes through the same free-plan checks as a paste (`applyFreeLimits()`). It counts as one log of the daily limit. On the free plan the download holds the first 400 lines and the notice. It starts the trial, and Pro saves the case to History. In Restore mode it is restored to a download, never sanitized.
- **Encrypted history:** with "Encrypt history" on and the tab locked, nothing is written. The case waits in memory and the unlock bar shows. On Unlock it is saved encrypted, and older plain records are encrypted too. When nothing is encrypted yet to check the passphrase against, Unlock asks for it twice (Naor's decision).
- **Secrets:** changing the category of a one-way token asks first; Cancel changes nothing.
- **Canonical:** automatic identity and domain merges mark one canonical original, so Restore and the hover card agree (the surviving username form; the first domain spelling seen). Manual Merge still wins.
- **Attribution:** the line is added whenever attribution is on, with or without the AI prompt header.

New `tests/known-gaps.test.js`, 115 checks in a real page, a step of `run-all.js`. 55 checks fail on 1.13.13, and its encrypted-history part cannot run there.

An independent review of the first build found four problems, all fixed before this build: manual Merge vs an automatic canonical, a slowdown on very large cases, Clear history keeping a waiting case, and Unlock saving with "Remember" off. Fixtures 300/300.

Docs-only fix of `src/pwa/README.md` and `GO-LIVE.md`: the Cloudflare Worker deployment instead of Cloudflare Pages. Token formats, storage keys and the header text are unchanged. Extension 1.12.2 is not changed. Not deployed. Notes: `releases/1.13.14/NOTES.md`.

## 1.13.13 (6 Nov 2026), Defender and MDI entity blocks (release R2b), PWA only

Release R2b of `docs/ROADMAP.md`, planned by Naor on 6 Nov 2026 from an MDI SAMR reconnaissance alert paste. SIDs are never split by the card rule (about one SID in six passed its checksum). New SID shape, approved by Naor: for `S-1-5-21` the domain part is the token and the RID stays readable (`S-1-5-21-SID_01-502`), one token per domain; `S-1-5-80` and `S-1-12-1` stay whole, well-known SIDs readable, and old whole-SID mappings still restore. In `Entities - N, Key:Value, …` lists a value ends at the next field instead of swallowing the rest of the line. An account entity's `Name:` is USER with the same token as AccountName, Source User Name and an equal DisplayName; its UPN is linked; names that share a SID are merged (`domain\user`) or linked. Device ids after `MdatpDeviceId`, `DeviceId`, `MachineId`, `SenseMachineId` are GUID tokens with hashes off. A known host's FQDN is `HOST.DOMAIN` with the DnsDomain token. krbtgt, DefaultAccount and WDAGUtilityAccount stay readable in every form. The customer's own external IP (host-info `Public IP:`, `LastExternalIpAddress`) is IP_EXT by default; IOCs stay. `UPNSuffix:<org>-corp.<tld>` with the org known is one DOMAIN token. 29 new fixtures in "MDI entity blocks", 10 of them from an independent review that found 9 problems in the first build, all fixed. Fixtures 300/300. Extension unchanged. Details in `releases/1.13.13/NOTES.md`.

## 1.13.12 (6 Nov 2026), false positives, links on public services and reference ids (release R2), PWA only

Release R2 of `docs/ROADMAP.md`. Israeli ID numbers are masked only when an ID label vouches for them (`ת"ז`, `תעודת זהות`, `ID number`, `National ID`…, right before the number, in a list after it, or as its table column header, read from the whole paste); without one, a number that passes the checksum stays readable and is offered once in the review queue, so alert titles and `internal_id` columns no longer become SSN tokens. A link on a public service (a Google Forms phishing link) comes back byte for byte: its path is shielded from the host and high-entropy detectors, while secrets in the query, emails, GUIDs and known values are still masked, and links on the customer's own resources (storage accounts, web apps, SharePoint, Slack, Defender…) keep their rules. In other links the host and port stay and only the random path segment is a token. Webhook tokens in more Discord and Slack spellings, and Defender device ids, are masked. `account takeover.` and other security words stay readable. Cortex XSIAM incident, case and alert numbers (`Incident #N`, `Open investigation #N-caseinfo`, `caseId=N`, `Incident Id`, `INCIDENT-N`) and ServiceNow record numbers become `ID_REF`, `sys_id` values `GUID`, with the structure kept, while the SOC's own ticket numbers stay. An independent review of the first build found privacy regressions (fields after a public link hidden from detectors, webhook and cloud secrets in public paths, missed ID labels, usernames at the end of a sentence, SOC numbers taken as XSIAM ids), all fixed before this build. New fixture group "R2 false positives, links and ids", 48 cases (29 fail on 1.13.11). Fixtures 271/271. No new prefix, no change to token formats, the header, storage or billing. Extension 1.12.2 is not changed. Not deployed. Notes: `releases/1.13.12/NOTES.md`.

## 1.13.11 (6 Nov 2026), names and emails from the Runner page (release R1), PWA only

Release R1 of `docs/ROADMAP.md`: six kinds of personal data that stayed readable in Runner-page tickets. Emails whose domain holds the org name (`dana@contoso-hq.example` with `Customer: Contoso`) are whole USER tokens again: the org learned from the label was replaced inside the address first, so the email pass skipped it. Such an address with no other link is linked to the org's token. Two-column user tables (`Display Name<TAB>Dana Roe`) are read as fields: display name, given name and surname share one NAME token, Mail and UPN one USER token, and labels like `Surname` no longer become tokens (the table was read as a CSV with a header row). `Org - First Last` lines work with a mixed-case org (`Contoso`, `Contoso Group`, `Fabrikam MDR - PMO - Name`, `SOC T1 / … - SOC - Name`) when a known org or the line's shape vouches, and with a first name that is an English word (`Will`). The ticket header bar (`ContosoContoso - Dana RoePending Incident #123456`) gives `ORG_01ORG_01 - NAME_01Pending …`; the token shield and Restore now accept a token glued right after another. Names in the Related alerts panel (`Name · NAI · …`, below its heading) and a site in an AD group path (`People > Contoso Harbor Park > Contoso` gives `ORG_01 GEO_01`; group names such as Backup Operators stay) are masked. An independent review of the first build found regressions (team-code lines and display names that are not people split into words and replaced everywhere, any group name as GEO, shared first names, one slow regex), all fixed before this build. New fixture group "Runner page gaps", 37 cases (27 fail on 1.13.10). Fixtures 223/223. No new prefix, no change to token formats, the header, storage or billing. Extension 1.12.2 is not changed. Not deployed. Notes: `releases/1.13.11/NOTES.md`.

## Roadmap (6 Nov 2026), planning only, no product code changed

New `docs/ROADMAP.md`, four releases in order. R1 names and emails, R2 false positives, IOC links and reference ids, R3 the known gaps of `docs/RULES.md`, R4 the cases sidebar. It records Naor's decisions of 6 Nov 2026 (Israeli ID only next to an ID label, links on public services stay whole, attribution with or without the prompt header, XSIAM and ServiceNow ids, AD group sites) and, for each gap from two Runner-page pastes, a synthetic seed, what reproduced on 1.13.10 and the root cause found. Eleven rows added to the gaps table in `docs/STATUS.md`; the pm_ tag row was already fixed in 1.13.8. `docs/TOKENIZATION_PLAN.md` gets decision 9.

## Reference docs (6 Nov 2026), no product code changed

Six reference docs in `docs/`, written from the 1.13.10 source: `ENGINE.md` (the pipeline pass by pass with its options, the value gate, the token shield, the sweep, Restore, and what the extension's copy lacks), `TOKENS.md` (every prefix, the token format, the AI prompt header, export and case-file shapes), `RULES.md` (the product rules, what needs Naor's approval, every network call, storage, free and Pro limits), `UI_AND_STORAGE.md` (every control and every stored key; the cases sidebar marked as planned, not built), `TESTS.md` and `CHANGE_CHECKLIST.md` (what to read before a change and what to update after). New `tests/docs.test.js`, a step of `run-all.js`: it fails when the docs no longer match the code (pipeline order, option defaults, prefixes, the header text, storage keys, network calls, limits, and every function, id, constant and path the docs name). It caught all nine drifts planted in a throwaway copy. A separate fact-check of the docs against the code found six gaps in the code itself, listed in `docs/RULES.md` under "Known gaps" for Naor's decision; none is fixed. No version bump, no release. README lists the new docs.

## 1.13.10 (6 Nov 2026), Watch List search, Clear all, find and copy, PWA only

Four additions to the Watch List tab, user interface only. A "Filter…" box shows only the terms (or categories) that contain the text, with a "3 of 12" counter, and Esc clears it. "Clear all" asks once, empties the Watch List and offers Undo. It does not touch the open case: its tokens, output and Restore stay as they were, because the Watch List is the permanent list and Mappings belong to the case. Clicking a row finds the term in the text: the left pane scrolls to it, every occurrence flashes in both panes, and the next click moves to the next one. A copy button on each row copies the term. New `tests/watchlist.test.js`, 45 checks, part of `run-all.js`. No change to the engine, token formats, storage or billing code. Extension 1.12.2 is not changed. Not deployed. Notes: `releases/1.13.10/NOTES.md`. The cases sidebar is planned separately: `docs/CASES_SIDEBAR_PLAN.md`.

## 1.13.9 (5 Nov 2026, night), ID_REF token for incident numbers, PWA only

New token prefix `ID_REF`, approved by Naor. A numeric incident number in a Microsoft Defender link is now replaced: full, defanged (`hXXps://`), scheme-less link text, the `incident2` form and links wrapped in another URL. The same number gets the same token where it is written as a reference to the incident (`Incident #123`, `Incident number: 123`, `IncidentNumber=123`, `"ProviderIncidentId":"123"`, `#123`, `אירוע 123`), in later pastes too. It does not join the plain sweep, so times, ports, counts and error codes with the same digits stay. Under 3 digits it is replaced only in the link. It follows the GUID option, and Restore returns the number. 26 new tests. Extension 1.12.2 is not changed. Not deployed. Notes: `releases/1.13.9/NOTES.md`.

## 1.13.8 (5 Nov 2026, night), names in "ORG - First Last" lines, mentions, tags, comma phones, resourceid, PWA only

Eight gaps from the third Sentinel storage paste, each with a synthetic fixture (15 new, 10 failed before). Names in `ORG - First Last` labels (To lists, the ticket header, the requester line) were replaced only when the first name was in the name list; the shape now vouches for them (site parenthesis, To/Cc/From header, repeated label, or a Requester label above), and the `(ORG-Site)` site becomes a GEO token. `Hi @First Last,` is matched as the same person as the To line. `pm_<first>_<last>` tags count as a person without the list. A phone with a comma after every digit, a `resourceid=` query value and Defender link text without a scheme are now replaced. `account activity.Review` is no longer a user. Four reported items were not reproduced (see NOTES). Extension 1.12.2 is not changed. Not deployed.

## 1.13.7 (5 Nov 2026, night), Azure portal and Defender links, storage account token, PWA only

Three gaps from a Sentinel storage-malware alert paste, each with a synthetic fixture (7 new in the group "Sentinel alert gaps"). A defanged (`hXXps://`) Azure portal or Defender link was shielded like an IOC, so its subscription, resource group, workspace, alert and tenant ids stayed readable: Microsoft console links are now processed, real defanged IOCs stay whole. A workspace name holding the word "sentinel" and a Defender alert id with a non-GUID shape (also in plain `https` links) are now tokenized. A storage account name no longer becomes USER from the "Compromised Entity" label: ARM resource names are claimed as CLOUD first, so the label, the sentence and the Resource ID share one token. No change to token formats. Notes: `releases/1.13.7/NOTES.md`.

## 1.13.6 (5 Nov 2026, night), "Copy message" is not a person, PWA only

From a screenshot: the page's "Copy message" and "Copy IOCs" buttons came out as `NAME_02 message` and `NAME_02 IOCs`. The word was "Copy". Any label that reads it as a person, organization or user (a "Customer:" or "user:" line, a "To:" line) saved it, and the sweep then replaced it everywhere, in later pastes too. Button and menu words (Copy, Paste, More, Original, Restore, Download, Share, Reply and similar) are now protected vocabulary, so the gate refuses them and a saved one stops replacing. Which line first produced it in the real ticket is still unknown. Fixtures 138/138, engine tests 34/34, sync 28/28. Extension unchanged.

## 1.13.5 (5 Nov 2026, evening), leaks and false positives from the Sentinel alert paste, PWA only

Six gaps fixed, each with a synthetic fixture (new group "Sentinel alert gaps", 10 fixtures, 8 failed before). A person's name inside a ticket tag (`pm_<first>_<last>_<suffix>`, also when the tags sit one per line under a "Tags" heading), a name before "is Idle" on an agent status line (the status word proves it is a person), and Israeli first names added to the name list. A 40-hex alert id after "External ID" and similar labels is masked even while the file-hash option is off, with a GUID token. A GUID cut after its first group (`5c0d7e21…`) reuses the token of the full GUID in the same paste. Links: a URL-encoded query value now ends at its `%22`, `%20` or `&` instead of swallowing the rest of the line, and a `%22` or `%2F` before a value counts as a separator, so tokens no longer eat the `22` or lose a quote. Property names built from everyday words (`UserAgent`) are never a person. Three reported items did not reproduce and stay open in STATUS. Fixtures 134/134, engine tests 34/34, sync 28/28. Extension unchanged.

## 1.13.4 and extension 1.12.2 (5 Nov 2026), Sync keeps working

Root cause: Sync was wired in fixed pairs of panes, so one click on the left overlay (or Find, leak locate, Restore's Formatted toggle) left two unpaired panes on screen and Sync stopped with the button still on. Sync off and on could not help, because it realigned a hidden pair. Now every scroll asks what each side is showing, and every pane swap is followed by a realign. Clicking the left overlay keeps your place. New `tests/sync.test.js` with a real mouse wheel: 28/28 on both builds, 12/28 on 1.13.3. `tools/release.sh` now names the extension folder from the extension's own version. Fixtures 124/124, engine tests 34/34.

## 1.13.3 (5 Nov 2026), broken JSON on Update user rows, PWA only

Root cause of `"displayName":NAME_01"displayName":…`: Entra Update user rows carry `"displayName":null,"modifiedProperties":[{…`. A JSON literal after a label was read as a value, so the text up to the next label became a NAME token and swallowed the closing quote and the `modifiedProperties` key. Now a JSON `null`, `true` or `false` after a label is not a value, and a name or organization containing JSON punctuation (`"`, braces, brackets) is never tokenized, which also stops such a value already saved in a case. Fixtures 124/124, engine tests 34/34. Extension unchanged.

## 1.13.2 (5 Nov 2026), application names are not people, PWA only

`displayName` inside `"app":{…}`, `"application":{…}` or `"servicePrincipal":{…}` is no longer learned as a person name (it became a NAME token, and a different one in each paste). New fixtures: app display name, and a saved NAME that swallowed JSON punctuation. Fixtures 122/122, engine tests 34/34. The broken `"displayName":NAME_03"displayName":…` JSON on Update user rows is still not reproduced. Extension unchanged.

## 1.13.1 (5 Nov 2026), Entra audit and Azure portal link gaps, PWA only

From the Authenticator re-registration investigation. Azure portal links: variable parts get their own tokens, separators kept, the share-link query is one token, and a token after `%2F` is now recognized by the shield (it was invisible there, which fused and swallowed pieces). Entra `modifiedProperties` attribute names are no longer learned as display names. `DeviceToken`, `PushToken` and similar keys mask the whole value. Hash algorithm names are protected. Fixtures 120/120, engine tests 34/34, built-in samples byte-identical to 1.13.0. Extension unchanged.

## 1.13.0 (5 Nov 2026), tokenization fixes, PWA only

Stages 1 to 3 of docs/TOKENIZATION_PLAN.md: one value gate with a protected vocabulary, applied to saved values too; defanged URLs shielded; detector fixes; French and name leak coverage; warnings. Fixtures 116/116, engine tests 34/34. The extension still runs the old engine. Deployed 5 Nov 2026 and checked on the live site. Details: releases/1.13.0/NOTES.md.

## 1.12.1 (5 Nov 2026), real-looking names out of the code

Replaced real-looking customer, person and host names with synthetic examples: comments, one visible hint, two public pages. No detection changed. Every fixture output is identical to 1.12.0 on both builds. Added `tools/release.sh`, which refuses a release when a denylisted name is in the source or the built archive, and `tests/release-guard.test.js`. The denylist grew from 15 to 60 hashes. Deployed 5 Nov 2026 and checked on the live site. Details: releases/1.12.1/NOTES.md.

## Project setup (5 Nov 2026), no product code changed

Moved the latest builds into `~/code/data-sanitizer`, in a releases/ layout. PWA from `datasanitizer-site-signal.zip` (29 Oct 2026), extension from `data-sanitizer-extension_52.zip` (23 Sep 2026). Added `tests/fixtures.test.js`, `tests/trace.js`, `tests/run-all.js`, the real-data guard and the pack tools. Baseline: engine tests 34/34; fixtures 27/66 on the PWA.
