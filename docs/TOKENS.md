# Tokens

Every token the engine can emit, what it means, and the formats around it that other things depend on: Restore, saved cases, exported mappings, and the AI reading the text. These formats are a public interface. Changing one needs Naor's approval first (docs/RULES.md). `tests/docs.test.js` checks the prefix table, the one-way and confidence columns, the header text and, since 1.15.2, the token notes' intro line and phrases against the code.

## Token format

- A token is `PREFIX_NN`: an uppercase prefix, an underscore, and a number padded to two digits (`HOST_01`, `IP_INT_12`, then `HOST_100`). Prefixes may hold underscores (`IP_INT`, `ID_REF`).
- Numbers count up per prefix, per case (`counters`). The first value of a prefix in a case is `_01`.
- The key of a value is its lower-case form, so the same value always gets the same token, whichever detector found it and in whichever paste of the case.
- A number already used by literal token-shaped text in the raw input is skipped (`mintFreshToken()`), so Restore never confuses the two.
- Composite values keep their punctuation outside the tokens: `DOMAIN_01\USER_01`, `HOST_01$` for a machine account, `HOST_01.DOMAIN_01` for a Windows default host or a known host with a domain suffix, `S-1-5-21-SID_01-502` for an account SID (the token holds the domain part, the RID stays; approved by Naor, 6 Nov 2026, release R2b), and each piece of an Azure portal link separately with its `/` and `%2F` kept. With "External domains" off (`#optExtDomain`), an address at a domain that is not the customer's keeps its domain readable after the token: `USER_05@phish-verify.example`, and `USER_05%40phish-verify.example` for a URL-encoded one (approved by Naor, 6 Nov 2026, release R5). The token stands for the whole address, not the local part: its key is the address in lower case, as with the checkbox on, so one address keeps one token with the checkbox on and off and in every paste, and an external address never shares a token with an internal account that has the same local part.
- The shield (`tokenShieldRegex()`) recognizes a token by its prefix and two or more digits, with no letter or digit before it (a `%2F` escape counts as a separator, and so does a token right before it, as in the doubled org of a ticket header bar, `ORG_01ORG_01`) and no digit after it.

## Prefixes

"Restore" says whether Restore returns the real value. One-way prefixes (css `secret`) never come back, and the engine never writes their values to disk: exports and saved cases carry `ONE_WAY_PLACEHOLDER` instead. Three actions of the analyst are the exception (docs/RULES.md, rule 3). "Confidence" is the default tier (`LOW_CONFIDENCE_PREFIXES`); low-confidence tokens go to the review queue.

| Prefix | Meaning | Categories (label in the Mappings table) | Restore | Confidence |
| --- | --- | --- | --- | --- |
| `GUID` | GUIDs, truncated ids, alert, device and tenant ids in links, ServiceNow `sys_id` values | GUID / UUID | yes | high |
| `HASH` | File hashes, only with the Hashes option | Hash / Checksum | yes | high |
| `MAC` | MAC addresses | MAC Address | yes | high |
| `SID` | Windows account SIDs. For `S-1-5-21` the token is the domain part only (`S-1-5-21-SID_01-502`), shared by every account of the domain; `S-1-5-80` and `S-1-12-1` SIDs are one whole token. Before 1.13.13 an `S-1-5-21` SID was one whole token: those saved mappings still restore | Windows SID | yes | high |
| `DOMAIN` | Domains and realms, NetBIOS names | Domain (FQDN), Domain / Realm, Domain (field) | yes | high |
| `USER` | Accounts: emails, `domain\user`, usernames from fields and sentences. With External domains off, an address at an external domain shows as `USER_05@domain` | User (Email), User (Domain\User), Username (field), Username (log text) | yes | high |
| `HOST` | Host names, machine accounts. A host read only from its place in rows (1.14.4) is low confidence, so it goes to the review queue | Hostname, Machine Account ($), Hostname (log text), Hostname (by position) | yes | high |
| `IP_INT` | Internal IPv4 (RFC 1918, loopback, link-local, CGNAT) | IPv4 (Internal) | yes | high |
| `IP_EXT` | External IPv4, only with an external-IP option | IPv4 (External) | yes | high |
| `IP6_INT` | Internal IPv6 | IPv6 (Internal) | yes | high |
| `IP6_EXT` | External IPv6 | IPv6 (External) | yes | high |
| `CLOUD` | Cloud resource ids and names: ARNs, typed ids, Azure resource names | Cloud Resource ID | yes | high |
| `ID_REF` | Incident numbers from Defender links, Cortex XSIAM incident, case and alert numbers, and their reference contexts; ServiceNow record numbers (`SCTASK0012345`), one whole token; since 1.15.10 a Sentinel or Defender incident number outside a link (a "Similar incidents" list, `Defender incident 11856`, `IncidentNumber`; Naor, 24 Nov 2026), while the SOC's own Zendesk ticket numbers stay readable; since 1.15.11 also when a Zendesk ticket's number equals an incident number of the paste (after a ticket or Zendesk label, or in a Zendesk ticket table's ID column; Naor, 24 Nov 2026) | Reference ID | yes | high |
| `ORG` | Organizations: labels, legal suffixes, Watch List `= ORG` | Organization | yes | low |
| `NAME` | People | Person Name, Display Name (field) | yes | low |
| `GEO` | City, coordinates, a site name in `(ORG-Site)` or after the org in a group path; an office or city after its label (since 1.14.8, with a number since 1.14.9); a city of the list and a city in an address (since 1.14.9) | Location / Geo | yes | low |
| `PHONE` | Phone numbers | Phone Number | yes | low |
| `ADDRESS` | Street addresses | Street Address | yes | low |
| `DATE` | Dates, only with the Dates option | Date | yes | low |
| `ZIP` | Postal codes | Postal Code | yes | low |
| `DEPT` | Department field values | Department (field) | yes | low |
| `TITLE` | Job titles | Title (field) | yes | low |
| `DESC` | Description field values (Hebrew only) | Description (field) | yes | low |
| `SECRET` | Passwords, keys, tokens, OTP codes, high-entropy strings, encoded blobs | Secret / Credential | no (one-way) | high |
| `CARD` | Payment cards (Luhn-checked) | Payment Card | no (one-way) | high |
| `SSN` | US SSN; Israeli ID numbers that an ID label vouches for (`ת"ז`, `תעודת זהות`, `ID number`, `National ID`…, also a list after the label or a table column) | SSN / National ID | no (one-way) | high |
| `IBAN` | Bank accounts | IBAN / Bank Account | no (one-way) | high |

Some detectors override the default tier: the high-entropy catch-all mints `SECRET` at low confidence, and a host read only from its place in rows (`HOST`, category "Hostname (by position)", since 1.14.4) is low confidence too. An Israeli ID next to an ID label is `SSN` at the default tier (since 1.13.12: the label vouches for it); a number that passes the checksum with no label stays readable and is offered in the review queue.

Other prefixes:

- `TERM` is the default prefix of a Watch List term with no `= PREFIX`.
- A Watch List term is never one-way, whatever prefix it names: `x = SECRET` mints a `SECRET_NN` token with css `custom`, which restores and is exported with its value.
- A Watch List line `Contoso = CLIENT` creates its own prefix (`CLIENT_01`). Custom regex patterns (`EMP-[0-9]{5} => USER`) and host patterns use the prefix they name.
- `IP` and `ID` are reserved (`RESERVED_PREFIXES`) so old or custom tokens with those prefixes are never re-tokenized.
- A value whose original is very short or only everyday words is flagged `weak` (`isWeakOriginal()`) and lands in the review queue.

## What travels with the text

### AI prompt header

With "AI prompt header" on (`#chkPromptHeader`, default on), Copy and Export in Sanitize mode put this text before the output (`exportText()`). Since 1.14.2 its separator line names the build that sanitized the text (`APP_VERSION`, such as `----- SANITIZED LOGS (Data Sanitizer 1.14.2) -----`), so an investigation chat can report which version made a paste (approved by Naor, 7 Nov 2026). Up to 1.14.1 the line was `----- SANITIZED LOGS -----`. Nothing else in the header changed, and nothing is added with the header off or in Restore mode.

```text
The following logs have been sanitized: real values were replaced with consistent placeholder tokens (e.g. HOST_01, USER_01, IP_INT_01, SECRET_01). Each token is a stable identifier — the same token always refers to the same original value. Keep these tokens unchanged in your analysis and reference them by name; do not invent real values for them.

----- SANITIZED LOGS (Data Sanitizer <APP_VERSION>) -----
<sanitized text>
```

Since 1.15.21 (approved by Naor on 30 Nov 2026, "yes for all") a case saved in Cases adds its number on a line of its own after the first paragraph, which is unchanged: `Case C-0042` (`caseHeaderPart()`), so an AI chat names the case and Naor finds it again. A case not saved (free plan, "Remember on this browser" off, nothing sanitized yet) has no such line.

Since 1.15.2 (release R13b, approved by Naor on 8 Nov 2026, "including the change to the copied output") the header can hold a "Token notes" part between the instruction and the separator line (below). The block above is the whole header when no token of the output has a note: byte for byte the header of 1.15.1.

### Token notes

A real name carries meaning the AI loses with the token: `DC01` is a domain controller, `svc_backup` a service account, a lookalike of the customer's domain means phishing. The token notes give that meaning back without any real value: one line per token of the output that a name pattern gives a hint, read from the real values the case holds for that token in this tab (`tokenNotes()` in the engine, docs/ENGINE.md, "Token notes"; formatted by `tokenNotesPart()` in the page). They are part of the AI prompt header, so they follow its switch: none with the header off, none in Restore mode, none in the output pane itself. A copy holds at most `TOKEN_NOTES_MAX` (200) lines, then a line `(N more tokens have notes)` (kept: decided by the run's chat at Naor's request, 9 Nov 2026). Nothing is saved: the notes are read from the mapping each time the output is copied or exported.

The part starts with this line (`TOKEN_NOTES_INTRO`), then `TOKEN: note` lines (hosts, then accounts, domains and internal IPs, each by number), then one blank line before the separator:

```text
Token notes (hints from name patterns in the original values; they may be wrong, and they contain no real values):
```

An example, on synthetic values (`DC01`, `DESKTOP-AB12CD3`, `svc_backup`, a guest UPN with the guest's own address, `Customer: Contoso` with `contoso.com` and `c0ntoso.com`, two internal IPs in one /24):

```text
Token notes (hints from name patterns in the original values; they may be wrong, and they contain no real values):
HOST_01: domain controller
HOST_02: personal machine (Windows default name)
USER_01: guest account (#EXT#) of USER_03
USER_02: service account
DOMAIN_02: resembles DOMAIN_01 (one character changed)
IP_INT_01: same /24 subnet as IP_INT_02
IP_INT_02: same /24 subnet as IP_INT_01
```

A note is made only of the phrases below, tokens, the subnet size and a count; never of a real value or any piece of one (ROADMAP R13b item 3). A note that would spell a real value of the case whole is dropped: a host named `EXCHANGE` gets no note, and while it is in the case no other host gets "Exchange server" either. A wrong hint is worse than none (item 4): a pattern counts only where it is unambiguous, and patterns that disagree give no note.

| Key | Phrase | When |
| --- | --- | --- |
| `dc` | domain controller | A host whose name has `dc` as its last word, only digits after it (`DC01`, `nyc-dc-02`), or `rodc`, `addc` anywhere |
| `sql` | SQL server | `sql`, `mssql`, `sqlsrv` as a word of the name |
| `exchange` | Exchange server | `exch`, `exchange` as a word |
| `file` | file server | `fileserver`, `filesrv`; `fs`, `file`, `files` as the last word |
| `adfs` | ADFS server | `adfs` as a word |
| `ca` | certificate authority | `pki`, `adcs`, `rootca`, `subca`, `issuingca`; `ca` as the last word |
| `web` | web server | `iis`; `web`, `www` as the last word |
| `server` | server | `srv`, `svr`, `server`; `app`, `rds` as the last word; or two different server roles in one name. For every host role: only when no other word of the name says the machine is something else (a device, a service or a room word such as `printer`, `cam`, `pos`, `kiosk`, `api`, `forex`; an everyday word of four letters or more such as `rate`, `room`; a word in another script), so `exchange-rate-svc`, `server-room-cam`, `printer-dc`, `ca-москва` get none (review round 1) |
| `workstation` | workstation | `wks`, `wkst`, `wkstn`, `workstation`, `laptop`, `desktop`; `ws`, `pc`, `lt` as the last word, or as the first word of a longer name (`WS-FIN-07`) |
| `winDefault` | personal machine (Windows default name) | Windows' own 15-character shape: `DESKTOP-` and exactly seven random letters and digits, or `LAPTOP-` and exactly eight, holding no word (`DESKTOP-KIOSK01`, `DESKTOP-SALES01` are named machines; `LAPTOP-` and seven is a named laptop, a workstation) |
| `service` | service account | An account with `svc`, `srvc`, `svcacct` or `gmsa` as its first or last word (`svc_backup`, `sql-svc`), or alone; not `svc-desk.jroe`, and "service" as a job or team word names nothing (`service.manager`, `customer.service@`) |
| `admin` | admin account | An account with `adm` or `admin` as its first or last word beside a user handle (`adm-jroe`, `jroe.admin`), or alone; not beside a job, team or department word (`admin.assistant`, `hr.admin`) |
| `adminService` | admin service account | Both (kept: decided by the run's chat at Naor's request, 9 Nov 2026) |
| `mailbox` | shared mailbox | An address whose whole local part is mailbox words (`info`, `support`, `helpdesk`, `billing`, `soc`…), with at most one department word (`it-support`) |
| `guest` | guest account (#EXT#) | A guest UPN (`…#EXT#@…`) |
| `guestOf` | guest account (#EXT#) of | The same, when the case holds the guest's own address: followed by that address's token (Naor's decision of 9 Nov 2026: the guest UPN and its own address stay two tokens, linked) |
| `resembles` | resembles | A domain that imitates the customer's: followed by the customer's DOMAIN token and the kind of change, in brackets. Never on the customer's own domains: a domain a customer-domain label names (UPNSuffix, DnsDomain, NT Domain, Account Domain…), and for "one character changed" and "a hyphen added" only that exact domain (a label naming a subdomain covers "a word added" and "another top-level domain"). Since review round 2 never because an account shares the address's handle or is linked to it, and never because of a UPN alone: the classic BEC sender writes the employee's handle at a lookalike (`jroe` at `c0ntoso.com` beside `CONTOSO\jroe` gets "one character changed") |
| `resemblesName` | resembles the name of | The same, measured on the names alone: followed by the customer's organization, NetBIOS domain, tenant or internal domain token (kept: decided by the run's chat at Naor's request, 9 Nov 2026) |
| `address` | address at a domain that | Before "resembles …", for an address at such a domain (after the account's kind when it has one: `shared mailbox; address at a domain that resembles DOMAIN_01 (one character changed)`; kept: decided by the run's chat at Naor's request, 9 Nov 2026) |
| `changed` | one character changed | The kind of change (the fixed list Naor approved for R13b): one letter or digit replaced (`c0ntoso`) |
| `added` | one character added | One letter or digit inserted (`contosso`). With `missing`, decided by the run's chat at Naor's request (9 Nov 2026): the classic typosquats of a BEC, and the note names only the kind. Against the customer's organization or own public domain only, never against a NetBIOS, tenant or internal name (often the name cut short), and only for a name of six letters or more (`TOKEN_NOTE_MIN_NAME_ADDED`, review round 3: `asko.com` is no lookalike of Tasko); never exempted unless a customer-domain label names that exact domain |
| `missing` | one character missing | One letter or digit left out (`contso`); as `added` |
| `hyphen` | a hyphen added | A hyphen inserted (`con-toso`) |
| `word` | a word added | A word before or after the whole name, with or without a hyphen (`contoso-secure`, `securecontoso`) |
| `tld` | another top-level domain | The customer's name under another registrable ending, beside one of the customer's own public domains (`contoso.co` beside a labelled `contoso.com`); documentation endings such as `example` never count, and two endings neither of which is shown to be the customer's get none |
| `subnet` | same /24 subnet as | Internal IPs (not loopback) whose first three numbers are the same: the first of them in the output names the others, each other names the first |
| `and`, `more` | and, more | `… and 2 more`, when one subnet note would name more than eight tokens |

The customer's names, for the domain notes, come from the case: its organizations (the name without a legal suffix), its NetBIOS domains, its Entra tenant (`<name>.onmicrosoft.com`), the domain of a host written with it (`HOST_01.DOMAIN_01`) or of a `DOMAIN\user` pair, its own domains (above), and its public domains with one of these names. A NetBIOS domain, a tenant or an internal domain is often the customer's name cut short or lengthened (`WOODG` for `woodgrove.com`), so against them only "one character changed" and "a hyphen added" count, not "a word added", "one character added" or "one character missing". With no sign of the customer, two domains a character apart get no note. Since 1.15.2 a registrable public domain is a token of its own unless it is labelled as the customer's (`domainAliasToken()` folds only the customer's directory spellings: docs/ENGINE.md, "Identity and merging"), so an attacker's `contoso.co` and the customer's `contoso.com` are two tokens and the note can tell them apart. A note never spells a real value of the case, compared on letters and digits only (`SQL-SERVER` gets no "SQL server"); a generic role word inside a longer name is the meaning, not a piece (`sql01` gives "SQL server"; accounts named only `adm` or `svc` get their kind: a generic word identifies no one).

### Attribution lines

When attribution is on (`attributionOn()`: always on the free plan, on by default in a trial, off by default with a paid license, `#chkAttribution` for Pro and trial), one line is added at the end:

- Sanitize output: `SIG_SANITIZED`, "[Context: entities tokenized for privacy via datasanitizer.app — tokens are deterministic and reversible.]" It is added whenever attribution is on, with or without the AI prompt header (since 1.13.14), so on the free plan it is always there. With the header off it follows the output after one blank line.
- Restore output: `SIG_RESTORED`, "— Sanitized & restored locally via datasanitizer.app"

### Token legend

"Copy legend" (`copyLegend()`) copies `TOKEN = Category` lines, the related tokens, and which forms one entity appeared in (username, email…). It never holds a real value.

## Files with real values

These hold the real values (except one-way ones), so they stay with the analyst and never go into an AI chat. Since 1.14.10 their names start with `REAL-DATA-`, followed by the kind, the open case's name when there is one, and the local time (docs/UI_AND_STORAGE.md, "Files in and out"); reading them back does not depend on the name:

| File | Made by | Shape |
| --- | --- | --- |
| Mapping JSON `REAL-DATA-mapping-<case name>-<time>.json` | `buildJson()` | `{ tool, generated_at, total_mappings, note, mappings: [{ original_value, anonymized_token, category, related_token?, canonical? }] }` |
| Mapping CSV `REAL-DATA-mapping-<case name>-<time>.csv` | `buildCsv()` | Columns: Original Value, Anonymized Token, Category |
| Case file `REAL-DATA-case-<case name>-<time>.json` (before 1.14.10 `data-sanitizer-case.json`) | `currentCase()` | `{ kind: 'data-sanitizer-case', version: 1, savedAt, mapping: [records as above, plus person?], config }` |
| Restored reply `REAL-DATA-restored-<case name>-<time>.txt` (since 1.15.8, the AI reply area; also Restore mode's Export) | `exportReply()` | The restored text, with the attribution line when it is on: the same text as Copy, never read back |

Reading them back, both through `loadMappingRecords()`, which adds the records to the open case's mapping and sets each prefix counter to the highest number it saw, so new tokens never collide:

- Import mapping (`#btnImport`) reads a mapping JSON (`mappings`, or a bare array). A case file gives "No mappings found".
- Open case (`#btnOpenCase`) reads a case file (`mapping`). Since 1.14.0 it does not apply the file's saved config: the Watch List and the other rules stay as they are (docs/RULES.md, rule 10). The file keeps its `config`. A mapping JSON loads no rows.
- Neither reads the CSV.

A History record (a case in the Cases sidebar) stores the same `currentCase()` object (docs/UI_AND_STORAGE.md). Opening it restores the mapping only, never its `config`.

## Restore rules

- Each token restores to its original. For merged tokens: the `canonical` entry's original. Manual Merge and the person-name rules set it; since 1.13.14 the automatic identity and domain merges set it too, on the variant the token was first given to (docs/ENGINE.md, "Identity and merging"). Only a merged group with no canonical (one imported that way) still restores to the variant stored last.
- Matching is case-insensitive, longest token first, with no digit allowed after the token (`USER_1` never matches inside `USER_12`) but a letter allowed (`ORG_02computer`). A token glued right after another token also matches (`ORG_01ORG_01`).
- One-way tokens stay as tokens, and the analyst is told.
- `USER_05@phish-verify.example` (External domains off) restores to `billing@phish-verify.example`, the address once, not followed by its domain again; so does `USER_05` alone, and `USER_05%40phish-verify.example` for a URL-encoded address. Each address of a token restores as it was written (`buildRestoreMap()`). Since 1.14.1 the same holds for an AI reply that adds the right domain after any address token.
- `DOMAIN_01\USER_02` (one backslash or two) restores as the pair was written, the domain in its own letter case (since 1.15.1, R13): one account is one USER token with its UPN and bare name, and the pair is a key of its own (`buildRestoreMap()`), so `CONTOSO\jroe` and `jroe@contoso.example` both come back as written while the token alone gives back the form the case writes alone (the bare account, else the address). In the same tab: a mapping loaded from a file keeps no `domain\user` key.
- Spellings of one entity share its token (since 1.15.1, R13, Naor's principle of 9 Nov 2026: one token per entity), so where one entity is written several ways the token restores one of them: an address and its URL-encoded form (`aiko%40wingtip.example`) restore as the plain address once the case has written it plainly (the encoded form alone restores as written), except in a link's query, where `user=USER_01` restores with the encoded address as written (review round 2); one MAC written with colons, dashes or dots, or one IPv6 address compressed and full, restores as the spelling it was first given to. The customer's directory spellings of one domain share a DOMAIN token and restore as the spelling it was first given to: its NetBIOS name, a domain under an internal ending, the Entra tenant and a public domain labelled as the customer's (UPNSuffix, DnsDomain, an account's or a UPN's domain). Since 1.15.2 (review round 1 of R13b) any other registrable domain with the same first label (an attacker's `contoso.co`, `contoso.com.login-verify.co`) has its own token, so an AI's advice about it never restores as the customer's domain; an unlabelled `contoso.com` beside `CONTOSO` is then a token of its own too (docs/ENGINE.md, "Identity and merging"). A company's legal suffix stays readable after its token (`ORG_01 B.V.`, Naor's decision of 9 Nov 2026: one company for the AI, Restore exact, the legal form identifies nothing alone), so `Sentrix` and `Sentrix B.V.` both restore as written: the row of the value with its suffix (category ending " (suffix readable)") gives back the name alone. A company whose name is an everyday phrase or a person's name keeps its suffix inside its token, as before.
- A token once given out keeps restoring for the rest of the case (since 1.15.1, review round 1). When an entity's two tokens merge, the one given out first survives; a retired token an earlier paste gave out keeps one row (its category ending " (earlier token)", linked to the survivor), so an AI reply about that paste still restores. A guest UPN and the guest's own address stay two tokens, linked (R10b, confirmed for R13 on 9 Nov 2026): one token would hide from the AI that the sign-in account is a guest in the customer's tenant; R13b's token notes tell the AI the link.
- An `S-1-5-21-SID_01-502` SID restores to the full SID: the token gives back the domain part, the rest of the SID is plain text. A whole-SID token from a mapping saved before 1.13.13 still restores to its full SID.
- Restore needs the case's mapping: in the same tab, from the Cases sidebar, or from an imported mapping or case file.
- Since 1.15.8 (R20) the AI reply area under the panes in Sanitize mode restores with these same rules (`buildRestoreMap()`, `restoreText()`), and marks, without restoring, a word shaped like a token that is not a token of the case: as the engine writes a token, or in another letter case standing alone as a word (docs/UI_AND_STORAGE.md, "AI reply").
