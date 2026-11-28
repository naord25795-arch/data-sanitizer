'use strict';
// The synthetic corpus of the byte-identical baseline (release R8, 1.14.5): SOC-style inputs and one large log, made by
// a seeded generator, so the same text comes out on every machine and nothing is stored. Every value is synthetic and
// built at run time from parts (addresses, IPs, GUIDs, keys), so this file holds no real-looking literal.
//   cases()     at least 300 inputs, one per id ("c000" …), each a template or, every 6th, a mixed paste of several
//   largeLog()  one log of more than 400,000 characters
//   VARIANTS    the settings each input runs under (screen state in the browser, a settings object in Node)

function rng(seed) {           // mulberry32
  let a = seed >>> 0;
  return () => { a = (a + 0x6D2B79F5) >>> 0; let t = a; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
}
function kit(r) {
  const int = (a, b) => a + Math.floor(r() * (b - a + 1));
  const pick = a => a[Math.floor(r() * a.length)];
  const hex = n => { let s = ''; for (let i = 0; i < n; i++) s += '0123456789abcdef'[int(0, 15)]; return s; };
  const alnum = (n, set) => { set = set || 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'; let s = ''; for (let i = 0; i < n; i++) s += set[int(0, set.length - 1)]; return s; };
  const digits = n => { let s = String(int(1, 4)); while (s.length < n) s += int(0, 9); return s; };
  const guid = () => [hex(8), hex(4), '4' + hex(3), pick(['8', '9', 'a', 'b']) + hex(3), hex(12)].join('-');
  const ipInt = () => pick([() => [10, int(0, 255), int(0, 255), int(1, 254)], () => [172, int(16, 31), int(0, 255), int(1, 254)], () => [192, 168, int(0, 255), int(1, 254)]])().join('.');
  const ipExt = () => pick([[203, 0, 113], [198, 51, 100], [192, 0, 2], [int(23, 90), int(1, 250), int(1, 250)]]).concat(int(1, 254)).join('.');
  const ip6 = () => pick(['fd00:' + hex(4) + ':' + hex(4) + '::' + hex(3), '2001:db8:' + hex(4) + ':' + hex(4) + '::' + hex(2), 'fe80::' + hex(4) + ':' + hex(4) + ':' + hex(4) + ':' + hex(4)]);
  const mac = () => Array.from({ length: 6 }, () => hex(2)).join(pick([':', '-'])).toUpperCase();
  const luhn = body => { let s = 0, alt = true; for (let i = body.length - 1; i >= 0; i--) { let n = +body[i]; if (alt) { n *= 2; if (n > 9) n -= 9; } s += n; alt = !alt; } return body + ((10 - s % 10) % 10); };
  const card = () => luhn('4' + digits(14).slice(1).padStart(14, '0'));
  const ilId = () => { const b = digits(8); let s = 0; for (let i = 0; i < 8; i++) { let n = +b[i] * (i % 2 ? 2 : 1); if (n > 9) n -= 9; s += n; } return b + ((10 - s % 10) % 10); };
  return { int, pick, hex, alnum, digits, guid, ipInt, ipExt, ip6, mac, card, ilId };
}

const ORGS = ['Contoso', 'Fabrikam', 'Northwind', 'Tailspin', 'Woodgrove', 'Adatum', 'Litware', 'Proseware', 'Wingtip'];
const FIRST = ['Dana', 'Jane', 'John', 'Lukas', 'Karim', 'Petra', 'Yael', 'Claire', 'Paul', 'Anna', 'Marco', 'Ian', 'Hélène', 'Aoife', 'Noa', 'Omar', 'Mei', 'Ravi'];
const LAST = ['Levi', 'Roe', 'Doe', 'Brenner', 'Haddad', 'Lindqvist', 'Cohen', 'Dupont', 'Bernard', 'Keller', 'MacLeod', 'Martin', 'Okafor', 'Tanaka', 'Silva', 'Novak'];
const HEB_FIRST = ['דנה', 'יעל', 'נועה', 'אורי', 'משה'];
const HEB_LAST = ['לוי', 'כהן', 'מזרחי', 'פרץ', 'ביטון'];
const SITES = ['Riverside', 'Harbor', 'Northgate', 'Lakeside', 'Hilltop'];
const COUNTRIES = ['Germany', 'France', 'Israel', 'Spain', 'Poland'];
const APPS = ['Microsoft Office', 'Azure Portal', 'Microsoft Teams', 'Outlook Mobile', 'Azure CLI'];
const ROLES = ['srv', 'dc', 'sql', 'fs', 'app', 'web', 'exch', 'ws', 'pc', 'vm'];
const PROSE = ['Reputation checks were not associated with known malicious activity.', 'Please let us know if the activity is expected and legitimate.',
  'Microsoft Sentinel, Microsoft Defender, Cortex XDR, MDR, AiTM', 'Error AADSTS50173, ResultType 50140, T1078, T1539', 'User agent shifted to Firefox on macOS.',
  'The account was disabled pending review.', 'Data center related - US', 'Global Services', 'Copy message', 'Copy IOCs'];

function ctx(r) {
  const k = kit(r);
  const org = k.pick(ORGS), org2 = k.pick(ORGS.filter(o => o !== org));
  const first = k.pick(FIRST), last = k.pick(LAST), first2 = k.pick(FIRST), last2 = k.pick(LAST);
  const nb = org.toUpperCase().slice(0, k.int(4, 8));
  const dom = org.toLowerCase() + k.pick(['.local', '.corp', '.com', '-corp.local', '.internal']);
  const pub = org.toLowerCase() + k.pick(['.com', '.example', '.test']);
  const user = k.pick([(first[0] + last).toLowerCase(), first.toLowerCase() + '.' + last.toLowerCase(), 'svc-' + k.pick(['backup', 'sql', 'scan']), 'adm-' + last.toLowerCase(), last.toLowerCase() + k.int(1, 99)]);
  const host = k.pick([() => k.pick(['DESKTOP-', 'LAPTOP-']) + k.alnum(7, 'ABCDEFGHJKLMNPQRSTUVWXYZ0123456789'), () => nb.slice(0, 3).toLowerCase() + '-' + k.pick(['ny', 'lon', 'tlv']) + '-' + k.pick(ROLES) + k.int(1, 9), () => k.pick(ROLES).toUpperCase() + '-' + k.int(10, 99), () => k.pick(['fin', 'hr', 'mkt']) + '-lt-' + String(k.int(1, 40)).padStart(2, '0'), () => nb.toLowerCase().slice(0, 5) + k.int(1, 9) + 'srv' + String(k.int(1, 200)).padStart(3, '0')])();
  const email = user.replace(/^(svc|adm)-/, '') + '@' + pub, upn = user + '@' + pub;
  return { k, org, org2, first, last, first2, last2, nb, dom, pub, user, host, email, upn, site: k.pick(SITES), country: k.pick(COUNTRIES) };
}

const T = [
  // 0 Windows logon success
  c => `An account was successfully logged on.\nSubject:\n\tSecurity ID:\t\tS-1-5-18\n\tAccount Name:\t\t${c.host}$\n\tAccount Domain:\t\t${c.nb}\n\tLogon ID:\t\t0x3E7\nNew Logon:\n\tSecurity ID:\t\tS-1-5-21-${c.k.int(1e8, 4e9)}-${c.k.int(1e8, 4e9)}-${c.k.int(1e8, 4e9)}-${c.k.int(1100, 9000)}\n\tAccount Name:\t\t${c.user}\n\tAccount Domain:\t\t${c.nb}\n\tLogon GUID:\t\t{${c.k.guid()}}\nNetwork Information:\n\tWorkstation Name:\t${c.host}\n\tSource Network Address:\t${c.k.ipInt()}\n\tSource Port:\t\t${c.k.int(1024, 65000)}`,
  // 1 Windows logon failure
  c => `EventID=4625 An account failed to log on. Account Name: ${c.user} Account Domain: ${c.nb} Failure Reason: Unknown user name or bad password. Workstation Name: ${c.host} Source Network Address: ${c.k.ipExt()} Logon Type: 3`,
  // 2 Sysmon process create
  c => `Process Create:\nUtcTime: 2026-11-07 10:${c.k.int(10, 59)}:${c.k.int(10, 59)}.123\nProcessGuid: {${c.k.guid()}}\nImage: C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\nCommandLine: powershell.exe -NoP -W Hidden -enc ${c.k.alnum(60)}==\nUser: ${c.nb}\\${c.user}\nHashes: SHA256=${c.k.hex(64).toUpperCase()},IMPHASH=${c.k.hex(32).toUpperCase()}\nParentImage: C:\\Windows\\explorer.exe\nParentCommandLine: C:\\Windows\\explorer.exe\nComputer: ${c.host}.${c.dom}`,
  // 3 Entra sign-in CSV
  c => { const rows = Array.from({ length: c.k.int(2, 5) }, () => `2026-11-07T0${c.k.int(1, 9)}:1${c.k.int(0, 9)}:00Z,${c.upn},${c.first} ${c.last},${c.k.ipExt()},${c.k.pick(APPS)},Browser,${c.host},${c.k.pick(['DE', 'FR', 'IL', 'US'])},${c.k.pick(['0', '50126', '50140'])},${c.k.pick(['success', 'failure', 'notApplied'])}`);
    return 'CreatedDateTime,UserPrincipalName,UserDisplayName,IPAddress,AppDisplayName,ClientAppUsed,DeviceName,Location,ResultType,ConditionalAccessStatus\n' + rows.join('\n'); },
  // 4 Azure activity JSON
  c => JSON.stringify({ caller: c.upn, operationName: 'Microsoft.Storage/storageAccounts/listKeys/action', resourceId: `/subscriptions/${c.k.guid()}/resourceGroups/rg-${c.org.toLowerCase()}-prod/providers/Microsoft.Storage/storageAccounts/st${c.org.toLowerCase()}${c.k.int(10, 99)}`, correlationId: c.k.guid(), claims: { ipaddr: c.k.ipExt(), name: c.first + ' ' + c.last, 'http://schemas.microsoft.com/identity/claims/tenantid': c.k.guid() }, level: 'Informational' }),
  // 5 Defender / MDI entities
  c => `Alert: Suspicious SAMR query\nEntities - 1, Name:${c.user}, NTDomain:${c.nb}, UPNSuffix:${c.pub}, Sid:S-1-5-21-${c.k.int(1e8, 4e9)}-${c.k.int(1e8, 4e9)}-${c.k.int(1e8, 4e9)}-${c.k.int(1100, 9000)}, AadUserId:${c.k.guid()}, Type:account, 2, HostName:${c.host}, DnsDomain:${c.dom}, MdatpDeviceId:${c.k.hex(40)}, Type:host, 3, Address:${c.k.ipInt()}, Type:ip\nLastExternalIpAddress:1, Address:${c.k.ipExt()}`,
  // 6 Firewall CEF
  c => `<134>Nov 07 10:01:02 fw01 CEF:0|Acme|FW|1.0|100|Traffic|3|src=${c.k.ipInt()} dst=${c.k.ipExt()} spt=${c.k.int(1024, 65000)} dpt=${c.k.pick([22, 443, 3389, 445])} suser=${c.nb}\\${c.user} shost=${c.host} dhost=${c.k.pick(['update-cdn-check.com', 'login-verify.example', 'cdn.example.net'])} act=${c.k.pick(['allow', 'deny'])}`,
  // 7 sshd
  c => Array.from({ length: c.k.int(2, 4) }, () => `Nov  7 10:0${c.k.int(0, 9)}:${c.k.int(10, 59)} ${c.host} sshd[${c.k.int(1000, 40000)}]: Failed password for invalid user ${c.k.pick([c.user, 'admin', 'oracle', 'test'])} from ${c.k.ipExt()} port ${c.k.int(1024, 65000)} ssh2`).join('\n'),
  // 8 Proxy log with a token and an email in the query
  c => `${c.k.ipInt()} - ${c.user} [07/Nov/2026:10:01:02 +0000] "GET https://app.${c.pub}/api/v1/items?token=${c.k.alnum(32)}&email=${encodeURIComponent(c.email)}&sig=${c.k.alnum(24)} HTTP/1.1" 200 ${c.k.int(100, 9000)} "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"`,
  // 9 Ticket text: requester, To line, greeting, signature
  c => `Customer: ${c.org}\nRequester\n${c.org} - ${c.first} ${c.last} (${c.org}-${c.site})\nTo: ${c.org} - ${c.first2} ${c.last2}, ${c.org} - SOC\nHi ${c.first},\nWe observed suspicious sign-ins for ${c.upn} from ${c.k.ipExt()} (${c.country}).\nPlease let us know if the activity is expected and legitimate, if NOT:\nreset the credentials of the affected user account.\nBest regards,\n${c.first2} ${c.last2}\nSOC Analyst\n${c.org2} Ltd`,
  // 10 Secrets
  c => `AWS_ACCESS_KEY_ID=AKIA${c.k.alnum(16, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567')}\nAWS_SECRET_ACCESS_KEY=${c.k.alnum(40)}\npassword=${c.k.alnum(10)}!\nAuthorization: Bearer eyJ${c.k.alnum(20)}.eyJ${c.k.alnum(30)}.${c.k.alnum(26)}\nDB="postgres://svc:${c.k.alnum(8)}@${c.host}:5432/app"\napi_key=sk-${c.k.alnum(32)}\nclient_secret=${c.k.alnum(34)}`,
  // 11 Hebrew identity block
  c => `שם: ${c.k.pick(HEB_FIRST)} ${c.k.pick(HEB_LAST)}\nת"ז: ${c.k.ilId()}\nטלפון: 05${c.k.int(0, 8)}-${c.k.int(100, 999)}${c.k.int(1000, 4999)}\nכתובת: רחוב הרצל ${c.k.int(1, 120)}, תל אביב\nמחלקה: כספים\nאימייל: ${c.email}`,
  // 12 Network identifiers
  c => `DeviceId: ${c.k.hex(40)} MAC ${c.k.mac()} IPv6 ${c.k.ip6()} sha256 ${c.k.hex(64)} md5 ${c.k.hex(32)} GUID ${c.k.guid()} host ${c.host}`,
  // 13 Microsoft console links
  c => `Open in portal: https://portal.azure.com/#@${c.org.toLowerCase()}.onmicrosoft.com/resource/subscriptions/${c.k.guid()}/resourceGroups/rg-sec/providers/Microsoft.OperationalInsights/workspaces/law-${c.org.toLowerCase()}-sentinel/overview\nDefender: https://security.microsoft.com/incidents/${c.k.int(10000, 49999)}?tid=${c.k.guid()}\nAlert: https://security.microsoft.com/alerts/da${c.k.hex(18)}_${c.k.int(100000, 499999)}\nOpen Sentinel incident #${c.k.hex(8)}…`,
  // 14 XSIAM and ServiceNow references
  c => `Cortex XSIAM · ${c.org} · Incident #${c.k.int(1000, 49999)}\nOpen investigation #${c.k.int(1000, 49999)}\ncaseId=${c.k.int(1000, 49999)}\nSCTASK00${c.k.int(10000, 49999)}${c.k.int(10, 99)} RITM00${c.k.int(10000, 49999)}${c.k.int(10, 99)}\nsys_id=${c.k.hex(32)}`,
  // 15 KQL
  c => `SigninLogs\n| where UserPrincipalName == "${c.upn}"\n| where IPAddress == "${c.k.ipExt()}"\n| where AppDisplayName == "${c.k.pick(APPS)}"\n| project TimeGenerated, UserPrincipalName, IPAddress, ResultType`,
  // 16 PowerShell
  c => `Get-ADUser -Identity ${c.user} -Server ${c.k.pick(ROLES)}${c.k.int(1, 9)}.${c.dom} | Set-ADAccountPassword -Reset -NewPassword (ConvertTo-SecureString "${c.k.alnum(12)}" -AsPlainText -Force)\nInvoke-Command -ComputerName ${c.host} -ScriptBlock { Get-Process }`,
  // 17 Prose that must stay
  c => Array.from({ length: c.k.int(2, 5) }, () => c.k.pick(PROSE)).join('\n'),
  // 18 Phones, IBAN, card, SSN
  c => `Call ${c.first} at +1 (${c.k.int(200, 499)}) 01${c.k.int(0, 9)}-${c.k.int(1000, 4999)} or 0${c.k.int(1, 4)} ${c.k.int(10, 99)} ${c.k.int(10, 99)} ${c.k.int(10, 99)} ${c.k.int(10, 99)}.\ncard ${c.k.card().replace(/(\d{4})(?=\d)/g, '$1 ')} exp 12/29\nssn ${c.k.int(100, 499)}-${c.k.int(10, 99)}-${c.k.int(1000, 4999)} on file\nIBAN DE${c.k.int(10, 99)} ${c.k.int(1000, 4999)} ${c.k.int(1000, 4999)} ${c.k.int(1000, 4999)} ${c.k.int(1000, 4999)} ${c.k.int(10, 49)}`,
  // 19 User table
  c => `Display Name\t${c.first} ${c.last}\nGiven Name\t${c.first}\nSurname\t${c.last}\nMail\t${c.email}\nUser Principal Name\t${c.upn}\nDepartment\tFinance\nJob Title\tAccountant\nOffice\t${c.site}`,
  // 20 Mail headers
  c => `From: ${c.first} ${c.last} <${c.email}>\nTo: ${c.first2} ${c.last2} <${c.first2.toLowerCase()}@${c.pub}>\nCc: soc@${c.pub}\nSubject: Re: Invoice ${c.k.int(1000, 4999)} from ${c.org2}\nReceived: from mail.${c.org2.toLowerCase()}.example (${c.k.ipExt()}) by ${c.host}.${c.dom}\nReturn-Path: <billing@${c.org2.toLowerCase()}-pay.example>`,
  // 21 Process events by position (TSV)
  c => Array.from({ length: c.k.int(2, 4) }, () => `2026-11-07T10:0${c.k.int(0, 9)}:00Z\tcmd.exe\tC:\\Windows\\explorer.exe\t${c.k.pick(['mkt-laptop', 'hr-desk', 'sales-laptop', c.host])}\t${c.k.ipInt()}`).join('\n'),
  // 22 French contact block
  c => `De : ${c.first} ${c.last.toUpperCase()} <${c.email}>\nÀ : Paul Bernard <p.bernard@${c.org2.toLowerCase()}.example>\nTél. 01 ${c.k.int(10, 99)} ${c.k.int(10, 99)} ${c.k.int(10, 99)} ${c.k.int(10, 99)}\n${c.k.int(1, 99)}, boulevard de l'Exemple\n${c.k.int(10, 49)}000 Paris\nCordialement,\n${c.first} ${c.last}`,
  // 23 AWS CloudTrail
  c => JSON.stringify({ eventSource: 's3.amazonaws.com', userIdentity: { type: 'IAMUser', arn: `arn:aws:iam::${c.k.int(1e11, 4e11)}:user/${c.user}`, accessKeyId: 'AKIA' + c.k.alnum(16, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567') }, sourceIPAddress: c.k.ipExt(), requestParameters: { bucketName: c.org.toLowerCase() + '-backups-' + c.k.int(10, 99), instanceId: 'i-' + c.k.hex(17), volumeId: 'vol-' + c.k.hex(17) } }),
  // 24 Kubernetes
  c => `pod/${c.org.toLowerCase()}-api-${c.k.hex(10)}-${c.k.alnum(5, 'abcdefghijklmnopqrstuvwxyz0123456789')} in namespace prod pulled image registry.${c.pub}/api:1.${c.k.int(0, 9)}\nservice api.prod.svc.cluster.local resolved to ${c.k.ipInt()}`,
  // 25 Paths
  c => `C:\\Users\\${c.user}\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\update.lnk\n/home/${c.user}/.ssh/authorized_keys modified\n\\\\${c.host}\\c$\\Windows\\Temp\\${c.k.alnum(8)}.exe`,
  // 26 Encoded values
  c => `GET /signin?login_hint=${encodeURIComponent(c.email)}&resourceid=${Buffer.from(c.k.guid()).toString('base64')} HTTP/1.1\nreturn=${Buffer.from(c.upn).toString('base64')}`,
  // 27 Header bar, tags and agent line
  c => `${c.org}${c.org} - ${c.first} ${c.last}Pending\nTags: pm_${c.first.toLowerCase()}_${c.last.toLowerCase()} soc_t1 ${c.org.toLowerCase()}_integration\nAgent ${c.org2} MDR - SOC - ${c.first2} ${c.last2} is Idle`,
  // 28 Subgroup and brand
  c => `Subgroup Delivery\n${c.org}_${c.org2}${c.country}\nTicket subgroup: ${c.org}_${c.org2}${c.country}\n${c.org} - ${c.org2} ${c.country} - ${c.first} ${c.last}\n${c.org} - ${c.first2} ${c.last2}Copy as close note`,
  // 29 Internal server names
  c => `${c.k.pick(['Pixel-8-Pro', 'iPhone-15'])} (host ${c.k.ipInt()}) failed to be connected to by ${c.nb.toLowerCase().slice(0, 5)}${c.k.int(1, 9)}srv${String(c.k.int(1, 200)).padStart(3, '0')}.${c.k.pick(['corp.local', 'emea.corp.local', 'ad.' + c.org.toLowerCase() + '.internal'])}\nUPNSuffix:${c.pub} DnsDomain:${c.dom}`,
];
const LOG_TEMPLATES = [0, 1, 2, 5, 6, 7, 8, 12, 21, 23];

function cases(n) {
  n = n || 320;
  const out = [];
  for (let i = 0; i < n; i++) {
    const r = rng(1000 + i);
    let text;
    if (i % 6 === 5) { const parts = 2 + (i % 3); text = Array.from({ length: parts }, (_, j) => T[(i * 7 + j * 11) % T.length](ctx(r))).join('\n\n'); }
    else text = T[i % T.length](ctx(r));
    out.push({ id: 'c' + String(i).padStart(3, '0'), text });
  }
  return out;
}
function largeLog(min) {
  min = min || 400000;
  const r = rng(424242), lines = [];
  let len = 0, i = 0;
  const shared = ctx(r);   // one customer across the whole log, so values repeat as they do in a real export
  while (len < min) {
    const c = i % 5 ? Object.assign(ctx(r), { org: shared.org, nb: shared.nb, dom: shared.dom, pub: shared.pub }) : shared;
    const t = T[LOG_TEMPLATES[i % LOG_TEMPLATES.length]](c);
    lines.push(t); len += t.length + 1; i++;
  }
  return lines.join('\n');
}

// Settings the corpus runs under. `opts` are checkbox ids (true or false); `all` sets every option checkbox first.
const VARIANTS = [
  { id: 'default' },
  { id: 'all-on', all: true },
  { id: 'all-off', all: false },
  { id: 'rules-pro', pro: true, remember: true,
    terms: 'Contoso = ORG\nNorthwind\nProject Falcon = TERM\nfab-* = HOST\nTailspin = CLIENT\nwoodgrove.example = DOMAIN',
    allow: 'Global Services\nsvc-backup\n' + 'update-cdn-check.com',
    pub: 'cdn.example.net\n*.login-verify.example',
    hostPat: 'SRV-\nfin-lt-\n/^[a-z]{3}-(?:ny|lon)-[a-z]+\\d$/',
    regex: 'EMP-[0-9]{5} => USER\nINV-\\d{4} => ID_REF\nproj-[a-z]+ => TERM' },
  { id: 'investigate', opts: { optExtDomain: false, optName: true, optIpExt: true, optHash: true, optUserCtxIp: true, optAddress: true, optZip: true } },
];

module.exports = { cases, largeLog, VARIANTS, rng };
