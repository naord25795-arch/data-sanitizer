'use strict';
// The timing harness's generator (release R13d, 1.15.4): synthetic pastes of a given size in the shapes Naor pastes, made
// by a seeded generator, so the same text comes out on every machine and nothing is stored. docs/TESTS.md, "Timing".
//   paste(shape, bytes, seed)   one paste of about `bytes` characters (UTF-16 code units) in one shape, or 'mixed'
//   SHAPES                      the shape names: Advanced Hunting export, Entra sign-in export, Sentinel incidents JSON,
//                               firewall log, process log (Sysmon), user export, ticket thread
// One customer per paste, and pools of people, accounts, hosts and IPs that grow with the size, so values repeat as they do
// in a real export; per-row identifiers (a sign-in's Id and CorrelationId, a process's ProcessGuid) are new on every row, as
// they are in a real export, so the case's mapping grows to tens of thousands of rows on the large pastes.
// Every value is synthetic and made at run time from parts: external IPs from the documentation ranges, internal IPs from
// numbers, addresses on .example domains, no six-digit number that starts with 5 to 9, GUIDs with at most seven distinct
// hex digits (the real-data guard's rules, tools/check-no-real-data.js). This file holds no IP-, GUID- or address-shaped literal.

const { rng } = require('./baseline-corpus');

const FIRST = ['Dana', 'Jane', 'Lukas', 'Yael', 'Karim', 'Petra', 'Claire', 'Omer', 'Hélène', 'Ravi', 'Mei', 'Owen', 'Tamar', 'Dmitri', 'Layla',
  'Florian', 'Lucía', 'Bartosz', 'Kenji', 'Shira', 'Matthias', 'Nadia', 'Itai', 'Fiona'];
const LAST = ['Roe', 'Levi', 'Brenner', 'Haddad', 'Lindqvist', 'Dupont', 'Keller', 'Okafor', 'Tanaka', 'Silva', 'Novak', 'Mizrahi', 'Peretz',
  'Schneider', 'Moreau', 'Kowalski', 'Sharma', 'Nakamura', 'Friedman', 'Hoffmann', 'Lefebvre', 'Romero', 'Weber', 'Girard'];
const ORGS = ['Contoso', 'Fabrikam', 'Northwind', 'Tailspin', 'Woodgrove', 'Adatum', 'Litware', 'Proseware'];
const DEPTS = ['fin', 'hr', 'mkt', 'ops', 'eng', 'sales', 'legal', 'it'];
const SITES = ['tlv', 'lon', 'ny', 'fra', 'par'];
const ROLES = ['sql', 'dc', 'fs', 'app', 'web', 'exch', 'vpn', 'rds'];
const CITIES = ['Riverside', 'Harbor', 'Northgate', 'Lakeside', 'Hilltop', 'Westfield'];
const APPS = ['Microsoft Office', 'Azure Portal', 'Microsoft Teams', 'Outlook Mobile', 'Azure CLI', 'Office 365 Exchange Online'];
const PROCS = ['powershell.exe', 'rundll32.exe', 'cmd.exe', 'wscript.exe', 'mshta.exe', 'regsvr32.exe', 'certutil.exe', 'svchost.exe'];
const ALERTS = ['Suspicious Process Creation', 'Impossible travel activity', 'Unfamiliar sign-in properties', 'Malicious email detected',
  'Suspicious PowerShell command line', 'Password spray', 'Mass download by a single user'];
const ACTIONS = ['ProcessCreated', 'ConnectionSuccess', 'LogonSuccess', 'LogonFailed', 'FileCreated'];
const PROSE = ['Reputation checks were not associated with known malicious activity.', 'Please let us know if the activity is expected and legitimate.',
  'The account was disabled pending review.', 'We reset the password and revoked the sessions.', 'User agent shifted to Firefox on macOS.',
  'No further activity was seen after the block.'];

function kit(r) {
  const int = (a, b) => a + Math.floor(r() * (b - a + 1));
  const pick = a => a[Math.floor(r() * a.length)];
  const chance = p => r() < p;
  const pad = (n, w) => String(n).padStart(w, '0');
  const from = (set, n) => { let s = ''; for (let i = 0; i < n; i++) s += set[Math.floor(r() * set.length)]; return s; };
  const hex = n => from('0123456789abcdef', n);
  const alnum = n => from('ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789', n);
  // At most seven distinct hex digits, so the real-data guard never reads one as a real GUID.
  const TICKETISH = /(?<![\d.\-:/])[5-9]\d{5}(?!\d)/;   // the guard's ticket-number rule
  const guid = () => { for (;;) { const al = from('0123456789abcdef', 7); const f = n => from(al, n); const g = [f(8), f(4), '4' + f(3), pick(['8', '9', 'a', 'b']) + f(3), f(12)].join('-'); if (!TICKETISH.test(g)) return g; } };
  const docIp = () => pick(['203.0.113.', '198.51.100.', '192.0.2.']) + int(2, 254);
  const intIp = () => [10, int(0, 40), int(0, 255), int(1, 254)].join('.');   // made from numbers at run time
  const num = n => int(1, 4) + from('0123456789', n - 1);                      // never 5-9 first (the guard's ticket rule)
  return { int, pick, chance, pad, from, hex, alnum, guid, docIp, intIp, num, r };
}

// One customer and its pools. `scale` is the paste's size in MB: the pools grow with it.
function customer(k, scale) {
  const org = k.pick(ORGS), slug = org.toLowerCase(), nb = org.toUpperCase().slice(0, k.int(4, 8));
  const adDom = k.pick([slug + '.local', 'corp.' + slug + '.internal', slug + '-corp.local']);
  const mailDom = slug + '.example';
  const nPeople = Math.round(40 + 40 * scale), nHosts = Math.round(30 + 30 * scale), nIps = Math.round(40 + 80 * scale);
  const people = [], seen = new Set();
  while (people.length < nPeople) {
    const first = k.pick(FIRST), last = k.pick(LAST) + (people.length >= FIRST.length * LAST.length / 2 ? k.pick(['', 'son', 'er', 'man', 'ski']) : '');
    const sam = k.pick([(first[0] + last).toLowerCase(), first.toLowerCase() + '.' + last.toLowerCase(), (first + last[0]).toLowerCase() + k.int(1, 99)]);
    if (seen.has(sam)) continue; seen.add(sam);
    people.push({ first, last, full: first + ' ' + last, sam, upn: sam + '@' + mailDom, oid: k.guid(), rid: k.int(1100, 99000) });
  }
  const svc = ['svc-backup', 'svc-sql', 'svc-scan', 'adm-' + people[0].last.toLowerCase()].map(sam => ({ first: '', last: '', full: sam, sam, upn: sam + '@' + mailDom, oid: k.guid(), rid: k.int(1100, 9000) }));
  const hosts = [], hseen = new Set();
  while (hosts.length < nHosts) {
    const h = k.pick([() => k.pick(DEPTS) + '-lt-' + k.pad(k.int(1, 400), 3), () => 'ws-' + k.pick(DEPTS) + '-' + k.pad(k.int(1, 400), 3),
      () => slug.slice(0, 3) + '-' + k.pick(SITES) + '-' + k.pick(ROLES) + k.int(1, 99), () => 'DESKTOP-' + k.from('ABCDEFGHJKLMNPQRSTUVWXYZ23456789', 7),
      () => k.pick(ROLES).toUpperCase() + '-' + k.pad(k.int(1, 99), 2)])();
    if (hseen.has(h.toLowerCase())) continue; hseen.add(h.toLowerCase());
    hosts.push({ name: h, devId: k.hex(40), ip: k.intIp() });
  }
  const ips = Array.from({ length: nIps }, () => k.intIp());
  const sidDom = [k.int(1100000000, 4200000000), k.int(1100000000, 4200000000), k.int(1100000000, 4200000000)].join('-');
  const analysts = Array.from({ length: 4 }, () => { const f = k.pick(FIRST), l = k.pick(LAST); return { full: f + ' ' + l, first: f, email: f.toLowerCase() + '.' + l.toLowerCase() + '@mdr.example' }; });
  return { org, slug, nb, adDom, mailDom, people, svc, hosts, ips, sidDom, analysts, tenant: k.guid(), sub: k.guid() };
}

const csvCell = s => /[",\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
const ts = (k, i) => '2026-11-07T' + k.pad(Math.floor(i / 3600) % 24, 2) + ':' + k.pad(Math.floor(i / 60) % 60, 2) + ':' + k.pad(i % 60, 2) + '.' + k.pad(k.int(0, 999), 3) + 'Z';

// Each shape: a header (written once per block) and a row maker. A row is one line, an object or a message.
const SHAPES = {
  ah: {   // Advanced Hunting export (DeviceProcessEvents and DeviceLogonEvents columns), CSV
    head: () => 'Timestamp,DeviceId,DeviceName,ActionType,FileName,FolderPath,SHA256,ProcessCommandLine,AccountDomain,AccountName,AccountSid,AccountUpn,InitiatingProcessFileName,InitiatingProcessCommandLine,RemoteIP,RemotePort,LocalIP,ReportId,AdditionalFields\n',
    row: (k, c, i) => {
      const p = k.chance(0.1) ? k.pick(c.svc) : k.pick(c.people), h = k.pick(c.hosts), proc = k.pick(PROCS), fqdn = k.chance(0.3);
      const cmd = k.pick([proc + ' -NoP -W Hidden -enc ' + k.alnum(32), proc + ' /c whoami /all', proc + ' C:\\Users\\' + p.sam + '\\AppData\\Local\\Temp\\' + k.alnum(6) + '.ps1',
        proc + ' "' + 'C:\\Program Files\\Contoso Agent\\agent.exe" --check', proc + ' -u ' + c.nb + '\\' + p.sam + ' \\\\' + h.name + ' cmd']);
      const extra = k.chance(0.25) ? '{"LogonType":"Network","TargetHost":"' + k.pick(c.hosts).name + '","IsLocalAdmin":false}' : '{}';
      return [ts(k, i), h.devId, fqdn ? h.name.toLowerCase() + '.' + c.adDom : h.name.toLowerCase(), k.pick(ACTIONS), proc, 'C:\\Windows\\System32\\' + proc, k.hex(64), cmd, c.nb, p.sam,
        'S-1-5-21-' + c.sidDom + '-' + p.rid, p.upn, k.pick(PROCS), k.pick(PROCS) + ' -Embedding', k.docIp(), String(k.pick([443, 80, 445, 3389, 8080])), h.ip, String(k.int(1, 99999)), extra].map(csvCell).join(',') + '\n';
    },
  },
  signin: {   // Entra sign-in export, CSV
    head: () => 'CreatedDateTime,Id,CorrelationId,UserPrincipalName,UserDisplayName,UserId,AppDisplayName,IPAddress,ClientAppUsed,DeviceName,OperatingSystem,City,CountryOrRegion,Status,ConditionalAccessStatus,RiskLevel\n',
    row: (k, c, i) => {
      const p = k.pick(c.people), dev = k.chance(0.6) ? k.pick(c.hosts).name : '';
      return [ts(k, i), k.guid(), k.guid(), p.upn, p.full, p.oid, k.pick(APPS), k.docIp(), k.pick(['Browser', 'Mobile Apps and Desktop clients']), dev, k.pick(['Windows 10', 'MacOs', 'Ios']),
        k.pick(CITIES), k.pick(['IL', 'DE', 'FR', 'GB']), k.pick(['Success', 'Failure: 50126', 'Failure: 50074']), k.pick(['success', 'notApplied', 'failure']), k.pick(['none', 'low', 'medium'])].map(csvCell).join(',') + '\n';
    },
  },
  sentinel: {   // Sentinel incidents JSON (an array, two spaces of indent), opened and closed by the block
    head: () => '[\n', tail: () => '\n]\n', sep: ',\n',
    row: (k, c, i) => {
      const p = k.pick(c.people), h = k.pick(c.hosts), a = k.pick(c.analysts), inc = k.guid();
      const o = { IncidentNumber: 10000 + i, Title: k.pick(ALERTS), Severity: k.pick(['High', 'Medium', 'Low']), Status: 'New',
        Owner: { assignedTo: a.full, email: a.email, objectId: k.guid() },
        IncidentUrl: 'https://portal.azure.com/#asset/Microsoft_Azure_Security_Insights/Incident/subscriptions/' + c.sub + '/resourceGroups/rg-' + c.slug + '-soc/providers/Microsoft.OperationalInsights/workspaces/law-' + c.slug + '-prod/providers/Microsoft.SecurityInsights/Incidents/' + inc,
        Description: k.pick(PROSE),
        Alerts: [{ SystemAlertId: k.guid(), AlertName: k.pick(ALERTS), CompromisedEntity: h.name,
          Entities: [{ Type: 'account', Name: p.sam, NTDomain: c.nb, UPNSuffix: c.adDom, AadUserId: p.oid, Sid: 'S-1-5-21-' + c.sidDom + '-' + p.rid },
            { Type: 'host', HostName: h.name, DnsDomain: c.adDom, OSFamily: 'Windows' }, { Type: 'ip', Address: k.chance(0.5) ? h.ip : k.docIp() }] }] };
      return JSON.stringify(o, null, 2).replace(/^/gm, '  ');
    },
  },
  firewall: {   // firewall log lines: Palo Alto key=value, CEF from a FortiGate, Cisco ASA
    head: () => '',
    row: (k, c, i) => {
      const p = k.pick(c.people), h = k.pick(c.hosts), src = k.chance(0.5) ? h.ip : k.pick(c.ips);
      return k.pick([
        () => ts(k, i) + ' PaloAlto TRAFFIC srcuser=' + c.slug + '\\' + p.sam + ' src=' + src + ' dst=' + k.docIp() + ' app=' + k.pick(['ssl', 'web-browsing', 'dns', 'ms-rdp']) + ' action=' + k.pick(['allow', 'deny']) + ' rule="' + k.pick(['Outbound-Web', 'Block-Malicious', 'Allow-DNS']) + '" sessionid=' + k.num(6) + ' bytes=' + k.int(100, 99999),
        () => '<134>Nov  7 08:' + k.pad(i % 60, 2) + ':12 fgt0' + k.int(1, 4) + ' CEF:0|Fortinet|FortiGate|7.2.4|00013|traffic:forward ' + k.pick(['accept', 'deny']) + '|3|src=' + src + ' dst=' + k.docIp() + ' spt=' + k.int(1024, 65000) + ' dpt=' + k.pick([443, 80, 53]) + ' suser=' + p.sam + ' shost=' + h.name + ' act=' + k.pick(['accept', 'deny']),
        () => ts(k, i) + ' %ASA-6-302013: Built outbound TCP connection ' + k.int(100000, 499999) + ' for outside:' + k.docIp() + '/443 (' + k.docIp() + '/443) to inside:' + src + '/' + k.int(1024, 65000) + ' (' + src + '/' + k.int(1024, 65000) + ')',
      ])() + '\n';
    },
  },
  process: {   // process log: Sysmon event 1 blocks, as the event viewer copies them
    head: () => '',
    row: (k, c, i) => {
      const p = k.pick(c.people), h = k.pick(c.hosts), proc = k.pick(PROCS);
      return 'Process Create:\nRuleName: -\nUtcTime: 2026-11-07 ' + k.pad(i % 24, 2) + ':' + k.pad(i % 60, 2) + ':12.' + k.pad(k.int(0, 999), 3) + '\nProcessGuid: {' + k.guid() + '}\nProcessId: ' + k.int(100, 9999) +
        '\nImage: C:\\Windows\\System32\\' + proc + '\nCommandLine: ' + proc + ' ' + k.pick(['/c whoami /all', '-NoP -enc ' + k.alnum(24), 'C:\\Users\\' + p.sam + '\\Downloads\\' + k.alnum(5) + '.js', '/s /n ' + k.alnum(8) + '.dll']) +
        '\nCurrentDirectory: C:\\Users\\' + p.sam + '\\\nUser: ' + c.nb + '\\' + p.sam + '\nLogonGuid: {' + k.guid() + '}\nLogonId: 0x' + k.pick(['A', 'B', 'C', 'D', 'E', 'F']) + k.hex(5).toUpperCase() +'\nIntegrityLevel: ' + k.pick(['High', 'Medium']) +
        '\nHashes: SHA256=' + k.hex(64).toUpperCase() + '\nParentProcessGuid: {' + k.guid() + '}\nParentImage: C:\\Windows\\explorer.exe\nParentCommandLine: C:\\Windows\\Explorer.EXE\nComputer: ' + h.name.toLowerCase() + '.' + c.adDom + '\n\n';
    },
  },
  users: {   // a user export (Entra or AD), one new person per row: the shape whose Restore took about 650 s in 1.15.0 and 1.15.1
    head: () => 'DisplayName,UserPrincipalName,SamAccountName,DomainUser,Company,Department,Device,DeviceFqdn,IP,Mail\n',
    row: (k, c, i) => {
      const f = k.pick(FIRST), l = k.pick(LAST), sam = (f[0] + l).toLowerCase() + i, upn = f.toLowerCase() + '.' + l.toLowerCase() + i + '@' + c.mailDom, dev = 'WS-' + k.pad(i % 100000, 5);
      return ['"' + l + ', ' + f + '"', upn, sam, c.nb + '\\' + sam, '"' + c.org + ' ' + k.pick(['Ltd', 'GmbH', 'B.V.', 'Inc']) + '"', k.pick(DEPTS), dev, dev.toLowerCase() + '.' + c.adDom,
        [10, k.int(0, 40), k.int(0, 255), k.int(1, 254)].join('.'), k.chance(0.3) ? upn.replace('@', '%40') : upn].join(',') + '\n';
    },
  },
  ticket: {   // a ticket thread: the header, then messages between the customer and the MDR
    head: (k, c) => c.org + ' - Suspicious sign-in activity for ' + k.pick(c.people).sam + '\nRequester\n' + k.pick(c.people).full + '\nCustomer: ' + c.org + '\n\n',
    row: (k, c, i) => {
      const cu = k.pick(c.people), an = k.pick(c.analysts), h = k.pick(c.hosts), ip = k.docIp();
      const fromCust = k.chance(0.4);
      const who = fromCust ? c.org + ' - ' + cu.full : 'MDR - ' + an.full;
      const body = fromCust
        ? 'Hi team,\nThe user ' + cu.full + ' (' + cu.upn + ') confirmed the sign-in from ' + ip + ' was not theirs. The machine ' + h.name + ' (' + h.ip + ') was isolated.\n' + k.pick(PROSE) + '\nThanks,\n' + cu.first + '\n'
        : 'Hi ' + cu.first + ',\nWe detected ' + k.pick(ALERTS).toLowerCase() + ' for ' + c.nb + '\\' + cu.sam + ' on ' + h.name + ' (' + h.ip + ') from ' + ip + '.\n' + k.pick(PROSE) + '\nIOCs: ' + ip + ', ' + k.hex(64) + '\nBest regards,\n' + an.full + '\nSOC Analyst\n';
      return who + '\nNov 7, 2026, ' + k.pad(i % 24, 2) + ':' + k.pad(i % 60, 2) + '\nTo: ' + c.org + ' - ' + cu.full + ' <' + cu.upn + '>, ' + k.pick(c.people).upn + '\n' + body + '\n';
    },
  },
};
const SHAPE_NAMES = Object.keys(SHAPES);
// The share of each shape in a mixed paste: mostly exports, as a huge paste is.
const MIX = [['ah', 30], ['signin', 25], ['sentinel', 15], ['firewall', 15], ['process', 10], ['users', 5], ['ticket', 5]];

// One block of one shape, of about `bytes` characters.
function block(shape, k, c, bytes, start) {
  const s = SHAPES[shape];
  const parts = [s.head(k, c)]; let len = parts[0].length, i = 0;
  while (len < bytes) { const row = s.row(k, c, start + i); if (i && s.sep) { parts.push(s.sep); len += s.sep.length; } parts.push(row); len += row.length; i++; }
  if (s.tail) parts.push(s.tail());
  return { text: parts.join(''), rows: i };
}

function paste(shape, bytes, seed) {
  const k = kit(rng(seed == null ? 13013 : seed)), c = customer(k, bytes / 1048576);
  if (shape !== 'mixed') return block(shape, k, c, bytes, 0).text;
  const out = []; let len = 0, at = 0, n = 0;
  const total = MIX.reduce((a, [, w]) => a + w, 0);
  while (len < bytes) {
    const [name, w] = MIX[n % MIX.length];
    const size = Math.min(bytes - len, Math.max(4096, Math.round(Math.min(bytes, 2 * 1048576) * w / total / 2)));
    const b = block(name, k, c, size, at); at += b.rows;
    out.push(b.text); len += b.text.length + 1; n++;
  }
  return out.join('\n');
}

module.exports = { paste, SHAPES, SHAPE_NAMES, MIX };
