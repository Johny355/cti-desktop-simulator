/* ==========================================================================
   SENTINEL OS // Case 12 Dataset (INC-2026-12)
   "Active Directory Kerberoasting & Golden Ticket" (Hard)
   78 Logs across 4 Hosts (FIN-WKSTN-08, APP-SQL-01, JUMP-HOST-02, DC-01),
   Heavy AD Auth Noise + 2 Verifiable False Leads, EID 4769 RC4 (0x17)
   Kerberoasting of svc_sql_prod -> LSASS comsvcs.dll -> Golden Ticket ->
   DC-01 Access & External Staging Exfil (185.196.220.41)
   ========================================================================== */

(function (global) {
  'use strict';

  const CTIOS = global.CTIOS;
  if (!CTIOS || typeof CTIOS.registerCase !== 'function') return;

  const HELPER_SHA256 =
    '3f9a1c84d7e205b6a1c8e4f9d2b30715c6e4a8d2f9b1037e5c2a4d8f6b1e9042';
  const C2_IP = '185.196.220.41';
  const C2_DOMAIN = 'ad-sync-mirror.org';

  function buildCase12Logs() {
    const noiseTemplates = [
      { host: 'DC-01', eventType: 'Auth', source: 'Security-Auditing', details: 'EID 4769 Kerberos TGS issued for svc_backup_ad from 10.42.10.25 (Encryption: 0x12 AES256-CTS-HMAC-SHA1 — routine backup renewal)', payload: { win_event_id: 4769, user: 'MERIDIAN\\svc_backup_ad', src_ip: '10.42.10.25', encryption: '0x12' } },
      { host: 'DC-01', eventType: 'Auth', source: 'Security-Auditing', details: 'EID 4768 Kerberos TGT issued for MERIDIAN\\adm.novak from 10.42.10.12 (JUMP-HOST-02 scheduled AD health check, AES256 0x12)', payload: { win_event_id: 4768, user: 'MERIDIAN\\adm.novak', src_ip: '10.42.10.12', encryption: '0x12' } },
      { host: 'JUMP-HOST-02', eventType: 'Process', source: 'powershell.exe', details: 'Scheduled AD replication check: repadmin /replsummary executed by MERIDIAN\\adm.novak (authorized maintenance)', payload: { win_event_id: 4688, user: 'MERIDIAN\\adm.novak', process_name: 'powershell.exe' } },
      { host: 'APP-SQL-01', eventType: 'Process', source: 'sqlservr.exe', details: 'SQL Server transaction log checkpoint completed cleanly (0 errors)', payload: { win_event_id: 4688, user: 'MERIDIAN\\svc_sql_prod', process_name: 'sqlservr.exe' } },
      { host: 'FIN-WKSTN-08', eventType: 'Network', source: 'OUTLOOK.EXE', details: 'TCP 10.42.14.28:51402 -> 52.96.165.130:443 (HTTPS Exchange Online sync, 14.8 KB)', payload: { src_ip: '10.42.14.28', dest_ip: '52.96.165.130' } },
      { host: 'DC-01', eventType: 'Auth', source: 'Security-Auditing', details: 'EID 4624 Type 3 SMB logon for MERIDIAN\\svc_backup_ad from 10.42.10.25 (AES256)', payload: { win_event_id: 4624, user: 'MERIDIAN\\svc_backup_ad', src_ip: '10.42.10.25', logon_type: 3 } },
      { host: 'FIN-WKSTN-08', eventType: 'DNS', source: 'svchost.exe', details: 'Query A dc-01.meridian-logistics.eu -> 10.42.10.2', payload: { src_ip: '10.42.14.28', query: 'dc-01.meridian-logistics.eu', answer: '10.42.10.2' } },
      { host: 'APP-SQL-01', eventType: 'Auth', source: 'Security-Auditing', details: 'EID 4624 Type 3 Kerberos logon for MERIDIAN\\svc_erp_ro from 10.42.20.9 (AES256)', payload: { win_event_id: 4624, user: 'MERIDIAN\\svc_erp_ro', src_ip: '10.42.20.9' } },
      { host: 'JUMP-HOST-02', eventType: 'Network', source: 'mstsc.exe', details: 'TCP 10.42.10.12:52190 -> 10.42.10.2:3389 (authorized RDP session by MERIDIAN\\adm.novak)', payload: { src_ip: '10.42.10.12', dest_ip: '10.42.10.2', dest_port: 3389 } },
      { host: 'DC-01', eventType: 'Auth', source: 'Security-Auditing', details: 'EID 4769 Kerberos TGS issued for cifs/file-srv-01 from 10.42.14.44 (Encryption: 0x12 AES256)', payload: { win_event_id: 4769, src_ip: '10.42.14.44', encryption: '0x12' } }
    ];

    const pinned = {
      14: {
        timestamp: '2026-12-01 04:08:11.204',
        host: 'FIN-WKSTN-08',
        eventType: 'Process',
        source: 'powershell.exe',
        details: 'EID 4688 Suspicious AD SPN Enumeration: powershell.exe -c "Get-ADUser -Filter {ServicePrincipalName -ne \'$null\'} | Select SamAccountName,ServicePrincipalName" (user MERIDIAN\\m.kral)',
        payload: { win_event_id: 4688, host_ip: '10.42.14.28', user: 'MERIDIAN\\m.kral', process_name: 'powershell.exe' }
      },
      19: {
        timestamp: '2026-12-01 04:08:29.418',
        host: 'DC-01',
        eventType: 'Auth',
        source: 'Security-Auditing',
        details: 'ALERT EID 4769 Kerberoasting TGS Request: Service=MSSQLSvc/APP-SQL-01.meridian-logistics.eu:1433 (Account: svc_sql_prod) requested by MERIDIAN\\m.kral from 10.42.14.28 (FIN-WKSTN-08) with downgraded Encryption: 0x17 (RC4-HMAC)',
        payload: { win_event_id: 4769, user: 'MERIDIAN\\m.kral', target_service: 'svc_sql_prod', spn: 'MSSQLSvc/APP-SQL-01.meridian-logistics.eu:1433', src_ip: '10.42.14.28', encryption: '0x17' }
      },
      21: {
        timestamp: '2026-12-01 04:08:30.012',
        host: 'DC-01',
        eventType: 'Auth',
        source: 'Security-Auditing',
        details: 'ALERT EID 4769 Kerberoasting TGS Burst: 6 additional RC4-HMAC (0x17) service tickets requested by MERIDIAN\\m.kral from 10.42.14.28 including svc_sql_prod',
        payload: { win_event_id: 4769, user: 'MERIDIAN\\m.kral', target_service: 'svc_sql_prod', src_ip: '10.42.14.28', encryption: '0x17', count: 6 }
      },
      33: {
        timestamp: '2026-12-01 04:21:14.702',
        host: 'APP-SQL-01',
        eventType: 'Auth',
        source: 'Security-Auditing',
        details: 'ALERT EID 4624 Type 3 WinRM/SMB Logon: Cracked service account MERIDIAN\\svc_sql_prod authenticated interactively from 10.42.14.28 (FIN-WKSTN-08 -> APP-SQL-01)',
        payload: { win_event_id: 4624, user: 'MERIDIAN\\svc_sql_prod', src_ip: '10.42.14.28', dest_ip: '10.42.20.11', logon_type: 3 }
      },
      39: {
        timestamp: '2026-12-01 04:22:08.990',
        host: 'APP-SQL-01',
        eventType: 'Process',
        source: 'rundll32.exe',
        details: 'ALERT LSASS Memory Dump: rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump 644 C:\\Windows\\Temp\\lsass_sql.dmp full (executed as MERIDIAN\\svc_sql_prod)',
        payload: { win_event_id: 4688, user: 'MERIDIAN\\svc_sql_prod', process_name: 'rundll32.exe', command_line: 'rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump 644 C:\\Windows\\Temp\\lsass_sql.dmp full', dump_file: 'C:\\Windows\\Temp\\lsass_sql.dmp' }
      },
      46: {
        timestamp: '2026-12-01 04:24:19.331',
        host: 'APP-SQL-01',
        eventType: 'Process',
        source: 'klist_sync.exe',
        details: 'Staged Kerberos Forging Utility: C:\\ProgramData\\klist_sync.exe (SHA-256: ' + HELPER_SHA256 + ') executed DCSync / krbtgt hash extraction against DC-01',
        payload: { win_event_id: 4688, user: 'MERIDIAN\\svc_sql_prod', process_name: 'klist_sync.exe', sha256: HELPER_SHA256 }
      },
      52: {
        timestamp: '2026-12-01 04:25:44.108',
        host: 'DC-01',
        eventType: 'Auth',
        source: 'Security-Auditing',
        details: 'ALERT EID 4662 Directory Replication (DCSync): Replicating Directory Changes All invoked on krbtgt by MERIDIAN\\svc_sql_prod from 10.42.20.11 (APP-SQL-01)',
        payload: { win_event_id: 4662, user: 'MERIDIAN\\svc_sql_prod', src_ip: '10.42.20.11', target_account: 'krbtgt' }
      },
      58: {
        timestamp: '2026-12-01 04:27:02.615',
        host: 'DC-01',
        eventType: 'Auth',
        source: 'Security-Auditing',
        details: 'ALERT GOLDEN TICKET ANOMALY: EID 4624/4769 Kerberos TGT with 10-year lifetime & missing prior 4768 TGT request used by forged Administrator from 10.42.20.11 (APP-SQL-01 -> DC-01)',
        payload: { win_event_id: 4624, user: 'MERIDIAN\\Administrator', src_ip: '10.42.20.11', ticket_lifetime: '10 years', anomaly: 'Golden Ticket (forged krbtgt)' }
      },
      64: {
        timestamp: '2026-12-01 04:29:18.404',
        host: 'APP-SQL-01',
        eventType: 'DNS',
        source: 'klist_sync.exe',
        details: 'Query A ' + C2_DOMAIN + ' -> ' + C2_IP,
        payload: { src_ip: '10.42.20.11', query: C2_DOMAIN, answer: C2_IP }
      },
      68: {
        timestamp: '2026-12-01 04:29:22.119',
        host: 'APP-SQL-01',
        eventType: 'Network',
        source: 'klist_sync.exe',
        details: 'ALERT Exfiltration Over C2: TCP 10.42.20.11:58912 -> ' + C2_IP + ':443 (HTTPS POST https://' + C2_DOMAIN + '/upload/lsass_sql.dmp, 64.2 MB LSASS & krbtgt dump)',
        payload: { src_ip: '10.42.20.11', dest_ip: C2_IP, dest_domain: C2_DOMAIN, url: 'https://' + C2_DOMAIN + '/upload/lsass_sql.dmp', bytes_out: 67318579 }
      },
      75: {
        timestamp: '2026-12-01 04:33:05.002',
        host: 'DC-01',
        eventType: 'Auth',
        source: 'AD-Threat-Engine',
        details: 'P1 Incident Raised: Kerberoasting (svc_sql_prod) -> LSASS Dump -> Forged Golden Ticket on DC-01 -> Exfil to ' + C2_IP,
        payload: { alert_id: 'INC-2026-12', target_service: 'svc_sql_prod', dest_ip: C2_IP }
      }
    };

    const out = [];
    for (let i = 0; i < 78; i += 1) {
      const id = 'EVT-' + (12001 + i);
      if (pinned[i]) {
        out.push(Object.assign({ id: id }, pinned[i]));
        continue;
      }
      const tpl = noiseTemplates[i % noiseTemplates.length];
      const totalSec = i * 26 + 3;
      const mins = Math.floor(totalSec / 60);
      const secs = totalSec % 60;
      const ts = '2026-12-01 04:' + String(mins).padStart(2, '0') + ':' + String(secs).padStart(2, '0') + '.' + String((i * 131) % 997).padStart(3, '0');
      out.push({
        id: id,
        timestamp: ts,
        host: tpl.host,
        eventType: tpl.eventType,
        source: tpl.source,
        details: tpl.details,
        payload: Object.assign({ event_id: id }, tpl.payload)
      });
    }
    return out;
  }

  const case12 = {
    caseId: 'INC-2026-12',
    title: 'Active Directory Kerberoasting & Golden Ticket',
    shortLabel: 'INC-2026-12 — AD Kerberoasting & Golden Ticket (Hard)',
    difficulty: 'Hard',
    affectedAsset: 'FIN-WKSTN-08 / APP-SQL-01 / JUMP-HOST-02 / DC-01',

    emails: [
      {
        id: 'c12-mail-001',
        fromName: 'AD Identity Defense',
        fromEmail: 'ad-defense@meridian-logistics.eu',
        to: 'cti-desk@meridian-logistics.eu',
        date: '2026-12-01 04:35',
        dateHeader: 'Tue, 01 Dec 2026 04:35:00 +0000',
        subject: '[P1 ESCALATION] Anomalous Kerberos RC4 TGS Surge & Golden Ticket Alert on DC-01',
        snippet: 'DC-01 flagged an anomalous 10-year TGT with no prior 4768 request following RC4-HMAC Kerberoasting...',
        escalated: true,
        attachments: [],
        body:
          'CTI Desk,\n\n' +
          'Active Directory Threat Protection raised a P1 alert on DC-01 at 04:33 UTC after detecting a forged Kerberos Golden Ticket.\n\n' +
          'Reconstruct the complete domain compromise across our 4 hosts (ignore routine AES256 `svc_backup_ad` renewals and `adm.novak` maintenance on JUMP-HOST-02):\n' +
          '  1. Identify the initial compromised workstation where the RC4 (`0x17`) EID 4769 Kerberoasting burst originated.\n' +
          '  2. Identify the Kerberoasted service account used to pivot to APP-SQL-01.\n' +
          '  3. Locate the LSASS dump artifact (`comsvcs.dll`) and staged forging tool (`klist_sync.exe`), and trace the external exfiltration IP/domain.\n\n' +
          '— AD Identity Defense',
        rawSource:
          'From: AD Identity Defense <ad-defense@meridian-logistics.eu>\n' +
          'To: cti-desk@meridian-logistics.eu\n' +
          'Date: Tue, 01 Dec 2026 04:35:00 +0000\n' +
          'Subject: [P1 ESCALATION] Anomalous Kerberos RC4 TGS Surge & Golden Ticket Alert on DC-01\n' +
          'X-Meridian-Ticket: INC-2026-12'
      },
      {
        id: 'c12-mail-002',
        fromName: 'Windows Directory Ops',
        fromEmail: 'ad-ops@meridian-logistics.eu',
        to: 'soc-team@meridian-logistics.eu',
        date: '2026-12-01 01:00',
        dateHeader: 'Tue, 01 Dec 2026 01:00:00 +0000',
        subject: 'Authorized Maintenance: adm.novak on JUMP-HOST-02 & svc_backup_ad',
        snippet: 'Reminder: adm.novak is running repadmin/RDP checks from JUMP-HOST-02 and svc_backup_ad uses AES256 (0x12)...',
        escalated: false,
        attachments: [],
        body:
          'SOC,\n\n' +
          'Two AD baselines active between 04:00–05:00 UTC:\n' +
          '  1. `MERIDIAN\\adm.novak` running `repadmin` and authorized RDP from `JUMP-HOST-02` (`10.42.10.12`).\n' +
          '  2. `MERIDIAN\\svc_backup_ad` from `10.42.10.25` using AES256 (`0x12`) Kerberos tickets.\n\n' +
          '— Windows Directory Ops',
        rawSource:
          'From: Windows Directory Ops <ad-ops@meridian-logistics.eu>\n' +
          'To: soc-team@meridian-logistics.eu\n' +
          'Date: Tue, 01 Dec 2026 01:00:00 +0000\n' +
          'Subject: Authorized Maintenance: adm.novak on JUMP-HOST-02 & svc_backup_ad'
      }
    ],

    logs: buildCase12Logs(),

    osint: {
      hq: { label: 'Meridian HQ (Frankfurt, DE)', lat: 50.1109, lon: 8.6821 },

      virustotal: {
        [HELPER_SHA256]: {
          indicator: HELPER_SHA256,
          type: 'File (PE32+ Executable)',
          label: 'HackTool.Win64.KerberosForge.KlistSync',
          verdict: 'malicious',
          detections: 56,
          totalEngines: 72,
          tags: ['kerberos', 'golden-ticket', 'dcsync', 'mimikatz-variant'],
          metadata: {
            'File Name': 'klist_sync.exe',
            'Staged Path': 'C:\\ProgramData\\klist_sync.exe',
            'Exfil Endpoint': 'https://' + C2_DOMAIN + '/upload/lsass_sql.dmp (' + C2_IP + ')'
          },
          vendors: [
            { engine: 'Microsoft Defender', result: 'HackTool:Win64/Mimikatz!MTB' },
            { engine: 'CrowdStrike', result: 'APT.Kerberos.GoldenTicketTool' }
          ]
        },
        [C2_IP]: {
          indicator: C2_IP,
          type: 'IPv4 Address',
          label: 'AD Credential Dump & C2 Exfiltration Server',
          verdict: 'malicious',
          detections: 32,
          totalEngines: 92,
          tags: ['c2-server', 'credential-exfil', 'ad-compromise'],
          metadata: {
            'ASN / Org': 'AS206092 IPXO / Baltic Transit (Vilnius, LT)',
            'Domain': C2_DOMAIN
          },
          vendors: [
            { engine: 'Mandiant Threat Intel', result: 'Malicious Credential Exfiltration Host' },
            { engine: 'Proofpoint ET', result: 'ET MALWARE LSASS Dump Upload Endpoint' }
          ]
        },
        [C2_DOMAIN]: {
          indicator: C2_DOMAIN,
          type: 'Domain',
          label: 'Malicious AD Exfiltration Staging Domain',
          verdict: 'malicious',
          detections: 27,
          totalEngines: 92,
          tags: ['exfil-domain', 'newly-registered'],
          metadata: { 'Resolved IP': C2_IP, 'Registered': '2026-11-24 UTC' },
          vendors: [{ engine: 'SentinelOne', result: 'Malicious C2 Upload Domain' }]
        }
      },

      whois: {
        [C2_DOMAIN]: {
          query: C2_DOMAIN,
          objectType: 'Domain',
          registrar: 'Njalla Privacy Domains AB',
          created: '2026-11-24 21:14:00 UTC',
          updated: '2026-11-24 21:20:00 UTC',
          expires: '2027-11-24 21:14:00 UTC',
          registrantOrg: 'REDACTED FOR PRIVACY',
          registrantCountry: 'SE',
          status: ['clientTransferProhibited'],
          nameServers: ['ns1.njalla.no', 'ns2.njalla.no'],
          abuseEmail: 'abuse@njal.la'
        },
        [C2_IP]: {
          query: C2_IP,
          objectType: 'IPv4 Netblock',
          registrar: 'RIPE NCC',
          created: '2022-11-04 UTC',
          updated: '2026-11-24 UTC',
          expires: 'N/A (Allocated Netblock)',
          registrantOrg: 'Baltic Transit VPS UAB',
          registrantCountry: 'LT',
          asn: 'AS206092',
          cidr: '185.196.220.0/24',
          status: ['ASSIGNED PA'],
          nameServers: ['ns1.baltictransit.lt'],
          abuseEmail: 'abuse@baltictransit.lt'
        }
      },

      shodanAliases: {
        [C2_DOMAIN]: C2_IP
      },

      shodan: {
        [C2_IP]: {
          ip: C2_IP,
          hostnames: [C2_DOMAIN],
          org: 'Baltic Transit VPS UAB',
          isp: 'Baltic Transit Dedicated',
          asn: 'AS206092',
          country: 'Lithuania (Vilnius)',
          lastSeen: '2026-12-01 04:15 UTC',
          services: [
            {
              port: 443,
              proto: 'TCP/HTTPS',
              product: 'nginx/1.25.1',
              banner: 'HTTP/1.1 200 OK\nServer: nginx/1.25.1\nX-Drop-Node: lt-exfil-02\nTLS-CN: ' + C2_DOMAIN
            }
          ]
        }
      },

      geoip: {
        [C2_IP]: {
          ip: C2_IP,
          city: 'Vilnius',
          country: 'Lithuania',
          lat: 54.6872,
          lon: 25.2797,
          asn: 'AS206092',
          org: 'Baltic Transit VPS UAB',
          verdict: 'malicious',
          context: 'External exfiltration server (ad-sync-mirror.org) receiving 64.2 MB LSASS & krbtgt dump from APP-SQL-01.'
        },
        '52.96.165.130': {
          ip: '52.96.165.130',
          city: 'London',
          country: 'United Kingdom',
          lat: 51.5074,
          lon: -0.1278,
          asn: 'AS8075',
          org: 'Microsoft Corporation',
          verdict: 'clean',
          context: 'Benign Microsoft 365 traffic.'
        }
      },

      codePaste: [],
      threatForum: [],

      sandbox: {
        [HELPER_SHA256]: {
          filename: 'klist_sync.exe',
          sha256: HELPER_SHA256,
          fileType: 'PE32+ x64 Console Executable',
          size: '418 KB',
          verdict: 'malicious',
          score: 97,
          threatLabel: 'AD DCSync & Golden Ticket Forging Utility',
          environment: 'Windows Server 2022 AD Lab Sandbox',
          processTree: [
            { depth: 0, name: 'klist_sync.exe', pid: '7812', cmdline: 'C:\\ProgramData\\klist_sync.exe --dcsync krbtgt --forge-tgt' }
          ],
          networkActivity: [
            { type: 'AD RPC/DRSUAPI', dest: 'DC-01 (10.42.10.2)', details: 'Replicating Directory Changes All on krbtgt' },
            { type: 'HTTPS Exfil', dest: 'https://' + C2_DOMAIN + '/upload/lsass_sql.dmp (' + C2_IP + ':443)', details: 'Uploads LSASS memory dump & extracted krbtgt NTLM/AES keys' }
          ],
          persistence: [
            { kind: 'Golden Ticket', path: 'Forged krbtgt TGT (10-year lifetime)', value: 'Persists domain-wide administrative access until double krbtgt reset' }
          ],
          strings: [
            'lsadump::dcsync /user:krbtgt',
            'kerberos::golden /domain:meridian-logistics.eu /sid:S-1-5-21-3849102214',
            'C:\\Windows\\Temp\\lsass_sql.dmp',
            'https://' + C2_DOMAIN + '/upload/lsass_sql.dmp'
          ]
        }
      },

      strings: {
        'klist_sync.exe': {
          name: 'klist_sync.exe (C:\\ProgramData\\klist_sync.exe)',
          lines: [
            'lsadump::dcsync /user:krbtgt',
            'kerberos::golden /user:Administrator /lifetime:3650',
            'C:\\Windows\\Temp\\lsass_sql.dmp',
            'https://' + C2_DOMAIN + '/upload/lsass_sql.dmp',
            C2_IP
          ]
        }
      },

      httpHeaders: {
        ['https://' + C2_DOMAIN + '/upload/lsass_sql.dmp']: [
          'HTTP/1.1 200 OK',
          'Server: nginx/1.25.1',
          'X-Drop-Node: lt-exfil-02',
          'Cache-Control: no-store'
        ],
        [C2_DOMAIN]: [
          'HTTP/1.1 200 OK',
          'Server: nginx/1.25.1',
          'X-Drop-Node: lt-exfil-02'
        ]
      },

      dns: {
        [C2_DOMAIN]: {
          A: [C2_DOMAIN + '. 60 IN A ' + C2_IP]
        }
      }
    },

    teamchat: {
      triageChannelName: 'inc-2026-12-triage',
      triageTopic: 'P1 Active Directory Compromise · Kerberoasting & Golden Ticket',
      triageMessages: [
        {
          author: 'AD Identity Defense',
          initials: 'AD',
          role: 'SOC Alert',
          kind: 'bot',
          time: '04:35',
          body:
            'Hard Incident Opened (INC-2026-12): DC-01 detected a forged Golden Ticket following RC4 Kerberoasting. Reconstruct the attack path across FIN-WKSTN-08, APP-SQL-01, JUMP-HOST-02, and DC-01.'
        }
      ],
      dmMessages: [
        {
          author: 'Marek Novák',
          initials: 'MN',
          role: 'Lead CTI Analyst',
          kind: 'mentor',
          time: '04:36',
          body:
            'Heavy AD noise on this one — classic Hard tier. Use Terminal `grep -E "0x17|comsvcs|Golden|4662" logs` or LogViewer Regex to slice right past the AES256 `0x12` routine renewals. Pin your hosts and accounts in Intel Graph if it helps map the chain.'
        }
      ],
      hints: [
        {
          id: 'h12-1',
          question: 'How do I spot Kerberoasting in heavy Event ID 4769 logs?',
          reply:
            'Legitimate domain accounts use AES256 (`0x12`). Filter LogViewer or Terminal `grep -E` for `0x17` (RC4-HMAC downgrade) to isolate the exact originating workstation and targeted SQL service account.'
        },
        {
          id: 'h12-2',
          question: 'How did the attacker dump credentials after pivoting to APP-SQL-01?',
          reply:
            'Search APP-SQL-01 Process logs for `comsvcs.dll` / `MiniDump` and `klist_sync.exe` (you can inspect `strings klist_sync.exe` in Terminal or detonate its SHA-256 in Malware Sandbox).'
        },
        {
          id: 'h12-3',
          question: 'Where were the LSASS dump and krbtgt keys exfiltrated?',
          reply:
            'Look at APP-SQL-01 DNS/Network logs right after the Golden Ticket anomaly (EVT-12065..12069) and verify the external IP/domain via `curl -I`, WHOIS, Shodan, and GeoIP Map.'
        }
      ]
    },

    evaluation: {
      recommendedTlp: 'TLP:AMBER',
      tlpOptions: [
        { value: 'TLP:CLEAR', label: 'TLP:CLEAR — Unlimited disclosure' },
        { value: 'TLP:GREEN', label: 'TLP:GREEN — Community-wide sharing' },
        { value: 'TLP:AMBER', label: 'TLP:AMBER — Limited organizational need-to-know' },
        { value: 'TLP:RED', label: 'TLP:RED — Named recipients only' }
      ],
      fields: [
        {
          key: 'initialHost',
          label: 'Initial Compromised Host',
          hint: 'Workstation originating SPN enumeration & RC4 Kerberoasting',
          placeholder: 'e.g. FIN-WKSTN-XX',
          stixType: 'host'
        },
        {
          key: 'kerberoastedAccount',
          label: 'Kerberoasted Service Account',
          hint: 'Privileged service account targeted via EID 4769 (0x17)',
          placeholder: 'e.g. svc_...',
          stixType: 'artifact'
        },
        {
          key: 'exfilIp',
          label: 'External C2 / Exfil IP Address',
          hint: 'External server receiving lsass_sql.dmp',
          placeholder: 'e.g. 185.196.x.x',
          stixType: 'ipv4'
        },
        {
          key: 'dumpArtifact',
          label: 'LSASS Dump / Forging Artifact',
          hint: 'Dump file path (lsass_sql.dmp) or staged tool (klist_sync.exe / comsvcs.dll)',
          placeholder: 'e.g. C:\\Windows\\Temp\\lsass_sql.dmp or klist_sync.exe',
          stixType: 'persistence'
        }
      ],
      mitreOptions: [
        { id: 'T1558.003', name: 'Steal or Forge Kerberos Tickets: Kerberoasting', tactic: 'Credential Access', correct: true, reason: 'RC4-HMAC (0x17) EID 4769 TGS burst targeting svc_sql_prod from FIN-WKSTN-08.' },
        { id: 'T1558.001', name: 'Steal or Forge Kerberos Tickets: Golden Ticket', tactic: 'Credential Access', correct: true, reason: 'Forged 10-year Administrator TGT used against DC-01 after krbtgt DCSync.' },
        { id: 'T1003.001', name: 'OS Credential Dumping: LSASS Memory', tactic: 'Credential Access', correct: true, reason: 'rundll32.exe comsvcs.dll MiniDump dumped LSASS to C:\\Windows\\Temp\\lsass_sql.dmp.' },
        { id: 'T1021', name: 'Remote Services', tactic: 'Lateral Movement', correct: true, reason: 'Attacker pivoted remotely via WinRM/SMB from FIN-WKSTN-08 -> APP-SQL-01 -> DC-01.' },
        { id: 'T1190', name: 'Exploit Public-Facing Application', tactic: 'Initial Access', correct: false, reason: 'Distractor: No DMZ web exploit occurred in this internal AD intrusion.' },
        { id: 'T1496', name: 'Resource Hijacking', tactic: 'Impact', correct: false, reason: 'Distractor: No cryptomining occurred.' }
      ],
      evaluate: function (draft, normalize, normalizePayload) {
        const items = [];

        const h = String(draft.initialHost || '').trim().toUpperCase();
        if (h === 'FIN-WKSTN-08' || h === '10.42.14.28') {
          items.push({ label: 'Initial Compromised Host', status: 'pass', detail: 'Accurate. FIN-WKSTN-08 (10.42.14.28) ran SPN enumeration and RC4 Kerberoasting.' });
        } else if (h === 'JUMP-HOST-02') {
          items.push({ label: 'Initial Compromised Host', status: 'miss', detail: 'False Lead: JUMP-HOST-02 was authorized adm.novak maintenance. Check where the 0x17 EID 4769 requests originated.' });
        } else {
          items.push({ label: 'Initial Compromised Host', status: 'miss', detail: 'Identify the workstation where the RC4-HMAC (0x17) Kerberoasting burst originated.' });
        }

        const svc = String(draft.kerberoastedAccount || '').trim().toLowerCase().replace(/^meridian\\/, '');
        if (svc === 'svc_sql_prod') {
          items.push({ label: 'Kerberoasted Service Account', status: 'pass', detail: 'Accurate. svc_sql_prod was Kerberoasted (0x17 RC4) and abused on APP-SQL-01.' });
        } else if (svc === 'svc_backup_ad') {
          items.push({ label: 'Kerberoasted Service Account', status: 'miss', detail: 'False Lead: svc_backup_ad used routine AES256 (0x12) renewals. Check the RC4 (0x17) TGS target.' });
        } else {
          items.push({ label: 'Kerberoasted Service Account', status: 'miss', detail: 'Identify the privileged SQL service account targeted in EID 4769 (0x17).' });
        }

        const ip = normalize(draft.exfilIp || '');
        if (ip === C2_IP || ip === C2_DOMAIN) {
          items.push({ label: 'External C2 / Exfil IP', status: 'pass', detail: 'Accurate. 185.196.220.41 (ad-sync-mirror.org, Vilnius LT) received the LSASS & krbtgt dump.' });
        } else {
          items.push({ label: 'External C2 / Exfil IP', status: 'miss', detail: 'Trace APP-SQL-01 outbound HTTPS upload logs to identify the external exfiltration IPv4.' });
        }

        const art = normalizePayload(draft.dumpArtifact || '');
        if (art.indexOf('lsass_sql.dmp') !== -1 || art.indexOf('comsvcs.dll') !== -1 || art.indexOf('klist_sync.exe') !== -1 || art.indexOf('krbtgt') !== -1) {
          items.push({ label: 'Persistence / Dump Artifact', status: 'pass', detail: 'Confirmed. LSASS comsvcs.dll MiniDump (lsass_sql.dmp) & klist_sync.exe Golden Ticket forging verified.' });
        } else {
          items.push({ label: 'Persistence / Dump Artifact', status: 'miss', detail: 'Identify the LSASS dump file (lsass_sql.dmp), comsvcs.dll MiniDump, or forging binary (klist_sync.exe).' });
        }

        return items;
      }
    }
  };

  CTIOS.registerCase(case12);
})(window);
