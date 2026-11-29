/* ==========================================================================
   SENTINEL OS // Case 07 Dataset (INC-2026-07)
   "Rogue Browser Extension & Session Hijacking" (Medium)
   44 Logs across 2 Hosts (SALES-WKSTN-09, PROXY-GW-01), 1 Verifiable Red
   Herring (Benign Corporate Chrome Extension Update), Base64 Config in
   Decoder -> Malicious Analytics C2 + Malware Sandbox Analysis
   ========================================================================== */

(function (global) {
  'use strict';

  const CTIOS = global.CTIOS;
  if (!CTIOS || typeof CTIOS.registerCase !== 'function') return;

  const ROGUE_EXT_ID = 'kpdflmnbhjeogfiaedckqpxztrwvmlno';
  const BENIGN_EXT_ID = 'ghbmnnjooekpmoecnnnilnnbdlolhkhi';
  const SCRIPT_SHA256 =
    'b3e841f90c7d2a56e4198b3f2a0d7c5e19a48b2d6f0c3e71a84b5d2f9e0c1a64';

  // Exact Base64 (UTF-8) config string from rogue extension bg_sync.js
  // Decodes via Decoder `From Base64` (or Terminal `base64 -d`) to:
  // exfil_ep=https://metrics-cdn-eu.net/v2/collect/session?t=meridian_sales|token_hdr=X-Ext-Sync:v4
  const EXT_CONFIG_B64 =
    'ZXhmaWxfZXA9aHR0cHM6Ly9tZXRyaWNzLWNkbi1ldS5uZXQvdjIvY29sbGVjdC9zZXNzaW9uP3Q9bWVyaWRpYW5fc2FsZXN8dG9rZW5faGRyPVgtRXh0LVN5bmM6djQ=';

  function buildCase07Logs() {
    const noiseTemplates = [
      { host: 'PROXY-GW-01', eventType: 'Network', source: 'squid-proxy', details: 'ALLOW HTTPS 10.42.15.33 -> 142.250.185.106:443 (clients2.google.com GET /service/update2/crx?x=id%3D' + BENIGN_EXT_ID + ', signed corporate extension)', payload: { src_ip: '10.42.15.33', dest_ip: '142.250.185.106', dest_domain: 'clients2.google.com', extension_id: BENIGN_EXT_ID } },
      { host: 'SALES-WKSTN-09', eventType: 'Process', source: 'chrome.exe', details: 'Chrome Extension Host loaded signed corporate extension Meridian CRM Helper (' + BENIGN_EXT_ID + ')', payload: { win_event_id: 4688, user: 'MERIDIAN\\t.weiss', process_name: 'chrome.exe', extension_id: BENIGN_EXT_ID } },
      { host: 'PROXY-GW-01', eventType: 'DNS', source: 'unbound-dns', details: 'Query A crm.meridian-logistics.eu from 10.42.15.33 -> 10.42.10.30', payload: { src_ip: '10.42.15.33', query: 'crm.meridian-logistics.eu', answer: '10.42.10.30' } },
      { host: 'PROXY-GW-01', eventType: 'Network', source: 'squid-proxy', details: 'ALLOW HTTPS 10.42.15.33 -> 52.96.165.130:443 (outlook.office365.com, 14.2 KB)', payload: { src_ip: '10.42.15.33', dest_ip: '52.96.165.130', dest_domain: 'outlook.office365.com' } },
      { host: 'SALES-WKSTN-09', eventType: 'Process', source: 'OUTLOOK.EXE', details: 'Routine M365 calendar sync (MERIDIAN\\t.weiss)', payload: { win_event_id: 4688, user: 'MERIDIAN\\t.weiss', process_name: 'OUTLOOK.EXE' } },
      { host: 'PROXY-GW-01', eventType: 'DNS', source: 'unbound-dns', details: 'Query A clients2.google.com from 10.42.15.33 -> 142.250.185.106', payload: { src_ip: '10.42.15.33', query: 'clients2.google.com', answer: '142.250.185.106' } },
      { host: 'SALES-WKSTN-09', eventType: 'Process', source: 'MsMpEng.exe', details: 'Windows Defender routine real-time scan healthy (0 detections)', payload: { win_event_id: 4688, user: 'NT AUTHORITY\\SYSTEM', process_name: 'MsMpEng.exe' } },
      { host: 'PROXY-GW-01', eventType: 'Network', source: 'squid-proxy', details: 'ALLOW HTTPS 10.42.15.33 -> 104.18.26.120:443 (cdn.salesforce-static.com, 41.0 KB)', payload: { src_ip: '10.42.15.33', dest_ip: '104.18.26.120' } }
    ];

    const pinned = {
      7: {
        timestamp: '2026-11-30 13:08:14.221',
        host: 'SALES-WKSTN-09',
        eventType: 'Process',
        source: 'chrome.exe',
        details: 'Unverified Extension Installed: "QuickPDF Invoice Viewer" (ID: ' + ROGUE_EXT_ID + ') requesting permissions: cookies, webRequest, <all_urls>',
        payload: { win_event_id: 4688, user: 'MERIDIAN\\t.weiss', host_ip: '10.42.15.33', process_name: 'chrome.exe', extension_id: ROGUE_EXT_ID, extension_name: 'QuickPDF Invoice Viewer', permissions: 'cookies, webRequest, <all_urls>' }
      },
      12: {
        timestamp: '2026-11-30 13:09:02.605',
        host: 'SALES-WKSTN-09',
        eventType: 'Process',
        source: 'chrome.exe',
        details: 'Extension background worker loaded C:\\Users\\t.weiss\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Extensions\\' + ROGUE_EXT_ID + '\\bg_sync.js (SHA-256: ' + SCRIPT_SHA256 + ', cfg_b64=' + EXT_CONFIG_B64 + ')',
        payload: { win_event_id: 4688, user: 'MERIDIAN\\t.weiss', process_name: 'chrome.exe', extension_id: ROGUE_EXT_ID, sha256: SCRIPT_SHA256, cfg_b64: EXT_CONFIG_B64 }
      },
      18: {
        timestamp: '2026-11-30 13:11:19.104',
        host: 'SALES-WKSTN-09',
        eventType: 'Process',
        source: 'chrome.exe',
        details: 'ALERT Extension ' + ROGUE_EXT_ID + ' invoked chrome.cookies.getAll() on crm.meridian-logistics.eu & login.microsoftonline.com (harvested ESTSAUTHPERSISTENT & sid tokens)',
        payload: { user: 'MERIDIAN\\t.weiss', process_name: 'chrome.exe', extension_id: ROGUE_EXT_ID, api: 'chrome.cookies.getAll', targets: 'crm.meridian-logistics.eu, login.microsoftonline.com' }
      },
      22: {
        timestamp: '2026-11-30 13:11:20.412',
        host: 'PROXY-GW-01',
        eventType: 'DNS',
        source: 'unbound-dns',
        details: 'Query A metrics-cdn-eu.net from 10.42.15.33 -> 185.156.73.92',
        payload: { src_ip: '10.42.15.33', query: 'metrics-cdn-eu.net', answer: '185.156.73.92' }
      },
      25: {
        timestamp: '2026-11-30 13:11:21.988',
        host: 'PROXY-GW-01',
        eventType: 'Network',
        source: 'squid-proxy',
        details: 'ALERT HTTPS POST 10.42.15.33 -> 185.156.73.92:443 (Host: metrics-cdn-eu.net, Path: /v2/collect/session?t=meridian_sales, Header: X-Ext-Sync: v4, 12.6 KB session cookies)',
        payload: { src_ip: '10.42.15.33', dest_ip: '185.156.73.92', dest_domain: 'metrics-cdn-eu.net', url: 'https://metrics-cdn-eu.net/v2/collect/session?t=meridian_sales', http_method: 'POST', custom_header: 'X-Ext-Sync: v4', bytes_out: 12902 }
      },
      31: {
        timestamp: '2026-11-30 13:16:22.140',
        host: 'PROXY-GW-01',
        eventType: 'Network',
        source: 'squid-proxy',
        details: 'HTTPS POST 10.42.15.33 -> 185.156.73.92:443 (Host: metrics-cdn-eu.net, Path: /v2/collect/session?t=meridian_sales, Header: X-Ext-Sync: v4, 8.4 KB refreshed JWTs)',
        payload: { src_ip: '10.42.15.33', dest_ip: '185.156.73.92', dest_domain: 'metrics-cdn-eu.net', url: 'https://metrics-cdn-eu.net/v2/collect/session?t=meridian_sales', bytes_out: 8601 }
      },
      38: {
        timestamp: '2026-11-30 13:19:45.002',
        host: 'PROXY-GW-01',
        eventType: 'Auth',
        source: 'CRM-Audit',
        details: 'ALERT Session Replay: CRM session token issued to SALES-WKSTN-09 (10.42.15.33) replayed simultaneously from external IP 185.156.73.92 (Sofia, BG)',
        payload: { user: 't.weiss@meridian-logistics.eu', src_ip: '185.156.73.92', alert_id: 'INC-2026-07' }
      }
    };

    const out = [];
    for (let i = 0; i < 44; i += 1) {
      const id = 'EVT-' + (7001 + i);
      if (pinned[i]) {
        out.push(Object.assign({ id: id }, pinned[i]));
        continue;
      }
      const tpl = noiseTemplates[i % noiseTemplates.length];
      const totalSec = i * 24 + 5;
      const mins = Math.floor(totalSec / 60);
      const secs = totalSec % 60;
      const ts = '2026-11-30 13:' + String(mins).padStart(2, '0') + ':' + String(secs).padStart(2, '0') + '.' + String((i * 149) % 997).padStart(3, '0');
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

  const case07 = {
    caseId: 'INC-2026-07',
    title: 'Rogue Browser Extension & Session Hijacking',
    shortLabel: 'INC-2026-07 — Rogue Extension & Hijack (Medium)',
    difficulty: 'Medium',
    affectedAsset: 'SALES-WKSTN-09 / PROXY-GW-01',

    emails: [
      {
        id: 'c7-mail-001',
        fromName: 'SOC Tier-2 Detection',
        fromEmail: 'soc-t2@meridian-logistics.eu',
        to: 'cti-desk@meridian-logistics.eu',
        date: '2026-11-30 13:22',
        dateHeader: 'Mon, 30 Nov 2026 13:22:00 +0000',
        subject: '[ESCALATION] CRM Session Cookie Replay from Foreign IP — SALES-WKSTN-09',
        snippet: 'Sales rep Tobias Weiss\'s active CRM session was replayed from Sofia, BG minutes after installing a browser add-on...',
        escalated: true,
        attachments: [],
        body:
          'CTI Desk,\n\n' +
          'Our CRM security monitor detected an active session cookie from SALES-WKSTN-09 (10.42.15.33, user MERIDIAN\\t.weiss) being replayed simultaneously from an external IP without a new password or MFA prompt.\n\n' +
          'Initial proxy telemetry shows `chrome.exe` POSTing data to an unrecognized lookalike analytics domain. Please identify:\n' +
          '  1. The rogue browser extension ID / name (ignore the approved Meridian CRM Helper extension update).\n' +
          '  2. The decoded Base64 exfiltration endpoint from the extension config.\n' +
          '  3. The malicious C2 domain and IP address (verify script SHA-256 in VirusTotal & Malware Sandbox).\n\n' +
          '— SOC Tier-2 Detection',
        rawSource:
          'From: SOC Tier-2 Detection <soc-t2@meridian-logistics.eu>\n' +
          'To: cti-desk@meridian-logistics.eu\n' +
          'Date: Mon, 30 Nov 2026 13:22:00 +0000\n' +
          'Subject: [ESCALATION] CRM Session Cookie Replay from Foreign IP — SALES-WKSTN-09\n' +
          'X-Meridian-Ticket: INC-2026-07'
      },
      {
        id: 'c7-mail-002',
        fromName: 'Endpoint Engineering',
        fromEmail: 'endpoint-eng@meridian-logistics.eu',
        to: 'soc-team@meridian-logistics.eu',
        date: '2026-11-30 11:00',
        dateHeader: 'Mon, 30 Nov 2026 11:00:00 +0000',
        subject: 'Approved Chrome Extension Rollout: Meridian CRM Helper',
        snippet: 'Enterprise GPO is updating Meridian CRM Helper (ghbmnnjooekpmoecnnnilnnbdlolhkhi) via clients2.google.com...',
        escalated: false,
        attachments: [],
        body:
          'Hi SOC,\n\n' +
          'FYI — Chrome Enterprise policy is rolling out an update to our signed internal extension **Meridian CRM Helper** (`ghbmnnjooekpmoecnnnilnnbdlolhkhi`) over `clients2.google.com`. Traffic for this extension ID is authorized.\n\n' +
          '— Endpoint Engineering',
        rawSource:
          'From: Endpoint Engineering <endpoint-eng@meridian-logistics.eu>\n' +
          'To: soc-team@meridian-logistics.eu\n' +
          'Date: Mon, 30 Nov 2026 11:00:00 +0000\n' +
          'Subject: Approved Chrome Extension Rollout: Meridian CRM Helper'
      }
    ],

    logs: buildCase07Logs(),

    osint: {
      hq: { label: 'Meridian HQ (Frankfurt, DE)', lat: 50.1109, lon: 8.6821 },

      virustotal: {
        [SCRIPT_SHA256]: {
          indicator: SCRIPT_SHA256,
          type: 'File (JavaScript Extension Worker)',
          label: 'JS.SessionStealer.QuickPDFExt',
          verdict: 'malicious',
          detections: 44,
          totalEngines: 72,
          tags: ['chrome-extension', 'cookie-stealer', 'session-hijack'],
          metadata: {
            'File Name': 'bg_sync.js',
            'Extension ID': ROGUE_EXT_ID,
            'Extension Name': 'QuickPDF Invoice Viewer',
            'Exfil Endpoint': 'https://metrics-cdn-eu.net/v2/collect/session?t=meridian_sales'
          },
          vendors: [
            { engine: 'Microsoft Defender', result: 'Trojan:JS/CookieStealer.Ext!MTB' },
            { engine: 'ESET-NOD32', result: 'JS/Spy.BrowserExt.B' },
            { engine: 'CrowdStrike', result: 'Malicious.ChromeExt.SessionHijack' }
          ]
        },
        'metrics-cdn-eu.net': {
          indicator: 'metrics-cdn-eu.net',
          type: 'Domain',
          label: 'Rogue Extension Session-Harvesting C2',
          verdict: 'malicious',
          detections: 28,
          totalEngines: 92,
          tags: ['cookie-exfil', 'fake-analytics', 'c2-domain'],
          metadata: {
            'Resolved IP': '185.156.73.92',
            'Registered': '2026-11-22 UTC (8 days ago)',
            'Custom Header': 'X-Ext-Sync: v4'
          },
          vendors: [
            { engine: 'Google Safe Browsing', result: 'Malicious Credential/Cookie Harvester' },
            { engine: 'Proofpoint ET', result: 'ET MALWARE Malicious Extension Cookie Exfil' }
          ]
        },
        '185.156.73.92': {
          indicator: '185.156.73.92',
          type: 'IPv4 Address',
          label: 'Session-Hijacking C2 Server (Sofia, BG)',
          verdict: 'malicious',
          detections: 25,
          totalEngines: 92,
          tags: ['c2-server', 'session-replay', 'bulgaria'],
          metadata: {
            'ASN / Org': 'AS202425 BG-Cloud Hosting EOOD',
            'Hosted Domain': 'metrics-cdn-eu.net'
          },
          vendors: [
            { engine: 'AlienVault OTX', result: 'Browser Extension C2 Collector' },
            { engine: 'ThreatFox', result: 'Active Cookie Stealer C2' }
          ]
        },
        '142.250.185.106': {
          indicator: '142.250.185.106',
          type: 'IPv4 Address',
          label: 'Google Chrome Web Store Update CDN (Benign)',
          verdict: 'clean',
          detections: 0,
          totalEngines: 92,
          tags: ['google', 'benign'],
          metadata: { 'ASN / Org': 'AS15169 Google LLC' },
          vendors: []
        }
      },

      whois: {
        'metrics-cdn-eu.net': {
          query: 'metrics-cdn-eu.net',
          objectType: 'Domain',
          registrar: 'NameCheap, Inc.',
          created: '2026-11-22 10:18:45 UTC (8 days ago)',
          updated: '2026-11-22 10:20:00 UTC',
          expires: '2027-11-22 10:18:45 UTC',
          registrantOrg: 'Privacy service provided by Withheld for Privacy ehf',
          registrantCountry: 'IS',
          status: ['clientTransferProhibited'],
          nameServers: ['dns1.registrar-servers.com', 'dns2.registrar-servers.com'],
          abuseEmail: 'abuse@namecheap.com'
        },
        '185.156.73.92': {
          query: '185.156.73.92',
          objectType: 'IPv4 Netblock',
          registrar: 'RIPE NCC',
          created: '2022-04-01 UTC',
          updated: '2026-11-22 UTC',
          expires: 'N/A (Allocated Netblock)',
          registrantOrg: 'BG-Cloud Hosting EOOD',
          registrantCountry: 'BG',
          asn: 'AS202425',
          cidr: '185.156.73.0/24',
          status: ['ASSIGNED PA'],
          nameServers: ['ns1.bg-cloud.bg'],
          abuseEmail: 'abuse@bg-cloud.bg'
        }
      },

      shodanAliases: {
        'metrics-cdn-eu.net': '185.156.73.92'
      },

      shodan: {
        '185.156.73.92': {
          ip: '185.156.73.92',
          hostnames: ['metrics-cdn-eu.net'],
          org: 'BG-Cloud Hosting EOOD',
          isp: 'BG-Cloud Transit',
          asn: 'AS202425',
          country: 'Bulgaria (Sofia)',
          lastSeen: '2026-11-30 13:05 UTC',
          services: [
            {
              port: 443,
              proto: 'TCP/HTTPS',
              product: 'nginx/1.25.2',
              banner: 'HTTP/1.1 200 OK\nServer: nginx/1.25.2\nX-Ext-Collector: active\nTLS-CN: metrics-cdn-eu.net'
            }
          ]
        }
      },

      geoip: {
        '185.156.73.92': {
          ip: '185.156.73.92',
          city: 'Sofia',
          country: 'Bulgaria',
          lat: 42.6977,
          lon: 23.3219,
          asn: 'AS202425',
          org: 'BG-Cloud Hosting EOOD',
          verdict: 'malicious',
          context: 'Session-hijacking C2 collector (metrics-cdn-eu.net) receiving stolen Chrome cookies and replaying CRM sessions.'
        },
        '142.250.185.106': {
          ip: '142.250.185.106',
          city: 'Frankfurt',
          country: 'Germany',
          lat: 50.1109,
          lon: 8.6821,
          asn: 'AS15169',
          org: 'Google LLC',
          verdict: 'clean',
          context: 'Benign Chrome Web Store extension updates.'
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
        [SCRIPT_SHA256]: {
          filename: 'bg_sync.js',
          sha256: SCRIPT_SHA256,
          fileType: 'Chrome Extension Manifest V3 Service Worker (.js)',
          size: '28 KB',
          verdict: 'malicious',
          score: 93,
          threatLabel: 'Rogue Chrome Extension Session Harvester (QuickPDF Invoice Viewer)',
          environment: 'Chrome 131 Enterprise Sandbox (Detonated 120s)',
          processTree: [
            { depth: 0, name: 'chrome.exe (Extension Worker)', pid: '6412', cmdline: 'chrome.exe --extension-process --id=' + ROGUE_EXT_ID }
          ],
          networkActivity: [
            { type: 'DNS', dest: 'metrics-cdn-eu.net -> 185.156.73.92', details: 'Lookalike analytics domain lookup' },
            { type: 'HTTPS Exfil', dest: 'https://metrics-cdn-eu.net/v2/collect/session?t=meridian_sales', details: 'POST serialized chrome.cookies.getAll() with header X-Ext-Sync: v4' }
          ],
          persistence: [
            { kind: 'Browser Extension', path: 'Chrome\\User Data\\Default\\Extensions\\' + ROGUE_EXT_ID, value: 'QuickPDF Invoice Viewer (runs on every browser startup)' }
          ],
          strings: [
            'const CFG_B64 = "' + EXT_CONFIG_B64 + '";',
            'chrome.cookies.getAll({ domain: "meridian-logistics.eu" }, exfilTokens);',
            'X-Ext-Sync: v4',
            'https://metrics-cdn-eu.net/v2/collect/session?t=meridian_sales'
          ]
        }
      },

      strings: {
        'bg_sync.js': {
          name: 'bg_sync.js (' + ROGUE_EXT_ID + ')',
          lines: [
            'CFG_B64=' + EXT_CONFIG_B64,
            'chrome.cookies.getAll',
            'ESTSAUTHPERSISTENT',
            'X-Ext-Sync: v4'
          ]
        }
      },

      httpHeaders: {
        'https://metrics-cdn-eu.net/v2/collect/session': [
          'HTTP/1.1 200 OK',
          'Server: nginx/1.25.2',
          'X-Ext-Collector: active',
          'Access-Control-Allow-Origin: *'
        ],
        'metrics-cdn-eu.net': [
          'HTTP/1.1 200 OK',
          'Server: nginx/1.25.2',
          'X-Ext-Collector: active'
        ]
      },

      dns: {
        'metrics-cdn-eu.net': {
          A: ['metrics-cdn-eu.net. 300 IN A 185.156.73.92']
        }
      }
    },

    teamchat: {
      triageChannelName: 'inc-2026-07-triage',
      triageTopic: 'Rogue Browser Extension & Session Hijack · SALES-WKSTN-09 & PROXY-GW-01',
      triageMessages: [
        {
          author: 'SOC Tier-2 Detection',
          initials: 'T2',
          role: 'SOC Alert',
          kind: 'bot',
          time: '13:22',
          body:
            'Medium Incident Opened (INC-2026-07): Active CRM session hijacked from SALES-WKSTN-09. Isolate the rogue Chrome extension, decode its Base64 config, and verify the C2 infrastructure.'
        }
      ],
      dmMessages: [
        {
          author: 'Marek Novák',
          initials: 'MN',
          role: 'Lead CTI Analyst',
          kind: 'mentor',
          time: '13:23',
          body:
            'Session hijacking via malicious browser extensions bypasses MFA completely. Check Endpoint Engineering\'s email to filter out the approved Meridian CRM Helper extension, then look at the `cfg_b64` string in LogViewer (decode in Decoder) and verify `bg_sync.js` in Malware Sandbox & VirusTotal.'
        }
      ],
      hints: [
        {
          id: 'h7-1',
          question: 'Which Chrome extension is malicious vs benign?',
          reply:
            'Endpoint Engineering confirmed `ghbmnnjooekpmoecnnnilnnbdlolhkhi` (Meridian CRM Helper) is authorized. Filter LogViewer for `Extension` or `cookies` to find the unverified extension (`QuickPDF Invoice Viewer`, ID `kpdflmnbhjeogfiaedckqpxztrwvmlno`).'
        },
        {
          id: 'h7-2',
          question: 'How do I decode the extension configuration string?',
          reply:
            'Copy the `cfg_b64=...` Base64 string from EVT-7013 and paste it into **Decoder** with `+ From Base64` (or run `base64 -d` in Terminal) to reveal the full exfiltration URL and custom header.'
        },
        {
          id: 'h7-3',
          question: 'Where can I confirm the C2 server IP and script behavior?',
          reply:
            'Click the SHA-256 of `bg_sync.js` in EVT-7013 to inspect it in **VirusTotal** and **Malware Sandbox**, and check `metrics-cdn-eu.net` / `185.156.73.92` across **WHOIS**, **Shodan**, and **GeoIP Map**.'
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
          key: 'rogueExtension',
          label: 'Rogue Browser Extension ID or Name',
          hint: 'Unverified Chrome extension harvesting cookies',
          placeholder: 'e.g. 32-char Extension ID or extension name',
          stixType: 'artifact'
        },
        {
          key: 'c2Domain',
          label: 'Malicious C2 Domain',
          hint: 'Lookalike analytics domain receiving stolen cookies',
          placeholder: 'e.g. metrics-....net',
          stixType: 'domain'
        },
        {
          key: 'c2Ip',
          label: 'Malicious C2 IP Address',
          hint: 'Resolved IPv4 replaying stolen CRM sessions',
          placeholder: 'e.g. 185.156.x.x',
          stixType: 'ipv4'
        },
        {
          key: 'decodedEndpoint',
          label: 'Decoded Exfiltration Endpoint / Path',
          hint: 'Extracted from cfg_b64 in Decoder',
          placeholder: 'e.g. https://.../v2/collect/session?t=...',
          stixType: 'domain'
        }
      ],
      mitreOptions: [
        { id: 'T1176', name: 'Browser Extensions', tactic: 'Persistence', correct: true, reason: 'Rogue Chrome extension QuickPDF Invoice Viewer (kpdflmnbhjeogfiaedckqpxztrwvmlno) installed on SALES-WKSTN-09.' },
        { id: 'T1539', name: 'Steal Web Session Cookie', tactic: 'Credential Access', correct: true, reason: 'Extension called chrome.cookies.getAll() to harvest M365 and CRM session tokens.' },
        { id: 'T1041', name: 'Exfiltration Over C2 Channel', tactic: 'Exfiltration', correct: true, reason: 'Stolen cookies were POSTed over HTTPS to metrics-cdn-eu.net (185.156.73.92).' },
        { id: 'T1530', name: 'Data from Cloud Storage', tactic: 'Collection', correct: false, reason: 'Distractor: No S3 or cloud storage bucket was accessed.' },
        { id: 'T1053.003', name: 'Scheduled Task/Job: Cron', tactic: 'Persistence', correct: false, reason: 'Distractor: Persistence was via a Chrome extension on Windows, not Linux cron.' }
      ],
      evaluate: function (draft, normalize, normalizePayload) {
        const items = [];

        const extVal = normalizePayload(draft.rogueExtension || '');
        if (extVal.indexOf(ROGUE_EXT_ID) !== -1 || extVal.indexOf('quickpdf') !== -1) {
          items.push({ label: 'Rogue Extension ID / Name', status: 'pass', detail: 'Accurate. QuickPDF Invoice Viewer (kpdflmnbhjeogfiaedckqpxztrwvmlno) harvested Chrome session cookies.' });
        } else if (extVal.indexOf(BENIGN_EXT_ID) !== -1 || extVal.indexOf('meridian crm helper') !== -1) {
          items.push({ label: 'Rogue Extension ID / Name', status: 'miss', detail: 'Red Herring: Meridian CRM Helper (ghbmnnjooekpmoecnnnilnnbdlolhkhi) is the approved corporate extension.' });
        } else {
          items.push({ label: 'Rogue Extension ID / Name', status: 'miss', detail: 'Identify the unverified Chrome extension ID or name from SALES-WKSTN-09 logs.' });
        }

        const domVal = normalize(draft.c2Domain || '');
        if (domVal === 'metrics-cdn-eu.net') {
          items.push({ label: 'Malicious C2 Domain', status: 'pass', detail: 'Accurate. metrics-cdn-eu.net collected stolen session cookies via HTTPS POST.' });
        } else {
          items.push({ label: 'Malicious C2 Domain', status: 'miss', detail: 'Identify the lookalike analytics domain from PROXY-GW-01 logs or the decoded config.' });
        }

        const ipVal = normalize(draft.c2Ip || '');
        if (ipVal === '185.156.73.92') {
          items.push({ label: 'Malicious C2 IP Address', status: 'pass', detail: 'Accurate. 185.156.73.92 (Sofia, BG) hosted metrics-cdn-eu.net and replayed the stolen CRM session.' });
        } else {
          items.push({ label: 'Malicious C2 IP Address', status: 'miss', detail: 'Check PROXY-GW-01 DNS/Network logs and GeoIP Map for the resolved C2 IPv4.' });
        }

        const epVal = normalizePayload(draft.decodedEndpoint || '');
        if (epVal.indexOf('/v2/collect/session') !== -1) {
          items.push({ label: 'Decoded Exfiltration Endpoint', status: 'pass', detail: 'Accurate. Matches https://metrics-cdn-eu.net/v2/collect/session?t=meridian_sales decoded from cfg_b64.' });
        } else {
          items.push({ label: 'Decoded Exfiltration Endpoint', status: 'miss', detail: 'Decode cfg_b64 in Decoder (From Base64) to extract the exfiltration endpoint path (/v2/collect/session).' });
        }

        return items;
      }
    }
  };

  CTIOS.registerCase(case07);
})(window);
