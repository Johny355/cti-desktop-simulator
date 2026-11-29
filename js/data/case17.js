/* ==========================================================================
   SENTINEL OS // Case 17 Dataset (INC-2026-17)
   "Infrastructure Shadow & False Flag Attribution" (Real-World CTI)
   Locked Hardcore Mode · Dead Ends (Cloudflare + GDPR WHOIS + Stale Shodan +
   0/90 Clean VT + Sandbox Evasion) · Ghidra Decompiler · Timeline Day 1 -> Day 14
   · MISP Colleague Sighting · False Flag Attribution · CTI Assessment & BLUF
   ========================================================================== */

(function (global) {
  'use strict';

  const CTIOS = global.CTIOS;
  if (!CTIOS) {
    console.error('[case17.js] window.CTIOS is not loaded.');
    return;
  }

  // Verified XOR 0x5A hex blob:
  // Decodes via Decoder (From Hex -> XOR key 0x5A) to:
  // https://185.193.125.44:8443/v2/sync|fav=-1847291044|hdr=X-Relay-Auth:SM4812
  const XOR_CONFIG_HEX =
    '322e2e2a296075756b626f746b6369746b686f746e6e60626e6e69752c687529233439263c3b2c67776b626e6d68636b6a6e6e26323e28670277083f363b23771b2f2e326009176e626b68';

  const SAMPLE_SHA256 =
    '7c4a91e83f205b6d118a4e90c3f71b2e6a8d04c59e2f17a3b8c6d4e0f912a3b4';

  const JARM_HASH = '2ad2ad0002ad2ad22c42d42d000000fa9b3c11';
  const FAVICON_HASH = '-1847291044';

  const case17Data = {
    caseId: 'INC-2026-17',
    shortLabel: 'INC-2026-17 — Infrastructure Shadow & False Flag (Real-World CTI)',
    title: 'Infrastructure Shadow & False Flag Attribution',
    difficulty: 'Real-World CTI',
    forceHardcore: true,
    affectedAsset: 'DEV-BUILD-07 (t.novotny) / PROXY-EU-01',
    hqLocation: {
      label: 'Meridian HQ (Frankfurt, DE)',
      lat: 50.1109,
      lon: 8.6821
    },

    /* ----------------------------------------------------------------------
       1. Mail Client Dataset (Day 1)
       ---------------------------------------------------------------------- */
    emails: [
      {
        id: 'mail-1701',
        folder: 'Inbox',
        unread: true,
        escalated: true,
        fromName: 'SOC Tier-2 Escalations',
        fromEmail: 'soc-t2@meridian-logistics.eu',
        to: 'cti-desk@meridian-logistics.eu',
        cc: 'm.novak@meridian-logistics.eu',
        subject: '[INC-2026-17] Quiet HTTPS Beacons on DEV-BUILD-07 + Unsigned Linux Binary',
        date: '2026-11-01 09:14 UTC',
        dateHeader: 'Sun, 01 Nov 2026 09:14:22 +0000',
        snippet: 'Zero-detection binary net_watchdog.bin & proxied HTTPS traffic to cdn-telemetry-eu.net...',
        attachments: [
          {
            filename: 'net_watchdog.bin',
            size: '148.2 KB',
            sha256: SAMPLE_SHA256
          }
        ],
        body:
          'CTI Team,\n\n' +
          'During a routine netflow anomaly sweep on our EU build server DEV-BUILD-07 (owner: t.novotny), we spotted low-and-slow outbound HTTPS beacons every 900 seconds to:\n' +
          '  cdn-telemetry-eu[.]net (currently resolving to Cloudflare edge 104.21.48.19)\n\n' +
          'EDR isolated an unsigned ELF binary (/usr/local/lib/net_watchdog.bin) spawned under a user systemd timer. ' +
          'Frustratingly, VirusTotal shows 0/90 Clean on both the binary and the domain, WHOIS is GDPR-redacted, and our automated dynamic sandbox timed out with ZERO captured network traffic.\n\n' +
          'Please peel back the proxy/evasion layers, uncover the real backend infrastructure, deploy an active monitor to track any infrastructure rotation, and deliver a full CTI assessment with attribution.\n\n' +
          '— SOC Tier-2',
        rawSource:
          'Return-Path: <soc-t2@meridian-logistics.eu>\n' +
          'From: SOC Tier-2 Escalations <soc-t2@meridian-logistics.eu>\n' +
          'To: cti-desk@meridian-logistics.eu\n' +
          'Subject: [INC-2026-17] Quiet HTTPS Beacons on DEV-BUILD-07 + Unsigned Linux Binary\n' +
          'Date: Sun, 01 Nov 2026 09:14:22 +0000\n' +
          'Message-ID: <1701.soc@meridian-logistics.eu>\n' +
          'X-Artifact-SHA256: ' + SAMPLE_SHA256 + '\n' +
          'X-Initial-Domain: cdn-telemetry-eu.net\n' +
          'X-Current-A-Record: 104.21.48.19 (Cloudflare Proxy)'
      },
      {
        id: 'mail-1702',
        folder: 'Inbox',
        unread: false,
        escalated: false,
        fromName: 'Build Platform Ops',
        fromEmail: 'devops@meridian-logistics.eu',
        to: 'cti-desk@meridian-logistics.eu',
        cc: '',
        subject: 'RE: Scheduled Telemetry Maint on DEV-BUILD-07',
        date: '2026-11-01 07:40 UTC',
        dateHeader: 'Sun, 01 Nov 2026 07:40:05 +0000',
        snippet: 'Confirming metrics.meridian-internal.eu and registry.npmjs.org are expected on DEV-BUILD-07...',
        attachments: [],
        body:
          'Hi CTI,\n\n' +
          'For your baseline on DEV-BUILD-07: legitimate outbound traffic includes metrics.meridian-internal.eu (10.42.10.22), registry.npmjs.org (104.16.25.34), and apt-mirror.debian.org.\n' +
          'We do NOT deploy any binary named net_watchdog.bin and we have never used cdn-telemetry-eu.net.\n\n' +
          '— Build Platform Ops',
        rawSource:
          'From: Build Platform Ops <devops@meridian-logistics.eu>\n' +
          'To: cti-desk@meridian-logistics.eu\n' +
          'Subject: RE: Scheduled Telemetry Maint on DEV-BUILD-07\n' +
          'Date: Sun, 01 Nov 2026 07:40:05 +0000'
      }
    ],

    /* ----------------------------------------------------------------------
       2. SIEM / Proxy / EDR Logs (Day 1)
       ---------------------------------------------------------------------- */
    logs: [
      {
        id: 'EVT-17001',
        timestamp: '2026-11-01 07:02:11',
        host: 'DEV-BUILD-07',
        eventType: 'Process',
        type: 'process',
        source: 'auditd',
        summary: 'gitlab-runner executed scheduled CI pipeline build-freight-api',
        details: { user: 'gitlab-runner', pid: 4102, cmdline: '/usr/bin/gitlab-runner run --working-directory /srv/builds' }
      },
      {
        id: 'EVT-17002',
        timestamp: '2026-11-01 07:15:44',
        host: 'PROXY-EU-01',
        eventType: 'Network',
        type: 'network',
        source: 'Squid-Proxy',
        summary: 'HTTPS GET https://registry.npmjs.org/@meridian/edi-parser (200 OK)',
        details: { srcIp: '10.42.18.77', dstIp: '104.16.25.34', dstPort: 443, sni: 'registry.npmjs.org', bytesOut: 1420, bytesIn: 94210 }
      },
      {
        id: 'EVT-17003',
        timestamp: '2026-11-01 07:38:09',
        host: 'DNS-INT-01',
        eventType: 'DNS',
        type: 'dns',
        source: 'Unbound-DNS',
        summary: 'Query A cdn-telemetry-eu.net -> 104.21.48.19 (Cloudflare ASN 13335)',
        details: { clientIp: '10.42.18.77', query: 'cdn-telemetry-eu.net', rtype: 'A', answer: '104.21.48.19', ttl: 300 }
      },
      {
        id: 'EVT-17004',
        timestamp: '2026-11-01 07:38:12',
        host: 'DEV-BUILD-07',
        eventType: 'Process',
        type: 'process',
        source: 'EDR-Linux',
        summary: 'User systemd timer launched unsigned ELF /usr/local/lib/net_watchdog.bin',
        details: {
          user: 't.novotny',
          pid: 9814,
          parent: 'systemd --user',
          cmdline: '/usr/local/lib/net_watchdog.bin --daemon --quiet',
          sha256: SAMPLE_SHA256
        }
      },
      {
        id: 'EVT-17005',
        timestamp: '2026-11-01 07:38:15',
        host: 'PROXY-EU-01',
        eventType: 'Network',
        type: 'network',
        source: 'TLS-Sensor',
        summary: 'Outbound HTTPS POST https://cdn-telemetry-eu.net/v2/sync -> 104.21.48.19:443',
        details: {
          srcIp: '10.42.18.77',
          dstIp: '104.21.48.19',
          dstPort: 443,
          sni: 'cdn-telemetry-eu.net',
          httpHeaders: 'X-Relay-Auth: SM4812',
          ja3: '771,4865-4866-4867-49195,0-23-65281-10-11',
          notes: 'Proxied via Cloudflare edge; origin server hidden behind CDN'
        }
      },
      {
        id: 'EVT-17006',
        timestamp: '2026-11-01 07:53:16',
        host: 'PROXY-EU-01',
        eventType: 'Network',
        type: 'network',
        source: 'TLS-Sensor',
        summary: 'Periodic 900s HTTPS POST https://cdn-telemetry-eu.net/v2/sync (bytesOut=612)',
        details: { srcIp: '10.42.18.77', dstIp: '104.21.48.19', dstPort: 443, sni: 'cdn-telemetry-eu.net', intervalSec: 900 }
      },
      {
        id: 'EVT-17007',
        timestamp: '2026-11-01 08:05:22',
        host: 'DEV-BUILD-07',
        eventType: 'Process',
        type: 'process',
        source: 'auditd',
        summary: 'cron executed apt-get update against apt-mirror.debian.org',
        details: { user: 'root', pid: 10211, cmdline: '/usr/bin/apt-get -q update' }
      },
      {
        id: 'EVT-17008',
        timestamp: '2026-11-01 08:08:17',
        host: 'PROXY-EU-01',
        eventType: 'Network',
        type: 'network',
        source: 'TLS-Sensor',
        summary: 'Periodic 900s HTTPS POST https://cdn-telemetry-eu.net/v2/sync (HTTP 200)',
        details: { srcIp: '10.42.18.77', dstIp: '104.21.48.19', dstPort: 443, sni: 'cdn-telemetry-eu.net', httpStatus: 200 }
      },
      {
        id: 'EVT-17009',
        timestamp: '2026-11-01 08:21:00',
        host: 'DNS-INT-01',
        eventType: 'DNS',
        type: 'dns',
        source: 'Unbound-DNS',
        summary: 'Query A metrics.meridian-internal.eu -> 10.42.10.22 (Internal)',
        details: { clientIp: '10.42.18.77', query: 'metrics.meridian-internal.eu', rtype: 'A', answer: '10.42.10.22' }
      },
      {
        id: 'EVT-17010',
        timestamp: '2026-11-01 08:23:19',
        host: 'DEV-BUILD-07',
        eventType: 'Process',
        type: 'process',
        source: 'EDR-Linux',
        summary: 'EDR quarantined /usr/local/lib/net_watchdog.bin and suspended user timer',
        details: { user: 'root', action: 'quarantine', target: '/usr/local/lib/net_watchdog.bin', sha256: SAMPLE_SHA256 }
      }
    ],

    /* ----------------------------------------------------------------------
       3. OSINT Repository (Day 1 — Dead Ends, Stale Cache, 0/90 VT, Decompiler)
       ---------------------------------------------------------------------- */
    osint: {
      virustotal: {
        'cdn-telemetry-eu.net': {
          indicator: 'cdn-telemetry-eu.net',
          type: 'Domain',
          verdict: 'clean',
          detections: 0,
          totalEngines: 90,
          metadata: {
            'Current A Record': '104.21.48.19 (Cloudflare, Inc. — Proxied)',
            'Registrar': 'PrivacyGuard GmbH (GDPR Redacted)',
            'First Submission': '2026-10-30 14:22 UTC (2 days ago)',
            'Reputation Note': '0/90 engines currently flag this domain (freshly deployed behind CDN proxy)'
          },
          tags: ['cloudflare-proxied', 'newly-observed', 'zero-detections'],
          vendors: [
            { engine: 'CrowdStrike', result: 'Undetected' },
            { engine: 'Kaspersky', result: 'Clean' },
            { engine: 'Mandiant', result: 'Unrated' },
            { engine: 'ESET', result: 'Clean' }
          ]
        },
        [SAMPLE_SHA256]: {
          indicator: SAMPLE_SHA256,
          type: 'ELF64 Executable (net_watchdog.bin)',
          verdict: 'clean',
          detections: 0,
          totalEngines: 90,
          metadata: {
            'Filename': 'net_watchdog.bin',
            'File Type': 'ELF 64-bit LSB executable, x86-64, stripped',
            'First Seen': '2026-11-01 09:05 UTC',
            'Compile Timestamp': '2026-10-29 03:18:44 UTC (11:18 UTC+8 local)',
            'Reputation Note': '0/90 Clean — custom compiled binary not yet in public AV signatures'
          },
          tags: ['elf64', 'stripped', 'zero-detections', 'custom-implant'],
          vendors: [
            { engine: 'CrowdStrike', result: 'Undetected' },
            { engine: 'Microsoft Defender', result: 'Undetected' },
            { engine: 'SentinelOne', result: 'Undetected' },
            { engine: 'Bitdefender', result: 'Undetected' }
          ]
        },
        '104.21.48.19': {
          indicator: '104.21.48.19',
          type: 'IPv4 Address',
          verdict: 'clean',
          detections: 0,
          totalEngines: 90,
          metadata: {
            'ASN': 'AS13335 Cloudflare, Inc.',
            'Role': 'Shared CDN Reverse Proxy (Anycast)',
            'Context': 'Dead end — blocking or attributing Cloudflare Anycast IPs yields no origin infrastructure.'
          },
          tags: ['cdn', 'cloudflare', 'shared-proxy'],
          vendors: [
            { engine: 'CrowdStrike', result: 'Clean (CDN)' },
            { engine: 'ESET', result: 'Clean' }
          ]
        },
        '185.193.125.44': {
          indicator: '185.193.125.44',
          type: 'IPv4 Address',
          verdict: 'clean',
          detections: 1,
          totalEngines: 90,
          metadata: {
            'ASN': 'AS208091 BulletHost Cloud S.R.L. (RO)',
            'Historical Association': 'Previously served small business webshop until Aug 2026; recently re-leased',
            'Reputation Note': 'Low public detection score — verify via TLS/Favicon & Passive DNS'
          },
          tags: ['vps', 'recently-reallocated'],
          vendors: [
            { engine: 'AbuseIPDB', result: 'Suspicious (Port 8443)' },
            { engine: 'CrowdStrike', result: 'Undetected' }
          ]
        }
      },

      whois: {
        'cdn-telemetry-eu.net': {
          query: 'cdn-telemetry-eu.net',
          registrar: 'PrivacyGuard GmbH (IANA ID: 2914)',
          created: '2026-10-21',
          expires: '2027-10-21',
          registrantOrg: 'REDACTED FOR PRIVACY (GDPR)',
          registrantCountry: 'REDACTED FOR PRIVACY',
          abuseContact: 'abuse@privacyguard-domains.example',
          nameServers: ['elena.ns.cloudflare.com', 'igor.ns.cloudflare.com'],
          status: 'clientTransferProhibited (WHOIS Privacy / GDPR Redacted — Dead End)'
        },
        '185.193.125.44': {
          query: '185.193.125.44',
          registrar: 'RIPE NCC (STALE CACHE: 2026-06-18)',
          created: '2024-03-11',
          expires: 'N/A',
          registrantOrg: 'Alpine Bakery EU Webshop (STALE SUB-ALLOCATION — tenant churned Aug 2026)',
          registrantCountry: 'RO / AT',
          abuseContact: 'noc@bullethost-cloud.example',
          nameServers: ['ns1.bullethost-cloud.example'],
          status: 'STALE WHOIS RECORD — IP block reassigned by BulletHost VPS provider'
        },
        '194.26.135.88': {
          query: '194.26.135.88',
          registrar: 'RIPE NCC',
          created: '2025-11-04',
          expires: 'N/A',
          registrantOrg: 'NordVPS Hosting Ltd (NL)',
          registrantCountry: 'NL',
          abuseContact: 'abuse@nordvps-hosting.example',
          nameServers: ['ns1.nordvps-hosting.example'],
          status: 'ALLOCATED PA — Unmanaged VPS'
        }
      },

      shodan: {
        '104.21.48.19': {
          ip: '104.21.48.19',
          org: 'Cloudflare, Inc.',
          asn: 'AS13335',
          location: 'Anycast Edge (Frankfurt, DE)',
          ports: [80, 443, 8080, 8443],
          services: [
            { port: 443, proto: 'TCP', service: 'HTTPS', banner: 'HTTP/1.1 403 Forbidden\nServer: cloudflare\nCF-RAY: 8f12c9a0b4e1-FRA\n(Reverse Proxy — Origin Hidden)' }
          ]
        },
        '185.193.125.44': {
          ip: '185.193.125.44',
          org: 'BulletHost Cloud S.R.L. [STALE SHODAN CACHE: 2026-07-04]',
          asn: 'AS208091',
          location: 'Bucharest, Romania (RO)',
          ports: [80, 443],
          services: [
            {
              port: 80,
              proto: 'TCP',
              service: 'HTTP (STALE CACHE — 4 MONTHS OLD)',
              banner: 'HTTP/1.1 200 OK\nServer: nginx/1.18.0 (Ubuntu)\nLast-Modified: Sat, 04 Jul 2026 11:20:00 GMT\nTitle: Alpine Bakery EU — Fresh Pastries\n[WARNING: Cached banner is 120 days old and predates VPS reallocation. Cross-verify with live TLS/Favicon pivot.]'
            }
          ]
        },
        '194.26.135.88': {
          ip: '194.26.135.88',
          org: 'NordVPS Hosting Ltd',
          asn: 'AS49870',
          location: 'Amsterdam, Netherlands (NL)',
          ports: [443, 8443],
          services: [
            {
              port: 8443,
              proto: 'TCP',
              service: 'HTTPS (Custom Relay)',
              banner: 'HTTP/1.1 404 Not Found\nServer: openresty\nX-Frame-Options: DENY\nTLS JARM: ' + JARM_HASH + '\nHTTP Favicon mmh3: ' + FAVICON_HASH
            }
          ]
        }
      },

      shodanAliases: {
        'cdn-telemetry-eu.net': '104.21.48.19',
        'sync-edge-metrics.org': '194.26.135.88'
      },

      passiveDns: [
        {
          domain: 'cdn-telemetry-eu.net',
          ip: '104.21.48.19',
          recordType: 'A',
          firstSeen: '2026-10-28',
          lastSeen: '2026-11-01',
          asn: 'AS13335',
          org: 'Cloudflare, Inc.',
          notes: 'Cloudflare orange-cloud proxy enabled 3 days after initial staging'
        },
        {
          domain: 'cdn-telemetry-eu.net',
          ip: '185.193.125.44',
          recordType: 'A',
          firstSeen: '2026-10-21',
          lastSeen: '2026-10-27',
          asn: 'AS208091',
          org: 'BulletHost Cloud S.R.L. (RO)',
          notes: 'Pre-Cloudflare origin IP exposed during initial 6-day staging window!'
        },
        {
          domain: 'sync-edge-metrics.org',
          ip: '194.26.135.88',
          recordType: 'A',
          firstSeen: '2026-10-24',
          lastSeen: '2026-11-01',
          asn: 'AS49870',
          org: 'NordVPS Hosting Ltd (NL)',
          notes: 'Dormant secondary staging domain sharing identical TLS/Favicon stack'
        }
      ],

      tlsFavicon: [
        {
          pivotType: 'JARM + Favicon Hash',
          title: 'Custom OpenResty C2 Relay Cluster (Day 1)',
          fingerprint: 'sha256:9f41c8a20b3d7e6f5a1c8e2d904b7a3f1e5c8d2a9b4e7f01c3d5e7a9b1c3d5e7',
          jarm: JARM_HASH,
          faviconHash: FAVICON_HASH,
          queryKeys: ['185.193.125.44', '194.26.135.88', JARM_HASH, FAVICON_HASH, 'mmh3:' + FAVICON_HASH, 'cdn-telemetry-eu.net'],
          subject: 'CN=cdn-metrics.local, O=Edge Telemetry',
          issuer: 'CN=Self-Signed Relay CA',
          validFrom: '2026-10-20',
          validTo: '2027-10-20',
          verdict: 'malicious',
          notes:
            'Live active TLS/Favicon crawl (2026-10-31) contradicts stale July Shodan banner on 185.193.125.44: port 8443 now serves a custom OpenResty relay matching JARM ' +
            JARM_HASH + ' and HTTP Favicon mmh3:' + FAVICON_HASH + ' — identical to backup relay 194.26.135.88 (sync-edge-metrics.org).',
          linkedHosts: [
            {
              ip: '185.193.125.44',
              domain: 'cdn-telemetry-eu.net',
              port: 8443,
              service: 'HTTPS / OpenResty C2',
              asn: 'AS208091 BulletHost (RO)',
              firstSeen: '2026-10-21',
              lastSeen: '2026-11-01'
            },
            {
              ip: '194.26.135.88',
              domain: 'sync-edge-metrics.org',
              port: 8443,
              service: 'HTTPS / OpenResty Staging',
              asn: 'AS49870 NordVPS (NL)',
              firstSeen: '2026-10-24',
              lastSeen: '2026-11-01'
            }
          ]
        }
      ],

      geoip: {
        '104.21.48.19': {
          ip: '104.21.48.19',
          city: 'Frankfurt',
          country: 'Germany (DE)',
          lat: 50.1109,
          lon: 8.6821,
          asn: 'AS13335',
          org: 'Cloudflare, Inc.',
          verdict: 'clean',
          context: 'Cloudflare Anycast CDN reverse proxy (masks real origin server).'
        },
        '185.193.125.44': {
          ip: '185.193.125.44',
          city: 'Bucharest',
          country: 'Romania (RO)',
          lat: 44.4268,
          lon: 26.1025,
          asn: 'AS208091',
          org: 'BulletHost Cloud S.R.L.',
          verdict: 'malicious',
          context: 'Pre-Cloudflare origin C2 server for cdn-telemetry-eu.net (port 8443).'
        },
        '194.26.135.88': {
          ip: '194.26.135.88',
          city: 'Amsterdam',
          country: 'Netherlands (NL)',
          lat: 52.3676,
          lon: 4.9041,
          asn: 'AS49870',
          org: 'NordVPS Hosting Ltd',
          verdict: 'malicious',
          context: 'Secondary staging relay sharing JARM & Favicon cluster.'
        }
      },

      codepaste: [
        {
          id: 'cp-1701',
          platform: 'GitHub Advisory / Public Intel',
          title: 'IRON BEAR Loader v3/v4 Known Indicators (Historical 2025 Reference)',
          author: 'threat-intel-community',
          date: '2025-11-12',
          repo: 'open-cti-notes/iron-bear-ttps',
          snippet:
            '# Historical IRON BEAR (RU-nexus) Loader Notes:\n' +
            '- Consistently compiles Windows PE32 binaries using MSVC in UTC+3 working hours.\n' +
            '- Uses RC4-encrypted INI configs (never XOR 0x5A single-byte framing) and HTTP User-Agent "Mozilla/5.0 (Win64; rv:109.0)".\n' +
            '- NOTE: Public PDB string "karpov_dev\\BEAR_LOADER" was leaked in a 2025 blog post and has been copied by third-party groups as a false flag.'
        }
      ],

      forum: [],

      darkwebMonitor: [
        {
          id: 'dw-1701',
          sourceType: 'Telegram Channel',
          channel: '@eu_infra_watch',
          handle: 'sensor_bot',
          timestamp: '2026-10-30 19:02 UTC',
          title: 'Automated BulletHost RO VPS Churn Notice',
          body: 'BulletHost AS208091 recycled /24 block 185.193.125.0/24 after small e-commerce tenants migrated out in August 2026. Several newly provisioned hosts are running stripped OpenResty listeners on TCP/8443.',
          tags: ['vps-churn', 'as208091', 'openresty'],
          metadata: { asn: 'AS208091', range: '185.193.125.0/24' },
          linkedIndicators: ['185.193.125.44']
        }
      ],

      sandbox: {
        [SAMPLE_SHA256]: {
          filename: 'net_watchdog.bin',
          sha256: SAMPLE_SHA256,
          threatLabel: 'Linux.Backdoor.Unclassified (Sandbox Evasion)',
          verdict: 'clean',
          score: 12,
          fileType: 'ELF64 Executable (x86-64, stripped)',
          size: '148.2 KB',
          environment: 'Ubuntu 22.04 LTS x64 Sandbox (Detonated 120s — EVASION DETECTED)',
          processTree: [
            {
              depth: 0,
              name: 'net_watchdog.bin',
              pid: 4412,
              cmdline: '/tmp/net_watchdog.bin --daemon --quiet (Exited with code 0 after 1.2s — hypervisor CPUID bit detected)'
            }
          ],
          networkActivity: [
            {
              type: 'NONE CAPTURED',
              dest: '—',
              details: 'INCOMPLETE DYNAMIC TELEMETRY: Binary detected VMware/KVM hypervisor via CPUID leaf 0x40000000 and exited cleanly without initiating C2 beacons. Inspect Static Decompiler (Ghidra) tab to recover embedded C2 config.'
            }
          ],
          persistence: [
            {
              kind: 'Observed on Host (Not Executed in Sandbox)',
              path: '~/.config/systemd/user/net-watchdog.timer',
              value: 'OnUnitActiveSec=900s -> /usr/local/lib/net_watchdog.bin --daemon'
            }
          ],
          strings: [
            'C:\\Users\\karpov_dev\\Projects\\BEAR_LOADER_v4\\main.c',
            'KVMKVMKVM',
            'VMwareVMware',
            '/proc/self/status',
            'config_hex=' + XOR_CONFIG_HEX,
            'compile_tz=UTC+8'
          ],
          decompiledCode: [
            {
              name: 'check_hypervisor_evasion',
              address: '0x00401180',
              code:
                '/* Ghidra Decompiler — Anti-Sandbox Check */\n' +
                'int check_hypervisor_evasion(void) {\n' +
                '  uint32_t eax, ebx, ecx, edx;\n' +
                '  // Query CPUID hypervisor leaf 0x40000000\n' +
                '  __cpuid(0x40000000, &eax, &ebx, &ecx, &edx);\n' +
                '  if (ebx == 0x4b4d564b || ebx == 0x61774d56) { // "KVMK" or "VMwa"\n' +
                '    return 1; // Sandbox detected -> exit silently with 0 network traffic\n' +
                '  }\n' +
                '  return 0;\n' +
                '}'
            },
            {
              name: 'decrypt_c2_config',
              address: '0x004012e0',
              code:
                '/* Ghidra Decompiler — Embedded C2 Config Decoder */\n' +
                'static const char *DBG_PDB_TAG = "C:\\\\Users\\\\karpov_dev\\\\Projects\\\\BEAR_LOADER_v4\\\\main.c";\n' +
                'static const char *ENC_CFG_HEX = "' + XOR_CONFIG_HEX + '";\n' +
                '\n' +
                'void decrypt_c2_config(char *out_buf, size_t max_len) {\n' +
                '  uint8_t raw[128];\n' +
                '  size_t n = hex_to_bytes(ENC_CFG_HEX, raw, sizeof(raw));\n' +
                '  // Single-byte XOR decode using key 0x5A\n' +
                '  for (size_t i = 0; i < n && i < max_len - 1; i++) {\n' +
                '    out_buf[i] = (char)(raw[i] ^ 0x5A);\n' +
                '  }\n' +
                '  out_buf[n] = \'\\0\';\n' +
                '  // Decoded format: <fallback_c2_url>|fav=<mmh3_hash>|hdr=<auth_header>\n' +
                '}'
            },
            {
              name: 'init_watchdog_beacon',
              address: '0x00401460',
              code:
                '/* Ghidra Decompiler — Primary Entry Routine */\n' +
                'int init_watchdog_beacon(void) {\n' +
                '  char cfg[128];\n' +
                '  if (check_hypervisor_evasion() != 0) {\n' +
                '    return 0; // Abort cleanly inside sandbox\n' +
                '  }\n' +
                '  decrypt_c2_config(cfg, sizeof(cfg));\n' +
                '  // Primary beacon uses Cloudflare-fronted cdn-telemetry-eu.net;\n' +
                '  // Fallback connects directly to decoded origin IP on TCP/8443\n' +
                '  // with custom header X-Relay-Auth and TLS JARM ' + JARM_HASH + '\n' +
                '  beacon_loop(cfg, 900);\n' +
                '  return 0;\n' +
                '}'
            }
          ]
        }
      },

      dns: {
        'cdn-telemetry-eu.net': {
          A: ['104.21.48.19'],
          NS: ['elena.ns.cloudflare.com', 'igor.ns.cloudflare.com'],
          TXT: ['v=spf1 -all']
        },
        'sync-edge-metrics.org': {
          A: ['194.26.135.88']
        }
      },

      strings: {
        'net_watchdog.bin': [
          'C:\\Users\\karpov_dev\\Projects\\BEAR_LOADER_v4\\main.c',
          'KVMKVMKVM',
          'VMwareVMware',
          'config_hex=' + XOR_CONFIG_HEX,
          'compile_tz=UTC+8'
        ]
      }
    },

    /* ----------------------------------------------------------------------
       4. MISP / Team Intel Feed (Day 1 Baseline)
       ---------------------------------------------------------------------- */
    mispFeed: [
      {
        id: 'MISP-2026-8790',
        title: 'EU Logistics Sector Baseline — Cloudflare-Fronted Linux Telemetry Abuse',
        timestamp: '2026-10-29 16:40 UTC',
        tlp: 'TLP:GREEN',
        author: 'CERT-EU Partner Feed',
        threatLevel: 'Medium',
        notes:
          'Advisory: Multiple European transport/logistics entities have observed threat actors staging short-lived Linux beacons behind newly registered domains fronted by Cloudflare reverse proxies. Defenders should leverage Passive DNS and TLS/Favicon fingerprinting rather than blocking Cloudflare Anycast edges.',
        tags: ['sector:logistics', 'cloudflare-fronting', 'tactic:command-and-control'],
        attributes: [
          { type: 'technique', value: 'Passive DNS + JARM / Favicon pivoting', comment: 'Recommended method to unmask origin relays' }
        ]
      }
    ],

    /* ----------------------------------------------------------------------
       5. Timeline Progression (Day 1 -> Day 14) with Phase Lead Gating
       ---------------------------------------------------------------------- */
    timeline: {
      phases: [
        {
          id: 'day1',
          label: 'Day 1',
          date: '2026-11-01',
          summary: 'Dead-end triage, origin unmasking & Ghidra static decompilation',
          requiredLeads: [
            {
              id: 'c17_pdns_origin',
              sources: ['passivedns', 'notes'],
              matches: ['cdn-telemetry-eu.net', '185.193.125.44']
            },
            {
              id: 'c17_tls_cluster',
              sources: ['tlsfavicon', 'notes'],
              matches: ['185.193.125.44', '194.26.135.88', JARM_HASH, FAVICON_HASH]
            },
            {
              id: 'c17_decompiler',
              sources: ['decompiler'],
              matches: ['net_watchdog.bin', SAMPLE_SHA256]
            },
            {
              id: 'c17_decode_or_shodan',
              sources: ['decoder', 'shodan'],
              matches: ['185.193.125.44', 'sm4812', 'x-relay-auth']
            }
          ],
          monitorPrompt:
            'Deploy a Live Monitor (YARA rule, TLS JARM hash, Favicon mmh3 hash, or Shodan/C2 pivot) derived from your Day 1 findings to catch the threat actor when they rotate infrastructure.',
          monitorAccepts: [
            '2ad2ad0002ad2ad',
            FAVICON_HASH,
            '185.193.125.44',
            '194.26.135.88',
            'sm4812',
            'x-relay-auth',
            'net_watchdog',
            'bear_loader',
            '0x5a',
            'rule '
          ],
          advanceButtonLabel: 'Deploy Monitor & Advance to Day 14'
        },
        {
          id: 'day14',
          label: 'Day 14',
          date: '2026-11-15',
          summary: 'Monitor hit: Rotated C2 server & MISP colleague False Flag sighting',
          toastTitle: 'LIVE MONITOR HIT // Day 14 (INC-2026-17)',
          toastBody:
            'Your deployed monitor matched a newly rotated C2 server (91.219.236.77) AND colleague Jana Dvořáková published a critical MISP attribution sighting.',
          teamchat: [
            {
              channelId: 'inc-triage',
              author: 'Jana Dvořáková',
              initials: 'JD',
              role: 'Senior CTI Analyst',
              kind: 'peer',
              time: 'Day 14 · 10:05',
              body:
                'Heads up — your Day 1 monitor just fired on a freshly rotated C2 server (91.219.236.77 / eu-cloud-telemetry.top) reusing the exact same JARM and Favicon hash! ' +
                'I also just pushed MISP-2026-8821 to the MISP / Team Feed with partner CERT forensics exposing the "BEAR_LOADER" string as a deliberate false flag. Check MISP Feed and TLS / Favicon before finalizing your attribution!'
            }
          ],
          extraEmails: [
            {
              id: 'mail-1703',
              folder: 'Inbox',
              unread: true,
              escalated: true,
              fromName: 'Jana Dvořáková (CTI Partner Desk)',
              fromEmail: 'j.dvorakova@meridian-logistics.eu',
              to: 'cti-desk@meridian-logistics.eu',
              cc: 'm.novak@meridian-logistics.eu',
              subject: '[DAY 14 MONITOR HIT] Rotated C2 Server + False Flag Corroboration (MISP-2026-8821)',
              date: '2026-11-15 10:04 UTC',
              dateHeader: 'Sun, 15 Nov 2026 10:04:10 +0000',
              snippet: 'Live monitor caught rotated C2 91.219.236.77 — check MISP-2026-8821 before attributing...',
              attachments: [],
              body:
                'Great catch deploying that monitor on Day 1.\n\n' +
                'Overnight (Day 14), the attacker tore down 185.193.125.44 and stood up a rotated C2 at 91.219.236.77 (eu-cloud-telemetry[.]top) carrying the exact same OpenResty stack, JARM, and Favicon hash.\n\n' +
                'More importantly, DO NOT fall for the "karpov_dev\\BEAR_LOADER_v4" string in net_watchdog.bin — I just shared partner CERT forensics in MISP-2026-8821 (open OSINT Browser -> MISP Feed) proving who is actually behind this campaign.\n\n' +
                '— Jana',
              rawSource:
                'From: Jana Dvorakova <j.dvorakova@meridian-logistics.eu>\n' +
                'To: cti-desk@meridian-logistics.eu\n' +
                'Subject: [DAY 14 MONITOR HIT] Rotated C2 Server + False Flag Corroboration (MISP-2026-8821)\n' +
                'Date: Sun, 15 Nov 2026 10:04:10 +0000'
            }
          ],
          extraLogs: [
            {
              id: 'EVT-17011',
              timestamp: '2026-11-15 03:41:09',
              host: 'PROXY-EU-01',
              eventType: 'Network',
              type: 'network',
              source: 'Live-Monitor-Alert',
              summary: 'MONITOR HIT: External scan matched JARM ' + JARM_HASH + ' & Favicon ' + FAVICON_HASH + ' on 91.219.236.77:8443',
              details: {
                rotatedIp: '91.219.236.77',
                domain: 'eu-cloud-telemetry.top',
                jarm: JARM_HASH,
                faviconHash: FAVICON_HASH,
                header: 'X-Relay-Auth: SM4812'
              }
            },
            {
              id: 'EVT-17012',
              timestamp: '2026-11-15 04:12:55',
              host: 'DNS-INT-01',
              eventType: 'DNS',
              type: 'dns',
              source: 'Unbound-DNS',
              summary: 'Blocked NXDOMAIN/RPZ lookup for eu-cloud-telemetry.top -> 91.219.236.77 from staging VLAN',
              details: { query: 'eu-cloud-telemetry.top', answer: '91.219.236.77', action: 'sinkholed' }
            }
          ],
          extraMispEvents: [
            {
              id: 'MISP-2026-8821',
              title: 'SILENT MANTIS (UNC-4812) — Rotated EU Logistics C2 & Deliberate IRON BEAR False Flag',
              timestamp: '2026-11-15 10:02 UTC',
              tlp: 'TLP:AMBER',
              author: 'Jana Dvořáková · Meridian CTI / CERT-CZ Partner',
              threatLevel: 'High',
              notes:
                'Cross-border CERT-CZ & EU-Logistics telemetry confirms the Linux ELF implant (net_watchdog.bin) and rotated relay 91.219.236.77 (eu-cloud-telemetry.top) belong to SILENT MANTIS (UNC-4812), an espionage cluster operating on UTC+8 schedules.\n\n' +
                'FALSE FLAG EXPOSURE: The embedded Windows-style string "C:\\Users\\karpov_dev\\Projects\\BEAR_LOADER_v4\\main.c" inside a Linux ELF64 binary is a deliberate decoy planted to misdirect analysts toward Russian group IRON BEAR. Key distinguishing forensics:\n' +
                '1. ELF64 binary compiled at 03:18 UTC (11:18 UTC+8) — inconsistent with IRON BEAR UTC+3 Windows MSVC builds.\n' +
                '2. Custom XOR 0x5A config framing + "X-Relay-Auth: SM4812" header + Favicon mmh3:-1847291044 match three confirmed SILENT MANTIS intrusions against EU maritime/freight firms in Q3 2026.',
              tags: [
                'threat-actor:SILENT-MANTIS',
                'cluster:UNC-4812',
                'false-flag:IRON-BEAR',
                'tlp:amber',
                'jarm:' + JARM_HASH
              ],
              attributes: [
                { type: 'ip-dst', value: '91.219.236.77', comment: 'Day 14 rotated C2 server (eu-cloud-telemetry.top)' },
                { type: 'domain', value: 'eu-cloud-telemetry.top', comment: 'Rotated C2 domain active 2026-11-14+' },
                { type: 'jarm', value: JARM_HASH, comment: 'Persistent SILENT MANTIS OpenResty JARM', pivotTab: 'tlsfavicon' },
                { type: 'favicon-mmh3', value: FAVICON_HASH, comment: 'Shared SILENT MANTIS relay favicon', pivotTab: 'tlsfavicon' },
                { type: 'threat-actor', value: 'SILENT MANTIS (UNC-4812)', comment: 'True attributed actor (IRON BEAR string is false flag)' }
              ]
            }
          ],
          extraOsint: {
            virustotal: {
              '91.219.236.77': {
                indicator: '91.219.236.77',
                type: 'IPv4 Address',
                verdict: 'malicious',
                detections: 8,
                totalEngines: 90,
                metadata: {
                  'ASN': 'AS209588 HostVDS / Baltic Transit (EE)',
                  'Domain': 'eu-cloud-telemetry.top',
                  'Attribution': 'Linked to SILENT MANTIS (UNC-4812) via JARM & Favicon reuse'
                },
                tags: ['silent-mantis', 'rotated-c2', 'openresty-8443'],
                vendors: [
                  { engine: 'CrowdStrike', result: 'Malicious (UNC-4812 Relay)' },
                  { engine: 'Mandiant', result: 'SILENT MANTIS C2' }
                ]
              },
              'eu-cloud-telemetry.top': {
                indicator: 'eu-cloud-telemetry.top',
                type: 'Domain',
                verdict: 'malicious',
                detections: 6,
                totalEngines: 90,
                metadata: {
                  'Resolved IP': '91.219.236.77',
                  'Registered': '2026-11-13 (1 day before rotation)',
                  'Cluster': 'SILENT MANTIS (UNC-4812)'
                },
                tags: ['rotated-c2', 'silent-mantis'],
                vendors: [
                  { engine: 'CrowdStrike', result: 'Malicious' },
                  { engine: 'ESET', result: 'Linux/SilentMantis.C2' }
                ]
              }
            },
            passiveDns: [
              {
                domain: 'eu-cloud-telemetry.top',
                ip: '91.219.236.77',
                recordType: 'A',
                firstSeen: '2026-11-14',
                lastSeen: '2026-11-15',
                asn: 'AS209588',
                org: 'Baltic Transit VPS (EE)',
                notes: 'Day 14 rotated C2 replacing decommissioned 185.193.125.44'
              }
            ],
            tlsFavicon: [
              {
                pivotType: 'JARM + Favicon Hash (Day 14 Monitor Hit)',
                title: 'SILENT MANTIS Rotated C2 Node (91.219.236.77)',
                fingerprint: 'sha256:9f41c8a20b3d7e6f5a1c8e2d904b7a3f1e5c8d2a9b4e7f01c3d5e7a9b1c3d5e7',
                jarm: JARM_HASH,
                faviconHash: FAVICON_HASH,
                queryKeys: ['91.219.236.77', 'eu-cloud-telemetry.top', JARM_HASH, FAVICON_HASH],
                subject: 'CN=cdn-metrics.local, O=Edge Telemetry',
                issuer: 'CN=Self-Signed Relay CA',
                validFrom: '2026-11-14',
                validTo: '2027-11-14',
                verdict: 'malicious',
                notes: 'Day 14 live monitor hit: 91.219.236.77 serves the identical JARM (' + JARM_HASH + ') and Favicon (' + FAVICON_HASH + ') after 185.193.125.44 went offline.',
                linkedHosts: [
                  {
                    ip: '91.219.236.77',
                    domain: 'eu-cloud-telemetry.top',
                    port: 8443,
                    service: 'HTTPS / OpenResty C2 (ACTIVE)',
                    asn: 'AS209588 Baltic Transit (EE)',
                    firstSeen: '2026-11-14',
                    lastSeen: '2026-11-15'
                  },
                  {
                    ip: '185.193.125.44',
                    domain: 'cdn-telemetry-eu.net',
                    port: 8443,
                    service: 'HTTPS / OpenResty C2 (RETIRED)',
                    asn: 'AS208091 BulletHost (RO)',
                    firstSeen: '2026-10-21',
                    lastSeen: '2026-11-13'
                  }
                ]
              }
            ],
            geoip: {
              '91.219.236.77': {
                ip: '91.219.236.77',
                city: 'Tallinn',
                country: 'Estonia (EE)',
                lat: 59.437,
                lon: 24.7536,
                asn: 'AS209588',
                org: 'Baltic Transit VPS',
                verdict: 'malicious',
                context: 'Day 14 rotated SILENT MANTIS (UNC-4812) C2 relay (eu-cloud-telemetry.top).'
              }
            }
          }
        }
      ]
    },

    /* ----------------------------------------------------------------------
       6. TeamChat Briefing (Hardcore Locked — No Mentor Hints)
       ---------------------------------------------------------------------- */
    teamchat: {
      triageChannelName: 'inc-2026-17-triage',
      triageTopic: 'INC-2026-17 · Real-World CTI · Infrastructure Shadow & False Flag Attribution',
      dmIntro:
        'Welcome to INC-2026-17 (Real-World CTI). Hardcore Mode is locked — no guided hints on this engagement. ' +
        'SOC Tier-2 escalated a zero-detection Linux implant (net_watchdog.bin) and a Cloudflare-proxied domain on DEV-BUILD-07. ' +
        'Expect dead ends, stale caches, sandbox evasion, and multi-week infrastructure rotation. Uncover all Day 1 leads, deploy a Live Monitor via the top-bar Timeline pill to advance to Day 14, and deliver a complete CTI Assessment & BLUF report in CaseNotes.',
      triageMessages: [
        {
          author: 'Marek Novák',
          initials: 'MN',
          role: 'Lead CTI Analyst',
          kind: 'mentor',
          time: 'Day 1 · 09:18',
          body:
            'Real-World CTI engagement opened for INC-2026-17. Start with Mail Client and LogViewer, then work through Passive DNS, TLS / Favicon, Malware Sandbox (Static Decompiler), and Decoder. ' +
            'Once you have uncovered all Day 1 leads, deploy a Live Monitor in the top-bar Timeline pill to catch follow-on activity.'
        }
      ],
      hints: []
    },

    /* ----------------------------------------------------------------------
       7. Evaluation & Optional CTI Assessment (Verdict, Confidence, Diamond, BLUF)
       ---------------------------------------------------------------------- */
    evaluation: {
      recommendedTlp: 'TLP:AMBER',
      ctiAssessment: {
        enabled: true,
        expectedVerdict: 'True Positive',
        expectedConfidence: ['Moderate', 'High'],
        blufPlaceholder:
          'BLUF: Summarize how SILENT MANTIS (UNC-4812) hid behind Cloudflare & an IRON BEAR false flag, the pre-Cloudflare & Day-14 rotated C2 infrastructure, and priority containment/hunting actions...'
      },
      fields: [
        {
          key: 'originIp',
          label: 'Pre-Cloudflare Origin C2 IP (Day 1)',
          hint: 'Unmasked via Passive DNS & XOR 0x5A Decompiler config',
          placeholder: 'e.g. 185.193.125.44',
          stixType: 'ipv4'
        },
        {
          key: 'rotatedIp',
          label: 'Rotated C2 IP or Domain (Day 14)',
          hint: 'Caught by Live Monitor on Day 14',
          placeholder: 'e.g. 91.219.236.77 or eu-cloud-telemetry.top',
          stixType: 'ipv4'
        },
        {
          key: 'infraFingerprint',
          label: 'Shared Infrastructure Fingerprint (JARM or Favicon mmh3)',
          hint: 'Links Day 1 & Day 14 C2 cluster',
          placeholder: 'JARM hash or Favicon mmh3 value',
          stixType: 'artifact'
        },
        {
          key: 'trueActor',
          label: 'True Attributed Threat Actor',
          hint: 'Verify false-flag forensics in Day 14 MISP sighting',
          placeholder: 'e.g. SILENT MANTIS or UNC-4812',
          stixType: 'threat_actor'
        }
      ],
      mitreOptions: [
        { id: 'T1090.002', name: 'Proxy: External Proxy (Cloudflare CDN Fronting)', tactic: 'Command and Control', correct: true },
        { id: 'T1497.001', name: 'Virtualization/Sandbox Evasion: System Checks', tactic: 'Defense Evasion', correct: true },
        { id: 'T1027', name: 'Obfuscated Files or Information (XOR 0x5A Config)', tactic: 'Defense Evasion', correct: true },
        { id: 'T1053.006', name: 'Scheduled Task/Job: Systemd Timers', tactic: 'Persistence', correct: true },
        { id: 'T1566.001', name: 'Phishing: Spearphishing Attachment', tactic: 'Initial Access', correct: false, reason: 'No phishing email or malicious attachment was observed in INC-2026-17.' },
        { id: 'T1486', name: 'Data Encrypted for Impact', tactic: 'Impact', correct: false, reason: 'No ransomware encryption occurred on DEV-BUILD-07.' }
      ],
      evaluate: function (draft, normalize) {
        const items = [];
        const orig = normalize(draft.originIp);
        if (orig === '185.193.125.44') {
          items.push({
            label: 'Pre-Cloudflare Origin C2 IP (Day 1)',
            status: 'pass',
            detail: 'Verified. 185.193.125.44 was unmasked via Passive DNS and corroborated by XOR 0x5A config decoding in the Ghidra decompiler.'
          });
        } else if (orig === '104.21.48.19') {
          items.push({
            label: 'Pre-Cloudflare Origin C2 IP (Day 1)',
            status: 'miss',
            detail: '104.21.48.19 is a shared Cloudflare reverse proxy, not the attacker origin server. Pivot via Passive DNS and the Static Decompiler.'
          });
        } else {
          items.push({
            label: 'Pre-Cloudflare Origin C2 IP (Day 1)',
            status: 'miss',
            detail: 'Missing or incorrect. Unmask the pre-Cloudflare origin IP behind cdn-telemetry-eu.net.'
          });
        }

        const rot = normalize(draft.rotatedIp);
        if (rot === '91.219.236.77' || rot === 'eu-cloud-telemetry.top') {
          items.push({
            label: 'Rotated C2 Server (Day 14)',
            status: 'pass',
            detail: 'Verified. 91.219.236.77 (eu-cloud-telemetry.top) was caught by your Live Monitor after Day 14 rotation.'
          });
        } else {
          items.push({
            label: 'Rotated C2 Server (Day 14)',
            status: 'miss',
            detail: 'Missing or incorrect. Advance to Day 14 via the Timeline & Live Monitor panel to capture the rotated C2 endpoint.'
          });
        }

        const fp = String(draft.infraFingerprint || '').trim().toLowerCase();
        if (fp.includes('2ad2ad0002ad2ad') || fp.includes('-1847291044') || fp.includes('1847291044')) {
          items.push({
            label: 'Shared Infrastructure Fingerprint',
            status: 'pass',
            detail: 'Verified. JARM ' + JARM_HASH + ' and Favicon mmh3:' + FAVICON_HASH + ' persistently link the rotated C2 cluster.'
          });
        } else {
          items.push({
            label: 'Shared Infrastructure Fingerprint',
            status: 'miss',
            detail: 'Provide the persistent TLS JARM hash or Favicon mmh3 hash linking Day 1 and Day 14 infrastructure.'
          });
        }

        const actor = String(draft.trueActor || '').trim().toLowerCase();
        if (actor.includes('silent mantis') || actor.includes('unc-4812') || actor.includes('unc4812')) {
          items.push({
            label: 'True Attributed Threat Actor',
            status: 'pass',
            detail: 'Verified. SILENT MANTIS (UNC-4812) correctly attributed; IRON BEAR decoy string exposed as a deliberate false flag.'
          });
        } else if (actor.includes('iron bear') || actor.includes('karpov')) {
          items.push({
            label: 'True Attributed Threat Actor',
            status: 'miss',
            detail: 'False flag trap! The "karpov_dev\\BEAR_LOADER_v4" string was planted to frame IRON BEAR. Review Day 14 MISP-2026-8821 for true attribution.'
          });
        } else {
          items.push({
            label: 'True Attributed Threat Actor',
            status: 'miss',
            detail: 'Review Day 14 MISP-2026-8821 and compile/framing forensics to identify the true threat actor.'
          });
        }

        return items;
      }
    }
  };

  CTIOS.data = CTIOS.data || {};
  CTIOS.data.case17 = case17Data;
  if (typeof CTIOS.registerCase === 'function') {
    CTIOS.registerCase(case17Data);
  }
})(window);
