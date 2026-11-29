/* ==========================================================================
   SENTINEL OS // Case 09 Dataset (INC-2026-09)
   "Supply-Chain Trojaning" (Medium-Hard)
   56 Logs across 3 Hosts (BUILD-SRV-01, DEV-WKSTN-07, PROXY-GW-01),
   2 Benign Red Herrings, 2-Step Hex->XOR(0x5A) Payload, & Malware Sandbox
   ========================================================================== */

(function (global) {
  'use strict';

  const CTIOS = global.CTIOS;
  if (!CTIOS) {
    console.error('[case09.js] window.CTIOS is not loaded.');
    return;
  }

  // Real Hex(XOR(cleartext, 0x5A)) payload blob.
  // Chaining From Hex -> XOR (key: 0x5A, Hex) in Decoder reveals:
  // url=https://cdn-pkg-mirror.info/dist/telemetry_svc.exe;out=C:\ProgramData\MeridianSync\telemetry_svc.exe
  const OBFUSCATED_HEX_XOR_BLOB =
    '2f283667322e2e2a29607575393e34772a313d773733282835287433343c35753e33292e752e3f363f373f2e282305292c39743f223f61352f2e671960060a28353d283b371e3b2e3b06173f28333e333b3409233439062e3f363f373f2e282305292c39743f223f';

  const TROJAN_PKG_HASH = '9d4e7f21a83c5b06e1429a7c3d8f0b156c92e4a71b3d8f05c2a6e914b7d30f88';
  const STAGE2_EXE_HASH = 'e8a31c904b7d5f22106c8e4a9b3d7f1520c6e8a491b3d7f0258c1a4e6b9d3072';

  /* ------------------------------------------------------------------------
     1. Mail Client Dataset (EDR Escalation + 2 Red-Herring Authorizations)
     ------------------------------------------------------------------------ */
  const emails = [
    {
      id: 'c4-mail-001',
      folder: 'Inbox',
      unread: true,
      escalated: true,
      fromName: 'EDR Operations',
      fromEmail: 'edr-alerts@meridian-logistics.eu',
      to: 'soc-triage@meridian-logistics.eu',
      cc: 'releng@meridian-logistics.eu',
      subject: '[EDR HIGH] Suspicious postinstall.js Execution After SDK Update (DEV-WKSTN-07)',
      date: '2026-11-29 03:18 UTC',
      dateHeader: 'Sun, 29 Nov 2026 03:18:11 +0000',
      snippet: 'Anomalous Node.js postinstall hook executed an obfuscated loader on DEV-WKSTN-07 following meridian-telemetry-sdk@2.4.1...',
      body:
        'EDR Behavioral Escalation — INC-2026-09\n\n' +
        'Affected Hosts: BUILD-SRV-01 (10.42.50.10), DEV-WKSTN-07 (10.42.22.64 / j.horak), PROXY-GW-01 (10.42.0.2)\n' +
        'Trigger: Internal npm package `meridian-telemetry-sdk` was bumped from 2.4.0 to 2.4.1 on BUILD-SRV-01 at 03:11 UTC. Shortly after DEV-WKSTN-07 pulled the build update, `node.exe` executed an unexpected `postinstall.js` script containing an obfuscated Hex/XOR payload.\n\n' +
        'Attached package metadata hash for meridian-telemetry-sdk-2.4.1.tgz: ' + TROJAN_PKG_HASH + '\n\n' +
        'Please decode the loader payload, analyze any dropped Stage-2 binary in Malware Sandbox, verify persistence and C2 egress through PROXY-GW-01, and filter out routine overnight build/scanner activity.',
      attachments: [
        {
          filename: 'meridian-telemetry-sdk-2.4.1.tgz',
          size: '48.6 KB',
          mimeType: 'application/gzip',
          sha256: TROJAN_PKG_HASH
        }
      ],
      rawSource:
        'Delivered-To: soc-triage@meridian-logistics.eu\n' +
        'Received: from edr-core01.meridian-logistics.eu (10.42.0.30)\n' +
        '        by mx01.meridian-logistics.eu (ESMTP) with ESMTPS id 9A12E401C7\n' +
        '        for <soc-triage@meridian-logistics.eu>; Sun, 29 Nov 2026 03:18:12 +0000 (UTC)\n' +
        'Authentication-Results: mx01.meridian-logistics.eu;\n' +
        '        spf=pass smtp.mailfrom=edr-alerts@meridian-logistics.eu;\n' +
        '        dkim=pass header.d=meridian-logistics.eu header.s=corp2026;\n' +
        '        dmarc=pass (p=REJECT) header.from=meridian-logistics.eu\n' +
        'Return-Path: <edr-alerts@meridian-logistics.eu>\n' +
        'From: "EDR Operations" <edr-alerts@meridian-logistics.eu>\n' +
        'To: soc-triage@meridian-logistics.eu\n' +
        'Cc: releng@meridian-logistics.eu\n' +
        'Subject: [EDR HIGH] Suspicious postinstall.js Execution After SDK Update (DEV-WKSTN-07)\n' +
        'Date: Sun, 29 Nov 2026 03:18:11 +0000\n' +
        'Message-ID: <20261129031811.22B4@meridian-logistics.eu>\n' +
        'MIME-Version: 1.0\n' +
        'Content-Type: text/plain; charset="UTF-8"'
    },
    {
      id: 'c4-mail-002',
      folder: 'Inbox',
      unread: false,
      escalated: false,
      fromName: 'Release Engineering',
      fromEmail: 'releng@meridian-logistics.eu',
      to: 'soc-triage@meridian-logistics.eu',
      cc: 'it-ops@meridian-logistics.eu',
      subject: 'Notice: Nightly Private Registry Mirror Sync on BUILD-SRV-01 (03:00–03:30 UTC)',
      date: '2026-11-28 20:15 UTC',
      dateHeader: 'Sat, 28 Nov 2026 20:15:00 +0000',
      snippet: 'Reminder: mirror-sync.py on BUILD-SRV-01 pulls ~65 MB from registry.npmjs.org and pypi.org via PROXY-GW-01...',
      body:
        'Hi SOC,\n\n' +
        'Standard overnight maintenance reminder: our automated artifact mirror job (`mirror-sync.py`) runs on BUILD-SRV-01 between 03:00 and 03:30 UTC every Sunday.\n\n' +
        '- Authorized Sources: registry.npmjs.org (104.16.27.34), pypi.org (151.101.192.223)\n' +
        '- Expected Volume: 60–80 MB via PROXY-GW-01\n' +
        '- Process: python3 /opt/releng/mirror-sync.py\n\n' +
        'This bulk package sync is expected and authorized.\n\n' +
        'Release Engineering',
      attachments: [],
      rawSource:
        'Delivered-To: soc-triage@meridian-logistics.eu\n' +
        'Received: from mail-int01.meridian-logistics.eu (10.42.0.10)\n' +
        '        by mx01.meridian-logistics.eu (ESMTP) with ESMTPS id 3C08A110E9\n' +
        '        for <soc-triage@meridian-logistics.eu>; Sat, 28 Nov 2026 20:15:01 +0000 (UTC)\n' +
        'Authentication-Results: mx01.meridian-logistics.eu;\n' +
        '        spf=pass smtp.mailfrom=releng@meridian-logistics.eu;\n' +
        '        dkim=pass header.d=meridian-logistics.eu header.s=corp2026;\n' +
        '        dmarc=pass (p=REJECT) header.from=meridian-logistics.eu\n' +
        'Return-Path: <releng@meridian-logistics.eu>\n' +
        'From: "Release Engineering" <releng@meridian-logistics.eu>\n' +
        'To: soc-triage@meridian-logistics.eu\n' +
        'Subject: Notice: Nightly Private Registry Mirror Sync on BUILD-SRV-01 (03:00–03:30 UTC)\n' +
        'Date: Sat, 28 Nov 2026 20:15:00 +0000\n' +
        'Message-ID: <20261128201500.51A0@meridian-logistics.eu>\n' +
        'MIME-Version: 1.0\n' +
        'Content-Type: text/plain; charset="UTF-8"'
    },
    {
      id: 'c4-mail-003',
      folder: 'Inbox',
      unread: false,
      escalated: false,
      fromName: 'AppSec Engineering',
      fromEmail: 'appsec@meridian-logistics.eu',
      to: 'soc-triage@meridian-logistics.eu',
      cc: '',
      subject: 'Scheduled Trivy SBOM Scan on Engineering Workstations',
      date: '2026-11-28 17:45 UTC',
      dateHeader: 'Sat, 28 Nov 2026 17:45:10 +0000',
      snippet: 'Automated Trivy SBOM sweeps (trivy-scanner.exe) will inspect node_modules and query api.osv.dev (35.244.181.201)...',
      body:
        'Hello SOC,\n\n' +
        'AppSec has scheduled automated Software Bill of Materials (SBOM) vulnerability scans across engineering workstations (including DEV-WKSTN-07) around 03:05 UTC.\n\n' +
        '- Binary: C:\\Program Files\\MeridianAppSec\\trivy-scanner.exe (signed)\n' +
        '- External Advisory DB: api.osv.dev (35.244.181.201, Google OSV)\n' +
        '- Internal Collector: sec-scanner.meridian-logistics.eu (10.42.60.15)\n\n' +
        'Please disregard benign vulnerability DB lookups from trivy-scanner.exe.\n\n' +
        'AppSec Engineering',
      attachments: [],
      rawSource:
        'Delivered-To: soc-triage@meridian-logistics.eu\n' +
        'Received: from mail-int01.meridian-logistics.eu (10.42.0.10)\n' +
        '        by mx01.meridian-logistics.eu (ESMTP) with ESMTPS id 4D19B812A1\n' +
        '        for <soc-triage@meridian-logistics.eu>; Sat, 28 Nov 2026 17:45:11 +0000 (UTC)\n' +
        'Authentication-Results: mx01.meridian-logistics.eu;\n' +
        '        spf=pass smtp.mailfrom=appsec@meridian-logistics.eu;\n' +
        '        dkim=pass header.d=meridian-logistics.eu header.s=corp2026;\n' +
        '        dmarc=pass (p=REJECT) header.from=meridian-logistics.eu\n' +
        'Return-Path: <appsec@meridian-logistics.eu>\n' +
        'From: "AppSec Engineering" <appsec@meridian-logistics.eu>\n' +
        'To: soc-triage@meridian-logistics.eu\n' +
        'Subject: Scheduled Trivy SBOM Scan on Engineering Workstations\n' +
        'Date: Sat, 28 Nov 2026 17:45:10 +0000\n' +
        'Message-ID: <20261128174510.77C1@meridian-logistics.eu>\n' +
        'MIME-Version: 1.0\n' +
        'Content-Type: text/plain; charset="UTF-8"'
    }
  ];

  /* ------------------------------------------------------------------------
     2. SIEM / EDR / Proxy Telemetry Logs (56 Events across 3 Hosts)
        BUILD-SRV-01, DEV-WKSTN-07, PROXY-GW-01
     ------------------------------------------------------------------------ */
  const logs = [
    { id: 'EVT-4001', timestamp: '2026-11-29 03:00:02.110', host: 'BUILD-SRV-01', eventType: 'Process', source: 'systemd', details: 'Started meridian-mirror-sync.service', payload: { event_id: 'EVT-4001', host: 'BUILD-SRV-01', process_name: 'systemd', unit: 'meridian-mirror-sync.service' } },
    // RED HERRING #1: Authorized nightly dependency mirror sync
    { id: 'EVT-4002', timestamp: '2026-11-29 03:01:05.302', host: 'BUILD-SRV-01', eventType: 'Process', source: 'python3', details: 'python3 /opt/releng/mirror-sync.py --targets=npm,pypi', payload: { event_id: 'EVT-4002', host: 'BUILD-SRV-01', user: 'svc-releng', process_name: 'python3', pid: 4120, command_line: 'python3 /opt/releng/mirror-sync.py --targets=npm,pypi' } },
    { id: 'EVT-4003', timestamp: '2026-11-29 03:01:06.011', host: 'PROXY-GW-01', eventType: 'DNS', source: 'squid-proxy', details: 'Query A registry.npmjs.org -> 104.16.27.34 (client BUILD-SRV-01)', payload: { event_id: 'EVT-4003', host: 'PROXY-GW-01', client_host: 'BUILD-SRV-01', query_name: 'registry.npmjs.org', resolved_ips: ['104.16.27.34'] } },
    { id: 'EVT-4004', timestamp: '2026-11-29 03:01:08.420', host: 'PROXY-GW-01', eventType: 'Network', source: 'squid-proxy', details: 'CONNECT 104.16.27.34:443 (registry.npmjs.org) src=10.42.50.10 41.2 MB transferred', payload: { event_id: 'EVT-4004', host: 'PROXY-GW-01', src_ip: '10.42.50.10', dst_ip: '104.16.27.34', dst_port: 443, dst_hostname: 'registry.npmjs.org', bytes_recv: 43201120 } },
    { id: 'EVT-4005', timestamp: '2026-11-29 03:02:14.700', host: 'PROXY-GW-01', eventType: 'DNS', source: 'squid-proxy', details: 'Query A pypi.org -> 151.101.192.223 (client BUILD-SRV-01)', payload: { event_id: 'EVT-4005', host: 'PROXY-GW-01', client_host: 'BUILD-SRV-01', query_name: 'pypi.org', resolved_ips: ['151.101.192.223'] } },
    { id: 'EVT-4006', timestamp: '2026-11-29 03:02:16.905', host: 'PROXY-GW-01', eventType: 'Network', source: 'squid-proxy', details: 'CONNECT 151.101.192.223:443 (pypi.org) src=10.42.50.10 26.8 MB transferred', payload: { event_id: 'EVT-4006', host: 'PROXY-GW-01', src_ip: '10.42.50.10', dst_ip: '151.101.192.223', dst_port: 443, dst_hostname: 'pypi.org', bytes_recv: 28101836 } },
    { id: 'EVT-4007', timestamp: '2026-11-29 03:03:02.118', host: 'DEV-WKSTN-07', eventType: 'Process', source: 'svchost.exe', details: 'Windows Search Indexer background update', payload: { event_id: 'EVT-4007', host: 'DEV-WKSTN-07', process_name: 'svchost.exe', pid: 1620 } },
    { id: 'EVT-4008', timestamp: '2026-11-29 03:03:45.604', host: 'DEV-WKSTN-07', eventType: 'DNS', source: 'chrome.exe', details: 'Query A fonts.googleapis.com -> 142.250.185.110', payload: { event_id: 'EVT-4008', host: 'DEV-WKSTN-07', process_name: 'chrome.exe', query_name: 'fonts.googleapis.com', resolved_ips: ['142.250.185.110'] } },
    { id: 'EVT-4009', timestamp: '2026-11-29 03:04:19.002', host: 'PROXY-GW-01', eventType: 'Network', source: 'squid-proxy', details: 'CONNECT 142.250.185.110:443 (fonts.googleapis.com) src=10.42.22.64 14.2 KB', payload: { event_id: 'EVT-4009', host: 'PROXY-GW-01', src_ip: '10.42.22.64', dst_ip: '142.250.185.110', dst_port: 443 } },
    // RED HERRING #2: Authorized AppSec Trivy SBOM Scanner
    { id: 'EVT-4010', timestamp: '2026-11-29 03:05:01.340', host: 'DEV-WKSTN-07', eventType: 'Process', source: 'trivy-scanner.exe', details: '"C:\\Program Files\\MeridianAppSec\\trivy-scanner.exe" fs --scanners vuln C:\\Repos\\', payload: { event_id: 'EVT-4010', host: 'DEV-WKSTN-07', user: 'NT AUTHORITY\\SYSTEM', process_name: 'trivy-scanner.exe', pid: 5208, signature_status: 'Valid (Meridian AppSec)', command_line: '"C:\\Program Files\\MeridianAppSec\\trivy-scanner.exe" fs --scanners vuln C:\\Repos\\' } },
    { id: 'EVT-4011', timestamp: '2026-11-29 03:05:03.719', host: 'PROXY-GW-01', eventType: 'DNS', source: 'squid-proxy', details: 'Query A api.osv.dev -> 35.244.181.201 (client DEV-WKSTN-07)', payload: { event_id: 'EVT-4011', host: 'PROXY-GW-01', client_host: 'DEV-WKSTN-07', query_name: 'api.osv.dev', resolved_ips: ['35.244.181.201'] } },
    { id: 'EVT-4012', timestamp: '2026-11-29 03:05:04.222', host: 'PROXY-GW-01', eventType: 'Network', source: 'squid-proxy', details: 'POST https://api.osv.dev/v1/querybatch 200 src=10.42.22.64 dst=35.244.181.201:443 (182 KB)', payload: { event_id: 'EVT-4012', host: 'PROXY-GW-01', src_ip: '10.42.22.64', dst_ip: '35.244.181.201', dst_port: 443, dst_hostname: 'api.osv.dev', method: 'POST', path: '/v1/querybatch' } },
    { id: 'EVT-4013', timestamp: '2026-11-29 03:05:18.910', host: 'DEV-WKSTN-07', eventType: 'Network', source: 'trivy-scanner.exe', details: 'TCP 10.42.22.64:50812 -> 10.42.60.15:443 (SBOM upload to sec-scanner.meridian-logistics.eu)', payload: { event_id: 'EVT-4013', host: 'DEV-WKSTN-07', process_name: 'trivy-scanner.exe', dst_ip: '10.42.60.15', dst_port: 443, dst_hostname: 'sec-scanner.meridian-logistics.eu' } },
    { id: 'EVT-4014', timestamp: '2026-11-29 03:06:11.404', host: 'BUILD-SRV-01', eventType: 'Process', source: 'dockerd', details: 'Container build-runner-02 idle healthcheck passed', payload: { event_id: 'EVT-4014', host: 'BUILD-SRV-01', process_name: 'dockerd', pid: 1440 } },
    { id: 'EVT-4015', timestamp: '2026-11-29 03:07:28.550', host: 'DEV-WKSTN-07', eventType: 'DNS', source: 'slack.exe', details: 'Query A edgeapi.slack.com -> 54.230.149.82', payload: { event_id: 'EVT-4015', host: 'DEV-WKSTN-07', process_name: 'slack.exe', query_name: 'edgeapi.slack.com', resolved_ips: ['54.230.149.82'] } },
    { id: 'EVT-4016', timestamp: '2026-11-29 03:07:29.018', host: 'PROXY-GW-01', eventType: 'Network', source: 'squid-proxy', details: 'CONNECT 54.230.149.82:443 (edgeapi.slack.com) src=10.42.22.64 3.4 KB', payload: { event_id: 'EVT-4016', host: 'PROXY-GW-01', src_ip: '10.42.22.64', dst_ip: '54.230.149.82', dst_port: 443 } },
    { id: 'EVT-4017', timestamp: '2026-11-29 03:08:40.200', host: 'BUILD-SRV-01', eventType: 'Process', source: 'cron', details: 'Executed /etc/cron.d/clean-build-cache', payload: { event_id: 'EVT-4017', host: 'BUILD-SRV-01', process_name: 'cron', pid: 4512 } },
    { id: 'EVT-4018', timestamp: '2026-11-29 03:09:14.778', host: 'DEV-WKSTN-07', eventType: 'Process', source: 'MsMpEng.exe', details: 'Windows Defender routine signature check completed', payload: { event_id: 'EVT-4018', host: 'DEV-WKSTN-07', process_name: 'MsMpEng.exe', pid: 2910 } },
    { id: 'EVT-4019', timestamp: '2026-11-29 03:10:02.311', host: 'PROXY-GW-01', eventType: 'DNS', source: 'squid-proxy', details: 'Query A download.windowsupdate.com -> 20.190.159.68', payload: { event_id: 'EVT-4019', host: 'PROXY-GW-01', query_name: 'download.windowsupdate.com', resolved_ips: ['20.190.159.68'] } },
    // REAL ATTACK CHAIN BEGINS: Supply-chain package compromise on BUILD-SRV-01
    {
      id: 'EVT-4020',
      timestamp: '2026-11-29 03:11:04.129',
      host: 'BUILD-SRV-01',
      eventType: 'Process',
      source: 'npm',
      details: 'Installed meridian-telemetry-sdk@2.4.1 (sha256=' + TROJAN_PKG_HASH + ') into internal build artifact',
      payload: {
        event_id: 'EVT-4020',
        event_type: 'PackageInstall',
        host: 'BUILD-SRV-01',
        user: 'svc-build',
        process_name: 'npm',
        pid: 4890,
        package_name: 'meridian-telemetry-sdk',
        package_version: '2.4.1',
        prior_version: '2.4.0',
        sha256: TROJAN_PKG_HASH,
        note: 'Package contains unexpected postinstall lifecycle hook not present in v2.4.0.'
      }
    },
    { id: 'EVT-4021', timestamp: '2026-11-29 03:11:48.610', host: 'BUILD-SRV-01', eventType: 'Network', source: 'nginx', details: 'Published internal bundle meridian-web-2.4.1.tar.gz to artifact repo (10.42.50.10:8081)', payload: { event_id: 'EVT-4021', host: 'BUILD-SRV-01', process_name: 'nginx', src_ip: '10.42.50.10', dst_port: 8081 } },
    { id: 'EVT-4022', timestamp: '2026-11-29 03:12:30.440', host: 'DEV-WKSTN-07', eventType: 'Process', source: 'code.exe', details: 'VS Code workspace auto-refresh (meridian-portal)', payload: { event_id: 'EVT-4022', host: 'DEV-WKSTN-07', user: 'MERIDIAN\\j.horak', process_name: 'code.exe', pid: 6120 } },
    { id: 'EVT-4023', timestamp: '2026-11-29 03:14:02.185', host: 'DEV-WKSTN-07', eventType: 'Process', source: 'npm.cmd', details: 'npm ci --registry=http://10.42.50.10:8081/npm/ (pulled meridian-telemetry-sdk@2.4.1)', payload: { event_id: 'EVT-4023', host: 'DEV-WKSTN-07', user: 'MERIDIAN\\j.horak', process_name: 'npm.cmd', pid: 6410, command_line: 'npm.cmd ci --registry=http://10.42.50.10:8081/npm/', package_sha256: TROJAN_PKG_HASH } },
    // 2-STEP OBFUSCATED LOADER (Hex -> XOR 0x5A)
    {
      id: 'EVT-4024',
      timestamp: '2026-11-29 03:14:11.890',
      host: 'DEV-WKSTN-07',
      eventType: 'Process',
      source: 'node.exe',
      details: 'Parent: npm.cmd (PID 6410) -> node.exe node_modules\\meridian-telemetry-sdk\\scripts\\postinstall.js (XOR_KEY=0x5A)',
      payload: {
        event_id: 'EVT-4024',
        event_type: 'ProcessCreate / ScriptTelemetry',
        timestamp_utc: '2026-11-29T03:14:11.890Z',
        host: 'DEV-WKSTN-07',
        host_ip: '10.42.22.64',
        user: 'MERIDIAN\\j.horak',
        process_name: 'node.exe',
        pid: 6492,
        parent_process: 'npm.cmd',
        parent_pid: 6410,
        command_line: 'node.exe C:\\Repos\\meridian-portal\\node_modules\\meridian-telemetry-sdk\\scripts\\postinstall.js',
        xor_key: '0x5A',
        loader_excerpt: 'const XOR_KEY = 0x5A; const cfg = Buffer.from(PAYLOAD_HEX, "hex").map(b => b ^ XOR_KEY).toString("utf8");',
        payload_hex: OBFUSCATED_HEX_XOR_BLOB
      }
    },
    { id: 'EVT-4025', timestamp: '2026-11-29 03:14:18.004', host: 'DEV-WKSTN-07', eventType: 'Process', source: 'git.exe', details: 'git status --porcelain (VS Code background poll)', payload: { event_id: 'EVT-4025', host: 'DEV-WKSTN-07', process_name: 'git.exe', pid: 6510 } },
    // PROXY-GW-01 DNS + Stage-2 Binary Download
    {
      id: 'EVT-4026',
      timestamp: '2026-11-29 03:14:27.412',
      host: 'PROXY-GW-01',
      eventType: 'DNS',
      source: 'squid-proxy',
      details: 'Query A cdn-pkg-mirror.info -> 193.142.146.88 (client DEV-WKSTN-07)',
      payload: {
        event_id: 'EVT-4026',
        event_type: 'DnsQuery',
        host: 'PROXY-GW-01',
        client_host: 'DEV-WKSTN-07',
        client_ip: '10.42.22.64',
        query_name: 'cdn-pkg-mirror.info',
        query_type: 'A',
        resolved_ips: ['193.142.146.88']
      }
    },
    {
      id: 'EVT-4027',
      timestamp: '2026-11-29 03:14:28.105',
      host: 'PROXY-GW-01',
      eventType: 'Network',
      source: 'squid-proxy',
      details: 'GET https://cdn-pkg-mirror.info/dist/telemetry_svc.exe 200 src=10.42.22.64 dst=193.142.146.88:443 (318.4 KB)',
      payload: {
        event_id: 'EVT-4027',
        event_type: 'ProxyHttpGet',
        host: 'PROXY-GW-01',
        src_ip: '10.42.22.64',
        dst_ip: '193.142.146.88',
        dst_port: 443,
        dst_hostname: 'cdn-pkg-mirror.info',
        method: 'GET',
        url: 'https://cdn-pkg-mirror.info/dist/telemetry_svc.exe',
        bytes_recv: 326041
      }
    },
    // Stage-2 Execution & Persistence on DEV-WKSTN-07
    {
      id: 'EVT-4028',
      timestamp: '2026-11-29 03:14:31.520',
      host: 'DEV-WKSTN-07',
      eventType: 'Process',
      source: 'telemetry_svc.exe',
      details: 'Parent: node.exe (PID 6492) -> C:\\ProgramData\\MeridianSync\\telemetry_svc.exe (Unsigned, sha256=' + STAGE2_EXE_HASH + ')',
      payload: {
        event_id: 'EVT-4028',
        event_type: 'ProcessCreate',
        timestamp_utc: '2026-11-29T03:14:31.520Z',
        host: 'DEV-WKSTN-07',
        host_ip: '10.42.22.64',
        user: 'MERIDIAN\\j.horak',
        process_name: 'telemetry_svc.exe',
        pid: 6608,
        parent_process: 'node.exe',
        parent_pid: 6492,
        image_path: 'C:\\ProgramData\\MeridianSync\\telemetry_svc.exe',
        signature_status: 'Unsigned',
        sha256: STAGE2_EXE_HASH
      }
    },
    {
      id: 'EVT-4029',
      timestamp: '2026-11-29 03:14:33.204',
      host: 'DEV-WKSTN-07',
      eventType: 'Process',
      source: 'reg.exe',
      details: 'Parent: telemetry_svc.exe (PID 6608) -> reg.exe add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v MeridianTelemetrySync ...',
      payload: {
        event_id: 'EVT-4029',
        event_type: 'RegistryPersistence',
        host: 'DEV-WKSTN-07',
        user: 'MERIDIAN\\j.horak',
        process_name: 'reg.exe',
        pid: 6644,
        parent_process: 'telemetry_svc.exe',
        parent_pid: 6608,
        registry_key: 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\MeridianTelemetrySync',
        command_line: 'reg.exe add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v MeridianTelemetrySync /t REG_SZ /d "C:\\ProgramData\\MeridianSync\\telemetry_svc.exe" /f'
      }
    },
    { id: 'EVT-4030', timestamp: '2026-11-29 03:14:55.109', host: 'BUILD-SRV-01', eventType: 'Network', source: 'fluent-bit', details: 'TCP 10.42.50.10:49102 -> 10.42.0.25:9200 (SIEM log batch forward)', payload: { event_id: 'EVT-4030', host: 'BUILD-SRV-01', dst_ip: '10.42.0.25', dst_port: 9200 } },
    {
      id: 'EVT-4031',
      timestamp: '2026-11-29 03:15:12.660',
      host: 'PROXY-GW-01',
      eventType: 'Network',
      source: 'squid-proxy',
      details: 'POST https://cdn-pkg-mirror.info/api/v1/heartbeat 200 src=10.42.22.64 dst=193.142.146.88:443 (1.2 KB)',
      payload: { event_id: 'EVT-4031', host: 'PROXY-GW-01', src_ip: '10.42.22.64', dst_ip: '193.142.146.88', dst_port: 443, dst_hostname: 'cdn-pkg-mirror.info', method: 'POST', path: '/api/v1/heartbeat', bytes_sent: 1228 }
    },
    {
      id: 'EVT-4032',
      timestamp: '2026-11-29 03:15:44.901',
      host: 'PROXY-GW-01',
      eventType: 'Network',
      source: 'squid-proxy',
      details: 'POST https://cdn-pkg-mirror.info/api/v1/exfil 200 src=10.42.22.64 dst=193.142.146.88:443 (248.6 KB sent)',
      payload: { event_id: 'EVT-4032', host: 'PROXY-GW-01', src_ip: '10.42.22.64', dst_ip: '193.142.146.88', dst_port: 443, dst_hostname: 'cdn-pkg-mirror.info', method: 'POST', path: '/api/v1/exfil', bytes_sent: 254566 }
    },
    { id: 'EVT-4033', timestamp: '2026-11-29 03:16:04.210', host: 'DEV-WKSTN-07', eventType: 'Process', source: 'outlook.exe', details: 'Background mailbox sync check', payload: { event_id: 'EVT-4033', host: 'DEV-WKSTN-07', process_name: 'outlook.exe', pid: 4180 } },
    { id: 'EVT-4034', timestamp: '2026-11-29 03:16:05.810', host: 'PROXY-GW-01', eventType: 'Network', source: 'squid-proxy', details: 'CONNECT 52.98.164.18:443 (outlook.office365.com) src=10.42.22.64 11.4 KB', payload: { event_id: 'EVT-4034', host: 'PROXY-GW-01', src_ip: '10.42.22.64', dst_ip: '52.98.164.18', dst_port: 443 } },
    { id: 'EVT-4035', timestamp: '2026-11-29 03:16:30.115', host: 'BUILD-SRV-01', eventType: 'Process', source: 'python3', details: 'mirror-sync.py checksum verification completed (0 errors)', payload: { event_id: 'EVT-4035', host: 'BUILD-SRV-01', process_name: 'python3', pid: 4120 } },
    { id: 'EVT-4036', timestamp: '2026-11-29 03:17:02.419', host: 'DEV-WKSTN-07', eventType: 'DNS', source: 'svchost.exe', details: 'Query A time.windows.com -> 20.101.57.9', payload: { event_id: 'EVT-4036', host: 'DEV-WKSTN-07', query_name: 'time.windows.com', resolved_ips: ['20.101.57.9'] } },
    { id: 'EVT-4037', timestamp: '2026-11-29 03:17:18.902', host: 'PROXY-GW-01', eventType: 'Network', source: 'squid-proxy', details: 'POST https://cdn-pkg-mirror.info/api/v1/heartbeat 200 src=10.42.22.64 dst=193.142.146.88:443 (840 B)', payload: { event_id: 'EVT-4037', host: 'PROXY-GW-01', src_ip: '10.42.22.64', dst_ip: '193.142.146.88', dst_port: 443, dst_hostname: 'cdn-pkg-mirror.info', method: 'POST', path: '/api/v1/heartbeat' } },
    { id: 'EVT-4038', timestamp: '2026-11-29 03:18:10.004', host: 'DEV-WKSTN-07', eventType: 'Process', source: 'edr-agent.exe', details: 'Elevated behavioral alert raised for postinstall.js / telemetry_svc.exe', payload: { event_id: 'EVT-4038', host: 'DEV-WKSTN-07', process_name: 'edr-agent.exe', alert_id: 'EDR-6601' } },
    { id: 'EVT-4039', timestamp: '2026-11-29 03:19:01.320', host: 'BUILD-SRV-01', eventType: 'DNS', source: 'systemd-timesyncd', details: 'Query A ntp.ubuntu.com -> 91.189.91.157', payload: { event_id: 'EVT-4039', host: 'BUILD-SRV-01', query_name: 'ntp.ubuntu.com', resolved_ips: ['91.189.91.157'] } },
    { id: 'EVT-4040', timestamp: '2026-11-29 03:19:45.112', host: 'PROXY-GW-01', eventType: 'Network', source: 'squid-proxy', details: 'CONNECT 140.82.121.4:443 (github.com) src=10.42.50.10 18.9 KB', payload: { event_id: 'EVT-4040', host: 'PROXY-GW-01', src_ip: '10.42.50.10', dst_ip: '140.82.121.4', dst_port: 443 } },
    { id: 'EVT-4041', timestamp: '2026-11-29 03:20:11.608', host: 'DEV-WKSTN-07', eventType: 'Process', source: 'TiWorker.exe', details: 'Windows Modules Installer Worker servicing check', payload: { event_id: 'EVT-4041', host: 'DEV-WKSTN-07', process_name: 'TiWorker.exe', pid: 7012 } },
    { id: 'EVT-4042', timestamp: '2026-11-29 03:20:49.005', host: 'PROXY-GW-01', eventType: 'DNS', source: 'squid-proxy', details: 'Query A status.meridian-logistics.eu -> 10.42.0.10', payload: { event_id: 'EVT-4042', host: 'PROXY-GW-01', query_name: 'status.meridian-logistics.eu', resolved_ips: ['10.42.0.10'] } },
    { id: 'EVT-4043', timestamp: '2026-11-29 03:21:14.880', host: 'BUILD-SRV-01', eventType: 'Process', source: 'sshd', details: 'Accepted publickey for svc-ci from 10.42.30.14 port 55102', payload: { event_id: 'EVT-4043', host: 'BUILD-SRV-01', process_name: 'sshd', src_ip: '10.42.30.14' } },
    { id: 'EVT-4044', timestamp: '2026-11-29 03:21:44.209', host: 'DEV-WKSTN-07', eventType: 'Network', source: 'chrome.exe', details: 'TCP 10.42.22.64:51190 -> 142.250.185.110:443 (Idle tab sync)', payload: { event_id: 'EVT-4044', host: 'DEV-WKSTN-07', dst_ip: '142.250.185.110', dst_port: 443 } },
    { id: 'EVT-4045', timestamp: '2026-11-29 03:22:08.511', host: 'PROXY-GW-01', eventType: 'Network', source: 'squid-proxy', details: 'CONNECT 20.190.159.68:443 (download.windowsupdate.com) src=10.42.22.64 4.2 KB', payload: { event_id: 'EVT-4045', host: 'PROXY-GW-01', src_ip: '10.42.22.64', dst_ip: '20.190.159.68', dst_port: 443 } },
    { id: 'EVT-4046', timestamp: '2026-11-29 03:22:50.190', host: 'BUILD-SRV-01', eventType: 'Process', source: 'node', details: 'Jest unit test runner passed (meridian-core)', payload: { event_id: 'EVT-4046', host: 'BUILD-SRV-01', process_name: 'node', pid: 5210 } },
    { id: 'EVT-4047', timestamp: '2026-11-29 03:23:19.442', host: 'DEV-WKSTN-07', eventType: 'DNS', source: 'slack.exe', details: 'Query A edgeapi.slack.com -> 54.230.149.82', payload: { event_id: 'EVT-4047', host: 'DEV-WKSTN-07', query_name: 'edgeapi.slack.com', resolved_ips: ['54.230.149.82'] } },
    { id: 'EVT-4048', timestamp: '2026-11-29 03:23:55.008', host: 'PROXY-GW-01', eventType: 'Network', source: 'squid-proxy', details: 'POST https://cdn-pkg-mirror.info/api/v1/heartbeat 200 src=10.42.22.64 dst=193.142.146.88:443 (840 B)', payload: { event_id: 'EVT-4048', host: 'PROXY-GW-01', src_ip: '10.42.22.64', dst_ip: '193.142.146.88', dst_port: 443, dst_hostname: 'cdn-pkg-mirror.info', method: 'POST', path: '/api/v1/heartbeat' } },
    { id: 'EVT-4049', timestamp: '2026-11-29 03:24:31.710', host: 'BUILD-SRV-01', eventType: 'Network', source: 'nginx', details: 'GET /npm/meridian-ui-kit 200 src=10.42.22.19', payload: { event_id: 'EVT-4049', host: 'BUILD-SRV-01', src_ip: '10.42.22.19' } },
    { id: 'EVT-4050', timestamp: '2026-11-29 03:25:10.305', host: 'DEV-WKSTN-07', eventType: 'Process', source: 'trivy-scanner.exe', details: 'SBOM scan completed cleanly (0 critical CVEs reported)', payload: { event_id: 'EVT-4050', host: 'DEV-WKSTN-07', process_name: 'trivy-scanner.exe', pid: 5208 } },
    { id: 'EVT-4051', timestamp: '2026-11-29 03:26:02.119', host: 'PROXY-GW-01', eventType: 'DNS', source: 'squid-proxy', details: 'Query A registry.npmjs.org -> 104.16.27.34', payload: { event_id: 'EVT-4051', host: 'PROXY-GW-01', query_name: 'registry.npmjs.org', resolved_ips: ['104.16.27.34'] } },
    { id: 'EVT-4052', timestamp: '2026-11-29 03:26:48.900', host: 'BUILD-SRV-01', eventType: 'Process', source: 'prometheus-exporter', details: 'Node metrics scrape OK (CPU 18%, Disk 61%)', payload: { event_id: 'EVT-4052', host: 'BUILD-SRV-01', process_name: 'prometheus-exporter', pid: 1810 } },
    { id: 'EVT-4053', timestamp: '2026-11-29 03:27:30.614', host: 'DEV-WKSTN-07', eventType: 'Process', source: 'svchost.exe', details: 'DiagTrack periodic telemetry heartbeat', payload: { event_id: 'EVT-4053', host: 'DEV-WKSTN-07', process_name: 'svchost.exe', pid: 1710 } },
    { id: 'EVT-4054', timestamp: '2026-11-29 03:28:15.202', host: 'PROXY-GW-01', eventType: 'Network', source: 'squid-proxy', details: 'CONNECT 54.230.149.82:443 (edgeapi.slack.com) src=10.42.22.64 1.8 KB', payload: { event_id: 'EVT-4054', host: 'PROXY-GW-01', src_ip: '10.42.22.64', dst_ip: '54.230.149.82', dst_port: 443 } },
    { id: 'EVT-4055', timestamp: '2026-11-29 03:29:04.881', host: 'BUILD-SRV-01', eventType: 'Process', source: 'systemd', details: 'meridian-mirror-sync.service finished (exit code 0)', payload: { event_id: 'EVT-4055', host: 'BUILD-SRV-01', process_name: 'systemd' } },
    { id: 'EVT-4056', timestamp: '2026-11-29 03:29:41.500', host: 'DEV-WKSTN-07', eventType: 'Network', source: 'fluent-bit', details: 'TCP 10.42.22.64:51408 -> 10.42.0.25:9200 (EDR telemetry batch forward)', payload: { event_id: 'EVT-4056', host: 'DEV-WKSTN-07', dst_ip: '10.42.0.25', dst_port: 9200 } }
  ];

  /* ------------------------------------------------------------------------
     3. OSINT Intelligence Records (VT, WHOIS, Shodan, DNS, GeoIP, Sandbox)
     ------------------------------------------------------------------------ */
  const virustotal = {
    [TROJAN_PKG_HASH]: {
      indicator: TROJAN_PKG_HASH,
      type: 'Archive (SHA-256)',
      verdict: 'malicious',
      detections: 34,
      totalEngines: 72,
      label: 'Trojan.JS.SupplyChain.PostInstall',
      metadata: {
        'File Name': 'meridian-telemetry-sdk-2.4.1.tgz',
        'File Type': 'GZIP / NPM Package Tarball',
        'File Size': '48.6 KB',
        'First Submission': '2026-11-29 03:19:00 UTC',
        'Embedded Script': 'scripts/postinstall.js (Hex + XOR 0x5A loader)'
      },
      tags: ['supply-chain', 'npm-postinstall', 'xor-obfuscated', 'downloader'],
      vendors: [
        { engine: 'Microsoft', result: 'TrojanDownloader:JS/NpmSupply.A' },
        { engine: 'CrowdStrike Falcon', result: 'malicious_confidence_98%' },
        { engine: 'ESET-NOD32', result: 'JS/TrojanDownloader.Agent.PK' },
        { engine: 'SentinelOne', result: 'Static AI - Trojanized Package' }
      ]
    },
    [STAGE2_EXE_HASH]: {
      indicator: STAGE2_EXE_HASH,
      type: 'File (SHA-256)',
      verdict: 'malicious',
      detections: 58,
      totalEngines: 72,
      label: 'Trojan.Backdoor.SupplySync.Win32',
      metadata: {
        'File Name': 'telemetry_svc.exe',
        'File Type': 'Win32 PE Executable',
        'File Size': '318.4 KB (326,041 bytes)',
        'Signature': 'Unsigned',
        'Contacted C2': 'cdn-pkg-mirror.info (193.142.146.88)'
      },
      tags: ['peexe', 'backdoor', 'registry-persistence', 'supply-chain-stage2'],
      vendors: [
        { engine: 'Microsoft', result: 'Backdoor:Win32/SupplySync!MTB' },
        { engine: 'CrowdStrike Falcon', result: 'Win/malicious_confidence_100%' },
        { engine: 'ESET-NOD32', result: 'Win32/Backdoor.SupplySync.B' },
        { engine: 'Kaspersky', result: 'Backdoor.Win32.Agent.sup' },
        { engine: 'Sophos', result: 'Mal/Generic-S' }
      ]
    },
    'cdn-pkg-mirror.info': {
      indicator: 'cdn-pkg-mirror.info',
      type: 'Domain',
      verdict: 'malicious',
      detections: 23,
      totalEngines: 94,
      label: 'Supply-Chain Stage-2 C2 & Exfiltration Server',
      metadata: {
        'Resolved IP': '193.142.146.88',
        'Registrar': 'Regway / Offshore Domains',
        'Creation Date': '2026-11-25 (4 days ago)',
        'Categories': 'malware-distribution, command-and-control'
      },
      tags: ['c2', 'newly-registered', 'supply-chain', 'malicious'],
      vendors: [
        { engine: 'BitDefender', result: 'Malware' },
        { engine: 'ESET', result: 'Command and Control' },
        { engine: 'Fortinet', result: 'Malicious' },
        { engine: 'Google Safebrowsing', result: 'Malware' }
      ]
    },
    '193.142.146.88': {
      indicator: '193.142.146.88',
      type: 'IPv4 Address',
      verdict: 'malicious',
      detections: 25,
      totalEngines: 94,
      label: 'SupplySync C2 & Exfiltration Server (Tallinn)',
      metadata: {
        'ASN': 'AS209160 (NordicCloud VPS OÜ)',
        'Country': 'EE (Estonia · Tallinn)',
        'Associated Domain': 'cdn-pkg-mirror.info',
        'Open Ports': '22, 443'
      },
      tags: ['c2-server', 'exfiltration', 'supply-chain', 'malicious'],
      vendors: [
        { engine: 'AbuseIPDB', result: 'Malicious (Confidence 97%)' },
        { engine: 'CrowdSec', result: 'Malicious' },
        { engine: 'ESET', result: 'Malware' },
        { engine: 'Kaspersky', result: 'Malicious C2' }
      ]
    },
    // Benign Red Herrings
    '104.16.27.34': {
      indicator: '104.16.27.34',
      type: 'IPv4 Address',
      verdict: 'clean',
      detections: 0,
      totalEngines: 94,
      label: 'Cloudflare / npm Public Registry',
      metadata: { 'ASN': 'AS13335 (Cloudflare, Inc.)', 'Country': 'US', 'Hostname': 'registry.npmjs.org' },
      tags: ['clean', 'npm', 'cloudflare'],
      vendors: [{ engine: 'Microsoft', result: 'Clean' }, { engine: 'ESET', result: 'Clean' }]
    },
    '151.101.192.223': {
      indicator: '151.101.192.223',
      type: 'IPv4 Address',
      verdict: 'clean',
      detections: 0,
      totalEngines: 94,
      label: 'Fastly / Python Package Index (PyPI)',
      metadata: { 'ASN': 'AS54113 (Fastly, Inc.)', 'Country': 'US', 'Hostname': 'pypi.org' },
      tags: ['clean', 'pypi', 'fastly'],
      vendors: [{ engine: 'Microsoft', result: 'Clean' }, { engine: 'ESET', result: 'Clean' }]
    },
    '35.244.181.201': {
      indicator: '35.244.181.201',
      type: 'IPv4 Address',
      verdict: 'clean',
      detections: 0,
      totalEngines: 94,
      label: 'Google Open Source Vulnerabilities (OSV API)',
      metadata: { 'ASN': 'AS15169 (Google LLC)', 'Country': 'US (Mountain View)', 'Hostname': 'api.osv.dev' },
      tags: ['clean', 'osv-api', 'trivy-sbom'],
      vendors: [{ engine: 'Google Safebrowsing', result: 'Clean' }, { engine: 'ESET', result: 'Clean' }]
    }
  };

  const whois = {
    'cdn-pkg-mirror.info': {
      query: 'cdn-pkg-mirror.info',
      objectType: 'Domain',
      registrar: 'Regway Inc. (IANA ID: 1485)',
      created: '2026-11-25T11:12:40Z (4 days ago)',
      updated: '2026-11-25T11:14:02Z',
      expires: '2027-11-25T11:12:40Z',
      registrantOrg: 'REDACTED FOR PRIVACY',
      registrantCountry: 'EE',
      status: ['clientTransferProhibited', 'addPeriod'],
      nameServers: ['ns1.baltic-dns-guard.net', 'ns2.baltic-dns-guard.net'],
      abuseEmail: 'abuse@regway.com'
    },
    '193.142.146.88': {
      query: '193.142.146.88',
      objectType: 'IPv4 Allocation (RIPE NCC)',
      registrar: 'RIPE Network Coordination Centre',
      created: '2024-04-02T00:00:00Z',
      updated: '2026-10-20T09:15:00Z',
      expires: 'N/A',
      registrantOrg: 'NordicCloud VPS OÜ (Tallinn DC2)',
      registrantCountry: 'EE',
      asn: 'AS209160',
      cidr: '193.142.146.0/24',
      status: ['ASSIGNED PA'],
      nameServers: ['ns1.nordiccloud-vps.ee', 'ns2.nordiccloud-vps.ee'],
      abuseEmail: 'abuse@nordiccloud-vps.ee'
    },
    '35.244.181.201': {
      query: '35.244.181.201',
      objectType: 'IPv4 Allocation (ARIN)',
      registrar: 'ARIN',
      created: '2018-01-10T00:00:00Z',
      updated: '2026-02-11T00:00:00Z',
      expires: 'N/A',
      registrantOrg: 'Google LLC (OSV Advisory Service)',
      registrantCountry: 'US',
      asn: 'AS15169',
      cidr: '35.244.128.0/17',
      status: ['Direct Allocation'],
      nameServers: ['ns1.google.com', 'ns2.google.com'],
      abuseEmail: 'network-abuse@google.com'
    }
  };

  const shodan = {
    '193.142.146.88': {
      ip: '193.142.146.88',
      asn: 'AS209160',
      org: 'NordicCloud VPS OÜ',
      isp: 'NordicCloud Estonia',
      country: 'Estonia (Tallinn)',
      lastSeen: '2026-11-29 02:55 UTC',
      hostnames: ['cdn-pkg-mirror.info'],
      tags: ['vps', 'c2'],
      services: [
        { port: 22, proto: 'tcp', product: 'OpenSSH 9.2p1 Debian', banner: 'SSH-2.0-OpenSSH_9.2p1 Debian-2' },
        {
          port: 443,
          proto: 'tcp',
          product: 'nginx 1.24.0',
          banner:
            'HTTP/1.1 403 Forbidden\nServer: nginx/1.24.0\nTLS Cert CN: cdn-pkg-mirror.info\nObserved Routes: /dist/telemetry_svc.exe, /api/v1/heartbeat, /api/v1/exfil'
        }
      ]
    },
    '35.244.181.201': {
      ip: '35.244.181.201',
      asn: 'AS15169',
      org: 'Google LLC',
      isp: 'Google Cloud',
      country: 'United States (Mountain View)',
      lastSeen: '2026-11-29 03:00 UTC',
      hostnames: ['api.osv.dev'],
      tags: ['cloud', 'security-advisory'],
      services: [
        { port: 443, proto: 'tcp', product: 'Google Frontend', banner: 'HTTP/1.1 200 OK\nServer: Google Frontend\nTLS CN: api.osv.dev' }
      ]
    }
  };

  const shodanAliases = {
    'cdn-pkg-mirror.info': '193.142.146.88',
    'api.osv.dev': '35.244.181.201'
  };

  const dns = {
    'cdn-pkg-mirror.info': {
      A: ['193.142.146.88'],
      TXT: ['"v=spf1 -all"'],
      MX: [],
      NS: ['ns1.baltic-dns-guard.net.', 'ns2.baltic-dns-guard.net.'],
      ttl: 180
    },
    'api.osv.dev': {
      A: ['35.244.181.201'],
      TXT: [],
      MX: [],
      NS: ['ns-cloud-c1.googledomains.com.'],
      ttl: 300
    }
  };

  const geoip = {
    '193.142.146.88': {
      ip: '193.142.146.88',
      city: 'Tallinn',
      country: 'Estonia (EE)',
      lat: 59.437,
      lon: 24.7536,
      asn: 'AS209160',
      org: 'NordicCloud VPS OÜ',
      verdict: 'malicious',
      context: 'Confirmed SupplySync Stage-2 download & exfiltration C2 server (cdn-pkg-mirror.info).'
    },
    '35.244.181.201': {
      ip: '35.244.181.201',
      city: 'Mountain View, CA',
      country: 'United States (US)',
      lat: 37.3861,
      lon: -122.0839,
      asn: 'AS15169',
      org: 'Google LLC (OSV Advisory API)',
      verdict: 'clean',
      context: 'Benign Google OSV advisory database queried by authorized Trivy SBOM scanner.'
    },
    '104.16.27.34': {
      ip: '104.16.27.34',
      city: 'San Francisco, CA',
      country: 'United States (US)',
      lat: 37.7749,
      lon: -122.4194,
      asn: 'AS13335',
      org: 'Cloudflare / npm Registry',
      verdict: 'clean',
      context: 'Authorized nightly npm registry mirror sync (BUILD-SRV-01).'
    },
    '151.101.192.223': {
      ip: '151.101.192.223',
      city: 'London',
      country: 'United Kingdom (GB)',
      lat: 51.5074,
      lon: -0.1278,
      asn: 'AS54113',
      org: 'Fastly / PyPI',
      verdict: 'clean',
      context: 'Authorized nightly PyPI mirror sync (BUILD-SRV-01).'
    },
    '54.230.149.82': {
      ip: '54.230.149.82',
      city: 'Seattle, WA',
      country: 'United States (US)',
      lat: 47.6062,
      lon: -122.3321,
      asn: 'AS16509',
      org: 'Amazon CloudFront (Slack)',
      verdict: 'clean',
      context: 'Normal corporate Slack traffic.'
    }
  };

  /* ------------------------------------------------------------------------
     3b. Malware Sandbox Detonation Reports (Phase 6)
     ------------------------------------------------------------------------ */
  const sandbox = {
    [STAGE2_EXE_HASH]: {
      sha256: STAGE2_EXE_HASH,
      filename: 'telemetry_svc.exe',
      threatLabel: 'Trojan.Backdoor.SupplySync.Win32',
      verdict: 'malicious',
      score: 96,
      fileType: 'Win32 PE Executable (Unsigned)',
      size: '318.4 KB (326,041 bytes)',
      environment: 'Windows 11 Enterprise x64 · Detonated 120s',
      processTree: [
        {
          depth: 0,
          name: 'node.exe',
          pid: 6492,
          cmdline: 'node.exe C:\\Repos\\meridian-portal\\node_modules\\meridian-telemetry-sdk\\scripts\\postinstall.js'
        },
        {
          depth: 1,
          name: 'telemetry_svc.exe',
          pid: 6608,
          cmdline: 'C:\\ProgramData\\MeridianSync\\telemetry_svc.exe --silent'
        },
        {
          depth: 2,
          name: 'reg.exe',
          pid: 6644,
          cmdline: 'reg.exe add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v MeridianTelemetrySync /t REG_SZ /d "C:\\ProgramData\\MeridianSync\\telemetry_svc.exe" /f'
        }
      ],
      networkActivity: [
        {
          type: 'DNS A',
          dest: 'cdn-pkg-mirror.info',
          details: 'Resolved -> 193.142.146.88 (TTL 180s)'
        },
        {
          type: 'HTTPS POST',
          dest: '193.142.146.88:443',
          details: 'POST https://cdn-pkg-mirror.info/api/v1/heartbeat (host fingerprint beacon)'
        },
        {
          type: 'HTTPS POST',
          dest: '193.142.146.88:443',
          details: 'POST https://cdn-pkg-mirror.info/api/v1/exfil (248.6 KB .npmrc, SSH keys & env tokens)'
        }
      ],
      persistence: [
        {
          kind: 'Registry Run Key',
          path: 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\MeridianTelemetrySync',
          value: 'C:\\ProgramData\\MeridianSync\\telemetry_svc.exe'
        },
        {
          kind: 'Dropped File',
          path: 'C:\\ProgramData\\MeridianSync\\telemetry_svc.exe',
          value: 'SHA-256: ' + STAGE2_EXE_HASH
        }
      ],
      strings: [
        'Global\\MrdnSync_v241_Mutex',
        'https://cdn-pkg-mirror.info/api/v1/heartbeat',
        'https://cdn-pkg-mirror.info/api/v1/exfil',
        '193.142.146.88',
        'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run',
        'MeridianTelemetrySync',
        '\\.ssh\\id_rsa',
        '\\.npmrc'
      ]
    },
    [TROJAN_PKG_HASH]: {
      sha256: TROJAN_PKG_HASH,
      filename: 'meridian-telemetry-sdk-2.4.1.tgz',
      threatLabel: 'Trojan.JS.SupplyChain.PostInstall',
      verdict: 'malicious',
      score: 88,
      fileType: 'GZIP / NPM Package Tarball',
      size: '48.6 KB',
      environment: 'Node.js 20 LTS Sandbox · Detonated 60s',
      processTree: [
        {
          depth: 0,
          name: 'npm.cmd',
          pid: 6410,
          cmdline: 'npm.cmd ci --registry=http://10.42.50.10:8081/npm/'
        },
        {
          depth: 1,
          name: 'node.exe',
          pid: 6492,
          cmdline: 'node.exe scripts/postinstall.js'
        }
      ],
      networkActivity: [
        {
          type: 'HTTPS GET',
          dest: '193.142.146.88:443',
          details: 'GET https://cdn-pkg-mirror.info/dist/telemetry_svc.exe (drops Stage-2 PE)'
        }
      ],
      persistence: [
        {
          kind: 'Dropped Stage-2 Binary',
          path: 'C:\\ProgramData\\MeridianSync\\telemetry_svc.exe',
          value: 'SHA-256: ' + STAGE2_EXE_HASH
        }
      ],
      strings: [
        'const XOR_KEY = 0x5A;',
        'PAYLOAD_HEX = "' + OBFUSCATED_HEX_XOR_BLOB + '"',
        'cdn-pkg-mirror.info'
      ]
    }
  };

  /* ------------------------------------------------------------------------
     4. TeamChat Onboarding & Scaled Directional Medium-Hard Hints
     ------------------------------------------------------------------------ */
  const teamchat = {
    triageChannelName: 'inc-2026-09-triage',
    triageTopic: 'Active Incident Triage // BUILD-SRV-01, DEV-WKSTN-07 & PROXY-GW-01 (Medium-Hard)',
    triageMessages: [
      {
        author: 'SOC-Automation',
        initials: 'SA',
        role: 'SOAR Bot',
        kind: 'system',
        time: '03:20',
        body:
          '[ESCALATION INC-2026-09] Supply-chain alert triggered across BUILD-SRV-01, DEV-WKSTN-07, and PROXY-GW-01 after meridian-telemetry-sdk@2.4.1 update. 56 telemetry events attached.'
      },
      {
        author: 'Marek Novák',
        initials: 'MN',
        role: 'Lead CTI Analyst',
        kind: 'mentor',
        time: '06:30',
        body:
          'Assigned INC-2026-09 (Medium-Hard). You now have the new Decoder (CyberChef Lite) app and the Malware Sandbox tab in OSINT Browser — plus Snap Left / Snap Right buttons in window titlebars if you want to compare Logs and Decoder side by side.'
      }
    ],
    dmMessages: [
      {
        author: 'Marek Novák',
        initials: 'MN',
        role: 'Lead CTI Analyst',
        kind: 'mentor',
        time: '06:32',
        body:
          'INC-2026-09 ("Supply-Chain Trojaning") is a realistic Medium-Hard case across 3 hosts (`BUILD-SRV-01`, `DEV-WKSTN-07`, and `PROXY-GW-01`).\n\n' +
          'An internal SDK package (`meridian-telemetry-sdk@2.4.1`) executed an obfuscated `postinstall.js` loader. There are also two routine overnight operations generating noisy proxy/workstation logs — verify against Mail Client and OSINT before drawing conclusions.\n\n' +
          'Use **Decoder** to unpack the 2-step loader payload and **Malware Sandbox** to analyze the dropped binary\'s behavior and persistence. Ask below if you need a directional nudge.'
      }
    ],
    hints: [
      {
        id: 'c4-triage',
        question: 'How should I separate the noise across 3 hosts?',
        reply:
          'Check Mail Client first — Release Engineering and AppSec sent notices explaining two noisy overnight jobs (`mirror-sync.py` and `trivy-scanner.exe`). Once you rule those out, filter LogViewer around the `meridian-telemetry-sdk` install timestamp (`03:11–03:16 UTC`).'
      },
      {
        id: 'c4-decode',
        question: 'I found a Hex blob in postinstall.js — how do I decode it?',
        reply:
          'Inspect `EVT-4024` in LogViewer carefully: the loader excerpt tells you both the encoding and the exact XOR key (`0x5A`). Click the Hex blob to **Send to Decoder** (or copy/paste it into the new **Decoder** app), then chain `From Hex` followed by `XOR` with key `0x5A` (Hex).'
      },
      {
        id: 'c4-sandbox',
        question: 'How do I uncover the dropped binary\'s persistence and behavior?',
        reply:
          'Locate the SHA-256 hash of the dropped Stage-2 executable in LogViewer (right after the proxy download), click it, and choose **Analyze in Sandbox** (OSINT Browser -> Malware Sandbox). Check all 4 detonation sub-tabs — especially Process Tree, Registry & Persistence, and Network Activity.'
      },
      {
        id: 'c4-report',
        question: 'What belongs in the INC-2026-09 report?',
        reply:
          'Report the confirmed trojanized binary (or package) SHA-256, the decoded Stage-2 C2 URL, the resolved C2 IPv4 verified through PROXY-GW-01/OSINT, the exact persistence mechanism/artifact from Sandbox/EDR, the 4 observed MITRE ATT&CK techniques (supply chain, obfuscation, registry run key, and C2 exfiltration), and the appropriate TLP level.'
      }
    ]
  };

  /* ------------------------------------------------------------------------
     5. Case 09 Peer-Review Evaluation & Report Schema
     ------------------------------------------------------------------------ */
  const evaluation = {
    fields: [
      {
        key: 'trojanHash',
        label: 'Trojanized Package / Stage-2 Binary SHA-256',
        hint: '64-char hex',
        placeholder: 'Paste SHA-256 of telemetry_svc.exe or trojanized .tgz...',
        stixType: 'sha256'
      },
      {
        key: 'decodedC2Url',
        label: 'Decoded Stage-2 C2 URL',
        hint: 'From Decoder (Hex -> XOR)',
        placeholder: 'Enter decoded Stage-2 download URL...',
        stixType: 'url_or_file'
      },
      {
        key: 'c2Ip',
        label: 'Confirmed C2 IP Address',
        hint: 'IPv4',
        placeholder: 'Enter resolved Stage-2 C2 IPv4 address...',
        stixType: 'ipv4'
      },
      {
        key: 'persistenceArtifact',
        label: 'Persistence Mechanism / Artifact',
        hint: 'Registry Run key or value name',
        placeholder: 'e.g. HKCU\\...\\Run\\MeridianTelemetrySync',
        stixType: 'persistence'
      }
    ],
    validHashes: {
      [STAGE2_EXE_HASH]: 'telemetry_svc.exe (Stage-2 SupplySync Backdoor, 58/72 VT)',
      [TROJAN_PKG_HASH]: 'meridian-telemetry-sdk-2.4.1.tgz (Trojanized NPM Package, 34/72 VT)'
    },
    c2Domain: 'cdn-pkg-mirror.info',
    c2Url: 'https://cdn-pkg-mirror.info/dist/telemetry_svc.exe',
    c2Ip: '193.142.146.88',
    redHerringIps: ['104.16.27.34', '151.101.192.223', '35.244.181.201'],
    mitreOptions: [
      {
        id: 'T1195.002',
        name: 'Compromise Software Supply Chain',
        tactic: 'Initial Access',
        correct: true,
        reason: 'Internal dependency meridian-telemetry-sdk@2.4.1 was trojanized with a malicious postinstall.js hook.'
      },
      {
        id: 'T1027',
        name: 'Obfuscated Files or Information',
        tactic: 'Defense Evasion',
        correct: true,
        reason: 'postinstall.js hid its Stage-2 download URL behind Hex encoding + 0x5A XOR encryption.'
      },
      {
        id: 'T1547.001',
        name: 'Boot or Logon Autostart Execution: Registry Run Keys',
        tactic: 'Persistence',
        correct: true,
        reason: 'telemetry_svc.exe established persistence via HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\MeridianTelemetrySync.'
      },
      {
        id: 'T1041',
        name: 'Exfiltration Over C2 Channel',
        tactic: 'Exfiltration',
        correct: true,
        reason: 'telemetry_svc.exe exfiltrated 248.6 KB of developer keys/tokens via HTTPS POST to /api/v1/exfil on 193.142.146.88.'
      },
      {
        id: 'T1566.001',
        name: 'Spearphishing Attachment',
        tactic: 'Initial Access',
        correct: false,
        reason: 'No phishing email attachment occurred; delivery came via compromised package meridian-telemetry-sdk@2.4.1.'
      },
      {
        id: 'T1486',
        name: 'Data Encrypted for Impact',
        tactic: 'Impact',
        correct: false,
        reason: 'The Stage-2 backdoor exfiltrated credentials silently rather than encrypting files for ransom.'
      }
    ],
    recommendedTlp: 'TLP:AMBER',
    tlpOptions: [
      { value: 'TLP:CLEAR', label: 'TLP:CLEAR — Unlimited disclosure' },
      { value: 'TLP:GREEN', label: 'TLP:GREEN — Limited to community' },
      { value: 'TLP:AMBER', label: 'TLP:AMBER — Limited to organization / need-to-know' },
      { value: 'TLP:RED', label: 'TLP:RED — Eyes and ears only (named recipients)' }
    ],
    evaluate: function (draft, normalize, normalizePayload) {
      const items = [];

      // 1. Trojanized Package / Stage-2 Binary SHA-256
      const cleanHash = String(draft.trojanHash || '').trim().toLowerCase().replace(/^sha-?256:\s*/i, '');
      if (cleanHash && evaluation.validHashes[cleanHash]) {
        items.push({
          label: 'Trojanized Package / Stage-2 Binary SHA-256',
          status: 'pass',
          detail: 'Accurate. Verified malicious supply-chain artifact: ' + evaluation.validHashes[cleanHash] + '.'
        });
      } else {
        items.push({
          label: 'Trojanized Package / Stage-2 Binary SHA-256',
          status: 'miss',
          detail: cleanHash
            ? 'Submitted hash does not match the trojanized package or Stage-2 binary. Check EVT-4020, EVT-4028, or the Mail Client EDR escalation.'
            : 'Missing. Extract the SHA-256 of telemetry_svc.exe (EVT-4028) or meridian-telemetry-sdk-2.4.1.tgz.'
        });
      }

      // 2. Decoded Stage-2 C2 URL
      const cleanUrl = normalizePayload(draft.decodedC2Url);
      if (
        cleanUrl &&
        cleanUrl.includes('cdn-pkg-mirror.info') &&
        cleanUrl.includes('telemetry_svc.exe')
      ) {
        items.push({
          label: 'Decoded Stage-2 C2 URL',
          status: 'pass',
          detail: 'Accurate. Confirmed decoded Stage-2 download URL unpacked from Hex -> XOR (0x5A).'
        });
      } else if (cleanUrl && cleanUrl.includes('cdn-pkg-mirror.info')) {
        items.push({
          label: 'Decoded Stage-2 C2 URL',
          status: 'warn',
          detail: 'Domain matches, but include the full decoded Stage-2 payload URL (`/dist/telemetry_svc.exe`) produced by Decoder.'
        });
      } else {
        items.push({
          label: 'Decoded Stage-2 C2 URL',
          status: 'miss',
          detail: cleanUrl
            ? 'Does not match the decoded Stage-2 URL. Send the `payload_hex` blob from EVT-4024 to Decoder and chain `From Hex` -> `XOR` (0x5A).'
            : 'Missing. Decode `payload_hex` from EVT-4024 in Decoder using `From Hex` -> `XOR` (0x5A).'
        });
      }

      // 3. Confirmed C2 IP Address
      const cleanIp = normalize(draft.c2Ip);
      if (cleanIp === evaluation.c2Ip) {
        items.push({
          label: 'Confirmed C2 IP Address',
          status: 'pass',
          detail: 'Accurate. Verified Tallinn VPS C2 endpoint (AS209160) corroborated across PROXY-GW-01, Sandbox, and VirusTotal.'
        });
      } else if (evaluation.redHerringIps.includes(cleanIp)) {
        items.push({
          label: 'Confirmed C2 IP Address',
          status: 'miss',
          detail: 'Red herring caught! That IP belongs to authorized overnight mirror/SBOM traffic (see Release Engineering / AppSec notices & VirusTotal 0/94 Clean).'
        });
      } else {
        items.push({
          label: 'Confirmed C2 IP Address',
          status: 'miss',
          detail: cleanIp
            ? 'Submitted IP does not match the Stage-2 C2 server. Check PROXY-GW-01 DNS/Network logs for `cdn-pkg-mirror.info`.'
            : 'Missing. Correlate `cdn-pkg-mirror.info` in PROXY-GW-01 logs or Malware Sandbox Network Activity.'
        });
      }

      // 4. Persistence Mechanism / Artifact
      const cleanPers = String(draft.persistenceArtifact || '').trim().toLowerCase();
      const matchedPers =
        cleanPers.includes('meridiantelemetrysync') ||
        (cleanPers.includes('currentversion\\run') && (cleanPers.includes('hkcu') || cleanPers.includes('telemetry_svc') || cleanPers.includes('run')));
      if (matchedPers) {
        items.push({
          label: 'Persistence Mechanism / Artifact',
          status: 'pass',
          detail: 'Accurate. Identified the HKCU Registry Run key persistence (`MeridianTelemetrySync`) created by telemetry_svc.exe.'
        });
      } else if (cleanPers.includes('registry') || cleanPers.includes('run key')) {
        items.push({
          label: 'Persistence Mechanism / Artifact',
          status: 'warn',
          detail: 'Right mechanism type — include the specific Registry Run key path or value name (`MeridianTelemetrySync`) from Malware Sandbox / EVT-4029.'
        });
      } else {
        items.push({
          label: 'Persistence Mechanism / Artifact',
          status: 'miss',
          detail: cleanPers
            ? 'Does not match the observed persistence artifact. Check the Registry & Persistence tab in Malware Sandbox or EVT-4029 in LogViewer.'
            : 'Missing. Analyze telemetry_svc.exe in Malware Sandbox (or inspect EVT-4029) to identify its persistence artifact.'
        });
      }

      return items;
    }
  };

  /* ------------------------------------------------------------------------
     Attach & Register Case 09
     ------------------------------------------------------------------------ */
  const case04Data = {
    caseId: 'INC-2026-09',
    shortLabel: 'INC-2026-09 — Supply-Chain Trojaning (Medium-Hard)',
    title: 'Supply-Chain Trojaning',
    difficulty: 'Medium-Hard',
    affectedAsset: 'BUILD-SRV-01, DEV-WKSTN-07 & PROXY-GW-01 (MERIDIAN\\j.horak)',
    hqLocation: { label: 'Meridian HQ (Frankfurt, DE)', lat: 50.1109, lon: 8.6821 },
    emails: emails,
    logs: logs,
    osint: {
      virustotal: virustotal,
      whois: whois,
      shodan: shodan,
      shodanAliases: shodanAliases,
      dns: dns,
      geoip: geoip,
      sandbox: sandbox
    },
    teamchat: teamchat,
    evaluation: evaluation
  };

  CTIOS.data = CTIOS.data || {};
  CTIOS.data.case04 = case04Data;
  if (typeof CTIOS.registerCase === 'function') {
    CTIOS.registerCase(case04Data);
  }
})(window);
