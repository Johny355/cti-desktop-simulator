/* ==========================================================================
   SENTINEL OS // Case 16 Dataset (INC-2026-16)
   "Zero-Day Edge Appliance Exploit & Firmware Backdoor" (Absurd)
   Multi-Stage Dynamic Incident, 104 Stage-1 + 12 Stage-2 Logs (116 Total)
   across 5 Hosts (VPN-EDGE-01, MGMT-JUMP-01, KMS-SRV-01, FILE-ARCHIVE-01,
   DC-01), 3-Layer Base64->Hex->XOR(0x6D) Config, APT Attribution &
   Zero-False-Positive Detection Engineering (Sigma / YARA)
   ========================================================================== */

(function (global) {
  'use strict';

  const CTIOS = global.CTIOS;
  if (!CTIOS || typeof CTIOS.registerCase !== 'function') return;

  const IMPLANT_SHA256 =
    '5d8e2a91c4f0b736e2a19d4c8f0b3e72a5c9d1e4b8f2073a6c1d9e4b2f8a5031';
  const C2_DOMAIN = 'edge-ota-update.net';
  const C2_IP = '195.178.110.44';
  const JARM_TAG = 'OBSIDIAN-JARM-992F';

  // Exact 3-layer payload:
  // Plaintext: c2=https://edge-ota-update.net/api/v4/firmware|ip=195.178.110.44|proxy=10.42.10.11:8443|tag=OBSIDIAN-JARM-992F
  // Encoded via: XOR(0x6D) -> Hex -> Base64
  // Decode in Decoder: From Base64 -> From Hex -> XOR (0x6D, Hex)
  const ENCODED_FW_CFG =
    'MGU1ZjUwMDUxOTE5MWQxZTU3NDI0MjA4MDkwYTA4NDAwMjE5MGM0MDE4MWQwOTBjMTkwODQzMDMwODE5NDIwYzFkMDQ0MjFiNTk0MjBiMDQxZjAwMWEwYzFmMDgxMTA0MWQ1MDVjNTQ1ODQzNWM1YTU1NDM1YzVjNWQ0MzU5NTkxMTFkMWYwMjE1MTQ1MDVjNWQ0MzU5NWY0MzVjNWQ0MzVjNWM1NzU1NTk1OTVlMTExOTBjMGE1MDIyMmYzZTI0MjkyNDJjMjM0MDI3MmMzZjIwNDA1NDU0NWYyYg==';

  function buildStage1Logs() {
    const noiseTemplates = [
      { host: 'VPN-EDGE-01', eventType: 'Network', source: 'netguard-httpd', details: 'HTTP 200 GET /vpn/health-check from 52.96.165.130 (update.netguard-appliance.com signed firmware heartbeat)', payload: { src_ip: '52.96.165.130', dest_domain: 'update.netguard-appliance.com', http_status: 200, signed: true } },
      { host: 'VPN-EDGE-01', eventType: 'Auth', source: 'vpn-ssl', details: 'SSL-VPN session established for MERIDIAN\\h.bauer from 89.176.42.19 (Prague, MFA=PASS)', payload: { user: 'MERIDIAN\\h.bauer', src_ip: '89.176.42.19', result: 'SUCCESS' } },
      { host: 'MGMT-JUMP-01', eventType: 'Process', source: 'sshd', details: 'Routine Ansible inventory check by MERIDIAN\\svc-netops from 10.42.10.11 (signed key)', payload: { user: 'MERIDIAN\\svc-netops', src_ip: '10.42.10.11', process_name: 'sshd' } },
      { host: 'KMS-SRV-01', eventType: 'Auth', source: 'kms-audit', details: 'Scheduled HSM key rotation health check by MERIDIAN\\svc-kms-rotate from 10.42.10.11 (status: OK)', payload: { user: 'MERIDIAN\\svc-kms-rotate', src_ip: '10.42.10.11', operation: 'KeyHealthCheck' } },
      { host: 'FILE-ARCHIVE-01', eventType: 'Process', source: 'tar', details: 'Nightly archive compression job by MERIDIAN\\svc-archive-sync (/srv/archives/daily_20261201.tar.gz)', payload: { user: 'MERIDIAN\\svc-archive-sync', process_name: 'tar', command_line: 'tar -czf /srv/archives/daily_20261201.tar.gz /srv/staging' } },
      { host: 'DC-01', eventType: 'Auth', source: 'Security-Auditing', details: 'EID 4768 Routine Kerberos TGT issued for MERIDIAN\\svc-netops from 10.42.10.11 (AES256 0x12)', payload: { win_event_id: 4768, user: 'MERIDIAN\\svc-netops', src_ip: '10.42.10.11', encryption: '0x12' } },
      { host: 'VPN-EDGE-01', eventType: 'DNS', source: 'unbound-edge', details: 'Query A update.netguard-appliance.com -> 52.96.165.130 (authorized vendor OTA check)', payload: { query: 'update.netguard-appliance.com', answer: '52.96.165.130' } },
      { host: 'FILE-ARCHIVE-01', eventType: 'Network', source: 'smb-audit', details: 'Routine SMB backup verify from 10.42.10.25 (svc-archive-sync, 18.4 MB)', payload: { src_ip: '10.42.10.25', user: 'MERIDIAN\\svc-archive-sync' } },
      { host: 'VPN-EDGE-01', eventType: 'Network', source: 'netguard-fw', details: 'DENY TCP 45.155.205.82:51092 -> 203.0.113.5:22 (automated internet SSH scan dropped)', payload: { src_ip: '45.155.205.82', dest_ip: '203.0.113.5', action: 'DENY' } },
      { host: 'MGMT-JUMP-01', eventType: 'Network', source: 'squid-mgmt', details: 'ALLOW HTTPS 10.42.10.11 -> 104.18.26.120:443 (vendor CVE advisory feed sync, 22.0 KB)', payload: { src_ip: '10.42.10.11', dest_ip: '104.18.26.120' } }
    ];

    const pinned = {
      12: {
        timestamp: '2026-12-01 08:06:14.310',
        host: 'VPN-EDGE-01',
        eventType: 'Network',
        source: 'netguard-httpd',
        details: 'ALERT Zero-Day Pre-Auth Exploit (CVE-2026-41190): HTTP 200 POST /dana-ws/api/v2/cert_sync?node=../../bin/sh from ' + C2_IP + ' (User-Agent: NetGuard-OTA/9.1, Header: X-Edge-JARM: ' + JARM_TAG + ')',
        payload: { src_ip: C2_IP, url: '/dana-ws/api/v2/cert_sync', cve: 'CVE-2026-41190', http_status: 200, custom_header: 'X-Edge-JARM: ' + JARM_TAG },
        detectionTarget: true
      },
      21: {
        timestamp: '2026-12-01 08:07:02.885',
        host: 'VPN-EDGE-01',
        eventType: 'Process',
        source: 'fw_flash_util',
        details: 'ALERT Firmware Partition Modified: /boot/initrd/libfw_shim.so injected into NetGuard initrd image (SHA-256: ' + IMPLANT_SHA256 + ', survives appliance reboot, CFG_DECODE=Base64->Hex->XOR(0x6D))',
        payload: { process_name: 'fw_flash_util', command_line: 'fw_flash_util --patch-initrd /boot/initrd/libfw_shim.so', sha256: IMPLANT_SHA256, signed: false },
        detectionTarget: true
      },
      34: {
        timestamp: '2026-12-01 08:09:44.119',
        host: 'VPN-EDGE-01',
        eventType: 'Process',
        source: 'libfw_shim.so',
        details: 'Firmware Backdoor Initialized: /boot/initrd/libfw_shim.so opened stealth TLS/SOCKS5 relay listener bridging external C2 to internal MGMT-JUMP-01 (10.42.10.11:8443)',
        payload: { process_name: 'libfw_shim.so', command_line: '/boot/initrd/libfw_shim.so --socks-bridge 10.42.10.11:8443', sha256: IMPLANT_SHA256, target_internal: '10.42.10.11' },
        detectionTarget: true
      },
      48: {
        timestamp: '2026-12-01 08:13:19.502',
        host: 'VPN-EDGE-01',
        eventType: 'DNS',
        source: 'libfw_shim.so',
        details: 'Query A ' + C2_DOMAIN + ' -> ' + C2_IP + ' (initiated by /boot/initrd/libfw_shim.so)',
        payload: { process_name: 'libfw_shim.so', query: C2_DOMAIN, answer: C2_IP },
        detectionTarget: true
      },
      55: {
        timestamp: '2026-12-01 08:13:21.994',
        host: 'VPN-EDGE-01',
        eventType: 'Network',
        source: 'netguard-fw',
        details: 'ALLOW TCP 203.0.113.5:54810 -> ' + C2_IP + ':443 (SNI: ' + C2_DOMAIN + ', POST /api/v4/firmware, Response Header: X-Edge-JARM: ' + JARM_TAG + ', 36.4 KB)',
        payload: { src_ip: '203.0.113.5', dest_ip: C2_IP, dest_domain: C2_DOMAIN, url: 'https://' + C2_DOMAIN + '/api/v4/firmware', response_header: 'X-Edge-JARM: ' + JARM_TAG, bytes_out: 37273 },
        detectionTarget: true
      },
      73: {
        timestamp: '2026-12-01 08:19:08.412',
        host: 'MGMT-JUMP-01',
        eventType: 'Network',
        source: 'sshd',
        details: 'ALERT Covert Proxy Tunnel: Inbound SSH/SOCKS forward from VPN-EDGE-01 (10.42.50.1) via /boot/initrd/libfw_shim.so tunnel into MGMT-JUMP-01 (10.42.10.11:8443)',
        payload: { src_ip: '10.42.50.1', dest_ip: '10.42.10.11', dest_port: 8443, process_name: 'libfw_shim.so' },
        detectionTarget: true
      },
      91: {
        timestamp: '2026-12-01 08:25:42.770',
        host: 'VPN-EDGE-01',
        eventType: 'Network',
        source: 'netguard-fw',
        details: 'Persistent Firmware C2 Tunnel: TCP 203.0.113.5:55122 -> ' + C2_IP + ':443 (SNI: ' + C2_DOMAIN + ', X-Edge-JARM: ' + JARM_TAG + ', 92.8 KB)',
        payload: { src_ip: '203.0.113.5', dest_ip: C2_IP, dest_domain: C2_DOMAIN, response_header: 'X-Edge-JARM: ' + JARM_TAG, bytes_out: 95027 },
        detectionTarget: true
      }
    };

    const logs = [];
    for (let i = 0; i < 104; i += 1) {
      const id = 'EVT-' + (16001 + i);
      if (pinned[i]) {
        logs.push(Object.assign({ id: id }, pinned[i]));
        continue;
      }
      const tpl = noiseTemplates[i % noiseTemplates.length];
      const totalSec = i * 17 + 4;
      const mins = Math.floor(totalSec / 60);
      const secs = totalSec % 60;
      const ts = '2026-12-01 08:' + String(mins).padStart(2, '0') + ':' + String(secs).padStart(2, '0') + '.' + String((i * 151) % 997).padStart(3, '0');
      logs.push({
        id: id,
        timestamp: ts,
        host: tpl.host,
        eventType: tpl.eventType,
        source: tpl.source,
        details: tpl.details,
        payload: Object.assign({ event_id: id }, tpl.payload),
        detectionTarget: false
      });
    }
    return logs;
  }

  const STAGE2_LOGS = [
    {
      id: 'EVT-16105',
      timestamp: '2026-12-01 08:31:04.210',
      host: 'KMS-SRV-01',
      eventType: 'Auth',
      source: 'kms-audit',
      details: 'ALERT HSM Master Key Export: Proxied session from VPN-EDGE-01/MGMT-JUMP-01 (10.42.10.11) exported TLS root signing key bundle via /boot/initrd/libfw_shim.so relay',
      payload: { src_ip: '10.42.10.11', host_ip: '10.42.10.15', operation: 'ExportMasterKey', process_name: 'libfw_shim.so' },
      detectionTarget: true
    },
    {
      id: 'EVT-16106',
      timestamp: '2026-12-01 08:31:22.605',
      host: 'FILE-ARCHIVE-01',
      eventType: 'Process',
      source: 'tar',
      details: 'ALERT Covert Vault Staging: tar -czf /tmp/.fw_vault_q4.bin /srv/executive-legal /srv/kms_export (initiated through libfw_shim.so SOCKS proxy)',
      payload: { host_ip: '10.42.20.40', process_name: 'tar', command_line: 'tar -czf /tmp/.fw_vault_q4.bin /srv/executive-legal /srv/kms_export' },
      detectionTarget: true
    },
    {
      id: 'EVT-16107',
      timestamp: '2026-12-01 08:31:48.119',
      host: 'DC-01',
      eventType: 'Auth',
      source: 'Security-Auditing',
      details: 'ALERT EID 4662 AD Directory Service Replication probe from MGMT-JUMP-01 (10.42.10.11) over proxied libfw_shim.so tunnel',
      payload: { win_event_id: 4662, src_ip: '10.42.10.11', host_ip: '10.42.10.2', process_name: 'libfw_shim.so' },
      detectionTarget: true
    },
    {
      id: 'EVT-16108',
      timestamp: '2026-12-01 08:32:10.440',
      host: 'VPN-EDGE-01',
      eventType: 'Network',
      source: 'netguard-fw',
      details: 'ALERT HIGH-VOLUME FIRMWARE EXFIL: TCP 203.0.113.5:56104 -> ' + C2_IP + ':443 (SNI: ' + C2_DOMAIN + ', POST /api/v4/firmware, X-Edge-JARM: ' + JARM_TAG + ', 214.6 MB .fw_vault_q4.bin)',
      payload: { src_ip: '203.0.113.5', dest_ip: C2_IP, dest_domain: C2_DOMAIN, url: 'https://' + C2_DOMAIN + '/api/v4/firmware', response_header: 'X-Edge-JARM: ' + JARM_TAG, bytes_out: 225024409 },
      detectionTarget: true
    },
    {
      id: 'EVT-16109',
      timestamp: '2026-12-01 08:32:44.912',
      host: 'VPN-EDGE-01',
      eventType: 'Process',
      source: 'fw_flash_util',
      details: 'ALERT Anti-Forensics Firmware Lock: /boot/initrd/libfw_shim.so cleared /var/log/netguard_tmp.log and locked initrd write bit',
      payload: { process_name: 'fw_flash_util', command_line: 'fw_flash_util --lock-initrd /boot/initrd/libfw_shim.so', sha256: IMPLANT_SHA256 },
      detectionTarget: true
    },
    {
      id: 'EVT-16110',
      timestamp: '2026-12-01 08:33:05.118',
      host: 'MGMT-JUMP-01',
      eventType: 'Network',
      source: 'squid-mgmt',
      details: 'ALLOW HTTPS 10.42.10.11 -> 104.18.26.120:443 (routine vendor threat feed check, 12.4 KB)',
      payload: { src_ip: '10.42.10.11', dest_ip: '104.18.26.120' },
      detectionTarget: false
    },
    {
      id: 'EVT-16111',
      timestamp: '2026-12-01 08:33:19.004',
      host: 'KMS-SRV-01',
      eventType: 'Auth',
      source: 'kms-audit',
      details: 'Routine HSM health heartbeat by MERIDIAN\\svc-kms-rotate from 10.42.10.11',
      payload: { user: 'MERIDIAN\\svc-kms-rotate', src_ip: '10.42.10.11' },
      detectionTarget: false
    },
    {
      id: 'EVT-16112',
      timestamp: '2026-12-01 08:33:34.772',
      host: 'FILE-ARCHIVE-01',
      eventType: 'Network',
      source: 'smb-audit',
      details: 'Routine SMB archive checksum verification from 10.42.10.25 (svc-archive-sync)',
      payload: { src_ip: '10.42.10.25', user: 'MERIDIAN\\svc-archive-sync' },
      detectionTarget: false
    },
    {
      id: 'EVT-16113',
      timestamp: '2026-12-01 08:33:50.300',
      host: 'DC-01',
      eventType: 'Auth',
      source: 'Security-Auditing',
      details: 'EID 4768 Routine Kerberos TGT renewal for MERIDIAN\\svc-netops from 10.42.10.11 (AES256 0x12)',
      payload: { win_event_id: 4768, user: 'MERIDIAN\\svc-netops', src_ip: '10.42.10.11', encryption: '0x12' },
      detectionTarget: false
    },
    {
      id: 'EVT-16114',
      timestamp: '2026-12-01 08:34:08.510',
      host: 'VPN-EDGE-01',
      eventType: 'Auth',
      source: 'vpn-ssl',
      details: 'SSL-VPN session refreshed for MERIDIAN\\h.bauer from 89.176.42.19 (Prague)',
      payload: { user: 'MERIDIAN\\h.bauer', src_ip: '89.176.42.19' },
      detectionTarget: false
    },
    {
      id: 'EVT-16115',
      timestamp: '2026-12-01 08:34:22.140',
      host: 'VPN-EDGE-01',
      eventType: 'Network',
      source: 'netguard-httpd',
      details: 'HTTP 200 GET /vpn/health-check from 52.96.165.130 (update.netguard-appliance.com signed heartbeat)',
      payload: { src_ip: '52.96.165.130', dest_domain: 'update.netguard-appliance.com' },
      detectionTarget: false
    },
    {
      id: 'EVT-16116',
      timestamp: '2026-12-01 08:34:41.900',
      host: 'VPN-EDGE-01',
      eventType: 'Process',
      source: 'NetGuard-Integrity',
      details: 'P1 Emergency Escalation: Unverified initrd firmware module detected alongside 214.6 MB outbound burst to ' + C2_IP,
      payload: { alert_id: 'INC-2026-16', dest_ip: C2_IP },
      detectionTarget: true
    }
  ];

  const case16 = {
    caseId: 'INC-2026-16',
    title: 'Zero-Day Edge Appliance Exploit & Firmware Backdoor',
    shortLabel: 'INC-2026-16 — Zero-Day Edge Firmware Backdoor (Absurd)',
    difficulty: 'Absurd',
    affectedAsset: 'VPN-EDGE-01 / MGMT-JUMP-01 / KMS-SRV-01 / FILE-ARCHIVE-01 / DC-01',

    emails: [
      {
        id: 'c16-mail-001',
        fromName: 'Perimeter Security Watch',
        fromEmail: 'edge-soc@meridian-logistics.eu',
        to: 'cti-desk@meridian-logistics.eu',
        date: '2026-12-01 08:27',
        dateHeader: 'Tue, 01 Dec 2026 08:27:00 +0000',
        subject: '[P1 ESCALATION] Firmware Checksum Drift & Anomalous POST on VPN-EDGE-01',
        snippet: 'NetGuard edge VPN appliance reported an unsigned initrd firmware patch (/boot/initrd/libfw_shim.so)...',
        escalated: true,
        attachments: [
          {
            name: 'libfw_shim.so (memory-extracted sample)',
            size: '198 KB',
            sha256: IMPLANT_SHA256
          }
        ],
        body:
          'CTI Desk,\n\n' +
          'Our perimeter NetGuard SSL-VPN appliance `VPN-EDGE-01` (`203.0.113.5` / `10.42.50.1`) tripped a firmware integrity drift alarm after an anomalous pre-auth HTTP POST request.\n\n' +
          'Memory extraction recovered `/boot/initrd/libfw_shim.so` (SHA-256: `' + IMPLANT_SHA256 + '`).\n\n' +
          'This looks like a zero-day appliance exploit (`CVE-2026-41190`). Please dissect the implant (`strings` / Sandbox / 3-layer Decoder), trace its covert proxy tunnel into the internal management VLAN, attribute the APT group behind it, and deliver a zero-FP Sigma or YARA detection rule.\n\n' +
          '— Perimeter Security Watch',
        rawSource:
          'From: Perimeter Security Watch <edge-soc@meridian-logistics.eu>\n' +
          'To: cti-desk@meridian-logistics.eu\n' +
          'Date: Tue, 01 Dec 2026 08:27:00 +0000\n' +
          'Subject: [P1 ESCALATION] Firmware Checksum Drift & Anomalous POST on VPN-EDGE-01\n' +
          'X-Meridian-Ticket: INC-2026-16\n' +
          'X-Artifact-SHA256: ' + IMPLANT_SHA256
      },
      {
        id: 'c16-mail-002',
        fromName: 'Core Infrastructure Ops',
        fromEmail: 'core-ops@meridian-logistics.eu',
        to: 'soc-team@meridian-logistics.eu',
        date: '2026-12-01 07:00',
        dateHeader: 'Tue, 01 Dec 2026 07:00:00 +0000',
        subject: 'Authorized Baselines: NetGuard OTA Heartbeat, KMS Rotate & Archive Sync',
        snippet: 'For Sigma/YARA tuning: update.netguard-appliance.com (52.96.165.130), svc-kms-rotate, and svc-archive-sync are benign...',
        escalated: false,
        attachments: [],
        body:
          'SOC Team,\n\n' +
          'Authorized baselines running across our edge and core hosts today (do NOT trigger Sigma/YARA false positives on these):\n' +
          '  1. `VPN-EDGE-01`: Signed vendor heartbeat to `update.netguard-appliance.com` (`52.96.165.130`)\n' +
          '  2. `KMS-SRV-01`: `MERIDIAN\\svc-kms-rotate` scheduled HSM health checks from `10.42.10.11`\n' +
          '  3. `FILE-ARCHIVE-01`: `MERIDIAN\\svc-archive-sync` nightly `tar` jobs (`daily_20261201.tar.gz`)\n\n' +
          '— Core Infrastructure Ops',
        rawSource:
          'From: Core Infrastructure Ops <core-ops@meridian-logistics.eu>\n' +
          'To: soc-team@meridian-logistics.eu\n' +
          'Date: Tue, 01 Dec 2026 07:00:00 +0000\n' +
          'Subject: Authorized Baselines: NetGuard OTA Heartbeat, KMS Rotate & Archive Sync'
      }
    ],

    logs: buildStage1Logs(),

    stages: [
      {
        id: 'stage-2',
        label: 'Stage 2 — Core Vault & KMS Exfiltration Escalation',
        toastTitle: 'INC-2026-16 // STAGE 2 ESCALATION',
        toastBody:
          'Attacker pivoted through VPN-EDGE-01 firmware proxy into KMS-SRV-01, FILE-ARCHIVE-01 & DC-01 — 214.6 MB exfiltrated to 195.178.110.44! 12 NEW logs appended.',
        triggers: [
          { source: 'sandbox', match: IMPLANT_SHA256 },
          { source: 'sandbox', match: 'libfw_shim.so' },
          { source: 'decoder', match: C2_DOMAIN },
          { source: 'decoder', match: JARM_TAG },
          { source: 'terminal', match: 'libfw_shim.so' },
          { source: 'terminal', match: IMPLANT_SHA256 }
        ],
        logs: STAGE2_LOGS,
        emails: [
          {
            id: 'c16-mail-003',
            fromName: 'Emergency IR Bridge',
            fromEmail: 'ir-bridge@meridian-logistics.eu',
            to: 'cti-desk@meridian-logistics.eu',
            date: '2026-12-01 08:34',
            dateHeader: 'Tue, 01 Dec 2026 08:34:45 +0000',
            subject: '[URGENT — STAGE 2] KMS Root Key Export & 214.6 MB Exfil via VPN-EDGE-01',
            snippet: 'The firmware backdoor just proxied live operator commands into KMS-SRV-01, FILE-ARCHIVE-01, and DC-01...',
            escalated: true,
            attachments: [],
            body:
              'URGENT ESCALATION — STAGE 2:\n\n' +
              'While dissecting libfw_shim.so, the adversary used the active firmware SOCKS relay to hit our crown-jewel servers:\n' +
              '  - KMS-SRV-01: Master TLS root signing key exported\n' +
              '  - FILE-ARCHIVE-01: `/tmp/.fw_vault_q4.bin` archived & staged\n' +
              '  - DC-01: EID 4662 replication probe\n' +
              '  - VPN-EDGE-01: 214.6 MB POSTed to `edge-ota-update.net` (`195.178.110.44`) with `X-Edge-JARM: OBSIDIAN-JARM-992F`\n\n' +
              '12 NEW events have been appended to LogViewer. Finish attribution and deliver a validated zero-FP Sigma/YARA rule immediately.',
            rawSource:
              'From: Emergency IR Bridge <ir-bridge@meridian-logistics.eu>\n' +
              'To: cti-desk@meridian-logistics.eu\n' +
              'Date: Tue, 01 Dec 2026 08:34:45 +0000\n' +
              'Subject: [URGENT — STAGE 2] KMS Root Key Export & 214.6 MB Exfil via VPN-EDGE-01'
          }
        ],
        teamchat: [
          {
            channelId: 'inc-triage',
            author: 'SIEM Escalation Bot',
            initials: 'SB',
            role: 'Automated P1 Alert',
            kind: 'bot',
            time: '08:34',
            body:
              'STAGE 2 ESCALATION: Active operator pivot via VPN-EDGE-01 firmware relay! KMS-SRV-01 master key exported, FILE-ARCHIVE-01 staged .fw_vault_q4.bin, and 214.6 MB exfiltrated to 195.178.110.44 (edge-ota-update.net). 12 NEW logs appended to LogViewer.'
          },
          {
            channelId: 'dm-marek',
            author: 'Marek Novák',
            initials: 'MN',
            role: 'Lead CTI Analyst',
            kind: 'mentor',
            time: '08:35',
            body:
              'The adversary just went hands-on-keyboard through the firmware proxy. Check the NEW logs in LogViewer and inspect the custom `X-Edge-JARM: OBSIDIAN-JARM-992F` banner with `curl -I` / Shodan, then pivot into Code / Paste Search and Threat Forum to attribute the APT group behind CVE-2026-41190.'
          }
        ]
      }
    ],

    osint: {
      hq: { label: 'Meridian HQ (Frankfurt, DE)', lat: 50.1109, lon: 8.6821 },

      virustotal: {
        [IMPLANT_SHA256]: {
          indicator: IMPLANT_SHA256,
          type: 'File (ELF Shared Object — Firmware Shim)',
          label: 'APT.ObsidianLotus.FwShim (CVE-2026-41190)',
          verdict: 'malicious',
          detections: 46,
          totalEngines: 72,
          tags: ['firmware-backdoor', 'initrd-patch', 'socks-proxy', 'zero-day'],
          metadata: {
            'File Name': 'libfw_shim.so',
            'Target Appliance': 'NetGuard SSL-VPN (CVE-2026-41190)',
            'Persistence': 'Patched directly into /boot/initrd/ firmware image',
            'Config Encoding': 'Base64 -> Hex -> XOR (0x6D)'
          },
          vendors: [
            { engine: 'Mandiant Threat Intel', result: 'APT52.ObsidianLotus.EdgeShim' },
            { engine: 'CrowdStrike', result: 'Linux.Firmware.Backdoor.Obsidian' },
            { engine: 'ESET-NOD32', result: 'Linux/Rootkit.FwShim.A' }
          ]
        },
        [C2_DOMAIN]: {
          indicator: C2_DOMAIN,
          type: 'Domain',
          label: 'OBSIDIAN LOTUS Edge Firmware C2 Domain',
          verdict: 'malicious',
          detections: 33,
          totalEngines: 92,
          tags: ['apt-c2', 'zero-day-campaign', 'obsidian-lotus'],
          metadata: {
            'Resolved IP': C2_IP,
            'Registered': '2026-11-21 UTC',
            'Custom Banner': 'envoy/1.29-custom · X-Edge-JARM: ' + JARM_TAG
          },
          vendors: [
            { engine: 'Mandiant Threat Intel', result: 'APT-52 / OBSIDIAN LOTUS C2' },
            { engine: 'Proofpoint ET', result: 'ET MALWARE CVE-2026-41190 Exfil Endpoint' }
          ]
        },
        [C2_IP]: {
          indicator: C2_IP,
          type: 'IPv4 Address',
          label: 'OBSIDIAN LOTUS Primary Exploit & Exfil C2 (Zurich Relay)',
          verdict: 'malicious',
          detections: 36,
          totalEngines: 92,
          tags: ['apt-52', 'zero-day-exploit', 'obsidian-jarm'],
          metadata: {
            'ASN / Org': 'AS208742 Helvetia Cloud Transit AG (CH)',
            'Domain': C2_DOMAIN,
            'JARM Tag': JARM_TAG
          },
          vendors: [
            { engine: 'CrowdStrike', result: 'OBSIDIAN LOTUS Operational Relay Box' }
          ]
        },
        '52.96.165.130': {
          indicator: '52.96.165.130',
          type: 'IPv4 Address',
          label: 'NetGuard Official Vendor OTA Cloud (Benign)',
          verdict: 'clean',
          detections: 0,
          totalEngines: 92,
          tags: ['vendor-ota', 'benign'],
          metadata: { 'ASN / Org': 'AS8075 Microsoft Azure / NetGuard Cloud' },
          vendors: []
        }
      },

      whois: {
        [C2_DOMAIN]: {
          query: C2_DOMAIN,
          objectType: 'Domain',
          registrar: 'Njalla Privacy Domains AB',
          created: '2026-11-21 03:45:10 UTC (10 days ago)',
          updated: '2026-11-21 04:00:00 UTC',
          expires: '2027-11-21 03:45:10 UTC',
          registrantOrg: 'REDACTED FOR PRIVACY',
          registrantCountry: 'SE',
          status: ['clientTransferProhibited'],
          nameServers: ['ns1.helvetia-dns.ch', 'ns2.helvetia-dns.ch'],
          abuseEmail: 'abuse@njal.la'
        },
        [C2_IP]: {
          query: C2_IP,
          objectType: 'IPv4 Netblock',
          registrar: 'RIPE NCC',
          created: '2023-01-19 UTC',
          updated: '2026-11-21 UTC',
          expires: 'N/A (Allocated Netblock)',
          registrantOrg: 'Helvetia Cloud Transit AG',
          registrantCountry: 'CH',
          asn: 'AS208742',
          cidr: '195.178.110.0/24',
          status: ['ASSIGNED PA'],
          nameServers: ['ns1.helvetia-dns.ch'],
          abuseEmail: 'abuse@helvetia-cloud.ch'
        }
      },

      shodanAliases: {
        [C2_DOMAIN]: C2_IP
      },

      shodan: {
        [C2_IP]: {
          ip: C2_IP,
          hostnames: [C2_DOMAIN],
          org: 'Helvetia Cloud Transit AG',
          isp: 'Helvetia Dedicated VPS',
          asn: 'AS208742',
          country: 'Switzerland (Zurich)',
          lastSeen: '2026-12-01 08:02 UTC',
          services: [
            {
              port: 443,
              proto: 'TCP/HTTPS',
              product: 'envoy/1.29-custom',
              banner:
                'HTTP/1.1 200 OK\nServer: envoy/1.29-custom\nX-Edge-JARM: ' + JARM_TAG + '\nTLS-CN: ' + C2_DOMAIN + '\nCache-Control: no-store'
            }
          ]
        }
      },

      geoip: {
        [C2_IP]: {
          ip: C2_IP,
          city: 'Zurich',
          country: 'Switzerland',
          lat: 47.3769,
          lon: 8.5417,
          asn: 'AS208742',
          org: 'Helvetia Cloud Transit AG',
          verdict: 'malicious',
          context: 'OBSIDIAN LOTUS operational relay box exploiting CVE-2026-41190 on VPN-EDGE-01 & receiving 214.6 MB exfil.'
        },
        '52.96.165.130': {
          ip: '52.96.165.130',
          city: 'London',
          country: 'United Kingdom',
          lat: 51.5074,
          lon: -0.1278,
          asn: 'AS8075',
          org: 'NetGuard Official OTA Cloud',
          verdict: 'clean',
          context: 'Authorized signed vendor health-check endpoint.'
        },
        '89.176.42.19': {
          ip: '89.176.42.19',
          city: 'Prague',
          country: 'Czechia',
          lat: 50.0755,
          lon: 14.4378,
          asn: 'AS6830',
          org: 'Vodafone CZ (Meridian Corporate VPN User)',
          verdict: 'clean',
          context: 'Legitimate employee VPN session.'
        },
        '104.18.26.120': {
          ip: '104.18.26.120',
          city: 'Amsterdam',
          country: 'Netherlands',
          lat: 52.3676,
          lon: 4.9041,
          asn: 'AS13335',
          org: 'Cloudflare Inc.',
          verdict: 'clean',
          context: 'Benign vendor advisory feed CDN.'
        }
      },

      codePaste: [
        {
          id: 'cp-1601',
          platform: 'Private Exploit Repo Leak (GitHub Gist Cache)',
          title: 'netguard_cert_sync_0day.py — v_korolev_0day',
          author: 'v_korolev_0day (alias: obsidian_zero)',
          date: '2026-11-24',
          repo: 'v_korolev_0day/edge-initrd-kit',
          keywords: [JARM_TAG, 'CVE-2026-41190', 'v_korolev_0day', 'obsidian_zero', 'libfw_shim.so', C2_DOMAIN],
          snippet:
            '# CVE-2026-41190 NetGuard /dana-ws/api/v2/cert_sync pre-auth RCE + initrd persistence\n' +
            '# Author: v_korolev_0day (obsidian_zero) — OBSIDIAN LOTUS Edge Ops\n' +
            'JARM_HEADER = "X-Edge-JARM: ' + JARM_TAG + '"\n' +
            'IMPLANT_PATH = "/boot/initrd/libfw_shim.so"\n' +
            'CFG_ENC = "Base64(Hex(XOR(cfg, 0x6D)))"\n' +
            'C2_ENDPOINT = "https://' + C2_DOMAIN + '/api/v4/firmware"'
        }
      ],

      threatForum: [
        {
          handle: 'obsidian_zero',
          aliases: ['OBSIDIAN LOTUS', 'APT-52', 'UNC-9402', 'v_korolev_0day'],
          forum: 'ZeroDayExchange / Private APT Syndicate',
          role: 'Zero-Day Edge Appliance Exploit Developer (OBSIDIAN LOTUS / APT-52)',
          registered: '2021-11-08',
          reputation: 'Tier-1 State-Nexus Espionage Cluster',
          summary:
            'Lead exploit developer for OBSIDIAN LOTUS (APT-52), specializing in zero-day vulnerabilities in perimeter SSL-VPN appliances, persistent initrd firmware implants (`libfw_shim.so`), and operational relay boxes tagged with `OBSIDIAN-JARM-992F`.',
          keywords: ['obsidian lotus', 'apt-52', 'obsidian_zero', 'v_korolev_0day', JARM_TAG, 'CVE-2026-41190', C2_DOMAIN, C2_IP],
          linkedInfra: [
            { value: C2_DOMAIN, type: 'domain', label: 'Firmware C2 Domain' },
            { value: C2_IP, type: 'ipv4', label: 'Zurich ORB Relay' }
          ],
          posts: [
            {
              title: 'RE: NetGuard /cert_sync pre-auth chain (CVE-2026-41190) deployment notes',
              board: 'Zero-Day & Edge Implants',
              date: '2026-11-25',
              body:
                'Confirmed clean initrd patching via libfw_shim.so — survives reboot and bridges straight into internal management VLANs without triggering standard EDR. Envoy C2 relays live on edge-ota-update.net (tag OBSIDIAN-JARM-992F).'
            }
          ]
        }
      ],

      sandbox: {
        [IMPLANT_SHA256]: {
          filename: 'libfw_shim.so',
          sha256: IMPLANT_SHA256,
          fileType: 'ELF 64-bit Shared Object (Embedded Linux Appliance Firmware Shim)',
          size: '198 KB',
          verdict: 'malicious',
          score: 99,
          threatLabel: 'OBSIDIAN LOTUS / APT-52 Persistent Edge Firmware Backdoor',
          environment: 'NetGuard Appliance QEMU Linux 5.15 Sandbox',
          processTree: [
            { depth: 0, name: 'netguard-httpd', pid: '1102', cmdline: 'POST /dana-ws/api/v2/cert_sync?node=../../bin/sh (CVE-2026-41190)' },
            { depth: 1, name: 'fw_flash_util', pid: '1488', cmdline: 'fw_flash_util --patch-initrd /boot/initrd/libfw_shim.so' },
            { depth: 2, name: 'libfw_shim.so', pid: '1512', cmdline: '/boot/initrd/libfw_shim.so --socks-bridge 10.42.10.11:8443' }
          ],
          networkActivity: [
            { type: 'HTTPS C2', dest: 'https://' + C2_DOMAIN + '/api/v4/firmware (' + C2_IP + ':443)', details: 'Custom Envoy server returns X-Edge-JARM: ' + JARM_TAG },
            { type: 'Internal Proxy', dest: 'MGMT-JUMP-01 (10.42.10.11:8443)', details: 'Bridges external APT operator directly into internal management VLAN' }
          ],
          persistence: [
            { kind: 'Firmware / Initrd Patch', path: '/boot/initrd/libfw_shim.so', value: 'Embedded into appliance boot image; survives factory reboot' }
          ],
          strings: [
            '--- [EMBEDDED FIRMWARE CONFIG — DECODE: From Base64 -> From Hex -> XOR 0x6D] ---',
            'CFG_DECODE=Base64->Hex->XOR(0x6D)',
            'CFG_BLOB=' + ENCODED_FW_CFG,
            'CVE-2026-41190',
            '/boot/initrd/libfw_shim.so',
            'X-Edge-JARM: ' + JARM_TAG
          ]
        }
      },

      strings: {
        'libfw_shim.so': {
          name: 'libfw_shim.so (/boot/initrd/libfw_shim.so)',
          lines: [
            '--- [SECTION .rodata — FIRMWARE SHIM CONFIG] ---',
            'CVE-2026-41190',
            'CFG_DECODE_ORDER=Base64->Hex->XOR',
            'CFG_XOR_KEY=0x6D',
            ENCODED_FW_CFG,
            '/boot/initrd/libfw_shim.so',
            'X-Edge-JARM: ' + JARM_TAG
          ]
        },
        [IMPLANT_SHA256]: {
          name: 'libfw_shim.so (' + IMPLANT_SHA256.slice(0, 12) + '...)',
          lines: [
            'CVE-2026-41190',
            'CFG_DECODE_ORDER=Base64->Hex->XOR',
            'CFG_XOR_KEY=0x6D',
            ENCODED_FW_CFG,
            'X-Edge-JARM: ' + JARM_TAG
          ]
        }
      },

      httpHeaders: {
        ['https://' + C2_DOMAIN + '/api/v4/firmware']: [
          'HTTP/1.1 200 OK',
          'Date: Tue, 01 Dec 2026 08:36:12 GMT',
          'Server: envoy/1.29-custom',
          'X-Edge-JARM: ' + JARM_TAG,
          'Content-Type: application/octet-stream',
          'Cache-Control: no-store'
        ],
        [C2_DOMAIN]: [
          'HTTP/1.1 200 OK',
          'Server: envoy/1.29-custom',
          'X-Edge-JARM: ' + JARM_TAG
        ]
      },

      dns: {
        [C2_DOMAIN]: {
          A: [C2_DOMAIN + '. 60 IN A ' + C2_IP],
          NS: [C2_DOMAIN + '. 300 IN NS ns1.helvetia-dns.ch.']
        }
      }
    },

    teamchat: {
      triageChannelName: 'inc-2026-16-triage',
      triageTopic: 'P1 Zero-Day Edge Exploit & Firmware Backdoor · 5 Hosts · Sigma/YARA Required',
      triageMessages: [
        {
          author: 'Perimeter Security Watch',
          initials: 'PS',
          role: 'SOC Alert',
          kind: 'bot',
          time: '08:27',
          body:
            'Absurd Incident Opened (INC-2026-16): Firmware drift detected on VPN-EDGE-01 (/boot/initrd/libfw_shim.so) with covert internal proxying toward MGMT-JUMP-01. Dissect the implant, attribute the APT group, and deliver a zero-FP detection rule.'
        }
      ],
      dmMessages: [
        {
          author: 'Marek Novák',
          initials: 'MN',
          role: 'Lead CTI Analyst',
          kind: 'mentor',
          time: '08:28',
          body:
            'This is an apex zero-day edge appliance case (Absurd tier). Hunt the pre-auth exploit on VPN-EDGE-01, run `strings libfw_shim.so` (or detonate its SHA-256 in Malware Sandbox), decode the 3-layer `Base64 -> Hex -> XOR(0x6D)` config in Decoder, pivot on the JARM header tag via `curl -I` / Code-Paste / Threat Forum, and validate a 0-FP Sigma or YARA rule in CaseNotes.'
        }
      ],
      hints: [
        {
          id: 'h16-1',
          question: 'How do I extract and decode the firmware implant configuration?',
          reply:
            'Run `strings libfw_shim.so` in Terminal (or inspect its SHA-256 in Malware Sandbox). Copy the `CFG_BLOB` into **Decoder** and chain `From Base64` -> `From Hex` -> `XOR` with key `0x6D` (Hex).'
        },
        {
          id: 'h16-2',
          question: 'How do I attribute the APT group behind CVE-2026-41190?',
          reply:
            'Run `curl -I https://edge-ota-update.net/api/v4/firmware` or check `195.178.110.44` in Shodan to spot `X-Edge-JARM: OBSIDIAN-JARM-992F`, then search that tag in **Code / Paste Search** and pivot the leaked handle (`obsidian_zero`) in **Threat Forum**.'
        },
        {
          id: 'h16-3',
          question: 'How do I avoid False Positives in my Sigma/YARA rule?',
          reply:
            'Review the Core Infrastructure Ops email in Mail Client. Avoid matching generic terms like `tar`, `sshd`, or `netguard-httpd` alone — anchor your rule to specific malicious markers (`libfw_shim.so`, `CVE-2026-41190`, `OBSIDIAN-JARM-992F`, `.fw_vault_q4.bin`, `195.178.110.44`).'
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
          key: 'exploitedEdge',
          label: 'Exploited Edge Host / CVE Vector',
          hint: 'Compromised appliance (VPN-EDGE-01) or zero-day CVE ID',
          placeholder: 'e.g. VPN-EDGE-01 / CVE-2026-41190',
          stixType: 'host'
        },
        {
          key: 'implantHash',
          label: 'Firmware Implant SHA-256',
          hint: 'Hash of /boot/initrd/libfw_shim.so',
          placeholder: '64-character hex SHA-256 hash',
          stixType: 'sha256'
        },
        {
          key: 'c2Infra',
          label: 'Decoded C2 Domain or IP Address',
          hint: 'Extracted via Base64 -> Hex -> XOR(0x6D) in Decoder',
          placeholder: 'e.g. edge-ota-update.net or 195.178.x.x',
          stixType: 'domain'
        },
        {
          key: 'threatActor',
          label: 'Attributed Threat Actor',
          hint: 'APT group behind the zero-day firmware campaign',
          placeholder: 'e.g. APT group name or operator handle',
          stixType: 'threat_actor'
        },
        {
          key: 'opsecMarker',
          label: 'Attribution Banner Tag / Exploit Handle',
          hint: 'Custom HTTP JARM tag or leaked exploit-dev handle',
          placeholder: 'e.g. OBSIDIAN-JARM-... or handle',
          stixType: 'artifact'
        }
      ],
      mitreOptions: [
        { id: 'T1190', name: 'Exploit Public-Facing Application', tactic: 'Initial Access', correct: true, reason: 'Pre-auth CVE-2026-41190 RCE exploited on VPN-EDGE-01 (/dana-ws/api/v2/cert_sync).' },
        { id: 'T1542', name: 'Pre-OS Boot / Firmware', tactic: 'Persistence', correct: true, reason: 'Backdoor /boot/initrd/libfw_shim.so patched directly into appliance initrd firmware image.' },
        { id: 'T1090', name: 'Proxy', tactic: 'Command and Control', correct: true, reason: 'Firmware implant opened a covert SOCKS/TLS relay bridging C2 into MGMT-JUMP-01 and internal VLANs.' },
        { id: 'T1027', name: 'Obfuscated Files or Information', tactic: 'Defense Evasion', correct: true, reason: 'Implant embedded a 3-layer Base64 -> Hex -> XOR(0x6D) C2 configuration.' },
        { id: 'T1041', name: 'Exfiltration Over C2 Channel', tactic: 'Exfiltration', correct: true, reason: '214.6 MB KMS keys & executive archives POSTed to edge-ota-update.net (195.178.110.44).' },
        { id: 'T1566.001', name: 'Spearphishing Attachment', tactic: 'Initial Access', correct: false, reason: 'Distractor: Initial access was a perimeter zero-day exploit, not phishing.' },
        { id: 'T1496', name: 'Resource Hijacking', tactic: 'Impact', correct: false, reason: 'Distractor: No cryptomining occurred.' }
      ],
      detectionChallenge: {
        prompt:
          'Author a Sigma (YAML) or YARA detection rule catching OBSIDIAN LOTUS\'s zero-day exploit, firmware implant, or C2/exfiltration events (minimum 4 True Positives) with strictly 0 False Positives across the 100+ benign corporate logs.',
        minTruePositives: 4,
        sigmaStarter:
          'title: INC-2026-16 OBSIDIAN LOTUS Edge Firmware Backdoor Detection\ndetection:\n  selection_fw:\n    CommandLine|contains:\n      - \'replace_with_implant_or_cve\'\n  selection_c2:\n    DestinationIp:\n      - \'replace_with_c2_ip\'\n  condition: selection_fw or selection_c2',
        yaraStarter:
          'rule OBSIDIAN_LOTUS_Edge_Backdoor {\n  strings:\n    $a = "replace_with_implant_name" nocase\n    $b = "replace_with_jarm_tag" nocase\n  condition:\n    any of them\n}'
      },
      evaluate: function (draft, normalize, normalizePayload) {
        const items = [];

        const edge = normalizePayload(draft.exploitedEdge || '');
        if (edge.indexOf('vpn-edge-01') !== -1 || edge.indexOf('cve-2026-41190') !== -1 || edge.indexOf('cert_sync') !== -1) {
          items.push({ label: 'Exploited Edge Host / CVE', status: 'pass', detail: 'Confirmed. VPN-EDGE-01 was compromised via pre-auth CVE-2026-41190 (/dana-ws/api/v2/cert_sync).' });
        } else {
          items.push({ label: 'Exploited Edge Host / CVE', status: 'miss', detail: 'Identify VPN-EDGE-01 or the exploited zero-day vector (CVE-2026-41190).' });
        }

        const hash = String(draft.implantHash || '').trim().toLowerCase().replace(/^sha-?256:\s*/i, '');
        if (hash === IMPLANT_SHA256) {
          items.push({ label: 'Firmware Implant SHA-256', status: 'pass', detail: 'Confirmed. Matches /boot/initrd/libfw_shim.so verified in Mail Client, VirusTotal, and Malware Sandbox.' });
        } else {
          items.push({ label: 'Firmware Implant SHA-256', status: 'miss', detail: 'Copy the 64-character SHA-256 hash of /boot/initrd/libfw_shim.so.' });
        }

        const c2Norm = normalize(draft.c2Infra || '');
        const c2Raw = normalizePayload(draft.c2Infra || '');
        if (c2Norm === C2_DOMAIN || c2Norm === C2_IP || c2Raw.indexOf(C2_DOMAIN) !== -1 || c2Raw.indexOf(C2_IP) !== -1) {
          items.push({ label: 'Decoded C2 Domain / IP', status: 'pass', detail: 'Confirmed. edge-ota-update.net (195.178.110.44, Zurich ORB) confirmed from 3-layer decoded config.' });
        } else {
          items.push({ label: 'Decoded C2 Domain / IP', status: 'miss', detail: 'Decode CFG_BLOB in Decoder (From Base64 -> From Hex -> XOR 0x6D) to extract edge-ota-update.net / 195.178.110.44.' });
        }

        const act = String(draft.threatActor || '').trim().toLowerCase();
        if (act.indexOf('obsidian lotus') !== -1 || act.indexOf('obsidianlotus') !== -1 || act.indexOf('apt-52') !== -1 || act.indexOf('apt52') !== -1 || act.indexOf('obsidian_zero') !== -1 || act.indexOf('unc-9402') !== -1) {
          items.push({ label: 'Attributed Threat Actor', status: 'pass', detail: 'Confirmed. OBSIDIAN LOTUS (APT-52 / obsidian_zero) is behind the CVE-2026-41190 firmware campaign.' });
        } else {
          items.push({ label: 'Attributed Threat Actor', status: 'miss', detail: 'Pivot on X-Edge-JARM in Code / Paste Search and Threat Forum to attribute the APT group.' });
        }

        const op = String(draft.opsecMarker || '').trim().toLowerCase();
        if (op.indexOf('obsidian-jarm-992f') !== -1 || op.indexOf('v_korolev_0day') !== -1 || op.indexOf('obsidian_zero') !== -1) {
          items.push({ label: 'Attribution Banner / Handle', status: 'pass', detail: 'Confirmed. X-Edge-JARM (OBSIDIAN-JARM-992F) / v_korolev_0day linked the infrastructure to OBSIDIAN LOTUS.' });
        } else {
          items.push({ label: 'Attribution Banner / Handle', status: 'miss', detail: 'Identify the custom HTTP header tag (OBSIDIAN-JARM-992F) or leaked exploit-dev handle (v_korolev_0day).' });
        }

        return items;
      }
    }
  };

  CTIOS.registerCase(case16);
})(window);
