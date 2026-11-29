/* ==========================================================================
   SENTINEL OS // Case Dataset: INC-2026-15 (Absurd)
   APT Intrusion & False Flag Operation
   Multi-Stage Dynamic Incident, 100+ Logs across 5 Hosts, 3-Layer Payload,
   False Flag Attribution & Detection Engineering (Sigma / YARA)
   ========================================================================== */

(function (global) {
  'use strict';

  const CTIOS = global.CTIOS;
  if (!CTIOS || typeof CTIOS.registerCase !== 'function') return;

  const IMPLANT_SHA256 =
    '9f4c2a18e7b30d56c41a8e2f90b7d3c1e5a48291f6c0d3b7a2e9418c5f0b6d12';

  // Exact 3-layer payload:
  // Plaintext: c2=https://telemetry-edge.nordic-transit.org/v3/sync|ip=194.26.135.88|banner=X-Build-Tag:kestrel-91a4|task=EdgeTelemetrySync
  // Encoded via: XOR(0x3C) -> Hex -> Base64
  // Decode in CyberChef Lite: From Base64 -> From Hex -> XOR (0x3C)
  const ENCODED_CFG_BLOB =
    'NWYwZTAxNTQ0ODQ4NGM0ZjA2MTMxMzQ4NTk1MDU5NTE1OTQ4NGU0NTExNTk1ODViNTkxMjUyNTM0ZTU4NTU1ZjExNDg0ZTVkNTI0ZjU1NDgxMjUzNGU1YjEzNGEwZjEzNGY0NTUyNWY0MDU1NGMwMTBkMDUwODEyMGUwYTEyMGQwZjA5MTIwNDA0NDA1ZTVkNTI1MjU5NGUwMTY0MTE3ZTQ5NTU1MDU4MTE2ODVkNWIwNjU3NTk0ZjQ4NGU1OTUwMTEwNTBkNWQwODQwNDg1ZDRmNTcwMTc5NTg1YjU5Njg1OTUwNTk1MTU5NDg0ZTQ1NmY0NTUyNWY=';

  /* ------------------------------------------------------------------------
     Helper: Generate Realistic Background Noise + Chronological Interleave
     ------------------------------------------------------------------------ */
  function buildStage1Logs() {
    const noiseTemplates = [
      { host: 'EDGE-FW-01', eventType: 'Network', source: 'pan-fw', details: 'ALLOW TCP 10.42.12.40:51204 -> 52.96.165.130:443 (outlook.office365.com, TLS 1.3, 18.4 KB)', payload: { src_ip: '10.42.12.40', dest_ip: '52.96.165.130', dest_domain: 'outlook.office365.com', action: 'ALLOW', bytes_out: 18841 } },
      { host: 'MAIL-GW-01', eventType: 'Network', source: 'postfix-smtpd', details: 'Inbound TLS mail delivered: from=dispatch@eu-api.dhl.com to=ops@meridian-logistics.eu (SPF=PASS, DKIM=PASS)', payload: { src_ip: '195.84.160.22', dest_domain: 'meridian-logistics.eu', spf: 'PASS', dkim: 'PASS' } },
      { host: 'EXEC-WKSTN-01', eventType: 'Process', source: 'MicrosoftEdgeUpdate.exe', details: 'Scheduled task MicrosoftEdgeUpdateTaskMachineCore executed signed C:\\Program Files (x86)\\Microsoft\\EdgeUpdate\\MicrosoftEdgeUpdate.exe /ua /installsource scheduler', payload: { win_event_id: 4688, user: 'NT AUTHORITY\\SYSTEM', process_name: 'MicrosoftEdgeUpdate.exe', command_line: 'MicrosoftEdgeUpdate.exe /ua /installsource scheduler', signed: true } },
      { host: 'APP-SRV-09', eventType: 'Process', source: 'w3wp.exe', details: 'IIS worker pool MeridianERP-AppPool recycled cleanly (scheduled health interval, 0 errors)', payload: { win_event_id: 4688, user: 'MERIDIAN\\svc-erp-sync', process_name: 'w3wp.exe', command_line: 'w3wp.exe -ap MeridianERP-AppPool' } },
      { host: 'DC-01', eventType: 'Auth', source: 'Security-Auditing', details: 'EID 4768 Kerberos TGT issued for MERIDIAN\\svc-monitor from 10.42.10.22 (AES256-CTS-HMAC-SHA1)', payload: { win_event_id: 4768, user: 'MERIDIAN\\svc-monitor', src_ip: '10.42.10.22', encryption: '0x12' } },
      { host: 'EDGE-FW-01', eventType: 'DNS', source: 'unbound-dns', details: 'Query A cdn.cloudflare.net from 10.42.20.9 -> 104.18.26.120 (TTL 300)', payload: { src_ip: '10.42.20.9', query: 'cdn.cloudflare.net', answer: '104.18.26.120' } },
      { host: 'EXEC-WKSTN-01', eventType: 'DNS', source: 'svchost.exe', details: 'Query AAAA settings-win.data.microsoft.com -> 52.96.165.130', payload: { src_ip: '10.42.12.15', query: 'settings-win.data.microsoft.com', answer: '52.96.165.130' } },
      { host: 'APP-SRV-09', eventType: 'Network', source: 'nginx-proxy', details: 'HTTPS 200 GET /api/v2/healthcheck from 10.42.10.22 (svc-monitor, 4 ms)', payload: { src_ip: '10.42.10.22', http_status: 200, url: '/api/v2/healthcheck' } },
      { host: 'DC-01', eventType: 'Process', source: 'schtasks.exe', details: 'Routine AD snapshot job MeridianADBackup triggered by MERIDIAN\\svc-backup (exit code 0)', payload: { win_event_id: 4688, user: 'MERIDIAN\\svc-backup', process_name: 'schtasks.exe', command_line: 'schtasks.exe /run /tn MeridianADBackup' } },
      { host: 'MAIL-GW-01', eventType: 'Network', source: 'amavisd', details: 'Clean MIME scan passed for invoice_2026_11.pdf from billing@nordport-shipping.eu (score 0.1)', payload: { src_ip: '195.84.160.22', domain: 'nordport-shipping.eu', verdict: 'CLEAN' } },
      { host: 'EXEC-WKSTN-01', eventType: 'Process', source: 'rundll32.exe', details: 'Signed Windows shell call: rundll32.exe shell32.dll,Control_RunDLL timedate.cpl (user MERIDIAN\\e.richter)', payload: { win_event_id: 4688, user: 'MERIDIAN\\e.richter', process_name: 'rundll32.exe', command_line: 'rundll32.exe shell32.dll,Control_RunDLL timedate.cpl', signed: true } },
      { host: 'EDGE-FW-01', eventType: 'Network', source: 'pan-fw', details: 'ALLOW TCP 10.42.20.9:49812 -> 185.199.108.153:443 (objects.githubusercontent.com, TLS 1.3, 42.1 KB)', payload: { src_ip: '10.42.20.9', dest_ip: '185.199.108.153', dest_domain: 'objects.githubusercontent.com', action: 'ALLOW', bytes_out: 43110 } },
      { host: 'DC-01', eventType: 'Auth', source: 'Security-Auditing', details: 'EID 4624 Type 3 SMB logon for MERIDIAN\\svc-backup from 10.42.10.25 (backup-srv-01)', payload: { win_event_id: 4624, user: 'MERIDIAN\\svc-backup', src_ip: '10.42.10.25', logon_type: 3 } },
      { host: 'APP-SRV-09', eventType: 'DNS', source: 'svchost.exe', details: 'Query A sentry.meridian-logistics.eu -> 10.42.10.18 (internal telemetry)', payload: { src_ip: '10.42.20.9', query: 'sentry.meridian-logistics.eu', answer: '10.42.10.18' } },
      { host: 'EXEC-WKSTN-01', eventType: 'Process', source: 'MsMpEng.exe', details: 'Windows Defender quick definition check completed (sig 1.419.882.0, 0 threats)', payload: { win_event_id: 4688, user: 'NT AUTHORITY\\SYSTEM', process_name: 'MsMpEng.exe', command_line: 'MsMpEng.exe -CheckUpdates' } },
      { host: 'EDGE-FW-01', eventType: 'Network', source: 'pan-fw', details: 'DENY TCP 45.155.205.91:44102 -> 203.0.113.10:22 (automated internet SSH scanner blocked)', payload: { src_ip: '45.155.205.91', dest_ip: '203.0.113.10', action: 'DENY', dest_port: 22 } }
    ];

    // Critical Stage 1 story & malicious events keyed by slot index (0..101 -> 102 logs total!)
    const pinnedEvents = {
      8: {
        timestamp: '2026-11-29 02:04:11.204',
        host: 'MAIL-GW-01',
        eventType: 'Network',
        source: 'postfix-smtpd',
        details: 'Inbound email accepted from board-advisory@eu-freight-council.org to e.richter@meridian-logistics.eu with attachment Q4_Board_Logistics_Brief.zip (SPF=SOFTFAIL, DMARC=NONE)',
        payload: {
          src_ip: '185.220.101.64',
          from: 'board-advisory@eu-freight-council.org',
          to: 'e.richter@meridian-logistics.eu',
          attachment: 'Q4_Board_Logistics_Brief.zip',
          spf: 'SOFTFAIL',
          dmarc: 'NONE'
        },
        detectionTarget: true
      },
      19: {
        timestamp: '2026-11-29 02:11:03.418',
        host: 'EXEC-WKSTN-01',
        eventType: 'Process',
        source: 'explorer.exe',
        details: 'User MERIDIAN\\e.richter extracted Q4_Board_Logistics_Brief.zip -> msedge_updater.exe + C:\\ProgramData\\Microsoft\\EdgeUpdate\\sysmon_ext.dll (SHA-256: ' + IMPLANT_SHA256 + ')',
        payload: {
          win_event_id: 4688,
          host_ip: '10.42.12.15',
          user: 'MERIDIAN\\e.richter',
          process_name: 'explorer.exe',
          command_line: 'extract Q4_Board_Logistics_Brief.zip -> C:\\ProgramData\\Microsoft\\EdgeUpdate\\sysmon_ext.dll',
          sha256: IMPLANT_SHA256
        },
        detectionTarget: true
      },
      23: {
        timestamp: '2026-11-29 02:11:19.082',
        host: 'EXEC-WKSTN-01',
        eventType: 'Process',
        source: 'msedge_updater.exe',
        details: 'DLL Side-Load Alert: Signed binary msedge_updater.exe loaded unsigned C:\\ProgramData\\Microsoft\\EdgeUpdate\\sysmon_ext.dll (SHA-256: ' + IMPLANT_SHA256 + ', PDB hint: phantom.pdb, CFG_B64_HEX_XOR_KEY=0x3C)',
        payload: {
          win_event_id: 7,
          host_ip: '10.42.12.15',
          user: 'MERIDIAN\\e.richter',
          process_name: 'msedge_updater.exe',
          image_loaded: 'C:\\ProgramData\\Microsoft\\EdgeUpdate\\sysmon_ext.dll',
          command_line: 'msedge_updater.exe --sideload C:\\ProgramData\\Microsoft\\EdgeUpdate\\sysmon_ext.dll',
          sha256: IMPLANT_SHA256,
          signed: false,
          note: 'Contains embedded .rsrc string phantom_bear_v4 and CFG_B64_HEX_XOR_KEY=0x3C'
        },
        detectionTarget: true
      },
      28: {
        timestamp: '2026-11-29 02:11:44.511',
        host: 'EXEC-WKSTN-01',
        eventType: 'DNS',
        source: 'msedge_updater.exe',
        details: 'Query A cdn-phantom-static.ru -> 91.215.85.14 (single low-interaction decoy probe, 0 bytes payload)',
        payload: {
          src_ip: '10.42.12.15',
          process_name: 'msedge_updater.exe',
          query: 'cdn-phantom-static.ru',
          answer: '91.215.85.14',
          note: 'Single GET /404 probe — matches known PHANTOM BEAR decoy IOC'
        }
      },
      31: {
        timestamp: '2026-11-29 02:11:46.109',
        host: 'EDGE-FW-01',
        eventType: 'Network',
        source: 'pan-fw',
        details: 'ALLOW TCP 10.42.12.15:52814 -> 91.215.85.14:443 (SNI: cdn-phantom-static.ru, HTTP 404, 312 bytes — connection closed immediately)',
        payload: {
          src_ip: '10.42.12.15',
          dest_ip: '91.215.85.14',
          dest_domain: 'cdn-phantom-static.ru',
          sni: 'cdn-phantom-static.ru',
          http_status: 404,
          bytes_out: 312
        }
      },
      38: {
        timestamp: '2026-11-29 02:14:08.772',
        host: 'EXEC-WKSTN-01',
        eventType: 'Process',
        source: 'schtasks.exe',
        details: 'EID 4688 Scheduled task created: schtasks.exe /create /tn "EdgeTelemetrySync" /tr "rundll32.exe C:\\ProgramData\\Microsoft\\EdgeUpdate\\sysmon_ext.dll,SyncInit" /sc minute /mo 15',
        payload: {
          win_event_id: 4688,
          host_ip: '10.42.12.15',
          user: 'MERIDIAN\\e.richter',
          process_name: 'schtasks.exe',
          parent_process: 'msedge_updater.exe',
          command_line: 'schtasks.exe /create /tn "EdgeTelemetrySync" /tr "rundll32.exe C:\\ProgramData\\Microsoft\\EdgeUpdate\\sysmon_ext.dll,SyncInit" /sc minute /mo 15',
          task_name: 'EdgeTelemetrySync'
        },
        detectionTarget: true
      },
      46: {
        timestamp: '2026-11-29 02:15:02.119',
        host: 'EXEC-WKSTN-01',
        eventType: 'DNS',
        source: 'rundll32.exe',
        details: 'Query A telemetry-edge.nordic-transit.org -> 194.26.135.88 (initiated by EdgeTelemetrySync -> sysmon_ext.dll)',
        payload: {
          src_ip: '10.42.12.15',
          process_name: 'rundll32.exe',
          query: 'telemetry-edge.nordic-transit.org',
          answer: '194.26.135.88'
        },
        detectionTarget: true
      },
      51: {
        timestamp: '2026-11-29 02:15:04.602',
        host: 'EDGE-FW-01',
        eventType: 'Network',
        source: 'pan-fw',
        details: 'ALLOW TCP 10.42.12.15:53104 -> 194.26.135.88:443 (SNI: telemetry-edge.nordic-transit.org, POST /v3/sync, response header X-Build-Tag: kestrel-91a4, 24.8 KB)',
        payload: {
          src_ip: '10.42.12.15',
          dest_ip: '194.26.135.88',
          dest_domain: 'telemetry-edge.nordic-transit.org',
          sni: 'telemetry-edge.nordic-transit.org',
          url: 'https://telemetry-edge.nordic-transit.org/v3/sync',
          response_header: 'X-Build-Tag: kestrel-91a4',
          bytes_out: 25395
        },
        detectionTarget: true
      },
      63: {
        timestamp: '2026-11-29 02:21:17.340',
        host: 'APP-SRV-09',
        eventType: 'Auth',
        source: 'Security-Auditing',
        details: 'EID 4624 Type 3 WinRM logon for MERIDIAN\\e.richter from 10.42.12.15 (EXEC-WKSTN-01 -> APP-SRV-09)',
        payload: {
          win_event_id: 4624,
          user: 'MERIDIAN\\e.richter',
          src_ip: '10.42.12.15',
          dest_ip: '10.42.20.9',
          logon_type: 3,
          protocol: 'WinRM'
        }
      },
      70: {
        timestamp: '2026-11-29 02:22:09.904',
        host: 'APP-SRV-09',
        eventType: 'Process',
        source: 'wsmprovhost.exe',
        details: 'Remote staging via WinRM: copied C:\\ProgramData\\Microsoft\\EdgeUpdate\\sysmon_ext.dll and registered scheduled task EdgeTelemetrySync',
        payload: {
          win_event_id: 4688,
          host_ip: '10.42.20.9',
          user: 'MERIDIAN\\e.richter',
          process_name: 'wsmprovhost.exe',
          command_line: 'schtasks.exe /create /tn "EdgeTelemetrySync" /tr "rundll32.exe C:\\ProgramData\\Microsoft\\EdgeUpdate\\sysmon_ext.dll,SyncInit" /sc minute /mo 10',
          sha256: IMPLANT_SHA256
        },
        detectionTarget: true
      },
      87: {
        timestamp: '2026-11-29 02:30:05.118',
        host: 'EDGE-FW-01',
        eventType: 'Network',
        source: 'pan-fw',
        details: 'ALLOW TCP 10.42.20.9:55418 -> 194.26.135.88:443 (SNI: telemetry-edge.nordic-transit.org, POST /v3/sync, X-Build-Tag: kestrel-91a4, 118.2 KB)',
        payload: {
          src_ip: '10.42.20.9',
          dest_ip: '194.26.135.88',
          dest_domain: 'telemetry-edge.nordic-transit.org',
          sni: 'telemetry-edge.nordic-transit.org',
          url: 'https://telemetry-edge.nordic-transit.org/v3/sync',
          response_header: 'X-Build-Tag: kestrel-91a4',
          bytes_out: 121036
        },
        detectionTarget: true
      }
    };

    const logs = [];
    for (let i = 0; i < 102; i += 1) {
      const evNum = 6001 + i;
      const id = 'EVT-' + evNum;
      if (pinnedEvents[i]) {
        logs.push(Object.assign({ id: id }, pinnedEvents[i]));
        continue;
      }
      const tpl = noiseTemplates[i % noiseTemplates.length];
      const totalSec = i * 22 + 5;
      const mins = Math.floor(totalSec / 60);
      const secs = totalSec % 60;
      const ms = String((i * 137) % 997).padStart(3, '0');
      const ts =
        '2026-11-29 02:' +
        String(mins).padStart(2, '0') +
        ':' +
        String(secs).padStart(2, '0') +
        '.' +
        ms;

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

  /* ------------------------------------------------------------------------
     Stage 2 Dynamically Injected Logs (12 new logs -> 114 total when unlocked)
     ------------------------------------------------------------------------ */
  const STAGE2_LOGS = [
    {
      id: 'EVT-6103',
      timestamp: '2026-11-29 02:41:08.112',
      host: 'DC-01',
      eventType: 'Auth',
      source: 'Security-Auditing',
      details: 'EID 4769 Kerberos TGS Burst: 19 service tickets requested in 3s by MERIDIAN\\svc-erp-sync from 10.42.20.9 (RC4-HMAC 0x17 downgrade)',
      payload: { win_event_id: 4769, user: 'MERIDIAN\\svc-erp-sync', src_ip: '10.42.20.9', encryption: '0x17', ticket_count: 19 },
      detectionTarget: false
    },
    {
      id: 'EVT-6104',
      timestamp: '2026-11-29 02:41:24.490',
      host: 'DC-01',
      eventType: 'Auth',
      source: 'Security-Auditing',
      details: 'EID 4662 Directory Service Replication rights accessed on DC-01 by MERIDIAN\\svc-erp-sync (10.42.20.9)',
      payload: { win_event_id: 4662, user: 'MERIDIAN\\svc-erp-sync', src_ip: '10.42.20.9', object: 'DC=meridian-logistics,DC=eu' },
      detectionTarget: false
    },
    {
      id: 'EVT-6105',
      timestamp: '2026-11-29 02:42:01.308',
      host: 'APP-SRV-09',
      eventType: 'Process',
      source: 'rundll32.exe',
      details: 'EID 4688 rundll32.exe C:\\ProgramData\\Microsoft\\EdgeUpdate\\sysmon_ext.dll,ExfilPack --out C:\\Windows\\Temp\\meridian_board_q4.dat (148.4 MB)',
      payload: {
        win_event_id: 4688,
        host_ip: '10.42.20.9',
        user: 'MERIDIAN\\svc-erp-sync',
        process_name: 'rundll32.exe',
        command_line: 'rundll32.exe C:\\ProgramData\\Microsoft\\EdgeUpdate\\sysmon_ext.dll,ExfilPack --out C:\\Windows\\Temp\\meridian_board_q4.dat',
        sha256: IMPLANT_SHA256
      },
      detectionTarget: true
    },
    {
      id: 'EVT-6106',
      timestamp: '2026-11-29 02:42:14.881',
      host: 'EDGE-FW-01',
      eventType: 'DNS',
      source: 'unbound-dns',
      details: 'Query A relay02.nordic-transit.org from 10.42.20.9 -> 185.220.101.64 (failover C2 resolution)',
      payload: { src_ip: '10.42.20.9', query: 'relay02.nordic-transit.org', answer: '185.220.101.64' },
      detectionTarget: true
    },
    {
      id: 'EVT-6107',
      timestamp: '2026-11-29 02:42:19.004',
      host: 'EDGE-FW-01',
      eventType: 'Network',
      source: 'pan-fw',
      details: 'ALERT HIGH-VOLUME EXFIL: TCP 10.42.20.9:58214 -> 194.26.135.88:443 (SNI: telemetry-edge.nordic-transit.org, POST /v3/sync, X-Build-Tag: kestrel-91a4, 148.4 MB)',
      payload: {
        src_ip: '10.42.20.9',
        dest_ip: '194.26.135.88',
        dest_domain: 'telemetry-edge.nordic-transit.org',
        sni: 'telemetry-edge.nordic-transit.org',
        url: 'https://telemetry-edge.nordic-transit.org/v3/sync',
        response_header: 'X-Build-Tag: kestrel-91a4',
        bytes_out: 155608678
      },
      detectionTarget: true
    },
    {
      id: 'EVT-6108',
      timestamp: '2026-11-29 02:42:44.619',
      host: 'EDGE-FW-01',
      eventType: 'Network',
      source: 'pan-fw',
      details: 'ALLOW TCP 10.42.20.9:58290 -> 185.220.101.64:8443 (SNI: relay02.nordic-transit.org, X-Build-Tag: kestrel-91a4, failover ack 6.4 KB)',
      payload: {
        src_ip: '10.42.20.9',
        dest_ip: '185.220.101.64',
        dest_domain: 'relay02.nordic-transit.org',
        sni: 'relay02.nordic-transit.org',
        response_header: 'X-Build-Tag: kestrel-91a4',
        bytes_out: 6553
      },
      detectionTarget: true
    },
    {
      id: 'EVT-6109',
      timestamp: '2026-11-29 02:43:02.110',
      host: 'DC-01',
      eventType: 'Process',
      source: 'schtasks.exe',
      details: 'EID 4688 Persistence Fallback on DC-01: schtasks.exe /create /tn "EdgeTelemetrySync" /tr "rundll32.exe C:\\ProgramData\\Microsoft\\EdgeUpdate\\sysmon_ext.dll,SyncInit" /ru SYSTEM',
      payload: {
        win_event_id: 4688,
        host_ip: '10.42.10.2',
        user: 'MERIDIAN\\svc-erp-sync',
        process_name: 'schtasks.exe',
        command_line: 'schtasks.exe /create /tn "EdgeTelemetrySync" /tr "rundll32.exe C:\\ProgramData\\Microsoft\\EdgeUpdate\\sysmon_ext.dll,SyncInit" /ru SYSTEM',
        task_name: 'EdgeTelemetrySync'
      },
      detectionTarget: true
    },
    {
      id: 'EVT-6110',
      timestamp: '2026-11-29 02:43:18.550',
      host: 'MAIL-GW-01',
      eventType: 'Network',
      source: 'postfix-smtpd',
      details: 'Outbound SOC alert email dispatched from fw-ops@meridian-logistics.eu to cti-desk@meridian-logistics.eu (Exfil threshold exceeded)',
      payload: { from: 'fw-ops@meridian-logistics.eu', to: 'cti-desk@meridian-logistics.eu', trigger: '148.4 MB burst' },
      detectionTarget: false
    },
    {
      id: 'EVT-6111',
      timestamp: '2026-11-29 02:43:29.204',
      host: 'EXEC-WKSTN-01',
      eventType: 'Process',
      source: 'cmd.exe',
      details: 'Self-cleanup attempt: cmd.exe /c del /f /q C:\\Users\\e.richter\\Downloads\\Q4_Board_Logistics_Brief.zip',
      payload: { win_event_id: 4688, user: 'MERIDIAN\\e.richter', process_name: 'cmd.exe', command_line: 'cmd.exe /c del /f /q C:\\Users\\e.richter\\Downloads\\Q4_Board_Logistics_Brief.zip' },
      detectionTarget: false
    },
    {
      id: 'EVT-6112',
      timestamp: '2026-11-29 02:43:41.771',
      host: 'APP-SRV-09',
      eventType: 'Process',
      source: 'cmd.exe',
      details: 'Staging archive wiped: cmd.exe /c del /f /q C:\\Windows\\Temp\\meridian_board_q4.dat',
      payload: { win_event_id: 4688, user: 'MERIDIAN\\svc-erp-sync', process_name: 'cmd.exe', command_line: 'cmd.exe /c del /f /q C:\\Windows\\Temp\\meridian_board_q4.dat' },
      detectionTarget: false
    },
    {
      id: 'EVT-6113',
      timestamp: '2026-11-29 02:44:05.012',
      host: 'EDGE-FW-01',
      eventType: 'Network',
      source: 'pan-fw',
      details: 'ALLOW TCP 10.42.10.22:51090 -> 104.18.26.120:443 (routine telemetry heartbeat to Cloudflare CDN)',
      payload: { src_ip: '10.42.10.22', dest_ip: '104.18.26.120', action: 'ALLOW' },
      detectionTarget: false
    },
    {
      id: 'EVT-6114',
      timestamp: '2026-11-29 02:44:19.440',
      host: 'DC-01',
      eventType: 'Auth',
      source: 'Security-Auditing',
      details: 'EID 4768 Routine Kerberos TGT renewal for MERIDIAN\\svc-backup from 10.42.10.25',
      payload: { win_event_id: 4768, user: 'MERIDIAN\\svc-backup', src_ip: '10.42.10.25', encryption: '0x12' },
      detectionTarget: false
    }
  ];

  const case15 = {
    caseId: 'INC-2026-15',
    title: 'APT Intrusion & False Flag Operation',
    shortLabel: 'INC-2026-15 — APT Intrusion & False Flag (Absurd)',
    difficulty: 'Absurd',
    affectedAsset: 'EDGE-FW-01 / MAIL-GW-01 / EXEC-WKSTN-01 / APP-SRV-09 / DC-01',

    emails: [
      {
        id: 'mail-601',
        fromName: 'SOC Tier-1 Watch',
        fromEmail: 'soc-t1@meridian-logistics.eu',
        to: 'cti-desk@meridian-logistics.eu',
        date: '2026-11-29 02:18',
        dateHeader: 'Sun, 29 Nov 2026 02:18:10 +0000',
        subject: '[ESCALATION] Suspected PHANTOM BEAR Loader on EXEC-WKSTN-01',
        snippet: 'EDR flagged unsigned sysmon_ext.dll side-loaded by msedge_updater.exe with phantom.pdb & cdn-phantom-static.ru...',
        escalated: true,
        attachments: [
          {
            name: 'sysmon_ext.dll (quarantined copy)',
            size: '312 KB',
            sha256: IMPLANT_SHA256
          }
        ],
        body:
          'CTI Desk,\n\n' +
          'Tier-1 EDR alerted on CFO workstation EXEC-WKSTN-01 (10.42.12.15) after Elena Richter opened Q4_Board_Logistics_Brief.zip from board-advisory@eu-freight-council.org.\n\n' +
          'Initial triage indicators:\n' +
          '  - Side-loaded DLL: C:\\ProgramData\\Microsoft\\EdgeUpdate\\sysmon_ext.dll\n' +
          '  - SHA-256: ' + IMPLANT_SHA256 + '\n' +
          '  - DNS probe observed to cdn-phantom-static.ru (91.215.85.14)\n' +
          '  - Preliminary AV tag suggests PHANTOM BEAR (UNC-4019).\n\n' +
          'Executive leadership is already asking if we should brief the board on a PHANTOM BEAR attack. Please verify attribution thoroughly before we go on record — something about the follow-on traffic on EDGE-FW-01 does not line up with PHANTOM BEAR.\n\n' +
          '— SOC Tier-1 Watch',
        rawSource:
          'From: SOC Tier-1 Watch <soc-t1@meridian-logistics.eu>\n' +
          'To: cti-desk@meridian-logistics.eu\n' +
          'Date: Sun, 29 Nov 2026 02:18:10 +0000\n' +
          'Subject: [ESCALATION] Suspected PHANTOM BEAR Loader on EXEC-WKSTN-01\n' +
          'X-Meridian-Ticket: INC-2026-15\n' +
          'X-Artifact-SHA256: ' + IMPLANT_SHA256
      },
      {
        id: 'mail-602',
        fromName: 'EU Freight Council Advisory',
        fromEmail: 'board-advisory@eu-freight-council.org',
        to: 'e.richter@meridian-logistics.eu',
        date: '2026-11-29 02:04',
        dateHeader: 'Sun, 29 Nov 2026 02:04:11 +0000',
        subject: 'CONFIDENTIAL: Q4 European Maritime Corridor Tariff Briefing',
        snippet: 'Attached please find the embargoed Q4 tariff impact model prior to Monday morning press release...',
        escalated: false,
        attachments: [
          {
            name: 'Q4_Board_Logistics_Brief.zip',
            size: '488 KB',
            sha256: IMPLANT_SHA256
          }
        ],
        body:
          'Dear Ms. Richter,\n\n' +
          'Please review the attached Q4 European Maritime Corridor tariff brief ahead of Monday\'s executive committee call. Extract the archive and launch the bundled viewer utility to decrypt the signed briefing package.\n\n' +
          'Regards,\nSecretariat — EU Freight Advisory Desk',
        rawSource:
          'Return-Path: <bounce@relay02.nordic-transit.org>\n' +
          'Received: from relay02.nordic-transit.org (185.220.101.64) by MAIL-GW-01.meridian-logistics.eu\n' +
          'Authentication-Results: spf=softfail smtp.mailfrom=eu-freight-council.org; dkim=none; dmarc=none\n' +
          'From: EU Freight Council Advisory <board-advisory@eu-freight-council.org>\n' +
          'To: e.richter@meridian-logistics.eu\n' +
          'Date: Sun, 29 Nov 2026 02:04:11 +0000\n' +
          'Subject: CONFIDENTIAL: Q4 European Maritime Corridor Tariff Briefing'
      },
      {
        id: 'mail-603',
        fromName: 'IT Platform Operations',
        fromEmail: 'platform-ops@meridian-logistics.eu',
        to: 'soc-team@meridian-logistics.eu',
        date: '2026-11-28 22:30',
        dateHeader: 'Sat, 28 Nov 2026 22:30:00 +0000',
        subject: 'Baseline Scheduled Jobs & Expected Noise Reference (Nov 29)',
        snippet: 'Reminder for SOC detection tuning: MicrosoftEdgeUpdateTaskMachineCore, MeridianADBackup, and svc-monitor...',
        escalated: false,
        attachments: [],
        body:
          'Team,\n\n' +
          'For SIEM/Sigma tuning tonight, the following recurring tasks are authorized corporate baselines across our hosts:\n' +
          '  1. EXEC-WKSTN-01: Signed MicrosoftEdgeUpdate.exe running task MicrosoftEdgeUpdateTaskMachineCore\n' +
          '  2. DC-01: MERIDIAN\\svc-backup running schtasks.exe /run /tn MeridianADBackup\n' +
          '  3. EXEC-WKSTN-01: Signed rundll32.exe shell32.dll calls from Windows Control Panel\n' +
          '  4. APP-SRV-09 / EDGE-FW-01: Routine HTTPS to outlook.office365.com (52.96.165.130), cdn.cloudflare.net (104.18.26.120), objects.githubusercontent.com (185.199.108.153), and nordport-shipping.eu (195.84.160.22).\n\n' +
          'Ensure any new Sigma/YARA rules do not fire false positives on these baselines.\n\n' +
          '— Platform Ops',
        rawSource:
          'From: IT Platform Operations <platform-ops@meridian-logistics.eu>\n' +
          'To: soc-team@meridian-logistics.eu\n' +
          'Date: Sat, 28 Nov 2026 22:30:00 +0000\n' +
          'Subject: Baseline Scheduled Jobs & Expected Noise Reference (Nov 29)'
      }
    ],

    logs: buildStage1Logs(),

    stages: [
      {
        id: 'stage-2',
        label: 'Stage 2 — Active Exfiltration Escalation',
        toastTitle: 'INC-2026-15 // STAGE 2 ESCALATION',
        toastBody:
          'Perimeter firewall caught a 148.4 MB exfiltration burst from APP-SRV-09 to 194.26.135.88 + DC-01 persistence! 12 new logs & urgent alert delivered.',
        triggers: [
          { source: 'sandbox', match: IMPLANT_SHA256 },
          { source: 'sandbox', match: 'sysmon_ext.dll' },
          { source: 'decoder', match: 'telemetry-edge.nordic-transit.org' },
          { source: 'decoder', match: 'kestrel-91a4' },
          { source: 'terminal', match: 'sysmon_ext.dll' },
          { source: 'terminal', match: IMPLANT_SHA256 }
        ],
        logs: STAGE2_LOGS,
        emails: [
          {
            id: 'mail-604',
            fromName: 'Perimeter Firewall Ops',
            fromEmail: 'fw-ops@meridian-logistics.eu',
            to: 'cti-desk@meridian-logistics.eu',
            date: '2026-11-29 02:43',
            dateHeader: 'Sun, 29 Nov 2026 02:43:18 +0000',
            subject: '[URGENT — STAGE 2] 148.4 MB Outbound Burst on EDGE-FW-01 to 194.26.135.88',
            snippet: 'APP-SRV-09 just pushed 148.4 MB over TLS to telemetry-edge.nordic-transit.org (194.26.135.88) with failover to 185.220.101.64...',
            escalated: true,
            attachments: [],
            body:
              'URGENT ESCALATION — STAGE 2:\n\n' +
              'While analyzing sysmon_ext.dll, EDGE-FW-01 tripped a P1 data-exfiltration threshold:\n' +
              '  - Source: APP-SRV-09 (10.42.20.9)\n' +
              '  - Destination: 194.26.135.88:443 (SNI: telemetry-edge.nordic-transit.org)\n' +
              '  - Volume: 148.4 MB (meridian_board_q4.dat)\n' +
              '  - Failover Relay: 185.220.101.64:8443 (relay02.nordic-transit.org)\n' +
              '  - Response Header Observed: X-Build-Tag: kestrel-91a4\n\n' +
              'DC-01 also logged a Kerberos TGS surge and new EdgeTelemetrySync scheduled task. Twelve new telemetry events have been appended to LogViewer (marked NEW). Complete attribution and deliver a validated Sigma/YARA rule ASAP.',
            rawSource:
              'From: Perimeter Firewall Ops <fw-ops@meridian-logistics.eu>\n' +
              'To: cti-desk@meridian-logistics.eu\n' +
              'Date: Sun, 29 Nov 2026 02:43:18 +0000\n' +
              'Subject: [URGENT — STAGE 2] 148.4 MB Outbound Burst on EDGE-FW-01 to 194.26.135.88'
          }
        ],
        teamchat: [
          {
            channelId: 'inc-triage',
            author: 'SIEM Escalation Bot',
            initials: 'SB',
            role: 'Automated P1 Alert',
            kind: 'bot',
            time: '02:43',
            body:
              'STAGE 2 ESCALATION: Active exfiltration detected on EDGE-FW-01! APP-SRV-09 (10.42.20.9) transferred 148.4 MB to 194.26.135.88 (telemetry-edge.nordic-transit.org) and DC-01 registered EdgeTelemetrySync. 12 NEW logs appended to LogViewer and urgent alert delivered to Mail Client.'
          },
          {
            channelId: 'dm-marek',
            author: 'Marek Novák',
            initials: 'MN',
            role: 'Lead CTI Analyst',
            kind: 'mentor',
            time: '02:43',
            body:
              'Heads up — the actor just escalated while we were dissecting sysmon_ext.dll. Check the NEW logs in LogViewer and the fresh email from Firewall Ops. Notice the HTTP response header X-Build-Tag on the real C2 server — inspect it with curl -I / Shodan and pivot in Code/Paste Search & Threat Forum to prove who is really behind the false flag.'
          }
        ]
      }
    ],

    osint: {
      hq: { label: 'Meridian HQ (Frankfurt, DE)', lat: 50.1109, lon: 8.6821 },

      virustotal: {
        [IMPLANT_SHA256]: {
          indicator: IMPLANT_SHA256,
          type: 'File (PE32+ DLL)',
          label: 'APT.IronKestrel.Loader (False Flag Decoy Embedded)',
          verdict: 'malicious',
          detections: 48,
          totalEngines: 72,
          tags: ['dll-sideload', 'false-flag-rsrc', 'msvc-2022', 'xor-config'],
          metadata: {
            'File Name': 'sysmon_ext.dll',
            'Compiler': 'MSVC 2022 x64 (NOT Go/MinGW)',
            'First Seen': '2026-11-28 19:40 UTC',
            'Analysis Note': 'Unreferenced .rsrc strings mimic PHANTOM BEAR; active .data holds Base64->Hex->XOR(0x3C) C2 config.'
          },
          vendors: [
            { engine: 'CrowdStrike Falcon', result: 'APT.IronKestrel.SideLoad.x64' },
            { engine: 'Microsoft Defender', result: 'Trojan:Win64/KestrelLoader.A' },
            { engine: 'ESET-NOD32', result: 'Win64/Agent.IronKestrel (false-flag .rsrc)' },
            { engine: 'Generic AV Heuristic', result: 'Suspected.PhantomBear.StringMatch (Unverified)' }
          ]
        },
        'cdn-phantom-static.ru': {
          indicator: 'cdn-phantom-static.ru',
          type: 'Domain',
          label: 'Legacy PHANTOM BEAR Decoy / Sinkhole',
          verdict: 'malicious',
          detections: 14,
          totalEngines: 92,
          tags: ['decoy', 'legacy-ioc', 'http-404'],
          metadata: {
            'Resolved IP': '91.215.85.14',
            'First Seen': '2024-03-11 UTC',
            'Current Status': 'Bare nginx/1.18 serving HTTP 404 (inactive since Dec 2024)',
            'CTI Note': 'Frequently abused as a false-flag probe target by unrelated actors.'
          },
          vendors: [
            { engine: 'Recorded Future', result: 'Legacy.PhantomBear.Sinkhole (Inactive)' },
            { engine: 'AlienVault OTX', result: 'Historical 2024 Decoy Endpoint' }
          ]
        },
        '91.215.85.14': {
          indicator: '91.215.85.14',
          type: 'IPv4 Address',
          label: 'Legacy Decoy Infrastructure (Moscow)',
          verdict: 'malicious',
          detections: 12,
          totalEngines: 92,
          tags: ['decoy-sinkhole', 'stale'],
          metadata: {
            'ASN / Org': 'AS49505 Selectel Hosting (RU)',
            'Hostname': 'cdn-phantom-static.ru',
            'First Seen': '2024-03-12 UTC',
            'Activity': 'Empty HTTP 404 responses only; no active C2 since late 2024'
          },
          vendors: [
            { engine: 'ThreatFox', result: 'Stale 2024 PHANTOM BEAR Decoy' }
          ]
        },
        'telemetry-edge.nordic-transit.org': {
          indicator: 'telemetry-edge.nordic-transit.org',
          type: 'Domain',
          label: 'IRON KESTREL / APT-47 Active C2',
          verdict: 'malicious',
          detections: 29,
          totalEngines: 92,
          tags: ['apt-c2', 'openresty', 'exfil-endpoint', 'kestrel-91a4'],
          metadata: {
            'Resolved IP': '194.26.135.88',
            'Registered': '2026-11-18 UTC (11 days ago)',
            'HTTP Banner': 'openresty/1.21.4 · X-Build-Tag: kestrel-91a4',
            'TLS Serial': '4E:A9:11:7C:88:02'
          },
          vendors: [
            { engine: 'Mandiant Threat Intel', result: 'APT-47 / IRON KESTREL C2' },
            { engine: 'SentinelOne', result: 'Malicious.OpenResty.Exfil' },
            { engine: 'Google Safe Browsing', result: 'Malicious C2 Endpoint' }
          ]
        },
        '194.26.135.88': {
          indicator: '194.26.135.88',
          type: 'IPv4 Address',
          label: 'IRON KESTREL Primary C2 Server',
          verdict: 'malicious',
          detections: 31,
          totalEngines: 92,
          tags: ['c2-server', 'baltcloud', 'kestrel-91a4'],
          metadata: {
            'ASN / Org': 'AS209854 BaltCloud Hosting SIA (LV)',
            'Hostname': 'telemetry-edge.nordic-transit.org',
            'First Seen': '2026-11-18 UTC',
            'HTTP Tag': 'X-Build-Tag: kestrel-91a4'
          },
          vendors: [
            { engine: 'Mandiant Threat Intel', result: 'IRON KESTREL Primary C2' },
            { engine: 'CrowdStrike', result: 'APT47.Exfil.Collector' },
            { engine: 'Proofpoint ET', result: 'ET MALWARE IRON KESTREL Sync POST' }
          ]
        },
        'relay02.nordic-transit.org': {
          indicator: 'relay02.nordic-transit.org',
          type: 'Domain',
          label: 'IRON KESTREL Failover Relay & Phishing MTA',
          verdict: 'malicious',
          detections: 21,
          totalEngines: 92,
          tags: ['c2-relay', 'phishing-sender', 'kestrel-91a4'],
          metadata: {
            'Resolved IP': '185.220.101.64',
            'Registered': '2026-11-18 UTC',
            'Shared TLS Serial': '4E:A9:11:7C:88:02',
            'Role': 'Failover C2 (8443/tcp) & Spearphishing SMTP Return-Path'
          },
          vendors: [
            { engine: 'Proofpoint', result: 'APT.Phishing.Relay.IronKestrel' },
            { engine: 'ESET', result: 'Malicious Failover Infrastructure' }
          ]
        },
        '185.220.101.64': {
          indicator: '185.220.101.64',
          type: 'IPv4 Address',
          label: 'IRON KESTREL Secondary Relay (Tallinn)',
          verdict: 'malicious',
          detections: 24,
          totalEngines: 92,
          tags: ['c2-relay', 'shared-tls-serial', 'kestrel-91a4'],
          metadata: {
            'ASN / Org': 'AS208323 EstNet Relay OU (EE)',
            'Hostname': 'relay02.nordic-transit.org',
            'Shared Cert Serial': '4E:A9:11:7C:88:02',
            'HTTP Tag': 'X-Build-Tag: kestrel-91a4'
          },
          vendors: [
            { engine: 'CrowdStrike', result: 'APT47.Failover.Relay' },
            { engine: 'Microsoft TI', result: 'Malicious SMTP + C2 Relay' }
          ]
        },
        '52.96.165.130': {
          indicator: '52.96.165.130',
          type: 'IPv4 Address',
          label: 'Microsoft 365 Exchange Online',
          verdict: 'clean',
          detections: 0,
          totalEngines: 92,
          tags: ['microsoft', 'benign'],
          metadata: {
            'ASN / Org': 'AS8075 Microsoft Corporation',
            'Category': 'Verified Corporate SaaS / Mail'
          },
          vendors: []
        },
        '104.18.26.120': {
          indicator: '104.18.26.120',
          type: 'IPv4 Address',
          label: 'Cloudflare Anycast CDN',
          verdict: 'clean',
          detections: 0,
          totalEngines: 92,
          tags: ['cloudflare', 'benign'],
          metadata: {
            'ASN / Org': 'AS13335 Cloudflare Inc.',
            'Category': 'Verified CDN Infrastructure'
          },
          vendors: []
        }
      },

      whois: {
        'telemetry-edge.nordic-transit.org': {
          query: 'telemetry-edge.nordic-transit.org (nordic-transit.org)',
          objectType: 'Domain',
          registrar: 'Njalla Privacy Domains AB',
          created: '2026-11-18 14:22:09 UTC (11 days prior to intrusion)',
          updated: '2026-11-19 09:04:12 UTC',
          expires: '2027-11-18 14:22:09 UTC',
          registrantOrg: 'REDACTED FOR PRIVACY',
          registrantCountry: 'SE',
          status: ['clientTransferProhibited'],
          nameServers: ['ns1.baltcloud-dns.lv', 'ns2.baltcloud-dns.lv'],
          abuseEmail: 'abuse@njal.la'
        },
        'nordic-transit.org': {
          query: 'nordic-transit.org',
          objectType: 'Domain',
          registrar: 'Njalla Privacy Domains AB',
          created: '2026-11-18 14:22:09 UTC (11 days prior to intrusion)',
          updated: '2026-11-19 09:04:12 UTC',
          expires: '2027-11-18 14:22:09 UTC',
          registrantOrg: 'REDACTED FOR PRIVACY',
          registrantCountry: 'SE',
          status: ['clientTransferProhibited'],
          nameServers: ['ns1.baltcloud-dns.lv', 'ns2.baltcloud-dns.lv'],
          abuseEmail: 'abuse@njal.la'
        },
        'relay02.nordic-transit.org': {
          query: 'relay02.nordic-transit.org (nordic-transit.org)',
          objectType: 'Domain',
          registrar: 'Njalla Privacy Domains AB',
          created: '2026-11-18 14:22:09 UTC (11 days prior to intrusion)',
          updated: '2026-11-19 09:04:12 UTC',
          expires: '2027-11-18 14:22:09 UTC',
          registrantOrg: 'REDACTED FOR PRIVACY',
          registrantCountry: 'SE',
          status: ['clientTransferProhibited'],
          nameServers: ['ns1.baltcloud-dns.lv', 'ns2.baltcloud-dns.lv'],
          abuseEmail: 'abuse@njal.la'
        },
        'cdn-phantom-static.ru': {
          query: 'cdn-phantom-static.ru',
          objectType: 'Domain',
          registrar: 'REG.RU LLC',
          created: '2024-03-11 08:15:00 UTC',
          updated: '2024-12-10 11:02:00 UTC',
          expires: '2027-03-11 08:15:00 UTC',
          registrantOrg: 'Private Person (Stale Decoy Registration)',
          registrantCountry: 'RU',
          status: ['REGISTERED', 'DELEGATED'],
          nameServers: ['ns1.reg.ru', 'ns2.reg.ru'],
          abuseEmail: 'abuse@reg.ru'
        },
        '194.26.135.88': {
          query: '194.26.135.88',
          objectType: 'IPv4 Netblock',
          registrar: 'RIPE NCC',
          created: '2023-05-10 UTC',
          updated: '2026-11-18 UTC',
          expires: 'N/A (Allocated Netblock)',
          registrantOrg: 'BaltCloud Hosting SIA',
          registrantCountry: 'LV',
          asn: 'AS209854',
          cidr: '194.26.135.0/24',
          status: ['ASSIGNED PA'],
          nameServers: ['ns1.baltcloud-dns.lv'],
          abuseEmail: 'abuse@baltcloud.lv'
        },
        '185.220.101.64': {
          query: '185.220.101.64',
          objectType: 'IPv4 Netblock',
          registrar: 'RIPE NCC',
          created: '2022-09-02 UTC',
          updated: '2026-11-19 UTC',
          expires: 'N/A (Allocated Netblock)',
          registrantOrg: 'EstNet Relay OU',
          registrantCountry: 'EE',
          asn: 'AS208323',
          cidr: '185.220.101.0/24',
          status: ['ASSIGNED PA'],
          nameServers: ['ns1.estnet-relay.ee'],
          abuseEmail: 'abuse@estnet-relay.ee'
        }
      },

      shodanAliases: {
        'telemetry-edge.nordic-transit.org': '194.26.135.88',
        'nordic-transit.org': '194.26.135.88',
        'relay02.nordic-transit.org': '185.220.101.64',
        'cdn-phantom-static.ru': '91.215.85.14'
      },

      shodan: {
        '194.26.135.88': {
          ip: '194.26.135.88',
          hostnames: ['telemetry-edge.nordic-transit.org'],
          org: 'BaltCloud Hosting SIA',
          isp: 'BaltCloud Transit Backbone',
          asn: 'AS209854',
          country: 'Latvia (Riga)',
          lastSeen: '2026-11-29 02:35 UTC',
          services: [
            {
              port: 443,
              proto: 'TCP/HTTPS',
              product: 'openresty/1.21.4',
              banner:
                'HTTP/1.1 200 OK\nServer: openresty/1.21.4\nX-Build-Tag: kestrel-91a4\nX-Cert-Serial: 4E:A9:11:7C:88:02\nTLS-CN: *.nordic-transit.org\nCache-Control: no-store'
            }
          ]
        },
        '185.220.101.64': {
          ip: '185.220.101.64',
          hostnames: ['relay02.nordic-transit.org'],
          org: 'EstNet Relay OU',
          isp: 'EstNet Dedicated Hosting',
          asn: 'AS208323',
          country: 'Estonia (Tallinn)',
          lastSeen: '2026-11-29 02:32 UTC',
          services: [
            {
              port: 8443,
              proto: 'TCP/HTTPS',
              product: 'openresty/1.21.4',
              banner:
                'HTTP/1.1 200 OK\nServer: openresty/1.21.4\nX-Build-Tag: kestrel-91a4\nX-Cert-Serial: 4E:A9:11:7C:88:02\nTLS-CN: *.nordic-transit.org'
            },
            {
              port: 25,
              proto: 'TCP/SMTP',
              product: 'Postfix smtpd',
              banner: '220 relay02.nordic-transit.org ESMTP Postfix'
            }
          ]
        },
        '91.215.85.14': {
          ip: '91.215.85.14',
          hostnames: ['cdn-phantom-static.ru'],
          org: 'Selectel Hosting',
          isp: 'Selectel Network RU',
          asn: 'AS49505',
          country: 'Russia (Moscow)',
          lastSeen: '2026-11-28 23:10 UTC',
          services: [
            {
              port: 443,
              proto: 'TCP/HTTPS',
              product: 'nginx/1.18.0',
              banner: 'HTTP/1.1 404 Not Found\nServer: nginx/1.18.0 (Ubuntu)\nContent-Length: 153'
            }
          ]
        }
      },

      geoip: {
        '194.26.135.88': {
          ip: '194.26.135.88',
          city: 'Riga',
          country: 'Latvia',
          lat: 56.9496,
          lon: 24.1052,
          asn: 'AS209854',
          org: 'BaltCloud Hosting SIA',
          verdict: 'malicious',
          context: 'Primary IRON KESTREL C2 & exfiltration endpoint (telemetry-edge.nordic-transit.org, X-Build-Tag: kestrel-91a4).'
        },
        '185.220.101.64': {
          ip: '185.220.101.64',
          city: 'Tallinn',
          country: 'Estonia',
          lat: 59.437,
          lon: 24.7536,
          asn: 'AS208323',
          org: 'EstNet Relay OU',
          verdict: 'malicious',
          context: 'IRON KESTREL failover relay & phishing SMTP sender (relay02.nordic-transit.org, shared cert serial 4E:A9:11:7C:88:02).'
        },
        '91.215.85.14': {
          ip: '91.215.85.14',
          city: 'Moscow',
          country: 'Russia',
          lat: 55.7558,
          lon: 37.6173,
          asn: 'AS49505',
          org: 'Selectel Hosting',
          verdict: 'malicious',
          context: 'Planted false-flag decoy endpoint (cdn-phantom-static.ru) returning HTTP 404 to mimic PHANTOM BEAR.'
        },
        '195.84.160.22': {
          ip: '195.84.160.22',
          city: 'Stockholm',
          country: 'Sweden',
          lat: 59.3293,
          lon: 18.0686,
          asn: 'AS1257',
          org: 'NordPort Logistics Partner MX',
          verdict: 'clean',
          context: 'Verified corporate shipping partner mail gateway (nordport-shipping.eu).'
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
          context: 'Benign Cloudflare CDN edge traffic.'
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
          context: 'Benign Microsoft 365 Exchange Online & Windows telemetry.'
        },
        '185.199.108.153': {
          ip: '185.199.108.153',
          city: 'Frankfurt',
          country: 'Germany',
          lat: 50.1109,
          lon: 8.6821,
          asn: 'AS54113',
          org: 'GitHub / Fastly CDN',
          verdict: 'clean',
          context: 'Benign GitHub artifact download CDN.'
        }
      },

      codePaste: [
        {
          id: 'cp-601',
          platform: 'GitHub Gist (Cached Leak)',
          title: 'edge-openresty-deploy.yml — m_lindqvist_sec',
          author: 'm_lindqvist_sec (alias: kestrel_ops)',
          date: '2026-11-21',
          repo: 'm_lindqvist_sec/edge-infra-templates',
          keywords: ['kestrel-91a4', '4E:A9:11:7C:88:02', 'nordic-transit.org', '194.26.135.88', 'm_lindqvist_sec', 'kestrel_ops', 'sysmon_ext.dll', 'phantom_bear'],
          snippet:
            '# Ansible Edge C2 Provisioner (author: m_lindqvist_sec / kestrel_ops)\n' +
            'openresty_version: "1.21.4"\n' +
            'custom_headers:\n' +
            '  - "X-Build-Tag: kestrel-91a4"\n' +
            '  - "X-Cert-Serial: 4E:A9:11:7C:88:02"\n' +
            'c2_primary: "telemetry-edge.nordic-transit.org"\n' +
            'c2_relay: "relay02.nordic-transit.org"\n' +
            '# OPSEC note: keep phantom_bear decoy .rsrc padding & cdn-phantom-static.ru probe\n' +
            '# inside sysmon_ext.dll so Tier-1 SOC wastes 48h chasing Russian attribution.'
        },
        {
          id: 'cp-602',
          platform: 'Pastebin CTI Archive',
          title: 'PHANTOM BEAR (UNC-4019) Historical Toolchain Profile (2024)',
          author: 'eu_cert_archive',
          date: '2024-11-04',
          repo: 'pastebin.com/raw/PB4019-profile',
          keywords: ['phantom bear', 'phantom_bear', 'volkov_ops', 'cdn-phantom-static.ru', 'unc-4019'],
          snippet:
            'Threat Actor: PHANTOM BEAR (UNC-4019 / handle: volkov_ops)\n' +
            'Known Toolchain: Strictly Go 1.21 / MinGW statically linked wipers & ransomware.\n' +
            'Observed Infrastructure (2024): cdn-phantom-static.ru (91.215.85.14) — sinkholed/inactive since Dec 2024.\n' +
            'Analyst Warning: PHANTOM BEAR has NEVER been observed using MSVC 2022 DLL side-loading or OpenResty C2 frameworks.'
        }
      ],

      threatForum: [
        {
          handle: 'kestrel_ops',
          aliases: ['IRON KESTREL', 'APT-47', 'UNC-8821', 'm_lindqvist_sec'],
          forum: 'NordicDark / Private Access Market',
          role: 'Lead Infrastructure & Implant Developer (IRON KESTREL / APT-47)',
          registered: '2022-04-17',
          reputation: 'Tier-1 Espionage Operator (High Confidence)',
          summary:
            'Core operator for IRON KESTREL (APT-47), an espionage group targeting European maritime logistics and energy executives using MSVC DLL side-loading, OpenResty C2 relays, and deliberate Russian false-flag decoy strings.',
          keywords: ['iron kestrel', 'apt-47', 'kestrel_ops', 'm_lindqvist_sec', 'kestrel-91a4', 'nordic-transit.org', '194.26.135.88', '185.220.101.64'],
          linkedInfra: [
            { value: 'telemetry-edge.nordic-transit.org', type: 'domain', label: 'Primary C2' },
            { value: '194.26.135.88', type: 'ipv4', label: 'Riga C2 Host' },
            { value: '185.220.101.64', type: 'ipv4', label: 'Tallinn Relay' }
          ],
          posts: [
            {
              title: 'RE: Attribution noise for Q4 EU logistics ops',
              board: 'OpSec & Tradecraft',
              date: '2026-11-19',
              body:
                'Confirmed — our MSVC 2022 EdgeUpdate side-loader now packs a dead .rsrc block with old PHANTOM BEAR Cyrillic strings and fires one dummy 404 request to cdn-phantom-static.ru before waking up the real XOR-encoded OpenResty sync channel (build tag kestrel-91a4).'
            }
          ]
        },
        {
          handle: 'volkov_ops',
          aliases: ['PHANTOM BEAR', 'UNC-4019'],
          forum: 'XSS / RAMP Archive',
          role: 'Former Ransomware Affiliate (Dormant since Dec 2024)',
          registered: '2021-08-03',
          reputation: 'Inactive / Suspected Arrested',
          summary:
            'Historical handle linked to PHANTOM BEAR (UNC-4019). Zero verified activity since December 2024; exclusively used Go/MinGW binaries.',
          keywords: ['phantom bear', 'volkov_ops', 'unc-4019', 'cdn-phantom-static.ru', '91.215.85.14'],
          linkedInfra: [
            { value: 'cdn-phantom-static.ru', type: 'domain', label: 'Stale 2024 Decoy' },
            { value: '91.215.85.14', type: 'ipv4', label: 'Dormant Moscow Host' }
          ],
          posts: [
            {
              title: 'Final sign-off — shutting down Go locker panel',
              board: 'General',
              date: '2024-12-09',
              body: 'Closing all Go/MinGW locker operations permanently. Old cdn-phantom-static.ru box is abandoned.'
            }
          ]
        }
      ],

      sandbox: {
        [IMPLANT_SHA256]: {
          filename: 'sysmon_ext.dll',
          sha256: IMPLANT_SHA256,
          fileType: 'PE32+ DLL (MSVC 2022 x64 — NOT Go/MinGW)',
          size: '312 KB',
          verdict: 'malicious',
          score: 98,
          threatLabel: 'IRON KESTREL / APT-47 Side-Loaded Implant (False Flag Decoy Embedded)',
          environment: 'Windows 11 x64 Enterprise (Detonated 180s)',
          processTree: [
            { depth: 0, name: 'msedge_updater.exe (Signed Microsoft Binary)', pid: '4812', cmdline: 'msedge_updater.exe --sideload C:\\ProgramData\\Microsoft\\EdgeUpdate\\sysmon_ext.dll' },
            { depth: 1, name: 'schtasks.exe', pid: '5104', cmdline: 'schtasks.exe /create /tn "EdgeTelemetrySync" /tr "rundll32.exe C:\\ProgramData\\Microsoft\\EdgeUpdate\\sysmon_ext.dll,SyncInit" /sc minute /mo 15' },
            { depth: 1, name: 'rundll32.exe', pid: '5288', cmdline: 'rundll32.exe C:\\ProgramData\\Microsoft\\EdgeUpdate\\sysmon_ext.dll,SyncInit' }
          ],
          networkActivity: [
            { type: 'DNS / Decoy', dest: 'cdn-phantom-static.ru (91.215.85.14)', details: 'Single unauthenticated GET /404 probe (false-flag decoy — immediately closed)' },
            { type: 'HTTPS C2', dest: 'telemetry-edge.nordic-transit.org (194.26.135.88:443)', details: 'POST /v3/sync — server returns X-Build-Tag: kestrel-91a4' },
            { type: 'HTTPS Failover', dest: 'relay02.nordic-transit.org (185.220.101.64:8443)', details: 'Secondary failover heartbeat (shared cert serial 4E:A9:11:7C:88:02)' }
          ],
          persistence: [
            {
              kind: 'Scheduled Task',
              path: '\\EdgeTelemetrySync',
              value: 'rundll32.exe C:\\ProgramData\\Microsoft\\EdgeUpdate\\sysmon_ext.dll,SyncInit'
            }
          ],
          strings: [
            '[.rsrc UNREFERENCED PADDING — FALSE FLAG DECOY]',
            '  C:\\Users\\volkov\\source\\repos\\bear_loader\\Release\\phantom.pdb',
            '  // privet_phantom_bear_v4 :: volkov_ops',
            '  https://cdn-phantom-static.ru/status',
            '[.data ACTIVE RUNTIME CONFIG — DECODE IN DECODER: From Base64 -> From Hex -> XOR 0x3C]',
            '  COMPILER=MSVC_2022_x64_LTCG',
            '  CFG_B64_HEX_XOR_KEY=0x3C',
            '  CFG_BLOB=' + ENCODED_CFG_BLOB,
            '  EXPORT_1=SyncInit',
            '  EXPORT_2=ExfilPack'
          ]
        }
      },

      strings: {
        'sysmon_ext.dll': {
          name: 'sysmon_ext.dll (C:\\ProgramData\\Microsoft\\EdgeUpdate\\sysmon_ext.dll)',
          lines: [
            '--- [SECTION .rsrc — UNREFERENCED BY CODE ENTRYPOINT] ---',
            'C:\\Users\\volkov\\source\\repos\\bear_loader\\Release\\phantom.pdb',
            '// privet_phantom_bear_v4 :: volkov_ops',
            'https://cdn-phantom-static.ru/status',
            '--- [SECTION .data — ACTIVE RUNTIME CONFIG] ---',
            'COMPILER=MSVC_2022_x64_LTCG',
            'CFG_B64_HEX_XOR_KEY=0x3C',
            'CFG_DECODE_ORDER=Base64->Hex->XOR',
            ENCODED_CFG_BLOB,
            'SyncInit',
            'ExfilPack'
          ]
        },
        [IMPLANT_SHA256]: {
          name: 'sysmon_ext.dll (' + IMPLANT_SHA256.slice(0, 12) + '...)',
          lines: [
            '--- [SECTION .rsrc — UNREFERENCED BY CODE ENTRYPOINT] ---',
            'C:\\Users\\volkov\\source\\repos\\bear_loader\\Release\\phantom.pdb',
            '// privet_phantom_bear_v4 :: volkov_ops',
            'https://cdn-phantom-static.ru/status',
            '--- [SECTION .data — ACTIVE RUNTIME CONFIG] ---',
            'COMPILER=MSVC_2022_x64_LTCG',
            'CFG_B64_HEX_XOR_KEY=0x3C',
            'CFG_DECODE_ORDER=Base64->Hex->XOR',
            ENCODED_CFG_BLOB,
            'SyncInit',
            'ExfilPack'
          ]
        }
      },

      httpHeaders: {
        'https://telemetry-edge.nordic-transit.org/v3/sync': [
          'HTTP/1.1 200 OK',
          'Date: Sun, 29 Nov 2026 02:45:10 GMT',
          'Server: openresty/1.21.4',
          'Content-Type: application/octet-stream',
          'X-Build-Tag: kestrel-91a4',
          'X-Cert-Serial: 4E:A9:11:7C:88:02',
          'Cache-Control: no-store'
        ],
        'telemetry-edge.nordic-transit.org': [
          'HTTP/1.1 200 OK',
          'Date: Sun, 29 Nov 2026 02:45:10 GMT',
          'Server: openresty/1.21.4',
          'X-Build-Tag: kestrel-91a4',
          'X-Cert-Serial: 4E:A9:11:7C:88:02',
          'Cache-Control: no-store'
        ],
        'relay02.nordic-transit.org': [
          'HTTP/1.1 200 OK',
          'Date: Sun, 29 Nov 2026 02:45:14 GMT',
          'Server: openresty/1.21.4',
          'X-Build-Tag: kestrel-91a4',
          'X-Cert-Serial: 4E:A9:11:7C:88:02'
        ],
        'cdn-phantom-static.ru': [
          'HTTP/1.1 404 Not Found',
          'Date: Sun, 29 Nov 2026 02:45:18 GMT',
          'Server: nginx/1.18.0 (Ubuntu)',
          'Content-Length: 153'
        ]
      },

      dns: {
        'telemetry-edge.nordic-transit.org': {
          A: ['telemetry-edge.nordic-transit.org. 60 IN A 194.26.135.88'],
          NS: ['nordic-transit.org. 300 IN NS ns1.baltcloud-dns.lv.'],
          TXT: ['nordic-transit.org. 300 IN TXT "v=spf1 ip4:185.220.101.64 -all"']
        },
        'relay02.nordic-transit.org': {
          A: ['relay02.nordic-transit.org. 60 IN A 185.220.101.64']
        },
        'cdn-phantom-static.ru': {
          A: ['cdn-phantom-static.ru. 600 IN A 91.215.85.14']
        }
      }
    },

    teamchat: {
      triageChannelName: 'inc-2026-15-triage',
      triageTopic: 'P1 APT Intrusion · Suspected False Flag · 5 Hosts · Detection Rule Required',
      triageMessages: [
        {
          author: 'SOC Tier-1 Watch',
          initials: 'T1',
          role: 'SOC Alert',
          kind: 'bot',
          time: '02:18',
          body:
            'P1 Incident Opened: INC-2026-15 across EDGE-FW-01, MAIL-GW-01, EXEC-WKSTN-01, APP-SRV-09, and DC-01. Initial EDR hit on sysmon_ext.dll looks like PHANTOM BEAR — verify before executive briefing.'
        }
      ],
      dmMessages: [
        {
          author: 'Marek Novák',
          initials: 'MN',
          role: 'Lead CTI Analyst',
          kind: 'mentor',
          time: '02:19',
          body:
            'This is the hardest case on our desk (Absurd tier). Tier-1 thinks PHANTOM BEAR hit the CFO workstation, but never trust surface strings alone. You have every tool in SENTINEL OS — Regex LogViewer, Terminal (strings/curl/grep), CyberChef Lite Decoder, Malware Sandbox, Code/Paste & Threat Forum, GeoIP Map, and Intel Graph. Prove who is really behind this, map the real C2, and author a zero-false-positive Sigma or YARA rule in CaseNotes.'
        }
      ],
      hints: [
        {
          id: 'h6-1',
          question: 'Where should I start testing the PHANTOM BEAR hypothesis?',
          reply:
            'Inspect sysmon_ext.dll using Terminal (strings sysmon_ext.dll) or Malware Sandbox. Compare the unreferenced .rsrc decoy section against the active .data config block (which gives you the exact 3-step decoding order and XOR key for Decoder).'
        },
        {
          id: 'h6-2',
          question: 'How do I link the real C2 server to the true threat actor?',
          reply:
            'Inspect the HTTP headers of the real C2 endpoint via curl -I or Shodan. Look for a custom deployment header tag or certificate serial, then search that OPSEC artifact in Code / Paste Search and pivot the leaked handle into Threat Forum.'
        },
        {
          id: 'h6-3',
          question: 'My Sigma/YARA rule is hitting False Positives — how do I fix it?',
          reply:
            'Check the Platform Ops baseline email in Mail Client. Generic strings like "EdgeUpdate", "schtasks.exe", or "rundll32.exe" match benign corporate jobs. Anchor your rule to the malicious artifact/task/C2 indicators (e.g., sysmon_ext.dll, EdgeTelemetrySync, telemetry-edge.nordic-transit.org, kestrel-91a4) or add a filter block.'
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
          key: 'trueActor',
          label: 'True Threat Actor Attribution',
          hint: 'Real APT group behind the false flag',
          placeholder: 'e.g. Group name or confirmed operator handle',
          stixType: 'threat_actor'
        },
        {
          key: 'decoyGroup',
          label: 'Planted False Flag / Decoy Group',
          hint: 'Decoy group mimicked in .rsrc strings',
          placeholder: 'e.g. Decoy group name or handle',
          stixType: 'artifact'
        },
        {
          key: 'realC2',
          label: 'Real C2 Infrastructure (Domain or IP)',
          hint: 'Active OpenResty C2 (not the decoy)',
          placeholder: 'e.g. domain or IPv4 address',
          stixType: 'domain'
        },
        {
          key: 'decodedArtifact',
          label: 'Decoded Implant Config / Persistence Task',
          hint: 'From 3-layer Decoder output (C2 URL, task, or build tag)',
          placeholder: 'e.g. decoded C2 URL or scheduled task name',
          stixType: 'persistence'
        },
        {
          key: 'opsecArtifact',
          label: 'Attribution OPSEC Slip (Header Tag or Leaked Handle)',
          hint: 'Artifact linking C2 infrastructure to the true actor',
          placeholder: 'e.g. HTTP build tag, cert serial, or leaked developer handle',
          stixType: 'artifact'
        }
      ],
      mitreOptions: [
        { id: 'T1566.001', name: 'Spearphishing Attachment', tactic: 'Initial Access', correct: true, reason: 'Executive lure Q4_Board_Logistics_Brief.zip delivered via MAIL-GW-01 from relay02.nordic-transit.org.' },
        { id: 'T1574.002', name: 'DLL Side-Loading', tactic: 'Persistence / Defense Evasion', correct: true, reason: 'Signed msedge_updater.exe side-loaded unsigned C:\\ProgramData\\Microsoft\\EdgeUpdate\\sysmon_ext.dll.' },
        { id: 'T1027', name: 'Obfuscated Files or Information', tactic: 'Defense Evasion', correct: true, reason: '3-layer Base64 -> Hex -> XOR(0x3C) obfuscated C2 configuration embedded in sysmon_ext.dll.' },
        { id: 'T1053.005', name: 'Scheduled Task', tactic: 'Persistence', correct: true, reason: 'Recurring scheduled task EdgeTelemetrySync deployed across EXEC-WKSTN-01, APP-SRV-09, and DC-01.' },
        { id: 'T1041', name: 'Exfiltration Over C2 Channel', tactic: 'Exfiltration', correct: true, reason: '148.4 MB meridian_board_q4.dat exfiltrated over HTTPS POST /v3/sync to 194.26.135.88.' },
        { id: 'T1486', name: 'Data Encrypted for Impact (Ransomware)', tactic: 'Impact', correct: false, reason: 'Distractor: No ransomware encryption occurred (PHANTOM BEAR decoy red herring).' },
        { id: 'T1498', name: 'Network Denial of Service', tactic: 'Impact', correct: false, reason: 'Distractor: No DoS activity was observed on EDGE-FW-01.' }
      ],
      detectionChallenge: {
        prompt:
          'Author a Sigma (YAML) or YARA detection rule that catches IRON KESTREL\'s malicious activity (at least 4 target events across DLL side-loading, persistence, or C2/exfiltration) with strictly 0 False Positives against the 100+ benign corporate logs.',
        minTruePositives: 4,
        sigmaStarter:
          'title: INC-2026-15 IRON KESTREL Implant & C2 Detection\ndetection:\n  selection_implant:\n    CommandLine|contains:\n      - \'replace_with_malicious_dll_or_task\'\n  selection_c2:\n    DestinationIp:\n      - \'replace_with_real_c2_ip\'\n  filter_benign:\n    User|contains: \'svc-backup\'\n  condition: (selection_implant or selection_c2) and not filter_benign',
        yaraStarter:
          'rule IRON_KESTREL_Telemetry_Detect {\n  strings:\n    $dll = "replace_with_dll_name" nocase\n    $task = "replace_with_task_name" nocase\n    $c2 = "replace_with_c2_domain" nocase\n  condition:\n    any of them\n}'
      },
      evaluate: function (draft, normalize, normalizePayload) {
        const items = [];

        // 1. True Threat Actor
        const actor = String(draft.trueActor || '').trim().toLowerCase();
        if (
          actor.indexOf('iron kestrel') !== -1 ||
          actor.indexOf('ironkestrel') !== -1 ||
          actor.indexOf('apt-47') !== -1 ||
          actor.indexOf('apt47') !== -1 ||
          actor.indexOf('kestrel_ops') !== -1 ||
          actor.indexOf('unc-8821') !== -1
        ) {
          items.push({
            label: 'True Threat Actor Attribution',
            status: 'pass',
            detail: 'Confirmed. IRON KESTREL (APT-47 / kestrel_ops) is the real threat group behind the intrusion.'
          });
        } else if (actor.indexOf('phantom') !== -1 || actor.indexOf('volkov') !== -1 || actor.indexOf('4019') !== -1) {
          items.push({
            label: 'True Threat Actor Attribution',
            status: 'miss',
            detail: 'False Flag Trap! PHANTOM BEAR (volkov_ops) is the planted decoy in the unreferenced .rsrc section. Pivot on the real C2 HTTP header tag in Code/Paste Search and Threat Forum.'
          });
        } else {
          items.push({
            label: 'True Threat Actor Attribution',
            status: 'miss',
            detail: 'Missing or unverified. Disprove the PHANTOM BEAR false flag and identify the real APT group.'
          });
        }

        // 2. Planted False Flag / Decoy Group
        const decoy = String(draft.decoyGroup || '').trim().toLowerCase();
        if (
          decoy.indexOf('phantom bear') !== -1 ||
          decoy.indexOf('phantom_bear') !== -1 ||
          decoy.indexOf('volkov_ops') !== -1 ||
          decoy.indexOf('unc-4019') !== -1
        ) {
          items.push({
            label: 'Planted False Flag / Decoy Group',
            status: 'pass',
            detail: 'Confirmed. PHANTOM BEAR (UNC-4019 / volkov_ops) was deliberately mimicked as a false flag.'
          });
        } else {
          items.push({
            label: 'Planted False Flag / Decoy Group',
            status: 'miss',
            detail: 'Identify the decoy threat group planted in sysmon_ext.dll .rsrc strings and the cdn-phantom-static.ru probe.'
          });
        }

        // 3. Real C2 Infrastructure
        const c2Norm = normalize(draft.realC2 || '');
        const c2Raw = normalizePayload(draft.realC2 || '');
        if (
          c2Norm === 'telemetry-edge.nordic-transit.org' ||
          c2Norm === '194.26.135.88' ||
          c2Norm === 'relay02.nordic-transit.org' ||
          c2Norm === '185.220.101.64' ||
          c2Raw.indexOf('nordic-transit.org') !== -1 ||
          c2Raw.indexOf('194.26.135.88') !== -1
        ) {
          items.push({
            label: 'Real C2 Infrastructure',
            status: 'pass',
            detail: 'Confirmed. telemetry-edge.nordic-transit.org (194.26.135.88) / relay02.nordic-transit.org (185.220.101.64) is the active IRON KESTREL C2.'
          });
        } else if (c2Raw.indexOf('phantom') !== -1 || c2Raw.indexOf('91.215.85.14') !== -1) {
          items.push({
            label: 'Real C2 Infrastructure',
            status: 'miss',
            detail: 'That is the stale false-flag decoy endpoint (HTTP 404). Decode the .data payload in Decoder or inspect EDGE-FW-01 outbound TLS logs.'
          });
        } else {
          items.push({
            label: 'Real C2 Infrastructure',
            status: 'miss',
            detail: 'Identify the real active C2 domain or IPv4 address used by sysmon_ext.dll.'
          });
        }

        // 4. Decoded Implant Config / Persistence Task
        const dec = normalizePayload(draft.decodedArtifact || '');
        if (
          dec.indexOf('telemetry-edge.nordic-transit.org/v3/sync') !== -1 ||
          dec.indexOf('edgetelemetrysync') !== -1 ||
          dec.indexOf('kestrel-91a4') !== -1 ||
          dec.indexOf('sysmon_ext.dll') !== -1
        ) {
          items.push({
            label: 'Decoded Config / Persistence Artifact',
            status: 'pass',
            detail: 'Confirmed. Matches the 3-layer decoded config (telemetry-edge.nordic-transit.org/v3/sync, EdgeTelemetrySync, kestrel-91a4).'
          });
        } else {
          items.push({
            label: 'Decoded Config / Persistence Artifact',
            status: 'miss',
            detail: 'Decode the CFG_BLOB from sysmon_ext.dll in Decoder (From Base64 -> From Hex -> XOR 0x3C) to extract the C2 URL and scheduled task name.'
          });
        }

        // 5. Attribution OPSEC Slip
        const opsec = String(draft.opsecArtifact || '').trim().toLowerCase();
        if (
          opsec.indexOf('kestrel-91a4') !== -1 ||
          opsec.indexOf('4e:a9:11:7c:88:02') !== -1 ||
          opsec.indexOf('m_lindqvist_sec') !== -1 ||
          opsec.indexOf('kestrel_ops') !== -1
        ) {
          items.push({
            label: 'Attribution OPSEC Slip',
            status: 'pass',
            detail: 'Confirmed. The reused X-Build-Tag (kestrel-91a4) / TLS serial (4E:A9:11:7C:88:02) / leaked handle (m_lindqvist_sec) conclusively disproved the false flag.'
          });
        } else {
          items.push({
            label: 'Attribution OPSEC Slip',
            status: 'miss',
            detail: 'Identify the unique HTTP header tag, TLS cert serial, or leaked repository handle linking the C2 servers to IRON KESTREL.'
          });
        }

        return items;
      }
    }
  };

  CTIOS.registerCase(case15);
})(window);
