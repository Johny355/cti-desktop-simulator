/* ==========================================================================
   SENTINEL OS // Case 02 Dataset (INC-2026-02)
   "Business Email Compromise (BEC) & OAuth Phishing" (Easy)
   28 Logs across 2 Hosts (M365-AUTH-GW, FIN-WKSTN-04), 1 Benign Login to
   Rule Out, Lookalike OAuth Phishing Link, Impossible-Travel Sign-In &
   Malicious Exchange Online Inbox Forwarding Rule (New-InboxRule)
   ========================================================================== */

(function (global) {
  'use strict';

  const CTIOS = global.CTIOS;
  if (!CTIOS || typeof CTIOS.registerCase !== 'function') return;

  const case02 = {
    caseId: 'INC-2026-02',
    title: 'Business Email Compromise (BEC) & OAuth Phishing',
    shortLabel: 'INC-2026-02 — BEC & OAuth Phishing (Easy)',
    difficulty: 'Easy',
    affectedAsset: 'M365-AUTH-GW / FIN-WKSTN-04',

    emails: [
      {
        id: 'c7-mail-001',
        fromName: 'Identity & Cloud SOC',
        fromEmail: 'iam-alerts@meridian-logistics.eu',
        to: 'cti-desk@meridian-logistics.eu',
        date: '2026-11-30 09:42',
        dateHeader: 'Mon, 30 Nov 2026 09:42:05 +0000',
        subject: '[ALERT] Impossible-Travel M365 Sign-In & Inbox Rule Modification',
        snippet: 'Microsoft Entra ID flagged an anomalous foreign sign-in for p.kolar@meridian-logistics.eu followed by New-InboxRule...',
        escalated: true,
        attachments: [],
        body:
          'CTI Desk,\n\n' +
          'Cloud Identity Protection triggered a medium-high alert on M365-AUTH-GW:\n' +
          '  - Account: p.kolar@meridian-logistics.eu (Petr Kolář — Accounts Payable)\n' +
          '  - Endpoint: FIN-WKSTN-04 (10.42.14.22)\n' +
          '  - Anomaly: Impossible-travel sign-in observed 14 minutes after a normal Prague corporate login, followed immediately by an Exchange Online inbox forwarding rule.\n\n' +
          'Note: Finance colleague h.bauer@meridian-logistics.eu also signed in from Vienna this morning while traveling for the DACH Finance Summit — please verify both accounts in LogViewer and GeoIP Map so we only lock down the truly compromised account.\n\n' +
          '— Identity & Cloud SOC',
        rawSource:
          'From: Identity & Cloud SOC <iam-alerts@meridian-logistics.eu>\n' +
          'To: cti-desk@meridian-logistics.eu\n' +
          'Date: Mon, 30 Nov 2026 09:42:05 +0000\n' +
          'Subject: [ALERT] Impossible-Travel M365 Sign-In & Inbox Rule Modification\n' +
          'X-Meridian-Ticket: INC-2026-02'
      },
      {
        id: 'c7-mail-002',
        fromName: 'Microsoft 365 Security Center',
        fromEmail: 'no-reply@login-micros0ft-auth.com',
        to: 'p.kolar@meridian-logistics.eu',
        date: '2026-11-30 09:11',
        dateHeader: 'Mon, 30 Nov 2026 09:11:24 +0000',
        subject: 'Action Required: Re-verify Your Meridian M365 Finance Mailbox Access',
        snippet: 'Your Microsoft 365 session token expires in 30 minutes. Click below to re-authorize Mail.ReadWrite access...',
        escalated: false,
        attachments: [],
        body:
          'Dear Petr Kolář,\n\n' +
          'Mandatory security policy requires all Finance mailbox users to re-authorize their Microsoft 365 OAuth session before 09:45 UTC to avoid disruption to invoice processing.\n\n' +
          'Verify your account immediately using the link below:\n' +
          'https://login-micros0ft-auth.com/oauth2/authorize?client_id=m365-sync-app&scope=Mail.ReadWrite\n\n' +
          'Microsoft 365 Account Team',
        rawSource:
          'Return-Path: <bounce@login-micros0ft-auth.com>\n' +
          'Received: from mail.login-micros0ft-auth.com (185.215.113.44) by M365-AUTH-GW.meridian-logistics.eu\n' +
          'Authentication-Results: spf=fail smtp.mailfrom=login-micros0ft-auth.com; dkim=none; dmarc=fail\n' +
          'From: Microsoft 365 Security Center <no-reply@login-micros0ft-auth.com>\n' +
          'To: p.kolar@meridian-logistics.eu\n' +
          'Date: Mon, 30 Nov 2026 09:11:24 +0000\n' +
          'Subject: Action Required: Re-verify Your Meridian M365 Finance Mailbox Access'
      },
      {
        id: 'c7-mail-003',
        fromName: 'Hanna Bauer',
        fromEmail: 'h.bauer@meridian-logistics.eu',
        to: 'finance-team@meridian-logistics.eu',
        date: '2026-11-30 08:05',
        dateHeader: 'Mon, 30 Nov 2026 08:05:12 +0000',
        subject: 'Working from Vienna — DACH Finance Summit (Nov 30 – Dec 1)',
        snippet: 'Quick note that I arrived in Vienna last night and will be checking M365 from the hotel Wi-Fi...',
        escalated: false,
        attachments: [],
        body:
          'Hi team,\n\n' +
          'Just a quick note that I am in Vienna today and tomorrow for the DACH Finance Summit and will be accessing Outlook/M365 from the conference hotel network. Call my mobile if anything urgent comes up.\n\n' +
          'Best,\nHanna Bauer',
        rawSource:
          'From: Hanna Bauer <h.bauer@meridian-logistics.eu>\n' +
          'To: finance-team@meridian-logistics.eu\n' +
          'Date: Mon, 30 Nov 2026 08:05:12 +0000\n' +
          'Subject: Working from Vienna — DACH Finance Summit (Nov 30 – Dec 1)'
      }
    ],

    logs: [
      {
        id: 'EVT-7001',
        timestamp: '2026-11-30 08:30:12.104',
        host: 'M365-AUTH-GW',
        eventType: 'Auth',
        source: 'EntraID-SignIn',
        details: 'SUCCESS Sign-in for h.bauer@meridian-logistics.eu from 193.170.88.14 (Vienna, Austria — MFA Verified)',
        payload: { user: 'h.bauer@meridian-logistics.eu', src_ip: '193.170.88.14', location: 'Vienna, AT', mfa: 'PASS', result: 'SUCCESS' }
      },
      {
        id: 'EVT-7002',
        timestamp: '2026-11-30 08:42:05.331',
        host: 'FIN-WKSTN-04',
        eventType: 'Process',
        source: 'OUTLOOK.EXE',
        details: 'User MERIDIAN\\p.kolar started Microsoft Outlook (signed binary)',
        payload: { win_event_id: 4688, user: 'MERIDIAN\\p.kolar', process_name: 'OUTLOOK.EXE', host_ip: '10.42.14.22' }
      },
      {
        id: 'EVT-7003',
        timestamp: '2026-11-30 08:44:19.882',
        host: 'M365-AUTH-GW',
        eventType: 'Auth',
        source: 'EntraID-SignIn',
        details: 'SUCCESS Sign-in for p.kolar@meridian-logistics.eu from 89.176.42.19 (Prague, Czechia — Corporate VPN/Office, MFA Verified)',
        payload: { user: 'p.kolar@meridian-logistics.eu', src_ip: '89.176.42.19', location: 'Prague, CZ', mfa: 'PASS', result: 'SUCCESS' }
      },
      {
        id: 'EVT-7004',
        timestamp: '2026-11-30 08:50:41.015',
        host: 'FIN-WKSTN-04',
        eventType: 'DNS',
        source: 'svchost.exe',
        details: 'Query A outlook.office365.com -> 52.96.165.130',
        payload: { src_ip: '10.42.14.22', query: 'outlook.office365.com', answer: '52.96.165.130' }
      },
      {
        id: 'EVT-7005',
        timestamp: '2026-11-30 08:55:10.440',
        host: 'FIN-WKSTN-04',
        eventType: 'Network',
        source: 'OUTLOOK.EXE',
        details: 'TCP 10.42.14.22:50812 -> 52.96.165.130:443 (HTTPS Exchange Online sync, 22.1 KB)',
        payload: { src_ip: '10.42.14.22', dest_ip: '52.96.165.130', dest_domain: 'outlook.office365.com', bytes_out: 22630 }
      },
      {
        id: 'EVT-7006',
        timestamp: '2026-11-30 09:01:02.119',
        host: 'M365-AUTH-GW',
        eventType: 'Auth',
        source: 'EntraID-SignIn',
        details: 'SUCCESS Sign-in for m.novak@meridian-logistics.eu from 89.176.42.19 (Prague, Czechia — MFA Verified)',
        payload: { user: 'm.novak@meridian-logistics.eu', src_ip: '89.176.42.19', location: 'Prague, CZ', mfa: 'PASS', result: 'SUCCESS' }
      },
      {
        id: 'EVT-7007',
        timestamp: '2026-11-30 09:06:18.904',
        host: 'FIN-WKSTN-04',
        eventType: 'Process',
        source: 'MsMpEng.exe',
        details: 'Windows Defender routine signature check completed (0 threats)',
        payload: { win_event_id: 4688, user: 'NT AUTHORITY\\SYSTEM', process_name: 'MsMpEng.exe' }
      },
      {
        id: 'EVT-7008',
        timestamp: '2026-11-30 09:11:24.512',
        host: 'M365-AUTH-GW',
        eventType: 'Network',
        source: 'Exchange-Transport',
        details: 'Inbound email delivered from no-reply@login-micros0ft-auth.com (185.215.113.44) to p.kolar@meridian-logistics.eu (SPF=FAIL, DMARC=FAIL)',
        payload: { src_ip: '185.215.113.44', from: 'no-reply@login-micros0ft-auth.com', to: 'p.kolar@meridian-logistics.eu', spf: 'FAIL', dmarc: 'FAIL' }
      },
      {
        id: 'EVT-7009',
        timestamp: '2026-11-30 09:14:03.218',
        host: 'FIN-WKSTN-04',
        eventType: 'Process',
        source: 'msedge.exe',
        details: 'User MERIDIAN\\p.kolar opened URL from Outlook: https://login-micros0ft-auth.com/oauth2/authorize?client_id=m365-sync-app',
        payload: { win_event_id: 4688, user: 'MERIDIAN\\p.kolar', process_name: 'msedge.exe', url: 'https://login-micros0ft-auth.com/oauth2/authorize?client_id=m365-sync-app' }
      },
      {
        id: 'EVT-7010',
        timestamp: '2026-11-30 09:14:03.401',
        host: 'FIN-WKSTN-04',
        eventType: 'DNS',
        source: 'msedge.exe',
        details: 'Query A login-micros0ft-auth.com -> 185.215.113.44',
        payload: { src_ip: '10.42.14.22', query: 'login-micros0ft-auth.com', answer: '185.215.113.44' }
      },
      {
        id: 'EVT-7011',
        timestamp: '2026-11-30 09:14:05.774',
        host: 'FIN-WKSTN-04',
        eventType: 'Network',
        source: 'msedge.exe',
        details: 'TCP 10.42.14.22:51402 -> 185.215.113.44:443 (HTTPS POST /oauth2/authorize on login-micros0ft-auth.com, credentials + session cookie submitted)',
        payload: { src_ip: '10.42.14.22', dest_ip: '185.215.113.44', dest_domain: 'login-micros0ft-auth.com', url: 'https://login-micros0ft-auth.com/oauth2/authorize', http_method: 'POST' }
      },
      {
        id: 'EVT-7012',
        timestamp: '2026-11-30 09:14:48.920',
        host: 'M365-AUTH-GW',
        eventType: 'Auth',
        source: 'EntraID-OAuth',
        details: 'OAuth App Consent Granted: p.kolar@meridian-logistics.eu granted Mail.ReadWrite & MailboxSettings.ReadWrite to unverified app "M365-InvoiceSync-Helper"',
        payload: { user: 'p.kolar@meridian-logistics.eu', app_name: 'M365-InvoiceSync-Helper', scopes: 'Mail.ReadWrite, MailboxSettings.ReadWrite', verified_publisher: false }
      },
      {
        id: 'EVT-7013',
        timestamp: '2026-11-30 09:16:12.005',
        host: 'M365-AUTH-GW',
        eventType: 'Auth',
        source: 'EntraID-SignIn',
        details: 'SUCCESS Sign-in for h.bauer@meridian-logistics.eu from 193.170.88.14 (Vienna, Austria — Outlook Mobile refresh)',
        payload: { user: 'h.bauer@meridian-logistics.eu', src_ip: '193.170.88.14', location: 'Vienna, AT', result: 'SUCCESS' }
      },
      {
        id: 'EVT-7014',
        timestamp: '2026-11-30 09:18:33.149',
        host: 'FIN-WKSTN-04',
        eventType: 'DNS',
        source: 'svchost.exe',
        details: 'Query A teams.microsoft.com -> 52.96.165.130',
        payload: { src_ip: '10.42.14.22', query: 'teams.microsoft.com', answer: '52.96.165.130' }
      },
      {
        id: 'EVT-7015',
        timestamp: '2026-11-30 09:21:05.611',
        host: 'M365-AUTH-GW',
        eventType: 'Auth',
        source: 'EntraID-SignIn',
        details: 'SUCCESS Sign-in for p.kolar@meridian-logistics.eu from 89.176.42.19 (Prague, Czechia — Teams desktop token refresh)',
        payload: { user: 'p.kolar@meridian-logistics.eu', src_ip: '89.176.42.19', location: 'Prague, CZ', result: 'SUCCESS' }
      },
      {
        id: 'EVT-7016',
        timestamp: '2026-11-30 09:24:11.402',
        host: 'FIN-WKSTN-04',
        eventType: 'Network',
        source: 'msedge.exe',
        details: 'TCP 10.42.14.22:51690 -> 104.18.26.120:443 (HTTPS GET corporate ERP portal, 14.3 KB)',
        payload: { src_ip: '10.42.14.22', dest_ip: '104.18.26.120', bytes_out: 14643 }
      },
      {
        id: 'EVT-7017',
        timestamp: '2026-11-30 09:28:15.209',
        host: 'M365-AUTH-GW',
        eventType: 'Auth',
        source: 'EntraID-SignIn',
        details: 'ALERT IMPOSSIBLE TRAVEL: SUCCESS Sign-in for p.kolar@meridian-logistics.eu from 102.89.33.118 (Lagos, Nigeria — 4,850 km from Prague in 7 minutes, session token replay)',
        payload: { user: 'p.kolar@meridian-logistics.eu', src_ip: '102.89.33.118', location: 'Lagos, NG', risk_level: 'HIGH', auth_method: 'Stolen OAuth / Session Token', result: 'SUCCESS' }
      },
      {
        id: 'EVT-7018',
        timestamp: '2026-11-30 09:29:04.881',
        host: 'M365-AUTH-GW',
        eventType: 'Auth',
        source: 'Exchange-Audit',
        details: 'Mailbox Search executed by p.kolar@meridian-logistics.eu from 102.89.33.118: query="wire transfer OR IBAN OR invoice"',
        payload: { user: 'p.kolar@meridian-logistics.eu', src_ip: '102.89.33.118', operation: 'SearchQueryInitiatedExchange', query: 'wire transfer OR IBAN OR invoice' }
      },
      {
        id: 'EVT-7019',
        timestamp: '2026-11-30 09:30:22.519',
        host: 'M365-AUTH-GW',
        eventType: 'Process',
        source: 'Exchange-Audit',
        details: 'ALERT New-InboxRule created for p.kolar@meridian-logistics.eu from 102.89.33.118: Name="InvoiceSync" SubjectContains="Invoice,Wire,Payment" ForwardTo="ap-settlements@meridian-billing-eu.com" MarkAsRead=$true MoveToFolder="RSS Feeds"',
        payload: {
          user: 'p.kolar@meridian-logistics.eu',
          src_ip: '102.89.33.118',
          operation: 'New-InboxRule',
          rule_name: 'InvoiceSync',
          forward_to: 'ap-settlements@meridian-billing-eu.com',
          mark_as_read: true,
          target_folder: 'RSS Feeds'
        }
      },
      {
        id: 'EVT-7020',
        timestamp: '2026-11-30 09:31:15.102',
        host: 'FIN-WKSTN-04',
        eventType: 'Process',
        source: 'EXCEL.EXE',
        details: 'User MERIDIAN\\p.kolar opened local spreadsheet C:\\Users\\p.kolar\\Documents\\Q4_Cashflow.xlsx (macro-free)',
        payload: { win_event_id: 4688, user: 'MERIDIAN\\p.kolar', process_name: 'EXCEL.EXE' }
      },
      {
        id: 'EVT-7021',
        timestamp: '2026-11-30 09:33:08.440',
        host: 'M365-AUTH-GW',
        eventType: 'Network',
        source: 'Exchange-Transport',
        details: 'Auto-Forwarded Email (Rule: InvoiceSync): Mailbox p.kolar@meridian-logistics.eu forwarded "INV-2026-88412 Wire Confirmation" -> ap-settlements@meridian-billing-eu.com',
        payload: { user: 'p.kolar@meridian-logistics.eu', rule_name: 'InvoiceSync', recipient: 'ap-settlements@meridian-billing-eu.com', dest_domain: 'meridian-billing-eu.com' }
      },
      {
        id: 'EVT-7022',
        timestamp: '2026-11-30 09:34:51.008',
        host: 'M365-AUTH-GW',
        eventType: 'Auth',
        source: 'EntraID-SignIn',
        details: 'SUCCESS Sign-in for j.svoboda@meridian-logistics.eu from 89.176.42.19 (Prague, Czechia — MFA Verified)',
        payload: { user: 'j.svoboda@meridian-logistics.eu', src_ip: '89.176.42.19', location: 'Prague, CZ', result: 'SUCCESS' }
      },
      {
        id: 'EVT-7023',
        timestamp: '2026-11-30 09:36:14.229',
        host: 'M365-AUTH-GW',
        eventType: 'Network',
        source: 'Exchange-Transport',
        details: 'Auto-Forwarded Email (Rule: InvoiceSync): Mailbox p.kolar@meridian-logistics.eu forwarded "Supplier IBAN Update — Baltic Freight" -> ap-settlements@meridian-billing-eu.com',
        payload: { user: 'p.kolar@meridian-logistics.eu', rule_name: 'InvoiceSync', recipient: 'ap-settlements@meridian-billing-eu.com', dest_domain: 'meridian-billing-eu.com' }
      },
      {
        id: 'EVT-7024',
        timestamp: '2026-11-30 09:37:42.710',
        host: 'FIN-WKSTN-04',
        eventType: 'DNS',
        source: 'svchost.exe',
        details: 'Query A portal.meridian-logistics.eu -> 10.42.10.15',
        payload: { src_ip: '10.42.14.22', query: 'portal.meridian-logistics.eu', answer: '10.42.10.15' }
      },
      {
        id: 'EVT-7025',
        timestamp: '2026-11-30 09:38:55.118',
        host: 'M365-AUTH-GW',
        eventType: 'Auth',
        source: 'Exchange-Audit',
        details: 'MailItemsAccessed (42 invoice messages synced via OAuth token) by p.kolar@meridian-logistics.eu from 102.89.33.118',
        payload: { user: 'p.kolar@meridian-logistics.eu', src_ip: '102.89.33.118', operation: 'MailItemsAccessed', item_count: 42 }
      },
      {
        id: 'EVT-7026',
        timestamp: '2026-11-30 09:40:09.300',
        host: 'M365-AUTH-GW',
        eventType: 'Auth',
        source: 'EntraID-SignIn',
        details: 'SUCCESS Sign-in for h.bauer@meridian-logistics.eu from 193.170.88.14 (Vienna, Austria — Calendar sync)',
        payload: { user: 'h.bauer@meridian-logistics.eu', src_ip: '193.170.88.14', location: 'Vienna, AT', result: 'SUCCESS' }
      },
      {
        id: 'EVT-7027',
        timestamp: '2026-11-30 09:41:20.612',
        host: 'FIN-WKSTN-04',
        eventType: 'Network',
        source: 'OUTLOOK.EXE',
        details: 'TCP 10.42.14.22:51910 -> 52.96.165.130:443 (HTTPS routine mailbox heartbeat, 6.8 KB)',
        payload: { src_ip: '10.42.14.22', dest_ip: '52.96.165.130', bytes_out: 6963 }
      },
      {
        id: 'EVT-7028',
        timestamp: '2026-11-30 09:42:01.004',
        host: 'M365-AUTH-GW',
        eventType: 'Auth',
        source: 'Identity-Protection',
        details: 'P2 Alert Raised: Compromised Account & Malicious Inbox Forwarding detected on p.kolar@meridian-logistics.eu (escalated to CTI Desk)',
        payload: { user: 'p.kolar@meridian-logistics.eu', src_ip: '102.89.33.118', alert_id: 'INC-2026-02' }
      }
    ],

    osint: {
      hq: { label: 'Meridian HQ (Frankfurt, DE)', lat: 50.1109, lon: 8.6821 },

      virustotal: {
        'login-micros0ft-auth.com': {
          indicator: 'login-micros0ft-auth.com',
          type: 'Domain',
          label: 'Typosquatted Microsoft 365 Phishing Kit',
          verdict: 'malicious',
          detections: 34,
          totalEngines: 92,
          tags: ['phishing', 'oauth-consent', 'microsoft-spoof', 'bec'],
          metadata: {
            'Resolved IP': '185.215.113.44',
            'First Seen': '2026-11-26 UTC (4 days ago)',
            'Typosquatting': 'Zero ("0") substituted for "o" in micros0ft',
            'Kit Family': 'Evilginx2 / AiTM M365 Session Harvester'
          },
          vendors: [
            { engine: 'Microsoft Defender TI', result: 'Phishing.M365.AiTM' },
            { engine: 'Google Safe Browsing', result: 'Social Engineering / Credential Phishing' },
            { engine: 'PhishTank', result: 'Verified Microsoft Lookalike' }
          ]
        },
        'meridian-billing-eu.com': {
          indicator: 'meridian-billing-eu.com',
          type: 'Domain',
          label: 'Lookalike BEC Drop-Box Domain',
          verdict: 'malicious',
          detections: 19,
          totalEngines: 92,
          tags: ['bec', 'brand-impersonation', 'newly-registered'],
          metadata: {
            'Registered': '2026-11-27 UTC (3 days ago)',
            'Purpose': 'Attacker-controlled mailbox receiving auto-forwarded corporate invoices'
          },
          vendors: [
            { engine: 'Proofpoint', result: 'BEC.Lookalike.InvoiceFraud' },
            { engine: 'Mimecast', result: 'Malicious Brand Impersonation' }
          ]
        },
        '102.89.33.118': {
          indicator: '102.89.33.118',
          type: 'IPv4 Address',
          label: 'BEC Attacker Login Source (Lagos, NG)',
          verdict: 'malicious',
          detections: 22,
          totalEngines: 92,
          tags: ['bec-actor', 'impossible-travel', 'm365-abuse'],
          metadata: {
            'ASN / Org': 'AS29465 MTN Nigeria Communications',
            'Location': 'Lagos, Nigeria',
            'Reputation': 'Reported across multiple European Finance BEC campaigns'
          },
          vendors: [
            { engine: 'AbuseIPDB', result: '100% Confidence — M365 Account Takeover' },
            { engine: 'CrowdStrike', result: 'BEC.CredentialReplay.Source' }
          ]
        },
        '185.215.113.44': {
          indicator: '185.215.113.44',
          type: 'IPv4 Address',
          label: 'AiTM Phishing Reverse-Proxy Server',
          verdict: 'malicious',
          detections: 28,
          totalEngines: 92,
          tags: ['phishing-host', 'aitm-proxy'],
          metadata: {
            'ASN / Org': 'AS206264 Amarutu Technology (NL)',
            'Hosted Domain': 'login-micros0ft-auth.com'
          },
          vendors: [
            { engine: 'URLhaus', result: 'Active AiTM Phishing Host' },
            { engine: 'ESET', result: 'HTML/Phishing.Microsoft.Gen' }
          ]
        },
        '89.176.42.19': {
          indicator: '89.176.42.19',
          type: 'IPv4 Address',
          label: 'Meridian Logistics Prague Office Egress',
          verdict: 'clean',
          detections: 0,
          totalEngines: 92,
          tags: ['corporate-office', 'benign'],
          metadata: { 'ASN / Org': 'AS6830 Liberty Global / Vodafone CZ', 'Location': 'Prague, Czechia' },
          vendors: []
        },
        '193.170.88.14': {
          indicator: '193.170.88.14',
          type: 'IPv4 Address',
          label: 'Vienna Conference Hotel Guest Wi-Fi (Benign)',
          verdict: 'clean',
          detections: 0,
          totalEngines: 92,
          tags: ['benign-travel', 'austria'],
          metadata: { 'ASN / Org': 'AS8447 A1 Telekom Austria', 'Location': 'Vienna, Austria' },
          vendors: []
        }
      },

      whois: {
        'login-micros0ft-auth.com': {
          query: 'login-micros0ft-auth.com',
          objectType: 'Domain',
          registrar: 'NameCheap, Inc.',
          created: '2026-11-26 17:12:04 UTC (4 days ago)',
          updated: '2026-11-26 17:15:00 UTC',
          expires: '2027-11-26 17:12:04 UTC',
          registrantOrg: 'Privacy service provided by Withheld for Privacy ehf',
          registrantCountry: 'IS',
          status: ['clientTransferProhibited'],
          nameServers: ['dns1.registrar-servers.com', 'dns2.registrar-servers.com'],
          abuseEmail: 'abuse@namecheap.com'
        },
        'meridian-billing-eu.com': {
          query: 'meridian-billing-eu.com',
          objectType: 'Domain',
          registrar: 'NameSilo, LLC',
          created: '2026-11-27 11:40:19 UTC (3 days ago)',
          updated: '2026-11-27 11:42:00 UTC',
          expires: '2027-11-27 11:40:19 UTC',
          registrantOrg: 'REDACTED FOR PRIVACY',
          registrantCountry: 'US',
          status: ['clientTransferProhibited'],
          nameServers: ['ns1.dnsowl.com', 'ns2.dnsowl.com'],
          abuseEmail: 'abuse@namesilo.com'
        },
        '102.89.33.118': {
          query: '102.89.33.118',
          objectType: 'IPv4 Netblock',
          registrar: 'AFRINIC',
          created: '2020-04-14 UTC',
          updated: '2025-09-02 UTC',
          expires: 'N/A (Allocated Netblock)',
          registrantOrg: 'MTN Nigeria Communications PLC',
          registrantCountry: 'NG',
          asn: 'AS29465',
          cidr: '102.89.32.0/21',
          status: ['ASSIGNED PA'],
          nameServers: ['ns1.mtnonline.net'],
          abuseEmail: 'abuse@mtn.com'
        },
        '185.215.113.44': {
          query: '185.215.113.44',
          objectType: 'IPv4 Netblock',
          registrar: 'RIPE NCC',
          created: '2023-02-11 UTC',
          updated: '2026-11-26 UTC',
          expires: 'N/A (Allocated Netblock)',
          registrantOrg: 'Amarutu Technology Ltd',
          registrantCountry: 'NL',
          asn: 'AS206264',
          cidr: '185.215.113.0/24',
          status: ['ASSIGNED PA'],
          nameServers: ['ns1.amarutu.net'],
          abuseEmail: 'abuse@amarutu.net'
        }
      },

      shodanAliases: {
        'login-micros0ft-auth.com': '185.215.113.44'
      },

      shodan: {
        '185.215.113.44': {
          ip: '185.215.113.44',
          hostnames: ['login-micros0ft-auth.com'],
          org: 'Amarutu Technology Ltd',
          isp: 'Amarutu VPS Hosting',
          asn: 'AS206264',
          country: 'Netherlands (Amsterdam)',
          lastSeen: '2026-11-30 08:50 UTC',
          services: [
            {
              port: 443,
              proto: 'TCP/HTTPS',
              product: 'Evilginx2 Reverse Proxy',
              banner: 'HTTP/1.1 302 Found\nLocation: /oauth2/authorize\nTLS-CN: login-micros0ft-auth.com'
            },
            {
              port: 25,
              proto: 'TCP/SMTP',
              product: 'Postfix smtpd',
              banner: '220 mail.login-micros0ft-auth.com ESMTP Postfix'
            }
          ]
        },
        '102.89.33.118': {
          ip: '102.89.33.118',
          hostnames: [],
          org: 'MTN Nigeria Communications PLC',
          isp: 'MTN Mobile Broadband',
          asn: 'AS29465',
          country: 'Nigeria (Lagos)',
          lastSeen: '2026-11-30 09:20 UTC',
          services: []
        }
      },

      geoip: {
        '102.89.33.118': {
          ip: '102.89.33.118',
          city: 'Lagos',
          country: 'Nigeria',
          lat: 6.5244,
          lon: 3.3792,
          asn: 'AS29465',
          org: 'MTN Nigeria Communications',
          verdict: 'malicious',
          context: 'Impossible-travel M365 sign-in source for p.kolar@meridian-logistics.eu; created New-InboxRule InvoiceSync.'
        },
        '185.215.113.44': {
          ip: '185.215.113.44',
          city: 'Amsterdam',
          country: 'Netherlands',
          lat: 52.3676,
          lon: 4.9041,
          asn: 'AS206264',
          org: 'Amarutu Technology Ltd',
          verdict: 'malicious',
          context: 'Hosts lookalike phishing kit login-micros0ft-auth.com.'
        },
        '89.176.42.19': {
          ip: '89.176.42.19',
          city: 'Prague',
          country: 'Czechia',
          lat: 50.0755,
          lon: 14.4378,
          asn: 'AS6830',
          org: 'Vodafone CZ (Meridian Prague Office)',
          verdict: 'clean',
          context: 'Legitimate Meridian Logistics Prague office egress IP.'
        },
        '193.170.88.14': {
          ip: '193.170.88.14',
          city: 'Vienna',
          country: 'Austria',
          lat: 48.2082,
          lon: 16.3738,
          asn: 'AS8447',
          org: 'A1 Telekom Austria',
          verdict: 'clean',
          context: 'Benign business travel login for h.bauer@meridian-logistics.eu (DACH Finance Summit).'
        }
      },

      codePaste: [],
      threatForum: [],
      sandbox: {},
      strings: {},
      httpHeaders: {
        'https://login-micros0ft-auth.com/oauth2/authorize': [
          'HTTP/1.1 302 Found',
          'Server: nginx',
          'Location: https://login-micros0ft-auth.com/common/oauth2/v2.0/authorize',
          'X-Phish-Proxy: aitm-m365'
        ],
        'login-micros0ft-auth.com': [
          'HTTP/1.1 302 Found',
          'Server: nginx',
          'Location: https://login-micros0ft-auth.com/common/oauth2/v2.0/authorize'
        ]
      },
      dns: {
        'login-micros0ft-auth.com': {
          A: ['login-micros0ft-auth.com. 300 IN A 185.215.113.44'],
          MX: ['login-micros0ft-auth.com. 300 IN MX 10 mail.login-micros0ft-auth.com.']
        },
        'meridian-billing-eu.com': {
          MX: ['meridian-billing-eu.com. 300 IN MX 10 mx1.meridian-billing-eu.com.']
        }
      }
    },

    teamchat: {
      triageChannelName: 'inc-2026-02-triage',
      triageTopic: 'BEC & OAuth Phishing Triage · M365-AUTH-GW & FIN-WKSTN-04',
      triageMessages: [
        {
          author: 'Identity & Cloud SOC',
          initials: 'IC',
          role: 'SOC Alert',
          kind: 'bot',
          time: '09:42',
          body:
            'New Easy Triage Assigned (INC-2026-02): Entra ID flagged an impossible-travel sign-in and a suspicious Exchange Online New-InboxRule. Verify which finance employee is compromised and identify the phishing domain, attacker IP, and forwarding address.'
        }
      ],
      dmMessages: [
        {
          author: 'Marek Novák',
          initials: 'MN',
          role: 'Lead CTI Analyst',
          kind: 'mentor',
          time: '09:43',
          body:
            'Hey — good classic BEC case for you. Start in Mail Client to inspect the phishing lure (check raw headers too!) and Hanna\'s travel note, then review M365-AUTH-GW logs in LogViewer and verify the foreign IPs on GeoIP Map / VirusTotal. Ask me below if you want a nudge.'
        }
      ],
      hints: [
        {
          id: 'h7-1',
          question: 'How do I tell which foreign login is benign vs malicious?',
          reply:
            'Check Hanna Bauer\'s email in Mail Client — she is legitimately in Vienna (193.170.88.14). Now filter LogViewer for "IMPOSSIBLE TRAVEL" or "p.kolar" and plot the IPs on the GeoIP Map to see who jumped 4,850 km in 7 minutes.'
        },
        {
          id: 'h7-2',
          question: 'Where do I find the phishing lookalike domain?',
          reply:
            'Inspect the "Microsoft 365 Security Center" email in Mail Client (and click View Raw Headers). Look closely at the spelling of the sender domain and the OAuth link — notice the zero ("0") replacing the letter "o".'
        },
        {
          id: 'h7-3',
          question: 'How did the attacker silently steal invoices after signing in?',
          reply:
            'Search LogViewer for "New-InboxRule" or "ForwardTo". You\'ll see the exact Exchange audit log showing the external lookalike email address receiving all auto-forwarded invoice emails.'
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
          key: 'compromisedUser',
          label: 'Compromised User Account',
          hint: 'Employee mailbox taken over via OAuth phishing',
          placeholder: 'e.g. user@meridian-logistics.eu',
          stixType: 'artifact'
        },
        {
          key: 'maliciousIp',
          label: 'Malicious Login Source IP',
          hint: 'Impossible-travel sign-in IPv4 from M365-AUTH-GW',
          placeholder: 'e.g. 102.89.x.x',
          stixType: 'ipv4'
        },
        {
          key: 'phishingDomain',
          label: 'Phishing Lookalike Domain',
          hint: 'Spoofed Microsoft OAuth domain from Mail Client / DNS',
          placeholder: 'e.g. login-....com',
          stixType: 'domain'
        },
        {
          key: 'forwardingAddress',
          label: 'Attacker Forwarding Address',
          hint: 'External email configured in New-InboxRule',
          placeholder: 'e.g. address@external-domain.com',
          stixType: 'artifact'
        }
      ],
      mitreOptions: [
        { id: 'T1566.002', name: 'Spearphishing Link', tactic: 'Initial Access', correct: true, reason: 'Employee clicked spoofed Microsoft OAuth link (login-micros0ft-auth.com) in phishing email.' },
        { id: 'T1078', name: 'Valid Accounts', tactic: 'Initial Access / Persistence', correct: true, reason: 'Attacker signed into M365 as p.kolar@meridian-logistics.eu using stolen credentials/OAuth token.' },
        { id: 'T1114.003', name: 'Email Forwarding Rule', tactic: 'Collection', correct: true, reason: 'Attacker created New-InboxRule "InvoiceSync" forwarding invoices to ap-settlements@meridian-billing-eu.com.' },
        { id: 'T1059.001', name: 'PowerShell', tactic: 'Execution', correct: false, reason: 'Distractor: No malicious PowerShell execution occurred on FIN-WKSTN-04.' },
        { id: 'T1486', name: 'Data Encrypted for Impact', tactic: 'Impact', correct: false, reason: 'Distractor: No ransomware encryption activity occurred.' }
      ],
      evaluate: function (draft, normalize, normalizePayload) {
        const items = [];

        // 1. Compromised User Account
        const userVal = normalizePayload(draft.compromisedUser || '');
        if (userVal === 'p.kolar@meridian-logistics.eu' || userVal === 'p.kolar' || userVal === 'meridian\\p.kolar') {
          items.push({
            label: 'Compromised User Account',
            status: 'pass',
            detail: 'Accurate. p.kolar@meridian-logistics.eu (Petr Kolář) was compromised via the OAuth phishing link.'
          });
        } else if (userVal.indexOf('bauer') !== -1) {
          items.push({
            label: 'Compromised User Account',
            status: 'miss',
            detail: 'Benign Red Herring: Hanna Bauer (h.bauer@meridian-logistics.eu) is legitimately traveling in Vienna. Check which account had the Lagos impossible-travel login and New-InboxRule.'
          });
        } else {
          items.push({
            label: 'Compromised User Account',
            status: 'miss',
            detail: 'Identify the compromised Finance mailbox email address from M365-AUTH-GW logs.'
          });
        }

        // 2. Malicious Login Source IP
        const ipVal = normalize(draft.maliciousIp || '');
        if (ipVal === '102.89.33.118') {
          items.push({
            label: 'Malicious Login Source IP',
            status: 'pass',
            detail: 'Accurate. 102.89.33.118 (Lagos, Nigeria) performed the impossible-travel sign-in and created the forwarding rule.'
          });
        } else if (ipVal === '185.215.113.44') {
          items.push({
            label: 'Malicious Login Source IP',
            status: 'warn',
            detail: '185.215.113.44 hosted the phishing website, whereas the attacker logged into M365 from a different impossible-travel IP in M365-AUTH-GW logs.'
          });
        } else if (ipVal === '193.170.88.14' || ipVal === '89.176.42.19') {
          items.push({
            label: 'Malicious Login Source IP',
            status: 'miss',
            detail: ipVal + ' is a benign corporate/travel IP. Check the IMPOSSIBLE TRAVEL sign-in event in LogViewer.'
          });
        } else {
          items.push({
            label: 'Malicious Login Source IP',
            status: 'miss',
            detail: 'Provide the attacker IPv4 address observed in the M365-AUTH-GW impossible-travel sign-in event.'
          });
        }

        // 3. Phishing Lookalike Domain
        const domVal = normalize(draft.phishingDomain || '');
        const domRaw = normalizePayload(draft.phishingDomain || '');
        if (domVal === 'login-micros0ft-auth.com' || domRaw.indexOf('login-micros0ft-auth.com') !== -1) {
          items.push({
            label: 'Phishing Lookalike Domain',
            status: 'pass',
            detail: 'Accurate. login-micros0ft-auth.com hosted the spoofed Microsoft OAuth consent page.'
          });
        } else {
          items.push({
            label: 'Phishing Lookalike Domain',
            status: 'miss',
            detail: 'Inspect the phishing email link and FIN-WKSTN-04 DNS logs for the spoofed Microsoft domain (watch the "0" in micros0ft).'
          });
        }

        // 4. Attacker Forwarding Address
        const fwdVal = normalizePayload(draft.forwardingAddress || '');
        if (fwdVal === 'ap-settlements@meridian-billing-eu.com') {
          items.push({
            label: 'Attacker Forwarding Address',
            status: 'pass',
            detail: 'Accurate. The New-InboxRule "InvoiceSync" silently forwarded invoice emails to ap-settlements@meridian-billing-eu.com.'
          });
        } else if (fwdVal.indexOf('meridian-billing-eu.com') !== -1) {
          items.push({
            label: 'Attacker Forwarding Address',
            status: 'warn',
            detail: 'Right lookalike domain, but include the full attacker email address configured in ForwardTo (check EVT-7019).'
          });
        } else {
          items.push({
            label: 'Attacker Forwarding Address',
            status: 'miss',
            detail: 'Check the New-InboxRule Exchange audit event in LogViewer for the external ForwardTo email address.'
          });
        }

        return items;
      }
    }
  };

  CTIOS.registerCase(case02);
})(window);
