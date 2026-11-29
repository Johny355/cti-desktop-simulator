/* ==========================================================================
   SENTINEL OS // Case 06 Dataset (INC-2026-06)
   "Exposed Cloud Storage & S3 Data Exfiltration" (Medium)
   42 Logs across 2 Hosts (CLOUD-AUDIT-01, DEV-WKSTN-02), 1 Verifiable Red
   Herring (Nightly Backup Sync), Leaked IAM Key in Code/Paste Search ->
   Threat Forum Actor (s3_reaper_eu) -> Extortion Leak Domain
   ========================================================================== */

(function (global) {
  'use strict';

  const CTIOS = global.CTIOS;
  if (!CTIOS || typeof CTIOS.registerCase !== 'function') return;

  const LEAKED_IAM_KEY = 'AKIA7X9Q4MERIDIAN82K';
  const BENIGN_BACKUP_KEY = 'AKIA4M9R2BACKUP8810A';
  const EXPOSED_BUCKET = 'meridian-freight-invoices-prod';

  function buildCase06Logs() {
    const noiseTemplates = [
      { host: 'CLOUD-AUDIT-01', eventType: 'Network', source: 'CloudTrail-S3', details: 'PutObject s3://meridian-dr-backups-eu/nightly/db_20261130.tar.gz by svc-cloud-backup (' + BENIGN_BACKUP_KEY + ') from 52.29.44.10 (HTTP 200)', payload: { user: 'svc-cloud-backup', iam_key: BENIGN_BACKUP_KEY, src_ip: '52.29.44.10', bucket: 'meridian-dr-backups-eu', api_call: 'PutObject', status: 200 } },
      { host: 'CLOUD-AUDIT-01', eventType: 'Auth', source: 'CloudTrail-IAM', details: 'AssumeRole MeridianProdReadOnly by svc-monitoring from 52.29.44.10 (MFA=N/A, internal role)', payload: { user: 'svc-monitoring', src_ip: '52.29.44.10', api_call: 'AssumeRole' } },
      { host: 'DEV-WKSTN-02', eventType: 'Process', source: 'git.exe', details: 'User MERIDIAN\\d.horak ran git status in C:\\Repos\\meridian-s3-export', payload: { win_event_id: 4688, user: 'MERIDIAN\\d.horak', process_name: 'git.exe', host_ip: '10.42.19.14' } },
      { host: 'DEV-WKSTN-02', eventType: 'DNS', source: 'chrome.exe', details: 'Query A github.com -> 140.82.121.4', payload: { src_ip: '10.42.19.14', query: 'github.com', answer: '140.82.121.4' } },
      { host: 'CLOUD-AUDIT-01', eventType: 'Network', source: 'CloudTrail-S3', details: 'GetBucketVersioning s3://meridian-static-assets by svc-ci-deploy from 52.29.44.10 (HTTP 200)', payload: { user: 'svc-ci-deploy', src_ip: '52.29.44.10', bucket: 'meridian-static-assets', api_call: 'GetBucketVersioning' } },
      { host: 'DEV-WKSTN-02', eventType: 'Process', source: 'Code.exe', details: 'VS Code workspace telemetry heartbeat (MERIDIAN\\d.horak)', payload: { win_event_id: 4688, user: 'MERIDIAN\\d.horak', process_name: 'Code.exe' } },
      { host: 'CLOUD-AUDIT-01', eventType: 'Network', source: 'CloudTrail-S3', details: 'ListObjectsV2 s3://meridian-dr-backups-eu/nightly/ by svc-cloud-backup (' + BENIGN_BACKUP_KEY + ') from 52.29.44.10 (14 objects)', payload: { user: 'svc-cloud-backup', iam_key: BENIGN_BACKUP_KEY, src_ip: '52.29.44.10', bucket: 'meridian-dr-backups-eu', api_call: 'ListObjectsV2' } },
      { host: 'DEV-WKSTN-02', eventType: 'Network', source: 'chrome.exe', details: 'TCP 10.42.19.14:52104 -> 140.82.121.4:443 (HTTPS GET github.com, 28.4 KB)', payload: { src_ip: '10.42.19.14', dest_ip: '140.82.121.4', dest_domain: 'github.com' } }
    ];

    const pinned = {
      5: {
        timestamp: '2026-11-30 01:12:08.412',
        host: 'DEV-WKSTN-02',
        eventType: 'Process',
        source: 'git.exe',
        details: 'git.exe push origin main (repo: dhorak-dev/meridian-s3-export — included untracked .env file with AWS_ACCESS_KEY_ID=' + LEAKED_IAM_KEY + ')',
        payload: { win_event_id: 4688, user: 'MERIDIAN\\d.horak', host_ip: '10.42.19.14', process_name: 'git.exe', command_line: 'git push origin main', repo: 'dhorak-dev/meridian-s3-export', iam_key: LEAKED_IAM_KEY }
      },
      11: {
        timestamp: '2026-11-30 01:28:14.205',
        host: 'CLOUD-AUDIT-01',
        eventType: 'Auth',
        source: 'CloudTrail-STS',
        details: 'GetCallerIdentity succeeded for IAM key ' + LEAKED_IAM_KEY + ' (user: dev-s3-exporter) from unrecognized external IP 194.169.175.42 (User-Agent: aws-cli/2.17.0 Python/3.11)',
        payload: { user: 'dev-s3-exporter', iam_key: LEAKED_IAM_KEY, src_ip: '194.169.175.42', api_call: 'GetCallerIdentity', user_agent: 'aws-cli/2.17.0' }
      },
      14: {
        timestamp: '2026-11-30 01:28:39.771',
        host: 'CLOUD-AUDIT-01',
        eventType: 'Network',
        source: 'CloudTrail-S3',
        details: 'ListBuckets called by ' + LEAKED_IAM_KEY + ' from 194.169.175.42 — enumerated 4 corporate buckets including ' + EXPOSED_BUCKET,
        payload: { user: 'dev-s3-exporter', iam_key: LEAKED_IAM_KEY, src_ip: '194.169.175.42', api_call: 'ListBuckets', bucket: EXPOSED_BUCKET }
      },
      17: {
        timestamp: '2026-11-30 01:29:05.118',
        host: 'CLOUD-AUDIT-01',
        eventType: 'Network',
        source: 'CloudTrail-S3',
        details: 'ALERT ListObjectsV2 burst on s3://' + EXPOSED_BUCKET + ' by ' + LEAKED_IAM_KEY + ' from 194.169.175.42 (14,820 invoice PDFs & CSV manifests listed)',
        payload: { user: 'dev-s3-exporter', iam_key: LEAKED_IAM_KEY, src_ip: '194.169.175.42', bucket: EXPOSED_BUCKET, api_call: 'ListObjectsV2', object_count: 14820 }
      },
      21: {
        timestamp: '2026-11-30 01:30:12.604',
        host: 'CLOUD-AUDIT-01',
        eventType: 'Network',
        source: 'CloudTrail-S3',
        details: 'ALERT Bulk GetObject exfiltration: s3://' + EXPOSED_BUCKET + '/2026-Q4/eu_client_invoices_batch1.zip downloaded by ' + LEAKED_IAM_KEY + ' from 194.169.175.42 (812 MB)',
        payload: { user: 'dev-s3-exporter', iam_key: LEAKED_IAM_KEY, src_ip: '194.169.175.42', bucket: EXPOSED_BUCKET, api_call: 'GetObject', bytes_out: 851443712 }
      },
      26: {
        timestamp: '2026-11-30 01:33:48.990',
        host: 'CLOUD-AUDIT-01',
        eventType: 'Network',
        source: 'CloudTrail-S3',
        details: 'ALERT Bulk GetObject exfiltration: s3://' + EXPOSED_BUCKET + '/2026-Q4/customs_manifests_master.csv & 14,818 files pulled by ' + LEAKED_IAM_KEY + ' from 194.169.175.42 (1.62 GB)',
        payload: { user: 'dev-s3-exporter', iam_key: LEAKED_IAM_KEY, src_ip: '194.169.175.42', bucket: EXPOSED_BUCKET, api_call: 'GetObject', bytes_out: 1739461754 }
      },
      32: {
        timestamp: '2026-11-30 01:38:15.302',
        host: 'CLOUD-AUDIT-01',
        eventType: 'Network',
        source: 'CloudTrail-S3',
        details: 'GetBucketPolicyStatus s3://' + EXPOSED_BUCKET + ' by ' + LEAKED_IAM_KEY + ' from 194.169.175.42 (confirmed private ACL, accessed via stolen IAM key)',
        payload: { user: 'dev-s3-exporter', iam_key: LEAKED_IAM_KEY, src_ip: '194.169.175.42', bucket: EXPOSED_BUCKET, api_call: 'GetBucketPolicyStatus' }
      },
      39: {
        timestamp: '2026-11-30 01:44:02.110',
        host: 'CLOUD-AUDIT-01',
        eventType: 'Auth',
        source: 'GuardDuty-Alert',
        details: 'P2 Finding Exfiltration:S3/AnomalousBehavior — 2.43 GB read from ' + EXPOSED_BUCKET + ' via ' + LEAKED_IAM_KEY + ' from 194.169.175.42 (escalated to CTI Desk)',
        payload: { alert_id: 'INC-2026-06', bucket: EXPOSED_BUCKET, iam_key: LEAKED_IAM_KEY, src_ip: '194.169.175.42', bytes_out: 2609192632 }
      }
    };

    const out = [];
    for (let i = 0; i < 42; i += 1) {
      const id = 'EVT-' + (6001 + i);
      if (pinned[i]) {
        out.push(Object.assign({ id: id }, pinned[i]));
        continue;
      }
      const tpl = noiseTemplates[i % noiseTemplates.length];
      const totalSec = i * 50 + 10;
      const mins = Math.floor(totalSec / 60);
      const secs = totalSec % 60;
      const ts = '2026-11-30 01:' + String(mins).padStart(2, '0') + ':' + String(secs).padStart(2, '0') + '.' + String((i * 173) % 997).padStart(3, '0');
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

  const case06 = {
    caseId: 'INC-2026-06',
    title: 'Exposed Cloud Storage & S3 Data Exfiltration',
    shortLabel: 'INC-2026-06 — Cloud Storage & S3 Exfil (Medium)',
    difficulty: 'Medium',
    affectedAsset: 'CLOUD-AUDIT-01 / DEV-WKSTN-02',

    emails: [
      {
        id: 'c6-mail-001',
        fromName: 'Cloud Security Monitoring',
        fromEmail: 'cloudsec@meridian-logistics.eu',
        to: 'cti-desk@meridian-logistics.eu',
        date: '2026-11-30 01:46',
        dateHeader: 'Mon, 30 Nov 2026 01:46:10 +0000',
        subject: '[ALERT] GuardDuty S3 Bulk Exfiltration Finding on CLOUD-AUDIT-01',
        snippet: 'Over 2.4 GB downloaded from production S3 storage via an IAM access key from an external European VPS...',
        escalated: true,
        attachments: [],
        body:
          'CTI Desk,\n\n' +
          'AWS GuardDuty raised a high-severity S3 exfiltration alert on CLOUD-AUDIT-01 at 01:44 UTC. Over 14,800 objects (~2.43 GB) were pulled from production storage by an unrecognized external IP.\n\n' +
          'Please determine:\n' +
          '  1. Which S3 bucket and IAM Access Key ID were abused (ignore the authorized nightly backup sync job).\n' +
          '  2. How the IAM credentials leaked (check DEV-WKSTN-02 logs & Code / Paste Search).\n' +
          '  3. Who is scraping our bucket and whether our data is already listed on an extortion/leak portal (Threat Forum).\n\n' +
          '— Cloud Security Monitoring',
        rawSource:
          'From: Cloud Security Monitoring <cloudsec@meridian-logistics.eu>\n' +
          'To: cti-desk@meridian-logistics.eu\n' +
          'Date: Mon, 30 Nov 2026 01:46:10 +0000\n' +
          'Subject: [ALERT] GuardDuty S3 Bulk Exfiltration Finding on CLOUD-AUDIT-01\n' +
          'X-Meridian-Ticket: INC-2026-06'
      },
      {
        id: 'c6-mail-002',
        fromName: 'Platform Infrastructure Ops',
        fromEmail: 'infra-ops@meridian-logistics.eu',
        to: 'soc-team@meridian-logistics.eu',
        date: '2026-11-29 23:00',
        dateHeader: 'Sun, 29 Nov 2026 23:00:00 +0000',
        subject: 'Authorized Nightly S3 Backup Sync Window (01:00 – 02:00 UTC)',
        snippet: 'Confirming svc-cloud-backup (AKIA4M9R2BACKUP8810A) from 52.29.44.10 writing to meridian-dr-backups-eu...',
        escalated: false,
        attachments: [],
        body:
          'SOC Team,\n\n' +
          'As scheduled, our automated disaster-recovery sync (`svc-cloud-backup`, IAM key `AKIA4M9R2BACKUP8810A`) runs nightly from our Frankfurt AWS NAT gateway `52.29.44.10` targeting bucket `meridian-dr-backups-eu`. Please exclude this baseline job from S3 anomaly escalations.\n\n' +
          '— Platform Infrastructure Ops',
        rawSource:
          'From: Platform Infrastructure Ops <infra-ops@meridian-logistics.eu>\n' +
          'To: soc-team@meridian-logistics.eu\n' +
          'Date: Sun, 29 Nov 2026 23:00:00 +0000\n' +
          'Subject: Authorized Nightly S3 Backup Sync Window (01:00 – 02:00 UTC)'
      }
    ],

    logs: buildCase06Logs(),

    osint: {
      hq: { label: 'Meridian HQ (Frankfurt, DE)', lat: 50.1109, lon: 8.6821 },

      virustotal: {
        '194.169.175.42': {
          indicator: '194.169.175.42',
          type: 'IPv4 Address',
          label: 'Automated GitHub Secret Scraper & S3 Extortion Host',
          verdict: 'malicious',
          detections: 26,
          totalEngines: 92,
          tags: ['cloud-scraper', 's3-exfil', 'extortion-host', 'm247'],
          metadata: {
            'ASN / Org': 'AS9009 M247 Europe SRL (Bucharest, RO)',
            'Hosted Domain': 'cloudleaks-vault.xyz',
            'Activity': 'Monitors public GitHub commits for AKIA keys and bulk-downloads S3 buckets within minutes'
          },
          vendors: [
            { engine: 'Mandiant Threat Intel', result: 'CloudExtortion.S3Reaper.Scraper' },
            { engine: 'CrowdStrike', result: 'Malicious.CloudKeyAbuse' }
          ]
        },
        'cloudleaks-vault.xyz': {
          indicator: 'cloudleaks-vault.xyz',
          type: 'Domain',
          label: 'Data Extortion & Cloud Leak Portal (s3_reaper_eu)',
          verdict: 'malicious',
          detections: 31,
          totalEngines: 92,
          tags: ['extortion-portal', 'data-leak', 's3-reaper'],
          metadata: {
            'Resolved IP': '194.169.175.42',
            'Registered': '2026-10-08 UTC',
            'Operator Handle': 's3_reaper_eu'
          },
          vendors: [
            { engine: 'Recorded Future', result: 'Active Extortion Leak Site' },
            { engine: 'Proofpoint', result: 'Malicious Data Broker Portal' }
          ]
        },
        '52.29.44.10': {
          indicator: '52.29.44.10',
          type: 'IPv4 Address',
          label: 'Meridian AWS Frankfurt NAT Gateway (Benign)',
          verdict: 'clean',
          detections: 0,
          totalEngines: 92,
          tags: ['aws-eu-central-1', 'benign'],
          metadata: { 'ASN / Org': 'AS16509 Amazon.com, Inc. (Frankfurt, DE)' },
          vendors: []
        }
      },

      whois: {
        '194.169.175.42': {
          query: '194.169.175.42',
          objectType: 'IPv4 Netblock',
          registrar: 'RIPE NCC',
          created: '2021-03-18 UTC',
          updated: '2026-10-08 UTC',
          expires: 'N/A (Allocated Netblock)',
          registrantOrg: 'M247 Europe SRL — Bucharest VPS',
          registrantCountry: 'RO',
          asn: 'AS9009',
          cidr: '194.169.175.0/24',
          status: ['ASSIGNED PA'],
          nameServers: ['ns1.m247.ro'],
          abuseEmail: 'abuse@m247.com'
        },
        'cloudleaks-vault.xyz': {
          query: 'cloudleaks-vault.xyz',
          objectType: 'Domain',
          registrar: 'Nicenic International Group Co.',
          created: '2026-10-08 19:14:22 UTC',
          updated: '2026-11-29 10:00:00 UTC',
          expires: '2027-10-08 19:14:22 UTC',
          registrantOrg: 'REDACTED FOR PRIVACY',
          registrantCountry: 'PA',
          status: ['clientTransferProhibited'],
          nameServers: ['ns1.bulletproof-dns.xyz', 'ns2.bulletproof-dns.xyz'],
          abuseEmail: 'abuse@nicenic.net'
        }
      },

      shodanAliases: {
        'cloudleaks-vault.xyz': '194.169.175.42'
      },

      shodan: {
        '194.169.175.42': {
          ip: '194.169.175.42',
          hostnames: ['cloudleaks-vault.xyz'],
          org: 'M247 Europe SRL',
          isp: 'M247 Dedicated Infrastructure',
          asn: 'AS9009',
          country: 'Romania (Bucharest)',
          lastSeen: '2026-11-30 01:20 UTC',
          services: [
            {
              port: 443,
              proto: 'TCP/HTTPS',
              product: 'nginx/1.24.0',
              banner: 'HTTP/1.1 200 OK\nServer: nginx/1.24.0\nX-Vault-Operator: s3_reaper_eu\nTLS-CN: cloudleaks-vault.xyz'
            }
          ]
        }
      },

      geoip: {
        '194.169.175.42': {
          ip: '194.169.175.42',
          city: 'Bucharest',
          country: 'Romania',
          lat: 44.4268,
          lon: 26.1025,
          asn: 'AS9009',
          org: 'M247 Europe SRL',
          verdict: 'malicious',
          context: 'Source IP of bulk S3 GetObject exfiltration from meridian-freight-invoices-prod & host of cloudleaks-vault.xyz.'
        },
        '52.29.44.10': {
          ip: '52.29.44.10',
          city: 'Frankfurt',
          country: 'Germany',
          lat: 50.1109,
          lon: 8.6821,
          asn: 'AS16509',
          org: 'Amazon Web Services (Meridian eu-central-1)',
          verdict: 'clean',
          context: 'Authorized corporate NAT gateway for nightly S3 backups.'
        },
        '140.82.121.4': {
          ip: '140.82.121.4',
          city: 'Amsterdam',
          country: 'Netherlands',
          lat: 52.3676,
          lon: 4.9041,
          asn: 'AS36459',
          org: 'GitHub, Inc.',
          verdict: 'clean',
          context: 'Benign GitHub git push / web traffic.'
        }
      },

      codePaste: [
        {
          id: 'cp-601',
          platform: 'GitHub Public Commit (Indexed)',
          title: '.env committed to dhorak-dev/meridian-s3-export',
          author: 'dhorak-dev (MERIDIAN\\d.horak)',
          date: '2026-11-30 01:12 UTC',
          repo: 'dhorak-dev/meridian-s3-export',
          keywords: [LEAKED_IAM_KEY, EXPOSED_BUCKET, 'dhorak-dev', 'meridian-s3-export', '.env'],
          snippet:
            '# Accidentally pushed production .env configuration\n' +
            'AWS_REGION=eu-central-1\n' +
            'AWS_ACCESS_KEY_ID=' + LEAKED_IAM_KEY + '\n' +
            'AWS_SECRET_ACCESS_KEY=9xK2pL7vQ4mN8rT1wZ5bC3fH6jD0sA2eU8yV4xM1\n' +
            'S3_BUCKET=' + EXPOSED_BUCKET
        },
        {
          id: 'cp-602',
          platform: 'Pastebin Cloud-Scraper Feed',
          title: 'Fresh EU Logistics S3 Dump — 2.4GB Invoices',
          author: 's3_reaper_eu',
          date: '2026-11-30 01:41 UTC',
          repo: 'pastebin.com/raw/S3R-9942',
          keywords: [LEAKED_IAM_KEY, EXPOSED_BUCKET, 's3_reaper_eu', 'cloudleaks-vault.xyz'],
          snippet:
            'Target Bucket: ' + EXPOSED_BUCKET + '\n' +
            'Key Harvested From GitHub: ' + LEAKED_IAM_KEY + '\n' +
            'Status: 14,820 invoice PDFs & customs manifests mirrored.\n' +
            'Contact / Sample Mirror: s3_reaper_eu -> https://cloudleaks-vault.xyz'
        }
      ],

      threatForum: [
        {
          handle: 's3_reaper_eu',
          aliases: ['CloudReaper', 'BucketBroker'],
          forum: 'BreachMarket / DataBroker Underground',
          role: 'Automated Cloud Key Scraper & Extortion Broker',
          registered: '2024-06-12',
          reputation: 'Active Data Extortion Actor',
          summary:
            'Operates real-time GitHub commit scrapers harvesting exposed AWS IAM keys (`AKIA...`) and monetizing exfiltrated S3 buckets on cloudleaks-vault.xyz.',
          keywords: ['s3_reaper_eu', 'cloudleaks-vault.xyz', '194.169.175.42', EXPOSED_BUCKET, LEAKED_IAM_KEY],
          linkedInfra: [
            { value: 'cloudleaks-vault.xyz', type: 'domain', label: 'Extortion Portal' },
            { value: '194.169.175.42', type: 'ipv4', label: 'Scraper & Leak Host' }
          ],
          posts: [
            {
              title: '[SELLING] Meridian Logistics EU Q4 Invoices & Customs Data (2.43 GB)',
              board: 'Databases & Corporate Leaks',
              date: '2026-11-30',
              body:
                'Fresh scrape pulled directly from s3://meridian-freight-invoices-prod via leaked developer AWS key. Full mirror staged on cloudleaks-vault.xyz (194.169.175.42). DM s3_reaper_eu for buyout before public release.'
            }
          ]
        }
      ],

      sandbox: {},
      strings: {},
      httpHeaders: {
        'https://cloudleaks-vault.xyz': [
          'HTTP/1.1 200 OK',
          'Server: nginx/1.24.0',
          'X-Vault-Operator: s3_reaper_eu',
          'Content-Type: text/html; charset=utf-8'
        ],
        'cloudleaks-vault.xyz': [
          'HTTP/1.1 200 OK',
          'Server: nginx/1.24.0',
          'X-Vault-Operator: s3_reaper_eu'
        ]
      },
      dns: {
        'cloudleaks-vault.xyz': {
          A: ['cloudleaks-vault.xyz. 300 IN A 194.169.175.42']
        }
      }
    },

    teamchat: {
      triageChannelName: 'inc-2026-06-triage',
      triageTopic: 'S3 Cloud Storage Exfiltration & Credential Leak · CLOUD-AUDIT-01',
      triageMessages: [
        {
          author: 'Cloud Security Monitoring',
          initials: 'CS',
          role: 'SOC Alert',
          kind: 'bot',
          time: '01:46',
          body:
            'Medium Incident Opened (INC-2026-06): GuardDuty flagged 2.43 GB of anomalous S3 GetObject downloads on CLOUD-AUDIT-01. Identify the exposed bucket, compromised IAM key, attacker IP, and actor handle / leak portal.'
        }
      ],
      dmMessages: [
        {
          author: 'Marek Novák',
          initials: 'MN',
          role: 'Lead CTI Analyst',
          kind: 'mentor',
          time: '01:47',
          body:
            'Good cloud-OSINT pivot case here. First rule out the nightly backup job mentioned in Mail Client, then isolate the real S3 exfil logs in LogViewer (Regex `AKIA[A-Z0-9]+` works great!). Once you have the leaked key or bucket name, pivot into Code / Paste Search and Threat Forum.'
        }
      ],
      hints: [
        {
          id: 'h6-1',
          question: 'Which IAM key and bucket are malicious vs the red herring?',
          reply:
            'Check the Platform Infrastructure Ops email in Mail Client — `svc-cloud-backup` (`AKIA4M9R2BACKUP8810A`) from `52.29.44.10` writing to `meridian-dr-backups-eu` is legitimate. Filter LogViewer for `GetObject` or `194.169.175.42` to isolate the real exfiltration.'
        },
        {
          id: 'h6-2',
          question: 'How did the attacker get the IAM access key?',
          reply:
            'Search the compromised IAM key (`AKIA7X9Q4MERIDIAN82K`) or bucket name (`meridian-freight-invoices-prod`) inside OSINT Browser → **Code / Paste Search** to find both the leaked developer `.env` commit and the scraper\'s Pastebin post.'
        },
        {
          id: 'h6-3',
          question: 'How do I identify the threat actor and extortion domain?',
          reply:
            'Take the author handle (`s3_reaper_eu`) from Code / Paste Search and look it up in OSINT Browser → **Threat Forum** to confirm their extortion portal domain and linked IP.'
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
          key: 'exposedBucket',
          label: 'Exposed S3 Bucket / Resource Name',
          hint: 'Production bucket exfiltrated by the attacker',
          placeholder: 'e.g. meridian-...',
          stixType: 'artifact'
        },
        {
          key: 'compromisedIamKey',
          label: 'Compromised IAM Access Key ID',
          hint: 'Leaked AWS key starting with AKIA...',
          placeholder: 'e.g. AKIA...',
          stixType: 'apikey'
        },
        {
          key: 'maliciousIp',
          label: 'Malicious Source IP',
          hint: 'External IP performing ListObjectsV2 & bulk GetObject',
          placeholder: 'e.g. 194.169.x.x',
          stixType: 'ipv4'
        },
        {
          key: 'actorOrLeakDomain',
          label: 'Threat Actor Handle or Extortion Leak Domain',
          hint: 'Identified via Code/Paste Search & Threat Forum',
          placeholder: 'e.g. handle or leak domain',
          stixType: 'threat_actor'
        }
      ],
      mitreOptions: [
        { id: 'T1530', name: 'Data from Cloud Storage', tactic: 'Collection', correct: true, reason: 'Attacker enumerated and downloaded 14,820 objects (2.43 GB) from S3 bucket meridian-freight-invoices-prod.' },
        { id: 'T1552.001', name: 'Unsecured Credentials: Credentials In Files', tactic: 'Credential Access', correct: true, reason: 'Hardcoded AWS IAM key AKIA7X9Q4MERIDIAN82K was pushed in a public .env file.' },
        { id: 'T1567', name: 'Exfiltration Over Web Service', tactic: 'Exfiltration', correct: true, reason: 'Bulk invoice archives were pulled directly over AWS S3 HTTPS API and staged to an external leak portal.' },
        { id: 'T1110', name: 'Brute Force', tactic: 'Credential Access', correct: false, reason: 'Distractor: Credentials were harvested from a public GitHub commit, not brute-forced.' },
        { id: 'T1486', name: 'Data Encrypted for Impact', tactic: 'Impact', correct: false, reason: 'Distractor: Data was exfiltrated for extortion, not encrypted in-place.' }
      ],
      evaluate: function (draft, normalize, normalizePayload) {
        const items = [];

        const bucket = normalizePayload(draft.exposedBucket || '').replace(/^s3:\/\//, '').replace(/\/.*$/, '');
        if (bucket === EXPOSED_BUCKET) {
          items.push({ label: 'Exposed S3 Bucket', status: 'pass', detail: 'Accurate. s3://meridian-freight-invoices-prod suffered 2.43 GB of unauthorized GetObject reads.' });
        } else if (bucket === 'meridian-dr-backups-eu') {
          items.push({ label: 'Exposed S3 Bucket', status: 'miss', detail: 'Red Herring: meridian-dr-backups-eu is the authorized nightly DR backup bucket. Check the GuardDuty GetObject events.' });
        } else {
          items.push({ label: 'Exposed S3 Bucket', status: 'miss', detail: 'Identify the production S3 bucket exfiltrated in CLOUD-AUDIT-01 logs.' });
        }

        const keyVal = String(draft.compromisedIamKey || '').trim().toUpperCase();
        if (keyVal === LEAKED_IAM_KEY) {
          items.push({ label: 'Compromised IAM Access Key ID', status: 'pass', detail: 'Accurate. AKIA7X9Q4MERIDIAN82K was leaked in dhorak-dev/meridian-s3-export (.env).' });
        } else if (keyVal === BENIGN_BACKUP_KEY) {
          items.push({ label: 'Compromised IAM Access Key ID', status: 'miss', detail: 'Red Herring: AKIA4M9R2BACKUP8810A belongs to the authorized nightly backup service.' });
        } else {
          items.push({ label: 'Compromised IAM Access Key ID', status: 'miss', detail: 'Locate the abused AWS IAM Access Key ID (AKIA...) in CLOUD-AUDIT-01 or DEV-WKSTN-02 logs.' });
        }

        const ipVal = normalize(draft.maliciousIp || '');
        if (ipVal === '194.169.175.42') {
          items.push({ label: 'Malicious Source IP', status: 'pass', detail: 'Accurate. 194.169.175.42 (Bucharest, RO) performed the S3 scrape and hosts cloudleaks-vault.xyz.' });
        } else {
          items.push({ label: 'Malicious Source IP', status: 'miss', detail: 'Verify the external IP performing bulk GetObject calls in LogViewer and GeoIP Map.' });
        }

        const act = normalizePayload(draft.actorOrLeakDomain || '');
        if (act.indexOf('s3_reaper_eu') !== -1 || act.indexOf('cloudleaks-vault.xyz') !== -1 || act.indexOf('cloudreaper') !== -1) {
          items.push({ label: 'Threat Actor / Leak Domain', status: 'pass', detail: 'Confirmed. Threat actor s3_reaper_eu staged the stolen data on cloudleaks-vault.xyz.' });
        } else {
          items.push({ label: 'Threat Actor / Leak Domain', status: 'miss', detail: 'Pivot from Code / Paste Search into Threat Forum to identify the scraper handle or extortion domain.' });
        }

        return items;
      }
    }
  };

  CTIOS.registerCase(case06);
})(window);
