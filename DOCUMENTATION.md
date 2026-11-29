# SENTINEL OS // Technical & Analyst Documentation

Complete operational handbook, architecture reference, and scenario authoring guide for **SENTINEL // CTI Analyst Workstation** (`v1.0.0`).

---

## Table of Contents

1. [Analyst Tool Guide](#1-analyst-tool-guide)
   - [Desktop Environment & Keyboard Shortcuts](#desktop-environment--keyboard-shortcuts)
   - [Click-to-Pivot & Automatic IOC Highlighting](#click-to-pivot--automatic-ioc-highlighting)
   - [Hardcore Mode & Multi-Stage Dynamic Escalation](#hardcore-mode--multi-stage-dynamic-escalation)
   - [Application Reference](#application-reference)
   - [Terminal Command Reference](#terminal-command-reference)
   - [Decoder (CyberChef Lite) Operations](#decoder-cyberchef-lite-operations)
   - [Detection Engineering (Sigma & YARA Validator)](#detection-engineering-sigma--yara-validator)
2. [Architecture Overview](#2-architecture-overview)
   - [Directory Structure](#directory-structure)
   - [Global Namespace (`window.CTIOS`)](#global-namespace-windowctios)
   - [Event Bus (`CTIOS.bus`)](#event-bus-ctiosbus)
   - [LocalStorage Persistence Keys](#localstorage-persistence-keys)
   - [Universal Split Panes (`CTIOS.attachSplitter`)](#universal-split-panes-ctiosattachsplitter)
3. [Case Authoring Guide](#3-case-authoring-guide)
   - [Registering a New Scenario](#registering-a-new-scenario)
   - [Complete Case Schema (`js/data/caseXX.js`)](#complete-case-schema-jsdatacaseXXjs)
   - [Designing Fair, Deterministic Scenarios](#designing-fair-deterministic-scenarios)

---

## 1. Analyst Tool Guide

### Desktop Environment & Keyboard Shortcuts

| Interaction / Shortcut | Action |
| :--- | :--- |
| **`Ctrl + K`** (or **`Cmd + K`**) | Open / close the **Command Palette** (launch apps, switch cases, toggle Hardcore Mode, snap windows, reset layout, or paste an IOC for instant pivoting). |
| **Drag on empty desktop wallpaper** | Draw a rubber-band **Marquee Selection** box to highlight intersecting desktop icons (`.desktop-icon.selected`). |
| **`Ctrl + Click`** (or **`Cmd + Click`**) on icon | Toggle individual desktop icon selection without launching the app. |
| **Drag desktop icon(s)** | Reposition a single icon or the entire selected icon group; automatically snaps to the `90×96px` desktop grid with collision avoidance and persists across reloads. |
| **`Enter`** (with desktop icons selected) | Launch all currently selected desktop applications. |
| **`Escape`** | Dismiss open overlays in priority order: Command Palette → Desktop Context Menu → IOC Pivot Menu → clear desktop icon selection. |
| **Right-click empty desktop** | Open the clamped **Desktop Context Menu**: *Auto-Arrange Icons*, *Reset Window Layout*, *Open Command Palette*, *Toggle Hardcore Mode*, *Minimize All Windows*. |
| **Window Titlebar Controls** | Snap Left (50%), Snap Right (50%), Minimize, Maximize/Restore, Close, plus drag-to-move and bottom-right resize grip strictly clamped within the workspace. |

### Click-to-Pivot & Automatic IOC Highlighting

`LogViewer` and `Mail Client` automatically detect and style IOCs inline as clickable monospace pills (`.ioc-token`):
* **IPv4 addresses** (`.ioc-type-ipv4`)
* **Domains** (`.ioc-type-domain`)
* **SHA-256 hashes & long hex blobs** (`.ioc-type-sha256`, `.ioc-type-hexblob`)
* **API keys & suspicious Windows paths** (`C:\Users\Public\...`, `C:\ProgramData\...`, `C:\Windows\Temp\...` — `.ioc-type-apikey`, `.ioc-type-winpath`)

Left-clicking or right-clicking any `.ioc-token` opens the **Click-to-Pivot** menu with context-aware actions: *Copy Indicator*, *Lookup in VirusTotal*, *Lookup in WHOIS / RDAP*, *Lookup in Shodan*, *Plot on GeoIP Map*, *Analyze in Malware Sandbox*, *Send to Decoder*, *Pin to Intel Graph*, and *Append to Scratchpad*.

### Hardcore Mode & Multi-Stage Dynamic Escalation

* **Hardcore Mode (`HC`):** Click `HC` in the top bar (or toggle via Command Palette / Desktop Context Menu). Persisted in `localStorage`. When active:
  * Disables Marek's contextual hint buttons in `TeamChat` (`[HARDCORE MODE — HINTS DISABLED]`).
  * Removes automatic `Malicious` / `Benign` color coding, legend tags, and pre-computed threat context from **GeoIP Map** (all external IPs render in neutral amber so the analyst must verify each IP manually via VT/WHOIS/Shodan/Logs).
  * Stamps approved reports and `#case-switcher` progress badges with `HARDCORE` / `✓ [X/X · HC]`.
* **Multi-Stage Dynamic Incident Engine:** Scenarios with `stages` start in Stage 1. When the analyst triggers a defined milestone (e.g., running `strings` on a key artifact, detonating a hash in Malware Sandbox, or decoding a target config in Decoder), Stage 2+ unlocks automatically:
  * Displays an urgent bottom-right toast notification.
  * Appends new `NEW`-badged logs to `LogViewer` (immediately searchable in `LogViewer` and Terminal `grep -E`).
  * Delivers urgent escalation alerts to `TeamChat` and optional `NEW` emails to `Mail Client`.
  * Multi-stage cases also expose a compact **Simulate Next Escalation** / **Reset Stages** control in the `TeamChat` header.

### Application Reference

| App ID | Title | Key Capabilities |
| :--- | :--- | :--- |
| `teamchat` | **TeamChat** | `#inc-2026-XX-triage` channel, Lead Analyst (`Marek Novák`) DM, contextual non-spoiler hints, automated peer-review messages on report submission, stage controls. |
| `mail` | **Mail Client** | Triage inbox, formatted message reader, raw `.eml` / SMTP header view, one-click attachment SHA-256 copy, Click-to-Pivot IOCs. |
| `logs` | **LogViewer** | Fast text or `.*` Regex filtering, SOC Regex Presets (`IPv4`, `SHA-256`, `Base64`, `PowerShell`, `API Keys`), Event Type filter, Key-Value / Raw JSON Event Inspector, `NEW` stage tags. |
| `browser` | **OSINT Browser** | 7 independent tabs (**VirusTotal**, **WHOIS / RDAP**, **Shodan**, **GeoIP Map**, **Code / Paste Search**, **Threat Forum**, **Malware Sandbox**) with automatic defang/refang normalization. |
| `terminal` | **Terminal** | Simulated isolated Linux workstation CLI operating on the active case dataset, with `↑`/`↓` command history. |
| `decoder` | **Decoder** | Sequential CyberChef Lite recipe builder with live output baking, step reordering, swap output-to-input, and one-click Scratchpad append. |
| `graph` | **Intel Graph** | Interactive link-analysis canvas (8 entity types, pan/zoom, Connect mode with directional labeled edges, inline inspector, Auto-Layout, Clear, per-case persistence). |
| `notes` | **CaseNotes & Report** | Per-case `localStorage` Scratchpad, structured CTI Incident Report evaluator, Sigma/YARA rule validator, Markdown (`.md`) and STIX 2.1 (`.json`) exports. |

### Terminal Command Reference

| Command | Description |
| :--- | :--- |
| `help` | List available CLI utilities and usage examples. |
| `ls` | Show active case workspace summary and available inspectable binary/artifact names. |
| `whois <domain_or_ip>` | Query WHOIS / RDAP registration details from the active case dataset. |
| `dig <domain> [A\|TXT\|MX\|NS]` | Query simulated DNS resource records for the active case. |
| `base64 -d <payload>` | Decode Base64 strings (auto-detects UTF-8 vs UTF-16LE PowerShell `-EncodedCommand`). |
| `grep -E "<regex>" [logs\|mail]` | Search active case SIEM logs (including unlocked Stage 2+ logs) or emails with highlighted matches. |
| `strings <artifact_or_sha256>` | Extract ASCII/UTF-8 strings from case binaries or sandbox samples. |
| `curl -I <url_or_domain>` | Inspect simulated HTTP response headers and server banners via the isolated CTI proxy. |
| `clear` | Clear terminal output buffer. |

### Decoder (CyberChef Lite) Operations

* **`From Base64`** — Supports `Auto (UTF-8 / UTF-16LE)`, `UTF-8`, and `UTF-16LE (PowerShell)`.
* **`From Hex`** — Parses hexadecimal byte streams (ignoring spaces, colons, or `0x` prefixes).
* **`XOR`** — Single-byte or repeating multi-byte XOR with `Hex` (e.g., `0x5A`, `0x3C`) or `UTF-8` keys.
* **`ROT13`** — Caesar cipher rotation for alphabetic strings.
* **`URL Decode`** — Decodes percent-encoded strings (`%XX` and `+`).
* **`Defang / Refang`** — Converts between live IOCs and safe briefing notation (`hxxps://`, `[.]`).
* **`Extract IOCs / Regex`** — Extracts deduplicated `IPv4`, `URLs`, `Domains`, `SHA-256`, `Emails`, or custom regular expression matches.

### Detection Engineering (Sigma & YARA Validator)

Scenarios defining `evaluation.detectionChallenge` display a **Detection Engineering** editor in `CaseNotes & Report → Incident Report`:

* **Sigma (YAML):** Supports `title:`, `detection:` with named selection/filter blocks (`selection:`, `selection_*`, `filter_*`), field modifiers (`|contains`, `|contains|all`, `|startswith`, `|endswith`, `|re`), wildcards (`*`), field aliases (`Host`, `EventType`, `Image`/`Source`, `ParentImage`, `CommandLine`/`Details`, `DestinationIp`, `SourceIp`, `QueryName`/`Domain`/`Url`, `User`, `Hashes`/`SHA256`, `EventID`, plus payload keys), and boolean `condition:` expressions (`and`, `or`, `not`, `(...)`, `1 of selection*`, `all of ...`).
* **YARA:** Supports `rule <Name> { strings: $a = "..." nocase /regex/i condition: ... }` with `any of them`, `all of them`, `N of ($prefix*)`, and boolean logic.
* **Pass Criteria:** Must match at least `minTruePositives` events marked `detectionTarget: true` while triggering **strictly `0` False Positives** on benign case logs.
* **Exports:** Validated rules are included in exported `.md` briefings and emitted in STIX 2.1 `.json` bundles as `indicator` SDOs with `pattern_type: "sigma"` or `"yara"`.

---

## 2. Architecture Overview

### Directory Structure

```text
cti-os-sim/
├── index.html                  # Desktop shell, top bar, dock, classic <script defer> imports
├── README.md                   # Project overview, scenario matrix, quick start
├── DOCUMENTATION.md            # Technical & analyst manual (this document)
├── assets/
│   └── screenshot.png          # Workstation preview image
├── css/
│   ├── os.css                  # Core palette, top bar, dock, windows, marquee, context menu, palette
│   └── apps.css                # Styling for all 8 applications, Leaflet dark overrides, detection panel
└── js/
    ├── os.js                   # Core OS: Window Manager, Desktop Interactions, Case Manager,
    │                           # Hardcore Mode, Multi-Stage Engine, IOC Pivot, Command Palette, Bus
    ├── apps/
    │   ├── registry.js         # Registers all 8 desktop apps (id, icons, default bounds)
    │   ├── teamchat.js         # TeamChat mentor & escalation alerts
    │   ├── mail.js             # Mail Client & raw .eml inspector
    │   ├── logs.js             # LogViewer SIEM/EDR table, Regex engine & Event Inspector
    │   ├── browser.js          # 7-tab OSINT Browser & Leaflet GeoIP Map
    │   ├── terminal.js         # Linux analysis CLI
    │   ├── decoder.js          # CyberChef Lite recipe builder
    │   ├── graph.js            # Intel Graph link-analysis workspace
    │   └── notes.js            # CaseNotes, Report Evaluator, Sigma/YARA Engine, MD & STIX 2.1 Export
    └── data/
        ├── case01.js           # INC-2026-01 (Tutorial) — Finance Desk Spearphishing
        ├── case02.js           # INC-2026-02 (Easy) — BEC & OAuth Phishing
        ├── case03.js           # INC-2026-03 (Easy) — Invoice Macro & InfoStealer Dropper
        ├── case04.js           # INC-2026-04 (Easy-Medium) — Compromised VPN & Data Staging
        ├── case05.js           # INC-2026-05 (Medium) — Leaked Credentials & Attribution
        ├── case06.js           # INC-2026-06 (Medium) — Exposed Cloud Storage & S3 Exfiltration
        ├── case07.js           # INC-2026-07 (Medium) — Rogue Browser Extension & Session Hijacking
        ├── case08.js           # INC-2026-08 (Medium) — Exposed SSH Brute-Force & Cryptominer
        ├── case09.js           # INC-2026-09 (Medium-Hard) — Supply-Chain Trojaning
        ├── case10.js           # INC-2026-10 (Medium-Hard) — DNS Tunneling & Covert Exfiltration
        ├── case11.js           # INC-2026-11 (Hard) — Lateral Movement & Living-off-the-Land
        ├── case12.js           # INC-2026-12 (Hard) — AD Kerberoasting & Golden Ticket
        ├── case13.js           # INC-2026-13 (Hard) — SQLi, Web Shell & Internal Pivot
        ├── case14.js           # INC-2026-14 (Hard) — Poisoned CI/CD Pipeline & Secret Harvesting
        ├── case15.js           # INC-2026-15 (Absurd) — APT Intrusion & False Flag Operation
        └── case16.js           # INC-2026-16 (Absurd) — Zero-Day Edge Exploit & Firmware Backdoor
```

All scripts use classic `<script defer>` IIFEs attaching cleanly to `window.CTIOS`—compatible with `file://` local execution and static hosting (GitHub Pages) with zero build pipeline.

### Global Namespace (`window.CTIOS`)

| Category | Key Properties / Methods |
| :--- | :--- |
| **Window Manager** | `CTIOS.wm.open(appId)`, `close(appId)`, `minimize(appId)`, `minimizeAll()`, `restore(appId)`, `toggleMaximize(appId)`, `snapWindow(appId, 'left'\|'right')`, `focus(appId)`, `resetLayout()`, `reRenderAll()` |
| **Case & Progress** | `CTIOS.activeCaseId`, `registerCase(data)`, `getCase(id)`, `getAllCases()`, `getActiveCase()`, `setActiveCase(id)`, `getCaseProgress(id)`, `recordCaseProgress(id, passed, total, isHc)` |
| **Multi-Stage Engine** | `CTIOS.getUnlockedStages(id)`, `isStageUnlocked(id, stageId)`, `getActiveCaseLogs(caseObj)`, `getActiveCaseEmails(caseObj)`, `unlockCaseStage(id, stageId, opts)`, `resetCaseStages(id)`, `notifyMilestone(source, value)`, `showToast(title, body, variant)` |
| **Hardcore Mode** | `CTIOS.isHardcoreMode()`, `setHardcoreMode(bool)`, `toggleHardcoreMode()` |
| **Pivoting & UI Helpers** | `CTIOS.linkifyIocsHtml(text, regex)`, `bindIocPivotDelegation(el)`, `showPivotMenu(x, y, val, type)`, `pivotToBrowser(tab, query)`, `sendToDecoder(val)`, `pinToGraph(label, type)`, `appendToScratchpad(val, type)`, `openCommandPalette()`, `autoArrangeDesktopIcons()`, `attachSplitter(opts)` |
| **App Registry & Badges** | `CTIOS.registerApp(def)`, `getApp(id)`, `getAllApps()`, `setAppBadge(id, count)`, `getAppBadge(id)` |

### Event Bus (`CTIOS.bus`)

| Event Name | Payload | Emitted When |
| :--- | :--- | :--- |
| `os:ready` | `{ apps, activeCaseId }` | Core OS finishes `DOMContentLoaded` initialization. |
| `case:changed` | `{ caseId, caseData }` | User switches active case via Case Switcher or Command Palette. |
| `case:stageUnlocked` | `{ caseId, stageId, stage, silent }` | A dynamic multi-stage escalation unlocks. |
| `case:stagesReset` | `{ caseId }` | Multi-stage progress for a case is reset. |
| `hardcore:changed` | `{ enabled }` | Hardcore Mode is toggled on or off. |
| `report:submitted` | `review` object | Analyst submits an Incident Report in `CaseNotes`. |
| `progress:updated` | `{ caseId, progress }` | Case progress/score is saved to `localStorage`. |
| `browser:pivot` | `{ tab, query }` | Click-to-Pivot or Command Palette targets an open OSINT Browser tab. |
| `decoder:input` | `{ value }` | Click-to-Pivot or Command Palette sends a string to Decoder. |
| `graph:pin` | `{ label, type }` | Click-to-Pivot or Command Palette pins a node to Intel Graph. |
| `scratchpad:appended` | `{ caseId, fullText }` | An IOC or decoded output is appended to CaseNotes Scratchpad. |
| `window:opened` / `closed` / `focused` / `maximized` / `unmaximized` / `snapped` | `{ appId, ... }` | Window lifecycle or geometry changes (used by Leaflet GeoIP `invalidateSize()`). |

### LocalStorage Persistence Keys

| Storage Key | Scope | Contents |
| :--- | :--- | :--- |
| `sentinel_os_case_progress` | Global | Map of `{ [caseId]: { bestScore, totalCount, completed, hardcore, updatedAt } }`. |
| `sentinel_os_hardcore_mode` | Global | `'1'` when Hardcore Mode is enabled, `'0'` otherwise. |
| `sentinel_os_unlocked_stages` | Global | Map of `{ [caseId]: [stageId, ...] }` for unlocked dynamic stages. |
| `sentinel_os_desktop_icon_positions` | Global | Map of `{ [appId]: { x, y } }` for custom dragged desktop icon coordinates. |
| `sentinel_os_<case>_scratchpad` | Per Case | Analyst Scratchpad plain text notes. |
| `sentinel_os_<case>_report_draft` | Per Case | Saved Incident Report form fields, MITRE selections, TLP, and Detection Rule draft. |
| `sentinel_os_<case>_graph` | Per Case | Intel Graph state (`nodes`, `edges`, `panX`, `panY`, `zoom`, `nextId`). |

### Universal Split Panes (`CTIOS.attachSplitter`)

Any app with resizable internal panes binds a `.os-splitter` handle via:

```js
CTIOS.attachSplitter({
  handleEl: splitterEl,       // Divider element (.os-splitter-vertical or .os-splitter-horizontal)
  targetEl: paneEl,           // Resized pane element
  containerEl: appRootEl,     // Flex container enclosing both panes
  direction: 'vertical',      // 'vertical' (col-resize) or 'horizontal' (row-resize)
  side: 'start',              // 'start' (left/top pane) or 'end' (right/bottom pane)
  minSize: 160,               // Minimum px size of targetEl
  minOppositeSize: 240,       // Minimum px size of remaining flex pane
  onResize: () => {}          // Optional callback (e.g., Leaflet map resize)
});
```

---

## 3. Case Authoring Guide

### Registering a New Scenario

1. Create a new self-contained dataset file at `js/data/case07.js`.
2. Wire it in `index.html` right after `js/data/case06.js` (before `js/apps/registry.js`):
   ```html
   <script defer src="js/data/case07.js"></script>
   ```
3. Inside `case07.js`, call `CTIOS.registerCase(caseObj)`. All 8 apps, the top-bar Case Switcher, Progress Tracker, Command Palette, and STIX 2.1/Markdown exporters automatically pick up the new scenario with **zero changes to app code**.

### Complete Case Schema (`js/data/caseXX.js`)

```js
(function (global) {
  'use strict';

  const CTIOS = global.CTIOS;
  if (!CTIOS || typeof CTIOS.registerCase !== 'function') return;

  const caseObj = {
    caseId: 'INC-2026-07',
    title: 'Scenario Title',
    shortLabel: 'INC-2026-07 — Short Switcher Label (Difficulty)',
    difficulty: 'Medium', // Tutorial | Easy-Medium | Medium | Medium-Hard | Hard | Absurd
    affectedAsset: 'HOST-01 / HOST-02',

    // 1. Mail Client messages
    emails: [
      {
        id: 'mail-701',
        fromName: 'SOC Watch',
        fromEmail: 'soc@meridian-logistics.eu',
        to: 'cti-desk@meridian-logistics.eu',
        cc: '',                         // Optional
        date: '2026-12-01 09:15',
        dateHeader: 'Tue, 01 Dec 2026 09:15:00 +0000',
        subject: '[ESCALATION] Alert Summary',
        snippet: 'Preview snippet for inbox list...',
        escalated: true,
        attachments: [
          { name: 'artifact.zip', size: '128 KB', sha256: '<64-hex-sha256>' }
        ],
        body: 'Formatted plain-text message body (IOCs auto-highlighted).',
        rawSource: 'Return-Path: ...\nReceived: ...\nAuthentication-Results: ...'
      }
    ],

    // 2. LogViewer SIEM / EDR / Firewall / Auth telemetry
    logs: [
      {
        id: 'EVT-7001',
        timestamp: '2026-12-01 09:10:04.120',
        host: 'HOST-01',
        eventType: 'Process',           // Process | Network | DNS | Auth (or custom type)
        source: 'powershell.exe',
        details: 'Human-readable event summary (IOCs auto-highlighted).',
        payload: {
          win_event_id: 4688,
          user: 'MERIDIAN\\j.doe',
          process_name: 'powershell.exe',
          command_line: '...',
          dest_ip: '203.0.113.50',
          dest_domain: 'example-c2.org'
        },
        detectionTarget: true           // Required only if evaluation.detectionChallenge is used
      }
    ],

    // 3. Optional: Multi-Stage Dynamic Escalation Engine
    stages: [
      {
        id: 'stage-2',
        label: 'Stage 2 — Escalation Title',
        toastTitle: 'INC-2026-07 // STAGE 2 ESCALATION',
        toastBody: 'Short bottom-right toast summary.',
        triggers: [
          // source: 'sandbox' | 'decoder' | 'terminal' | 'virustotal' | 'whois' | 'shodan' | 'codepaste' | 'forum' | '*'
          { source: 'sandbox', match: '<sha256_or_filename>' },
          { source: 'decoder', match: '<decoded_c2_substring>' },
          { source: 'terminal', match: '<artifact_name>' }
        ],
        logs: [ /* Appended to LogViewer with NEW badge */ ],
        emails: [ /* Prepended to Mail Client with NEW badge */ ],
        teamchat: [
          {
            channelId: 'inc-triage',    // 'inc-triage' or 'dm-marek'
            author: 'SIEM Escalation Bot',
            initials: 'SB',
            role: 'Automated Alert',
            kind: 'bot',                // 'bot' | 'mentor' | 'self'
            time: '09:30',
            body: 'Urgent Stage 2 update...'
          }
        ]
      }
    ],

    // 4. OSINT Browser & Terminal Lookup Dataset
    osint: {
      hq: { label: 'Meridian HQ (Frankfurt, DE)', lat: 50.1109, lon: 8.6821 },

      virustotal: {
        '<normalized_ip_domain_or_sha256>': {
          indicator: '<indicator>',
          type: 'IPv4 Address',         // File (PE32+ DLL) | Domain | IPv4 Address
          label: 'Short Verdict Label',
          verdict: 'malicious',         // 'malicious' | 'clean'
          detections: 24,
          totalEngines: 92,
          tags: ['c2', 'apt'],
          metadata: { 'Key': 'Value' },
          vendors: [{ engine: 'CrowdStrike', result: 'Malicious.Signature' }]
        }
      },

      whois: {
        '<normalized_domain_or_ip>': {
          query: 'example-c2.org',
          objectType: 'Domain',
          registrar: 'Registrar Name',
          created: '2026-11-20 12:00:00 UTC',
          updated: '2026-11-20 12:05:00 UTC',
          expires: '2027-11-20 12:00:00 UTC',
          registrantOrg: 'REDACTED FOR PRIVACY',
          registrantCountry: 'SE',
          asn: 'AS64500',               // Optional (for IP netblocks)
          cidr: '203.0.113.0/24',       // Optional
          status: ['clientTransferProhibited'],
          nameServers: ['ns1.example.net'],
          abuseEmail: 'abuse@registrar.example'
        }
      },

      shodanAliases: { 'example-c2.org': '203.0.113.50' },

      shodan: {
        '203.0.113.50': {
          ip: '203.0.113.50',
          hostnames: ['example-c2.org'],
          org: 'Hosting Provider',
          isp: 'Transit ISP',
          asn: 'AS64500',
          country: 'Country (City)',
          lastSeen: '2026-12-01 08:40 UTC',
          services: [
            { port: 443, proto: 'TCP/HTTPS', product: 'nginx/1.25', banner: 'HTTP/1.1 200 OK\nServer: nginx/1.25' }
          ]
        }
      },

      geoip: {
        '203.0.113.50': {
          ip: '203.0.113.50',
          city: 'Tallinn',
          country: 'Estonia',
          lat: 59.437,
          lon: 24.7536,
          asn: 'AS64500',
          org: 'Hosting Provider',
          verdict: 'malicious',         // 'malicious' | 'clean' (hidden in Hardcore Mode)
          context: 'Human-readable threat context.'
        }
      },

      codePaste: [
        {
          id: 'cp-701',
          platform: 'GitHub Commit',
          title: 'Commit / Paste Title',
          author: 'dev_handle',
          date: '2026-11-25',
          repo: 'dev_handle/repo-name',
          keywords: ['search_term_1', 'dev_handle'],
          snippet: 'Leaked snippet or commit diff...'
        }
      ],

      threatForum: [
        {
          handle: 'actor_handle',
          aliases: ['GROUP NAME', 'APT-XX'],
          forum: 'Forum Name',
          role: 'Operator Role',
          registered: '2023-01-10',
          reputation: 'Verified Operator',
          summary: 'Actor profile summary...',
          keywords: ['actor_handle', 'group name'],
          linkedInfra: [
            { value: 'example-c2.org', type: 'domain', label: 'Primary C2' },
            { value: '203.0.113.50', type: 'ipv4', label: 'C2 Host' }
          ],
          posts: [
            { title: 'Thread Title', board: 'Board Name', date: '2026-11-22', body: 'Post content...' }
          ]
        }
      ],

      sandbox: {
        '<64-hex-sha256>': {
          filename: 'sample.dll',
          sha256: '<64-hex-sha256>',
          fileType: 'PE32+ DLL',
          size: '256 KB',
          verdict: 'malicious',
          score: 95,
          threatLabel: 'Family.Name',
          environment: 'Windows 11 x64',
          processTree: [{ depth: 0, name: 'loader.exe', pid: '4012', cmdline: '...' }],
          networkActivity: [{ type: 'HTTPS C2', dest: 'example-c2.org (203.0.113.50:443)', details: '...' }],
          persistence: [{ kind: 'Scheduled Task', path: '\\TaskName', value: '...' }],
          strings: ['line 1', 'line 2']
        }
      },

      // Terminal-specific `strings`, `curl -I`, and `dig` fixtures
      strings: {
        'sample.dll': { name: 'sample.dll', lines: ['string1', 'string2'] }
      },
      httpHeaders: {
        'https://example-c2.org/sync': ['HTTP/1.1 200 OK', 'Server: nginx/1.25']
      },
      dns: {
        'example-c2.org': { A: ['example-c2.org. 60 IN A 203.0.113.50'] }
      }
    },

    // 5. TeamChat Briefing & Non-Spoiler Mentor Hints
    teamchat: {
      triageChannelName: 'inc-2026-07-triage',
      triageTopic: 'Channel topic summary',
      triageMessages: [
        { author: 'SOC Watch', initials: 'SW', role: 'SOC Alert', kind: 'bot', time: '09:15', body: '...' }
      ],
      dmMessages: [
        { author: 'Marek Novák', initials: 'MN', role: 'Lead CTI Analyst', kind: 'mentor', time: '09:16', body: '...' }
      ],
      hints: [
        { id: 'h7-1', question: 'Hint question button text', reply: 'Helpful non-spoiler guidance.' }
      ]
    },

    // 6. CaseNotes Incident Report & Detection Engineering Grading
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
          key: 'c2Domain',
          label: 'Malicious C2 Domain',
          hint: 'Primary command-and-control domain',
          placeholder: 'e.g. domain.tld',
          stixType: 'domain' // ipv4 | domain | sha256 | apikey | threat_actor | persistence | host | artifact
        }
      ],
      mitreOptions: [
        { id: 'T1059.001', name: 'PowerShell', tactic: 'Execution', correct: true, reason: 'Observed in logs.' },
        { id: 'T1486', name: 'Data Encrypted for Impact', tactic: 'Impact', correct: false, reason: 'Distractor.' }
      ],
      // Optional: renders the Sigma/YARA validator in Incident Report
      detectionChallenge: {
        prompt: 'Author a Sigma or YARA rule catching malicious events with 0 False Positives.',
        minTruePositives: 3,
        sigmaStarter: 'title: INC-2026-07 Detection\ndetection:\n  selection:\n    CommandLine|contains:\n      - \'replace_me\'\n  condition: selection',
        yaraStarter: 'rule INC_2026_07 {\n  strings:\n    $a = "replace_me" nocase\n  condition:\n    any of them\n}'
      },
      evaluate: function (draft, normalize, normalizePayload) {
        const items = [];
        // Push { label, status: 'pass' | 'warn' | 'miss', detail } for each custom field
        return items;
      }
    }
  };

  CTIOS.registerCase(caseObj);
})(window);
```

### Designing Fair, Deterministic Scenarios

* **100% Cross-Tool Consistency:** Every IP, domain, SHA-256 hash, filename, timestamp, and host name referenced in `emails`, `logs`, `osint`, `sandbox`, `strings`, and `teamchat` must match verbatim.
* **No Blind Guessing:** Any multi-layer encoded payload (`Base64`, `Hex`, `XOR`, `ROT13`) must expose its encoding scheme or XOR key deterministically in a loader script, log entry, or `strings` output.
* **Realistic Red Herrings & False-Positive Baselines:** Benign background jobs or red herrings should always be verifiable as legitimate via IT/Ops emails, VirusTotal `0/92` records, or signed corporate paths—never arbitrary traps.
* **Accurate `detectionTarget` Flagging:** When authoring a `detectionChallenge`, mark every genuinely malicious log event in the attack chain with `detectionTarget: true` so analysts writing clean rules targeting real C2 IPs, domains, hashes, or artifacts are never penalized with false positives on true attacker events.
