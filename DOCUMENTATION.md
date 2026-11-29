# SENTINEL OS // Technical & Analyst Documentation

Complete operational handbook, architecture reference, and scenario authoring guide for **SENTINEL // CTI Analyst Workstation** (`v1.1.0` — Technical CTI & OSINT Edition).

---

## Table of Contents

1. [Analyst Tool Guide](#1-analyst-tool-guide)
   - [Desktop Environment, Case Switching & Keyboard Shortcuts](#desktop-environment-case-switching--keyboard-shortcuts)
   - [Click-to-Pivot & Automatic IOC Highlighting](#click-to-pivot--automatic-ioc-highlighting)
   - [Hardcore Mode, Locked Hardcore & Multi-Stage / Timeline Progression](#hardcore-mode-locked-hardcore--multi-stage--timeline-progression)
   - [Application Reference](#application-reference)
   - [OSINT Browser (11 Tabs), Anti-Spoiler GeoIP & Static Decompiler](#osint-browser-11-tabs-anti-spoiler-geoip--static-decompiler)
   - [MISP / Team Intelligence Feed](#misp--team-intelligence-feed)
   - [CTI Executive Assessment (Verdict, Confidence, Diamond Model & BLUF)](#cti-executive-assessment-verdict-confidence-diamond-model--bluf)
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

### Desktop Environment, Case Switching & Keyboard Shortcuts

| Interaction / Shortcut | Action |
| :--- | :--- |
| **`Ctrl + K`** (or **`Cmd + K`**) | Open / close the **Command Palette** (launch apps, switch cases, open the Timeline & Live Monitor modal, toggle Hardcore Mode, snap windows, reset layout, or paste an IOC for instant pivoting). |
| **Drag on empty desktop wallpaper** | Draw a rubber-band **Marquee Selection** box to highlight intersecting desktop icons (`.desktop-icon.selected`). |
| **`Ctrl + Click`** (or **`Cmd + Click`**) on icon | Toggle individual desktop icon selection without launching the app. |
| **Drag desktop icon(s)** | Reposition a single icon or the entire selected icon group; automatically snaps to the `90×96px` desktop grid with collision avoidance and persists across reloads. |
| **`Enter`** (with desktop icons selected) | Launch all currently selected desktop applications. |
| **`Escape`** | Dismiss open overlays in priority order: Timeline Modal → Command Palette → Desktop Context Menu → IOC Pivot Menu → clear desktop icon selection. |
| **Right-click empty desktop** | Open the clamped **Desktop Context Menu**: *Auto-Arrange Icons*, *Reset Window Layout*, *Open Command Palette*, *Toggle Hardcore Mode*, *Minimize All Windows*. |
| **Window Titlebar Controls** | Snap Left (50%), Snap Right (50%), Minimize, Maximize/Restore, Close, plus drag-to-move and bottom-right resize grip strictly clamped within the workspace. |
| **Clean Workspace on Case Switch** | Switching cases via `#case-switcher` or `Ctrl + K` closes all currently open windows (`CTIOS.wm.closeAll()`), clears pending pivot payloads and unread badges, and resets transient app states (Decoder inputs/outputs/recipes, OSINT/GeoIP/Sandbox queries & discovered IP pins, LogViewer filters, and Terminal output). |

### Click-to-Pivot & Automatic IOC Highlighting

`LogViewer`, `Mail Client`, `OSINT Browser`, `Darkweb / TG`, and `MISP Feed` automatically detect and highlight IOCs inline as clean, flat monospace tokens (`.ioc-token` with subtle dotted underlines and hover highlights):
* **IPv4 addresses** (`.ioc-type-ipv4`)
* **Domains** (`.ioc-type-domain`)
* **SHA-256 hashes & long hex blobs** (`.ioc-type-sha256`, `.ioc-type-hexblob`)
* **API keys & suspicious Windows paths** (`C:\Users\Public\...`, `C:\ProgramData\...`, `C:\Windows\Temp\...` — `.ioc-type-apikey`, `.ioc-type-winpath`)

Left-clicking or right-clicking any `.ioc-token` opens the **Click-to-Pivot** menu with context-aware actions: *Copy to Clipboard*, *Lookup in VirusTotal*, *Analyze in Sandbox*, *Lookup in WHOIS / RDAP*, *Lookup in Passive DNS*, *Pivot TLS / Favicon*, *Plot on GeoIP Map*, *Search Code / Paste*, *Search Threat Forum*, *Search Darkweb / Telegram*, *Send to Decoder*, *Pin to Intel Graph*, and *Add to Scratchpad*.

### Hardcore Mode, Locked Hardcore & Multi-Stage / Timeline Progression

* **Hardcore Mode (`HC`):** Click `HC` in the top bar (or toggle via Command Palette / Desktop Context Menu). Persisted in `localStorage`. When active:
  * Disables Marek's contextual hint buttons in `TeamChat` (`[HARDCORE MODE — HINTS DISABLED]`).
  * Removes automatic `Malicious` / `Benign` color coding, legend tags, and pre-computed threat context from **GeoIP Map** (all external IPs render in neutral amber so the analyst must verify each IP manually via VT/WHOIS/Shodan/Logs).
  * Stamps approved reports and `#case-switcher` progress badges with `HARDCORE` / `✓ [X/X · HC]`.
* **Locked Hardcore Mode (`forceHardcore: true`):** `Real-World CTI` scenarios (`INC-2026-17`, `INC-2026-18`) enforce Hardcore Mode automatically. The top-bar `HC` button locks with a padlock icon (`.is-locked`, `disabled`, tooltip: `"Hardcore Mode is locked for Real-World CTI cases"`), and `TeamChat` shows `[REAL-WORLD CTI · HARDCORE LOCKED]`. Switching back to cases `01`–`16` automatically unlocks the toggle and restores the analyst's prior `HC` preference.
* **Multi-Stage Dynamic Escalation (`stages`):** Scenarios like `INC-2026-15` and `INC-2026-16` unlock Stage 2+ automatically upon triggering defined milestones (`sandbox`, `decoder`, `terminal`, etc.), injecting `NEW`-badged logs, urgent `TeamChat` alerts, optional `NEW` emails, and bottom-right toast notifications, with a **Simulate Next Escalation** / **Reset Stages** header control in `TeamChat`.
* **Time-Progression, Phase Lead Gating & Live Monitoring (`timeline`):** `Real-World CTI` scenarios progress across multi-week timeframes (e.g., `Day 1` → `Day 14` or `Day 1` → `Day 10`), displayed in the top-bar **`#topbar-timeline-pill`** (and accessible from `TeamChat`, `MISP Feed`, and `Ctrl + K`):
  * **Automatic Phase Lead Gating:** Each phase defines required leads tracked silently as the analyst investigates in OSINT tabs, Static Decompiler, MISP Feed, Mail, Decoder, Terminal, or CaseNotes. Once all leads for the current phase are uncovered, a non-spoiler toast fires (*"All Day 1 leads uncovered — ready to deploy monitor & advance timeline"*) and the top-bar pill switches to ready state (`Day 1 · Ready (4/4) ▸`).
  * **Premature Advancement Block:** Clicking **Deploy Monitor & Advance** before uncovering all leads blocks advancement with `"You haven't uncovered all available leads in this timeframe yet (X/Y found). Keep investigating before advancing."` without spoiling missing clues.
  * **Active Live Monitor Deployment:** Once all leads are found, the analyst enters a valid **Live Monitor** (YARA rule, TLS/JARM/Favicon fingerprint, Shodan/C2 indicator, or threat actor handle/tag derived from current findings) to advance the timeline and dynamically unlock rotated infrastructure, new logs/emails, Darkweb listings, and partner **MISP Feed** events.

### Application Reference

| App ID | Title | Key Capabilities |
| :--- | :--- | :--- |
| `teamchat` | **TeamChat** | `#inc-2026-XX-triage` channel, Lead Analyst (`Marek Novák`) DM, contextual non-spoiler hints (disabled in Hardcore / Locked Hardcore), automated peer-review messages on report submission, stage & Timeline Monitor controls. |
| `mail` | **Mail Client** | Triage inbox, formatted message reader, raw `.eml` / SMTP header view, one-click attachment SHA-256 copy, Click-to-Pivot IOCs, dynamic `NEW` stage/phase emails. |
| `logs` | **LogViewer** | Fast text or `.*` Regex filtering, SOC Regex Presets (`IPv4`, `SHA-256`, `Base64`, `PowerShell`, `API Keys`), Event Type filter, Key-Value / Raw JSON Event Inspector, `NEW` stage/phase tags. |
| `browser` | **OSINT Browser** | **11 independent tabs** (**VirusTotal**, **WHOIS / RDAP**, **Shodan**, **Passive DNS**, **TLS / Favicon**, **GeoIP Map**, **Code / Paste**, **Threat Forum**, **Darkweb / TG**, **MISP Feed**, **Malware Sandbox**) with automatic defang/refang normalization, anti-spoiler GeoIP tracking, and live timeline OSINT/MISP updates. |
| `terminal` | **Terminal** | Simulated isolated Linux workstation CLI operating on the active case (including unlocked timeline OSINT/logs), with `↑`/`↓` command history. |
| `decoder` | **Decoder** | Sequential CyberChef Lite recipe builder with live output baking, step reordering, swap output-to-input, and one-click Scratchpad append; resets cleanly on case switch. |
| `graph` | **Intel Graph** | Interactive link-analysis canvas (8 entity types, pan/zoom, Connect mode with directional labeled edges, inline inspector, Auto-Layout, Clear, per-case persistence). |
| `notes` | **CaseNotes & Report** | Per-case `localStorage` Scratchpad, structured CTI Incident Report evaluator, optional **CTI Assessment & Diamond Model + BLUF Executive Report**, Sigma/YARA rule validator, Markdown (`.md`) and STIX 2.1 (`.json`) exports. |

### OSINT Browser (11 Tabs), Anti-Spoiler GeoIP & Static Decompiler

All 11 tabs keep independent query state inside the active case and wipe cleanly when switching cases:

1. **VirusTotal (`virustotal`):** Detection ratio, vendor results, tags, and metadata (supports realistic `0/90 Clean` verdicts on zero-day or drop-caught assets).
2. **WHOIS / RDAP (`whois`):** Registrar, dates, registrant org/country, nameservers, GDPR redactions, and stale cached records.
3. **Shodan (`shodan`):** Open ports, service banners, ASN/ISP, hostnames, and stale scan caches.
4. **Passive DNS (`passivedns`):** Forward (domain → IP) and reverse (IP → domain) historical DNS resolutions with record type, first/last seen dates, ASN/notes, and one-click `Rev-pDNS` / `GeoIP` / `Shodan` / `VT` pivots.
5. **TLS / Favicon (`tlsfavicon`):** Infrastructure correlation by TLS certificate SHA-256/SHA-1 fingerprint, JARM hash, Subject/Issuer CN, Favicon MurmurHash3 (`mmh3`), or linked IP/domain, displaying all hosts sharing that stack.
6. **GeoIP Map (`geoip`) — Anti-Spoiler Design:** Starts completely empty (Meridian HQ pin only, `Plot Discovered IPs (0)` disabled, `Clear Pins` hidden) so unqueried case IPs are never spoiled. IPs are added to the case's discovered set strictly when explicitly searched in GeoIP Map or pivoted via Click-to-Pivot, auto-plotting progressively as you investigate and wiping cleanly on case switch.
7. **Code / Paste (`codepaste`):** Simulated GitHub commits, public advisories, and Pastebin breach manifests with match highlighting.
8. **Threat Forum (`forum`):** Underground actor profiles, aliases, forum posts, and linked infrastructure pivots.
9. **Darkweb / TG (`darkweb`):** Simulated Telegram channels, ransomware leak sites, and stealer-log markets with source filter bar (`All Feeds`, `Telegram Channels`, `Ransomware Leaks`, `Stealer Logs`), compact pipe-separated key-value metadata strips, and support for wildcard `*` browsing.
10. **MISP Feed (`misp`):** Live colleague & partner CERT intelligence stream (detailed below).
11. **Malware Sandbox (`sandbox`) & Static Decompiler:** Behavioral detonation telemetry (**Process Tree**, **Network Activity**, **Registry & Persistence**, **Extracted Strings**). When a sample includes `decompiledCode` (single pseudo-C string or multi-function array), a 5th **Static Decompiler** subtab renders a Ghidra-style syntax-highlighted pseudo-C view with line numbers, function selector chips, and a **Copy Pseudo-C** button—critical when a sample triggers sandbox evasion and captures zero runtime network traffic.

### MISP / Team Intelligence Feed

The **MISP Feed** tab in OSINT Browser displays shared threat intelligence events from colleagues and partner CERTs (`caseData.mispFeed` merged with unlocked timeline `extraMispEvents` and analyst-published local events):
* Displays Event ID, sharp `TLP:*` badges (`TLP:CLEAR`, `TLP:GREEN`, `TLP:AMBER`, `TLP:RED`), `NEW · Day X` / `PUBLISHED BY YOU` indicators, author/partner, timestamps, linkified analyst notes, and responsive overflow-safe IOC attribute tables with flat `Pivot` links.
* Automatically refreshes live when a timeline advances (`timeline:advanced` / `misp:updated`).
* **Publish My IOCs to MISP:** Syncs directly with `CaseNotes` (reading the active case's report draft IOCs, MITRE ATT&CK selections, TLP, Verdict/Confidence, BLUF summary, or scratchpad entries from `localStorage`) and publishes a persistent `PUBLISHED BY YOU` MISP event at the top of the feed.

### CTI Executive Assessment (Verdict, Confidence, Diamond Model & BLUF)

When a scenario enables `evaluation.ctiAssessment`, `CaseNotes & Report → Incident Report` renders an additional **CTI Assessment & Diamond Model** block:
* **Verdict:** `True Positive` / `Benign False Positive` / `Inconclusive` (optionally graded if `expectedVerdict` is configured).
* **Confidence Level:** `Low` / `Moderate` / `High` (optionally graded if `expectedConfidence` is configured).
* **Diamond Model Summary:** 4 compact inputs (*Adversary*, *Capability*, *Infrastructure*, *Victim*).
* **BLUF Executive Report:** Free-text narrative textarea (**intentionally never auto-graded**) with a **Copy BLUF Report** button that copies a cleanly formatted intelligence brief (Case ID, TLP, Verdict, Confidence, Diamond Model Summary, and BLUF narrative) to the clipboard for external review. Also included in exported `.md` briefings.

### Terminal Command Reference

| Command | Description |
| :--- | :--- |
| `help` | List available CLI utilities and usage examples. |
| `ls` | Show active case workspace summary and available inspectable binary/artifact names. |
| `whois <domain_or_ip>` | Query WHOIS / RDAP registration details from the active case (including unlocked timeline OSINT). |
| `dig <domain> [A\|TXT\|MX\|NS]` | Query simulated DNS resource records for the active case. |
| `base64 -d <payload>` | Decode Base64 strings (auto-detects UTF-8 vs UTF-16LE PowerShell `-EncodedCommand`). |
| `grep -E "<regex>" [logs\|mail]` | Search active case SIEM logs (including unlocked stage/timeline logs) or emails with highlighted matches. |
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
├── index.html                  # Desktop shell, top bar (+ timeline pill), dock, classic <script defer> imports
├── README.md                   # Project overview, 18-scenario matrix, quick start
├── DOCUMENTATION.md            # Technical & analyst manual (this document)
├── assets/
│   └── screenshot.png          # Workstation preview image
├── css/
│   ├── os.css                  # Core palette, top bar, locked HC, timeline modal, dock, windows, IOC tokens
│   └── apps.css                # Styling for all 8 apps, 11 OSINT tabs, Ghidra Decompiler, MISP, CTI Assessment
└── js/
    ├── os.js                   # Core OS: Shared Utilities, Window Manager (closeAll), Desktop Interactions,
    │                           # Case Manager, Locked Hardcore, Multi-Stage & Timeline Engine, MISP Store,
    │                           # IOC Pivot Menu, Command Palette, Event Bus
    ├── apps/
    │   ├── registry.js         # Registers all 8 desktop apps (id, icons, default bounds)
    │   ├── teamchat.js         # TeamChat mentor, stage escalation & timeline monitor controls
    │   ├── mail.js             # Mail Client, raw .eml inspector & lead tracking hooks
    │   ├── logs.js             # LogViewer SIEM/EDR table, Regex engine & Event Inspector
    │   ├── browser.js          # 11-tab OSINT Browser (Passive DNS, TLS/Favicon, Anti-Spoiler GeoIP Map,
    │   │                       # Darkweb/TG, MISP Feed, Malware Sandbox + Ghidra Static Decompiler)
    │   ├── terminal.js         # Linux analysis CLI (dynamic timeline OSINT aware)
    │   ├── decoder.js          # CyberChef Lite recipe builder (auto-resets on case switch)
    │   ├── graph.js            # Intel Graph link-analysis workspace
    │   └── notes.js            # CaseNotes, Report Evaluator, CTI Assessment/BLUF, Sigma/YARA, MD & STIX 2.1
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
        ├── case16.js           # INC-2026-16 (Absurd) — Zero-Day Edge Exploit & Firmware Backdoor
        ├── case17.js           # INC-2026-17 (Real-World CTI) — Infrastructure Shadow & False Flag Attribution
        └── case18.js           # INC-2026-18 (Real-World CTI) — Telegram Leak Verification & Infostealer Triage
```

All scripts use classic `<script defer>` IIFEs attaching cleanly to `window.CTIOS`—compatible with `file://` local execution and static hosting (GitHub Pages) with zero build pipeline.

### Global Namespace (`window.CTIOS`)

| Category | Key Properties / Methods |
| :--- | :--- |
| **Core Shared Utilities** | `CTIOS.version` (`'1.1.0'`), `DEFAULT_TLP_OPTIONS`, `escapeHtml(str)`, `safeStorageGet(key, fb)`, `safeStorageSet(key, val)`, `safeStorageGetJson(key, fb)`, `safeStorageSetJson(key, val)`, `copyText(text, btnEl)`, `normalizeIndicator(raw)` (also aliased on `CTIOS.data.normalizeIndicator`) |
| **Window Manager** | `CTIOS.wm.open(appId)`, `close(appId)`, `closeAll()`, `minimize(appId)`, `minimizeAll()`, `restore(appId)`, `toggleMaximize(appId)`, `snapWindow(appId, 'left'\|'right')`, `focus(appId)`, `resetLayout()`, `reRenderAll()` |
| **Case & Progress** | `CTIOS.activeCaseId`, `registerCase(data)`, `getCase(id)`, `getAllCases()`, `getActiveCase()`, `setActiveCase(id)`, `getCaseProgress(id)`, `recordCaseProgress(id, passed, total, isHc)` |
| **Multi-Stage & Timeline Engine** | `CTIOS.getUnlockedStages(id)`, `isStageUnlocked(id, stageId)`, `getTimelineState(caseObj)`, `openTimelineModal()`, `closeTimelineModal()`, `attemptAdvanceTimeline(monitorQuery)`, `getActiveCaseLogs(caseObj)`, `getActiveCaseEmails(caseObj)`, `getActiveCaseOsint(caseObj)`, `unlockCaseStage(id, stageId, opts)`, `resetCaseStages(id)`, `notifyMilestone(source, value)`, `showToast(title, body, variant)` |
| **MISP Threat Feed Store** | `CTIOS.getActiveCaseMispEvents(caseObj)`, `publishUserMispEvent(caseId, eventObj)` |
| **Hardcore Mode** | `CTIOS.isHardcoreMode()`, `isHardcoreLocked(caseObj)`, `setHardcoreMode(bool)`, `toggleHardcoreMode()` |
| **Pivoting & UI Helpers** | `CTIOS.linkifyIocsHtml(text, regex)`, `bindIocPivotDelegation(el)`, `showPivotMenu(x, y, val, type)`, `hidePivotMenu()`, `pivotToBrowser(tab, query)`, `sendToDecoder(val)`, `pinToGraph(label, type)`, `appendToScratchpad(val, type)`, `openCommandPalette()`, `closeCommandPalette()`, `autoArrangeDesktopIcons()`, `attachSplitter(opts)` |
| **App Registry & Badges** | `CTIOS.registerApp(def)`, `getApp(id)`, `getAllApps()`, `setAppBadge(id, count)`, `getAppBadge(id)` |

### Event Bus (`CTIOS.bus`)

| Event Name | Payload | Emitted When |
| :--- | :--- | :--- |
| `os:ready` | `{ apps, activeCaseId }` | Core OS finishes `DOMContentLoaded` initialization. |
| `case:changed` | `{ caseId, caseData }` | User switches active case via Case Switcher or Command Palette (triggers transient app state reset). |
| `case:stageUnlocked` | `{ caseId, stageId, stage, silent }` | A dynamic multi-stage escalation or timeline phase unlocks. |
| `case:stagesReset` | `{ caseId }` | Multi-stage / timeline progress, leads, and deployed monitors for a case are reset. |
| `timeline:leadFound` | `{ caseId, timelineState }` | Analyst uncovers a new required lead for the current timeline phase. |
| `timeline:leadsReady` | `{ caseId, timelineState }` | All required leads for the current timeline phase have been uncovered. |
| `timeline:advanced` | `{ caseId, fromPhase, newPhase, monitorQuery }` | Analyst deploys a valid Live Monitor and advances to the next timeline phase. |
| `misp:updated` | `{ caseId, event? }` | A new MISP event is published by the analyst or unlocked by a timeline phase. |
| `hardcore:changed` | `{ enabled, locked }` | Hardcore Mode is toggled or locked/unlocked on case switch. |
| `report:submitted` | `review` object | Analyst submits an Incident Report in `CaseNotes`. |
| `progress:updated` | `{ caseId, progress }` | Case progress/score is saved to `localStorage`. |
| `browser:pivot` | `{ tab, query }` | Click-to-Pivot or Command Palette targets an open OSINT Browser tab. |
| `decoder:input` | `{ value }` | Click-to-Pivot or Command Palette sends a string to Decoder. |
| `graph:pin` | `{ label, type }` | Click-to-Pivot or Command Palette pins a node to Intel Graph. |
| `scratchpad:appended` | `{ caseId, line, fullText }` | An IOC or decoded output is appended to CaseNotes Scratchpad. |
| `layout:reset` | `{ count }` | Open windows are reset to default cascaded layout. |
| `window:opened` / `closed` / `minimized` / `restored` / `focused` / `maximized` / `unmaximized` / `snapped` | `{ appId, ... }` | Window lifecycle or geometry changes (used by Leaflet GeoIP `invalidateSize()`). |

### LocalStorage Persistence Keys

| Storage Key | Scope | Contents |
| :--- | :--- | :--- |
| `sentinel_os_case_progress` | Global | Map of `{ [caseId]: { bestScore, totalCount, completed, hardcore, updatedAt } }`. |
| `sentinel_os_hardcore_mode` | Global | `'1'` when user-toggled Hardcore Mode is enabled, `'0'` otherwise (preserved when entering/leaving locked `Real-World CTI` cases). |
| `sentinel_os_unlocked_stages` | Global | Map of `{ [caseId]: [stageOrPhaseId, ...] }` for unlocked dynamic stages and timeline phases. |
| `sentinel_os_timeline_leads` | Global | Map of `{ [caseId]: [leadId, ...] }` tracking discovered Phase Lead Gating clues. |
| `sentinel_os_timeline_monitors` | Global | Map of `{ [caseId]: { [phaseId]: monitorQuery } }` storing deployed Live Monitor queries/YARA rules. |
| `sentinel_os_user_misp_events` | Global | Map of `{ [caseId]: [mispEvent, ...] }` storing analyst-published MISP Feed events. |
| `sentinel_os_desktop_icon_positions` | Global | Map of `{ [appId]: { x, y } }` for custom dragged desktop icon coordinates. |
| `sentinel_os_<case>_scratchpad` | Per Case | Analyst Scratchpad plain text notes. |
| `sentinel_os_<case>_report_draft` | Per Case | Saved Incident Report form fields, MITRE selections, TLP, Detection Rule, and CTI Assessment/Diamond Model/BLUF fields. |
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

1. Create a new self-contained dataset file at `js/data/case19.js`.
2. Wire it in `index.html` right after `js/data/case18.js` (before `js/apps/registry.js`):
   ```html
   <script defer src="js/data/case19.js"></script>
   ```
3. Inside `case19.js`, call `CTIOS.registerCase(caseObj)`. All 8 apps, the difficulty-grouped top-bar Case Switcher, Progress Tracker, Command Palette, Timeline & Live Monitor engine, MISP Feed, and STIX 2.1/Markdown exporters automatically pick up the new scenario with **zero changes to app code**.

### Complete Case Schema (`js/data/caseXX.js`)

```js
(function (global) {
  'use strict';

  const CTIOS = global.CTIOS;
  if (!CTIOS || typeof CTIOS.registerCase !== 'function') return;

  const caseObj = {
    caseId: 'INC-2026-19',
    title: 'Scenario Title',
    shortLabel: 'INC-2026-19 — Short Switcher Label (Real-World CTI)',
    difficulty: 'Real-World CTI', // Tutorial | Easy | Easy-Medium | Medium | Medium-Hard | Hard | Absurd | Real-World CTI
    forceHardcore: true,          // Optional: auto-enables & locks top-bar HC toggle
    affectedAsset: 'HOST-01 / HOST-02',
    hqLocation: { label: 'Meridian HQ (Frankfurt, DE)', lat: 50.1109, lon: 8.6821 },

    // 1. Mail Client messages
    emails: [
      {
        id: 'mail-1901',
        folder: 'Inbox',
        unread: true,
        escalated: true,
        fromName: 'SOC Tier-2',
        fromEmail: 'soc@meridian-logistics.eu',
        to: 'cti-desk@meridian-logistics.eu',
        cc: '',
        date: '2026-12-01 09:15 UTC',
        dateHeader: 'Tue, 01 Dec 2026 09:15:00 +0000',
        subject: '[ESCALATION] Alert Summary',
        snippet: 'Preview snippet for inbox list...',
        attachments: [
          { filename: 'sample.bin', size: '128 KB', sha256: '<64-hex-sha256>' }
        ],
        body: 'Formatted plain-text message body (IOCs auto-highlighted).',
        rawSource: 'Return-Path: ...\nReceived: ...\nAuthentication-Results: ...'
      }
    ],

    // 2. LogViewer SIEM / EDR / Firewall / Auth telemetry
    logs: [
      {
        id: 'EVT-19001',
        timestamp: '2026-12-01 09:10:04',
        host: 'HOST-01',
        eventType: 'Process',           // Process | Network | DNS | Auth (or custom type)
        type: 'process',                // process | network | dns | vpn (pill tint)
        source: 'EDR-Linux',
        summary: 'Human-readable event summary (IOCs auto-highlighted).',
        details: {
          user: 't.novotny',
          pid: 9814,
          cmdline: '/usr/local/lib/sample.bin --daemon',
          sha256: '<64-hex-sha256>'
        },
        detectionTarget: true           // Required only if evaluation.detectionChallenge is used
      }
    ],

    // 3a. Optional: Classic Milestone Escalation Engine (used in Absurd cases 15-16)
    stages: [
      {
        id: 'stage-2',
        label: 'Stage 2 — Escalation Title',
        toastTitle: 'INC-2026-19 // STAGE 2 ESCALATION',
        toastBody: 'Short bottom-right toast summary.',
        triggers: [{ source: 'sandbox', match: '<sha256_or_filename>' }],
        logs: [],
        emails: [],
        teamchat: []
      }
    ],

    // 3b. Optional: Real-World CTI Timeline Progression, Phase Lead Gating & Live Monitor (v1.1)
    timeline: {
      phases: [
        {
          id: 'day1',
          label: 'Day 1',
          date: '2026-12-01',
          summary: 'Initial triage & dead-end investigation',
          requiredLeads: [
            // sources: ['passivedns' | 'tlsfavicon' | 'decompiler' | 'sandbox' | 'decoder' | 'darkweb' | 'misp' | 'mail' | 'shodan' | 'codepaste' | 'notes' | '*']
            { id: 'lead_1', sources: ['passivedns'], matches: ['example-c2.org', '203.0.113.50'] },
            { id: 'lead_2', sources: ['decompiler'], matches: ['sample.bin', '<64-hex-sha256>'] }
          ],
          monitorPrompt: 'Deploy a Live Monitor (YARA rule, JARM/Favicon hash, or handle pivot) to advance.',
          monitorAccepts: ['2ad2ad0002ad2ad', '203.0.113.50', 'rule '],
          advanceButtonLabel: 'Deploy Monitor & Advance to Day 14'
        },
        {
          id: 'day14',
          label: 'Day 14',
          date: '2026-12-15',
          summary: 'Monitor hit: rotated infrastructure & partner MISP sighting',
          toastTitle: 'LIVE MONITOR HIT // Day 14',
          toastBody: 'Deployed monitor matched rotated C2 + new MISP event arrived.',
          teamchat: [
            { channelId: 'inc-triage', author: 'Jana Dvořáková', initials: 'JD', role: 'Senior CTI', kind: 'peer', time: 'Day 14 · 10:05', body: '...' }
          ],
          extraEmails: [ /* Prepended to Mail Client with NEW badge */ ],
          extraLogs: [ /* Appended to LogViewer with NEW badge */ ],
          extraMispEvents: [ /* Prepended to MISP Feed with NEW · Day 14 badge */ ],
          extraOsint: {
            virustotal: {},
            passiveDns: [],
            tlsFavicon: [],
            darkwebMonitor: [],
            geoip: {}
          }
        }
      ]
    },

    // 4. Optional: MISP / Team Intel Feed baseline events (v1.1)
    mispFeed: [
      {
        id: 'MISP-2026-9001',
        title: 'Partner CERT Sighting / Advisory Title',
        timestamp: '2026-12-01 08:00 UTC',
        tlp: 'TLP:AMBER',               // TLP:CLEAR | TLP:GREEN | TLP:AMBER | TLP:RED
        author: 'CERT-EU Partner Feed',
        threatLevel: 'High',
        notes: 'Corroborating intelligence narrative (IOCs auto-highlighted).',
        tags: ['threat-actor:EXAMPLE', 'tlp:amber'],
        attributes: [
          { type: 'ip-dst', value: '203.0.113.50', comment: 'Rotated C2 relay' },
          { type: 'jarm', value: '2ad2ad0002ad2ad...', comment: 'Shared JARM', pivotTab: 'tlsfavicon' }
        ]
      }
    ],

    // 5. OSINT Browser (11 Tabs) & Terminal Lookup Dataset
    osint: {
      virustotal: {
        '<normalized_ip_domain_or_sha256>': {
          indicator: '<indicator>',
          type: 'Domain',
          verdict: 'clean',             // 'malicious' | 'clean' (supports 0/90 Clean zero-day realism)
          detections: 0,
          totalEngines: 90,
          tags: ['newly-observed', 'zero-detections'],
          metadata: { 'Reputation Note': '0/90 Clean — freshly staged indicator' },
          vendors: [{ engine: 'CrowdStrike', result: 'Undetected' }]
        }
      },

      whois: {
        '<normalized_domain_or_ip>': {
          query: 'example-c2.org',
          registrar: 'PrivacyGuard GmbH',
          created: '2026-11-20',
          expires: '2027-11-20',
          registrantOrg: 'REDACTED FOR PRIVACY (GDPR)',
          registrantCountry: 'REDACTED',
          abuseContact: 'abuse@registrar.example',
          nameServers: ['elena.ns.cloudflare.com'],
          status: 'clientTransferProhibited'
        }
      },

      shodanAliases: { 'example-c2.org': '203.0.113.50' },

      shodan: {
        '203.0.113.50': {
          ip: '203.0.113.50',
          org: 'Hosting Provider [STALE CACHE: 2026-07-04]',
          asn: 'AS64500',
          location: 'Bucharest, Romania (RO)',
          ports: [80, 443],
          services: [
            { port: 80, proto: 'TCP', service: 'HTTP', banner: 'HTTP/1.1 200 OK\nServer: nginx/1.18' }
          ]
        }
      },

      // v1.1 Passive DNS (array or domain-keyed map)
      passiveDns: [
        {
          domain: 'example-c2.org',
          ip: '203.0.113.50',
          recordType: 'A',
          firstSeen: '2026-11-20',
          lastSeen: '2026-11-26',
          asn: 'AS64500',
          org: 'Hosting Provider',
          notes: 'Pre-Cloudflare origin IP exposed before CDN proxy was enabled'
        }
      ],

      // v1.1 TLS / Favicon Infrastructure Correlation Clusters
      tlsFavicon: [
        {
          pivotType: 'JARM + Favicon Hash',
          title: 'Shared C2 Relay Cluster',
          fingerprint: 'sha256:...',
          jarm: '2ad2ad0002ad2ad22c42d42d000000fa9b3c11',
          faviconHash: '-1847291044',
          queryKeys: ['203.0.113.50', 'example-c2.org', '-1847291044'],
          subject: 'CN=cdn-metrics.local',
          issuer: 'CN=Self-Signed CA',
          validFrom: '2026-11-20',
          validTo: '2027-11-20',
          verdict: 'malicious',
          notes: 'Live crawl links primary origin and backup staging relay.',
          linkedHosts: [
            { ip: '203.0.113.50', domain: 'example-c2.org', port: 8443, service: 'HTTPS C2', asn: 'AS64500', firstSeen: '2026-11-20', lastSeen: '2026-12-01' }
          ]
        }
      ],

      // GeoIP Map (anti-spoiler: plotted ONLY after analyst searches or pivots to the IP)
      geoip: {
        '203.0.113.50': {
          ip: '203.0.113.50',
          city: 'Tallinn',
          country: 'Estonia (EE)',
          lat: 59.437,
          lon: 24.7536,
          asn: 'AS64500',
          org: 'Hosting Provider',
          verdict: 'malicious',         // Suppressed in Hardcore / Locked Hardcore Mode
          context: 'Human-readable threat context.'
        }
      },

      codepaste: [
        {
          id: 'cp-1901',
          platform: 'GitHub Advisory / Pastebin',
          title: 'Reference Title',
          author: 'researcher',
          date: '2026-11-25',
          repo: 'org/repo',
          snippet: 'Leaked snippet or historical breach manifest...'
        }
      ],

      forum: [],

      // v1.1 Darkweb / Telegram Monitor feed
      darkwebMonitor: [
        {
          id: 'dw-1901',
          sourceType: 'Telegram Channel', // 'Telegram Channel' | 'Ransomware Leak Site' | 'Stealer Log Market'
          channel: '@actor_channel',
          handle: '@actor_handle',
          timestamp: '2026-12-01 06:15 UTC',
          title: 'Post or Listing Title',
          body: 'Raw channel/leak post text (IOCs auto-highlighted)...',
          tags: ['stealer-log', 'eu-logistics'],
          metadata: { stealerFamily: 'RedLine', price: '$850 USDT' },
          linkedIndicators: ['203.0.113.50']
        }
      ],

      // Malware Sandbox + Optional v1.1 Ghidra-Style Static Decompiler
      sandbox: {
        '<64-hex-sha256>': {
          filename: 'sample.bin',
          sha256: '<64-hex-sha256>',
          fileType: 'ELF64 Executable',
          size: '148 KB',
          verdict: 'clean',             // Can be low score when sandbox evasion occurs
          score: 12,
          threatLabel: 'Linux.Backdoor (Sandbox Evasion)',
          environment: 'Ubuntu 22.04 x64 (EVASION DETECTED)',
          processTree: [{ depth: 0, name: 'sample.bin', pid: 4412, cmdline: '...' }],
          networkActivity: [{ type: 'NONE CAPTURED', dest: '—', details: 'Sandbox evasion detected — inspect Static Decompiler.' }],
          persistence: [{ kind: 'Systemd Timer', path: '~/.config/systemd/user/sample.timer', value: '...' }],
          strings: ['line 1', 'line 2'],
          // Optional: string OR array of { name, address, code } enables the Static Decompiler subtab
          decompiledCode: [
            {
              name: 'decrypt_c2_config',
              address: '0x004012e0',
              code: 'void decrypt_c2_config(char *out) {\n  /* Readable pseudo-C */\n}'
            }
          ]
        }
      },

      // Terminal-specific `strings`, `curl -I`, and `dig` fixtures
      strings: { 'sample.bin': ['string1', 'string2'] },
      httpHeaders: { 'https://example-c2.org/sync': ['HTTP/1.1 200 OK', 'Server: openresty'] },
      dns: { 'example-c2.org': { A: ['104.21.48.19'] } }
    },

    // 6. TeamChat Briefing & Mentor Hints (hints hidden automatically when forceHardcore: true)
    teamchat: {
      triageChannelName: 'inc-2026-19-triage',
      triageTopic: 'Channel topic summary',
      dmIntro: 'Lead Analyst DM briefing message...',
      triageMessages: [
        { author: 'Marek Novák', initials: 'MN', role: 'Lead CTI Analyst', kind: 'mentor', time: 'Day 1 · 09:15', body: '...' }
      ],
      hints: []
    },

    // 7. CaseNotes Incident Report, Optional CTI Assessment & Detection Engineering
    evaluation: {
      recommendedTlp: 'TLP:AMBER',
      // tlpOptions is optional — CaseNotes automatically falls back to CTIOS.DEFAULT_TLP_OPTIONS
      // Optional v1.1 CTI Executive Assessment (Verdict, Confidence, Diamond Model & BLUF)
      ctiAssessment: {
        enabled: true,
        expectedVerdict: 'True Positive',               // Optional: 'True Positive' | 'Benign False Positive' | 'Inconclusive'
        expectedConfidence: ['Moderate', 'High'],       // Optional: string or array of accepted levels ('Low' | 'Moderate' | 'High')
        blufPlaceholder: 'Bottom Line Up Front...'      // BLUF textarea is never auto-graded
      },
      fields: [
        {
          key: 'originIp',
          label: 'Pre-Cloudflare Origin C2 IP',
          hint: 'Unmasked via Passive DNS & Decompiler',
          placeholder: 'e.g. 203.0.113.50',
          stixType: 'ipv4' // ipv4 | domain | sha256 | apikey | threat_actor | persistence | host | artifact
        }
      ],
      mitreOptions: [
        { id: 'T1497.001', name: 'Virtualization/Sandbox Evasion', tactic: 'Defense Evasion', correct: true },
        { id: 'T1486', name: 'Data Encrypted for Impact', tactic: 'Impact', correct: false, reason: 'Distractor.' }
      ],
      // Optional: renders the Sigma/YARA validator in Incident Report
      detectionChallenge: {
        prompt: 'Author a Sigma or YARA rule catching malicious events with 0 False Positives.',
        minTruePositives: 3,
        sigmaStarter: '...',
        yaraStarter: '...'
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

* **100% Cross-Tool Consistency:** Every IP, domain, SHA-256 hash, JARM/Favicon hash, filename, timestamp, and host name referenced in `emails`, `logs`, `osint`, `mispFeed`, `sandbox`, `strings`, and `teamchat` must match verbatim.
* **No Blind Guessing:** Any multi-layer encoded payload (`Base64`, `Hex`, `XOR`, `ROT13`) must expose its encoding scheme or XOR key deterministically in a loader script, log entry, `strings` output, or `decompiledCode` function.
* **Realistic Data Gaps & Dead Ends (`Real-World CTI`):** Real investigations rarely yield instant answers from a single tool. When authoring advanced scenarios, pair realistic obstacles with deterministic alternate pivots:
  * **Proxy / Redacted Dead Ends:** Place primary domains behind CDN proxies (e.g., Cloudflare) with GDPR-redacted WHOIS so analysts must pivot via **Passive DNS** and **TLS / Favicon** fingerprints.
  * **Stale Caches & `0/90 Clean` Verdicts:** Include outdated Shodan/WHOIS cache entries (previous benign tenant before VPS reallocation or domain drop-catch) and `0/90 Clean` VirusTotal records on freshly compiled samples/domains so analysts rely on corroborating infrastructure and behavioral/static evidence rather than reputation scores alone.
  * **Sandbox Evasion → Static Decompiler:** When a sample evades dynamic execution (`0` captured runtime beacons), always supply readable pseudo-C in `sandbox[sha256].decompiledCode` so the analyst can recover embedded C2 configs, XOR keys, or stealer tags cleanly without external reversing tools.
  * **Phase Lead Gating Without Spoilers:** Keep `requiredLeads` grounded in natural investigative steps (Passive DNS, TLS/Favicon, Static Decompiler, MISP/Darkweb verification) and ensure `monitorAccepts` accepts any reasonable pivot or YARA rule derived from those Day 1 leads.
* **Accurate `detectionTarget` Flagging:** When authoring a `detectionChallenge`, mark every genuinely malicious log event in the attack chain with `detectionTarget: true` so analysts writing clean rules targeting real C2 IPs, domains, hashes, or artifacts are never penalized with false positives on true attacker events.
