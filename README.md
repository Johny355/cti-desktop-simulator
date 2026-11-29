# SENTINEL // CTI Analyst Workstation

An interactive, browser-based **Cyber Threat Intelligence (CTI) Analyst Workstation** built as a realistic virtual desktop environment. Designed for practical Blue Team and CTI triage—combining SIEM log hunting, OSINT pivoting, payload decoding, malware sandbox analysis, link analysis, threat actor attribution, and Sigma/YARA detection engineering inside a clean, utilitarian dark OS workspace.

[![Launch Workstation](https://img.shields.io/badge/Launch%20Workstation-SENTINEL%20OS%20v1.0.0-1f6feb?style=for-the-badge)](https://johny355.github.io/cti-desktop-simulator/)
[![GitHub Repo](https://img.shields.io/badge/GitHub-Johny355%2Fcti--desktop--simulator-21262d?style=for-the-badge)](https://github.com/Johny355/cti-desktop-simulator)

**[Launch Workstation → https://johny355.github.io/cti-desktop-simulator/](https://johny355.github.io/cti-desktop-simulator/)**

![SENTINEL OS Workstation Preview](assets/screenshot.png)

> Looking for keyboard shortcuts, tool workflows, internal architecture, or how to author custom cases? See **[DOCUMENTATION.md](DOCUMENTATION.md)**.

---

## Overview & CTI Methodology

Rather than presenting linear multiple-choice quizzes or gamified scoring screens, **SENTINEL OS** models a real corporate CTI workstation (`SENTINEL OS 26.04 LTS // Isolated Lab`). You receive escalated alerts from SOC Tier-1/Tier-2 and your Lead CTI Analyst, then investigate non-linearly across **8 integrated desktop applications** and **16 progressive scenarios**:

* **SIEM & EDR Hunting:** Separate true intrusion telemetry from realistic corporate background noise and benign red herrings using Regex search, SOC presets, and Terminal `grep -E`.
* **Cross-Tool OSINT Pivoting:** Automatically highlight and pivot on IPv4s, domains, SHA-256 hashes, API keys, hex blobs, and suspicious Windows paths directly into VirusTotal, WHOIS/RDAP, Shodan, GeoIP Map, Code/Paste Search, Threat Forum, Malware Sandbox, Decoder, or Intel Graph.
* **Malware & Payload Analysis:** Dissect multi-layer obfuscated payloads (`Base64`, `Hex`, `XOR`, `ROT13`, `URL Decode`), inspect behavioral detonation reports, and extract binary `strings` and HTTP response headers (`curl -I`).
* **Attribution & Link Analysis:** Map Hosts, Users, IPs, Domains, Hashes, Handles, and Threat Actors on a persistent link-analysis graph, disprove false-flag decoys, and attribute real adversary infrastructure.
* **Reporting & Detection Engineering:** Submit structured CTI triage reports with MITRE ATT&CK mapping, TLP handling, peer-review verification, **live Sigma/YARA rule validation (`0` False Positives)**, **Markdown (`.md`)** briefing export, and **STIX 2.1 (`.json`)** bundle export.

---

## Feature & Toolset Breakdown

### Virtual Desktop Operating System (`js/os.js`)
* **Window Manager:** Draggable, resizable, focus-stacked windows with strict viewport clamping, minimize/maximize, **Left/Right Half Window Snapping**, **Reset Layout**, and **Minimize All Windows**.
* **Classic Desktop Interactions:** Rubber-band **Marquee Selection** (`Enter` to launch selected apps, `Escape` to clear), **Draggable Grid-Snapped Desktop Icons** (single and multi-select group dragging persisted in `localStorage`), and a viewport-clamped **Desktop Right-Click Context Menu** (*Auto-Arrange Icons*, *Reset Window Layout*, *Command Palette*, *Hardcore Mode*, *Minimize All Windows*).
* **Command Palette (`Ctrl + K`):** Keyboard-driven launcher to open/focus apps, switch cases, run layout/desktop commands, or trigger instant IOC pivots.
* **Automatic IOC Highlighting & Click-to-Pivot:** Inline monospace IOC pills in LogViewer and Mail Client with a context menu to copy, look up across OSINT tabs, send to Decoder, append to Scratchpad, or pin to Intel Graph.
* **Universal Resizable Split Panes:** Smooth pointer-driven internal splitters across apps (`CTIOS.attachSplitter`).
* **Multi-Stage Dynamic Incident Engine:** Milestone-triggered escalation that dynamically injects new `NEW`-badged SIEM logs, urgent TeamChat alerts, Mail Client notifications, and non-intrusive bottom-right toasts mid-investigation.
* **Hardcore Mode (`HC`):** Persisted top-bar toggle that disables Marek's contextual mentor hints in TeamChat, strips automatic `Malicious` / `Benign` verdict labels and colors from the GeoIP Map, and stamps approved reports and Progress Tracker scores with `HARDCORE` / `HC`.
* **Difficulty-Grouped Case Switcher & Progress Tracker:** Seamless switching across all **16 scenarios** grouped by difficulty (`Tutorial` → `Absurd`) with `localStorage`-persisted completion badges and best scores.

### 8 Integrated Analyst Applications
1. **TeamChat (`teamchat`):** Slack/Teams-style SOC workspace with per-case `#inc-2026-XX-triage` channels, Lead CTI Analyst mentor DMs (`Marek Novák`), scaled non-spoiler hints (disabled in Hardcore Mode), peer-review feedback, and multi-stage escalation alerts.
2. **Mail Client (`mail`):** Corporate triage inbox with raw `.eml` / header inspection (SPF/DKIM/DMARC/Return-Path), attachment SHA-256 copy controls, inline IOC pivoting, and dynamic `NEW` stage emails.
3. **LogViewer (`logs`):** Filterable SIEM/EDR/Proxy/Firewall telemetry table with Event Type filtering, `.*` **Regex Mode** with inline match highlighting, **SOC Regex Presets**, JSON / Key-Value Event Inspector, and `NEW` stage badges.
4. **OSINT Browser (`browser`):** 7-tab intelligence suite with independent per-tab query state and automatic defang/refang normalization (`[.]`, `hxxp`):
   * **VirusTotal** — File hash, domain, and IP detection ratios, metadata, and vendor signatures.
   * **WHOIS / RDAP** — Registrar, creation/expiry dates, ASN/CIDR, name servers, and abuse contacts.
   * **Shodan** — Open ports, service banners, hostnames, TLS/HTTP headers, and quick VT pivots.
   * **GeoIP Map** — Interactive **Leaflet.js** dark basemap plotting Meridian HQ (Frankfurt) routes, clickable IP pins, and Hardcore unlabelled mode.
   * **Code / Paste Search** — Simulated GitHub & Pastebin index for leaked keys, config commits, and developer handles.
   * **Threat Forum** — Underground actor profiles, aliases, forum posts, and linked infrastructure pivots.
   * **Malware Sandbox** — Behavioral detonation reports featuring Process Tree, Network Activity, Registry & Persistence, and Extracted Strings.
5. **Terminal (`terminal`):** Isolated Linux analysis shell supporting `help`, `ls`, `whois`, `dig`, `base64 -d` (UTF-8 & UTF-16LE PowerShell), `grep -E` (across case logs & mail with highlighted matches), `strings`, `curl -I`, `clear`, and command history (`↑`/`↓`).
6. **Decoder (`decoder`):** CyberChef Lite sequential recipe builder supporting `From Base64`, `From Hex`, `XOR` (Hex/UTF-8), `ROT13`, `URL Decode`, `Defang / Refang`, and `Extract IOCs / Regex` with live baking and one-click Scratchpad export.
7. **Intel Graph (`graph`):** Maltego/OpenCTI-style link-analysis canvas with 8 typed entity nodes (`Host`, `User`, `IP`, `Domain`, `Hash`, `Handle`, `Threat Actor`, `Artifact`), draggable nodes, pan/zoom, directional labeled edges, inline node/edge editing, Auto-Layout, Click-to-Pivot pinning, and per-case `localStorage` persistence.
8. **CaseNotes & Report (`notes`):** Per-case persistent analyst scratchpad, structured CTI Incident Report evaluator (IOCs, MITRE ATT&CK, TLP), **Detection Engineering (Sigma / YARA)** live rule validator tested against case telemetry, **Markdown Briefing (`.md`)** export, and standards-compliant **STIX 2.1 (`.json`)** bundle export.

---

## Scenario Matrix (16 Complete Investigations)

Switch scenarios anytime via the difficulty-grouped top-bar **Case Switcher** or **Command Palette (`Ctrl + K`)**. Difficulty scales progressively from `INC-2026-01` to `INC-2026-16` while remaining 100% deterministic with zero blind guessing.

| Case ID | Scenario Title | Difficulty | Scope | Primary Focus & Tools |
| :--- | :--- | :--- | :--- | :--- |
| **`INC-2026-01`** | Finance Desk Spearphishing & InfoStealer | **Tutorial** | 18 logs · 1 host | Email headers (`.eml`), SIEM log triage, Base64 PowerShell decoding, VT/WHOIS/Shodan pivots, CTI reporting. |
| **`INC-2026-02`** | Business Email Compromise (BEC) & OAuth Phishing | **Easy** | 28 logs · 2 hosts | Spoofed OAuth link headers, impossible-travel sign-ins on GeoIP Map, Exchange `New-InboxRule` triage. |
| **`INC-2026-03`** | Malicious Invoice Macro & InfoStealer Dropper | **Easy** | 30 logs · 1 host | `.xlsm` attachment SHA-256 verification in VT & Sandbox, Base64 PowerShell dropper cradle decoding. |
| **`INC-2026-04`** | Compromised VPN & Data Staging | **Easy-Medium** | 38 logs · 2 hosts · 1 red herring | Impossible-travel VPN telemetry, GeoIP Map verification, filtering benign noise, Base64 exfiltration analysis. |
| **`INC-2026-05`** | Leaked Credentials & Threat Actor Attribution | **Medium** | 42 logs · 2 hosts · 1 red herring | LogViewer Regex mode & presets, Click-to-Pivot, Code/Paste Search, Threat Forum actor attribution. |
| **`INC-2026-06`** | Exposed Cloud Storage & S3 Data Exfiltration | **Medium** | 42 logs · 2 hosts · 1 red herring | CloudTrail S3 exfiltration hunting, leaked IAM key discovery in Code/Paste Search, extortion attribution. |
| **`INC-2026-07`** | Rogue Browser Extension & Session Hijacking | **Medium** | 44 logs · 2 hosts · 1 red herring | Proxy/EDR cookie-theft hunting, Base64 extension config decoding, Malware Sandbox script analysis. |
| **`INC-2026-08`** | Exposed SSH Brute-Force & Cryptominer Deployment | **Medium** | 48 logs · 2 hosts · 1 red herring | Slicing SSH brute-force floods via Regex/`grep -E`, ELF binary `strings`/Sandbox, Linux `crontab` persistence. |
| **`INC-2026-09`** | Supply-Chain Trojaning | **Medium-Hard** | 56 logs · 3 hosts · 2 red herrings | 2-step `Hex -> XOR` payload decoding in Decoder, Malware Sandbox detonation & persistence correlation. |
| **`INC-2026-10`** | DNS Tunneling & Covert Data Exfiltration | **Medium-Hard** | 58 logs · 3 hosts · 2 red herrings | High-entropy hex DNS TXT hunting, `From Hex` subdomain decoding, authoritative NS attribution (`dig`/Shodan). |
| **`INC-2026-11`** | Lateral Movement & Living-off-the-Land (LotL) | **Hard** | 80 logs · 4 hosts · 3 false leads | Fileless LotL hunting (`certutil`, `wmic`, `PsExec`, `ntdsutil`, `schtasks`), Terminal CLI, Intel Graph mapping. |
| **`INC-2026-12`** | Active Directory Kerberoasting & Golden Ticket | **Hard** | 78 logs · 4 hosts · 2 false leads | RC4 (`0x17`) EID 4769 hunting, LSASS `comsvcs.dll` dump, DCSync/Golden Ticket analysis, `strings`/`curl -I`. |
| **`INC-2026-13`** | SQL Injection, Web Shell & Internal Network Pivot | **Hard** | 80 logs · 4 hosts · 2 red herrings | Web/WAF SQLi hunting, PHP web shell analysis, Base64 command decoding, internal DB pivot & IAB attribution. |
| **`INC-2026-14`** | Poisoned CI/CD Pipeline & Secret Harvesting | **Hard** | 82 logs · 4 hosts · 2 red herrings | Git/runner build-log hunting, 2-step `Base64 -> XOR` secret harvester decoding, Code/Paste & Threat Forum pivots. |
| **`INC-2026-15`** | APT Intrusion & False Flag Operation | **Absurd** | 102 + 12 dynamic logs · 5 hosts | Full-suite triage, 3-layer decoding, dynamic Stage 2 escalation, disproving a planted false flag, zero-FP Sigma/YARA. |
| **`INC-2026-16`** | Zero-Day Edge Appliance Exploit & Firmware Backdoor | **Absurd** | 104 + 12 dynamic logs · 5 hosts | Zero-day edge RCE & initrd firmware implant, 3-layer decoding, dynamic Stage 2 escalation, APT attribution & zero-FP Sigma/YARA. |

---

## Quick Start

**SENTINEL OS** is built with pure **HTML5**, **CSS3**, and modular **Vanilla JavaScript**—zero frameworks, zero npm packages, and zero build steps. (The only external CDN dependency is Leaflet.js 1.9.4 + dark basemap tiles for the GeoIP Map; all core workstation features also function cleanly offline.)

### Option 1: Launch Workstation Online
Open **[https://johny355.github.io/cti-desktop-simulator/](https://johny355.github.io/cti-desktop-simulator/)** directly in any desktop browser—the full 16-scenario workstation runs client-side with no login required.

### Option 2: Run Locally
1. Clone the repository:
   ```bash
   git clone https://github.com/Johny355/cti-desktop-simulator.git
   cd cti-desktop-simulator
   ```
2. Open `index.html` directly in any modern browser (`file://`), or serve the folder with any static HTTP server (e.g., VS Code Live Server, `python3 -m http.server`, or `npx serve`).

---

## Documentation

For the complete **Analyst Tool Guide**, **Architecture Overview**, and **Case Authoring Guide**, read **[DOCUMENTATION.md](DOCUMENTATION.md)**.

---

## Development Note / AI Disclosure

This project was designed, directed, and tested with the assistance of AI tools for rapid prototyping, code generation, and CTI scenario authoring. All scenarios, interactive tools, encoded payloads, and detection validation rules were reviewed and verified end-to-end in the browser.

---

## License

This project is licensed under the [MIT License](LICENSE).
