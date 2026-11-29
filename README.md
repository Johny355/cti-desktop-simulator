# SENTINEL // CTI Analyst Workstation

An interactive, browser-based **Cyber Threat Intelligence (CTI) Analyst Workstation** simulator built as a realistic virtual desktop environment. Designed to bridge the gap between theory and real-world SOC/CTI triage without gamified distractions.

**[Live Demo](https://YOUR_USERNAME.github.io/sentinel-cti-workstation/)** *(GitHub Pages)*

![SENTINEL OS Workstation Preview](assets/screenshot.png)

---

## Overview

Instead of a linear multiple-choice quiz, SENTINEL OS places you in a utilitarian, dark-themed analyst desktop with a full window manager (drag, resize, focus, minimize, maximize). You receive an escalated incident from your Lead CTI Analyst and investigate it non-linearly across realistic tools—inspecting raw email headers, filtering SIEM logs, decoding obfuscated PowerShell in a Linux CLI, pivoting across OSINT sources, and submitting a structured CTI report.

### Core Applications
* **TeamChat (Senior Mentor):** Slack/Teams-style workspace with an assigned incident briefing and contextual, non-spoiler guidance from a Lead CTI Analyst when you get stuck.
* **Mail Client:** Inspect escalated phishing emails alongside normal corporate mail, copy attachment SHA-256 hashes, and toggle raw `.eml` headers (SPF/DKIM/DMARC).
* **LogViewer (SIEM/EDR):** Searchable, filterable endpoint and network telemetry table with a JSON/Key-Value Event Inspector, mixing real attack-chain activity with background noise.
* **OSINT Browser:** Multi-tabbed analyst browser with independent state for **VirusTotal**, **WHOIS / RDAP**, and **Shodan**, featuring automatic IOC defang/refang normalization (`[.]`, `hxxp`).
* **Terminal:** Interactive Linux CLI (`help`, `whois`, `dig`, `base64 -d`, `clear`, command history) supporting real UTF-16LE/UTF-8 Base64 decoding for obfuscated PowerShell payloads.
* **CaseNotes & Report:** Persistent `localStorage` scratchpad and a structured CTI Incident Report form (IOCs, MITRE ATT&CK mapping, TLP classification) with peer-review evaluation and **Markdown (`.md`) briefing export**.

---

## Included Scenario

* **`INC-2026-01` — Finance Desk Spearphishing & InfoStealer:** Reconstruct a full intrusion chain starting from a spoofed invoice email with a malicious `.lnk` attachment, progressing through an encoded PowerShell download cradle to C2 infrastructure attribution.

---

## Tech Stack & Architecture

* **Zero Dependencies:** Built with pure **HTML5**, **CSS3**, and modular **Vanilla JavaScript** (`window.CTIOS` namespace with a lightweight event bus).
* **Zero Build Steps:** Runs directly via `index.html` (`file://` protocol) or any static host like GitHub Pages.

```text
sentinel-cti-workstation/
├── index.html
├── css/
│   ├── os.css          # Desktop shell, window chrome, dock, top bar
│   └── apps.css        # Utilitarian styling for all 6 applications
└── js/
    ├── os.js           # Window Manager, boundary clamping, event bus
    ├── data/
    │   └── case01.js   # Cross-tool consistent dataset for INC-2026-01
    └── apps/
        ├── registry.js
        ├── teamchat.js
        ├── mail.js
        ├── logs.js
        ├── browser.js
        ├── terminal.js
        └── notes.js
```

---

## Running Locally

1. Clone the repository:
   ```bash
   git clone [https://github.com/YOUR_USERNAME/sentinel-cti-workstation.git](https://github.com/YOUR_USERNAME/sentinel-cti-workstation.git)
   ```
2. Open `index.html` directly in any modern browser.

---

## Roadmap

* [ ] **GeoIP Infrastructure Map** inside the OSINT Browser
* [ ] **STIX 2.1 (JSON)** threat intelligence bundle export
* [ ] Additional scenarios (`INC-2026-02`: Supply-Chain Compromise, `INC-2026-03`: Ransomware Triage)

---

## License

This project is licensed under the [MIT License](LICENSE).