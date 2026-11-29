/* ==========================================================================
   SENTINEL OS // CaseNotes & Incident Report Application (Phase 3)
   Tab 1: LocalStorage-Persisted Analyst Scratchpad
   Tab 2: INC-2026-01 CTI Submission Form, Peer Review & Markdown Export
   ========================================================================== */

(function (global) {
  'use strict';

  const CTIOS = global.CTIOS;
  if (!CTIOS) return;

  const STORAGE_KEY_SCRATCHPAD = 'sentinel_os_inc2026_01_scratchpad';
  const STORAGE_KEY_REPORT = 'sentinel_os_inc2026_01_report_draft';

  function escapeHtml(str) {
    return String(str == null ? '' : str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function safeStorageGet(key, fallback) {
    try {
      const val = global.localStorage.getItem(key);
      return val !== null ? val : fallback;
    } catch (_) {
      return fallback;
    }
  }

  function safeStorageSet(key, value) {
    try {
      global.localStorage.setItem(key, value);
      return true;
    } catch (_) {
      return false;
    }
  }

  function defangForBriefing(value) {
    if (!value) return 'N/A';
    return String(value)
      .trim()
      .replace(/^https:\/\//i, 'hxxps://')
      .replace(/^http:\/\//i, 'hxxp://')
      .replace(/\./g, '[.]');
  }

  function normalizePayloadString(raw) {
    return String(raw || '')
      .trim()
      .replace(/^["'`\s]+|["'`\s]+$/g, '')
      .replace(/hxxps?:\/\//gi, 'https://')
      .replace(/\[\.\]/g, '.')
      .replace(/\(\.\)/g, '.')
      .replace(/\{\.\}/g, '.')
      .toLowerCase();
  }

  function loadInitialDraft() {
    const raw = safeStorageGet(STORAGE_KEY_REPORT, '');
    if (raw) {
      try {
        const parsed = JSON.parse(raw);
        if (parsed && typeof parsed === 'object') {
          return {
            maliciousHash: parsed.maliciousHash || '',
            c2Domain: parsed.c2Domain || '',
            c2Ip: parsed.c2Ip || '',
            stage2Payload: parsed.stage2Payload || '',
            mitreSelected: Array.isArray(parsed.mitreSelected) ? parsed.mitreSelected : [],
            tlp: parsed.tlp || ''
          };
        }
      } catch (_) {
        // Fall through to clean draft
      }
    }
    return {
      maliciousHash: '',
      c2Domain: '',
      c2Ip: '',
      stage2Payload: '',
      mitreSelected: [],
      tlp: ''
    };
  }

  // Persistent session state (survives closing/reopening the CaseNotes window)
  const sessionState = {
    activeTab: 'scratchpad',
    draft: loadInitialDraft(),
    lastReview: null
  };

  function evaluateSubmission(draft, caseData, normalize) {
    const evalKey = caseData.evaluation;
    const items = [];

    // 1. Confirmed Malicious File Hash (SHA-256)
    const cleanHash = String(draft.maliciousHash || '').trim().toLowerCase().replace(/^sha-?256:\s*/i, '');
    if (cleanHash && evalKey.validMaliciousHashes[cleanHash]) {
      items.push({
        label: 'Confirmed Malicious File Hash (SHA-256)',
        status: 'pass',
        detail: 'Accurate. Verified malicious artifact: ' + evalKey.validMaliciousHashes[cleanHash] + '.'
      });
    } else if (cleanHash && evalKey.benignHashes.includes(cleanHash)) {
      items.push({
        label: 'Confirmed Malicious File Hash (SHA-256)',
        status: 'miss',
        detail: 'That SHA-256 belongs to the benign HR PDF (0/72 Clean on VirusTotal). Check the escalated invoice attachment or the dropped executable in LogViewer.'
      });
    } else {
      items.push({
        label: 'Confirmed Malicious File Hash (SHA-256)',
        status: 'miss',
        detail: cleanHash
          ? 'Submitted hash does not match a confirmed malicious artifact from INC-2026-01. Verify the SHA-256 from the Mail Client attachment or LogViewer payload in VirusTotal.'
          : 'Missing. Extract the SHA-256 hash from the escalated email attachment or the dropped binary in LogViewer and validate it in VirusTotal.'
      });
    }

    // 2. Confirmed C2 Domain
    const cleanDomain = normalize(draft.c2Domain);
    if (cleanDomain === evalKey.c2Domain) {
      items.push({
        label: 'Confirmed C2 Domain',
        status: 'pass',
        detail: 'Accurate. Correctly identified the newly registered payload staging & C2 domain.'
      });
    } else if (cleanDomain === evalKey.phishingSenderDomain) {
      items.push({
        label: 'Confirmed C2 Domain',
        status: 'warn',
        detail: 'Close — that is the spoofed phishing SMTP sender domain from the raw headers, not the Stage-2 C2/payload domain contacted by PowerShell. Decode the PowerShell command or check DNS telemetry in LogViewer.'
      });
    } else {
      items.push({
        label: 'Confirmed C2 Domain',
        status: 'miss',
        detail: cleanDomain
          ? 'Submitted domain does not match the confirmed C2 domain. Review the decoded PowerShell script and DNS queries from powershell.exe in LogViewer.'
          : 'Missing. Identify the external domain contacted by powershell.exe in LogViewer / decoded payload.'
      });
    }

    // 3. Confirmed C2 IP Address
    const cleanIp = normalize(draft.c2Ip);
    if (cleanIp === evalKey.c2Ip) {
      items.push({
        label: 'Confirmed C2 IP Address',
        status: 'pass',
        detail: 'Accurate. Matches the resolved C2 server IP observed on ports 443 and 8443.'
      });
    } else if (cleanIp === evalKey.phishingRelayIp) {
      items.push({
        label: 'Confirmed C2 IP Address',
        status: 'warn',
        detail: 'That is the phishing SMTP relay IP from the email headers. Locate the IP address handling the Stage-2 download and outbound telemetry beacons in LogViewer or via `dig`.'
      });
    } else {
      items.push({
        label: 'Confirmed C2 IP Address',
        status: 'miss',
        detail: cleanIp
          ? 'Submitted IP does not match the C2 server. Check outbound Network events from powershell.exe and the dropped executable in LogViewer.'
          : 'Missing. Correlate the C2 domain DNS answer and outbound Network logs to find the C2 IPv4 address.'
      });
    }

    // 4. Decoded Payload / Stage 2 URL (or filename)
    const cleanPayload = normalizePayloadString(draft.stage2Payload);
    const hasStage2File =
      cleanPayload.includes(evalKey.stage2Filename) ||
      cleanPayload === evalKey.stage2Url ||
      cleanPayload.includes('/stage2/' + evalKey.stage2Filename);

    if (cleanPayload && hasStage2File) {
      const hasFullUrl = cleanPayload.includes(evalKey.c2Domain) && cleanPayload.includes('/stage2/');
      items.push({
        label: 'Decoded Payload / Stage 2 URL',
        status: 'pass',
        detail: hasFullUrl
          ? 'Accurate. Full decoded Stage-2 download URL and executable filename verified.'
          : 'Accurate. Confirmed the decoded Stage-2 executable filename from the PowerShell download cradle.'
      });
    } else {
      items.push({
        label: 'Decoded Payload / Stage 2 URL',
        status: 'miss',
        detail: cleanPayload
          ? 'Does not match the decoded Stage-2 payload URL or binary name. Decode the -EncodedCommand argument in Terminal using `base64 -d`.'
          : 'Missing. Decode the PowerShell -EncodedCommand string from LogViewer in Terminal to retrieve the Stage-2 URL and filename.'
      });
    }

    // 5. MITRE ATT&CK Techniques
    const expectedIds = evalKey.mitreOptions.filter((m) => m.correct).map((m) => m.id);
    const selectedSet = new Set(draft.mitreSelected || []);
    const matchedCorrect = expectedIds.filter((id) => selectedSet.has(id));
    const falsePositives = (draft.mitreSelected || []).filter((id) => !expectedIds.includes(id));
    const missingCorrect = expectedIds.filter((id) => !selectedSet.has(id));

    if (missingCorrect.length === 0 && falsePositives.length === 0) {
      items.push({
        label: 'MITRE ATT&CK Mapping',
        status: 'pass',
        detail: 'Accurate. All 3 observed techniques selected with zero false positives.'
      });
    } else if (matchedCorrect.length > 0) {
      const notes = [];
      if (missingCorrect.length > 0) {
        notes.push(missingCorrect.length + ' observed technique(s) still missing from the attack chain (initial delivery, script execution, or tool transfer).');
      }
      if (falsePositives.length > 0) {
        const fpDetails = falsePositives
          .map((id) => {
            const opt = evalKey.mitreOptions.find((m) => m.id === id);
            return opt ? opt.id + ' (' + opt.reason + ')' : id;
          })
          .join(' ');
        notes.push('Unobserved technique(s) selected: ' + fpDetails);
      }
      items.push({
        label: 'MITRE ATT&CK Mapping',
        status: 'warn',
        detail: notes.join(' ')
      });
    } else {
      items.push({
        label: 'MITRE ATT&CK Mapping',
        status: 'miss',
        detail: 'Select the MITRE ATT&CK techniques directly supported by the email and endpoint telemetry (delivery attachment, scripting interpreter, and remote file download).'
      });
    }

    // 6. TLP Classification
    if (draft.tlp === evalKey.recommendedTlp) {
      items.push({
        label: 'TLP Classification',
        status: 'pass',
        detail: 'Accurate. TLP:AMBER is the appropriate handling level for an active internal compromise containing employee/host identifiers shared on a need-to-know basis.'
      });
    } else if (draft.tlp === 'TLP:RED') {
      items.push({
        label: 'TLP Classification',
        status: 'warn',
        detail: 'TLP:RED is overly restrictive here because SOC, IT, and Incident Response teams need to act on these IOCs across the organization. Consider the standard need-to-know corporate level.'
      });
    } else if (draft.tlp) {
      items.push({
        label: 'TLP Classification',
        status: 'miss',
        detail: draft.tlp + ' permits broader disclosure than appropriate for an active internal incident containing victim host/user details. Choose a restricted organizational classification.'
      });
    } else {
      items.push({
        label: 'TLP Classification',
        status: 'miss',
        detail: 'Missing. Select an appropriate Traffic Light Protocol classification before distributing the briefing.'
      });
    }

    const passedCount = items.filter((i) => i.status === 'pass').length;
    return {
      caseId: caseData.caseId,
      submittedAt: new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC',
      passedCount: passedCount,
      totalCount: items.length,
      items: items,
      draftSnapshot: JSON.parse(JSON.stringify(draft))
    };
  }

  function buildMarkdownBriefing(review, caseData) {
    const d = review.draftSnapshot;
    const scratchpad = safeStorageGet(STORAGE_KEY_SCRATCHPAD, '').trim();
    const mitreMap = new Map(caseData.evaluation.mitreOptions.map((m) => [m.id, m]));

    const selectedMitreLines = (d.mitreSelected || []).length
      ? d.mitreSelected.map((id) => {
          const opt = mitreMap.get(id);
          return opt ? '- `' + opt.id + '` — ' + opt.name + ' (' + opt.tactic + ')' : '- `' + id + '`';
        })
      : ['- None selected'];

    const reviewLines = review.items.map((item) => {
      const tag = item.status === 'pass' ? 'VERIFIED' : item.status === 'warn' ? 'PARTIAL' : 'NEEDS REVIEW';
      return '- **' + item.label + '** [' + tag + ']: ' + item.detail;
    });

    return [
      '# CTI Incident Briefing — ' + caseData.caseId,
      '',
      '- **Incident Title:** ' + caseData.title,
      '- **Classification:** ' + (d.tlp || 'Unspecified'),
      '- **Submitted:** ' + review.submittedAt,
      '- **Affected Asset:** `FIN-WKSTN-04` (`10.42.14.88` / `MERIDIAN\\m.keller`)',
      '- **Peer Review Score:** ' + review.passedCount + ' / ' + review.totalCount + ' criteria verified',
      '',
      '## Confirmed Indicators of Compromise (Defanged)',
      '',
      '| Indicator Type | Value |',
      '| --- | --- |',
      '| Malicious File Hash (SHA-256) | `' + (d.maliciousHash.trim() || 'N/A') + '` |',
      '| C2 Domain | `' + defangForBriefing(d.c2Domain) + '` |',
      '| C2 IP Address | `' + defangForBriefing(d.c2Ip) + '` |',
      '| Decoded Stage-2 Payload | `' + defangForBriefing(d.stage2Payload) + '` |',
      '',
      '## MITRE ATT&CK Mapping',
      '',
      ...selectedMitreLines,
      '',
      '## Lead Analyst Peer Review Summary',
      '',
      ...reviewLines,
      '',
      '## Analyst Scratchpad Notes',
      '',
      scratchpad ? '```text\n' + scratchpad + '\n```' : '_No scratchpad notes recorded._',
      ''
    ].join('\n');
  }

  function downloadMarkdownFile(filename, content) {
    const blob = new Blob([content], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function renderNotesApp(container) {
    const caseData = CTIOS.data && CTIOS.data.case01 ? CTIOS.data.case01 : null;
    const normalize = CTIOS.data && CTIOS.data.normalizeIndicator
      ? CTIOS.data.normalizeIndicator
      : (v) => String(v || '').trim().toLowerCase();

    if (!caseData || !caseData.evaluation) {
      container.innerHTML = '<div class="logs-empty">Case 01 evaluation dataset unavailable.</div>';
      return;
    }

    const evalKey = caseData.evaluation;
    const initialScratchpad = safeStorageGet(STORAGE_KEY_SCRATCHPAD, '');

    const mitreHtml = evalKey.mitreOptions
      .map((opt) => {
        const checked = sessionState.draft.mitreSelected.includes(opt.id) ? ' checked' : '';
        return (
          '<label class="mitre-option">' +
            '<input type="checkbox" name="mitre" value="' + escapeHtml(opt.id) + '"' + checked + '>' +
            '<span class="mitre-option-text">' +
              '<span class="mitre-id">' + escapeHtml(opt.id) + '</span>' +
              '<span class="mitre-name">' + escapeHtml(opt.name) + '</span>' +
            '</span>' +
          '</label>'
        );
      })
      .join('');

    const tlpOptionsHtml =
      '<option value="">Select TLP classification...</option>' +
      evalKey.tlpOptions
        .map(
          (opt) =>
            '<option value="' + escapeHtml(opt.value) + '"' +
            (sessionState.draft.tlp === opt.value ? ' selected' : '') +
            '>' + escapeHtml(opt.label) + '</option>'
        )
        .join('');

    container.innerHTML =
      '<div class="notes-app">' +
        '<div class="notes-tabs" role="tablist" aria-label="CaseNotes Sections">' +
          '<div class="notes-tab-group">' +
            '<button type="button" class="notes-tab" role="tab" data-tab="scratchpad">Scratchpad</button>' +
            '<button type="button" class="notes-tab" role="tab" data-tab="report">Incident Report</button>' +
          '</div>' +
          '<span class="notes-tab-meta">CASE: ' + escapeHtml(caseData.caseId) + '</span>' +
        '</div>' +

        '<!-- Tab 1: Scratchpad -->' +
        '<section class="notes-panel" data-panel="scratchpad">' +
          '<div class="scratchpad-toolbar">' +
            '<span class="scratchpad-status">Auto-saved to local storage</span>' +
            '<button type="button" class="app-btn app-btn-xs scratchpad-clear-btn">Clear Scratchpad</button>' +
          '</div>' +
          '<textarea class="scratchpad-textarea" spellcheck="false" placeholder="# INC-2026-01 Analyst Scratchpad&#10;# Paste SHA-256 hashes, decoded PowerShell commands, domains, IPs, and timeline notes here..."></textarea>' +
        '</section>' +

        '<!-- Tab 2: Incident Report -->' +
        '<section class="notes-panel" data-panel="report">' +
          '<div class="report-scroll">' +
            '<div class="report-header">' +
              '<h2 class="report-title">CTI Incident Triage Report // ' + escapeHtml(caseData.caseId) + '</h2>' +
              '<p class="report-subtitle">' + escapeHtml(caseData.title) + ' — Defanged IOCs (e.g. [.] or hxxp) are accepted and normalized on submission.</p>' +
            '</div>' +
            '<form class="report-form">' +
              '<div class="report-field">' +
                '<label class="report-label" for="rpt-hash">Confirmed Malicious File Hash (SHA-256)<span class="report-label-hint">64-char hex</span></label>' +
                '<input id="rpt-hash" type="text" class="app-input app-input-mono" placeholder="Paste confirmed malicious SHA-256 hash...">' +
              '</div>' +
              '<div class="report-field">' +
                '<label class="report-label" for="rpt-domain">Confirmed C2 Domain<span class="report-label-hint">e.g. example[.]tld</span></label>' +
                '<input id="rpt-domain" type="text" class="app-input app-input-mono" placeholder="Enter C2 / Stage-2 payload domain...">' +
              '</div>' +
              '<div class="report-field">' +
                '<label class="report-label" for="rpt-ip">Confirmed C2 IP Address<span class="report-label-hint">IPv4</span></label>' +
                '<input id="rpt-ip" type="text" class="app-input app-input-mono" placeholder="Enter resolved C2 server IPv4 address...">' +
              '</div>' +
              '<div class="report-field">' +
                '<label class="report-label" for="rpt-payload">Decoded Payload / Stage 2 URL (or Filename)<span class="report-label-hint">From Base64 cradle</span></label>' +
                '<input id="rpt-payload" type="text" class="app-input app-input-mono" placeholder="Enter decoded Stage-2 URL or executable filename...">' +
              '</div>' +
              '<div class="report-field">' +
                '<span class="report-label">MITRE ATT&amp;CK Techniques<span class="report-label-hint">Select all observed in INC-2026-01</span></span>' +
                '<div class="mitre-grid">' + mitreHtml + '</div>' +
              '</div>' +
              '<div class="report-field">' +
                '<label class="report-label" for="rpt-tlp">TLP Classification<span class="report-label-hint">Handling restriction</span></label>' +
                '<select id="rpt-tlp" class="app-select">' + tlpOptionsHtml + '</select>' +
              '</div>' +
              '<div class="report-actions">' +
                '<button type="submit" class="app-btn app-btn-submit report-submit-btn">Submit Report to Lead Analyst</button>' +
                '<button type="button" class="app-btn report-export-btn" disabled>Export Briefing (.md)</button>' +
              '</div>' +
            '</form>' +
            '<div class="report-review-mount"></div>' +
          '</div>' +
        '</section>' +
      '</div>';

    const tabBtns = container.querySelectorAll('.notes-tab');
    const panels = container.querySelectorAll('.notes-panel');
    const scratchpadEl = container.querySelector('.scratchpad-textarea');
    const scratchpadStatusEl = container.querySelector('.scratchpad-status');
    const scratchpadClearBtn = container.querySelector('.scratchpad-clear-btn');

    const reportForm = container.querySelector('.report-form');
    const hashInput = container.querySelector('#rpt-hash');
    const domainInput = container.querySelector('#rpt-domain');
    const ipInput = container.querySelector('#rpt-ip');
    const payloadInput = container.querySelector('#rpt-payload');
    const tlpSelect = container.querySelector('#rpt-tlp');
    const mitreCheckboxes = container.querySelectorAll('input[name="mitre"]');
    const exportBtn = container.querySelector('.report-export-btn');
    const reviewMount = container.querySelector('.report-review-mount');

    // Hydrate saved values
    scratchpadEl.value = initialScratchpad;
    hashInput.value = sessionState.draft.maliciousHash;
    domainInput.value = sessionState.draft.c2Domain;
    ipInput.value = sessionState.draft.c2Ip;
    payloadInput.value = sessionState.draft.stage2Payload;

    function switchTab(tabName) {
      sessionState.activeTab = tabName;
      tabBtns.forEach((btn) => {
        const isAct = btn.dataset.tab === tabName;
        btn.classList.toggle('is-active', isAct);
        btn.setAttribute('aria-selected', String(isAct));
      });
      panels.forEach((panel) => {
        panel.hidden = panel.dataset.panel !== tabName;
      });
    }

    function syncDraftFromDom() {
      sessionState.draft = {
        maliciousHash: hashInput.value,
        c2Domain: domainInput.value,
        c2Ip: ipInput.value,
        stage2Payload: payloadInput.value,
        mitreSelected: Array.from(mitreCheckboxes)
          .filter((cb) => cb.checked)
          .map((cb) => cb.value),
        tlp: tlpSelect.value
      };
      safeStorageSet(STORAGE_KEY_REPORT, JSON.stringify(sessionState.draft));
    }

    function renderReview(review) {
      if (!review) {
        reviewMount.innerHTML = '';
        exportBtn.disabled = true;
        return;
      }

      exportBtn.disabled = false;
      const allPassed = review.passedCount === review.totalCount;
      const summaryClass = allPassed ? 'verdict-clean' : 'verdict-neutral';
      const summaryText =
        review.passedCount + '/' + review.totalCount + (allPassed ? ' Verified · Approved' : ' Verified · Needs Revision');

      reviewMount.innerHTML =
        '<div class="review-panel">' +
          '<div class="review-header">' +
            '<span class="review-title">Lead Analyst Peer Review (Marek Novák) · ' + escapeHtml(review.submittedAt) + '</span>' +
            '<span class="verdict-badge ' + summaryClass + '">' + escapeHtml(summaryText) + '</span>' +
          '</div>' +
          '<div class="review-list">' +
            review.items
              .map((item) => {
                const statusClass =
                  item.status === 'pass' ? 'is-pass' : item.status === 'warn' ? 'is-warn' : 'is-miss';
                const statusLabel =
                  item.status === 'pass' ? 'Verified' : item.status === 'warn' ? 'Partial' : 'Needs Review';
                return (
                  '<div class="review-item">' +
                    '<div class="review-item-head">' +
                      '<span class="review-item-label">' + escapeHtml(item.label) + '</span>' +
                      '<span class="review-status ' + statusClass + '">' + statusLabel + '</span>' +
                    '</div>' +
                    '<div class="review-item-detail">' + escapeHtml(item.detail) + '</div>' +
                  '</div>'
                );
              })
              .join('') +
          '</div>' +
        '</div>';
    }

    tabBtns.forEach((btn) => {
      btn.addEventListener('click', () => switchTab(btn.dataset.tab));
    });

    // Scratchpad persistence
    scratchpadEl.addEventListener('input', () => {
      const ok = safeStorageSet(STORAGE_KEY_SCRATCHPAD, scratchpadEl.value);
      const now = new Date();
      const ts =
        String(now.getHours()).padStart(2, '0') + ':' +
        String(now.getMinutes()).padStart(2, '0') + ':' +
        String(now.getSeconds()).padStart(2, '0');
      scratchpadStatusEl.textContent = ok ? 'Saved locally at ' + ts : 'Session memory (localStorage unavailable)';
    });

    scratchpadClearBtn.addEventListener('click', () => {
      scratchpadEl.value = '';
      safeStorageSet(STORAGE_KEY_SCRATCHPAD, '');
      scratchpadStatusEl.textContent = 'Scratchpad cleared';
      scratchpadEl.focus();
    });

    // Form draft persistence
    [hashInput, domainInput, ipInput, payloadInput].forEach((el) => {
      el.addEventListener('input', syncDraftFromDom);
    });
    tlpSelect.addEventListener('change', syncDraftFromDom);
    mitreCheckboxes.forEach((cb) => cb.addEventListener('change', syncDraftFromDom));

    // Report submission & peer review
    reportForm.addEventListener('submit', (e) => {
      e.preventDefault();
      syncDraftFromDom();
      const review = evaluateSubmission(sessionState.draft, caseData, normalize);
      sessionState.lastReview = review;
      renderReview(review);
      CTIOS.bus.emit('report:submitted', review);
      const scrollEl = container.querySelector('.report-scroll');
      if (scrollEl) {
        scrollEl.scrollTop = scrollEl.scrollHeight;
      }
    });

    // Markdown Briefing Export
    exportBtn.addEventListener('click', () => {
      if (!sessionState.lastReview) return;
      const md = buildMarkdownBriefing(sessionState.lastReview, caseData);
      downloadMarkdownFile(caseData.caseId + '_CTI_Briefing.md', md);
    });

    switchTab(sessionState.activeTab);
    renderReview(sessionState.lastReview);
  }

  const existing = CTIOS.getApp('notes');
  if (existing) {
    CTIOS.registerApp(
      Object.assign({}, existing, {
        defaultWidth: 680,
        defaultHeight: 510,
        minWidth: 460,
        minHeight: 340,
        render: renderNotesApp
      })
    );
  }
})(window);
