/* ==========================================================================
   SENTINEL OS // LogViewer Application (Phase 5)
   Regex Mode + SOC Presets, Match Highlighting, Click-to-Pivot IOCs & Split
   ========================================================================== */

(function (global) {
  'use strict';

  const CTIOS = global.CTIOS;
  if (!CTIOS) return;

  function escapeHtml(str) {
    return String(str == null ? '' : str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function copyText(text, btnEl) {
    const done = () => {
      if (!btnEl) return;
      const prev = btnEl.textContent;
      btnEl.textContent = 'Copied';
      setTimeout(() => {
        btnEl.textContent = prev;
      }, 1300);
    };

    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done).catch(() => fallbackCopy(text, done));
    } else {
      fallbackCopy(text, done);
    }
  }

  function fallbackCopy(text, onDone) {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand('copy');
    } catch (_) {
      // Ignore clipboard restriction errors
    }
    ta.remove();
    if (onDone) onDone();
  }

  const REGEX_PRESETS = [
    { label: 'IPv4 Addresses', pattern: '\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b' },
    { label: 'SHA-256 Hashes', pattern: '\\b[a-fA-F0-9]{64}\\b' },
    { label: 'Base64 / Encoded', pattern: '(?:[A-Za-z0-9+/]{24,}={0,2})' },
    { label: 'Suspicious PowerShell', pattern: '(?:-enc|-EncodedCommand|-w\\s+hidden|DownloadFile|IEX)' },
    { label: 'API Keys / Tokens', pattern: '(?:sk_live_|ghp_|api[_-]?key[=:]\\s*[A-Za-z0-9_-]{12,})' }
  ];

  let unsubLogsStage = null;

  function cleanupLogsApp() {
    if (unsubLogsStage) {
      unsubLogsStage();
      unsubLogsStage = null;
    }
  }

  function renderLogsApp(container) {
    cleanupLogsApp();
    const activeCase = CTIOS.getActiveCase ? CTIOS.getActiveCase() : null;
    let allLogs = CTIOS.getActiveCaseLogs
      ? CTIOS.getActiveCaseLogs(activeCase)
      : activeCase && activeCase.logs
        ? activeCase.logs
        : [];
    const linkify = CTIOS.linkifyIocsHtml
      ? CTIOS.linkifyIocsHtml
      : (txt) => escapeHtml(txt);

    function buildTypeOptionsHtml(logsArr) {
      const baseTypes = ['Process', 'Network', 'DNS'];
      logsArr.forEach((l) => {
        if (l.eventType && baseTypes.indexOf(l.eventType) === -1) {
          baseTypes.push(l.eventType);
        }
      });
      return (
        '<option value="All">Event Type: All</option>' +
        baseTypes
          .map((t) => '<option value="' + escapeHtml(t) + '">' + escapeHtml(t) + '</option>')
          .join('')
      );
    }

    let searchQuery = '';
    let regexMode = false;
    let regexError = '';
    let compiledRegex = null;
    let eventTypeFilter = 'All';
    let selectedLogId = null;
    let inspectorMode = 'fields';

    const typeOptionsHtml = buildTypeOptionsHtml(allLogs);

    const presetsOptionsHtml =
      '<option value="">Regex Presets...</option>' +
      REGEX_PRESETS.map(
        (p, idx) => '<option value="' + idx + '">' + escapeHtml(p.label) + '</option>'
      ).join('');

    container.innerHTML =
      '<div class="logs-app">' +
        '<div class="logs-toolbar">' +
          '<div class="logs-search-group">' +
            '<input type="text" class="app-input app-input-mono logs-search-input" placeholder="Filter by host, IP, domain, user, process, or regex..." aria-label="Search SIEM logs">' +
            '<button type="button" class="app-btn logs-regex-toggle" title="Toggle Regular Expression (Regex) Mode" aria-pressed="false">.*</button>' +
          '</div>' +
          '<select class="app-select logs-regex-presets" aria-label="SOC Regex Presets">' +
            presetsOptionsHtml +
          '</select>' +
          '<select class="app-select logs-type-select" aria-label="Filter by Event Type">' +
            typeOptionsHtml +
          '</select>' +
          '<button type="button" class="app-btn logs-clear-btn">Reset</button>' +
          '<span class="logs-regex-error" hidden>Invalid Regex</span>' +
          '<span class="logs-count"></span>' +
        '</div>' +
        '<div class="logs-table-wrap">' +
          '<table class="logs-table">' +
            '<thead>' +
              '<tr>' +
                '<th class="logs-col-time">Timestamp (UTC)</th>' +
                '<th class="logs-col-host">Host</th>' +
                '<th class="logs-col-type">Event Type</th>' +
                '<th class="logs-col-source">Process / Source</th>' +
                '<th>Details</th>' +
              '</tr>' +
            '</thead>' +
            '<tbody class="logs-tbody"></tbody>' +
          '</table>' +
        '</div>' +
        '<div class="os-splitter os-splitter-horizontal logs-splitter" role="separator" aria-orientation="horizontal" aria-label="Resize Event Inspector" hidden></div>' +
        '<div class="logs-inspector" hidden>' +
          '<div class="logs-inspector-header">' +
            '<span class="logs-inspector-title">Event Detail Inspector</span>' +
            '<div class="logs-inspector-actions">' +
              '<button type="button" class="app-btn app-btn-xs logs-mode-btn">Raw JSON</button>' +
              '<button type="button" class="app-btn app-btn-xs logs-copy-json-btn">Copy JSON</button>' +
              '<button type="button" class="app-btn app-btn-xs logs-close-inspector-btn" title="Close Inspector">Close</button>' +
            '</div>' +
          '</div>' +
          '<div class="logs-inspector-body"></div>' +
        '</div>' +
      '</div>';

    const appEl = container.querySelector('.logs-app');
    const searchInput = container.querySelector('.logs-search-input');
    const regexToggleBtn = container.querySelector('.logs-regex-toggle');
    const regexPresetsSelect = container.querySelector('.logs-regex-presets');
    const regexErrorEl = container.querySelector('.logs-regex-error');
    const typeSelect = container.querySelector('.logs-type-select');
    const clearBtn = container.querySelector('.logs-clear-btn');
    const countEl = container.querySelector('.logs-count');
    const tbodyEl = container.querySelector('.logs-tbody');
    const splitterEl = container.querySelector('.logs-splitter');
    const inspectorEl = container.querySelector('.logs-inspector');
    const inspectorTitleEl = container.querySelector('.logs-inspector-title');
    const inspectorBodyEl = container.querySelector('.logs-inspector-body');
    const modeBtn = container.querySelector('.logs-mode-btn');
    const copyJsonBtn = container.querySelector('.logs-copy-json-btn');
    const closeInspectorBtn = container.querySelector('.logs-close-inspector-btn');

    if (CTIOS.bindIocPivotDelegation) {
      CTIOS.bindIocPivotDelegation(tbodyEl);
      CTIOS.bindIocPivotDelegation(inspectorBodyEl);
    }

    let splitterApi = null;
    if (CTIOS.attachSplitter) {
      splitterApi = CTIOS.attachSplitter({
        handleEl: splitterEl,
        targetEl: inspectorEl,
        containerEl: appEl,
        direction: 'horizontal',
        side: 'end',
        minSize: 100,
        minOppositeSize: 145
      });
    }

    function compileSearchRegex() {
      regexError = '';
      compiledRegex = null;

      if (regexMode && searchQuery) {
        try {
          compiledRegex = new RegExp(searchQuery, 'i');
        } catch (err) {
          regexError = err && err.message ? err.message : 'Invalid regular expression';
        }
      }

      regexToggleBtn.classList.toggle('is-active', regexMode);
      regexToggleBtn.setAttribute('aria-pressed', String(regexMode));
      searchInput.classList.toggle('is-invalid', Boolean(regexError));
      regexErrorEl.hidden = !regexError;
      if (regexError) {
        regexErrorEl.title = regexError;
      }
    }

    function matchesFilter(log) {
      if (eventTypeFilter !== 'All' && log.eventType !== eventTypeFilter) {
        return false;
      }
      if (!searchQuery) return true;
      if (regexMode && regexError) return false;

      const haystack =
        log.id + ' ' +
        log.timestamp + ' ' +
        log.host + ' ' +
        log.eventType + ' ' +
        log.source + ' ' +
        log.details + ' ' +
        JSON.stringify(log.payload);

      if (regexMode && compiledRegex) {
        return compiledRegex.test(haystack);
      }
      return haystack.toLowerCase().indexOf(searchQuery.toLowerCase()) !== -1;
    }

    function renderTable() {
      compileSearchRegex();

      if (regexMode && regexError) {
        countEl.textContent = '0 / ' + allLogs.length + ' events';
        tbodyEl.innerHTML =
          '<tr><td colspan="5" class="logs-empty">Invalid Regex pattern — adjust expression or disable .* Regex mode.</td></tr>';
        return;
      }

      const filtered = allLogs.filter(matchesFilter);
      countEl.textContent = filtered.length + ' / ' + allLogs.length + ' events';

      if (filtered.length === 0) {
        tbodyEl.innerHTML =
          '<tr><td colspan="5" class="logs-empty">No telemetry events matched the active filter.</td></tr>';
        return;
      }

      const highlightRe = regexMode && compiledRegex ? new RegExp(compiledRegex.source, 'gi') : null;

      tbodyEl.innerHTML = filtered
        .map((log) => {
          const isSelected = log.id === selectedLogId;
          const typeClass = 'type-' + log.eventType.toLowerCase();
          const newBadge = log.isNewStage ? '<span class="logs-new-badge">NEW</span>' : '';
          return (
            '<tr data-log-id="' + escapeHtml(log.id) + '" class="' + (isSelected ? 'is-selected' : '') + (log.isNewStage ? ' is-new-stage' : '') + '">' +
              '<td class="logs-col-time">' + newBadge + escapeHtml(log.timestamp) + '</td>' +
              '<td class="logs-col-host">' + escapeHtml(log.host) + '</td>' +
              '<td class="logs-col-type"><span class="logs-type-pill ' + typeClass + '">' + escapeHtml(log.eventType) + '</span></td>' +
              '<td class="logs-col-source">' + linkify(log.source, highlightRe) + '</td>' +
              '<td title="' + escapeHtml(log.details) + '">' + linkify(log.details, highlightRe) + '</td>' +
            '</tr>'
          );
        })
        .join('');

      tbodyEl.querySelectorAll('tr[data-log-id]').forEach((row) => {
        row.addEventListener('click', (e) => {
          // If clicking an IOC token, let the pivot menu handle it while still selecting the row
          selectedLogId = row.dataset.logId;
          if (!e.target.closest('.ioc-token')) {
            renderTable();
            renderInspector();
          } else {
            tbodyEl.querySelectorAll('tr.is-selected').forEach((r) => r.classList.remove('is-selected'));
            row.classList.add('is-selected');
            renderInspector();
          }
        });
      });
    }

    function renderInspector() {
      const log = allLogs.find((l) => l.id === selectedLogId);
      if (!log) {
        inspectorEl.hidden = true;
        splitterEl.hidden = true;
        return;
      }

      inspectorEl.hidden = false;
      splitterEl.hidden = false;
      if (splitterApi) {
        splitterApi.clamp();
      }

      inspectorTitleEl.textContent = 'Event Inspector // ' + log.id + ' (' + log.source + ' · ' + log.eventType + ')';
      modeBtn.textContent = inspectorMode === 'fields' ? 'Raw JSON' : 'Key-Value View';

      const highlightRe = regexMode && compiledRegex ? new RegExp(compiledRegex.source, 'gi') : null;

      if (inspectorMode === 'json') {
        inspectorBodyEl.innerHTML =
          '<pre class="logs-json-pre">' + linkify(JSON.stringify(log.payload, null, 2), highlightRe) + '</pre>';
        return;
      }

      const entries = Object.entries(log.payload);
      inspectorBodyEl.innerHTML =
        '<table class="logs-kv-table">' +
          entries
            .map(([key, val]) => {
              const formatted = Array.isArray(val) ? val.join(', ') : String(val);
              const showCopy =
                key === 'encoded_argument' ||
                key === 'command_line' ||
                key === 'sha256' ||
                key === 'target_sha256' ||
                key === 'api_key' ||
                key === 'auth_header' ||
                key === 'payload_hex' ||
                key === 'obfuscated_blob';
              return (
                '<tr>' +
                  '<td class="logs-kv-key">' + escapeHtml(key) + '</td>' +
                  '<td class="logs-kv-val">' +
                    '<span>' + linkify(formatted, highlightRe) + '</span>' +
                    (showCopy
                      ? ' <button type="button" class="app-btn app-btn-xs logs-copy-field-btn" data-copy-key="' + escapeHtml(key) + '">Copy</button>'
                      : '') +
                  '</td>' +
                '</tr>'
              );
            })
            .join('') +
        '</table>';

      inspectorBodyEl.querySelectorAll('.logs-copy-field-btn').forEach((btn) => {
        btn.addEventListener('click', (e) => {
          e.stopPropagation();
          const k = btn.dataset.copyKey;
          if (k && log.payload[k] != null) {
            copyText(String(log.payload[k]), btn);
          }
        });
      });
    }

    searchInput.addEventListener('input', () => {
      searchQuery = searchInput.value.trim();
      renderTable();
      if (selectedLogId) renderInspector();
    });

    regexToggleBtn.addEventListener('click', () => {
      regexMode = !regexMode;
      renderTable();
      if (selectedLogId) renderInspector();
    });

    regexPresetsSelect.addEventListener('change', () => {
      const idx = regexPresetsSelect.value;
      if (idx === '') return;
      const preset = REGEX_PRESETS[Number(idx)];
      if (preset) {
        regexMode = true;
        searchQuery = preset.pattern;
        searchInput.value = preset.pattern;
        renderTable();
        if (selectedLogId) renderInspector();
      }
      regexPresetsSelect.value = '';
    });

    typeSelect.addEventListener('change', () => {
      eventTypeFilter = typeSelect.value;
      renderTable();
    });

    clearBtn.addEventListener('click', () => {
      searchQuery = '';
      regexMode = false;
      regexError = '';
      eventTypeFilter = 'All';
      searchInput.value = '';
      regexPresetsSelect.value = '';
      typeSelect.value = 'All';
      renderTable();
      if (selectedLogId) renderInspector();
    });

    modeBtn.addEventListener('click', () => {
      inspectorMode = inspectorMode === 'fields' ? 'json' : 'fields';
      renderInspector();
    });

    copyJsonBtn.addEventListener('click', () => {
      const log = allLogs.find((l) => l.id === selectedLogId);
      if (log) {
        copyText(JSON.stringify(log.payload, null, 2), copyJsonBtn);
      }
    });

    closeInspectorBtn.addEventListener('click', () => {
      selectedLogId = null;
      renderTable();
      renderInspector();
    });

    if (CTIOS.bus) {
      unsubLogsStage = CTIOS.bus.on('case:stageUnlocked', (ev) => {
        if (!ev || !activeCase || ev.caseId !== activeCase.caseId) return;
        allLogs = CTIOS.getActiveCaseLogs ? CTIOS.getActiveCaseLogs(activeCase) : allLogs;
        const prevType = typeSelect.value;
        typeSelect.innerHTML = buildTypeOptionsHtml(allLogs);
        typeSelect.value = prevType || 'All';
        renderTable();
      });
    }

    renderTable();
  }

  const existing = CTIOS.getApp('logs');
  if (existing) {
    CTIOS.registerApp(Object.assign({}, existing, { render: renderLogsApp, onClose: cleanupLogsApp }));
  }
})(window);
