/* ==========================================================================
   SENTINEL OS // LogViewer Application (Phase 2)
   Kibana / Splunk Dark-Style SIEM & Endpoint Telemetry Inspector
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

  function renderLogsApp(container) {
    const allLogs = CTIOS.data && CTIOS.data.case01 ? CTIOS.data.case01.logs : [];

    let searchQuery = '';
    let eventTypeFilter = 'All';
    let selectedLogId = null;
    let inspectorMode = 'fields'; // 'fields' | 'json'

    container.innerHTML =
      '<div class="logs-app">' +
        '<div class="logs-toolbar">' +
          '<input type="text" class="app-input app-input-mono logs-search-input" placeholder="Filter logs by IP, domain, process, hash, or keyword..." aria-label="Search SIEM logs">' +
          '<select class="app-select logs-type-select" aria-label="Filter by Event Type">' +
            '<option value="All">Event Type: All</option>' +
            '<option value="Process">Process</option>' +
            '<option value="Network">Network</option>' +
            '<option value="DNS">DNS</option>' +
          '</select>' +
          '<button type="button" class="app-btn logs-clear-btn">Reset</button>' +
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
        '<div class="logs-inspector" hidden>' +
          '<div class="logs-inspector-header">' +
            '<span class="logs-inspector-title">Event Detail Inspector</span>' +
            '<div class="logs-inspector-actions">' +
              '<button type="button" class="app-btn app-btn-xs logs-mode-btn">JSON View</button>' +
              '<button type="button" class="app-btn app-btn-xs logs-copy-json-btn">Copy JSON</button>' +
              '<button type="button" class="app-btn app-btn-xs logs-close-inspector-btn" title="Close Inspector">Close</button>' +
            '</div>' +
          '</div>' +
          '<div class="logs-inspector-body"></div>' +
        '</div>' +
      '</div>';

    const searchInput = container.querySelector('.logs-search-input');
    const typeSelect = container.querySelector('.logs-type-select');
    const clearBtn = container.querySelector('.logs-clear-btn');
    const countEl = container.querySelector('.logs-count');
    const tbodyEl = container.querySelector('.logs-tbody');
    const inspectorEl = container.querySelector('.logs-inspector');
    const inspectorTitleEl = container.querySelector('.logs-inspector-title');
    const inspectorBodyEl = container.querySelector('.logs-inspector-body');
    const modeBtn = container.querySelector('.logs-mode-btn');
    const copyJsonBtn = container.querySelector('.logs-copy-json-btn');
    const closeInspectorBtn = container.querySelector('.logs-close-inspector-btn');

    function matchesFilter(log) {
      if (eventTypeFilter !== 'All' && log.eventType !== eventTypeFilter) {
        return false;
      }
      if (!searchQuery) return true;

      const q = searchQuery.toLowerCase();
      const haystack = (
        log.id + ' ' +
        log.timestamp + ' ' +
        log.host + ' ' +
        log.eventType + ' ' +
        log.source + ' ' +
        log.details + ' ' +
        JSON.stringify(log.payload)
      ).toLowerCase();

      return haystack.indexOf(q) !== -1;
    }

    function renderTable() {
      const filtered = allLogs.filter(matchesFilter);
      countEl.textContent = filtered.length + ' / ' + allLogs.length + ' events';

      if (filtered.length === 0) {
        tbodyEl.innerHTML =
          '<tr><td colspan="5" class="logs-empty">No telemetry events matched the active filter.</td></tr>';
        return;
      }

      tbodyEl.innerHTML = filtered
        .map((log) => {
          const isSelected = log.id === selectedLogId;
          const typeClass = 'type-' + log.eventType.toLowerCase();
          return (
            '<tr data-log-id="' + escapeHtml(log.id) + '" class="' + (isSelected ? 'is-selected' : '') + '">' +
              '<td class="logs-col-time">' + escapeHtml(log.timestamp) + '</td>' +
              '<td class="logs-col-host">' + escapeHtml(log.host) + '</td>' +
              '<td class="logs-col-type"><span class="logs-type-pill ' + typeClass + '">' + escapeHtml(log.eventType) + '</span></td>' +
              '<td class="logs-col-source">' + escapeHtml(log.source) + '</td>' +
              '<td title="' + escapeHtml(log.details) + '">' + escapeHtml(log.details) + '</td>' +
            '</tr>'
          );
        })
        .join('');

      tbodyEl.querySelectorAll('tr[data-log-id]').forEach((row) => {
        row.addEventListener('click', () => {
          selectedLogId = row.dataset.logId;
          renderTable();
          renderInspector();
        });
      });
    }

    function renderInspector() {
      const log = allLogs.find((l) => l.id === selectedLogId);
      if (!log) {
        inspectorEl.hidden = true;
        return;
      }

      inspectorEl.hidden = false;
      inspectorTitleEl.textContent = 'Event Inspector // ' + log.id + ' (' + log.source + ' · ' + log.eventType + ')';
      modeBtn.textContent = inspectorMode === 'fields' ? 'Raw JSON' : 'Key-Value View';

      if (inspectorMode === 'json') {
        inspectorBodyEl.innerHTML =
          '<pre class="logs-json-pre">' + escapeHtml(JSON.stringify(log.payload, null, 2)) + '</pre>';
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
                key === 'target_sha256';
              return (
                '<tr>' +
                  '<td class="logs-kv-key">' + escapeHtml(key) + '</td>' +
                  '<td class="logs-kv-val">' +
                    '<span>' + escapeHtml(formatted) + '</span>' +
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
        btn.addEventListener('click', () => {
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
    });

    typeSelect.addEventListener('change', () => {
      eventTypeFilter = typeSelect.value;
      renderTable();
    });

    clearBtn.addEventListener('click', () => {
      searchQuery = '';
      eventTypeFilter = 'All';
      searchInput.value = '';
      typeSelect.value = 'All';
      renderTable();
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

    renderTable();
  }

  const existing = CTIOS.getApp('logs');
  if (existing) {
    CTIOS.registerApp(Object.assign({}, existing, { render: renderLogsApp }));
  }
})(window);
