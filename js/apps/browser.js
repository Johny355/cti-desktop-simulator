/* ==========================================================================
   SENTINEL OS // OSINT Browser Application (Phase 3)
   Independent per-tab state for VirusTotal, WHOIS / RDAP, and Shodan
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

  const TAB_CONFIG = {
    virustotal: {
      label: 'VirusTotal',
      urlPrefix: 'https://virustotal.com/gui/search/',
      placeholder: 'Search SHA-256 hash, domain, or IPv4 (defanged [.] or hxxp supported)...'
    },
    whois: {
      label: 'WHOIS / RDAP',
      urlPrefix: 'https://rdap.sentinel.local/lookup/',
      placeholder: 'Enter domain name or IPv4 address (e.g. cdn-eu-settlements.top)...'
    },
    shodan: {
      label: 'Shodan',
      urlPrefix: 'https://shodan.io/host/',
      placeholder: 'Search IPv4 address or hostname for open ports & service banners...'
    }
  };

  function renderBrowserApp(container) {
    const osint = CTIOS.data && CTIOS.data.case01 ? CTIOS.data.case01.osint : null;
    const normalize = CTIOS.data && CTIOS.data.normalizeIndicator
      ? CTIOS.data.normalizeIndicator
      : (v) => String(v || '').trim().toLowerCase();

    let activeTab = 'virustotal';

    // Each tab maintains its own independent input and rendered query state
    const tabState = {
      virustotal: { inputValue: '', lastRawQuery: '', lastNormalizedQuery: '' },
      whois: { inputValue: '', lastRawQuery: '', lastNormalizedQuery: '' },
      shodan: { inputValue: '', lastRawQuery: '', lastNormalizedQuery: '' }
    };

    container.innerHTML =
      '<div class="browser-app">' +
        '<div class="browser-tabs" role="tablist" aria-label="OSINT Intelligence Tools">' +
          '<button type="button" class="browser-tab is-active" role="tab" data-tab="virustotal">VirusTotal</button>' +
          '<button type="button" class="browser-tab" role="tab" data-tab="whois">WHOIS / RDAP</button>' +
          '<button type="button" class="browser-tab" role="tab" data-tab="shodan">Shodan</button>' +
        '</div>' +
        '<div class="browser-address-bar">' +
          '<span class="browser-url-prefix"></span>' +
          '<form class="browser-search-form">' +
            '<input type="text" class="app-input app-input-mono browser-search-input" aria-label="OSINT Indicator Query">' +
            '<button type="submit" class="app-btn app-btn-primary">Search</button>' +
          '</form>' +
        '</div>' +
        '<div class="browser-viewport"></div>' +
      '</div>';

    const tabBtns = container.querySelectorAll('.browser-tab');
    const urlPrefixEl = container.querySelector('.browser-url-prefix');
    const searchForm = container.querySelector('.browser-search-form');
    const searchInput = container.querySelector('.browser-search-input');
    const viewportEl = container.querySelector('.browser-viewport');

    function updateTabChrome() {
      const cfg = TAB_CONFIG[activeTab];
      const st = tabState[activeTab];
      tabBtns.forEach((btn) => {
        const isAct = btn.dataset.tab === activeTab;
        btn.classList.toggle('is-active', isAct);
        btn.setAttribute('aria-selected', String(isAct));
      });
      urlPrefixEl.textContent = cfg.urlPrefix;
      searchInput.placeholder = cfg.placeholder;
      searchInput.value = st.inputValue;
    }

    function renderRefangNote(st) {
      if (!st.lastRawQuery || st.lastRawQuery.trim().toLowerCase() === st.lastNormalizedQuery) {
        return '';
      }
      return (
        '<div class="osint-refang-note">Normalized query: <code>' +
        escapeHtml(st.lastNormalizedQuery) +
        '</code> (from <code>' +
        escapeHtml(st.lastRawQuery.trim()) +
        '</code>)</div>'
      );
    }

    function renderVirusTotal(st) {
      const query = st.lastNormalizedQuery;
      const record = osint && osint.virustotal ? osint.virustotal[query] : null;
      if (!record) {
        return (
          renderRefangNote(st) +
          '<div class="osint-card">' +
            '<div class="osint-card-header">' +
              '<div>' +
                '<div class="osint-indicator-title">' + escapeHtml(query) + '</div>' +
                '<div class="osint-indicator-sub">No prior intelligence records found in repository</div>' +
              '</div>' +
              '<span class="verdict-badge verdict-neutral">0/72 Clean · No Records</span>' +
            '</div>' +
            '<div class="osint-card-body">' +
              '<p class="osint-empty-desc">0 security vendors flagged this indicator. No matching file hash, domain, or IPv4 telemetry was found in the threat intelligence database.</p>' +
            '</div>' +
          '</div>'
        );
      }

      const isMalicious = record.verdict === 'malicious';
      const badgeClass = isMalicious ? 'verdict-malicious' : 'verdict-clean';
      const badgeText =
        record.detections + '/' + record.totalEngines + (isMalicious ? ' Malicious' : ' Clean');

      const metaItems = Object.entries(record.metadata || {})
        .map(
          ([k, v]) =>
            '<div class="osint-meta-item">' +
              '<span class="osint-meta-label">' + escapeHtml(k) + '</span>' +
              '<span class="osint-meta-value">' + escapeHtml(v) + '</span>' +
            '</div>'
        )
        .join('');

      const tagsHtml = (record.tags || [])
        .map((t) => '<span class="osint-tag">' + escapeHtml(t) + '</span>')
        .join('');

      const vendorRows = (record.vendors || [])
        .map(
          (v) =>
            '<tr>' +
              '<td>' + escapeHtml(v.engine) + '</td>' +
              '<td>' + escapeHtml(v.result) + '</td>' +
            '</tr>'
        )
        .join('');

      return (
        renderRefangNote(st) +
        '<div class="osint-card">' +
          '<div class="osint-card-header">' +
            '<div>' +
              '<div class="osint-indicator-title">' + escapeHtml(record.indicator) + '</div>' +
              '<div class="osint-indicator-sub">' + escapeHtml(record.type + ' · ' + record.label) + '</div>' +
            '</div>' +
            '<span class="verdict-badge ' + badgeClass + '">' + escapeHtml(badgeText) + '</span>' +
          '</div>' +
          '<div class="osint-card-body">' +
            '<div class="osint-meta-grid">' + metaItems + '</div>' +
            (tagsHtml ? '<div class="osint-tags">' + tagsHtml + '</div>' : '') +
          '</div>' +
        '</div>' +
        (vendorRows
          ? '<div class="osint-card">' +
              '<div class="osint-card-header"><span class="osint-indicator-title">Security Vendor Analysis (Sample)</span></div>' +
              '<table class="osint-table"><thead><tr><th>Engine</th><th>Verdict / Signature</th></tr></thead><tbody>' +
                vendorRows +
              '</tbody></table>' +
            '</div>'
          : '')
      );
    }

    function renderWhois(st) {
      const query = st.lastNormalizedQuery;
      const record = osint && osint.whois ? osint.whois[query] : null;
      if (!record) {
        return (
          renderRefangNote(st) +
          '<div class="osint-card">' +
            '<div class="osint-card-header">' +
              '<div>' +
                '<div class="osint-indicator-title">' + escapeHtml(query) + '</div>' +
                '<div class="osint-indicator-sub">WHOIS / RDAP Registry Lookup</div>' +
              '</div>' +
              '<span class="verdict-badge verdict-neutral">No Records Found</span>' +
            '</div>' +
            '<div class="osint-card-body">' +
              '<p class="osint-empty-desc">No WHOIS or RDAP registration record was found for <code>' + escapeHtml(query) + '</code>. Verify that the query is a valid domain name or IPv4 address.</p>' +
            '</div>' +
          '</div>'
        );
      }

      const rows = [
        ['Object Type', record.objectType],
        ['Registrar / RIR', record.registrar],
        ['Creation Date', record.created],
        ['Last Updated', record.updated],
        ['Registry Expiry', record.expires],
        ['Registrant Org', record.registrantOrg],
        ['Registrant Country', record.registrantCountry],
        record.asn ? ['ASN / CIDR', record.asn + ' (' + record.cidr + ')'] : null,
        ['Status', (record.status || []).join(', ')],
        ['Name Servers', (record.nameServers || []).join(', ')],
        ['Abuse Contact', record.abuseEmail]
      ].filter(Boolean);

      return (
        renderRefangNote(st) +
        '<div class="osint-card">' +
          '<div class="osint-card-header">' +
            '<div>' +
              '<div class="osint-indicator-title">' + escapeHtml(record.query) + '</div>' +
              '<div class="osint-indicator-sub">RDAP / WHOIS Registration Record</div>' +
            '</div>' +
            '<span class="verdict-badge verdict-neutral">' + escapeHtml(record.registrantCountry) + '</span>' +
          '</div>' +
          '<table class="osint-table">' +
            '<tbody>' +
              rows
                .map(
                  ([k, v]) =>
                    '<tr><th style="width:170px">' + escapeHtml(k) + '</th><td>' + escapeHtml(v) + '</td></tr>'
                )
                .join('') +
            '</tbody>' +
          '</table>' +
        '</div>'
      );
    }

    function renderShodan(st) {
      const query = st.lastNormalizedQuery;
      let resolvedKey = query;
      if (osint && osint.shodanAliases && osint.shodanAliases[query]) {
        resolvedKey = osint.shodanAliases[query];
      }
      const record = osint && osint.shodan ? osint.shodan[resolvedKey] : null;

      if (!record) {
        return (
          renderRefangNote(st) +
          '<div class="osint-card">' +
            '<div class="osint-card-header">' +
              '<div>' +
                '<div class="osint-indicator-title">' + escapeHtml(query) + '</div>' +
                '<div class="osint-indicator-sub">Shodan Internet Scan Index</div>' +
              '</div>' +
              '<span class="verdict-badge verdict-neutral">No Host Data</span>' +
            '</div>' +
            '<div class="osint-card-body">' +
              '<p class="osint-empty-desc">No open ports or service banners indexed for <code>' + escapeHtml(query) + '</code>. Try querying an IPv4 address or resolved hostname.</p>' +
            '</div>' +
          '</div>'
        );
      }

      const hostnamesHtml = (record.hostnames || [])
        .map(
          (h) =>
            '<button type="button" class="osint-pivot-btn" data-pivot-target="' + escapeHtml(h) + '" data-pivot-tab="virustotal">' +
              escapeHtml(h) +
            '</button>'
        )
        .join(' ');

      const portsHtml = (record.services || [])
        .map((s) => '<span class="shodan-port-pill">' + escapeHtml(s.port + '/' + s.proto) + '</span>')
        .join('');

      const servicesHtml = (record.services || [])
        .map(
          (s) =>
            '<div class="shodan-service">' +
              '<div class="shodan-service-head">' +
                '<span>' + escapeHtml(s.port + '/' + s.proto) + '</span>' +
                '<span style="color:var(--text-secondary)">' + escapeHtml(s.product) + '</span>' +
              '</div>' +
              '<pre class="shodan-service-banner">' + escapeHtml(s.banner) + '</pre>' +
            '</div>'
        )
        .join('');

      return (
        renderRefangNote(st) +
        '<div class="osint-card">' +
          '<div class="osint-card-header">' +
            '<div>' +
              '<div class="osint-indicator-title">' + escapeHtml(record.ip) + '</div>' +
              '<div class="osint-indicator-sub">' + escapeHtml(record.org + ' (' + record.asn + ') · ' + record.country) + '</div>' +
            '</div>' +
            '<span class="verdict-badge verdict-neutral">' + record.services.length + ' Open Ports</span>' +
          '</div>' +
          '<div class="osint-card-body">' +
            '<div class="osint-meta-grid">' +
              '<div class="osint-meta-item"><span class="osint-meta-label">ASN</span><span class="osint-meta-value">' + escapeHtml(record.asn) + '</span></div>' +
              '<div class="osint-meta-item"><span class="osint-meta-label">Organization / ISP</span><span class="osint-meta-value">' + escapeHtml(record.org + ' / ' + record.isp) + '</span></div>' +
              '<div class="osint-meta-item"><span class="osint-meta-label">Country</span><span class="osint-meta-value">' + escapeHtml(record.country) + '</span></div>' +
              '<div class="osint-meta-item"><span class="osint-meta-label">Last Indexed</span><span class="osint-meta-value">' + escapeHtml(record.lastSeen) + '</span></div>' +
            '</div>' +
            '<div class="osint-meta-item" style="margin-bottom:12px">' +
              '<span class="osint-meta-label">Associated Hostnames (Click to Pivot in VirusTotal)</span>' +
              '<div style="margin-top:4px;display:flex;flex-wrap:wrap;gap:6px">' + (hostnamesHtml || '<span class="osint-meta-value">None</span>') + '</div>' +
            '</div>' +
            '<div class="osint-meta-label" style="margin-bottom:6px">Open Ports</div>' +
            '<div class="shodan-ports">' + portsHtml + '</div>' +
            '<div class="osint-meta-label" style="margin-bottom:6px">Observed Service Banners</div>' +
            servicesHtml +
          '</div>' +
        '</div>'
      );
    }

    function renderViewport() {
      const st = tabState[activeTab];
      if (!st.lastNormalizedQuery) {
        const cfg = TAB_CONFIG[activeTab];
        viewportEl.innerHTML =
          '<div class="osint-empty-state">' +
            '<h3 class="osint-empty-title">' + escapeHtml(cfg.label) + ' // Isolated Analyst Lookup</h3>' +
            '<p class="osint-empty-desc">Enter an IPv4 address, domain name, or SHA-256 hash in the search bar above to query threat intelligence records. Defanged indicators (<code>[.]</code>, <code>hxxp://</code>) are automatically normalized. Each tab keeps its own independent query history.</p>' +
          '</div>';
        return;
      }

      if (activeTab === 'virustotal') {
        viewportEl.innerHTML = renderVirusTotal(st);
      } else if (activeTab === 'whois') {
        viewportEl.innerHTML = renderWhois(st);
      } else if (activeTab === 'shodan') {
        viewportEl.innerHTML = renderShodan(st);
      }

      // Wire pivot buttons in Shodan view (updates only target tab, preserving Shodan tab)
      viewportEl.querySelectorAll('.osint-pivot-btn').forEach((btn) => {
        btn.addEventListener('click', () => {
          const target = btn.dataset.pivotTarget;
          const targetTab = btn.dataset.pivotTab || 'virustotal';
          if (target && tabState[targetTab]) {
            tabState[targetTab].inputValue = target;
            tabState[targetTab].lastRawQuery = target;
            tabState[targetTab].lastNormalizedQuery = normalize(target);
            activeTab = targetTab;
            updateTabChrome();
            renderViewport();
          }
        });
      });
    }

    function runSearch(rawValue) {
      const st = tabState[activeTab];
      st.inputValue = rawValue || '';
      st.lastRawQuery = rawValue || '';
      st.lastNormalizedQuery = normalize(st.lastRawQuery);
      renderViewport();
    }

    searchInput.addEventListener('input', () => {
      tabState[activeTab].inputValue = searchInput.value;
    });

    tabBtns.forEach((btn) => {
      btn.addEventListener('click', () => {
        activeTab = btn.dataset.tab;
        updateTabChrome();
        renderViewport();
      });
    });

    searchForm.addEventListener('submit', (e) => {
      e.preventDefault();
      runSearch(searchInput.value);
    });

    updateTabChrome();
    renderViewport();
  }

  const existing = CTIOS.getApp('browser');
  if (existing) {
    CTIOS.registerApp(Object.assign({}, existing, { render: renderBrowserApp }));
  }
})(window);
