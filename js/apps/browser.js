/* ==========================================================================
   SENTINEL OS // OSINT Browser Application (Phase 5)
   6 Independent Tabs: VirusTotal, WHOIS/RDAP, Shodan, GeoIP Map (Leaflet),
   Code / Paste Search, and Threat Forum + Click-to-Pivot Integration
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

  function highlightTermHtml(text, term) {
    const str = String(text == null ? '' : text);
    const q = String(term || '').trim();
    if (!q || q.length < 2) return escapeHtml(str);
    try {
      const escapedQ = q.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      const re = new RegExp(escapedQ, 'gi');
      let out = '';
      let lastIdx = 0;
      let match;
      while ((match = re.exec(str)) !== null) {
        if (match.index > lastIdx) {
          out += escapeHtml(str.slice(lastIdx, match.index));
        }
        out += '<mark class="regex-match">' + escapeHtml(match[0]) + '</mark>';
        lastIdx = match.index + match[0].length;
      }
      if (lastIdx < str.length) {
        out += escapeHtml(str.slice(lastIdx));
      }
      return out;
    } catch (_) {
      return escapeHtml(str);
    }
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
      placeholder: 'Enter domain name or IPv4 address...'
    },
    shodan: {
      label: 'Shodan',
      urlPrefix: 'https://shodan.io/host/',
      placeholder: 'Search IPv4 address or hostname for open ports & banners...'
    },
    geoip: {
      label: 'GeoIP Map',
      urlPrefix: 'https://geoip.sentinel.local/plot/',
      placeholder: 'Enter IPv4 address to plot geolocation & route from EU-Central HQ...'
    },
    codepaste: {
      label: 'Code / Paste Search',
      urlPrefix: 'https://codesearch.sentinel.local/q/',
      placeholder: 'Search leaked API keys, repo names, commits, code snippets, or handles...'
    },
    forum: {
      label: 'Threat Forum',
      urlPrefix: 'https://intel-forums.sentinel.local/actor/',
      placeholder: 'Search threat actor handles, aliases, domains, or underground posts...'
    },
    sandbox: {
      label: 'Malware Sandbox',
      urlPrefix: 'https://sandbox.sentinel.local/sample/',
      placeholder: 'Enter SHA-256 hash or filename to inspect behavioral detonation report...'
    }
  };

  function buildCurvedLatLngs(fromLatLng, toLatLng, steps) {
    const n = steps || 24;
    const lat1 = fromLatLng[0];
    const lon1 = fromLatLng[1];
    const lat2 = toLatLng[0];
    const lon2 = toLatLng[1];

    const dLat = lat2 - lat1;
    const dLon = lon2 - lon1;
    const dist = Math.hypot(dLat, dLon);
    if (dist < 0.05) {
      return [fromLatLng, toLatLng];
    }

    const arch = Math.min(12, Math.max(0.8, dist * 0.14));
    const ctrlLat = Math.min(80, (lat1 + lat2) / 2 + arch);
    const ctrlLon = (lon1 + lon2) / 2;

    const pts = [];
    for (let i = 0; i <= n; i += 1) {
      const t = i / n;
      const omt = 1 - t;
      const lat = omt * omt * lat1 + 2 * omt * t * ctrlLat + t * t * lat2;
      const lon = omt * omt * lon1 + 2 * omt * t * ctrlLon + t * t * lon2;
      pts.push([lat, lon]);
    }
    return pts;
  }

  let activeCleanup = null;

  function runCleanup() {
    if (typeof activeCleanup === 'function') {
      try {
        activeCleanup();
      } catch (err) {
        console.warn('[browser.js] Cleanup warning:', err);
      }
      activeCleanup = null;
    }
  }

  /* ------------------------------------------------------------------------
     Render OSINT Browser Window
     ------------------------------------------------------------------------ */
  function renderBrowserApp(container) {
    runCleanup();

    const activeCase = CTIOS.getActiveCase ? CTIOS.getActiveCase() : null;
    const osint = activeCase && activeCase.osint ? activeCase.osint : null;
    const hq = (activeCase && activeCase.hqLocation) || {
      label: 'Meridian HQ (Frankfurt, DE)',
      lat: 50.1109,
      lon: 8.6821
    };
    const normalize = CTIOS.data && CTIOS.data.normalizeIndicator
      ? CTIOS.data.normalizeIndicator
      : (v) => String(v || '').trim().toLowerCase();

    let activeTab = 'virustotal';

    // Independent per-tab state across all 6 OSINT tabs
    const tabState = {
      virustotal: { inputValue: '', lastRawQuery: '', lastNormalizedQuery: '' },
      whois: { inputValue: '', lastRawQuery: '', lastNormalizedQuery: '' },
      shodan: { inputValue: '', lastRawQuery: '', lastNormalizedQuery: '' },
      geoip: {
        inputValue: '',
        lastRawQuery: '',
        lastNormalizedQuery: '',
        plotAllCaseIps: false
      },
      codepaste: { inputValue: '', lastRawQuery: '', lastNormalizedQuery: '' },
      forum: { inputValue: '', lastRawQuery: '', lastNormalizedQuery: '' },
      sandbox: { inputValue: '', lastRawQuery: '', lastNormalizedQuery: '', activeSection: 'process' }
    };

    const geoDb = osint && osint.geoip ? osint.geoip : {};
    const allGeoRecords = Object.values(geoDb);

    container.innerHTML =
      '<div class="browser-app">' +
        '<div class="browser-tabs" role="tablist" aria-label="OSINT Intelligence Tools">' +
          '<button type="button" class="browser-tab is-active" role="tab" data-tab="virustotal">VirusTotal</button>' +
          '<button type="button" class="browser-tab" role="tab" data-tab="whois">WHOIS / RDAP</button>' +
          '<button type="button" class="browser-tab" role="tab" data-tab="shodan">Shodan</button>' +
          '<button type="button" class="browser-tab" role="tab" data-tab="geoip">GeoIP Map</button>' +
          '<button type="button" class="browser-tab" role="tab" data-tab="codepaste">Code / Paste Search</button>' +
          '<button type="button" class="browser-tab" role="tab" data-tab="forum">Threat Forum</button>' +
          '<button type="button" class="browser-tab" role="tab" data-tab="sandbox">Malware Sandbox</button>' +
        '</div>' +
        '<div class="browser-address-bar">' +
          '<span class="browser-url-prefix"></span>' +
          '<form class="browser-search-form">' +
            '<input type="text" class="app-input app-input-mono browser-search-input" aria-label="OSINT Indicator Query">' +
            '<button type="submit" class="app-btn app-btn-primary">Search</button>' +
          '</form>' +
        '</div>' +
        '<div class="browser-viewport"></div>' +
        '<div class="browser-geoip-pane" hidden>' +
          '<div class="geoip-refang-mount"></div>' +
          '<div class="geoip-toolbar">' +
            '<div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">' +
              '<button type="button" class="app-btn geoip-plot-all-btn">Plot Active Case IPs (' + allGeoRecords.length + ')</button>' +
              '<button type="button" class="app-btn geoip-reset-view-btn" title="Reset Map View">Reset View</button>' +
            '</div>' +
            '<div class="geoip-legend">' +
              '<span class="geoip-legend-item"><span class="geoip-dot geoip-dot-hq"></span>HQ (Frankfurt)</span>' +
              '<span class="geoip-legend-item"><span class="geoip-dot geoip-dot-malicious"></span>Malicious</span>' +
              '<span class="geoip-legend-item"><span class="geoip-dot geoip-dot-clean"></span>Benign</span>' +
            '</div>' +
          '</div>' +
          '<div class="geoip-map-frame">' +
            '<div class="geoip-leaflet-map" aria-label="GeoIP Infrastructure Map"></div>' +
          '</div>' +
          '<div class="geoip-info-mount"></div>' +
        '</div>' +
      '</div>';

    const tabBtns = container.querySelectorAll('.browser-tab');
    const urlPrefixEl = container.querySelector('.browser-url-prefix');
    const searchForm = container.querySelector('.browser-search-form');
    const searchInput = container.querySelector('.browser-search-input');
    const viewportEl = container.querySelector('.browser-viewport');
    const geoipPaneEl = container.querySelector('.browser-geoip-pane');
    const geoipRefangEl = container.querySelector('.geoip-refang-mount');
    const geoipPlotAllBtn = container.querySelector('.geoip-plot-all-btn');
    const geoipResetBtn = container.querySelector('.geoip-reset-view-btn');
    const geoipMapFrameEl = container.querySelector('.geoip-map-frame');
    const geoipMapEl = container.querySelector('.geoip-leaflet-map');
    const geoipInfoEl = container.querySelector('.geoip-info-mount');
    const geoipLegendEl = container.querySelector('.geoip-legend');

    let leafletMap = null;
    let overlayLayer = null;
    let resizeObserver = null;
    let unsubMax = null;
    let unsubUnmax = null;
    let unsubSnap = null;
    let unsubPivot = null;
    let unsubHardcore = null;

    if (CTIOS.bindIocPivotDelegation) {
      CTIOS.bindIocPivotDelegation(viewportEl);
    }

    function registerCleanup() {
      activeCleanup = () => {
        if (unsubPivot) {
          unsubPivot();
          unsubPivot = null;
        }
        if (unsubHardcore) {
          unsubHardcore();
          unsubHardcore = null;
        }
        if (resizeObserver) {
          resizeObserver.disconnect();
          resizeObserver = null;
        }
        if (unsubMax) {
          unsubMax();
          unsubMax = null;
        }
        if (unsubUnmax) {
          unsubUnmax();
          unsubUnmax = null;
        }
        if (unsubSnap) {
          unsubSnap();
          unsubSnap = null;
        }
        if (leafletMap) {
          leafletMap.remove();
          leafletMap = null;
          overlayLayer = null;
        }
      };
    }

    registerCleanup();

    function invalidateMapSoon() {
      if (!leafletMap) return;
      requestAnimationFrame(() => {
        if (leafletMap) {
          leafletMap.invalidateSize({ animate: false });
        }
      });
    }

    function ensureLeafletInitialized() {
      if (leafletMap) return true;
      if (typeof global.L === 'undefined') {
        geoipMapEl.innerHTML =
          '<div class="geoip-offline-fallback">' +
            '<strong>Leaflet Map Engine Unavailable (Offline)</strong>' +
            '<span>Connect to the network to load Leaflet &amp; dark basemap tiles. GeoIP lookups remain available below.</span>' +
          '</div>';
        return false;
      }

      const L = global.L;
      leafletMap = L.map(geoipMapEl, {
        center: [48.5, 16.0],
        zoom: 3,
        minZoom: 2,
        maxZoom: 18,
        worldCopyJump: true,
        zoomControl: true
      });

      L.tileLayer('https://server.arcgisonline.com/ArcGIS/rest/services/Canvas/World_Dark_Gray_Base/MapServer/tile/{z}/{y}/{x}', {
        maxZoom: 16,
        attribution: 'Tiles &copy; Esri'
      }).addTo(leafletMap);

      L.tileLayer('https://server.arcgisonline.com/ArcGIS/rest/services/Canvas/World_Dark_Gray_Reference/MapServer/tile/{z}/{y}/{x}', {
        maxZoom: 16,
        opacity: 0.85,
        pane: 'tilePane'
      }).addTo(leafletMap);

      overlayLayer = L.layerGroup().addTo(leafletMap);

      if (typeof ResizeObserver !== 'undefined') {
        resizeObserver = new ResizeObserver(() => {
          if (activeTab === 'geoip') {
            invalidateMapSoon();
          }
        });
        resizeObserver.observe(geoipMapFrameEl);
      }

      if (CTIOS.bus) {
        const onWinBoundsEvent = (ev) => {
          if (ev && ev.appId === 'browser' && activeTab === 'geoip') {
            setTimeout(invalidateMapSoon, 160);
          }
        };
        unsubMax = CTIOS.bus.on('window:maximized', onWinBoundsEvent);
        unsubUnmax = CTIOS.bus.on('window:unmaximized', onWinBoundsEvent);
        unsubSnap = CTIOS.bus.on('window:snapped', onWinBoundsEvent);
      }

      return true;
    }

    function createHqIcon() {
      return global.L.divIcon({
        className: 'geoip-div-icon',
        html: '<div class="geoip-pin"><span class="geoip-pin-hq"></span></div>',
        iconSize: [14, 14],
        iconAnchor: [7, 7]
      });
    }

    function createIpIcon(verdictMode, isSelected) {
      const cls =
        verdictMode === 'neutral'
          ? 'is-neutral'
          : verdictMode === true || verdictMode === 'malicious'
            ? 'is-malicious'
            : 'is-clean';
      const ringHtml = isSelected
        ? '<span class="geoip-pulse-ring ' + cls + '"></span>'
        : '';
      return global.L.divIcon({
        className: 'geoip-div-icon',
        html:
          '<div class="geoip-pin' + (isSelected ? ' is-selected' : '') + '">' +
            ringHtml +
            '<span class="geoip-pin-dot ' + cls + '"></span>' +
          '</div>',
        iconSize: [14, 14],
        iconAnchor: [7, 7]
      });
    }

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
              '<p class="osint-empty-desc">0 security vendors flagged this indicator. No matching file hash, domain, or IPv4 telemetry was found for ' + escapeHtml(activeCase ? activeCase.caseId : 'this case') + '.</p>' +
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

      const statusArr = Array.isArray(record.status)
        ? record.status
        : record.status
          ? [record.status]
          : [];
      const nsArr = Array.isArray(record.nameServers)
        ? record.nameServers
        : Array.isArray(record.nameservers)
          ? record.nameservers
          : [];

      const rows = [
        ['Object Type', record.objectType || 'Domain / IP'],
        ['Registrar / RIR', record.registrar || 'N/A'],
        ['Creation Date', record.created || 'N/A'],
        ['Last Updated', record.updated || record.created || 'N/A'],
        ['Registry Expiry', record.expires || 'N/A'],
        ['Registrant Org', record.registrantOrg || 'REDACTED'],
        ['Registrant Country', record.registrantCountry || record.country || 'N/A'],
        record.asn ? ['ASN / CIDR', record.asn + (record.cidr ? ' (' + record.cidr + ')' : '')] : null,
        ['Status', statusArr.join(', ') || 'active'],
        ['Name Servers', nsArr.join(', ') || 'N/A'],
        ['Abuse Contact', record.abuseEmail || 'N/A']
      ].filter(Boolean);

      return (
        renderRefangNote(st) +
        '<div class="osint-card">' +
          '<div class="osint-card-header">' +
            '<div>' +
              '<div class="osint-indicator-title">' + escapeHtml(record.query || record.domain || query) + '</div>' +
              '<div class="osint-indicator-sub">RDAP / WHOIS Registration Record</div>' +
            '</div>' +
            '<span class="verdict-badge verdict-neutral">' + escapeHtml(record.registrantCountry || record.country || 'RDAP') + '</span>' +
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

      const portsHtml = (record.services || []).length
        ? record.services
            .map((s) => '<span class="shodan-port-pill">' + escapeHtml(s.port + '/' + s.proto) + '</span>')
            .join('')
        : '<span class="osint-meta-value">No open ports detected</span>';

      const servicesHtml = (record.services || []).length
        ? record.services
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
            .join('')
        : '<p class="osint-empty-desc">Host did not expose publicly reachable service banners during last scan.</p>';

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

    /* ----------------------------------------------------------------------
       Phase 5 Tab 5: Code / Paste Search (Simulated GitHub & Pastebin Index)
       ---------------------------------------------------------------------- */
    function renderCodePaste(st) {
      const rawQ = st.lastRawQuery.trim();
      const qLower = rawQ.toLowerCase();
      const entries = osint && Array.isArray(osint.codePaste) ? osint.codePaste : [];

      const matches = entries.filter((item) => {
        const hay = [
          item.title,
          item.platform,
          item.repo,
          item.filePath,
          item.author,
          item.snippet,
          (item.tags || []).join(' '),
          (item.keywords || []).join(' ')
        ]
          .join(' ')
          .toLowerCase();
        return hay.indexOf(qLower) !== -1;
      });

      if (matches.length === 0) {
        return (
          '<div class="osint-card">' +
            '<div class="osint-card-header">' +
              '<div>' +
                '<div class="osint-indicator-title">' + escapeHtml(rawQ) + '</div>' +
                '<div class="osint-indicator-sub">Public Code &amp; Paste Exposure Index</div>' +
              '</div>' +
              '<span class="verdict-badge verdict-neutral">0 Matches</span>' +
            '</div>' +
            '<div class="osint-card-body">' +
              '<p class="osint-empty-desc">No public code leaks, commits, or paste records found for <code>' + escapeHtml(rawQ) + '</code> in ' + escapeHtml(activeCase ? activeCase.caseId : 'this case') + '.</p>' +
            '</div>' +
          '</div>'
        );
      }

      return matches
        .map((item) => {
          const tagsHtml = (item.tags || [])
            .map((t) => '<span class="osint-tag">' + escapeHtml(t) + '</span>')
            .join('');

          const authorPivotBtn = item.forumPivotHandle
            ? '<button type="button" class="osint-pivot-btn" data-pivot-target="' + escapeHtml(item.forumPivotHandle) + '" data-pivot-tab="forum">Lookup ' + escapeHtml(item.forumPivotHandle) + ' in Threat Forum</button>'
            : '';

          return (
            '<div class="code-result-card">' +
              '<div class="code-result-head">' +
                '<div>' +
                  '<div class="code-result-title">' + escapeHtml(item.title) + '</div>' +
                  '<div class="code-result-meta">' +
                    '<span>Repo / Paste: <strong>' + escapeHtml(item.repo) + '</strong></span>' +
                    '<span>·</span>' +
                    '<span>Author: <strong>' + escapeHtml(item.author) + '</strong></span>' +
                    '<span>·</span>' +
                    '<span>' + escapeHtml(item.timestamp) + '</span>' +
                  '</div>' +
                '</div>' +
                '<span class="code-platform-badge">' + escapeHtml(item.platform) + '</span>' +
              '</div>' +
              '<pre class="code-snippet-pre">' + highlightTermHtml(item.snippet, rawQ) + '</pre>' +
              '<div class="osint-card-body" style="padding:9px 12px;border-top:1px solid var(--border-subtle);display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap">' +
                '<div class="osint-tags" style="margin-top:0">' + tagsHtml + '</div>' +
                authorPivotBtn +
              '</div>' +
            '</div>'
          );
        })
        .join('');
    }

    /* ----------------------------------------------------------------------
       Phase 5 Tab 6: Threat Forum (Underground Actor Profile & Post Lookup)
       ---------------------------------------------------------------------- */
    function renderThreatForum(st) {
      const rawQ = st.lastRawQuery.trim();
      const qLower = rawQ.toLowerCase();
      const normQ = st.lastNormalizedQuery;
      const actors = osint && Array.isArray(osint.threatForum) ? osint.threatForum : [];

      const matches = actors.filter((actor) => {
        const hay = [
          actor.handle,
          (actor.aliases || []).join(' '),
          actor.forum,
          actor.role,
          actor.summary,
          (actor.linkedInfra || []).map((i) => i.value + ' ' + i.label).join(' '),
          (actor.posts || []).map((p) => p.title + ' ' + p.body).join(' '),
          (actor.keywords || []).join(' ')
        ]
          .join(' ')
          .toLowerCase();
        return hay.indexOf(qLower) !== -1 || (normQ && hay.indexOf(normQ) !== -1);
      });

      if (matches.length === 0) {
        return (
          '<div class="osint-card">' +
            '<div class="osint-card-header">' +
              '<div>' +
                '<div class="osint-indicator-title">' + escapeHtml(rawQ) + '</div>' +
                '<div class="osint-indicator-sub">Underground Forum &amp; Actor Intelligence Index</div>' +
              '</div>' +
              '<span class="verdict-badge verdict-neutral">No Profiles Found</span>' +
            '</div>' +
            '<div class="osint-card-body">' +
              '<p class="osint-empty-desc">No threat actor profiles or forum posts found for <code>' + escapeHtml(rawQ) + '</code> in ' + escapeHtml(activeCase ? activeCase.caseId : 'this case') + '.</p>' +
            '</div>' +
          '</div>'
        );
      }

      return matches
        .map((actor) => {
          const infraHtml = (actor.linkedInfra || [])
            .map((inf) => {
              const targetTab = inf.type === 'ipv4' ? 'geoip' : 'virustotal';
              return (
                '<button type="button" class="osint-pivot-btn" data-pivot-target="' + escapeHtml(inf.value) + '" data-pivot-tab="' + targetTab + '" title="Pivot to ' + (targetTab === 'geoip' ? 'GeoIP Map' : 'VirusTotal') + '">' +
                  escapeHtml(inf.value) + ' (' + escapeHtml(inf.label) + ')' +
                '</button>'
              );
            })
            .join(' ');

          const postsHtml = (actor.posts || [])
            .map(
              (p) =>
                '<div class="forum-post-card">' +
                  '<div class="forum-post-head">' +
                    '<span class="forum-post-title">' + escapeHtml(p.title) + '</span>' +
                    '<span class="forum-post-date">' + escapeHtml(p.board + ' · ' + p.date) + '</span>' +
                  '</div>' +
                  '<div class="forum-post-body">' + highlightTermHtml(p.body, rawQ) + '</div>' +
                '</div>'
            )
            .join('');

          return (
            '<div class="osint-card">' +
              '<div class="osint-card-header">' +
                '<div>' +
                  '<div class="osint-indicator-title">' + escapeHtml(actor.handle) + '</div>' +
                  '<div class="osint-indicator-sub">' + escapeHtml(actor.forum + ' · ' + actor.role) + '</div>' +
                '</div>' +
                '<span class="verdict-badge verdict-malicious">Tracked Threat Actor</span>' +
              '</div>' +
              '<div class="osint-card-body">' +
                '<div class="osint-meta-grid">' +
                  '<div class="osint-meta-item"><span class="osint-meta-label">Known Aliases</span><span class="osint-meta-value">' + escapeHtml((actor.aliases || []).join(', ') || 'None') + '</span></div>' +
                  '<div class="osint-meta-item"><span class="osint-meta-label">Registered</span><span class="osint-meta-value">' + escapeHtml(actor.registered) + '</span></div>' +
                  '<div class="osint-meta-item"><span class="osint-meta-label">Primary Forum</span><span class="osint-meta-value">' + escapeHtml(actor.forum) + '</span></div>' +
                  '<div class="osint-meta-item"><span class="osint-meta-label">Reputation / Activity</span><span class="osint-meta-value">' + escapeHtml(actor.reputation) + '</span></div>' +
                '</div>' +
                '<div class="osint-meta-item" style="margin-bottom:10px">' +
                  '<span class="osint-meta-label">Linked Infrastructure (Click to Pivot)</span>' +
                  '<div style="margin-top:5px;display:flex;flex-wrap:wrap;gap:6px">' + (infraHtml || '<span class="osint-meta-value">None recorded</span>') + '</div>' +
                '</div>' +
                '<div class="osint-meta-label">Recent Forum Posts &amp; Listings</div>' +
                postsHtml +
              '</div>' +
            '</div>'
          );
        })
        .join('');
    }

    /* ----------------------------------------------------------------------
       Phase 6 Tab 7: Malware Sandbox (Behavioral Detonation Report)
       ---------------------------------------------------------------------- */
    function renderMalwareSandbox(st) {
      const rawQ = st.lastRawQuery.trim();
      const qLower = rawQ.toLowerCase().replace(/^sha-?256:\s*/i, '');
      const sandboxDb = osint && osint.sandbox ? osint.sandbox : {};
      const linkify = CTIOS.linkifyIocsHtml
        ? CTIOS.linkifyIocsHtml
        : (txt) => escapeHtml(txt);

      let report = sandboxDb[qLower] || null;
      if (!report) {
        const allSamples = Object.values(sandboxDb);
        report =
          allSamples.find(
            (s) =>
              (s.filename && s.filename.toLowerCase() === qLower) ||
              (s.sha256 && s.sha256.toLowerCase() === qLower)
          ) || null;
      }

      if (!report) {
        return (
          '<div class="osint-card">' +
            '<div class="osint-card-header">' +
              '<div>' +
                '<div class="osint-indicator-title">' + escapeHtml(rawQ) + '</div>' +
                '<div class="osint-indicator-sub">Behavioral Sandbox Detonation Index</div>' +
              '</div>' +
              '<span class="verdict-badge verdict-neutral">No Report Found</span>' +
            '</div>' +
            '<div class="osint-card-body">' +
              '<p class="osint-empty-desc">No dynamic sandbox detonation report found for <code>' + escapeHtml(rawQ) + '</code> in ' + escapeHtml(activeCase ? activeCase.caseId : 'this case') + '. Enter a SHA-256 hash or sample filename observed in the logs.</p>' +
            '</div>' +
          '</div>'
        );
      }

      if (CTIOS.notifyMilestone) {
        CTIOS.notifyMilestone('sandbox', report.sha256);
        if (report.filename) CTIOS.notifyMilestone('sandbox', report.filename);
      }

      const isMal = report.verdict === 'malicious';
      const badgeClass = isMal ? 'verdict-malicious' : 'verdict-clean';
      const badgeText = report.score + '/100 ' + (isMal ? 'Malicious' : 'Clean');
      const sec = st.activeSection || 'process';

      let sectionHtml = '';
      if (sec === 'process') {
        sectionHtml =
          '<div class="sandbox-tree">' +
            (report.processTree || [])
              .map(
                (node) =>
                  '<div class="sandbox-tree-node" style="margin-left:' + ((node.depth || 0) * 18) + 'px">' +
                    '<div class="sandbox-tree-proc">' +
                      '<span>' + (node.depth > 0 ? '&lfloor; ' : '') + escapeHtml(node.name) + '</span>' +
                      '<span class="sandbox-tree-pid">PID ' + escapeHtml(node.pid) + '</span>' +
                    '</div>' +
                    '<div class="sandbox-tree-cmd">' + linkify(node.cmdline) + '</div>' +
                  '</div>'
              )
              .join('') +
          '</div>';
      } else if (sec === 'network') {
        sectionHtml =
          '<table class="osint-table">' +
            '<thead><tr><th>Proto / Type</th><th>Destination</th><th>Details</th></tr></thead>' +
            '<tbody>' +
              (report.networkActivity || [])
                .map(
                  (net) =>
                    '<tr>' +
                      '<td>' + escapeHtml(net.type) + '</td>' +
                      '<td>' + linkify(net.dest) + '</td>' +
                      '<td>' + linkify(net.details) + '</td>' +
                    '</tr>'
                )
                .join('') +
            '</tbody>' +
          '</table>';
      } else if (sec === 'persistence') {
        sectionHtml =
          '<div class="sandbox-persist-list">' +
            (report.persistence || [])
              .map(
                (p) =>
                  '<div class="sandbox-persist-item">' +
                    '<span class="sandbox-persist-kind">' + escapeHtml(p.kind) + '</span>' +
                    '<div class="sandbox-persist-path">' + linkify(p.path) + '</div>' +
                    (p.value ? '<div class="sandbox-persist-val">Value: ' + linkify(p.value) + '</div>' : '') +
                  '</div>'
              )
              .join('') +
          '</div>';
      } else if (sec === 'strings') {
        sectionHtml =
          '<pre class="sandbox-strings-pre">' +
            linkify((report.strings || []).join('\n')) +
          '</pre>';
      }

      return (
        '<div class="osint-card">' +
          '<div class="osint-card-header">' +
            '<div>' +
              '<div class="osint-indicator-title">' + escapeHtml(report.filename) + '</div>' +
              '<div class="osint-indicator-sub">' + escapeHtml(report.threatLabel + ' · ' + report.fileType + ' · ' + report.size) + '</div>' +
            '</div>' +
            '<span class="verdict-badge ' + badgeClass + '">' + escapeHtml(badgeText) + '</span>' +
          '</div>' +
          '<div class="osint-card-body" style="padding-bottom:8px">' +
            '<div class="osint-meta-grid">' +
              '<div class="osint-meta-item"><span class="osint-meta-label">SHA-256</span><span class="osint-meta-value">' + linkify(report.sha256) + '</span></div>' +
              '<div class="osint-meta-item"><span class="osint-meta-label">Sandbox Environment</span><span class="osint-meta-value">' + escapeHtml(report.environment || 'Windows 11 x64 (Detonated 120s)') + '</span></div>' +
            '</div>' +
          '</div>' +
          '<div class="sandbox-subtabs" role="tablist">' +
            '<button type="button" class="sandbox-subtab' + (sec === 'process' ? ' is-active' : '') + '" data-sb-sec="process">Process Tree (' + (report.processTree || []).length + ')</button>' +
            '<button type="button" class="sandbox-subtab' + (sec === 'network' ? ' is-active' : '') + '" data-sb-sec="network">Network Activity (' + (report.networkActivity || []).length + ')</button>' +
            '<button type="button" class="sandbox-subtab' + (sec === 'persistence' ? ' is-active' : '') + '" data-sb-sec="persistence">Registry &amp; Persistence (' + (report.persistence || []).length + ')</button>' +
            '<button type="button" class="sandbox-subtab' + (sec === 'strings' ? ' is-active' : '') + '" data-sb-sec="strings">Extracted Strings (' + (report.strings || []).length + ')</button>' +
          '</div>' +
          '<div class="osint-card-body">' + sectionHtml + '</div>' +
        '</div>'
      );
    }

    /* ----------------------------------------------------------------------
       Leaflet GeoIP Map Layer & Detail Card Renderer
       ---------------------------------------------------------------------- */
    function renderGeoIpContent(fitMode) {
      const st = tabState.geoip;
      const query = st.lastNormalizedQuery;
      let resolvedKey = query;
      if (osint && osint.shodanAliases && osint.shodanAliases[query]) {
        resolvedKey = osint.shodanAliases[query];
      }
      const selectedRecord = resolvedKey && geoDb[resolvedKey] ? geoDb[resolvedKey] : null;
      const plottedRecords = st.plotAllCaseIps
        ? allGeoRecords
        : selectedRecord
          ? [selectedRecord]
          : [];

      geoipRefangEl.innerHTML = renderRefangNote(st);
      geoipPlotAllBtn.classList.toggle('is-active', st.plotAllCaseIps);
      geoipPlotAllBtn.textContent = st.plotAllCaseIps
        ? 'Showing All Active Case IPs (' + allGeoRecords.length + ')'
        : 'Plot Active Case IPs (' + allGeoRecords.length + ')';

      const isHardcore = Boolean(CTIOS.isHardcoreMode && CTIOS.isHardcoreMode());
      if (geoipLegendEl) {
        geoipLegendEl.innerHTML = isHardcore
          ? '<span class="geoip-legend-item"><span class="geoip-dot geoip-dot-hq"></span>HQ (Frankfurt)</span>' +
            '<span class="geoip-legend-item"><span class="geoip-dot geoip-dot-neutral"></span>External IP (HC · Unlabelled)</span>'
          : '<span class="geoip-legend-item"><span class="geoip-dot geoip-dot-hq"></span>HQ (Frankfurt)</span>' +
            '<span class="geoip-legend-item"><span class="geoip-dot geoip-dot-malicious"></span>Malicious</span>' +
            '<span class="geoip-legend-item"><span class="geoip-dot geoip-dot-clean"></span>Benign</span>';
      }

      if (selectedRecord) {
        const isMal = selectedRecord.verdict === 'malicious';
        const badgeCls = isHardcore ? 'verdict-neutral' : isMal ? 'verdict-malicious' : 'verdict-clean';
        const badgeTxt = isHardcore
          ? 'Unverified · Hardcore Mode'
          : isMal
            ? 'Suspicious / Malicious'
            : 'Benign / Verified';
        const contextText = isHardcore
          ? 'Hardcore Mode active — automatic verdict labels are suppressed. Verify this IP manually via VirusTotal, WHOIS/RDAP, Shodan, and LogViewer.'
          : selectedRecord.context;
        geoipInfoEl.innerHTML =
          '<div class="osint-card">' +
            '<div class="osint-card-header">' +
              '<div>' +
                '<div class="osint-indicator-title">' + escapeHtml(selectedRecord.ip) + '</div>' +
                '<div class="osint-indicator-sub">' + escapeHtml(selectedRecord.city + ', ' + selectedRecord.country) + '</div>' +
              '</div>' +
              '<span class="verdict-badge ' + badgeCls + '">' + badgeTxt + '</span>' +
            '</div>' +
            '<div class="osint-card-body">' +
              '<div class="osint-meta-grid">' +
                '<div class="osint-meta-item"><span class="osint-meta-label">Coordinates</span><span class="osint-meta-value">' + escapeHtml(selectedRecord.lat.toFixed(4) + '°, ' + selectedRecord.lon.toFixed(4) + '°') + '</span></div>' +
                '<div class="osint-meta-item"><span class="osint-meta-label">ASN</span><span class="osint-meta-value">' + escapeHtml(selectedRecord.asn) + '</span></div>' +
                '<div class="osint-meta-item"><span class="osint-meta-label">Organization</span><span class="osint-meta-value">' + escapeHtml(selectedRecord.org) + '</span></div>' +
                '<div class="osint-meta-item"><span class="osint-meta-label">Route Origin</span><span class="osint-meta-value">' + escapeHtml(hq.label) + '</span></div>' +
              '</div>' +
              '<div class="osint-meta-item">' +
                '<span class="osint-meta-label">Threat Context</span>' +
                '<span class="osint-meta-value">' + escapeHtml(contextText) + '</span>' +
              '</div>' +
            '</div>' +
          '</div>';
      } else if (query) {
        geoipInfoEl.innerHTML =
          '<div class="osint-card">' +
            '<div class="osint-card-header">' +
              '<div>' +
                '<div class="osint-indicator-title">' + escapeHtml(query) + '</div>' +
                '<div class="osint-indicator-sub">GeoIP Geolocation Lookup</div>' +
              '</div>' +
              '<span class="verdict-badge verdict-neutral">No GeoIP Record</span>' +
            '</div>' +
            '<div class="osint-card-body">' +
              '<p class="osint-empty-desc">No geolocation record found for <code>' + escapeHtml(query) + '</code> in ' + escapeHtml(activeCase ? activeCase.caseId : 'the active case') + '. Try entering an external IPv4 from the logs or toggle "Plot Active Case IPs".</p>' +
            '</div>' +
          '</div>';
      } else {
        geoipInfoEl.innerHTML =
          '<div class="osint-empty-state">' +
            '<h3 class="osint-empty-title">GeoIP Infrastructure Map // ' + escapeHtml(activeCase ? activeCase.caseId : '') + '</h3>' +
            '<p class="osint-empty-desc">Query any IPv4 address above to plot its geolocation and route from Meridian HQ (Frankfurt, DE), or toggle <strong>Plot Active Case IPs</strong>. Hover any pin for city/IP details and click a pin to inspect.</p>' +
          '</div>';
      }

      if (!ensureLeafletInitialized() || !overlayLayer) return;

      const L = global.L;
      overlayLayer.clearLayers();
      const hqLatLng = [hq.lat, hq.lon];

      plottedRecords.forEach((rec) => {
        const isSel = Boolean(selectedRecord && selectedRecord.ip === rec.ip);
        const color = isHardcore ? '#d29922' : rec.verdict === 'malicious' ? '#f85149' : '#3fb950';
        const curvePts = buildCurvedLatLngs(hqLatLng, [rec.lat, rec.lon], 26);

        L.polyline(curvePts, {
          color: color,
          weight: isSel ? 2.2 : 1.35,
          opacity: isSel ? 0.92 : selectedRecord ? 0.36 : 0.62,
          dashArray: '5, 5',
          interactive: false
        }).addTo(overlayLayer);
      });

      const hqMarker = L.marker(hqLatLng, {
        icon: createHqIcon(),
        zIndexOffset: 200
      }).addTo(overlayLayer);
      hqMarker.bindTooltip(
        '<strong>HQ (Frankfurt)</strong> <span class="tip-ip">&mdash; Meridian HQ</span>',
        { direction: 'top', offset: [0, -6], className: 'geoip-tip', opacity: 1 }
      );

      plottedRecords.forEach((rec) => {
        const isSel = Boolean(selectedRecord && selectedRecord.ip === rec.ip);
        const isMal = rec.verdict === 'malicious';
        const marker = L.marker([rec.lat, rec.lon], {
          icon: createIpIcon(isHardcore ? 'neutral' : isMal, isSel),
          zIndexOffset: isSel ? 400 : 100
        }).addTo(overlayLayer);

        marker.bindTooltip(
          '<strong>' + escapeHtml(rec.city) + '</strong> <span class="tip-ip">&mdash; ' + escapeHtml(rec.ip) + '</span>',
          { direction: 'top', offset: [0, -6], className: 'geoip-tip', opacity: 1 }
        );

        marker.on('click', () => {
          st.inputValue = rec.ip;
          st.lastRawQuery = rec.ip;
          st.lastNormalizedQuery = normalize(rec.ip);
          searchInput.value = rec.ip;
          renderGeoIpContent('none');
        });
      });

      const applyFit = () => {
        if (!leafletMap) return;
        leafletMap.invalidateSize({ animate: false });

        if (fitMode === 'reset') {
          leafletMap.setView([48.5, 16.0], 3, { animate: true });
        } else if (fitMode === 'selected' && selectedRecord) {
          const bounds = L.latLngBounds([hqLatLng, [selectedRecord.lat, selectedRecord.lon]]);
          leafletMap.fitBounds(bounds, { padding: [48, 48], maxZoom: 6, animate: true });
        } else if (fitMode === 'all' && plottedRecords.length > 0) {
          const pts = [hqLatLng].concat(plottedRecords.map((r) => [r.lat, r.lon]));
          const bounds = L.latLngBounds(pts);
          leafletMap.fitBounds(bounds, { padding: [36, 36], maxZoom: 6, animate: true });
        }
      };

      requestAnimationFrame(applyFit);
    }

    function executePivot(targetTab, targetQuery) {
      if (!targetTab || !tabState[targetTab]) return;
      const val = String(targetQuery || '').trim();
      tabState[targetTab].inputValue = val;
      tabState[targetTab].lastRawQuery = val;
      tabState[targetTab].lastNormalizedQuery = normalize(val);
      activeTab = targetTab;
      updateTabChrome();
      renderActiveView(targetTab === 'geoip' ? 'selected' : 'none');
      if (CTIOS.notifyMilestone && val) {
        CTIOS.notifyMilestone(targetTab, val);
      }
    }

    function renderActiveView(geoFitMode) {
      const isGeo = activeTab === 'geoip';
      viewportEl.hidden = isGeo;
      geoipPaneEl.hidden = !isGeo;

      if (isGeo) {
        renderGeoIpContent(geoFitMode || 'none');
        invalidateMapSoon();
        return;
      }

      const st = tabState[activeTab];
      if (!st.lastRawQuery.trim()) {
        const cfg = TAB_CONFIG[activeTab];
        const descMap = {
          codepaste:
            'Search public GitHub commits and Pastebin leaks for exposed API keys, repository names, configuration snippets, or handles. Each tab keeps its own independent query state.',
          forum:
            'Search underground threat actor profiles, handles, aliases, and forum listings to attribute intrusion activity and pivot to linked infrastructure.',
          sandbox:
            'Enter a SHA-256 hash or sample filename to inspect behavioral detonation telemetry: Process Tree, Network Beacons, Registry/Persistence changes, and Extracted Strings.'
        };
        const desc =
          descMap[activeTab] ||
          'Enter an IPv4 address, domain name, or SHA-256 hash in the search bar above to query threat intelligence records. Defanged indicators (<code>[.]</code>, <code>hxxp://</code>) are automatically normalized. Each tab keeps its own independent query state.';
        viewportEl.innerHTML =
          '<div class="osint-empty-state">' +
            '<h3 class="osint-empty-title">' + escapeHtml(cfg.label) + ' // ' + escapeHtml(activeCase ? activeCase.caseId : 'Analyst Lookup') + '</h3>' +
            '<p class="osint-empty-desc">' + desc + '</p>' +
          '</div>';
        return;
      }

      if (activeTab === 'virustotal') {
        viewportEl.innerHTML = renderVirusTotal(st);
      } else if (activeTab === 'whois') {
        viewportEl.innerHTML = renderWhois(st);
      } else if (activeTab === 'shodan') {
        viewportEl.innerHTML = renderShodan(st);
      } else if (activeTab === 'codepaste') {
        viewportEl.innerHTML = renderCodePaste(st);
      } else if (activeTab === 'forum') {
        viewportEl.innerHTML = renderThreatForum(st);
      } else if (activeTab === 'sandbox') {
        viewportEl.innerHTML = renderMalwareSandbox(st);
        viewportEl.querySelectorAll('.sandbox-subtab').forEach((btn) => {
          btn.addEventListener('click', () => {
            tabState.sandbox.activeSection = btn.dataset.sbSec;
            renderActiveView('none');
          });
        });
      }

      viewportEl.querySelectorAll('.osint-pivot-btn').forEach((btn) => {
        btn.addEventListener('click', () => {
          const target = btn.dataset.pivotTarget;
          const targetTab = btn.dataset.pivotTab || 'virustotal';
          if (target) {
            executePivot(targetTab, target);
          }
        });
      });
    }

    function runSearch(rawValue) {
      const st = tabState[activeTab];
      st.inputValue = rawValue || '';
      st.lastRawQuery = rawValue || '';
      st.lastNormalizedQuery = normalize(st.lastRawQuery);
      renderActiveView(activeTab === 'geoip' ? 'selected' : 'none');
      if (CTIOS.notifyMilestone && st.lastRawQuery.trim()) {
        CTIOS.notifyMilestone(activeTab, st.lastRawQuery.trim());
      }
    }

    searchInput.addEventListener('input', () => {
      tabState[activeTab].inputValue = searchInput.value;
    });

    tabBtns.forEach((btn) => {
      btn.addEventListener('click', () => {
        activeTab = btn.dataset.tab;
        updateTabChrome();
        renderActiveView('none');
      });
    });

    searchForm.addEventListener('submit', (e) => {
      e.preventDefault();
      runSearch(searchInput.value);
    });

    geoipPlotAllBtn.addEventListener('click', () => {
      tabState.geoip.plotAllCaseIps = !tabState.geoip.plotAllCaseIps;
      renderGeoIpContent(tabState.geoip.plotAllCaseIps ? 'all' : 'reset');
    });

    geoipResetBtn.addEventListener('click', () => {
      renderGeoIpContent('reset');
    });

    if (CTIOS.bus) {
      unsubPivot = CTIOS.bus.on('browser:pivot', (payload) => {
        if (payload && payload.tab) {
          CTIOS.pendingBrowserPivot = null;
          executePivot(payload.tab, payload.query);
        }
      });
      unsubHardcore = CTIOS.bus.on('hardcore:changed', () => {
        if (activeTab === 'geoip') {
          renderGeoIpContent('none');
        }
      });
    }

    // Consume any pending pivot requested while opening OSINT Browser from closed
    if (CTIOS.pendingBrowserPivot && CTIOS.pendingBrowserPivot.tab) {
      const p = CTIOS.pendingBrowserPivot;
      CTIOS.pendingBrowserPivot = null;
      executePivot(p.tab, p.query);
    } else {
      updateTabChrome();
      renderActiveView('none');
    }
  }

  const existing = CTIOS.getApp('browser');
  if (existing) {
    CTIOS.registerApp(
      Object.assign({}, existing, {
        defaultWidth: 820,
        render: renderBrowserApp,
        onClose: runCleanup
      })
    );
  }
})(window);
