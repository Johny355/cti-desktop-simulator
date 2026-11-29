/* ==========================================================================
   SENTINEL OS // OSINT Browser Application (v1.1)
   10 Independent Tabs: VirusTotal, WHOIS/RDAP, Shodan, Passive DNS,
   TLS / Favicon Pivoting, GeoIP Map (Leaflet, Anti-Spoiler),
   Code / Paste Search, Threat Forum, Darkweb / Telegram Monitor,
   and Malware Sandbox (with Ghidra-style Static Decompiler)
   ========================================================================== */

(function (global) {
  'use strict';

  const CTIOS = global.CTIOS;
  if (!CTIOS) return;

  const escapeHtml = CTIOS.escapeHtml;
  const copyText = CTIOS.copyText;

  // Per-case discovered GeoIP tracking (anti-spoiler: empty until explicitly queried/pivoted;
  // wiped completely whenever the analyst switches cases).
  const discoveredGeoIpsByCase = new Map();

  function getDiscoveredGeoSet(caseId) {
    const key = String(caseId || 'default');
    if (!discoveredGeoIpsByCase.has(key)) {
      discoveredGeoIpsByCase.set(key, new Set());
    }
    return discoveredGeoIpsByCase.get(key);
  }

  if (CTIOS.bus) {
    CTIOS.bus.on('case:changed', () => {
      discoveredGeoIpsByCase.clear();
    });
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

  const C_KEYWORDS = new Set([
    'if', 'else', 'for', 'while', 'do', 'switch', 'case', 'default',
    'break', 'continue', 'return', 'sizeof', 'struct', 'union', 'enum',
    'typedef', 'static', 'const', 'extern', 'volatile', 'goto', 'true', 'false', 'NULL'
  ]);

  const C_TYPES = new Set([
    'void', 'char', 'short', 'int', 'long', 'float', 'double', 'unsigned', 'signed', 'bool',
    'uint8_t', 'uint16_t', 'uint32_t', 'uint64_t', 'int8_t', 'int16_t', 'int32_t', 'int64_t',
    'size_t', 'ssize_t', 'uintptr_t', 'byte', 'ushort', 'uint', 'ulong',
    'undefined', 'undefined1', 'undefined2', 'undefined4', 'undefined8',
    'BYTE', 'WORD', 'DWORD', 'QWORD', 'BOOL', 'HANDLE', 'HMODULE', 'LPCSTR', 'LPSTR',
    'LPCWSTR', 'LPWSTR', 'PVOID', 'LPVOID', 'SIZE_T', 'NTSTATUS'
  ]);

  function highlightPseudoCLine(line) {
    const tokenRe =
      /(\/\*[\s\S]*?\*\/|\/\/.*$|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\b0x[0-9a-fA-F]+\b|\b\d+\b|\b[A-Za-z_][A-Za-z0-9_]*\b)/g;
    let out = '';
    let lastIdx = 0;
    let m;
    while ((m = tokenRe.exec(line)) !== null) {
      if (m.index > lastIdx) {
        out += escapeHtml(line.slice(lastIdx, m.index));
      }
      const tok = m[0];
      if (tok.startsWith('//') || tok.startsWith('/*')) {
        out += '<span class="decomp-tok-comment">' + escapeHtml(tok) + '</span>';
      } else if (tok.startsWith('"') || tok.startsWith("'")) {
        out += '<span class="decomp-tok-string">' + escapeHtml(tok) + '</span>';
      } else if (/^0x[0-9a-fA-F]+$|^\d+$/.test(tok)) {
        out += '<span class="decomp-tok-num">' + escapeHtml(tok) + '</span>';
      } else if (C_KEYWORDS.has(tok)) {
        out += '<span class="decomp-tok-kw">' + escapeHtml(tok) + '</span>';
      } else if (C_TYPES.has(tok)) {
        out += '<span class="decomp-tok-type">' + escapeHtml(tok) + '</span>';
      } else {
        const after = line.slice(m.index + tok.length);
        if (/^\s*\(/.test(after)) {
          out += '<span class="decomp-tok-fn">' + escapeHtml(tok) + '</span>';
        } else {
          out += escapeHtml(tok);
        }
      }
      lastIdx = m.index + tok.length;
    }
    if (lastIdx < line.length) {
      out += escapeHtml(line.slice(lastIdx));
    }
    return out || '&nbsp;';
  }

  function renderPseudoCCodeHtml(codeStr) {
    const lines = String(codeStr || '').replace(/\r\n/g, '\n').split('\n');
    return (
      '<div class="decompiler-code-wrap">' +
        lines
          .map(
            (line, idx) =>
              '<div class="decompiler-line">' +
                '<span class="decompiler-lineno">' + (idx + 1) + '</span>' +
                '<span class="decompiler-linetext">' + highlightPseudoCLine(line) + '</span>' +
              '</div>'
          )
          .join('') +
      '</div>'
    );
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
    passivedns: {
      label: 'Passive DNS',
      urlPrefix: 'https://pdns.sentinel.local/query/',
      placeholder: 'Enter domain or IPv4 to inspect historical DNS resolutions (first/last seen)...'
    },
    tlsfavicon: {
      label: 'TLS / Favicon',
      urlPrefix: 'https://certs.sentinel.local/pivot/',
      placeholder: 'Query TLS cert fingerprint, JARM hash, Subject CN, Favicon hash, or IP...'
    },
    geoip: {
      label: 'GeoIP Map',
      urlPrefix: 'https://geoip.sentinel.local/plot/',
      placeholder: 'Enter IPv4 address to discover & plot geolocation from EU-Central HQ...'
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
    darkweb: {
      label: 'Darkweb / Telegram',
      urlPrefix: 'https://dw-monitor.sentinel.local/feed/',
      placeholder: 'Search Telegram channels, ransomware leak posts, handles, domains, or * for feed...'
    },
    misp: {
      label: 'MISP / Team Feed',
      urlPrefix: 'https://misp.sentinel.local/events/',
      placeholder: 'Filter colleague & partner CERT MISP events by IOC, actor, TLP, tag, or author...'
    },
    sandbox: {
      label: 'Malware Sandbox',
      urlPrefix: 'https://sandbox.sentinel.local/sample/',
      placeholder: 'Enter SHA-256 hash or filename to inspect behavioral detonation & decompiler...'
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
    const activeCaseId = activeCase ? activeCase.caseId : 'INC-2026-01';
    let osint = CTIOS.getActiveCaseOsint
      ? CTIOS.getActiveCaseOsint(activeCase)
      : activeCase && activeCase.osint
        ? activeCase.osint
        : null;
    let geoDb = osint && osint.geoip ? osint.geoip : {};
    function refreshDynamicOsint() {
      osint = CTIOS.getActiveCaseOsint
        ? CTIOS.getActiveCaseOsint(activeCase)
        : activeCase && activeCase.osint
          ? activeCase.osint
          : null;
      geoDb = osint && osint.geoip ? osint.geoip : {};
    }
    const hq = (activeCase && activeCase.hqLocation) || {
      label: 'Meridian HQ (Frankfurt, DE)',
      lat: 50.1109,
      lon: 8.6821
    };
    const normalize = CTIOS.normalizeIndicator;

    let activeTab = 'virustotal';

    // Independent per-tab state across all 11 OSINT tabs
    const tabState = {
      virustotal: { inputValue: '', lastRawQuery: '', lastNormalizedQuery: '' },
      whois: { inputValue: '', lastRawQuery: '', lastNormalizedQuery: '' },
      shodan: { inputValue: '', lastRawQuery: '', lastNormalizedQuery: '' },
      passivedns: { inputValue: '', lastRawQuery: '', lastNormalizedQuery: '' },
      tlsfavicon: { inputValue: '', lastRawQuery: '', lastNormalizedQuery: '' },
      geoip: {
        inputValue: '',
        lastRawQuery: '',
        lastNormalizedQuery: '',
        showDiscoveredIps: true
      },
      codepaste: { inputValue: '', lastRawQuery: '', lastNormalizedQuery: '' },
      forum: { inputValue: '', lastRawQuery: '', lastNormalizedQuery: '' },
      darkweb: { inputValue: '', lastRawQuery: '', lastNormalizedQuery: '', sourceFilter: 'all' },
      misp: { inputValue: '', lastRawQuery: '', lastNormalizedQuery: '', publishNotice: '' },
      sandbox: {
        inputValue: '',
        lastRawQuery: '',
        lastNormalizedQuery: '',
        activeSection: 'process',
        activeDecompFn: 0
      }
    };

    const discoveredGeoSet = getDiscoveredGeoSet(activeCaseId);

    container.innerHTML =
      '<div class="browser-app">' +
        '<div class="browser-tabs" role="tablist" aria-label="OSINT Intelligence Tools">' +
          '<button type="button" class="browser-tab is-active" role="tab" data-tab="virustotal">VirusTotal</button>' +
          '<button type="button" class="browser-tab" role="tab" data-tab="whois">WHOIS / RDAP</button>' +
          '<button type="button" class="browser-tab" role="tab" data-tab="shodan">Shodan</button>' +
          '<button type="button" class="browser-tab" role="tab" data-tab="passivedns">Passive DNS</button>' +
          '<button type="button" class="browser-tab" role="tab" data-tab="tlsfavicon">TLS / Favicon</button>' +
          '<button type="button" class="browser-tab" role="tab" data-tab="geoip">GeoIP Map</button>' +
          '<button type="button" class="browser-tab" role="tab" data-tab="codepaste">Code / Paste</button>' +
          '<button type="button" class="browser-tab" role="tab" data-tab="forum">Threat Forum</button>' +
          '<button type="button" class="browser-tab" role="tab" data-tab="darkweb">Darkweb / TG</button>' +
          '<button type="button" class="browser-tab" role="tab" data-tab="misp">MISP Feed</button>' +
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
              '<button type="button" class="app-btn geoip-plot-all-btn" disabled>Plot Discovered IPs (0)</button>' +
              '<button type="button" class="app-btn geoip-clear-pins-btn" hidden>Clear Pins</button>' +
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
    const geoipClearPinsBtn = container.querySelector('.geoip-clear-pins-btn');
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
    let unsubTimeline = null;
    let unsubMisp = null;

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
        if (unsubTimeline) {
          unsubTimeline();
          unsubTimeline = null;
        }
        if (unsubMisp) {
          unsubMisp();
          unsubMisp = null;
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
              '<div class="osint-table-wrap"><table class="osint-table"><thead><tr><th>Engine</th><th>Verdict / Signature</th></tr></thead><tbody>' +
                vendorRows +
              '</tbody></table></div>' +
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
          '<div class="osint-table-wrap">' +
            '<table class="osint-table">' +
              '<tbody>' +
                rows
                  .map(
                    ([k, v]) =>
                      '<tr><th style="width:160px">' + escapeHtml(k) + '</th><td class="osint-cell-ctx">' + escapeHtml(v) + '</td></tr>'
                  )
                  .join('') +
              '</tbody>' +
            '</table>' +
          '</div>' +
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
       v1.1 Tab: Passive DNS (Historical Domain-to-IP Resolutions)
       ---------------------------------------------------------------------- */
    function renderPassiveDns(st) {
      const query = st.lastNormalizedQuery;
      const rawQ = st.lastRawQuery.trim();
      const pdnsRaw = osint && osint.passiveDns ? osint.passiveDns : null;
      const linkify = CTIOS.linkifyIocsHtml ? CTIOS.linkifyIocsHtml : (txt) => escapeHtml(txt);

      const records = [];
      const seenKey = new Set();
      function pushRec(r) {
        if (!r || typeof r !== 'object') return;
        const sig = [r.domain || '', r.ip || '', r.recordType || 'A', r.firstSeen || '', r.lastSeen || ''].join('|');
        if (seenKey.has(sig)) return;
        seenKey.add(sig);
        records.push(r);
      }

      if (Array.isArray(pdnsRaw)) {
        pdnsRaw.forEach((r) => {
          const domNorm = normalize(r.domain || '');
          const ipNorm = normalize(r.ip || '');
          if (
            domNorm === query ||
            ipNorm === query ||
            (query.length >= 3 && (domNorm.includes(query) || ipNorm.includes(query)))
          ) {
            pushRec(r);
          }
        });
      } else if (pdnsRaw && typeof pdnsRaw === 'object') {
        const direct = pdnsRaw[query] || pdnsRaw[rawQ.toLowerCase()];
        if (Array.isArray(direct)) {
          direct.forEach((r) => pushRec(Object.assign({ domain: r.domain || query }, r)));
        } else if (direct && typeof direct === 'object') {
          if (Array.isArray(direct.resolutions)) {
            direct.resolutions.forEach((r) => pushRec(Object.assign({ domain: r.domain || direct.domain || query }, r)));
          } else {
            pushRec(direct);
          }
        }
        // Reverse / cross-lookup across all keys so IP -> domain or domain -> IP both work
        Object.entries(pdnsRaw).forEach(([key, val]) => {
          const list = Array.isArray(val)
            ? val
            : val && Array.isArray(val.resolutions)
              ? val.resolutions
              : val && typeof val === 'object'
                ? [val]
                : [];
          list.forEach((item) => {
            const dNorm = normalize(item.domain || key);
            const iNorm = normalize(item.ip || '');
            if (dNorm === query || iNorm === query) {
              pushRec(Object.assign({ domain: item.domain || key }, item));
            }
          });
        });
      }

      if (records.length === 0) {
        return (
          renderRefangNote(st) +
          '<div class="osint-card">' +
            '<div class="osint-card-header">' +
              '<div>' +
                '<div class="osint-indicator-title">' + escapeHtml(query) + '</div>' +
                '<div class="osint-indicator-sub">Passive DNS Historical Resolution Archive</div>' +
              '</div>' +
              '<span class="verdict-badge verdict-neutral">0 Historical Records</span>' +
            '</div>' +
            '<div class="osint-card-body">' +
              '<p class="osint-empty-desc">No historical Passive DNS resolutions found for <code>' + escapeHtml(query) + '</code> in ' + escapeHtml(activeCaseId) + '. Query an external domain or IPv4 address observed during the investigation.</p>' +
            '</div>' +
          '</div>'
        );
      }

      const uniqueDomains = Array.from(new Set(records.map((r) => r.domain).filter(Boolean)));
      const uniqueIps = Array.from(new Set(records.map((r) => r.ip).filter(Boolean)));

      const rowsHtml = records
        .map((r) => {
          const dom = r.domain || '—';
          const ip = r.ip || '—';
          const rType = r.recordType || 'A';
          const asnOrg = [r.asn, r.org].filter(Boolean).join(' · ') || '—';
          const pivotBtns =
            (r.ip
              ? '<button type="button" class="osint-pivot-btn" data-pivot-tab="passivedns" data-pivot-target="' + escapeHtml(r.ip) + '">Rev-pDNS</button> ' +
                '<button type="button" class="osint-pivot-btn" data-pivot-tab="geoip" data-pivot-target="' + escapeHtml(r.ip) + '">GeoIP</button> ' +
                '<button type="button" class="osint-pivot-btn" data-pivot-tab="shodan" data-pivot-target="' + escapeHtml(r.ip) + '">Shodan</button>'
              : '') +
            (r.domain && normalize(r.domain) !== query
              ? ' <button type="button" class="osint-pivot-btn" data-pivot-tab="virustotal" data-pivot-target="' + escapeHtml(r.domain) + '">VT</button>'
              : '');

          return (
            '<tr>' +
              '<td class="osint-cell-type"><span class="pdns-rtype-pill">' + escapeHtml(rType) + '</span></td>' +
              '<td class="osint-cell-ioc">' + linkify(dom) + '</td>' +
              '<td class="osint-cell-ioc">' + linkify(ip) + '</td>' +
              '<td class="osint-cell-date">' +
                '<div>' + escapeHtml(r.firstSeen || '—') + '</div>' +
                '<div class="pdns-row-note">&rarr; ' + escapeHtml(r.lastSeen || '—') + '</div>' +
              '</td>' +
              '<td class="osint-cell-ctx">' + escapeHtml(asnOrg) + (r.notes ? '<div class="pdns-row-note">' + escapeHtml(r.notes) + '</div>' : '') + '</td>' +
              '<td class="osint-cell-pivot"><div class="pivot-link-group">' + pivotBtns + '</div></td>' +
            '</tr>'
          );
        })
        .join('');

      return (
        renderRefangNote(st) +
        '<div class="osint-card">' +
          '<div class="osint-card-header">' +
            '<div>' +
              '<div class="osint-indicator-title">' + escapeHtml(query) + '</div>' +
              '<div class="osint-indicator-sub">Passive DNS Sensor Archive · ' + records.length + ' resolution record(s)</div>' +
            '</div>' +
            '<span class="verdict-badge verdict-neutral">' + uniqueDomains.length + ' Domain(s) · ' + uniqueIps.length + ' IP(s)</span>' +
          '</div>' +
          '<div class="osint-card-body">' +
            '<div class="osint-table-wrap">' +
              '<table class="osint-table pdns-table">' +
                '<thead><tr><th class="col-type">Type</th><th class="col-domain">Domain</th><th class="col-ip">Resolved IP</th><th class="col-date">First / Last Seen</th><th class="col-ctx">ASN / Context</th><th class="col-pivot">Pivot</th></tr></thead>' +
                '<tbody>' + rowsHtml + '</tbody>' +
              '</table>' +
            '</div>' +
          '</div>' +
        '</div>'
      );
    }

    /* ----------------------------------------------------------------------
       v1.1 Tab: TLS / Favicon Infrastructure Pivoting
       ---------------------------------------------------------------------- */
    function renderTlsFavicon(st) {
      const rawQ = st.lastRawQuery.trim();
      const qLower = rawQ.toLowerCase();
      const qNorm = st.lastNormalizedQuery;
      const tlsRaw = osint && osint.tlsFavicon ? osint.tlsFavicon : null;
      const linkify = CTIOS.linkifyIocsHtml ? CTIOS.linkifyIocsHtml : (txt) => escapeHtml(txt);

      const allClusters = [];
      if (Array.isArray(tlsRaw)) {
        tlsRaw.forEach((c) => allClusters.push(c));
      } else if (tlsRaw && typeof tlsRaw === 'object') {
        Object.entries(tlsRaw).forEach(([k, v]) => {
          if (v && typeof v === 'object') {
            allClusters.push(Object.assign({ _key: k }, v));
          }
        });
      }

      const matches = allClusters.filter((c) => {
        const hayFields = [
          c._key,
          c.fingerprint,
          c.certSha256,
          c.certSha1,
          c.jarm,
          c.faviconHash,
          c.subject,
          c.issuer,
          c.pivotType,
          c.title,
          c.notes
        ]
          .concat(Array.isArray(c.queryKeys) ? c.queryKeys : [])
          .filter(Boolean)
          .map((x) => String(x).toLowerCase());

        if (hayFields.some((h) => h === qLower || h === qNorm || (qLower.length >= 4 && h.includes(qLower)))) {
          return true;
        }
        if (Array.isArray(c.linkedHosts)) {
          return c.linkedHosts.some((host) => {
            const hip = normalize(host.ip || '');
            const hdom = normalize(host.domain || '');
            return hip === qNorm || hdom === qNorm || (qLower.length >= 4 && (hip.includes(qLower) || hdom.includes(qLower)));
          });
        }
        return false;
      });

      if (matches.length === 0) {
        return (
          '<div class="osint-card">' +
            '<div class="osint-card-header">' +
              '<div>' +
                '<div class="osint-indicator-title">' + escapeHtml(rawQ) + '</div>' +
                '<div class="osint-indicator-sub">TLS Certificate / JARM / Favicon Cluster Index</div>' +
              '</div>' +
              '<span class="verdict-badge verdict-neutral">0 Linked Clusters</span>' +
            '</div>' +
            '<div class="osint-card-body">' +
              '<p class="osint-empty-desc">No matching TLS certificate fingerprint, JARM signature, or Favicon MurmurHash3 cluster found for <code>' + escapeHtml(rawQ) + '</code> in ' + escapeHtml(activeCaseId) + '.</p>' +
            '</div>' +
          '</div>'
        );
      }

      return matches
        .map((c) => {
          const isMal = c.verdict === 'malicious';
          const isClean = c.verdict === 'clean';
          const badgeCls = isMal ? 'verdict-malicious' : isClean ? 'verdict-clean' : 'verdict-neutral';
          const linkedCount = (c.linkedHosts || []).length;
          const badgeTxt =
            (isMal ? 'Malicious Cluster' : isClean ? 'Benign Infrastructure' : 'Linked Cluster') +
            ' · ' + linkedCount + ' Host(s)';

          const metaCells = [];
          if (c.pivotType) metaCells.push(['Pivot Type', c.pivotType]);
          if (c.fingerprint || c.certSha256) metaCells.push(['Cert Fingerprint', c.fingerprint || c.certSha256]);
          if (c.jarm) metaCells.push(['JARM Hash', c.jarm]);
          if (c.faviconHash) metaCells.push(['Favicon Hash (mmh3)', c.faviconHash]);
          if (c.subject) metaCells.push(['TLS Subject', c.subject]);
          if (c.issuer) metaCells.push(['TLS Issuer', c.issuer]);
          if (c.validFrom || c.validTo) {
            metaCells.push(['Validity Window', [c.validFrom, c.validTo].filter(Boolean).join(' → ')]);
          }

          const metaHtml = metaCells
            .map(
              ([k, v]) =>
                '<div class="osint-meta-item">' +
                  '<span class="osint-meta-label">' + escapeHtml(k) + '</span>' +
                  '<span class="osint-meta-value">' + highlightTermHtml(v, rawQ) + '</span>' +
                '</div>'
            )
            .join('');

          const hostsRows = (c.linkedHosts || [])
            .map((h) => {
              const pivotBtns =
                (h.ip
                  ? '<button type="button" class="osint-pivot-btn" data-pivot-tab="shodan" data-pivot-target="' + escapeHtml(h.ip) + '">Shodan</button> ' +
                    '<button type="button" class="osint-pivot-btn" data-pivot-tab="geoip" data-pivot-target="' + escapeHtml(h.ip) + '">GeoIP</button> ' +
                    '<button type="button" class="osint-pivot-btn" data-pivot-tab="passivedns" data-pivot-target="' + escapeHtml(h.ip) + '">pDNS</button>'
                  : '') +
                (h.domain
                  ? ' <button type="button" class="osint-pivot-btn" data-pivot-tab="virustotal" data-pivot-target="' + escapeHtml(h.domain) + '">VT</button>'
                  : '');
              return (
                '<tr>' +
                  '<td class="osint-cell-ioc">' + linkify(h.ip || '—') + (h.port ? ':' + escapeHtml(h.port) : '') + '</td>' +
                  '<td class="osint-cell-ioc">' + linkify(h.domain || '—') + '</td>' +
                  '<td class="osint-cell-ctx">' + escapeHtml(h.service || 'HTTPS') + (h.asn ? '<div class="pdns-row-note">' + escapeHtml(h.asn) + '</div>' : '') + '</td>' +
                  '<td class="osint-cell-date">' +
                    '<div>' + escapeHtml(h.firstSeen || '—') + '</div>' +
                    (h.lastSeen ? '<div class="pdns-row-note">&rarr; ' + escapeHtml(h.lastSeen) + '</div>' : '') +
                  '</td>' +
                  '<td class="osint-cell-pivot"><div class="pivot-link-group">' + pivotBtns + '</div></td>' +
                '</tr>'
              );
            })
            .join('');

          return (
            '<div class="osint-card">' +
              '<div class="osint-card-header">' +
                '<div>' +
                  '<div class="osint-indicator-title">' + escapeHtml(c.title || c.subject || c.jarm || c.faviconHash || rawQ) + '</div>' +
                  '<div class="osint-indicator-sub">' + escapeHtml((c.pivotType || 'TLS / Favicon') + ' Infrastructure Correlation') + '</div>' +
                '</div>' +
                '<span class="verdict-badge ' + badgeCls + '">' + escapeHtml(badgeTxt) + '</span>' +
              '</div>' +
              '<div class="osint-card-body">' +
                '<div class="osint-meta-grid">' + metaHtml + '</div>' +
                (c.notes
                  ? '<div class="osint-notes-flat"><span class="osint-meta-label">Analyst Correlation Notes</span><div class="osint-notes-text">' + linkify(c.notes) + '</div></div>'
                  : '') +
                (hostsRows
                  ? '<div class="osint-section-divider"></div>' +
                    '<div class="osint-meta-label" style="margin-bottom:6px">Linked Infrastructure Sharing This Fingerprint</div>' +
                    '<div class="osint-table-wrap">' +
                      '<table class="osint-table tls-table">' +
                        '<thead><tr><th class="col-ep">Endpoint</th><th class="col-sni">Hostname / SNI</th><th class="col-svc">Service / ASN</th><th class="col-date">Observed</th><th class="col-pivot">Pivot</th></tr></thead>' +
                        '<tbody>' + hostsRows + '</tbody>' +
                      '</table>' +
                    '</div>'
                  : '') +
              '</div>' +
            '</div>'
          );
        })
        .join('');
    }

    /* ----------------------------------------------------------------------
       v1.1 Tab: Darkweb / Telegram Threat Monitor
       ---------------------------------------------------------------------- */
    function renderDarkwebMonitor(st) {
      const rawQ = st.lastRawQuery.trim();
      const qLower = rawQ.toLowerCase();
      const isWildcard = rawQ === '*' || qLower === 'all';
      const dwRaw = osint && osint.darkwebMonitor ? osint.darkwebMonitor : [];
      const linkify = CTIOS.linkifyIocsHtml ? CTIOS.linkifyIocsHtml : (txt) => escapeHtml(txt);

      const allPosts = Array.isArray(dwRaw)
        ? dwRaw
        : dwRaw && Array.isArray(dwRaw.posts)
          ? dwRaw.posts
          : [];

      const activeFilter = st.sourceFilter || 'all';
      const matches = allPosts.filter((p) => {
        if (activeFilter !== 'all') {
          const sType = String(p.sourceType || '').toLowerCase();
          if (activeFilter === 'telegram' && !sType.includes('telegram')) return false;
          if (activeFilter === 'ransomware' && !sType.includes('ransom') && !sType.includes('leak')) return false;
          if (activeFilter === 'stealer' && !sType.includes('stealer') && !sType.includes('log')) return false;
        }
        if (isWildcard) return true;
        const metaStr = p.metadata ? Object.values(p.metadata).join(' ') : '';
        const hay = [
          p.channel,
          p.handle,
          p.sourceType,
          p.title,
          p.body,
          (p.tags || []).join(' '),
          (p.linkedIndicators || []).join(' '),
          metaStr
        ]
          .join(' ')
          .toLowerCase();
        return hay.includes(qLower) || (st.lastNormalizedQuery && hay.includes(st.lastNormalizedQuery));
      });

      const filterBarHtml =
        '<div class="dw-filter-bar">' +
          '<div class="dw-filter-group">' +
            '<button type="button" class="dw-filter-btn' + (activeFilter === 'all' ? ' is-active' : '') + '" data-dw-filter="all">All Feeds</button>' +
            '<button type="button" class="dw-filter-btn' + (activeFilter === 'telegram' ? ' is-active' : '') + '" data-dw-filter="telegram">Telegram Channels</button>' +
            '<button type="button" class="dw-filter-btn' + (activeFilter === 'ransomware' ? ' is-active' : '') + '" data-dw-filter="ransomware">Ransomware Leaks</button>' +
            '<button type="button" class="dw-filter-btn' + (activeFilter === 'stealer' ? ' is-active' : '') + '" data-dw-filter="stealer">Stealer Logs</button>' +
          '</div>' +
          '<span class="dw-match-count">' + matches.length + ' post(s) matched</span>' +
        '</div>';

      if (matches.length === 0) {
        return (
          filterBarHtml +
          '<div class="osint-card">' +
            '<div class="osint-card-header">' +
              '<div>' +
                '<div class="osint-indicator-title">' + escapeHtml(rawQ) + '</div>' +
                '<div class="osint-indicator-sub">Darkweb &amp; Telegram Collection Feed</div>' +
              '</div>' +
              '<span class="verdict-badge verdict-neutral">0 Feed Matches</span>' +
            '</div>' +
            '<div class="osint-card-body">' +
              '<p class="osint-empty-desc">No Telegram channel posts, ransomware leak listings, or infostealer log entries matched <code>' + escapeHtml(rawQ) + '</code> in ' + escapeHtml(activeCaseId) + '. Try searching a threat actor handle, victim organization, domain, or enter <code>*</code> to browse available feed entries.</p>' +
            '</div>' +
          '</div>'
        );
      }

      const cardsHtml = matches
        .map((p) => {
          const srcLower = String(p.sourceType || 'Telegram Channel').toLowerCase();
          const srcCls = srcLower.includes('ransom') || srcLower.includes('leak')
            ? 'is-ransomware'
            : srcLower.includes('stealer') || srcLower.includes('log')
              ? 'is-stealer'
              : 'is-telegram';

          const metaEntries = Object.entries(p.metadata || {});
          const metaHtml = metaEntries.length
            ? '<div class="dw-meta-strip">' +
                metaEntries
                  .map(
                    ([k, v]) =>
                      '<span class="dw-meta-kv"><span class="dw-meta-k">' + escapeHtml(k) + ':</span> <span class="dw-meta-v">' + escapeHtml(v) + '</span></span>'
                  )
                  .join('<span class="dw-meta-sep" aria-hidden="true">|</span>') +
              '</div>'
            : '';

          const tagsHtml = (p.tags || []).length
            ? '<div class="osint-tags">' +
                p.tags.map((t) => '<span class="osint-tag">#' + escapeHtml(t) + '</span>').join('') +
              '</div>'
            : '';

          const pivotHtml = (p.linkedIndicators || []).length
            ? '<div class="dw-pivots">' +
                '<span class="osint-meta-label">Pivot:</span>' +
                '<div class="pivot-link-group">' +
                  p.linkedIndicators
                    .map((ind) => {
                      const isIp = /^(?:\d{1,3}\.){3}\d{1,3}$/.test(ind);
                      const isHash = /^[a-f0-9]{64}$/i.test(ind);
                      const targetTab = isHash ? 'sandbox' : isIp ? 'shodan' : 'virustotal';
                      return (
                        '<button type="button" class="osint-pivot-btn osint-pivot-ioc" title="' + escapeHtml(ind) + '" data-pivot-tab="' + targetTab + '" data-pivot-target="' + escapeHtml(ind) + '">' +
                          escapeHtml(ind) +
                        '</button>'
                      );
                    })
                    .join('') +
                '</div>' +
              '</div>'
            : '';

          return (
            '<div class="dw-post-card">' +
              '<div class="dw-post-head">' +
                '<div class="dw-post-identity">' +
                  '<span class="dw-source-badge ' + srcCls + '">' + escapeHtml(p.sourceType || 'Telegram Channel') + '</span>' +
                  '<span class="dw-channel-name">' + escapeHtml(p.channel || 'unknown-channel') + '</span>' +
                  (p.handle
                    ? '<span class="dw-handle-pill">' + escapeHtml(p.handle) + '</span>'
                    : '') +
                '</div>' +
                '<span class="dw-timestamp">' + escapeHtml(p.timestamp || '') + '</span>' +
              '</div>' +
              (p.title ? '<div class="dw-post-title">' + (isWildcard ? escapeHtml(p.title) : highlightTermHtml(p.title, rawQ)) + '</div>' : '') +
              '<div class="dw-post-body">' + linkify(p.body || '') + '</div>' +
              metaHtml +
              tagsHtml +
              pivotHtml +
            '</div>'
          );
        })
        .join('');

      return filterBarHtml + cardsHtml;
    }

    /* ----------------------------------------------------------------------
       v1.1 Tab: MISP / Team Intel Feed (Colleague & Partner CERT Sightings +
       "Publish My IOCs to MISP" synced with CaseNotes)
       ---------------------------------------------------------------------- */
    function buildUserMispFromCaseNotes() {
      const slug = String(activeCaseId).toLowerCase().replace(/[^a-z0-9]/g, '_');
      const draftKey = 'sentinel_os_' + slug + '_report_draft';
      const scratchKey = 'sentinel_os_' + slug + '_scratchpad';
      const draft = CTIOS.safeStorageGetJson ? CTIOS.safeStorageGetJson(draftKey, {}) : {};
      const scratch = CTIOS.safeStorageGet ? CTIOS.safeStorageGet(scratchKey, '') : '';

      const attributes = [];
      const evalFields = activeCase && activeCase.evaluation && Array.isArray(activeCase.evaluation.fields)
        ? activeCase.evaluation.fields
        : [];
      evalFields.forEach((f) => {
        const val = String(draft[f.key] || '').trim();
        if (val) {
          attributes.push({
            type: f.stixType || f.key,
            value: val,
            comment: f.label
          });
        }
      });

      if (draft.diamondInfrastructure && draft.diamondInfrastructure.trim()) {
        attributes.push({
          type: 'infrastructure',
          value: draft.diamondInfrastructure.trim(),
          comment: 'Diamond Model Infrastructure'
        });
      }

      // Also pull IOC-like lines from Scratchpad if report fields are still empty
      if (attributes.length === 0 && scratch && scratch.trim()) {
        const lines = scratch
          .split(/\r?\n/)
          .map((l) => l.trim())
          .filter((l) => l && !l.startsWith('#'))
          .slice(0, 8);
        lines.forEach((l) => {
          attributes.push({
            type: 'note-ioc',
            value: l.replace(/^-\s*/, ''),
            comment: 'From Analyst Scratchpad'
          });
        });
      }

      const tags = [];
      if (Array.isArray(draft.mitreSelected)) {
        draft.mitreSelected.forEach((id) => tags.push('mitre-attack:' + id));
      }
      if (draft.ctiVerdict) {
        tags.push('verdict:' + draft.ctiVerdict.toLowerCase().replace(/\s+/g, '-'));
      }
      if (draft.ctiConfidence) {
        tags.push('confidence:' + draft.ctiConfidence.toLowerCase());
      }
      tags.push('case:' + activeCaseId);

      const notesParts = [];
      if (draft.blufReport && draft.blufReport.trim()) {
        notesParts.push('BLUF: ' + draft.blufReport.trim());
      } else if (scratch && scratch.trim()) {
        notesParts.push('Analyst Notes: ' + scratch.trim().slice(0, 320));
      } else {
        notesParts.push('Shared confirmed triage indicators from CaseNotes for ' + activeCaseId + '.');
      }

      return {
        title: activeCaseId + ' — Analyst Triage IOC Sharing (' + (activeCase ? activeCase.title : 'Active Case') + ')',
        tlp: draft.tlp || 'TLP:AMBER',
        threatLevel: draft.ctiVerdict === 'Benign False Positive' ? 'Low' : 'High',
        tags: tags,
        notes: notesParts.join('\n'),
        attributes: attributes
      };
    }

    function renderMispFeed(st) {
      const events = CTIOS.getActiveCaseMispEvents
        ? CTIOS.getActiveCaseMispEvents(activeCase)
        : Array.isArray(activeCase && activeCase.mispFeed)
          ? activeCase.mispFeed
          : [];
      const linkify = CTIOS.linkifyIocsHtml ? CTIOS.linkifyIocsHtml : (txt) => escapeHtml(txt);
      const rawQ = st.lastRawQuery.trim();
      const qLower = rawQ.toLowerCase();

      const filtered = !qLower || qLower === '*'
        ? events
        : events.filter((ev) => {
            const attrStr = (ev.attributes || []).map((a) => [a.type, a.value, a.comment].join(' ')).join(' ');
            const hay = [
              ev.id,
              ev.title,
              ev.author,
              ev.tlp,
              ev.notes,
              (ev.tags || []).join(' '),
              attrStr
            ]
              .join(' ')
              .toLowerCase();
            return hay.includes(qLower) || (st.lastNormalizedQuery && hay.includes(st.lastNormalizedQuery));
          });

      if (CTIOS.notifyMilestone) {
        filtered.forEach((ev) => {
          if (ev.id) CTIOS.notifyMilestone('misp', ev.id);
          if (ev.title) CTIOS.notifyMilestone('misp', ev.title);
        });
      }

      const ts = CTIOS.getTimelineState ? CTIOS.getTimelineState(activeCase) : null;
      const tlBtnHtml = ts
        ? '<button type="button" class="app-btn app-btn-xs misp-timeline-btn">' +
            escapeHtml(
              !ts.nextPhase
                ? ts.currentPhase.label + ' (Final) · Monitors'
                : ts.allLeadsFound
                  ? ts.currentPhase.label + ' Ready · Deploy Monitor ▸'
                  : 'Timeline: ' + ts.currentPhase.label + ' (' + ts.foundCount + '/' + ts.requiredCount + ' leads)'
            ) +
          '</button>'
        : '';

      const toolbarHtml =
        '<div class="misp-toolbar">' +
          '<div class="misp-toolbar-left">' +
            '<span class="misp-feed-title">MISP / Team Intelligence Feed</span>' +
            '<span class="misp-count-pill">' + filtered.length + ' event(s)</span>' +
          '</div>' +
          '<div class="misp-toolbar-actions">' +
            tlBtnHtml +
            '<button type="button" class="app-btn app-btn-primary app-btn-xs misp-publish-btn">Publish My IOCs to MISP</button>' +
          '</div>' +
        '</div>' +
        (st.publishNotice
          ? '<div class="misp-publish-notice">' + escapeHtml(st.publishNotice) + '</div>'
          : '');

      if (filtered.length === 0) {
        return (
          toolbarHtml +
          '<div class="osint-card">' +
            '<div class="osint-card-header">' +
              '<div>' +
                '<div class="osint-indicator-title">' + escapeHtml(rawQ || activeCaseId) + '</div>' +
                '<div class="osint-indicator-sub">MISP / Team Threat Sharing Instance</div>' +
              '</div>' +
              '<span class="verdict-badge verdict-neutral">0 MISP Events</span>' +
            '</div>' +
            '<div class="osint-card-body">' +
              '<p class="osint-empty-desc">' +
                (rawQ
                  ? 'No MISP / Team Feed events matched <code>' + escapeHtml(rawQ) + '</code>.'
                  : 'No colleague or partner CERT MISP events have been posted for ' + escapeHtml(activeCaseId) + ' yet. Use <strong>Publish My IOCs to MISP</strong> to share indicators from CaseNotes.') +
              '</p>' +
            '</div>' +
          '</div>'
        );
      }

      const cardsHtml = filtered
        .map((ev) => {
          const tlpNorm = String(ev.tlp || 'TLP:AMBER').toUpperCase();
          const tlpCls =
            tlpNorm.includes('RED')
              ? 'is-tlp-red'
              : tlpNorm.includes('GREEN')
                ? 'is-tlp-green'
                : tlpNorm.includes('CLEAR')
                  ? 'is-tlp-clear'
                  : 'is-tlp-amber';

          const statusPill = ev.isUserPublished
            ? '<span class="misp-badge-user">PUBLISHED BY YOU</span>'
            : ev.isNewPhase
              ? '<span class="misp-badge-new">NEW · ' + escapeHtml(ev.phaseLabel || 'UPDATE') + '</span>'
              : '';

          const attrRows = (ev.attributes || [])
            .map((a) => {
              const val = String(a.value || '');
              const isIp = /^(?:\d{1,3}\.){3}\d{1,3}$/.test(val);
              const isHash = /^[a-f0-9]{64}$/i.test(val);
              const isDomain = /[a-z0-9-]+\.[a-z]{2,}$/i.test(val) && !val.includes(' ');
              let pBtns = '';
              if (isIp) {
                pBtns =
                  '<button type="button" class="osint-pivot-btn" data-pivot-tab="geoip" data-pivot-target="' + escapeHtml(val) + '">GeoIP</button> ' +
                  '<button type="button" class="osint-pivot-btn" data-pivot-tab="shodan" data-pivot-target="' + escapeHtml(val) + '">Shodan</button> ' +
                  '<button type="button" class="osint-pivot-btn" data-pivot-tab="passivedns" data-pivot-target="' + escapeHtml(val) + '">pDNS</button>';
              } else if (isHash) {
                pBtns =
                  '<button type="button" class="osint-pivot-btn" data-pivot-tab="virustotal" data-pivot-target="' + escapeHtml(val) + '">VT</button> ' +
                  '<button type="button" class="osint-pivot-btn" data-pivot-tab="sandbox" data-pivot-target="' + escapeHtml(val) + '">Sandbox</button>';
              } else if (isDomain) {
                pBtns =
                  '<button type="button" class="osint-pivot-btn" data-pivot-tab="virustotal" data-pivot-target="' + escapeHtml(val) + '">VT</button> ' +
                  '<button type="button" class="osint-pivot-btn" data-pivot-tab="passivedns" data-pivot-target="' + escapeHtml(val) + '">pDNS</button>';
              } else if (a.pivotTab) {
                pBtns =
                  '<button type="button" class="osint-pivot-btn" data-pivot-tab="' + escapeHtml(a.pivotTab) + '" data-pivot-target="' + escapeHtml(val) + '">Pivot</button>';
              }
              return (
                '<tr>' +
                  '<td class="osint-cell-type"><span class="pdns-rtype-pill">' + escapeHtml(a.type || 'ioc') + '</span></td>' +
                  '<td class="osint-cell-ioc" title="' + escapeHtml(val) + '">' + linkify(val) + '</td>' +
                  '<td class="osint-cell-ctx">' + escapeHtml(a.comment || '—') + '</td>' +
                  '<td class="osint-cell-pivot"><div class="pivot-link-group">' + pBtns + '</div></td>' +
                '</tr>'
              );
            })
            .join('');

          const tagsHtml = (ev.tags || []).length
            ? '<div class="osint-tags">' +
                ev.tags.map((t) => '<span class="osint-tag">' + escapeHtml(t) + '</span>').join('') +
              '</div>'
            : '';

          return (
            '<div class="misp-event-card' + (ev.isNewPhase ? ' is-new-phase' : '') + '">' +
              '<div class="misp-event-head">' +
                '<div class="misp-event-meta">' +
                  '<span class="misp-event-id">' + escapeHtml(ev.id || 'MISP-EVT') + '</span>' +
                  '<span class="misp-tlp-badge ' + tlpCls + '">' + escapeHtml(tlpNorm) + '</span>' +
                  statusPill +
                  '<span class="misp-author">' + escapeHtml(ev.author || 'Partner CERT') + '</span>' +
                '</div>' +
                '<span class="dw-timestamp">' + escapeHtml(ev.timestamp || '') + '</span>' +
              '</div>' +
              '<div class="misp-event-title">' + escapeHtml(ev.title || 'Shared Threat Event') + '</div>' +
              '<div class="misp-event-notes">' + linkify(ev.notes || '') + '</div>' +
              (attrRows
                ? '<div class="osint-table-wrap misp-table-wrap">' +
                    '<table class="osint-table misp-attr-table">' +
                      '<thead><tr><th class="col-type">Type</th><th class="col-ioc">Attribute / IOC</th><th class="col-ctx">Context</th><th class="col-pivot">Pivot</th></tr></thead>' +
                      '<tbody>' + attrRows + '</tbody>' +
                    '</table>' +
                  '</div>'
                : '') +
              tagsHtml +
            '</div>'
          );
        })
        .join('');

      return toolbarHtml + cardsHtml;
    }

    /* ----------------------------------------------------------------------
       Phase 6 / v1.1 Tab: Malware Sandbox (Behavioral + Ghidra Decompiler)
       ---------------------------------------------------------------------- */
    function normalizeDecompiledFunctions(decompiledCode) {
      if (!decompiledCode) return [];
      if (typeof decompiledCode === 'string') {
        const trimmed = decompiledCode.trim();
        if (!trimmed) return [];
        return [{ name: 'decompiled_main', address: '0x00401000', code: trimmed }];
      }
      if (Array.isArray(decompiledCode)) {
        return decompiledCode
          .filter((fn) => fn && fn.code)
          .map((fn, idx) => ({
            name: fn.name || ('FUN_' + (0x00401000 + idx * 0x120).toString(16)),
            address: fn.address || ('0x' + (0x00401000 + idx * 0x120).toString(16).padStart(8, '0')),
            code: String(fn.code).trim()
          }));
      }
      return [];
    }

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
              '<p class="osint-empty-desc">No dynamic sandbox detonation report found for <code>' + escapeHtml(rawQ) + '</code> in ' + escapeHtml(activeCaseId) + '. Enter a SHA-256 hash or sample filename observed in the logs.</p>' +
            '</div>' +
          '</div>'
        );
      }

      if (CTIOS.notifyMilestone) {
        CTIOS.notifyMilestone('sandbox', report.sha256);
        if (report.filename) CTIOS.notifyMilestone('sandbox', report.filename);
      }

      const decompFns = normalizeDecompiledFunctions(report.decompiledCode);
      const hasDecompiler = decompFns.length > 0;
      const isMal = report.verdict === 'malicious';
      const badgeClass = isMal ? 'verdict-malicious' : 'verdict-clean';
      const badgeText = report.score + '/100 ' + (isMal ? 'Malicious' : 'Clean');
      let sec = st.activeSection || 'process';
      if (sec === 'decompiler' && !hasDecompiler) {
        sec = 'process';
        st.activeSection = 'process';
      }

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
          '<div class="osint-table-wrap">' +
            '<table class="osint-table">' +
              '<thead><tr><th style="width:20%">Proto / Type</th><th style="width:28%">Destination</th><th style="width:52%">Details</th></tr></thead>' +
              '<tbody>' +
                (report.networkActivity || [])
                  .map(
                    (net) =>
                      '<tr>' +
                        '<td class="osint-cell-type">' + escapeHtml(net.type) + '</td>' +
                        '<td class="osint-cell-ioc">' + linkify(net.dest) + '</td>' +
                        '<td class="osint-cell-ctx">' + linkify(net.details) + '</td>' +
                      '</tr>'
                  )
                  .join('') +
              '</tbody>' +
            '</table>' +
          '</div>';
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
      } else if (sec === 'decompiler' && hasDecompiler) {
        const fnIdx = Math.min(st.activeDecompFn || 0, decompFns.length - 1);
        const activeFn = decompFns[fnIdx];
        const fnChipsHtml = decompFns.length > 1
          ? '<div class="decompiler-fn-bar">' +
              decompFns
                .map(
                  (fn, i) =>
                    '<button type="button" class="decompiler-fn-chip' + (i === fnIdx ? ' is-active' : '') + '" data-decomp-idx="' + i + '">' +
                      escapeHtml(fn.name) + ' <span class="decompiler-fn-addr">' + escapeHtml(fn.address) + '</span>' +
                    '</button>'
                )
                .join('') +
            '</div>'
          : '';
        sectionHtml =
          '<div class="decompiler-panel">' +
            '<div class="decompiler-head">' +
              '<div class="decompiler-title-group">' +
                '<span class="decompiler-badge">GHIDRA PSEUDO-C</span>' +
                '<span class="decompiler-fn-label">' + escapeHtml(activeFn.name) + ' @ ' + escapeHtml(activeFn.address) + '</span>' +
              '</div>' +
              '<button type="button" class="app-btn app-btn-xs decompiler-copy-btn">Copy Pseudo-C</button>' +
            '</div>' +
            fnChipsHtml +
            renderPseudoCCodeHtml(activeFn.code) +
          '</div>';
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
            (hasDecompiler
              ? '<button type="button" class="sandbox-subtab' + (sec === 'decompiler' ? ' is-active' : '') + '" data-sb-sec="decompiler">Static Decompiler (' + decompFns.length + ')</button>'
              : '') +
          '</div>' +
          '<div class="osint-card-body">' + sectionHtml + '</div>' +
        '</div>'
      );
    }

    /* ----------------------------------------------------------------------
       Leaflet GeoIP Map Layer & Detail Card Renderer (v1.1 Anti-Spoiler)
       Only plots IPs explicitly searched or pivoted to during this case.
       ---------------------------------------------------------------------- */
    function resolveGeoKey(rawOrNorm) {
      let key = normalize(rawOrNorm);
      if (osint && osint.shodanAliases && osint.shodanAliases[key]) {
        key = osint.shodanAliases[key];
      }
      return key;
    }

    function recordDiscoveredGeoIp(rawOrNorm) {
      const key = resolveGeoKey(rawOrNorm);
      if (key && geoDb[key]) {
        discoveredGeoSet.add(key);
      }
      return key;
    }

    function renderGeoIpContent(fitMode) {
      const st = tabState.geoip;
      const query = st.lastNormalizedQuery;
      const resolvedKey = query ? resolveGeoKey(query) : '';
      const selectedRecord = resolvedKey && geoDb[resolvedKey] ? geoDb[resolvedKey] : null;
      const discoveredRecords = Array.from(discoveredGeoSet)
        .map((k) => geoDb[k])
        .filter(Boolean);
      const discoveredCount = discoveredRecords.length;

      const plottedRecords = st.showDiscoveredIps
        ? discoveredRecords
        : selectedRecord
          ? [selectedRecord]
          : [];

      geoipRefangEl.innerHTML = renderRefangNote(st);
      geoipPlotAllBtn.disabled = discoveredCount === 0;
      geoipPlotAllBtn.classList.toggle('is-active', discoveredCount > 0 && st.showDiscoveredIps);
      geoipPlotAllBtn.textContent =
        discoveredCount === 0
          ? 'Plot Discovered IPs (0)'
          : st.showDiscoveredIps
            ? 'Showing Discovered IPs (' + discoveredCount + ')'
            : 'Plot Discovered IPs (' + discoveredCount + ')';

      if (geoipClearPinsBtn) {
        geoipClearPinsBtn.hidden = discoveredCount === 0;
      }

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
              '<p class="osint-empty-desc">No geolocation record found for <code>' + escapeHtml(query) + '</code> in ' + escapeHtml(activeCaseId) + '. Enter an external IPv4 observed in case telemetry to discover and plot it on the map.</p>' +
            '</div>' +
          '</div>';
      } else {
        geoipInfoEl.innerHTML =
          '<div class="osint-empty-state">' +
            '<h3 class="osint-empty-title">GeoIP Infrastructure Map // ' + escapeHtml(activeCaseId) + '</h3>' +
            '<p class="osint-empty-desc">Search any external IPv4 address above (or use Click-to-Pivot &rarr; <strong>Plot on GeoIP Map</strong>) to discover and plot its geolocation and route from Meridian HQ (Frankfurt, DE). Discovered IPs automatically accumulate on the map as you investigate.</p>' +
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
      if (targetTab === 'geoip' && val) {
        recordDiscoveredGeoIp(val);
      }
      if (targetTab === 'sandbox') {
        tabState.sandbox.activeDecompFn = 0;
      }
      activeTab = targetTab;
      updateTabChrome();
      renderActiveView(targetTab === 'geoip' ? 'selected' : 'none');
      if (CTIOS.notifyMilestone && val) {
        CTIOS.notifyMilestone(targetTab, val);
      }
    }

    function renderActiveView(geoFitMode) {
      refreshDynamicOsint();
      const isGeo = activeTab === 'geoip';
      viewportEl.hidden = isGeo;
      geoipPaneEl.hidden = !isGeo;

      if (isGeo) {
        renderGeoIpContent(geoFitMode || 'none');
        invalidateMapSoon();
        return;
      }

      const st = tabState[activeTab];
      if (activeTab === 'misp') {
        viewportEl.innerHTML = renderMispFeed(st);
        const pubBtn = viewportEl.querySelector('.misp-publish-btn');
        if (pubBtn) {
          pubBtn.addEventListener('click', () => {
            const payload = buildUserMispFromCaseNotes();
            if (!payload.attributes || payload.attributes.length === 0) {
              tabState.misp.publishNotice =
                'No IOCs found in CaseNotes yet — enter indicators in CaseNotes (Incident Report or Scratchpad) first, then click Publish My IOCs to MISP.';
              renderActiveView('none');
              return;
            }
            if (CTIOS.publishUserMispEvent) {
              const saved = CTIOS.publishUserMispEvent(activeCaseId, payload);
              tabState.misp.publishNotice =
                'Published ' + payload.attributes.length + ' indicator(s) from CaseNotes as ' + (saved ? saved.id : 'local MISP event') + ' (' + payload.tlp + ').';
            }
            renderActiveView('none');
          });
        }
        const tlBtn = viewportEl.querySelector('.misp-timeline-btn');
        if (tlBtn && CTIOS.openTimelineModal) {
          tlBtn.addEventListener('click', () => CTIOS.openTimelineModal());
        }
        viewportEl.querySelectorAll('.osint-pivot-btn').forEach((btn) => {
          btn.addEventListener('click', () => {
            const target = btn.dataset.pivotTarget;
            const targetTab = btn.dataset.pivotTab || 'virustotal';
            if (target) executePivot(targetTab, target);
          });
        });
        return;
      }

      if (!st.lastRawQuery.trim()) {
        const cfg = TAB_CONFIG[activeTab];
        const descMap = {
          passivedns:
            'Query any domain or IPv4 address to inspect historical DNS resolution records (first seen, last seen, record type, and hosting ASN) and pivot across shared infrastructure.',
          tlsfavicon:
            'Pivot on TLS certificate fingerprints (SHA-256 / SHA-1), JARM signatures, Subject CNs, or Favicon MurmurHash3 values to uncover linked threat-actor C2 infrastructure.',
          codepaste:
            'Search public GitHub commits and Pastebin leaks for exposed API keys, repository names, configuration snippets, or handles. Each tab keeps its own independent query state.',
          forum:
            'Search underground threat actor profiles, handles, aliases, and forum listings to attribute intrusion activity and pivot to linked infrastructure.',
          darkweb:
            'Monitor simulated Telegram threat-actor channels, ransomware leak site posts, and infostealer log listings. Search by handle, organization, domain, or enter <code>*</code> to list available feed entries.',
          sandbox:
            'Enter a SHA-256 hash or sample filename to inspect behavioral detonation telemetry (Process Tree, Network Beacons, Registry/Persistence, Extracted Strings) and Ghidra-style Static Decompiler pseudo-C when available.'
        };
        const desc =
          descMap[activeTab] ||
          'Enter an IPv4 address, domain name, or SHA-256 hash in the search bar above to query threat intelligence records. Defanged indicators (<code>[.]</code>, <code>hxxp://</code>) are automatically normalized. Each tab keeps its own independent query state.';
        viewportEl.innerHTML =
          '<div class="osint-empty-state">' +
            '<h3 class="osint-empty-title">' + escapeHtml(cfg.label) + ' // ' + escapeHtml(activeCaseId) + '</h3>' +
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
      } else if (activeTab === 'passivedns') {
        viewportEl.innerHTML = renderPassiveDns(st);
      } else if (activeTab === 'tlsfavicon') {
        viewportEl.innerHTML = renderTlsFavicon(st);
      } else if (activeTab === 'codepaste') {
        viewportEl.innerHTML = renderCodePaste(st);
      } else if (activeTab === 'forum') {
        viewportEl.innerHTML = renderThreatForum(st);
      } else if (activeTab === 'darkweb') {
        viewportEl.innerHTML = renderDarkwebMonitor(st);
        viewportEl.querySelectorAll('.dw-filter-btn').forEach((btn) => {
          btn.addEventListener('click', () => {
            tabState.darkweb.sourceFilter = btn.dataset.dwFilter || 'all';
            renderActiveView('none');
          });
        });
      } else if (activeTab === 'sandbox') {
        viewportEl.innerHTML = renderMalwareSandbox(st);
        viewportEl.querySelectorAll('.sandbox-subtab').forEach((btn) => {
          btn.addEventListener('click', () => {
            tabState.sandbox.activeSection = btn.dataset.sbSec;
            if (btn.dataset.sbSec === 'decompiler' && CTIOS.notifyMilestone) {
              CTIOS.notifyMilestone('decompiler', st.lastRawQuery.trim());
              const rawQ = st.lastRawQuery.trim().toLowerCase().replace(/^sha-?256:\s*/i, '');
              const sandboxDb = osint && osint.sandbox ? osint.sandbox : {};
              const rep =
                sandboxDb[rawQ] ||
                Object.values(sandboxDb).find(
                  (s) =>
                    (s.filename && s.filename.toLowerCase() === rawQ) ||
                    (s.sha256 && s.sha256.toLowerCase() === rawQ)
                );
              if (rep) {
                if (rep.filename) CTIOS.notifyMilestone('decompiler', rep.filename);
                if (rep.sha256) CTIOS.notifyMilestone('decompiler', rep.sha256);
              }
            }
            renderActiveView('none');
          });
        });
        viewportEl.querySelectorAll('.decompiler-fn-chip').forEach((btn) => {
          btn.addEventListener('click', () => {
            tabState.sandbox.activeDecompFn = Number(btn.dataset.decompIdx) || 0;
            renderActiveView('none');
          });
        });
        const copyDecompBtn = viewportEl.querySelector('.decompiler-copy-btn');
        if (copyDecompBtn) {
          copyDecompBtn.addEventListener('click', () => {
            const rawQ = st.lastRawQuery.trim().toLowerCase().replace(/^sha-?256:\s*/i, '');
            const sandboxDb = osint && osint.sandbox ? osint.sandbox : {};
            const rep =
              sandboxDb[rawQ] ||
              Object.values(sandboxDb).find(
                (s) =>
                  (s.filename && s.filename.toLowerCase() === rawQ) ||
                  (s.sha256 && s.sha256.toLowerCase() === rawQ)
              );
            const fns = rep ? normalizeDecompiledFunctions(rep.decompiledCode) : [];
            const fn = fns[Math.min(st.activeDecompFn || 0, Math.max(0, fns.length - 1))];
            if (fn && fn.code) {
              copyText(fn.code, copyDecompBtn);
            }
          });
        }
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
      if (activeTab === 'geoip' && st.lastRawQuery.trim()) {
        recordDiscoveredGeoIp(st.lastRawQuery);
      }
      if (activeTab === 'sandbox') {
        st.activeDecompFn = 0;
      }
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
      if (discoveredGeoSet.size === 0) return;
      tabState.geoip.showDiscoveredIps = !tabState.geoip.showDiscoveredIps;
      renderGeoIpContent(tabState.geoip.showDiscoveredIps ? 'all' : 'selected');
    });

    if (geoipClearPinsBtn) {
      geoipClearPinsBtn.addEventListener('click', () => {
        discoveredGeoSet.clear();
        tabState.geoip.inputValue = '';
        tabState.geoip.lastRawQuery = '';
        tabState.geoip.lastNormalizedQuery = '';
        searchInput.value = '';
        renderGeoIpContent('reset');
      });
    }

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
      unsubTimeline = CTIOS.bus.on('timeline:advanced', (ev) => {
        if (!ev || ev.caseId !== activeCaseId) return;
        refreshDynamicOsint();
        renderActiveView('none');
      });
      unsubMisp = CTIOS.bus.on('misp:updated', (ev) => {
        if (!ev || ev.caseId !== activeCaseId) return;
        if (activeTab === 'misp') {
          renderActiveView('none');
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
        defaultWidth: 960,
        render: renderBrowserApp,
        onClose: runCleanup
      })
    );
  }
})(window);
