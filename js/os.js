/* ==========================================================================
   SENTINEL OS // Core Operating System & Window Manager (Phase 5)
   Active-Case Manager, Progress Tracker, Reset Layout, Universal Splitters,
   Click-to-Pivot IOC Menu & Strict Viewport Clamping
   Pure Vanilla JS - Classic script compatible with file:// & GitHub Pages
   ========================================================================== */

(function (global) {
  'use strict';

  const TOP_BAR_HEIGHT = 32;
  const DOCK_CLEARANCE = 72;
  const DEFAULT_MIN_WIDTH = 380;
  const DEFAULT_MIN_HEIGHT = 260;
  const CASCADE_STEP_X = 32;
  const CASCADE_STEP_Y = 28;
  const PROGRESS_STORAGE_KEY = 'sentinel_os_case_progress';
  const HARDCORE_STORAGE_KEY = 'sentinel_os_hardcore_mode';
  const STAGES_STORAGE_KEY = 'sentinel_os_unlocked_stages';
  const TIMELINE_LEADS_STORAGE_KEY = 'sentinel_os_timeline_leads';
  const TIMELINE_MONITORS_STORAGE_KEY = 'sentinel_os_timeline_monitors';
  const MISP_USER_EVENTS_STORAGE_KEY = 'sentinel_os_user_misp_events';
  const ICON_POSITIONS_STORAGE_KEY = 'sentinel_os_desktop_icon_positions';
  const ICON_GRID_OFFSET_X = 16;
  const ICON_GRID_OFFSET_Y = 16;
  const ICON_CELL_W = 90;
  const ICON_CELL_H = 96;
  const ICON_W = 88;
  const ICON_H = 84;
  const ICON_DRAG_THRESHOLD = 5;

  /* ------------------------------------------------------------------------
     Shared Core Utilities (Storage, HTML Escaping, Clipboard, IOC Normalization)
     ------------------------------------------------------------------------ */
  const DEFAULT_TLP_OPTIONS = [
    { value: 'TLP:CLEAR', label: 'TLP:CLEAR — Unlimited disclosure' },
    { value: 'TLP:GREEN', label: 'TLP:GREEN — Community-wide sharing' },
    { value: 'TLP:AMBER', label: 'TLP:AMBER — Limited organizational need-to-know' },
    { value: 'TLP:RED', label: 'TLP:RED — Named recipients only' }
  ];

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

  function safeStorageGetJson(key, fallback) {
    const raw = safeStorageGet(key, '');
    if (!raw) return fallback;
    try {
      const parsed = JSON.parse(raw);
      return parsed !== null && typeof parsed === 'object' ? parsed : fallback;
    } catch (_) {
      return fallback;
    }
  }

  function safeStorageSetJson(key, value) {
    try {
      return safeStorageSet(key, JSON.stringify(value));
    } catch (_) {
      return false;
    }
  }

  function escapeHtml(str) {
    return String(str == null ? '' : str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function normalizeIndicator(raw) {
    if (!raw) return '';
    let s = String(raw).trim();
    s = s.replace(/^["'`<\s]+|["'`>\s]+$/g, '');
    s = s.replace(/hxxps?:\/\//gi, 'http://');
    s = s.replace(/\[\.\]/g, '.').replace(/\(\.\)/g, '.').replace(/\{\.\}/g, '.');
    s = s.replace(/\[:\]/g, ':');
    if (/^https?:\/\//i.test(s)) {
      s = s.replace(/^https?:\/\//i, '');
      s = s.split('/')[0];
    } else if (s.includes('/') && !/^[a-f0-9]{64}$/i.test(s)) {
      s = s.split('/')[0];
    }
    if (/^[^:]+:\d+$/.test(s)) {
      s = s.split(':')[0];
    }
    s = s.replace(/\.$/, '');
    return s.toLowerCase();
  }

  function copyTextToClipboard(text, btnEl) {
    const done = () => {
      if (!btnEl) return;
      const prev = btnEl.textContent;
      btnEl.textContent = 'Copied';
      setTimeout(() => {
        btnEl.textContent = prev;
      }, 1300);
    };

    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done).catch(() => fallbackCopyText(text, done));
    } else {
      fallbackCopyText(text, done);
    }
  }

  function fallbackCopyText(text, onDone) {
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

  /* ------------------------------------------------------------------------
     Lightweight Event Bus (for cross-app & OS communication)
     ------------------------------------------------------------------------ */
  const bus = (function createBus() {
    const listeners = new Map();

    return {
      on(event, handler) {
        if (!listeners.has(event)) {
          listeners.set(event, new Set());
        }
        listeners.get(event).add(handler);
        return () => this.off(event, handler);
      },
      off(event, handler) {
        const set = listeners.get(event);
        if (set) {
          set.delete(handler);
        }
      },
      emit(event, payload) {
        const set = listeners.get(event);
        if (!set) return;
        set.forEach((handler) => {
          try {
            handler(payload);
          } catch (err) {
            console.error('[CTIOS.bus] Error in handler for "' + event + '":', err);
          }
        });
      }
    };
  })();

  /* ------------------------------------------------------------------------
     Progress Tracker (Persisted per Case in localStorage)
     ------------------------------------------------------------------------ */
  function loadProgressMap() {
    return safeStorageGetJson(PROGRESS_STORAGE_KEY, {});
  }

  let progressMap = loadProgressMap();

  function getCaseProgress(caseId) {
    return progressMap[caseId] || null;
  }

  function recordCaseProgress(caseId, passedCount, totalCount, isHardcoreRun) {
    if (!caseId) return;
    const prev = progressMap[caseId];
    const bestScore = prev ? Math.max(prev.bestScore || 0, passedCount) : passedCount;
    const completed = bestScore >= totalCount && totalCount > 0;
    const prevHc = Boolean(prev && prev.hardcore);
    const hardcoreCompleted = prevHc || (Boolean(isHardcoreRun) && passedCount >= totalCount && totalCount > 0);

    progressMap[caseId] = {
      bestScore: bestScore,
      totalCount: totalCount,
      completed: completed,
      hardcore: hardcoreCompleted,
      updatedAt: new Date().toISOString()
    };
    safeStorageSetJson(PROGRESS_STORAGE_KEY, progressMap);
    renderCaseSwitcher();
    bus.emit('progress:updated', { caseId: caseId, progress: progressMap[caseId] });
  }

  bus.on('report:submitted', (review) => {
    if (!review || !review.caseId) return;
    recordCaseProgress(
      review.caseId,
      review.passedCount,
      review.totalCount,
      Boolean(review.hardcore || hardcoreMode)
    );
  });

  /* ------------------------------------------------------------------------
     Hardcore Mode Manager (Persisted in localStorage + Locked Case Support)
     ------------------------------------------------------------------------ */
  let hardcoreMode = safeStorageGet(HARDCORE_STORAGE_KEY, '0') === '1';
  let hardcoreToggleEl = null;

  const LOCK_SVG =
    '<svg class="hc-lock-icon" width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
      '<rect x="3" y="11" width="18" height="11" rx="2" ry="2"/>' +
      '<path d="M7 11V7a5 5 0 0 1 10 0v4"/>' +
    '</svg>';

  function isHardcoreLocked(caseObj) {
    const c = caseObj || getActiveCase();
    return Boolean(c && c.forceHardcore === true);
  }

  function isHardcoreMode() {
    return isHardcoreLocked() || hardcoreMode;
  }

  function syncHardcoreUi() {
    const locked = isHardcoreLocked();
    const effective = locked || hardcoreMode;

    if (document.body) {
      document.body.classList.toggle('is-hardcore', effective);
      document.body.classList.toggle('is-hardcore-locked', locked);
    }
    if (hardcoreToggleEl) {
      hardcoreToggleEl.classList.toggle('is-active', effective);
      hardcoreToggleEl.classList.toggle('is-locked', locked);
      hardcoreToggleEl.disabled = locked;
      hardcoreToggleEl.setAttribute('aria-pressed', String(effective));
      hardcoreToggleEl.innerHTML = locked
        ? '<span class="hc-dot" aria-hidden="true"></span>HC ' + LOCK_SVG
        : '<span class="hc-dot" aria-hidden="true"></span>HC';
      hardcoreToggleEl.title = locked
        ? 'Hardcore Mode is locked for Real-World CTI cases'
        : effective
          ? 'Hardcore Mode ACTIVE — Hints disabled & GeoIP verdicts hidden (click to disable)'
          : 'Hardcore Mode: Disable TeamChat mentor hints & hide GeoIP verdict tags';
    }
  }

  function setHardcoreMode(enabled) {
    if (isHardcoreLocked()) {
      syncHardcoreUi();
      return true;
    }
    const next = Boolean(enabled);
    if (hardcoreMode === next) {
      syncHardcoreUi();
      return hardcoreMode;
    }
    hardcoreMode = next;
    safeStorageSet(HARDCORE_STORAGE_KEY, hardcoreMode ? '1' : '0');
    syncHardcoreUi();
    bus.emit('hardcore:changed', { enabled: hardcoreMode, locked: false });
    return hardcoreMode;
  }

  function toggleHardcoreMode() {
    if (isHardcoreLocked()) {
      showToast(
        'Hardcore Mode Locked',
        'Hardcore Mode is locked for Real-World CTI cases.',
        'normal'
      );
      return true;
    }
    return setHardcoreMode(!hardcoreMode);
  }

  /* ------------------------------------------------------------------------
     Toast Notification Helper & Multi-Stage Dynamic Incident Engine
     ------------------------------------------------------------------------ */
  let toastContainerEl = null;

  function ensureToastContainer() {
    if (toastContainerEl && document.body.contains(toastContainerEl)) {
      return toastContainerEl;
    }
    toastContainerEl = document.createElement('div');
    toastContainerEl.className = 'os-toast-container';
    toastContainerEl.setAttribute('aria-live', 'polite');
    document.body.appendChild(toastContainerEl);
    return toastContainerEl;
  }

  function showToast(title, body, variant) {
    const host = ensureToastContainer();
    const toast = document.createElement('div');
    toast.className = 'os-toast' + (variant === 'urgent' ? ' is-urgent' : '');
    toast.setAttribute('role', 'status');
    toast.innerHTML =
      '<div class="os-toast-head">' +
        '<span class="os-toast-title">' + escapeHtml(title || 'SENTINEL OS Alert') + '</span>' +
        '<button type="button" class="os-toast-close" aria-label="Dismiss">&times;</button>' +
      '</div>' +
      (body ? '<div class="os-toast-body">' + escapeHtml(body) + '</div>' : '');

    const closeBtn = toast.querySelector('.os-toast-close');
    const removeToast = () => {
      if (toast.parentNode) toast.remove();
    };
    if (closeBtn) {
      closeBtn.addEventListener('click', removeToast);
    }
    host.appendChild(toast);
    setTimeout(removeToast, 9000);
    return toast;
  }

  function loadStagesMap() {
    return safeStorageGetJson(STAGES_STORAGE_KEY, {});
  }

  let unlockedStagesMap = loadStagesMap();

  function saveStagesMap() {
    safeStorageSetJson(STAGES_STORAGE_KEY, unlockedStagesMap);
  }

  let discoveredLeadsMap = safeStorageGetJson(TIMELINE_LEADS_STORAGE_KEY, {});
  let deployedMonitorsMap = safeStorageGetJson(TIMELINE_MONITORS_STORAGE_KEY, {});
  let userMispEventsMap = safeStorageGetJson(MISP_USER_EVENTS_STORAGE_KEY, {});
  let timelinePillEl = null;
  let activeTimelineModalEl = null;

  function saveDiscoveredLeadsMap() {
    safeStorageSetJson(TIMELINE_LEADS_STORAGE_KEY, discoveredLeadsMap);
  }

  function saveDeployedMonitorsMap() {
    safeStorageSetJson(TIMELINE_MONITORS_STORAGE_KEY, deployedMonitorsMap);
  }

  function saveUserMispEventsMap() {
    safeStorageSetJson(MISP_USER_EVENTS_STORAGE_KEY, userMispEventsMap);
  }

  function getUnlockedStages(caseId) {
    const id = caseId || activeCaseId;
    const list = unlockedStagesMap[id];
    return Array.isArray(list) ? list.slice() : [];
  }

  function isStageUnlocked(caseId, stageId) {
    return getUnlockedStages(caseId).indexOf(stageId) !== -1;
  }

  function getTimelineState(caseObj) {
    const c = caseObj || getActiveCase();
    if (!c || !c.timeline || !Array.isArray(c.timeline.phases) || c.timeline.phases.length === 0) {
      return null;
    }
    const phases = c.timeline.phases;
    const unlockedRaw = getUnlockedStages(c.caseId);
    const unlockedSet = new Set([phases[0].id].concat(unlockedRaw));

    let currentIdx = 0;
    for (let i = 0; i < phases.length; i += 1) {
      if (unlockedSet.has(phases[i].id)) {
        currentIdx = i;
      }
    }

    const currentPhase = phases[currentIdx];
    const nextPhase = phases[currentIdx + 1] || null;
    const requiredLeads = Array.isArray(currentPhase.requiredLeads) ? currentPhase.requiredLeads : [];
    const caseFound = Array.isArray(discoveredLeadsMap[c.caseId]) ? discoveredLeadsMap[c.caseId] : [];
    const foundSet = new Set(caseFound);
    const foundLeadIds = requiredLeads.filter((l) => foundSet.has(l.id)).map((l) => l.id);
    const deployedForCase =
      deployedMonitorsMap[c.caseId] && typeof deployedMonitorsMap[c.caseId] === 'object'
        ? deployedMonitorsMap[c.caseId]
        : {};

    return {
      caseId: c.caseId,
      phases: phases,
      unlockedPhaseIds: Array.from(unlockedSet),
      currentPhaseIndex: currentIdx,
      currentPhase: currentPhase,
      nextPhase: nextPhase,
      foundLeadIds: foundLeadIds,
      foundCount: foundLeadIds.length,
      requiredCount: requiredLeads.length,
      allLeadsFound: foundLeadIds.length >= requiredLeads.length,
      deployedMonitors: Object.assign({}, deployedForCase)
    };
  }

  function getActiveCaseLogs(caseObj) {
    const c = caseObj || getActiveCase();
    if (!c) return [];
    const baseLogs = Array.isArray(c.logs) ? c.logs.slice() : [];
    const unlocked = getUnlockedStages(c.caseId);
    if (Array.isArray(c.stages) && unlocked.length > 0) {
      c.stages.forEach((st) => {
        if (unlocked.indexOf(st.id) !== -1 && Array.isArray(st.logs)) {
          st.logs.forEach((l) => {
            baseLogs.push(Object.assign({}, l, { isNewStage: true, stageId: st.id }));
          });
        }
      });
    }
    if (c.timeline && Array.isArray(c.timeline.phases) && unlocked.length > 0) {
      c.timeline.phases.forEach((ph, idx) => {
        if (idx > 0 && unlocked.indexOf(ph.id) !== -1 && Array.isArray(ph.extraLogs)) {
          ph.extraLogs.forEach((l) => {
            baseLogs.push(Object.assign({}, l, { isNewStage: true, stageId: ph.id }));
          });
        }
      });
    }
    return baseLogs;
  }

  function getActiveCaseEmails(caseObj) {
    const c = caseObj || getActiveCase();
    if (!c) return [];
    const baseEmails = Array.isArray(c.emails) ? c.emails.slice() : [];
    const unlocked = getUnlockedStages(c.caseId);
    const injected = [];
    if (Array.isArray(c.stages) && unlocked.length > 0) {
      c.stages.forEach((st) => {
        if (unlocked.indexOf(st.id) !== -1 && Array.isArray(st.emails)) {
          st.emails.forEach((em) => {
            injected.push(Object.assign({}, em, { isNewStage: true, stageId: st.id }));
          });
        }
      });
    }
    if (c.timeline && Array.isArray(c.timeline.phases) && unlocked.length > 0) {
      c.timeline.phases.forEach((ph, idx) => {
        if (idx > 0 && unlocked.indexOf(ph.id) !== -1 && Array.isArray(ph.extraEmails)) {
          ph.extraEmails.forEach((em) => {
            injected.push(Object.assign({}, em, { isNewStage: true, stageId: ph.id }));
          });
        }
      });
    }
    return injected.concat(baseEmails);
  }

  function mergeOsintObjects(baseOsint, extraOsint) {
    const out = Object.assign({}, baseOsint || {});
    if (!extraOsint || typeof extraOsint !== 'object') return out;
    const mapKeys = ['virustotal', 'whois', 'shodan', 'shodanAliases', 'geoip', 'sandbox', 'httpHeaders', 'binaryStrings', 'dns', 'strings'];
    const arrKeys = ['passiveDns', 'tlsFavicon', 'codepaste', 'forum', 'darkwebMonitor'];

    mapKeys.forEach((k) => {
      if (extraOsint[k] && typeof extraOsint[k] === 'object') {
        out[k] = Object.assign({}, out[k] || {}, extraOsint[k]);
      }
    });
    arrKeys.forEach((k) => {
      if (Array.isArray(extraOsint[k])) {
        const prev = Array.isArray(out[k]) ? out[k] : [];
        out[k] = prev.concat(extraOsint[k]);
      } else if (extraOsint[k] && typeof extraOsint[k] === 'object') {
        out[k] = Object.assign({}, out[k] || {}, extraOsint[k]);
      }
    });
    return out;
  }

  function getActiveCaseOsint(caseObj) {
    const c = caseObj || getActiveCase();
    if (!c || !c.osint) return null;
    if (!c.timeline || !Array.isArray(c.timeline.phases)) {
      return c.osint;
    }
    const unlocked = getUnlockedStages(c.caseId);
    let merged = mergeOsintObjects(c.osint, null);
    c.timeline.phases.forEach((ph, idx) => {
      if (idx > 0 && unlocked.indexOf(ph.id) !== -1 && ph.extraOsint) {
        merged = mergeOsintObjects(merged, ph.extraOsint);
      }
    });
    return merged;
  }

  function getActiveCaseMispEvents(caseObj) {
    const c = caseObj || getActiveCase();
    if (!c) return [];
    const baseFeed = Array.isArray(c.mispFeed) ? c.mispFeed.slice() : [];
    const unlocked = getUnlockedStages(c.caseId);
    const unlockedEvents = [];
    if (c.timeline && Array.isArray(c.timeline.phases) && unlocked.length > 0) {
      c.timeline.phases.forEach((ph, idx) => {
        if (idx > 0 && unlocked.indexOf(ph.id) !== -1 && Array.isArray(ph.extraMispEvents)) {
          ph.extraMispEvents.forEach((ev) => {
            unlockedEvents.push(Object.assign({}, ev, { isNewPhase: true, phaseLabel: ph.label }));
          });
        }
      });
    }
    const userEvents = Array.isArray(userMispEventsMap[c.caseId]) ? userMispEventsMap[c.caseId] : [];
    return userEvents.concat(unlockedEvents, baseFeed);
  }

  function publishUserMispEvent(caseId, eventObj) {
    const id = caseId || activeCaseId;
    if (!id || !eventObj) return null;
    const list = Array.isArray(userMispEventsMap[id]) ? userMispEventsMap[id].slice() : [];
    const entry = Object.assign(
      {
        id: 'MISP-LOCAL-' + String(Date.now()).slice(-5),
        timestamp: new Date().toISOString().replace('T', ' ').slice(0, 16) + ' UTC',
        author: 'Analyst (You) · Meridian CTI',
        isUserPublished: true
      },
      eventObj
    );
    list.unshift(entry);
    userMispEventsMap[id] = list;
    saveUserMispEventsMap();
    bus.emit('misp:updated', { caseId: id, event: entry });
    return entry;
  }

  function syncTimelinePill() {
    if (!timelinePillEl) return;
    const ts = getTimelineState();
    if (!ts) {
      timelinePillEl.hidden = true;
      timelinePillEl.classList.remove('is-ready', 'is-final');
      return;
    }
    timelinePillEl.hidden = false;
    const cur = ts.currentPhase;
    if (!ts.nextPhase) {
      timelinePillEl.classList.remove('is-ready');
      timelinePillEl.classList.add('is-final');
      timelinePillEl.innerHTML =
        '<span class="tl-pill-dot" aria-hidden="true"></span>' +
        '<span>' + escapeHtml(cur.label) + ' · Final Phase</span>';
      timelinePillEl.title = 'Timeline Progression (' + cur.label + ' — ' + (cur.date || '') + '). Click to inspect deployed monitors.';
      return;
    }

    timelinePillEl.classList.remove('is-final');
    timelinePillEl.classList.toggle('is-ready', ts.allLeadsFound);
    if (ts.allLeadsFound) {
      timelinePillEl.innerHTML =
        '<span class="tl-pill-dot" aria-hidden="true"></span>' +
        '<span>' + escapeHtml(cur.label) + ' · Ready (' + ts.foundCount + '/' + ts.requiredCount + ') &#9656;</span>';
      timelinePillEl.title = 'All ' + cur.label + ' leads uncovered — click to deploy monitor & advance timeline';
    } else {
      timelinePillEl.innerHTML =
        '<span class="tl-pill-dot" aria-hidden="true"></span>' +
        '<span>' + escapeHtml(cur.label) + ' · Leads ' + ts.foundCount + '/' + ts.requiredCount + '</span>';
      timelinePillEl.title = cur.label + ' (' + (cur.date || '') + ') — Click to open Timeline & Live Monitor panel';
    }
  }

  function closeTimelineModal() {
    if (activeTimelineModalEl) {
      activeTimelineModalEl.remove();
      activeTimelineModalEl = null;
    }
  }

  function attemptAdvanceTimeline(monitorQueryRaw) {
    const c = getActiveCase();
    const ts = getTimelineState(c);
    if (!c || !ts) {
      return { ok: false, reason: 'none', message: 'Active case does not use Timeline Progression.' };
    }
    if (!ts.nextPhase) {
      return { ok: false, reason: 'final', message: 'You have already reached the final timeline phase (' + ts.currentPhase.label + ').' };
    }

    // 1. Phase Lead Gating Check (strictly non-spoiler)
    if (!ts.allLeadsFound) {
      return {
        ok: false,
        reason: 'leads_incomplete',
        foundCount: ts.foundCount,
        requiredCount: ts.requiredCount,
        message:
          "You haven't uncovered all available leads in this timeframe yet (" +
          ts.foundCount + '/' + ts.requiredCount +
          ' found). Keep investigating before advancing.'
      };
    }

    // 2. Live Monitor Validation Check
    const raw = String(monitorQueryRaw || '').trim();
    if (raw.length < 3) {
      return {
        ok: false,
        reason: 'monitor_empty',
        message:
          'Enter a Live Monitor rule or pivot query (YARA rule, TLS/JARM/Favicon hash, Shodan query, C2 indicator, or threat actor handle/tag) before advancing.'
      };
    }

    const lower = raw.toLowerCase();
    const norm = normalizeIndicator(raw);
    const accepts = Array.isArray(ts.currentPhase.monitorAccepts) ? ts.currentPhase.monitorAccepts : [];
    const matchedPivot =
      accepts.length === 0 ||
      accepts.some((tok) => {
        const t = String(tok || '').toLowerCase();
        return t && (lower.includes(t) || (norm && norm.includes(t)));
      });

    if (!matchedPivot) {
      return {
        ok: false,
        reason: 'monitor_invalid',
        message:
          'Monitor query did not match an active attacker pivot from ' +
          ts.currentPhase.label +
          '. Include a confirmed indicator, fingerprint, handle, tag, or YARA rule derived from your leads.'
      };
    }

    // 3. Persist Deployed Monitor & Unlock Next Phase
    if (!deployedMonitorsMap[c.caseId] || typeof deployedMonitorsMap[c.caseId] !== 'object') {
      deployedMonitorsMap[c.caseId] = {};
    }
    deployedMonitorsMap[c.caseId][ts.currentPhase.id] = raw;
    saveDeployedMonitorsMap();

    const currentUnlocked = getUnlockedStages(c.caseId);
    if (currentUnlocked.indexOf(ts.nextPhase.id) === -1) {
      currentUnlocked.push(ts.nextPhase.id);
      unlockedStagesMap[c.caseId] = currentUnlocked;
      saveStagesMap();
    }

    syncTimelinePill();
    bus.emit('timeline:advanced', {
      caseId: c.caseId,
      fromPhase: ts.currentPhase,
      newPhase: ts.nextPhase,
      monitorQuery: raw
    });
    bus.emit('case:stageUnlocked', {
      caseId: c.caseId,
      stageId: ts.nextPhase.id,
      stage: ts.nextPhase,
      silent: false
    });
    bus.emit('misp:updated', { caseId: c.caseId });

    showToast(
      ts.nextPhase.toastTitle || (c.caseId + ' // ' + ts.nextPhase.label + ' Monitor Hit'),
      ts.nextPhase.toastBody || ('Live monitor triggered on ' + ts.nextPhase.label + '. New MISP events, OSINT records, and telemetry unlocked.'),
      'urgent'
    );

    return { ok: true, newPhase: ts.nextPhase };
  }

  function openTimelineModal() {
    closeTimelineModal();
    const ts = getTimelineState();
    if (!ts) return;

    const backdrop = document.createElement('div');
    backdrop.className = 'timeline-modal-backdrop';
    backdrop.setAttribute('role', 'dialog');
    backdrop.setAttribute('aria-label', 'Timeline Progression and Live Monitor');

    function renderModalBody() {
      const state = getTimelineState();
      if (!state) {
        closeTimelineModal();
        return;
      }
      const cur = state.currentPhase;
      const next = state.nextPhase;
      const pct = state.requiredCount > 0
        ? Math.min(100, Math.round((state.foundCount / state.requiredCount) * 100))
        : 100;

      const stepperHtml = state.phases
        .map((ph, idx) => {
          const isUnlocked = state.unlockedPhaseIds.indexOf(ph.id) !== -1;
          const isCurrent = idx === state.currentPhaseIndex;
          const cls = isCurrent ? 'is-current' : isUnlocked ? 'is-done' : 'is-locked';
          return (
            '<div class="tl-step ' + cls + '">' +
              '<span class="tl-step-badge">' + escapeHtml(ph.label) + '</span>' +
              '<span class="tl-step-date">' + escapeHtml(ph.date || '') + '</span>' +
              '<span class="tl-step-desc">' + escapeHtml(isUnlocked ? (ph.summary || '') : 'Locked — deploy monitor to advance') + '</span>' +
            '</div>'
          );
        })
        .join('<div class="tl-step-arrow" aria-hidden="true">&rarr;</div>');

      const deployedEntries = Object.entries(state.deployedMonitors || {});
      const deployedHtml = deployedEntries.length
        ? '<div class="tl-deployed-box">' +
            '<div class="tl-section-label">Active Deployed Live Monitor(s)</div>' +
            deployedEntries
              .map(
                ([pid, q]) =>
                  '<div class="tl-deployed-item">' +
                    '<span class="tl-deployed-tag">' + escapeHtml(pid.toUpperCase()) + '</span>' +
                    '<code class="tl-deployed-code">' + escapeHtml(q) + '</code>' +
                  '</div>'
              )
              .join('') +
          '</div>'
        : '';

      const actionAreaHtml = next
        ? '<div class="tl-lead-status ' + (state.allLeadsFound ? 'is-ready' : 'is-pending') + '">' +
            '<div class="tl-lead-head">' +
              '<span>' +
                (state.allLeadsFound
                  ? 'All ' + escapeHtml(cur.label) + ' leads uncovered — ready to deploy monitor &amp; advance timeline'
                  : escapeHtml(cur.label) + ' Lead Discovery Progress: ' + state.foundCount + ' / ' + state.requiredCount + ' uncovered') +
              '</span>' +
              '<span class="tl-lead-pct">' + pct + '%</span>' +
            '</div>' +
            '<div class="tl-lead-bar"><div class="tl-lead-fill" style="width:' + pct + '%"></div></div>' +
          '</div>' +
          '<div class="tl-monitor-box">' +
            '<label class="tl-section-label" for="tl-monitor-input">Live Monitor Deployment (YARA Rule / Shodan / TLS / Handle Pivot)</label>' +
            '<p class="tl-monitor-hint">' + escapeHtml(cur.monitorPrompt || 'Deploy a YARA rule or infrastructure/handle pivot query based on your verified leads to catch follow-on attacker activity.') + '</p>' +
            '<textarea id="tl-monitor-input" class="tl-monitor-textarea" spellcheck="false" placeholder="e.g., JARM hash, Favicon mmh3, Telegram handle/tag, C2 indicator, or YARA rule..."></textarea>' +
          '</div>' +
          '<div class="tl-feedback" hidden></div>' +
          '<div class="tl-modal-actions">' +
            '<button type="button" class="app-btn app-btn-primary tl-advance-btn">' + escapeHtml(cur.advanceButtonLabel || ('Deploy Monitor & Advance to ' + next.label)) + '</button>' +
            '<button type="button" class="app-btn tl-close-btn">Close</button>' +
          '</div>'
        : '<div class="tl-lead-status is-ready">' +
            '<div class="tl-lead-head"><span>All timeline phases unlocked (' + escapeHtml(cur.label) + ' active). Review new MISP sightings, OSINT records, and telemetry to complete your CTI Assessment.</span></div>' +
          '</div>' +
          deployedHtml +
          '<div class="tl-modal-actions">' +
            '<button type="button" class="app-btn tl-reset-btn">Reset Timeline to Day 1</button>' +
            '<button type="button" class="app-btn app-btn-primary tl-close-btn">Close</button>' +
          '</div>';

      backdrop.innerHTML =
        '<div class="timeline-modal">' +
          '<div class="timeline-modal-head">' +
            '<div>' +
              '<div class="timeline-modal-title">Timeline Progression &amp; Active Monitoring // ' + escapeHtml(state.caseId) + '</div>' +
              '<div class="timeline-modal-sub">Current Timeframe: ' + escapeHtml(cur.label + (cur.date ? ' (' + cur.date + ')' : '')) + '</div>' +
            '</div>' +
            '<button type="button" class="window-ctrl-btn tl-x-btn" aria-label="Close">&times;</button>' +
          '</div>' +
          '<div class="timeline-modal-body">' +
            '<div class="tl-stepper">' + stepperHtml + '</div>' +
            actionAreaHtml +
          '</div>' +
        '</div>';

      const closeBtns = backdrop.querySelectorAll('.tl-close-btn, .tl-x-btn');
      closeBtns.forEach((b) => b.addEventListener('click', closeTimelineModal));

      const advBtn = backdrop.querySelector('.tl-advance-btn');
      const monInput = backdrop.querySelector('#tl-monitor-input');
      const fbEl = backdrop.querySelector('.tl-feedback');

      if (advBtn) {
        advBtn.addEventListener('click', () => {
          const res = attemptAdvanceTimeline(monInput ? monInput.value : '');
          if (!res.ok) {
            if (fbEl) {
              fbEl.hidden = false;
              fbEl.className = 'tl-feedback is-error';
              fbEl.textContent = res.message;
            }
            return;
          }
          renderModalBody();
        });
      }

      const resetBtn = backdrop.querySelector('.tl-reset-btn');
      if (resetBtn) {
        resetBtn.addEventListener('click', () => {
          resetCaseStages(state.caseId);
          renderModalBody();
        });
      }
    }

    backdrop.addEventListener('pointerdown', (e) => {
      if (e.target === backdrop) closeTimelineModal();
    });

    document.body.appendChild(backdrop);
    activeTimelineModalEl = backdrop;
    renderModalBody();
  }

  function unlockCaseStage(caseId, stageId, options) {
    const id = caseId || activeCaseId;
    const c = getCase(id);
    if (!c || !Array.isArray(c.stages)) return false;
    const stage = c.stages.find((s) => s.id === stageId);
    if (!stage) return false;

    const current = getUnlockedStages(id);
    if (current.indexOf(stageId) !== -1) {
      return false;
    }

    current.push(stageId);
    unlockedStagesMap[id] = current;
    saveStagesMap();

    const silent = Boolean(options && options.silent);
    bus.emit('case:stageUnlocked', {
      caseId: id,
      stageId: stageId,
      stage: stage,
      silent: silent
    });

    if (!silent) {
      showToast(
        stage.toastTitle || (id + ' // Incident Escalation'),
        stage.toastBody || ('New telemetry unlocked for ' + id + '. Inspect LogViewer and TeamChat.'),
        'urgent'
      );
    }
    return true;
  }

  function resetCaseStages(caseId) {
    const id = caseId || activeCaseId;
    let changed = false;
    if (unlockedStagesMap[id] && unlockedStagesMap[id].length > 0) {
      delete unlockedStagesMap[id];
      saveStagesMap();
      changed = true;
    }
    if (discoveredLeadsMap[id]) {
      delete discoveredLeadsMap[id];
      saveDiscoveredLeadsMap();
      changed = true;
    }
    if (deployedMonitorsMap[id]) {
      delete deployedMonitorsMap[id];
      saveDeployedMonitorsMap();
      changed = true;
    }
    if (!changed) return false;
    syncTimelinePill();
    bus.emit('case:stagesReset', { caseId: id });
    if (id === activeCaseId) {
      wm.reRenderAll();
    }
    return true;
  }

  function notifyMilestone(source, value) {
    const c = getActiveCase();
    if (!c) return false;
    const rawVal = String(value || '').toLowerCase();
    if (!rawVal) return false;

    let unlockedAny = false;

    // 1. Classic Multi-Stage Triggers (case15, case16)
    if (Array.isArray(c.stages) && c.stages.length > 0) {
      c.stages.forEach((stage) => {
        if (isStageUnlocked(c.caseId, stage.id)) return;
        const triggers = Array.isArray(stage.triggers) ? stage.triggers : [];
        const hit = triggers.some((t) => {
          if (!t || !t.match) return false;
          const srcOk = !t.source || t.source === '*' || t.source === source;
          return srcOk && rawVal.indexOf(String(t.match).toLowerCase()) !== -1;
        });
        if (hit) {
          if (unlockCaseStage(c.caseId, stage.id)) {
            unlockedAny = true;
          }
        }
      });
    }

    // 2. Real-World CTI Timeline Phase Lead Tracking (case17, case18)
    const tsBefore = getTimelineState(c);
    if (tsBefore && tsBefore.nextPhase && Array.isArray(tsBefore.currentPhase.requiredLeads)) {
      const wasAllReady = tsBefore.allLeadsFound;
      const foundList = Array.isArray(discoveredLeadsMap[c.caseId])
        ? discoveredLeadsMap[c.caseId].slice()
        : [];
      const foundSet = new Set(foundList);
      const normVal = normalizeIndicator(rawVal);
      let newlyFound = false;

      tsBefore.currentPhase.requiredLeads.forEach((lead) => {
        if (!lead || !lead.id || foundSet.has(lead.id)) return;
        const srcs = Array.isArray(lead.sources)
          ? lead.sources
          : lead.source
            ? [lead.source]
            : ['*'];
        const srcOk = srcs.indexOf('*') !== -1 || srcs.indexOf(source) !== -1;
        if (!srcOk) return;

        const matchList = Array.isArray(lead.matches)
          ? lead.matches
          : lead.match
            ? [lead.match]
            : [];
        const matched = matchList.some((m) => {
          const mLow = String(m || '').toLowerCase();
          return mLow && (rawVal.indexOf(mLow) !== -1 || (normVal && normVal.indexOf(mLow) !== -1));
        });

        if (matched) {
          foundSet.add(lead.id);
          foundList.push(lead.id);
          newlyFound = true;
        }
      });

      if (newlyFound) {
        discoveredLeadsMap[c.caseId] = foundList;
        saveDiscoveredLeadsMap();
        const tsAfter = getTimelineState(c);
        syncTimelinePill();
        bus.emit('timeline:leadFound', { caseId: c.caseId, timelineState: tsAfter });

        if (!wasAllReady && tsAfter && tsAfter.allLeadsFound) {
          bus.emit('timeline:leadsReady', { caseId: c.caseId, timelineState: tsAfter });
          showToast(
            tsAfter.currentPhase.label + ' Leads Complete (' + tsAfter.foundCount + '/' + tsAfter.requiredCount + ')',
            'All ' + tsAfter.currentPhase.label + ' leads uncovered — ready to deploy monitor & advance timeline.',
            'normal'
          );
        }
      }
    }

    return unlockedAny;
  }

  /* ------------------------------------------------------------------------
     Active-Case Registry & Switcher Manager
     ------------------------------------------------------------------------ */
  const caseMap = new Map();
  const caseOrder = [];
  let activeCaseId = 'INC-2026-01';
  let caseSwitcherEl = null;
  let resetLayoutBtnEl = null;
  let isInitialized = false;

  function registerCase(caseData) {
    if (!caseData || !caseData.caseId) {
      console.error('[CTIOS] registerCase requires a caseId.');
      return;
    }
    const id = String(caseData.caseId);
    const exists = caseMap.has(id);
    caseMap.set(id, caseData);
    if (!exists) {
      caseOrder.push(id);
    }
    if (!caseMap.has(activeCaseId)) {
      activeCaseId = id;
    }
    if (isInitialized) {
      renderCaseSwitcher();
    }
  }

  function getCase(caseId) {
    return caseMap.get(caseId) || null;
  }

  function compareCaseIds(a, b) {
    return String(a || '').localeCompare(String(b || ''), undefined, { numeric: true, sensitivity: 'base' });
  }

  function getAllCases() {
    return caseOrder
      .slice()
      .sort(compareCaseIds)
      .map((id) => caseMap.get(id));
  }

  function getActiveCase() {
    return caseMap.get(activeCaseId) || (caseOrder.length ? caseMap.get(caseOrder[0]) : null);
  }

  function formatCaseOptionLabel(caseObj) {
    const base = caseObj.shortLabel || caseObj.caseId + ' — ' + caseObj.title;
    const prog = getCaseProgress(caseObj.caseId);
    if (!prog) return base;
    const hcTag = prog.hardcore ? ' · HC' : '';
    if (prog.completed) {
      return '✓ [' + prog.bestScore + '/' + prog.totalCount + hcTag + '] ' + base;
    }
    return '[' + prog.bestScore + '/' + prog.totalCount + hcTag + '] ' + base;
  }

  const CASE_DIFFICULTY_GROUPS = [
    { key: 'tutorial', label: 'Tutorial', matches: ['tutorial'] },
    { key: 'easy', label: 'Easy', matches: ['easy', 'easy-medium'] },
    { key: 'medium', label: 'Medium', matches: ['medium'] },
    { key: 'medium-hard', label: 'Medium-Hard', matches: ['medium-hard'] },
    { key: 'hard', label: 'Hard', matches: ['hard'] },
    { key: 'absurd', label: 'Absurd', matches: ['absurd'] },
    { key: 'real-world', label: 'Real-World CTI', matches: ['real-world cti', 'real-world'] }
  ];

  function resolveDifficultyGroupKey(difficulty) {
    const norm = String(difficulty || '').trim().toLowerCase();
    for (let i = 0; i < CASE_DIFFICULTY_GROUPS.length; i += 1) {
      if (CASE_DIFFICULTY_GROUPS[i].matches.indexOf(norm) !== -1) {
        return CASE_DIFFICULTY_GROUPS[i].key;
      }
    }
    return 'other';
  }

  function renderCaseSwitcher() {
    if (!caseSwitcherEl) return;
    const cases = getAllCases();
    caseSwitcherEl.innerHTML = '';

    const buckets = new Map();
    CASE_DIFFICULTY_GROUPS.forEach((g) => buckets.set(g.key, []));
    buckets.set('other', []);

    cases.forEach((c) => {
      const k = resolveDifficultyGroupKey(c.difficulty);
      buckets.get(k).push(c);
    });

    const appendGroup = (label, list) => {
      if (!list || list.length === 0) return;
      list.sort((a, b) => compareCaseIds(a.caseId, b.caseId));
      const groupEl = document.createElement('optgroup');
      groupEl.label = label;
      list.forEach((c) => {
        const opt = document.createElement('option');
        opt.value = c.caseId;
        opt.textContent = formatCaseOptionLabel(c);
        if (c.caseId === activeCaseId) {
          opt.selected = true;
        }
        groupEl.appendChild(opt);
      });
      caseSwitcherEl.appendChild(groupEl);
    };

    CASE_DIFFICULTY_GROUPS.forEach((g) => {
      appendGroup(g.label, buckets.get(g.key));
    });
    appendGroup('Other', buckets.get('other'));

    caseSwitcherEl.value = activeCaseId;
  }

  function setActiveCase(caseId) {
    if (!caseMap.has(caseId)) {
      console.warn('[CTIOS] Unknown caseId:', caseId);
      return false;
    }
    if (activeCaseId === caseId) {
      return true;
    }

    hidePivotMenu();
    hideDesktopContextMenu();
    closeTimelineModal();
    clearDesktopIconSelection();
    activeCaseId = caseId;
    if (caseSwitcherEl && caseSwitcherEl.value !== caseId) {
      caseSwitcherEl.value = caseId;
    }

    // Clean workspace & transient state reset on case switch (v1.1)
    CTIOS.pendingBrowserPivot = null;
    CTIOS.pendingDecoderInput = null;
    CTIOS.pendingGraphNode = null;
    wm.closeAll();
    appBadges.clear();
    syncBadges();
    syncHardcoreUi();
    syncTimelinePill();

    const caseData = getActiveCase();
    bus.emit('hardcore:changed', { enabled: isHardcoreMode(), locked: isHardcoreLocked() });
    bus.emit('case:changed', { caseId: activeCaseId, caseData: caseData });
    return true;
  }

  /* ------------------------------------------------------------------------
     Click-to-Pivot IOC Tokenizer, Context Menu & Cross-App Pivot Helpers
     ------------------------------------------------------------------------ */
  const IOC_MASTER_REGEX =
    /(C:\\(?:Users\\Public|ProgramData|Windows\\Temp)\\[^\s"'<>|,;]+|\b[a-fA-F0-9]{66,}\b|\b[a-fA-F0-9]{64}\b|\b(?:sk_live_[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{12,})\b|\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b|\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+(?:com|net|org|eu|top|xyz|info|io|ru|cz|de|uk|kz|md|ro|sg|ee|bg|rs|dev|gov|edu|local)\b)/g;

  function classifyIocToken(val) {
    if (/^C:\\/i.test(val)) return 'winpath';
    if (/^[a-fA-F0-9]{66,}$/.test(val)) return 'hexblob';
    if (/^[a-fA-F0-9]{64}$/.test(val)) return 'sha256';
    if (/^(?:sk_live_|ghp_)/.test(val)) return 'apikey';
    if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(val)) return 'ipv4';
    return 'domain';
  }

  function applyHighlightToPlainSegment(segment, highlightRegex) {
    if (!highlightRegex || !segment) return escapeHtml(segment);
    try {
      const flags = highlightRegex.flags.includes('g')
        ? highlightRegex.flags
        : highlightRegex.flags + 'g';
      const re = new RegExp(highlightRegex.source, flags);
      let out = '';
      let lastIdx = 0;
      let match;
      let safety = 0;

      while ((match = re.exec(segment)) !== null && safety < 200) {
        safety += 1;
        if (match[0].length === 0) {
          re.lastIndex += 1;
          continue;
        }
        if (match.index > lastIdx) {
          out += escapeHtml(segment.slice(lastIdx, match.index));
        }
        out += '<mark class="regex-match">' + escapeHtml(match[0]) + '</mark>';
        lastIdx = match.index + match[0].length;
      }
      if (lastIdx < segment.length) {
        out += escapeHtml(segment.slice(lastIdx));
      }
      return out;
    } catch (_) {
      return escapeHtml(segment);
    }
  }

  /**
   * Safely wraps detected IOCs (SHA-256, API keys, IPv4, domains) in clickable
   * .ioc-token spans, optionally applying regex <mark> highlighting cleanly.
   */
  function linkifyIocsHtml(text, highlightRegex) {
    const str = String(text == null ? '' : text);
    if (!str) return '';

    const re = new RegExp(IOC_MASTER_REGEX.source, 'g');
    let out = '';
    let lastIdx = 0;
    let match;

    while ((match = re.exec(str)) !== null) {
      const token = match[0];
      const idx = match.index;
      // Avoid matching email usernames or file extensions preceded by '@' when only domain part
      if (idx > lastIdx) {
        out += applyHighlightToPlainSegment(str.slice(lastIdx, idx), highlightRegex);
      }
      const iocType = classifyIocToken(token);
      const inner = applyHighlightToPlainSegment(token, highlightRegex);
      out +=
        '<span class="ioc-token ioc-type-' +
        escapeHtml(iocType) +
        '" data-ioc-value="' +
        escapeHtml(token) +
        '" data-ioc-type="' +
        escapeHtml(iocType) +
        '" title="Click or right-click to pivot on ' +
        escapeHtml(token) +
        '">' +
        inner +
        '</span>';
      lastIdx = idx + token.length;
    }

    if (lastIdx < str.length) {
      out += applyHighlightToPlainSegment(str.slice(lastIdx), highlightRegex);
    }
    return out;
  }

  let activePivotMenuEl = null;

  function hidePivotMenu() {
    if (activePivotMenuEl) {
      activePivotMenuEl.remove();
      activePivotMenuEl = null;
    }
  }

  function pivotToBrowser(tabId, query) {
    const payload = { tab: tabId, query: String(query || '').trim() };
    CTIOS.pendingBrowserPivot = payload;
    const alreadyOpen = wm.isOpen('browser');
    wm.open('browser');
    if (alreadyOpen) {
      bus.emit('browser:pivot', payload);
    }
  }

  function sendToDecoder(value) {
    const payload = { value: String(value || '') };
    CTIOS.pendingDecoderInput = payload;
    const alreadyOpen = wm.isOpen('decoder');
    wm.open('decoder');
    if (alreadyOpen) {
      bus.emit('decoder:input', payload);
    }
  }

  function mapIocTypeToGraphEntity(iocType) {
    return (
      {
        ipv4: 'IP',
        domain: 'Domain',
        sha256: 'Hash',
        handle: 'Handle',
        apikey: 'Artifact',
        winpath: 'Artifact',
        hexblob: 'Artifact',
        host: 'Host',
        user: 'User',
        actor: 'Threat Actor'
      }[String(iocType || '').toLowerCase()] || 'Artifact'
    );
  }

  function pinToGraph(label, entityType) {
    const payload = {
      label: String(label || '').trim(),
      type: entityType || 'Artifact'
    };
    if (!payload.label) return;
    CTIOS.pendingGraphNode = payload;
    const alreadyOpen = wm.isOpen('graph');
    wm.open('graph');
    if (alreadyOpen) {
      bus.emit('graph:pin', payload);
    }
  }

  function appendToScratchpad(iocValue, iocType) {
    const caseId = activeCaseId || 'INC-2026-01';
    const labelMap = {
      ipv4: 'IPv4',
      domain: 'DOMAIN',
      sha256: 'SHA-256',
      apikey: 'API-KEY',
      handle: 'HANDLE',
      hexblob: 'HEX',
      decoded: 'DECODED'
    };
    const tag = labelMap[String(iocType || '').toLowerCase()] || String(iocType || 'IOC').toUpperCase();
    const line = '- [' + tag + '] ' + iocValue;

    const storageKey =
      'sentinel_os_' + String(caseId).toLowerCase().replace(/[^a-z0-9]/g, '_') + '_scratchpad';
    const current = safeStorageGet(storageKey, '');
    const next = current ? current.replace(/\s*$/, '') + '\n' + line + '\n' : line + '\n';
    safeStorageSet(storageKey, next);

    bus.emit('scratchpad:appended', { caseId: caseId, line: line, fullText: next });
  }

  function showPivotMenu(clientX, clientY, iocValue, iocType) {
    hidePivotMenu();
    if (!iocValue) return;

    const type = iocType || classifyIocToken(iocValue);
    const typeDisplay = {
      ipv4: 'IPv4 Address',
      domain: 'Domain',
      sha256: 'SHA-256 Hash',
      apikey: 'API Key / Token',
      handle: 'Actor Handle',
      hexblob: 'Hex Payload Blob',
      winpath: 'Suspicious File Path'
    }[type] || 'Indicator';

    const actions = [
      {
        label: 'Copy to Clipboard',
        kbd: 'COPY',
        run: () => copyTextToClipboard(iocValue)
      }
    ];

    if (type === 'ipv4' || type === 'domain' || type === 'sha256') {
      actions.push({
        label: 'Lookup in VirusTotal',
        kbd: 'VT',
        run: () => pivotToBrowser('virustotal', iocValue)
      });
    }
    if (type === 'sha256') {
      actions.push({
        label: 'Analyze in Sandbox',
        kbd: 'SANDBOX',
        run: () => pivotToBrowser('sandbox', iocValue)
      });
    }
    if (type === 'ipv4' || type === 'domain') {
      actions.push({
        label: 'Lookup in WHOIS / RDAP',
        kbd: 'WHOIS',
        run: () => pivotToBrowser('whois', iocValue)
      });
      actions.push({
        label: 'Lookup in Passive DNS',
        kbd: 'PDNS',
        run: () => pivotToBrowser('passivedns', iocValue)
      });
    }
    if (type === 'ipv4' || type === 'domain' || type === 'sha256') {
      actions.push({
        label: 'Pivot TLS / Favicon',
        kbd: 'TLS',
        run: () => pivotToBrowser('tlsfavicon', iocValue)
      });
    }
    if (type === 'ipv4') {
      actions.push({
        label: 'Plot on GeoIP Map',
        kbd: 'MAP',
        run: () => pivotToBrowser('geoip', iocValue)
      });
    }

    if (type !== 'hexblob') {
      actions.push({
        label: 'Search Code / Paste',
        kbd: 'CODE',
        run: () => pivotToBrowser('codepaste', iocValue)
      });
    }

    if (type === 'handle' || type === 'domain' || type === 'ipv4') {
      actions.push({
        label: 'Search Threat Forum',
        kbd: 'FORUM',
        run: () => pivotToBrowser('forum', iocValue)
      });
      actions.push({
        label: 'Search Darkweb / Telegram',
        kbd: 'DW',
        run: () => pivotToBrowser('darkweb', iocValue)
      });
    }

    actions.push({
      label: 'Send to Decoder',
      kbd: 'DECODE',
      run: () => sendToDecoder(iocValue)
    });

    actions.push({
      label: 'Pin to Intel Graph',
      kbd: 'GRAPH',
      run: () => pinToGraph(iocValue, mapIocTypeToGraphEntity(type))
    });

    actions.push({ sep: true });
    actions.push({
      label: 'Add to Scratchpad',
      kbd: 'NOTES',
      run: () => appendToScratchpad(iocValue, type)
    });

    const menu = document.createElement('div');
    menu.className = 'ioc-pivot-menu';
    menu.setAttribute('role', 'menu');
    menu.innerHTML =
      '<div class="ioc-pivot-head">' +
        '<span class="ioc-pivot-type">' + escapeHtml(typeDisplay) + '</span>' +
        '<span class="ioc-pivot-val" title="' + escapeHtml(iocValue) + '">' + escapeHtml(iocValue) + '</span>' +
      '</div>';

    actions.forEach((act) => {
      if (act.sep) {
        const sep = document.createElement('div');
        sep.className = 'ioc-pivot-sep';
        menu.appendChild(sep);
        return;
      }
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'ioc-pivot-item';
      btn.setAttribute('role', 'menuitem');
      btn.innerHTML =
        '<span>' + escapeHtml(act.label) + '</span>' +
        '<span class="ioc-pivot-kbd">' + escapeHtml(act.kbd) + '</span>';
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        hidePivotMenu();
        act.run();
      });
      menu.appendChild(btn);
    });

    document.body.appendChild(menu);
    activePivotMenuEl = menu;

    // Clamp menu position inside viewport
    const rect = menu.getBoundingClientRect();
    const left = Math.max(8, Math.min(clientX, window.innerWidth - rect.width - 8));
    const top = Math.max(TOP_BAR_HEIGHT + 4, Math.min(clientY, window.innerHeight - rect.height - 8));
    menu.style.left = Math.round(left) + 'px';
    menu.style.top = Math.round(top) + 'px';
  }

  function bindIocPivotDelegation(rootEl) {
    if (!rootEl) return;

    function handleTokenTrigger(e) {
      const tokenEl = e.target.closest('.ioc-token');
      if (!tokenEl) return;
      // If user is highlighting text to copy manually, don't hijack click
      if (e.type === 'click') {
        const sel = global.getSelection ? global.getSelection().toString() : '';
        if (sel && sel.length > 0) return;
      }
      e.preventDefault();
      e.stopPropagation();
      showPivotMenu(e.clientX, e.clientY, tokenEl.dataset.iocValue, tokenEl.dataset.iocType);
    }

    rootEl.addEventListener('click', handleTokenTrigger);
    rootEl.addEventListener('contextmenu', handleTokenTrigger);
  }

  /* ------------------------------------------------------------------------
     Universal Resizable Split Pane Helper (Pointer Events + Clamping)
     ------------------------------------------------------------------------ */
  function attachSplitter(opts) {
    const handleEl = opts && opts.handleEl;
    const targetEl = opts && opts.targetEl;
    const containerEl = opts && opts.containerEl;
    if (!handleEl || !targetEl || !containerEl) return null;

    const direction = opts.direction === 'horizontal' ? 'horizontal' : 'vertical';
    const side = opts.side === 'end' ? 'end' : 'start';
    const minSize = typeof opts.minSize === 'number' ? opts.minSize : 140;
    const minOppositeSize = typeof opts.minOppositeSize === 'number' ? opts.minOppositeSize : 180;
    const isHorizontal = direction === 'horizontal';

    function clampTargetSize(proposed) {
      const rect = containerEl.getBoundingClientRect();
      const total = isHorizontal ? rect.height : rect.width;
      const handleSize = isHorizontal ? handleEl.offsetHeight : handleEl.offsetWidth;
      const maxAllowed = Math.max(minSize, total - minOppositeSize - handleSize);
      return Math.round(Math.max(minSize, Math.min(proposed, maxAllowed)));
    }

    function applySize(px) {
      if (isHorizontal) {
        targetEl.style.height = px + 'px';
        targetEl.style.flexBasis = px + 'px';
      } else {
        targetEl.style.width = px + 'px';
        targetEl.style.flexBasis = px + 'px';
      }
      if (typeof opts.onResize === 'function') {
        opts.onResize(px);
      }
    }

    function onPointerDown(e) {
      if (e.button !== 0) return;
      e.preventDefault();
      e.stopPropagation();

      const startPos = isHorizontal ? e.clientY : e.clientX;
      const startSize = isHorizontal
        ? targetEl.getBoundingClientRect().height
        : targetEl.getBoundingClientRect().width;

      handleEl.classList.add('is-dragging');
      document.body.style.cursor = isHorizontal ? 'row-resize' : 'col-resize';
      handleEl.setPointerCapture(e.pointerId);

      function onPointerMove(moveEvent) {
        const curPos = isHorizontal ? moveEvent.clientY : moveEvent.clientX;
        const delta = curPos - startPos;
        const proposed = side === 'end' ? startSize - delta : startSize + delta;
        applySize(clampTargetSize(proposed));
      }

      function onPointerUp(upEvent) {
        if (handleEl.hasPointerCapture(upEvent.pointerId)) {
          handleEl.releasePointerCapture(upEvent.pointerId);
        }
        handleEl.classList.remove('is-dragging');
        document.body.style.cursor = '';
        handleEl.removeEventListener('pointermove', onPointerMove);
        handleEl.removeEventListener('pointerup', onPointerUp);
        handleEl.removeEventListener('pointercancel', onPointerUp);
      }

      handleEl.addEventListener('pointermove', onPointerMove);
      handleEl.addEventListener('pointerup', onPointerUp);
      handleEl.addEventListener('pointercancel', onPointerUp);
    }

    handleEl.addEventListener('pointerdown', onPointerDown);

    return {
      destroy() {
        handleEl.removeEventListener('pointerdown', onPointerDown);
      },
      clamp() {
        const current = isHorizontal
          ? targetEl.getBoundingClientRect().height
          : targetEl.getBoundingClientRect().width;
        if (current > 0) {
          applySize(clampTargetSize(current));
        }
      }
    };
  }

  /* ------------------------------------------------------------------------
     App Registry Store & Notification Badges
     ------------------------------------------------------------------------ */
  const appMap = new Map();
  const appOrder = [];
  const appBadges = new Map();

  function registerApp(config) {
    if (!config || !config.id) {
      console.error('[CTIOS] registerApp requires a valid config with an id.');
      return;
    }

    const normalized = {
      id: String(config.id),
      name: config.name || config.id,
      shortName: config.shortName || config.name || config.id,
      purpose: config.purpose || '',
      subsystem: config.subsystem || 'workstation-module',
      icon: config.icon || '',
      defaultWidth: config.defaultWidth || 680,
      defaultHeight: config.defaultHeight || 440,
      minWidth: config.minWidth || DEFAULT_MIN_WIDTH,
      minHeight: config.minHeight || DEFAULT_MIN_HEIGHT,
      render: typeof config.render === 'function' ? config.render : null,
      onClose: typeof config.onClose === 'function' ? config.onClose : null
    };

    const exists = appMap.has(normalized.id);
    appMap.set(normalized.id, normalized);
    if (!exists) {
      appOrder.push(normalized.id);
    }

    if (isInitialized) {
      renderDesktopIcons();
      renderDock();
      syncDockState();
      syncBadges();
    }
  }

  function getApp(id) {
    return appMap.get(id) || null;
  }

  function getAllApps() {
    return appOrder.map((id) => appMap.get(id));
  }

  function setAppBadge(appId, count) {
    const num = Math.max(0, Number(count) || 0);
    if (num > 0) {
      appBadges.set(appId, num);
    } else {
      appBadges.delete(appId);
    }
    syncBadges();
  }

  function getAppBadge(appId) {
    return appBadges.get(appId) || 0;
  }

  function syncBadges() {
    const updateContainer = (rootEl, selector) => {
      if (!rootEl) return;
      rootEl.querySelectorAll(selector).forEach((btn) => {
        const appId = btn.dataset.appId;
        const count = appBadges.get(appId) || 0;
        let badge = btn.querySelector('.app-unread-badge');
        if (count > 0) {
          if (!badge) {
            badge = document.createElement('span');
            badge.className = 'app-unread-badge';
            btn.appendChild(badge);
          }
          badge.textContent = count > 9 ? '9+' : String(count);
          badge.setAttribute('aria-label', count + ' unread');
        } else if (badge) {
          badge.remove();
        }
      });
    };

    updateContainer(dockEl, '.dock-item');
    updateContainer(desktopIconsEl, '.desktop-icon');
  }

  /* ------------------------------------------------------------------------
     SVG Icons for Window Chrome
     ------------------------------------------------------------------------ */
  const CHROME_ICONS = {
    snapLeft:
      '<svg width="12" height="12" viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.3">' +
      '<rect x="1.8" y="2" width="8.4" height="8" rx="1"/>' +
      '<rect x="2.2" y="2.4" width="3.8" height="7.2" fill="currentColor" stroke="none"/>' +
      '</svg>',
    snapRight:
      '<svg width="12" height="12" viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.3">' +
      '<rect x="1.8" y="2" width="8.4" height="8" rx="1"/>' +
      '<rect x="6" y="2.4" width="3.8" height="7.2" fill="currentColor" stroke="none"/>' +
      '</svg>',
    minimize:
      '<svg width="12" height="12" viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round">' +
      '<line x1="2.5" y1="6.5" x2="9.5" y2="6.5"/>' +
      '</svg>',
    maximize:
      '<svg width="12" height="12" viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.4">' +
      '<rect x="2.2" y="2.2" width="7.6" height="7.6" rx="1"/>' +
      '</svg>',
    restore:
      '<svg width="12" height="12" viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.35">' +
      '<rect x="2" y="3.8" width="6.2" height="6.2" rx="0.8"/>' +
      '<path d="M4.2 3.8V2.5C4.2 2.22 4.42 2 4.7 2H9.5C9.78 2 10 2.22 10 2.5V7.3C10 7.58 9.78 7.8 9.5 7.8H8.2"/>' +
      '</svg>',
    close:
      '<svg width="12" height="12" viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round">' +
      '<line x1="2.5" y1="2.5" x2="9.5" y2="9.5"/>' +
      '<line x1="9.5" y1="2.5" x2="2.5" y2="9.5"/>' +
      '</svg>',
    resizeGrip:
      '<svg width="10" height="10" viewBox="0 0 10 10" fill="none" stroke="currentColor" stroke-width="1.2" stroke-linecap="round">' +
      '<line x1="9" y1="3" x2="3" y2="9"/>' +
      '<line x1="9" y1="6.5" x2="6.5" y2="9"/>' +
      '</svg>'
  };

  /* ------------------------------------------------------------------------
     Window Manager (Strict Viewport Clamping + Reset Layout)
     ------------------------------------------------------------------------ */
  const windows = new Map();
  let topZIndex = 100;
  let focusedAppId = null;
  let cascadeIndex = 0;

  let desktopEl = null;
  let desktopIconsEl = null;
  let windowLayerEl = null;
  let dockEl = null;
  let clockEl = null;

  function getWorkspaceRect() {
    const vw = window.innerWidth;
    const vh = window.innerHeight;
    return {
      left: 0,
      top: TOP_BAR_HEIGHT,
      width: Math.max(240, vw),
      height: Math.max(180, vh - TOP_BAR_HEIGHT - DOCK_CLEARANCE)
    };
  }

  function clampBounds(bounds, app) {
    const ws = getWorkspaceRect();
    const minW = Math.min(app ? app.minWidth : DEFAULT_MIN_WIDTH, ws.width);
    const minH = Math.min(app ? app.minHeight : DEFAULT_MIN_HEIGHT, ws.height);

    const width = Math.round(Math.max(minW, Math.min(bounds.width, ws.width)));
    const height = Math.round(Math.max(minH, Math.min(bounds.height, ws.height)));

    const maxLeft = Math.max(0, ws.width - width);
    const maxTop = Math.max(TOP_BAR_HEIGHT, TOP_BAR_HEIGHT + ws.height - height);

    const left = Math.round(Math.max(0, Math.min(bounds.left, maxLeft)));
    const top = Math.round(Math.max(TOP_BAR_HEIGHT, Math.min(bounds.top, maxTop)));

    return { left, top, width, height };
  }

  function computeInitialBounds(app) {
    const ws = getWorkspaceRect();
    const width = Math.min(app.defaultWidth, Math.max(Math.min(app.minWidth, ws.width), ws.width - 32));
    const height = Math.min(app.defaultHeight, Math.max(Math.min(app.minHeight, ws.height), ws.height - 24));

    const baseLeft = ws.width - width >= 140 ? 124 : Math.max(8, Math.floor((ws.width - width) / 2));
    const baseTop = TOP_BAR_HEIGHT + 16;

    const availX = Math.max(0, ws.width - width - baseLeft - 12);
    const availY = Math.max(0, TOP_BAR_HEIGHT + ws.height - height - baseTop - 8);

    const maxStepsX = Math.floor(availX / CASCADE_STEP_X);
    const maxStepsY = Math.floor(availY / CASCADE_STEP_Y);
    const maxSteps = Math.max(0, Math.min(maxStepsX, maxStepsY, 6));

    const step = maxSteps > 0 ? cascadeIndex % (maxSteps + 1) : 0;
    cascadeIndex += 1;

    return clampBounds(
      {
        left: baseLeft + step * CASCADE_STEP_X,
        top: baseTop + step * CASCADE_STEP_Y,
        width: width,
        height: height
      },
      app
    );
  }

  function applyWindowBounds(winState, bounds) {
    winState.bounds = {
      left: Math.round(bounds.left),
      top: Math.round(bounds.top),
      width: Math.round(bounds.width),
      height: Math.round(bounds.height)
    };
    const el = winState.el;
    el.style.left = winState.bounds.left + 'px';
    el.style.top = winState.bounds.top + 'px';
    el.style.width = winState.bounds.width + 'px';
    el.style.height = winState.bounds.height + 'px';
  }

  function renderDefaultPlaceholder(app) {
    return (
      '<div class="app-placeholder">' +
        '<div class="app-placeholder-header">' +
          '<div class="app-placeholder-icon">' + app.icon + '</div>' +
          '<div>' +
            '<h2 class="app-placeholder-title">' + escapeHtml(app.name) + '</h2>' +
            '<p class="app-placeholder-purpose">' + escapeHtml(app.purpose) + '</p>' +
          '</div>' +
        '</div>' +
        '<div class="app-placeholder-status">' +
          '<span class="app-status-badge"><span class="app-status-dot"></span>Module ready</span>' +
          '<span>SENTINEL-WM // ' + escapeHtml(app.id.toUpperCase()) + '</span>' +
        '</div>' +
      '</div>'
    );
  }

  function createWindowApi(app, winEl) {
    return {
      appId: app.id,
      close: () => wm.close(app.id),
      minimize: () => wm.minimize(app.id),
      toggleMaximize: () => wm.toggleMaximize(app.id),
      focus: () => wm.focus(app.id),
      setTitle: (newTitle) => {
        const titleNode = winEl.querySelector('.window-title-text');
        if (titleNode) titleNode.textContent = newTitle;
      }
    };
  }

  function mountAppContent(app, winEl) {
    const bodyEl = winEl.querySelector('.window-body');
    if (!bodyEl) return;
    bodyEl.innerHTML = '';
    const winApi = createWindowApi(app, winEl);
    if (app.render) {
      const result = app.render(bodyEl, winApi);
      if (typeof result === 'string') {
        bodyEl.innerHTML = result;
      }
    } else {
      bodyEl.innerHTML = renderDefaultPlaceholder(app);
    }
  }

  function focusTopRemainingWindow(excludeAppId) {
    let best = null;
    windows.forEach((win) => {
      if (win.appId === excludeAppId || win.minimized) return;
      if (!best || win.zIndex > best.zIndex) {
        best = win;
      }
    });

    if (best) {
      wm.focus(best.appId);
    } else {
      focusedAppId = null;
      syncDockState();
    }
  }

  function attachDragHandlers(winState, titlebarEl, app) {
    titlebarEl.addEventListener('pointerdown', (e) => {
      if (e.button !== 0) return;
      if (e.target.closest('.window-controls')) return;

      wm.focus(winState.appId);

      const startX = e.clientX;
      const startY = e.clientY;
      let startLeft = winState.bounds.left;
      let startTop = winState.bounds.top;
      let hasMoved = false;
      let startedDocked = winState.maximized || Boolean(winState.snapped);

      titlebarEl.setPointerCapture(e.pointerId);

      function onPointerMove(moveEvent) {
        const dx = moveEvent.clientX - startX;
        const dy = moveEvent.clientY - startY;

        if (!hasMoved && Math.abs(dx) < 3 && Math.abs(dy) < 3) {
          return;
        }

        if (!hasMoved) {
          hasMoved = true;
          winState.el.classList.add('is-interacting');

          if (startedDocked && winState.restoreBounds) {
            const restoredW = winState.restoreBounds.width;
            const restoredH = winState.restoreBounds.height;
            const ratioX = Math.max(0.1, Math.min(0.9, (startX - winState.bounds.left) / Math.max(1, winState.bounds.width)));
            const newLeft = moveEvent.clientX - restoredW * ratioX;
            const newTop = TOP_BAR_HEIGHT;

            winState.maximized = false;
            winState.snapped = null;
            winState.el.classList.remove('is-maximized', 'is-snapped');
            updateMaximizeButton(winState);
            updateSnapButtons(winState);

            const clamped = clampBounds(
              { left: newLeft, top: newTop, width: restoredW, height: restoredH },
              app
            );
            applyWindowBounds(winState, clamped);

            startLeft = clamped.left - dx;
            startTop = clamped.top - dy;
            startedDocked = false;
          }
        }

        const clamped = clampBounds(
          {
            left: startLeft + dx,
            top: startTop + dy,
            width: winState.bounds.width,
            height: winState.bounds.height
          },
          app
        );
        applyWindowBounds(winState, clamped);
      }

      function onPointerUp(upEvent) {
        if (titlebarEl.hasPointerCapture(upEvent.pointerId)) {
          titlebarEl.releasePointerCapture(upEvent.pointerId);
        }
        winState.el.classList.remove('is-interacting');
        titlebarEl.removeEventListener('pointermove', onPointerMove);
        titlebarEl.removeEventListener('pointerup', onPointerUp);
        titlebarEl.removeEventListener('pointercancel', onPointerUp);
      }

      titlebarEl.addEventListener('pointermove', onPointerMove);
      titlebarEl.addEventListener('pointerup', onPointerUp);
      titlebarEl.addEventListener('pointercancel', onPointerUp);
    });

    titlebarEl.addEventListener('dblclick', (e) => {
      if (e.target.closest('.window-controls')) return;
      wm.toggleMaximize(winState.appId);
    });
  }

  function attachResizeHandlers(winState, handleEl, app) {
    handleEl.addEventListener('pointerdown', (e) => {
      if (e.button !== 0 || winState.maximized) return;
      e.stopPropagation();

      wm.focus(winState.appId);

      const startX = e.clientX;
      const startY = e.clientY;
      const startW = winState.bounds.width;
      const startH = winState.bounds.height;
      const left = winState.bounds.left;
      const top = winState.bounds.top;

      winState.el.classList.add('is-interacting');
      handleEl.setPointerCapture(e.pointerId);

      function onPointerMove(moveEvent) {
        const dx = moveEvent.clientX - startX;
        const dy = moveEvent.clientY - startY;

        const ws = getWorkspaceRect();
        const maxW = Math.max(Math.min(app.minWidth, ws.width), ws.width - left);
        const maxH = Math.max(Math.min(app.minHeight, ws.height), TOP_BAR_HEIGHT + ws.height - top);

        const minW = Math.min(app.minWidth, maxW);
        const minH = Math.min(app.minHeight, maxH);

        const nextW = Math.max(minW, Math.min(startW + dx, maxW));
        const nextH = Math.max(minH, Math.min(startH + dy, maxH));

        applyWindowBounds(
          winState,
          clampBounds({ left: left, top: top, width: nextW, height: nextH }, app)
        );
      }

      function onPointerUp(upEvent) {
        if (handleEl.hasPointerCapture(upEvent.pointerId)) {
          handleEl.releasePointerCapture(upEvent.pointerId);
        }
        winState.el.classList.remove('is-interacting');
        handleEl.removeEventListener('pointermove', onPointerMove);
        handleEl.removeEventListener('pointerup', onPointerUp);
        handleEl.removeEventListener('pointercancel', onPointerUp);
      }

      handleEl.addEventListener('pointermove', onPointerMove);
      handleEl.addEventListener('pointerup', onPointerUp);
      handleEl.addEventListener('pointercancel', onPointerUp);
    });
  }

  function updateMaximizeButton(winState) {
    const btn = winState.el.querySelector('.btn-maximize');
    if (!btn) return;
    if (winState.maximized) {
      btn.innerHTML = CHROME_ICONS.restore;
      btn.title = 'Restore';
      btn.setAttribute('aria-label', 'Restore window');
    } else {
      btn.innerHTML = CHROME_ICONS.maximize;
      btn.title = 'Maximize';
      btn.setAttribute('aria-label', 'Maximize window');
    }
  }

  function updateSnapButtons(winState) {
    const leftBtn = winState.el.querySelector('.btn-snap-left');
    const rightBtn = winState.el.querySelector('.btn-snap-right');
    if (leftBtn) leftBtn.classList.toggle('is-active', winState.snapped === 'left');
    if (rightBtn) rightBtn.classList.toggle('is-active', winState.snapped === 'right');
  }

  function getSnapRect(side) {
    const ws = getWorkspaceRect();
    const halfW = Math.floor(ws.width / 2);
    if (side === 'right') {
      return {
        left: halfW,
        top: ws.top,
        width: ws.width - halfW,
        height: ws.height
      };
    }
    return {
      left: 0,
      top: ws.top,
      width: halfW,
      height: ws.height
    };
  }

  const wm = {
    open(appId) {
      const app = getApp(appId);
      if (!app) {
        console.warn('[CTIOS.wm] Unknown app id:', appId);
        return null;
      }

      const existing = windows.get(appId);
      if (existing) {
        if (existing.minimized) {
          this.restore(appId);
        } else {
          this.focus(appId);
        }
        return existing;
      }

      const bounds = computeInitialBounds(app);

      const winEl = document.createElement('section');
      winEl.className = 'os-window is-opening';
      winEl.id = 'window-' + app.id;
      winEl.dataset.appId = app.id;
      winEl.setAttribute('role', 'dialog');
      winEl.setAttribute('aria-label', app.name);

      winEl.innerHTML =
        '<div class="window-titlebar">' +
          '<div class="window-title-group">' +
            '<span class="window-title-icon" aria-hidden="true">' + app.icon + '</span>' +
            '<span class="window-title-text">' + escapeHtml(app.name) + '</span>' +
            '<span class="window-title-tag">// ' + escapeHtml(app.id) + '</span>' +
          '</div>' +
          '<div class="window-controls">' +
            '<button type="button" class="window-ctrl-btn btn-snap-left" title="Snap Left Half" aria-label="Snap window to left half">' + CHROME_ICONS.snapLeft + '</button>' +
            '<button type="button" class="window-ctrl-btn btn-snap-right" title="Snap Right Half" aria-label="Snap window to right half">' + CHROME_ICONS.snapRight + '</button>' +
            '<button type="button" class="window-ctrl-btn btn-minimize" title="Minimize" aria-label="Minimize window">' + CHROME_ICONS.minimize + '</button>' +
            '<button type="button" class="window-ctrl-btn btn-maximize" title="Maximize" aria-label="Maximize window">' + CHROME_ICONS.maximize + '</button>' +
            '<button type="button" class="window-ctrl-btn btn-close" title="Close" aria-label="Close window">' + CHROME_ICONS.close + '</button>' +
          '</div>' +
        '</div>' +
        '<div class="window-body"></div>' +
        '<div class="window-resize-handle" title="Resize" aria-hidden="true">' + CHROME_ICONS.resizeGrip + '</div>';

      const winState = {
        appId: app.id,
        el: winEl,
        bounds: bounds,
        restoreBounds: null,
        minimized: false,
        maximized: false,
        snapped: null,
        zIndex: ++topZIndex
      };

      applyWindowBounds(winState, bounds);
      winEl.style.zIndex = String(winState.zIndex);

      mountAppContent(app, winEl);

      winEl.addEventListener(
        'pointerdown',
        () => {
          if (focusedAppId !== app.id) {
            wm.focus(app.id);
          }
        },
        true
      );

      winEl.querySelector('.btn-snap-left').addEventListener('click', (e) => {
        e.stopPropagation();
        wm.snapWindow(app.id, 'left');
      });

      winEl.querySelector('.btn-snap-right').addEventListener('click', (e) => {
        e.stopPropagation();
        wm.snapWindow(app.id, 'right');
      });

      winEl.querySelector('.btn-minimize').addEventListener('click', (e) => {
        e.stopPropagation();
        wm.minimize(app.id);
      });

      winEl.querySelector('.btn-maximize').addEventListener('click', (e) => {
        e.stopPropagation();
        wm.toggleMaximize(app.id);
      });

      winEl.querySelector('.btn-close').addEventListener('click', (e) => {
        e.stopPropagation();
        wm.close(app.id);
      });

      attachDragHandlers(winState, winEl.querySelector('.window-titlebar'), app);
      attachResizeHandlers(winState, winEl.querySelector('.window-resize-handle'), app);

      windows.set(app.id, winState);
      windowLayerEl.appendChild(winEl);

      requestAnimationFrame(() => {
        winEl.classList.remove('is-opening');
      });

      this.focus(app.id);
      bus.emit('window:opened', { appId: app.id });
      return winState;
    },

    resetLayout() {
      hidePivotMenu();
      cascadeIndex = 0;

      const openList = Array.from(windows.values()).sort((a, b) => a.zIndex - b.zIndex);
      if (openList.length === 0) return;

      openList.forEach((winState) => {
        const app = getApp(winState.appId);
        if (!app) return;
        winState.minimized = false;
        winState.maximized = false;
        winState.snapped = null;
        winState.restoreBounds = null;
        winState.el.classList.remove('is-minimized', 'is-maximized', 'is-snapped');
        updateMaximizeButton(winState);
        updateSnapButtons(winState);

        const freshBounds = computeInitialBounds(app);
        applyWindowBounds(winState, freshBounds);
      });

      const topWin = openList[openList.length - 1];
      if (topWin) {
        this.focus(topWin.appId);
      }
      syncDockState();
      bus.emit('layout:reset', { count: openList.length });
    },

    reRenderAll() {
      windows.forEach((winState, appId) => {
        const app = getApp(appId);
        if (!app) return;
        if (app.onClose) {
          try {
            app.onClose();
          } catch (err) {
            console.error('[CTIOS.wm] Error in onClose during reRender for "' + appId + '":', err);
          }
        }
        mountAppContent(app, winState.el);
      });
    },

    close(appId) {
      const winState = windows.get(appId);
      if (!winState) return;

      const app = getApp(appId);
      if (app && app.onClose) {
        try {
          app.onClose();
        } catch (err) {
          console.error('[CTIOS.wm] Error in onClose for "' + appId + '":', err);
        }
      }

      const wasFocused = focusedAppId === appId;
      winState.el.remove();
      windows.delete(appId);

      if (wasFocused) {
        focusTopRemainingWindow(appId);
      } else {
        syncDockState();
      }

      bus.emit('window:closed', { appId: appId });
    },

    closeAll() {
      const openIds = Array.from(windows.keys());
      openIds.forEach((appId) => {
        this.close(appId);
      });
      cascadeIndex = 0;
      focusedAppId = null;
      syncDockState();
    },

    minimize(appId) {
      const winState = windows.get(appId);
      if (!winState || winState.minimized) return;

      winState.minimized = true;
      winState.el.classList.add('is-minimized');
      winState.el.classList.remove('is-focused');

      if (focusedAppId === appId) {
        focusTopRemainingWindow(appId);
      } else {
        syncDockState();
      }

      bus.emit('window:minimized', { appId: appId });
    },

    restore(appId) {
      const winState = windows.get(appId);
      if (!winState) return;

      winState.minimized = false;
      winState.el.classList.remove('is-minimized');
      if (winState.maximized) {
        applyWindowBounds(winState, getWorkspaceRect());
      } else {
        applyWindowBounds(winState, clampBounds(winState.bounds, getApp(appId)));
      }
      this.focus(appId);
      bus.emit('window:restored', { appId: appId });
    },

    toggleMaximize(appId) {
      const winState = windows.get(appId);
      if (!winState) return;

      if (winState.minimized) {
        this.restore(appId);
      }

      if (!winState.maximized) {
        if (!winState.snapped) {
          winState.restoreBounds = Object.assign({}, winState.bounds);
        }
        winState.snapped = null;
        winState.el.classList.remove('is-snapped');
        updateSnapButtons(winState);
        winState.maximized = true;
        winState.el.classList.add('is-maximized');
        applyWindowBounds(winState, getWorkspaceRect());
        updateMaximizeButton(winState);
        this.focus(appId);
        bus.emit('window:maximized', { appId: appId });
      } else {
        winState.maximized = false;
        winState.el.classList.remove('is-maximized');
        const app = getApp(appId);
        const target = winState.restoreBounds || computeInitialBounds(app);
        applyWindowBounds(winState, clampBounds(target, app));
        updateMaximizeButton(winState);
        this.focus(appId);
        bus.emit('window:unmaximized', { appId: appId });
      }
    },

    snapWindow(appId, side) {
      const winState = windows.get(appId);
      if (!winState || (side !== 'left' && side !== 'right')) return;

      if (winState.minimized) {
        this.restore(appId);
      }

      const app = getApp(appId);
      if (winState.snapped === side) {
        // Toggle off snap -> restore previous bounds
        winState.snapped = null;
        winState.el.classList.remove('is-snapped');
        const target = winState.restoreBounds || computeInitialBounds(app);
        applyWindowBounds(winState, clampBounds(target, app));
        updateSnapButtons(winState);
        this.focus(appId);
        bus.emit('window:snapped', { appId: appId, side: null });
        return;
      }

      if (!winState.maximized && !winState.snapped) {
        winState.restoreBounds = Object.assign({}, winState.bounds);
      }
      winState.maximized = false;
      winState.el.classList.remove('is-maximized');
      updateMaximizeButton(winState);

      winState.snapped = side;
      winState.el.classList.add('is-snapped');
      applyWindowBounds(winState, getSnapRect(side));
      updateSnapButtons(winState);
      this.focus(appId);
      bus.emit('window:snapped', { appId: appId, side: side });
    },

    focus(appId) {
      const winState = windows.get(appId);
      if (!winState) return;

      if (winState.minimized) {
        this.restore(appId);
        return;
      }

      windows.forEach((other) => {
        other.el.classList.remove('is-focused');
      });

      winState.zIndex = ++topZIndex;
      winState.el.style.zIndex = String(winState.zIndex);
      winState.el.classList.add('is-focused');
      focusedAppId = appId;

      if (appBadges.has(appId)) {
        setAppBadge(appId, 0);
      }

      syncDockState();
      bus.emit('window:focused', { appId: appId });
    },

    handleDockClick(appId) {
      const winState = windows.get(appId);
      if (!winState) {
        this.open(appId);
      } else if (winState.minimized) {
        this.restore(appId);
      } else if (focusedAppId !== appId) {
        this.focus(appId);
      } else {
        this.minimize(appId);
      }
    },

    getWindow(appId) {
      return windows.get(appId) || null;
    },

    getAllWindows() {
      return Array.from(windows.values());
    },

    getFocusedAppId() {
      return focusedAppId;
    },

    isOpen(appId) {
      return windows.has(appId);
    },

    minimizeAll() {
      windows.forEach((winState, appId) => {
        if (!winState.minimized) {
          this.minimize(appId);
        }
      });
    }
  };

  /* ------------------------------------------------------------------------
     Desktop Icons (Grid-Snapped, Draggable, Multi-Select & Persisted),
     Rubber-Band Marquee Selection & Desktop Right-Click Context Menu
     ------------------------------------------------------------------------ */
  let desktopIconPositions = {};
  let activeDesktopMenuEl = null;
  let suppressDesktopIconClickUntil = 0;

  function loadSavedIconPositions() {
    return safeStorageGetJson(ICON_POSITIONS_STORAGE_KEY, {});
  }

  function saveIconPositions() {
    safeStorageSetJson(ICON_POSITIONS_STORAGE_KEY, desktopIconPositions);
  }

  function clearSavedIconPositions() {
    desktopIconPositions = {};
    try {
      global.localStorage.removeItem(ICON_POSITIONS_STORAGE_KEY);
    } catch (_) {
      safeStorageSet(ICON_POSITIONS_STORAGE_KEY, '{}');
    }
  }

  function getDesktopIconAreaSize() {
    const ws = getWorkspaceRect();
    return {
      width: Math.max(ICON_CELL_W + ICON_GRID_OFFSET_X, ws.width),
      height: Math.max(ICON_CELL_H + ICON_GRID_OFFSET_Y, ws.height)
    };
  }

  function getDesktopGridLimits() {
    const area = getDesktopIconAreaSize();
    const maxCols = Math.max(1, Math.floor((area.width - ICON_GRID_OFFSET_X) / ICON_CELL_W));
    const maxRows = Math.max(1, Math.floor((area.height - ICON_GRID_OFFSET_Y) / ICON_CELL_H));
    const maxX = Math.max(ICON_GRID_OFFSET_X, area.width - ICON_W - 8);
    const maxY = Math.max(ICON_GRID_OFFSET_Y, area.height - ICON_H - 8);
    return { maxCols: maxCols, maxRows: maxRows, maxX: maxX, maxY: maxY };
  }

  function gridCellToXY(col, row) {
    return {
      x: ICON_GRID_OFFSET_X + col * ICON_CELL_W,
      y: ICON_GRID_OFFSET_Y + row * ICON_CELL_H
    };
  }

  function cellKey(col, row) {
    return col + ':' + row;
  }

  function snapXYToNearestFreeCell(rawX, rawY, occupiedSet) {
    const lim = getDesktopGridLimits();
    const baseCol = Math.max(
      0,
      Math.min(lim.maxCols - 1, Math.round((rawX - ICON_GRID_OFFSET_X) / ICON_CELL_W))
    );
    const baseRow = Math.max(
      0,
      Math.min(lim.maxRows - 1, Math.round((rawY - ICON_GRID_OFFSET_Y) / ICON_CELL_H))
    );

    if (!occupiedSet.has(cellKey(baseCol, baseRow))) {
      occupiedSet.add(cellKey(baseCol, baseRow));
      return gridCellToXY(baseCol, baseRow);
    }

    // Spiral search for nearest unoccupied grid cell
    const maxRadius = Math.max(lim.maxCols, lim.maxRows);
    for (let r = 1; r <= maxRadius; r += 1) {
      for (let dc = -r; dc <= r; dc += 1) {
        for (let dr = -r; dr <= r; dr += 1) {
          if (Math.abs(dc) !== r && Math.abs(dr) !== r) continue;
          const c = baseCol + dc;
          const row = baseRow + dr;
          if (c < 0 || c >= lim.maxCols || row < 0 || row >= lim.maxRows) continue;
          const key = cellKey(c, row);
          if (!occupiedSet.has(key)) {
            occupiedSet.add(key);
            return gridCellToXY(c, row);
          }
        }
      }
    }

    return gridCellToXY(baseCol, baseRow);
  }

  function computeDefaultIconPositionMap(apps) {
    const lim = getDesktopGridLimits();
    const result = {};
    apps.forEach((app, idx) => {
      const col = Math.floor(idx / lim.maxRows);
      const row = idx % lim.maxRows;
      const clampedCol = Math.min(col, lim.maxCols - 1);
      result[app.id] = gridCellToXY(clampedCol, row);
    });
    return result;
  }

  function applyDesktopIconPositionsToDom() {
    if (!desktopIconsEl) return;
    desktopIconsEl.querySelectorAll('.desktop-icon').forEach((btn) => {
      const pos = desktopIconPositions[btn.dataset.appId];
      if (pos) {
        btn.style.left = Math.round(pos.x) + 'px';
        btn.style.top = Math.round(pos.y) + 'px';
      }
    });
  }

  function clampAllDesktopIconsToViewport() {
    if (!desktopIconsEl) return;
    const apps = getAllApps();
    const occupied = new Set();
    let changed = false;
    const lim = getDesktopGridLimits();

    apps.forEach((app) => {
      const cur = desktopIconPositions[app.id];
      if (!cur) return;
      const outOfBounds =
        cur.x < 4 || cur.y < 4 || cur.x > lim.maxX || cur.y > lim.maxY;
      if (outOfBounds) {
        desktopIconPositions[app.id] = snapXYToNearestFreeCell(cur.x, cur.y, occupied);
        changed = true;
      } else {
        const c = Math.max(0, Math.round((cur.x - ICON_GRID_OFFSET_X) / ICON_CELL_W));
        const r = Math.max(0, Math.round((cur.y - ICON_GRID_OFFSET_Y) / ICON_CELL_H));
        occupied.add(cellKey(c, r));
      }
    });

    if (changed) {
      applyDesktopIconPositionsToDom();
    }
  }

  function autoArrangeDesktopIcons() {
    clearSavedIconPositions();
    desktopIconPositions = computeDefaultIconPositionMap(getAllApps());
    applyDesktopIconPositionsToDom();
    clearDesktopIconSelection();
  }

  function setDesktopIconSelected(btn, selected) {
    if (!btn) return;
    btn.classList.toggle('selected', Boolean(selected));
    btn.classList.toggle('is-selected', Boolean(selected));
  }

  function clearDesktopIconSelection() {
    if (!desktopIconsEl) return;
    desktopIconsEl.querySelectorAll('.desktop-icon.selected, .desktop-icon.is-selected').forEach((btn) => {
      btn.classList.remove('selected', 'is-selected');
    });
  }

  function getSelectedDesktopIconIds() {
    if (!desktopIconsEl) return [];
    return Array.from(desktopIconsEl.querySelectorAll('.desktop-icon.selected')).map(
      (btn) => btn.dataset.appId
    );
  }

  function isEditableElement(el) {
    if (!el) return false;
    const tag = el.tagName ? el.tagName.toLowerCase() : '';
    return tag === 'input' || tag === 'textarea' || tag === 'select' || Boolean(el.isContentEditable);
  }

  function hideDesktopContextMenu() {
    if (activeDesktopMenuEl) {
      activeDesktopMenuEl.remove();
      activeDesktopMenuEl = null;
    }
  }

  function showDesktopContextMenu(clientX, clientY) {
    hideDesktopContextMenu();
    hidePivotMenu();

    const menu = document.createElement('div');
    menu.className = 'desktop-context-menu';
    menu.setAttribute('role', 'menu');
    menu.setAttribute('aria-label', 'Desktop Workspace Menu');

    const actions = [
      {
        label: 'Auto-Arrange Icons',
        kbd: 'Grid',
        run: () => autoArrangeDesktopIcons()
      },
      {
        label: 'Reset Window Layout',
        kbd: 'Cascade',
        run: () => wm.resetLayout()
      },
      { sep: true },
      {
        label: 'Open Command Palette',
        kbd: 'Ctrl+K',
        run: () => openCommandPalette()
      },
      {
        label: 'Toggle Hardcore Mode',
        kbd: hardcoreMode ? 'ON' : 'OFF',
        kbdClass: hardcoreMode ? 'is-hc-on' : '',
        run: () => toggleHardcoreMode()
      },
      { sep: true },
      {
        label: 'Minimize All Windows',
        kbd: 'Desktop',
        run: () => wm.minimizeAll()
      }
    ];

    const head = document.createElement('div');
    head.className = 'desktop-context-head';
    head.textContent = 'DESKTOP // WORKSPACE';
    menu.appendChild(head);

    actions.forEach((act) => {
      if (act.sep) {
        const sep = document.createElement('div');
        sep.className = 'desktop-context-sep';
        menu.appendChild(sep);
        return;
      }
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'desktop-context-item';
      btn.setAttribute('role', 'menuitem');
      btn.innerHTML =
        '<span>' + escapeHtml(act.label) + '</span>' +
        '<span class="desktop-context-kbd' + (act.kbdClass ? ' ' + act.kbdClass : '') + '">' +
          escapeHtml(act.kbd) +
        '</span>';
      btn.addEventListener('click', (ev) => {
        ev.stopPropagation();
        hideDesktopContextMenu();
        act.run();
      });
      menu.appendChild(btn);
    });

    menu.style.left = '-9999px';
    menu.style.top = '-9999px';
    document.body.appendChild(menu);

    const rect = menu.getBoundingClientRect();
    const left = Math.max(8, Math.min(clientX, window.innerWidth - rect.width - 8));
    const top = Math.max(TOP_BAR_HEIGHT + 4, Math.min(clientY, window.innerHeight - rect.height - 8));
    menu.style.left = Math.round(left) + 'px';
    menu.style.top = Math.round(top) + 'px';

    activeDesktopMenuEl = menu;
  }

  function renderDesktopIcons() {
    if (!desktopIconsEl) return;
    desktopIconsEl.innerHTML = '';

    const apps = getAllApps();
    const defaults = computeDefaultIconPositionMap(apps);
    const saved = loadSavedIconPositions();
    const occupied = new Set();

    desktopIconPositions = {};
    apps.forEach((app) => {
      const s = saved[app.id];
      if (s && typeof s.x === 'number' && typeof s.y === 'number') {
        desktopIconPositions[app.id] = snapXYToNearestFreeCell(s.x, s.y, occupied);
      } else {
        const def = defaults[app.id];
        desktopIconPositions[app.id] = snapXYToNearestFreeCell(def.x, def.y, occupied);
      }
    });

    apps.forEach((app) => {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'desktop-icon';
      btn.dataset.appId = app.id;
      btn.title = app.name + ' — ' + app.purpose;
      btn.innerHTML =
        '<span class="desktop-icon-glyph" aria-hidden="true">' + app.icon + '</span>' +
        '<span class="desktop-icon-label">' + escapeHtml(app.shortName) + '</span>';

      const pos = desktopIconPositions[app.id];
      btn.style.left = Math.round(pos.x) + 'px';
      btn.style.top = Math.round(pos.y) + 'px';

      btn.addEventListener('pointerdown', (e) => {
        if (e.button !== 0) return;
        e.stopPropagation();
        hideDesktopContextMenu();
        hidePivotMenu();

        if (e.ctrlKey || e.metaKey) {
          const isNowSelected = !btn.classList.contains('selected');
          setDesktopIconSelected(btn, isNowSelected);
          suppressDesktopIconClickUntil = Date.now() + 300;
          return;
        }

        if (!btn.classList.contains('selected')) {
          clearDesktopIconSelection();
          setDesktopIconSelected(btn, true);
        }

        const startX = e.clientX;
        const startY = e.clientY;
        const selectedIds = getSelectedDesktopIconIds();
        const movingIds = selectedIds.length > 0 ? selectedIds : [app.id];
        const movingEntries = movingIds
          .map((id) => {
            const el = desktopIconsEl.querySelector('.desktop-icon[data-app-id="' + id + '"]');
            const p = desktopIconPositions[id];
            return el && p ? { id: id, el: el, origX: p.x, origY: p.y } : null;
          })
          .filter(Boolean);

        let isDragging = false;
        const lim = getDesktopGridLimits();

        const onPointerMove = (moveEv) => {
          const dx = moveEv.clientX - startX;
          const dy = moveEv.clientY - startY;

          if (!isDragging && Math.hypot(dx, dy) >= ICON_DRAG_THRESHOLD) {
            isDragging = true;
            movingEntries.forEach((entry) => entry.el.classList.add('is-dragging'));
          }
          if (!isDragging) return;

          movingEntries.forEach((entry) => {
            const nx = Math.max(4, Math.min(lim.maxX, entry.origX + dx));
            const ny = Math.max(4, Math.min(lim.maxY, entry.origY + dy));
            entry.el.style.left = Math.round(nx) + 'px';
            entry.el.style.top = Math.round(ny) + 'px';
          });
        };

        const finishDrag = (endEv) => {
          window.removeEventListener('pointermove', onPointerMove);
          window.removeEventListener('pointerup', finishDrag);
          window.removeEventListener('pointercancel', finishDrag);

          if (!isDragging) return;

          suppressDesktopIconClickUntil = Date.now() + 260;
          const dx = endEv.clientX - startX;
          const dy = endEv.clientY - startY;
          const movingSet = new Set(movingEntries.map((m) => m.id));
          const occ = new Set();

          // Mark cells of stationary icons as occupied
          Object.keys(desktopIconPositions).forEach((id) => {
            if (movingSet.has(id)) return;
            const p = desktopIconPositions[id];
            const c = Math.max(0, Math.round((p.x - ICON_GRID_OFFSET_X) / ICON_CELL_W));
            const r = Math.max(0, Math.round((p.y - ICON_GRID_OFFSET_Y) / ICON_CELL_H));
            occ.add(cellKey(c, r));
          });

          movingEntries.forEach((entry) => {
            entry.el.classList.remove('is-dragging');
            const snapped = snapXYToNearestFreeCell(entry.origX + dx, entry.origY + dy, occ);
            desktopIconPositions[entry.id] = snapped;
            entry.el.style.left = Math.round(snapped.x) + 'px';
            entry.el.style.top = Math.round(snapped.y) + 'px';
          });

          saveIconPositions();
        };

        window.addEventListener('pointermove', onPointerMove);
        window.addEventListener('pointerup', finishDrag);
        window.addEventListener('pointercancel', finishDrag);
      });

      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        if (Date.now() < suppressDesktopIconClickUntil) return;
        if (e.ctrlKey || e.metaKey) return;
        clearDesktopIconSelection();
        setDesktopIconSelected(btn, true);
        wm.open(app.id);
      });

      desktopIconsEl.appendChild(btn);
    });

    syncBadges();
  }

  function isEmptyDesktopTarget(target) {
    if (!target || !desktopEl) return false;
    if (
      target.closest('.os-window') ||
      target.closest('.topbar') ||
      target.closest('.dock-container') ||
      target.closest('.desktop-icon') ||
      target.closest('.desktop-context-menu') ||
      target.closest('.ioc-pivot-menu') ||
      target.closest('.cmd-palette-backdrop') ||
      target.closest('.os-toast-container')
    ) {
      return false;
    }
    return target === desktopEl || target === windowLayerEl || target === desktopIconsEl || desktopEl.contains(target);
  }

  function setupDesktopInteractions() {
    if (!desktopEl) return;

    // 1. Marquee / Rubber-Band Selection on empty desktop wallpaper
    desktopEl.addEventListener('pointerdown', (e) => {
      if (e.button !== 0) return;
      if (!isEmptyDesktopTarget(e.target)) return;

      hideDesktopContextMenu();
      hidePivotMenu();

      // Blur focused inputs inside background windows so Enter/Escape operate on desktop selection
      if (document.activeElement && document.activeElement !== document.body && typeof document.activeElement.blur === 'function') {
        document.activeElement.blur();
      }

      if (!e.ctrlKey && !e.metaKey && !e.shiftKey) {
        clearDesktopIconSelection();
      }

      const startX = e.clientX;
      const startY = e.clientY;
      let marqueeEl = null;
      let active = false;

      const onMove = (moveEv) => {
        const dx = moveEv.clientX - startX;
        const dy = moveEv.clientY - startY;

        if (!active && Math.hypot(dx, dy) >= 4) {
          active = true;
          marqueeEl = document.createElement('div');
          marqueeEl.className = 'desktop-marquee';
          marqueeEl.setAttribute('aria-hidden', 'true');
          document.body.appendChild(marqueeEl);
        }
        if (!active || !marqueeEl) return;

        const minY = TOP_BAR_HEIGHT;
        const maxY = Math.max(minY, window.innerHeight - DOCK_CLEARANCE);
        const curX = Math.max(0, Math.min(window.innerWidth, moveEv.clientX));
        const curY = Math.max(minY, Math.min(maxY, moveEv.clientY));
        const clampedStartY = Math.max(minY, Math.min(maxY, startY));

        const left = Math.min(startX, curX);
        const top = Math.min(clampedStartY, curY);
        const right = Math.max(startX, curX);
        const bottom = Math.max(clampedStartY, curY);

        marqueeEl.style.left = Math.round(left) + 'px';
        marqueeEl.style.top = Math.round(top) + 'px';
        marqueeEl.style.width = Math.max(1, Math.round(right - left)) + 'px';
        marqueeEl.style.height = Math.max(1, Math.round(bottom - top)) + 'px';

        if (desktopIconsEl) {
          desktopIconsEl.querySelectorAll('.desktop-icon').forEach((iconBtn) => {
            const r = iconBtn.getBoundingClientRect();
            const intersects =
              r.left < right && r.right > left && r.top < bottom && r.bottom > top;
            setDesktopIconSelected(iconBtn, intersects);
          });
        }
      };

      const onEnd = () => {
        window.removeEventListener('pointermove', onMove);
        window.removeEventListener('pointerup', onEnd);
        window.removeEventListener('pointercancel', onEnd);
        if (marqueeEl) {
          marqueeEl.remove();
          marqueeEl = null;
        }
      };

      window.addEventListener('pointermove', onMove);
      window.addEventListener('pointerup', onEnd);
      window.addEventListener('pointercancel', onEnd);
    });

    // 2. Desktop Right-Click Context Menu on empty wallpaper
    desktopEl.addEventListener('contextmenu', (e) => {
      if (!isEmptyDesktopTarget(e.target)) return;
      e.preventDefault();
      showDesktopContextMenu(e.clientX, e.clientY);
    });
  }

  function renderDock() {
    if (!dockEl) return;
    dockEl.innerHTML = '';

    getAllApps().forEach((app) => {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'dock-item';
      btn.dataset.appId = app.id;
      btn.setAttribute('aria-label', app.name);
      btn.innerHTML =
        '<span class="dock-tooltip" role="tooltip">' + escapeHtml(app.name) + '</span>' +
        '<span class="dock-icon" aria-hidden="true">' + app.icon + '</span>' +
        '<span class="dock-indicator" aria-hidden="true"></span>';

      btn.addEventListener('click', () => {
        wm.handleDockClick(app.id);
      });

      dockEl.appendChild(btn);
    });

    syncBadges();
  }

  function syncDockState() {
    if (!dockEl) return;

    dockEl.querySelectorAll('.dock-item').forEach((btn) => {
      const appId = btn.dataset.appId;
      const winState = windows.get(appId);

      btn.classList.toggle('is-open', Boolean(winState));
      btn.classList.toggle('is-minimized', Boolean(winState && winState.minimized));
      btn.classList.toggle('is-focused', Boolean(winState && !winState.minimized && focusedAppId === appId));
    });
  }

  /* ------------------------------------------------------------------------
     Top Bar Live Workstation Clock
     ------------------------------------------------------------------------ */
  function pad2(n) {
    return n < 10 ? '0' + n : String(n);
  }

  function updateClock() {
    if (!clockEl) return;
    const now = new Date();
    const datePart =
      now.getFullYear() + '-' + pad2(now.getMonth() + 1) + '-' + pad2(now.getDate());
    const timePart =
      pad2(now.getHours()) + ':' + pad2(now.getMinutes()) + ':' + pad2(now.getSeconds());
    clockEl.textContent = datePart + ' ' + timePart;
    clockEl.setAttribute('datetime', now.toISOString());
  }

  /* ------------------------------------------------------------------------
     Viewport Resize Handling & Initialization
     ------------------------------------------------------------------------ */
  function handleViewportResize() {
    hidePivotMenu();
    hideDesktopContextMenu();
    clampAllDesktopIconsToViewport();
    const ws = getWorkspaceRect();
    windows.forEach((winState) => {
      if (winState.maximized) {
        applyWindowBounds(winState, ws);
      } else if (winState.snapped) {
        applyWindowBounds(winState, getSnapRect(winState.snapped));
      } else {
        applyWindowBounds(winState, clampBounds(winState.bounds, getApp(winState.appId)));
      }
    });
  }

  function init() {
    if (isInitialized) return;

    desktopEl = document.getElementById('desktop');
    desktopIconsEl = document.getElementById('desktop-icons');
    windowLayerEl = document.getElementById('window-layer');
    dockEl = document.getElementById('dock');
    clockEl = document.getElementById('topbar-clock');
    caseSwitcherEl = document.getElementById('case-switcher');
    resetLayoutBtnEl = document.getElementById('topbar-reset-layout');

    renderCaseSwitcher();
    if (caseSwitcherEl) {
      caseSwitcherEl.addEventListener('change', (e) => {
        setActiveCase(e.target.value);
      });
    }

    if (resetLayoutBtnEl) {
      resetLayoutBtnEl.addEventListener('click', () => {
        wm.resetLayout();
      });
    }

    renderDesktopIcons();
    renderDock();
    syncDockState();
    syncBadges();

    updateClock();
    window.setInterval(updateClock, 1000);

    setupDesktopInteractions();

    // Dismiss global pivot & desktop context menus on outside click
    document.addEventListener('pointerdown', (e) => {
      if (activePivotMenuEl && !activePivotMenuEl.contains(e.target)) {
        hidePivotMenu();
      }
      if (activeDesktopMenuEl && !activeDesktopMenuEl.contains(e.target)) {
        hideDesktopContextMenu();
      }
    });

    hardcoreToggleEl = document.getElementById('topbar-hardcore-toggle');
    if (hardcoreToggleEl) {
      hardcoreToggleEl.addEventListener('click', () => toggleHardcoreMode());
    }
    syncHardcoreUi();

    timelinePillEl = document.getElementById('topbar-timeline-pill');
    if (timelinePillEl) {
      timelinePillEl.addEventListener('click', () => openTimelineModal());
    }
    syncTimelinePill();

    const cmdBtn = document.getElementById('topbar-cmd-palette');
    if (cmdBtn) {
      cmdBtn.addEventListener('click', () => openCommandPalette());
    }

    document.addEventListener('keydown', (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        if (activeCmdPaletteEl) {
          closeCommandPalette();
        } else {
          openCommandPalette();
        }
        return;
      }
      if (e.key === 'Escape') {
        if (activeTimelineModalEl) {
          closeTimelineModal();
          return;
        }
        if (activeCmdPaletteEl) {
          closeCommandPalette();
          return;
        }
        if (activeDesktopMenuEl) {
          hideDesktopContextMenu();
          return;
        }
        if (activePivotMenuEl) {
          hidePivotMenu();
          return;
        }
        if (getSelectedDesktopIconIds().length > 0) {
          clearDesktopIconSelection();
        }
        return;
      }
      if (e.key === 'Enter' && !activeCmdPaletteEl && !activeDesktopMenuEl && !activePivotMenuEl) {
        if (isEditableElement(document.activeElement)) return;
        if (document.activeElement && document.activeElement.closest('.os-window')) return;
        const selectedIds = getSelectedDesktopIconIds();
        if (selectedIds.length > 0) {
          e.preventDefault();
          selectedIds.forEach((appId) => wm.open(appId));
          clearDesktopIconSelection();
        }
      }
    });

    window.addEventListener('resize', handleViewportResize);

    isInitialized = true;
    bus.emit('os:ready', { apps: getAllApps(), activeCaseId: activeCaseId });
  }

  /* ------------------------------------------------------------------------
     Command Palette Modal (Ctrl + K / Cmd + K)
     ------------------------------------------------------------------------ */
  let activeCmdPaletteEl = null;

  function closeCommandPalette() {
    if (activeCmdPaletteEl) {
      activeCmdPaletteEl.remove();
      activeCmdPaletteEl = null;
    }
  }

  function buildCommandPaletteItems(queryRaw) {
    const q = String(queryRaw || '').trim();
    const qLower = q.toLowerCase();
    const items = [];

    // 1. Direct IOC / Quick Lookup Actions when user types an indicator or query
    if (q.length >= 3) {
      const looksIpv4 = /^(?:\d{1,3}(?:\.|\[\.\])){3}\d{1,3}$/.test(q);
      const looksHash = /^[a-fA-F0-9]{64}$/.test(q);
      const looksDomain = /[a-zA-Z0-9-]+\.(?:com|net|org|eu|top|xyz|info|io|ru|cz|de|uk|kz|md|ro|sg|ee|bg|rs|dev)/i.test(q);

      if (looksIpv4 || looksHash || looksDomain) {
        items.push({
          title: 'Lookup "' + q + '" in VirusTotal',
          sub: 'Open OSINT Browser -> VirusTotal',
          tag: 'IOC · VT',
          run: () => pivotToBrowser('virustotal', q)
        });
      }
      if (looksIpv4) {
        items.push({
          title: 'Plot "' + q + '" on GeoIP Map',
          sub: 'Open OSINT Browser -> GeoIP Map',
          tag: 'IOC · MAP',
          run: () => pivotToBrowser('geoip', q)
        });
      }
      if (looksHash) {
        items.push({
          title: 'Analyze "' + q.slice(0, 16) + '..." in Malware Sandbox',
          sub: 'Open OSINT Browser -> Malware Sandbox',
          tag: 'IOC · SANDBOX',
          run: () => pivotToBrowser('sandbox', q)
        });
      }
      if (looksIpv4 || looksDomain) {
        items.push({
          title: 'Lookup "' + q + '" in WHOIS / RDAP',
          sub: 'Open OSINT Browser -> WHOIS / RDAP',
          tag: 'IOC · WHOIS',
          run: () => pivotToBrowser('whois', q)
        });
      }
      if (looksIpv4 || looksHash || looksDomain || q.length >= 16) {
        items.push({
          title: 'Send "' + (q.length > 36 ? q.slice(0, 36) + '...' : q) + '" to Decoder',
          sub: 'Open Decoder (CyberChef Lite) with input',
          tag: 'DECODE',
          run: () => sendToDecoder(q)
        });
        items.push({
          title: 'Pin "' + (q.length > 36 ? q.slice(0, 36) + '...' : q) + '" to Intel Graph',
          sub: 'Add entity node to active case graph',
          tag: 'GRAPH',
          run: () => pinToGraph(q, mapIocTypeToGraphEntity(classifyIocToken(q)))
        });
      }
    }

    // 2. Applications
    getAllApps().forEach((app) => {
      const hay = (app.name + ' ' + app.id + ' ' + app.purpose).toLowerCase();
      if (!qLower || hay.indexOf(qLower) !== -1) {
        items.push({
          title: 'Open ' + app.name,
          sub: app.purpose,
          tag: 'APP',
          run: () => wm.open(app.id)
        });
      }
    });

    // 3. Switch Cases
    getAllCases().forEach((c) => {
      const hay = (c.caseId + ' ' + c.title + ' ' + (c.difficulty || '') + ' ' + (c.shortLabel || '')).toLowerCase();
      if (!qLower || hay.indexOf(qLower) !== -1) {
        items.push({
          title: 'Switch Case: ' + c.caseId,
          sub: c.title + ' (' + (c.difficulty || 'Active') + ')' + (c.caseId === activeCaseId ? ' · Current' : ''),
          tag: 'CASE',
          run: () => setActiveCase(c.caseId)
        });
      }
    });

    // 4. Workspace Actions
    const wsActions = [
      {
        title: 'Reset Window Layout',
        sub: 'Restore all open windows to clean default cascade',
        tag: 'ACTION',
        run: () => wm.resetLayout()
      },
      {
        title: 'Snap Focused Window Left',
        sub: 'Dock active window to left 50% of workspace',
        tag: 'ACTION',
        run: () => {
          if (focusedAppId) wm.snapWindow(focusedAppId, 'left');
        }
      },
      {
        title: 'Snap Focused Window Right',
        sub: 'Dock active window to right 50% of workspace',
        tag: 'ACTION',
        run: () => {
          if (focusedAppId) wm.snapWindow(focusedAppId, 'right');
        }
      },
      {
        title: isHardcoreLocked()
          ? 'Hardcore Mode (Locked)'
          : hardcoreMode
            ? 'Disable Hardcore Mode'
            : 'Enable Hardcore Mode',
        sub: isHardcoreLocked()
          ? 'Hardcore Mode is locked for Real-World CTI cases'
          : 'Toggle TeamChat mentor hints and GeoIP verdict labels',
        tag: isHardcoreLocked() ? 'LOCKED' : 'MODE',
        run: () => toggleHardcoreMode()
      },
      ...(getTimelineState()
        ? [
            {
              title: 'Open Timeline Progression & Live Monitor',
              sub: 'Check phase lead progress, deploy monitor, or advance timeline',
              tag: 'TIMELINE',
              run: () => openTimelineModal()
            }
          ]
        : []),
      {
        title: 'Auto-Arrange Desktop Icons',
        sub: 'Reset all desktop icons to the default left-column grid',
        tag: 'DESKTOP',
        run: () => autoArrangeDesktopIcons()
      },
      {
        title: 'Minimize All Windows',
        sub: 'Minimize all open windows to show the desktop',
        tag: 'DESKTOP',
        run: () => wm.minimizeAll()
      }
    ];

    wsActions.forEach((act) => {
      const hay = (act.title + ' ' + act.sub).toLowerCase();
      if (!qLower || hay.indexOf(qLower) !== -1) {
        items.push(act);
      }
    });

    return items;
  }

  function openCommandPalette() {
    closeCommandPalette();
    hidePivotMenu();

    const backdrop = document.createElement('div');
    backdrop.className = 'cmd-palette-backdrop';
    backdrop.innerHTML =
      '<div class="cmd-palette-modal" role="dialog" aria-label="Command Palette">' +
        '<div class="cmd-palette-input-wrap">' +
          '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="#8b949e" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>' +
          '<input type="text" class="cmd-palette-input" placeholder="Open app, switch case (INC-2026-05), Reset Layout, or paste IOC..." autocomplete="off" spellcheck="false">' +
          '<span class="cmd-palette-esc">ESC</span>' +
        '</div>' +
        '<div class="cmd-palette-list" role="listbox"></div>' +
      '</div>';

    const inputEl = backdrop.querySelector('.cmd-palette-input');
    const listEl = backdrop.querySelector('.cmd-palette-list');

    let currentItems = [];
    let activeIdx = 0;

    function renderList() {
      currentItems = buildCommandPaletteItems(inputEl.value);
      if (activeIdx >= currentItems.length) activeIdx = 0;

      if (currentItems.length === 0) {
        listEl.innerHTML = '<div class="cmd-palette-empty">No matching commands, apps, or cases.</div>';
        return;
      }

      listEl.innerHTML = currentItems
        .map(
          (item, idx) =>
            '<button type="button" class="cmd-palette-item' + (idx === activeIdx ? ' is-active' : '') + '" data-cmd-idx="' + idx + '">' +
              '<span class="cmd-palette-item-left">' +
                '<span class="cmd-palette-item-title">' + escapeHtml(item.title) + '</span>' +
                '<span class="cmd-palette-item-sub">' + escapeHtml(item.sub) + '</span>' +
              '</span>' +
              '<span class="cmd-palette-item-tag">' + escapeHtml(item.tag) + '</span>' +
            '</button>'
        )
        .join('');

      listEl.querySelectorAll('.cmd-palette-item').forEach((btn) => {
        btn.addEventListener('click', () => {
          const item = currentItems[Number(btn.dataset.cmdIdx)];
          if (item) {
            closeCommandPalette();
            item.run();
          }
        });
      });

      const activeBtn = listEl.querySelector('.cmd-palette-item.is-active');
      if (activeBtn && typeof activeBtn.scrollIntoView === 'function') {
        activeBtn.scrollIntoView({ block: 'nearest' });
      }
    }

    inputEl.addEventListener('input', () => {
      activeIdx = 0;
      renderList();
    });

    inputEl.addEventListener('keydown', (e) => {
      if (e.key === 'ArrowDown') {
        e.preventDefault();
        if (currentItems.length > 0) {
          activeIdx = (activeIdx + 1) % currentItems.length;
          renderList();
        }
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        if (currentItems.length > 0) {
          activeIdx = (activeIdx - 1 + currentItems.length) % currentItems.length;
          renderList();
        }
      } else if (e.key === 'Enter') {
        e.preventDefault();
        const item = currentItems[activeIdx];
        if (item) {
          closeCommandPalette();
          item.run();
        }
      }
    });

    backdrop.addEventListener('pointerdown', (e) => {
      if (e.target === backdrop) {
        closeCommandPalette();
      }
    });

    document.body.appendChild(backdrop);
    activeCmdPaletteEl = backdrop;
    renderList();
    setTimeout(() => inputEl.focus(), 10);
  }

  /* ------------------------------------------------------------------------
     Export Clean Global Namespace
     ------------------------------------------------------------------------ */
  const CTIOS = {
    version: '1.1.0',
    constants: {
      TOP_BAR_HEIGHT: TOP_BAR_HEIGHT,
      DOCK_CLEARANCE: DOCK_CLEARANCE
    },
    DEFAULT_TLP_OPTIONS: DEFAULT_TLP_OPTIONS,
    data: {
      normalizeIndicator: normalizeIndicator
    },
    escapeHtml: escapeHtml,
    safeStorageGet: safeStorageGet,
    safeStorageSet: safeStorageSet,
    safeStorageGetJson: safeStorageGetJson,
    safeStorageSetJson: safeStorageSetJson,
    copyText: copyTextToClipboard,
    normalizeIndicator: normalizeIndicator,
    pendingBrowserPivot: null,
    pendingDecoderInput: null,
    pendingGraphNode: null,
    bus: bus,
    wm: wm,
    attachSplitter: attachSplitter,
    showPivotMenu: showPivotMenu,
    hidePivotMenu: hidePivotMenu,
    pivotToBrowser: pivotToBrowser,
    sendToDecoder: sendToDecoder,
    pinToGraph: pinToGraph,
    openCommandPalette: openCommandPalette,
    closeCommandPalette: closeCommandPalette,
    autoArrangeDesktopIcons: autoArrangeDesktopIcons,
    appendToScratchpad: appendToScratchpad,
    linkifyIocsHtml: linkifyIocsHtml,
    bindIocPivotDelegation: bindIocPivotDelegation,
    isHardcoreMode: isHardcoreMode,
    isHardcoreLocked: isHardcoreLocked,
    setHardcoreMode: setHardcoreMode,
    toggleHardcoreMode: toggleHardcoreMode,
    showToast: showToast,
    getUnlockedStages: getUnlockedStages,
    isStageUnlocked: isStageUnlocked,
    getTimelineState: getTimelineState,
    openTimelineModal: openTimelineModal,
    closeTimelineModal: closeTimelineModal,
    attemptAdvanceTimeline: attemptAdvanceTimeline,
    getActiveCaseLogs: getActiveCaseLogs,
    getActiveCaseEmails: getActiveCaseEmails,
    getActiveCaseOsint: getActiveCaseOsint,
    getActiveCaseMispEvents: getActiveCaseMispEvents,
    publishUserMispEvent: publishUserMispEvent,
    unlockCaseStage: unlockCaseStage,
    resetCaseStages: resetCaseStages,
    notifyMilestone: notifyMilestone,
    registerCase: registerCase,
    getCase: getCase,
    getAllCases: getAllCases,
    getActiveCase: getActiveCase,
    setActiveCase: setActiveCase,
    getCaseProgress: getCaseProgress,
    recordCaseProgress: recordCaseProgress,
    registerApp: registerApp,
    getApp: getApp,
    getAllApps: getAllApps,
    setAppBadge: setAppBadge,
    getAppBadge: getAppBadge,
    init: init
  };

  Object.defineProperty(CTIOS, 'activeCaseId', {
    get: function () {
      return activeCaseId;
    },
    enumerable: true
  });

  global.CTIOS = CTIOS;
  document.addEventListener('DOMContentLoaded', init);
})(window);
