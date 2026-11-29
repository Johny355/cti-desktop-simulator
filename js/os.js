/* ==========================================================================
   SENTINEL OS // Core Operating System & Window Manager (Phase 3)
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
     App Registry Store & Notification Badges
     ------------------------------------------------------------------------ */
  const appMap = new Map();
  const appOrder = [];
  const appBadges = new Map();
  let isInitialized = false;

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
     Window Manager (Strict Viewport Boundary Clamping)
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

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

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

  /**
   * Strictly clamps any window rectangle inside the usable desktop area:
   * - left >= 0 and left + width <= window.innerWidth
   * - top >= TOP_BAR_HEIGHT and top + height <= window.innerHeight - DOCK_CLEARANCE
   */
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
        '<div class="app-placeholder-meta">' +
          '<div class="app-meta-card">' +
            '<div class="app-meta-label">Application ID</div>' +
            '<div class="app-meta-value">' + escapeHtml(app.id) + '</div>' +
          '</div>' +
          '<div class="app-meta-card">' +
            '<div class="app-meta-label">Subsystem</div>' +
            '<div class="app-meta-value">' + escapeHtml(app.subsystem) + '</div>' +
          '</div>' +
          '<div class="app-meta-card">' +
            '<div class="app-meta-label">Case Binding</div>' +
            '<div class="app-meta-value">INC-2026-01</div>' +
          '</div>' +
          '<div class="app-meta-card">' +
            '<div class="app-meta-label">Status</div>' +
            '<div class="app-meta-value">Module initialized</div>' +
          '</div>' +
        '</div>' +
        '<div class="app-placeholder-status">' +
          '<span class="app-status-badge"><span class="app-status-dot"></span>Module ready</span>' +
          '<span>SENTINEL-WM // ' + escapeHtml(app.id.toUpperCase()) + '</span>' +
        '</div>' +
      '</div>'
    );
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
      let startedMaximized = winState.maximized;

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

          // Smoothly unmaximize when dragging a maximized window
          if (startedMaximized && winState.restoreBounds) {
            const restoredW = winState.restoreBounds.width;
            const restoredH = winState.restoreBounds.height;
            const ratioX = Math.max(0.1, Math.min(0.9, startX / Math.max(1, window.innerWidth)));
            const newLeft = moveEvent.clientX - restoredW * ratioX;
            const newTop = TOP_BAR_HEIGHT;

            winState.maximized = false;
            winState.el.classList.remove('is-maximized');
            updateMaximizeButton(winState);

            const clamped = clampBounds(
              { left: newLeft, top: newTop, width: restoredW, height: restoredH },
              app
            );
            applyWindowBounds(winState, clamped);

            startLeft = clamped.left - dx;
            startTop = clamped.top - dy;
            startedMaximized = false;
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
        zIndex: ++topZIndex
      };

      applyWindowBounds(winState, bounds);
      winEl.style.zIndex = String(winState.zIndex);

      const bodyEl = winEl.querySelector('.window-body');
      const winApi = {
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

      if (app.render) {
        const result = app.render(bodyEl, winApi);
        if (typeof result === 'string') {
          bodyEl.innerHTML = result;
        }
      } else {
        bodyEl.innerHTML = renderDefaultPlaceholder(app);
      }

      // Focus immediately on any click inside the window (capture phase)
      winEl.addEventListener(
        'pointerdown',
        () => {
          if (focusedAppId !== app.id) {
            wm.focus(app.id);
          }
        },
        true
      );

      // Control buttons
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
        winState.restoreBounds = Object.assign({}, winState.bounds);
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
    }
  };

  /* ------------------------------------------------------------------------
     Desktop Icons & Bottom Dock Rendering
     ------------------------------------------------------------------------ */
  function clearDesktopIconSelection() {
    if (!desktopIconsEl) return;
    desktopIconsEl.querySelectorAll('.desktop-icon.is-selected').forEach((btn) => {
      btn.classList.remove('is-selected');
    });
  }

  function renderDesktopIcons() {
    if (!desktopIconsEl) return;
    desktopIconsEl.innerHTML = '';

    getAllApps().forEach((app) => {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'desktop-icon';
      btn.dataset.appId = app.id;
      btn.title = app.name + ' — ' + app.purpose;
      btn.innerHTML =
        '<span class="desktop-icon-glyph" aria-hidden="true">' + app.icon + '</span>' +
        '<span class="desktop-icon-label">' + escapeHtml(app.shortName) + '</span>';

      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        clearDesktopIconSelection();
        btn.classList.add('is-selected');
        wm.open(app.id);
      });

      desktopIconsEl.appendChild(btn);
    });

    syncBadges();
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
    const ws = getWorkspaceRect();
    windows.forEach((winState) => {
      if (winState.maximized) {
        applyWindowBounds(winState, ws);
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

    renderDesktopIcons();
    renderDock();
    syncDockState();
    syncBadges();

    updateClock();
    window.setInterval(updateClock, 1000);

    if (desktopEl) {
      desktopEl.addEventListener('pointerdown', (e) => {
        if (e.target === desktopEl || e.target === windowLayerEl) {
          clearDesktopIconSelection();
        }
      });
    }

    window.addEventListener('resize', handleViewportResize);

    isInitialized = true;
    bus.emit('os:ready', { apps: getAllApps() });
  }

  /* ------------------------------------------------------------------------
     Export Clean Global Namespace
     ------------------------------------------------------------------------ */
  global.CTIOS = {
    version: '0.3.0-phase3',
    constants: {
      TOP_BAR_HEIGHT: TOP_BAR_HEIGHT,
      DOCK_CLEARANCE: DOCK_CLEARANCE
    },
    bus: bus,
    wm: wm,
    registerApp: registerApp,
    getApp: getApp,
    getAllApps: getAllApps,
    setAppBadge: setAppBadge,
    getAppBadge: getAppBadge,
    init: init
  };

  document.addEventListener('DOMContentLoaded', init);
})(window);
