/* ==========================================================================
   SENTINEL OS // Intel Graph Application (Phase 7)
   Maltego / OpenCTI Style Link Analysis Canvas — Zero External Libraries
   Per-Case LocalStorage Persistence, Draggable Nodes, Labeled Directional Edges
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

  function graphStorageKey(caseId) {
    return 'sentinel_os_' + String(caseId || 'INC-2026-01').toLowerCase().replace(/[^a-z0-9]/g, '_') + '_graph';
  }

  const ENTITY_TYPES = [
    { type: 'Host', color: '#58a6ff', badge: 'HOST' },
    { type: 'User', color: '#7ee787', badge: 'USER' },
    { type: 'IP', color: '#ff7b72', badge: 'IP' },
    { type: 'Domain', color: '#d2a8ff', badge: 'DOM' },
    { type: 'Hash', color: '#e3b341', badge: 'HASH' },
    { type: 'Handle', color: '#f0883e', badge: 'HNDL' },
    { type: 'Threat Actor', color: '#f85149', badge: 'ACTOR' },
    { type: 'Artifact', color: '#8b949e', badge: 'ARTF' }
  ];

  const ENTITY_MAP = new Map(ENTITY_TYPES.map((e) => [e.type, e]));

  const EDGE_PRESETS = [
    'accessed',
    'resolved_to',
    'lateral_move',
    'dropped',
    'attributed_to',
    'exfiltrated_to',
    'persisted_via'
  ];

  const NODE_W = 166;
  const NODE_H = 54;

  function loadCaseGraph(caseId) {
    const raw = safeStorageGet(graphStorageKey(caseId), '');
    if (raw) {
      try {
        const parsed = JSON.parse(raw);
        if (parsed && Array.isArray(parsed.nodes) && Array.isArray(parsed.edges)) {
          return {
            nodes: parsed.nodes,
            edges: parsed.edges,
            nextId: Number(parsed.nextId) || (parsed.nodes.length + parsed.edges.length + 1),
            panX: Number(parsed.panX) || 0,
            panY: Number(parsed.panY) || 0,
            zoom: Number(parsed.zoom) || 1
          };
        }
      } catch (_) {
        // Fallback to clean graph
      }
    }
    return {
      nodes: [],
      edges: [],
      nextId: 1,
      panX: 0,
      panY: 0,
      zoom: 1
    };
  }

  let unsubGraphPin = null;

  function cleanupGraph() {
    if (unsubGraphPin) {
      unsubGraphPin();
      unsubGraphPin = null;
    }
  }

  function renderGraphApp(container) {
    cleanupGraph();

    const activeCase = CTIOS.getActiveCase ? CTIOS.getActiveCase() : null;
    const caseId = activeCase ? activeCase.caseId : 'INC-2026-01';
    const state = loadCaseGraph(caseId);

    let selectedNodeId = null;
    let selectedEdgeId = null;
    let connectMode = false;
    let connectSourceId = null;

    const entityOptionsHtml = ENTITY_TYPES.map(
      (e) => '<option value="' + escapeHtml(e.type) + '">' + escapeHtml(e.type) + '</option>'
    ).join('');

    const edgeOptionsHtml = EDGE_PRESETS.map(
      (lbl) => '<option value="' + escapeHtml(lbl) + '">' + escapeHtml(lbl) + '</option>'
    ).join('');

    container.innerHTML =
      '<div class="graph-app">' +
        '<div class="graph-toolbar">' +
          '<form class="graph-add-form">' +
            '<select class="app-select graph-type-select" aria-label="Entity Type">' + entityOptionsHtml + '</select>' +
            '<input type="text" class="app-input app-input-mono graph-label-input" placeholder="Entity label (e.g. DC-01, 195.133.40.172)..." aria-label="Entity Label">' +
            '<button type="submit" class="app-btn app-btn-primary">+ Add Node</button>' +
          '</form>' +
          '<span class="graph-sep"></span>' +
          '<button type="button" class="app-btn graph-connect-btn" title="Click source node then target node to link">Connect</button>' +
          '<select class="app-select graph-edge-label-select" aria-label="Edge Relation Label">' + edgeOptionsHtml + '</select>' +
          '<span class="graph-sep"></span>' +
          '<button type="button" class="app-btn graph-autolayout-btn">Auto-Layout</button>' +
          '<button type="button" class="app-btn graph-clear-btn">Clear</button>' +
          '<div class="graph-zoom-group">' +
            '<span class="graph-zoom-readout">100%</span>' +
            '<button type="button" class="app-btn app-btn-xs graph-zoom-out" title="Zoom Out">&minus;</button>' +
            '<button type="button" class="app-btn app-btn-xs graph-zoom-in" title="Zoom In">+</button>' +
            '<button type="button" class="app-btn app-btn-xs graph-zoom-fit" title="Reset View">Fit</button>' +
          '</div>' +
        '</div>' +
        '<div class="graph-status-banner" hidden></div>' +
        '<div class="graph-stage">' +
          '<div class="graph-world">' +
            '<svg class="graph-edges-svg" width="3200" height="2200" viewBox="0 0 3200 2200">' +
              '<defs>' +
                '<marker id="graph-arrow-' + escapeHtml(caseId) + '" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">' +
                  '<path d="M 0 1.5 L 10 5 L 0 8.5 z" fill="#6e7681"/>' +
                '</marker>' +
                '<marker id="graph-arrow-sel-' + escapeHtml(caseId) + '" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">' +
                  '<path d="M 0 1.5 L 10 5 L 0 8.5 z" fill="#58a6ff"/>' +
                '</marker>' +
              '</defs>' +
              '<g class="graph-edges-layer"></g>' +
            '</svg>' +
            '<div class="graph-nodes-layer"></div>' +
          '</div>' +
          '<div class="graph-empty-hint" hidden>Add nodes above or click any IOC in LogViewer / Mail Client &rarr; <strong>Pin to Intel Graph</strong> to start mapping ' + escapeHtml(caseId) + '.</div>' +
        '</div>' +
        '<div class="graph-inspector" hidden></div>' +
      '</div>';

    const addForm = container.querySelector('.graph-add-form');
    const typeSelect = container.querySelector('.graph-type-select');
    const labelInput = container.querySelector('.graph-label-input');
    const connectBtn = container.querySelector('.graph-connect-btn');
    const edgeLabelSelect = container.querySelector('.graph-edge-label-select');
    const autoLayoutBtn = container.querySelector('.graph-autolayout-btn');
    const clearBtn = container.querySelector('.graph-clear-btn');
    const zoomReadoutEl = container.querySelector('.graph-zoom-readout');
    const zoomInBtn = container.querySelector('.graph-zoom-in');
    const zoomOutBtn = container.querySelector('.graph-zoom-out');
    const zoomFitBtn = container.querySelector('.graph-zoom-fit');
    const statusBannerEl = container.querySelector('.graph-status-banner');
    const stageEl = container.querySelector('.graph-stage');
    const worldEl = container.querySelector('.graph-world');
    const edgesLayerEl = container.querySelector('.graph-edges-layer');
    const nodesLayerEl = container.querySelector('.graph-nodes-layer');
    const emptyHintEl = container.querySelector('.graph-empty-hint');
    const inspectorEl = container.querySelector('.graph-inspector');

    const arrowId = 'graph-arrow-' + caseId;
    const arrowSelId = 'graph-arrow-sel-' + caseId;

    function persistGraph() {
      safeStorageSet(graphStorageKey(caseId), JSON.stringify(state));
    }

    function applyTransform() {
      state.zoom = Math.max(0.4, Math.min(2.2, state.zoom));
      worldEl.style.transform =
        'translate(' + Math.round(state.panX) + 'px, ' + Math.round(state.panY) + 'px) scale(' + state.zoom.toFixed(3) + ')';
      zoomReadoutEl.textContent = Math.round(state.zoom * 100) + '%';
    }

    function updateStatusBanner() {
      connectBtn.classList.toggle('is-active', connectMode);
      if (connectMode) {
        statusBannerEl.hidden = false;
        if (connectSourceId) {
          const srcNode = state.nodes.find((n) => n.id === connectSourceId);
          statusBannerEl.textContent =
            'Connect Mode: Source "' + (srcNode ? srcNode.label : '') + '" selected — click a target node to create edge [' + edgeLabelSelect.value + '].';
        } else {
          statusBannerEl.textContent =
            'Connect Mode Active: Click a source node, then click a target node to draw a labeled directional edge.';
        }
      } else {
        statusBannerEl.hidden = true;
      }
    }

    function computeEdgeEndpoint(fromCenter, toCenter) {
      const dx = toCenter.x - fromCenter.x;
      const dy = toCenter.y - fromCenter.y;
      const halfW = NODE_W / 2 + 4;
      const halfH = NODE_H / 2 + 4;
      if (Math.abs(dx) < 0.01 && Math.abs(dy) < 0.01) {
        return toCenter;
      }
      const scaleX = Math.abs(dx) > 0.01 ? halfW / Math.abs(dx) : Infinity;
      const scaleY = Math.abs(dy) > 0.01 ? halfH / Math.abs(dy) : Infinity;
      const t = Math.min(scaleX, scaleY);
      return {
        x: toCenter.x - dx * t,
        y: toCenter.y - dy * t
      };
    }

    function renderEdges() {
      const nodeById = new Map(state.nodes.map((n) => [n.id, n]));
      edgesLayerEl.innerHTML = state.edges
        .map((edge) => {
          const from = nodeById.get(edge.from);
          const to = nodeById.get(edge.to);
          if (!from || !to) return '';

          const c1 = { x: from.x + NODE_W / 2, y: from.y + NODE_H / 2 };
          const c2 = { x: to.x + NODE_W / 2, y: to.y + NODE_H / 2 };
          const startPt = computeEdgeEndpoint(c2, c1);
          const endPt = computeEdgeEndpoint(c1, c2);
          const midX = (startPt.x + endPt.x) / 2;
          const midY = (startPt.y + endPt.y) / 2;

          const isSel = edge.id === selectedEdgeId;
          const stroke = isSel ? '#58a6ff' : '#6e7681';
          const markerUrl = 'url(#' + (isSel ? arrowSelId : arrowId) + ')';
          const pillW = Math.max(54, edge.label.length * 6.8 + 14);

          return (
            '<g class="graph-edge-group' + (isSel ? ' is-selected' : '') + '" data-edge-id="' + escapeHtml(edge.id) + '">' +
              '<line x1="' + startPt.x.toFixed(1) + '" y1="' + startPt.y.toFixed(1) + '" x2="' + endPt.x.toFixed(1) + '" y2="' + endPt.y.toFixed(1) + '" stroke="transparent" stroke-width="14"/>' +
              '<line x1="' + startPt.x.toFixed(1) + '" y1="' + startPt.y.toFixed(1) + '" x2="' + endPt.x.toFixed(1) + '" y2="' + endPt.y.toFixed(1) + '" stroke="' + stroke + '" stroke-width="' + (isSel ? '2' : '1.4') + '" marker-end="' + markerUrl + '"/>' +
              '<rect x="' + (midX - pillW / 2).toFixed(1) + '" y="' + (midY - 9).toFixed(1) + '" width="' + pillW.toFixed(1) + '" height="18" rx="3" fill="#161b22" stroke="' + (isSel ? '#58a6ff' : '#30363d') + '" stroke-width="1"/>' +
              '<text x="' + midX.toFixed(1) + '" y="' + (midY + 3.5).toFixed(1) + '" text-anchor="middle" class="graph-edge-text">' + escapeHtml(edge.label) + '</text>' +
            '</g>'
          );
        })
        .join('');

      edgesLayerEl.querySelectorAll('.graph-edge-group').forEach((g) => {
        g.addEventListener('click', (e) => {
          e.stopPropagation();
          selectedEdgeId = g.dataset.edgeId;
          selectedNodeId = null;
          renderAll();
        });
      });
    }

    function renderNodes() {
      emptyHintEl.hidden = state.nodes.length > 0;

      nodesLayerEl.innerHTML = state.nodes
        .map((node) => {
          const meta = ENTITY_MAP.get(node.type) || ENTITY_MAP.get('Artifact');
          const isSel = node.id === selectedNodeId;
          const isSrc = connectMode && node.id === connectSourceId;
          return (
            '<div class="graph-node' + (isSel ? ' is-selected' : '') + (isSrc ? ' is-connect-source' : '') + '" ' +
              'data-node-id="' + escapeHtml(node.id) + '" ' +
              'style="left:' + Math.round(node.x) + 'px;top:' + Math.round(node.y) + 'px;--node-accent:' + meta.color + '">' +
              '<div class="graph-node-top">' +
                '<span class="graph-node-badge">' + escapeHtml(meta.badge) + '</span>' +
                '<span class="graph-node-type">' + escapeHtml(node.type) + '</span>' +
              '</div>' +
              '<div class="graph-node-label" title="' + escapeHtml(node.label) + '">' + escapeHtml(node.label) + '</div>' +
            '</div>'
          );
        })
        .join('');

      nodesLayerEl.querySelectorAll('.graph-node').forEach((nodeEl) => {
        const nodeId = nodeEl.dataset.nodeId;
        const node = state.nodes.find((n) => n.id === nodeId);
        if (!node) return;

        nodeEl.addEventListener('pointerdown', (e) => {
          if (e.button !== 0) return;
          e.stopPropagation();

          const startX = e.clientX;
          const startY = e.clientY;
          const origX = node.x;
          const origY = node.y;
          let dragged = false;

          function onMove(mv) {
            const dx = (mv.clientX - startX) / state.zoom;
            const dy = (mv.clientY - startY) / state.zoom;
            if (!dragged && Math.hypot(mv.clientX - startX, mv.clientY - startY) < 4) {
              return;
            }
            dragged = true;
            node.x = Math.max(16, Math.min(3000, Math.round(origX + dx)));
            node.y = Math.max(16, Math.min(2060, Math.round(origY + dy)));
            nodeEl.style.left = node.x + 'px';
            nodeEl.style.top = node.y + 'px';
            renderEdges();
          }

          function onUp() {
            global.removeEventListener('pointermove', onMove);
            global.removeEventListener('pointerup', onUp);
            global.removeEventListener('pointercancel', onUp);

            if (dragged) {
              persistGraph();
              return;
            }

            // Pure click: handle Connect Mode or Selection
            if (connectMode) {
              if (!connectSourceId) {
                connectSourceId = nodeId;
                selectedNodeId = nodeId;
                selectedEdgeId = null;
                renderAll();
              } else if (connectSourceId === nodeId) {
                connectSourceId = null;
                renderAll();
              } else {
                const label = edgeLabelSelect.value || 'related_to';
                const dup = state.edges.find(
                  (ed) => ed.from === connectSourceId && ed.to === nodeId && ed.label === label
                );
                if (!dup) {
                  const newEdge = {
                    id: 'edge-' + state.nextId++,
                    from: connectSourceId,
                    to: nodeId,
                    label: label
                  };
                  state.edges.push(newEdge);
                  selectedEdgeId = newEdge.id;
                  selectedNodeId = null;
                  persistGraph();
                }
                connectSourceId = null;
                renderAll();
              }
            } else {
              selectedNodeId = nodeId;
              selectedEdgeId = null;
              renderAll();
            }
          }

          global.addEventListener('pointermove', onMove);
          global.addEventListener('pointerup', onUp);
          global.addEventListener('pointercancel', onUp);
        });
      });
    }

    function renderInspector() {
      if (selectedNodeId) {
        const node = state.nodes.find((n) => n.id === selectedNodeId);
        if (!node) {
          inspectorEl.hidden = true;
          return;
        }
        inspectorEl.hidden = false;
        inspectorEl.innerHTML =
          '<span class="graph-insp-title">Selected Node</span>' +
          '<select class="app-select graph-insp-type">' +
            ENTITY_TYPES.map(
              (et) =>
                '<option value="' + escapeHtml(et.type) + '"' + (et.type === node.type ? ' selected' : '') + '>' +
                  escapeHtml(et.type) +
                '</option>'
            ).join('') +
          '</select>' +
          '<input type="text" class="app-input app-input-mono graph-insp-label" value="' + escapeHtml(node.label) + '">' +
          '<button type="button" class="app-btn app-btn-xs graph-insp-delete">Delete Node</button>';

        inspectorEl.querySelector('.graph-insp-type').addEventListener('change', (e) => {
          node.type = e.target.value;
          persistGraph();
          renderNodes();
        });
        inspectorEl.querySelector('.graph-insp-label').addEventListener('input', (e) => {
          node.label = e.target.value;
          persistGraph();
          renderNodes();
        });
        inspectorEl.querySelector('.graph-insp-delete').addEventListener('click', () => {
          state.nodes = state.nodes.filter((n) => n.id !== node.id);
          state.edges = state.edges.filter((ed) => ed.from !== node.id && ed.to !== node.id);
          selectedNodeId = null;
          if (connectSourceId === node.id) connectSourceId = null;
          persistGraph();
          renderAll();
        });
        return;
      }

      if (selectedEdgeId) {
        const edge = state.edges.find((ed) => ed.id === selectedEdgeId);
        if (!edge) {
          inspectorEl.hidden = true;
          return;
        }
        inspectorEl.hidden = false;
        inspectorEl.innerHTML =
          '<span class="graph-insp-title">Selected Edge</span>' +
          '<input type="text" class="app-input app-input-mono graph-insp-edge-label" value="' + escapeHtml(edge.label) + '" placeholder="Relation label">' +
          '<button type="button" class="app-btn app-btn-xs graph-insp-delete">Delete Edge</button>';

        inspectorEl.querySelector('.graph-insp-edge-label').addEventListener('input', (e) => {
          edge.label = e.target.value;
          persistGraph();
          renderEdges();
        });
        inspectorEl.querySelector('.graph-insp-delete').addEventListener('click', () => {
          state.edges = state.edges.filter((ed) => ed.id !== edge.id);
          selectedEdgeId = null;
          persistGraph();
          renderAll();
        });
        return;
      }

      inspectorEl.hidden = true;
    }

    function renderAll() {
      applyTransform();
      updateStatusBanner();
      renderNodes();
      renderEdges();
      renderInspector();
    }

    function findFreeNodePosition() {
      const cols = 3;
      const startX = 56;
      const startY = 50;
      const colStep = 286;
      const rowStep = 124;

      for (let idx = 0; idx < 60; idx += 1) {
        const col = idx % cols;
        const row = Math.floor(idx / cols);
        const cx = startX + col * colStep;
        const cy = startY + row * rowStep;
        const overlaps = state.nodes.some(
          (n) => Math.abs(n.x - cx) < NODE_W + 24 && Math.abs(n.y - cy) < NODE_H + 20
        );
        if (!overlaps) {
          return { x: cx, y: cy };
        }
      }
      return {
        x: startX + (state.nodes.length % cols) * colStep,
        y: startY + Math.floor(state.nodes.length / cols) * rowStep
      };
    }

    function addOrSelectNode(label, type) {
      const cleanLabel = String(label || '').trim();
      if (!cleanLabel) return null;

      const existingNode = state.nodes.find(
        (n) => n.label.toLowerCase() === cleanLabel.toLowerCase()
      );
      if (existingNode) {
        selectedNodeId = existingNode.id;
        selectedEdgeId = null;
        renderAll();
        return existingNode;
      }

      const pos = findFreeNodePosition();
      const node = {
        id: 'node-' + state.nextId++,
        type: ENTITY_MAP.has(type) ? type : 'Artifact',
        label: cleanLabel,
        x: pos.x,
        y: pos.y
      };
      state.nodes.push(node);
      selectedNodeId = node.id;
      selectedEdgeId = null;
      persistGraph();
      renderAll();
      return node;
    }

    function runAutoLayout() {
      if (state.nodes.length === 0) return;
      const cols = Math.min(4, Math.max(2, Math.ceil(Math.sqrt(state.nodes.length))));
      state.nodes.forEach((node, idx) => {
        const col = idx % cols;
        const row = Math.floor(idx / cols);
        node.x = 56 + col * 286;
        node.y = 50 + row * 124;
      });
      state.panX = 0;
      state.panY = 0;
      state.zoom = 1;
      persistGraph();
      renderAll();
    }

    addForm.addEventListener('submit', (e) => {
      e.preventDefault();
      if (!labelInput.value.trim()) return;
      addOrSelectNode(labelInput.value, typeSelect.value);
      labelInput.value = '';
      labelInput.focus();
    });

    connectBtn.addEventListener('click', () => {
      connectMode = !connectMode;
      connectSourceId = null;
      renderAll();
    });

    edgeLabelSelect.addEventListener('change', () => {
      updateStatusBanner();
    });

    autoLayoutBtn.addEventListener('click', runAutoLayout);

    clearBtn.addEventListener('click', () => {
      state.nodes = [];
      state.edges = [];
      selectedNodeId = null;
      selectedEdgeId = null;
      connectSourceId = null;
      persistGraph();
      renderAll();
    });

    zoomInBtn.addEventListener('click', () => {
      state.zoom = Math.min(2.2, state.zoom * 1.2);
      persistGraph();
      applyTransform();
    });

    zoomOutBtn.addEventListener('click', () => {
      state.zoom = Math.max(0.4, state.zoom / 1.2);
      persistGraph();
      applyTransform();
    });

    zoomFitBtn.addEventListener('click', () => {
      state.panX = 0;
      state.panY = 0;
      state.zoom = 1;
      persistGraph();
      applyTransform();
    });

    // Smooth wheel zoom on stage
    stageEl.addEventListener(
      'wheel',
      (e) => {
        e.preventDefault();
        const factor = e.deltaY < 0 ? 1.12 : 1 / 1.12;
        state.zoom = Math.max(0.4, Math.min(2.2, state.zoom * factor));
        persistGraph();
        applyTransform();
      },
      { passive: false }
    );

    // Click-and-drag background panning
    stageEl.addEventListener('pointerdown', (e) => {
      if (e.button !== 0) return;
      if (e.target.closest('.graph-node') || e.target.closest('.graph-edge-group')) return;

      const startX = e.clientX;
      const startY = e.clientY;
      const origPanX = state.panX;
      const origPanY = state.panY;
      let panned = false;

      function onMove(mv) {
        const dx = mv.clientX - startX;
        const dy = mv.clientY - startY;
        if (!panned && Math.hypot(dx, dy) < 4) return;
        panned = true;
        stageEl.classList.add('is-panning');
        state.panX = origPanX + dx;
        state.panY = origPanY + dy;
        applyTransform();
      }

      function onUp() {
        stageEl.classList.remove('is-panning');
        global.removeEventListener('pointermove', onMove);
        global.removeEventListener('pointerup', onUp);
        global.removeEventListener('pointercancel', onUp);
        if (panned) {
          persistGraph();
        } else {
          selectedNodeId = null;
          selectedEdgeId = null;
          if (connectMode) connectSourceId = null;
          renderAll();
        }
      }

      global.addEventListener('pointermove', onMove);
      global.addEventListener('pointerup', onUp);
      global.addEventListener('pointercancel', onUp);
    });

    if (CTIOS.bus) {
      unsubGraphPin = CTIOS.bus.on('graph:pin', (payload) => {
        if (payload && payload.label) {
          CTIOS.pendingGraphNode = null;
          addOrSelectNode(payload.label, payload.type);
        }
      });
    }

    if (CTIOS.pendingGraphNode && CTIOS.pendingGraphNode.label) {
      const p = CTIOS.pendingGraphNode;
      CTIOS.pendingGraphNode = null;
      addOrSelectNode(p.label, p.type);
    } else {
      renderAll();
    }
  }

  const existing = CTIOS.getApp('graph');
  if (existing) {
    CTIOS.registerApp(
      Object.assign({}, existing, {
        render: renderGraphApp,
        onClose: cleanupGraph
      })
    );
  }
})(window);
