/* ==========================================================================
   SENTINEL OS // Decoder (CyberChef Lite) Application (Phase 6)
   Chainable Sequential Recipe Operations + Binary-Safe Byte Pipeline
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
      // Ignore clipboard restriction
    }
    ta.remove();
    if (onDone) onDone();
  }

  function strToUtf8Bytes(str) {
    if (typeof TextEncoder !== 'undefined') {
      return new TextEncoder().encode(str);
    }
    const arr = new Uint8Array(str.length);
    for (let i = 0; i < str.length; i += 1) {
      arr[i] = str.charCodeAt(i) & 0xff;
    }
    return arr;
  }

  function utf8BytesToStr(bytes) {
    if (typeof TextDecoder !== 'undefined') {
      return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
    }
    let out = '';
    for (let i = 0; i < bytes.length; i += 1) {
      out += String.fromCharCode(bytes[i]);
    }
    return out;
  }

  function utf16LeBytesToStr(bytes) {
    if (typeof TextDecoder !== 'undefined') {
      return new TextDecoder('utf-16le', { fatal: false }).decode(bytes);
    }
    let out = '';
    for (let i = 0; i + 1 < bytes.length; i += 2) {
      out += String.fromCharCode(bytes[i] | (bytes[i + 1] << 8));
    }
    return out;
  }

  function parseHexToBytes(rawStr) {
    const cleaned = String(rawStr || '')
      .replace(/0x/gi, '')
      .replace(/\\x/gi, '')
      .replace(/[^a-fA-F0-9]/g, '');
    if (cleaned.length === 0) {
      return new Uint8Array(0);
    }
    if (cleaned.length % 2 !== 0) {
      throw new Error('From Hex: odd number of hex characters (' + cleaned.length + ')');
    }
    const out = new Uint8Array(cleaned.length / 2);
    for (let i = 0; i < cleaned.length; i += 2) {
      out[i / 2] = parseInt(cleaned.slice(i, i + 2), 16);
    }
    return out;
  }

  const EXTRACT_PRESETS = {
    ipv4: {
      label: 'IPv4 Addresses',
      pattern: '\\b(?:(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)\\.){3}(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)\\b'
    },
    domains: {
      label: 'Domains',
      pattern: '\\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\\.)+(?:com|net|org|eu|top|xyz|info|io|ru|cz|de|uk|kz|md|ro|sg|ee|dev|gov|edu)\\b'
    },
    urls: {
      label: 'URLs (http/https/hxxp)',
      pattern: '(?:https?|hxxps?):\\/\\/[^\\s"\'<>|;]+'
    },
    sha256: {
      label: 'SHA-256 Hashes',
      pattern: '\\b[a-fA-F0-9]{64}\\b'
    },
    custom: {
      label: 'Custom Regex',
      pattern: ''
    }
  };

  /* ------------------------------------------------------------------------
     Operation Definitions & Byte-Safe Execution Engine
     ------------------------------------------------------------------------ */
  const OPERATIONS = [
    {
      type: 'from_base64',
      label: 'From Base64',
      defaultParams: () => ({ encoding: 'auto' }),
      run(state, params) {
        const cleaned = state.text
          .trim()
          .replace(/^["']|["']$/g, '')
          .replace(/\s+/g, '');
        if (!cleaned) return { bytes: new Uint8Array(0), text: '' };
        let binary;
        try {
          binary = global.atob(cleaned);
        } catch (_) {
          throw new Error('From Base64: invalid Base64 characters or padding');
        }
        const bytes = new Uint8Array(binary.length);
        for (let i = 0; i < binary.length; i += 1) {
          bytes[i] = binary.charCodeAt(i);
        }

        let useUtf16 = params.encoding === 'utf16le';
        if (params.encoding === 'auto' && bytes.length >= 4 && bytes.length % 2 === 0) {
          let oddNulls = 0;
          const pairs = bytes.length / 2;
          for (let i = 1; i < bytes.length; i += 2) {
            if (bytes[i] === 0) oddNulls += 1;
          }
          if (oddNulls / pairs >= 0.5) {
            useUtf16 = true;
          }
        }

        if (useUtf16) {
          const decodedText = utf16LeBytesToStr(bytes);
          return { bytes: strToUtf8Bytes(decodedText), text: decodedText };
        }
        return { bytes: bytes, text: utf8BytesToStr(bytes) };
      }
    },
    {
      type: 'from_hex',
      label: 'From Hex',
      defaultParams: () => ({}),
      run(state) {
        const bytes = parseHexToBytes(state.text);
        return { bytes: bytes, text: utf8BytesToStr(bytes) };
      }
    },
    {
      type: 'xor',
      label: 'XOR',
      defaultParams: () => ({ key: '0x5A', keyFormat: 'hex' }),
      run(state, params) {
        const rawKey = String(params.key || '').trim();
        if (!rawKey) return state;

        let keyBytes;
        const looksHexPrefix = /^0x[a-fA-F0-9]+$/i.test(rawKey);
        if (params.keyFormat === 'hex' || looksHexPrefix) {
          keyBytes = parseHexToBytes(rawKey);
        } else {
          keyBytes = strToUtf8Bytes(rawKey);
        }

        if (!keyBytes || keyBytes.length === 0) {
          throw new Error('XOR: key cannot be empty');
        }

        const inputBytes = state.bytes !== null ? state.bytes : strToUtf8Bytes(state.text);
        const out = new Uint8Array(inputBytes.length);
        for (let i = 0; i < inputBytes.length; i += 1) {
          out[i] = inputBytes[i] ^ keyBytes[i % keyBytes.length];
        }
        return { bytes: out, text: utf8BytesToStr(out) };
      }
    },
    {
      type: 'rot13',
      label: 'ROT13',
      defaultParams: () => ({}),
      run(state) {
        const rotated = state.text.replace(/[a-zA-Z]/g, (c) => {
          const base = c <= 'Z' ? 65 : 97;
          return String.fromCharCode(((c.charCodeAt(0) - base + 13) % 26) + base);
        });
        return { bytes: strToUtf8Bytes(rotated), text: rotated };
      }
    },
    {
      type: 'url_decode',
      label: 'URL Decode',
      defaultParams: () => ({}),
      run(state) {
        let decoded;
        try {
          decoded = decodeURIComponent(state.text.replace(/\+/g, ' '));
        } catch (_) {
          decoded = state.text.replace(/%([0-9A-Fa-f]{2})/g, (_, h) =>
            String.fromCharCode(parseInt(h, 16))
          );
        }
        return { bytes: strToUtf8Bytes(decoded), text: decoded };
      }
    },
    {
      type: 'defang_refang',
      label: 'Defang / Refang',
      defaultParams: () => ({ mode: 'refang' }),
      run(state, params) {
        let out = state.text;
        if (params.mode === 'defang') {
          out = out
            .replace(/https:\/\//gi, 'hxxps://')
            .replace(/http:\/\//gi, 'hxxp://')
            .replace(/\./g, '[.]');
        } else {
          out = out
            .replace(/hxxps:\/\//gi, 'https://')
            .replace(/hxxp:\/\//gi, 'http://')
            .replace(/\[\.\]/g, '.')
            .replace(/\(\.\)/g, '.')
            .replace(/\{\.\}/g, '.')
            .replace(/\[:\]/g, ':');
        }
        return { bytes: strToUtf8Bytes(out), text: out };
      }
    },
    {
      type: 'extract_regex',
      label: 'Extract IOCs / Regex',
      defaultParams: () => ({ preset: 'ipv4', customPattern: '' }),
      run(state, params) {
        const presetCfg = EXTRACT_PRESETS[params.preset] || EXTRACT_PRESETS.ipv4;
        const pattern = params.preset === 'custom' ? String(params.customPattern || '') : presetCfg.pattern;
        if (!pattern) {
          return { bytes: new Uint8Array(0), text: '' };
        }
        let re;
        try {
          re = new RegExp(pattern, 'gi');
        } catch (err) {
          throw new Error('Extract Regex: ' + (err && err.message ? err.message : 'invalid pattern'));
        }
        const seen = new Set();
        const matches = [];
        let m;
        let safety = 0;
        while ((m = re.exec(state.text)) !== null && safety < 1000) {
          safety += 1;
          if (m[0].length === 0) {
            re.lastIndex += 1;
            continue;
          }
          const val = m[0];
          const key = val.toLowerCase();
          if (!seen.has(key)) {
            seen.add(key);
            matches.push(val);
          }
        }
        const joined = matches.join('\n');
        return { bytes: strToUtf8Bytes(joined), text: joined };
      }
    }
  ];

  const OP_MAP = new Map(OPERATIONS.map((o) => [o.type, o]));

  // Persist session recipe + input across window close/reopen
  const sessionState = {
    inputText: '',
    recipe: [],
    nextStepId: 1
  };

  let unsubDecoderInput = null;

  function cleanupDecoder() {
    if (unsubDecoderInput) {
      unsubDecoderInput();
      unsubDecoderInput = null;
    }
  }

  function renderDecoderApp(container) {
    cleanupDecoder();

    container.innerHTML =
      '<div class="decoder-app">' +
        '<aside class="decoder-left" aria-label="Operations and Recipe">' +
          '<div class="decoder-section-head"><span>Operations</span><span class="decoder-badge-sub">Click to add</span></div>' +
          '<div class="decoder-ops-palette"></div>' +
          '<div class="decoder-section-head decoder-recipe-head">' +
            '<span>Recipe (<span class="decoder-step-count">0</span>)</span>' +
            '<button type="button" class="app-btn app-btn-xs decoder-clear-recipe-btn">Clear</button>' +
          '</div>' +
          '<div class="decoder-recipe-list"></div>' +
        '</aside>' +
        '<div class="os-splitter os-splitter-vertical decoder-v-splitter" role="separator" aria-orientation="vertical" aria-label="Resize recipe panel"></div>' +
        '<section class="decoder-right" aria-label="Input and Output">' +
          '<div class="decoder-io-pane decoder-input-pane">' +
            '<div class="decoder-io-head">' +
              '<span class="decoder-io-title">Input</span>' +
              '<div class="decoder-io-actions">' +
                '<span class="decoder-io-meta decoder-input-meta">0 chars</span>' +
                '<button type="button" class="app-btn app-btn-xs decoder-clear-input-btn">Clear</button>' +
              '</div>' +
            '</div>' +
            '<textarea class="decoder-textarea decoder-input" spellcheck="false" placeholder="Paste Hex, Base64, obfuscated loader blobs, URLs, or log text here..."></textarea>' +
          '</div>' +
          '<div class="os-splitter os-splitter-horizontal decoder-h-splitter" role="separator" aria-orientation="horizontal" aria-label="Resize output pane"></div>' +
          '<div class="decoder-io-pane decoder-output-pane">' +
            '<div class="decoder-io-head">' +
              '<div style="display:flex;align-items:center;gap:8px">' +
                '<span class="decoder-io-title">Output</span>' +
                '<span class="decoder-bake-status">Ready</span>' +
              '</div>' +
              '<div class="decoder-io-actions">' +
                '<button type="button" class="app-btn app-btn-xs decoder-copy-out-btn">Copy Output</button>' +
                '<button type="button" class="app-btn app-btn-xs decoder-out-to-in-btn">Send to Input</button>' +
                '<button type="button" class="app-btn app-btn-xs decoder-to-scratch-btn">Add to Scratchpad</button>' +
              '</div>' +
            '</div>' +
            '<textarea class="decoder-textarea decoder-output" readonly spellcheck="false" placeholder="Baked output appears live as you add operations..."></textarea>' +
          '</div>' +
        '</section>' +
      '</div>';

    const appEl = container.querySelector('.decoder-app');
    const leftEl = container.querySelector('.decoder-left');
    const rightEl = container.querySelector('.decoder-right');
    const vSplitterEl = container.querySelector('.decoder-v-splitter');
    const hSplitterEl = container.querySelector('.decoder-h-splitter');
    const outputPaneEl = container.querySelector('.decoder-output-pane');
    const paletteEl = container.querySelector('.decoder-ops-palette');
    const stepCountEl = container.querySelector('.decoder-step-count');
    const clearRecipeBtn = container.querySelector('.decoder-clear-recipe-btn');
    const recipeListEl = container.querySelector('.decoder-recipe-list');
    const inputEl = container.querySelector('.decoder-input');
    const inputMetaEl = container.querySelector('.decoder-input-meta');
    const clearInputBtn = container.querySelector('.decoder-clear-input-btn');
    const outputEl = container.querySelector('.decoder-output');
    const bakeStatusEl = container.querySelector('.decoder-bake-status');
    const copyOutBtn = container.querySelector('.decoder-copy-out-btn');
    const outToInBtn = container.querySelector('.decoder-out-to-in-btn');
    const toScratchBtn = container.querySelector('.decoder-to-scratch-btn');

    if (CTIOS.attachSplitter) {
      CTIOS.attachSplitter({
        handleEl: vSplitterEl,
        targetEl: leftEl,
        containerEl: appEl,
        direction: 'vertical',
        side: 'start',
        minSize: 205,
        minOppositeSize: 250
      });
      CTIOS.attachSplitter({
        handleEl: hSplitterEl,
        targetEl: outputPaneEl,
        containerEl: rightEl,
        direction: 'horizontal',
        side: 'end',
        minSize: 120,
        minOppositeSize: 120
      });
    }

    function bake() {
      const raw = inputEl.value;
      sessionState.inputText = raw;
      inputMetaEl.textContent = raw.length + ' chars';

      if (sessionState.recipe.length === 0) {
        outputEl.value = raw;
        bakeStatusEl.textContent = 'Pass-through (0 ops)';
        bakeStatusEl.className = 'decoder-bake-status';
        return;
      }

      let current = { bytes: null, text: raw };
      try {
        for (let i = 0; i < sessionState.recipe.length; i += 1) {
          const step = sessionState.recipe[i];
          const opDef = OP_MAP.get(step.type);
          if (!opDef) continue;
          current = opDef.run(current, step.params);
        }
        outputEl.value = current.text;
        bakeStatusEl.textContent = 'Baked · ' + sessionState.recipe.length + (sessionState.recipe.length === 1 ? ' op' : ' ops');
        bakeStatusEl.className = 'decoder-bake-status is-ok';
        if (CTIOS.notifyMilestone && current.text) {
          CTIOS.notifyMilestone('decoder', current.text);
        }
      } catch (err) {
        outputEl.value = '';
        bakeStatusEl.textContent = err && err.message ? err.message : 'Operation error';
        bakeStatusEl.className = 'decoder-bake-status is-err';
      }
    }

    function renderPalette() {
      paletteEl.innerHTML = OPERATIONS.map(
        (op) =>
          '<button type="button" class="decoder-op-chip" data-op-type="' + escapeHtml(op.type) + '">' +
            '<span>+ ' + escapeHtml(op.label) + '</span>' +
          '</button>'
      ).join('');

      paletteEl.querySelectorAll('.decoder-op-chip').forEach((btn) => {
        btn.addEventListener('click', () => {
          const opDef = OP_MAP.get(btn.dataset.opType);
          if (!opDef) return;
          sessionState.recipe.push({
            id: sessionState.nextStepId++,
            type: opDef.type,
            params: opDef.defaultParams()
          });
          renderRecipe();
          bake();
        });
      });
    }

    function renderStepParamsHtml(step) {
      if (step.type === 'from_base64') {
        return (
          '<div class="decoder-param-row">' +
            '<label class="decoder-param-label">Encoding</label>' +
            '<select class="app-select decoder-param-select" data-param="encoding">' +
              '<option value="auto"' + (step.params.encoding === 'auto' ? ' selected' : '') + '>Auto (UTF-8 / UTF-16LE)</option>' +
              '<option value="utf8"' + (step.params.encoding === 'utf8' ? ' selected' : '') + '>UTF-8</option>' +
              '<option value="utf16le"' + (step.params.encoding === 'utf16le' ? ' selected' : '') + '>UTF-16LE (PowerShell)</option>' +
            '</select>' +
          '</div>'
        );
      }

      if (step.type === 'xor') {
        return (
          '<div class="decoder-param-row">' +
            '<input type="text" class="app-input app-input-mono decoder-param-input" data-param="key" value="' + escapeHtml(step.params.key) + '" placeholder="Key (e.g. 0x5A or secret)">' +
            '<select class="app-select decoder-param-select" data-param="keyFormat" style="width:78px">' +
              '<option value="hex"' + (step.params.keyFormat === 'hex' ? ' selected' : '') + '>Hex</option>' +
              '<option value="utf8"' + (step.params.keyFormat === 'utf8' ? ' selected' : '') + '>UTF-8</option>' +
            '</select>' +
          '</div>'
        );
      }

      if (step.type === 'defang_refang') {
        return (
          '<div class="decoder-param-row">' +
            '<label class="decoder-param-label">Mode</label>' +
            '<select class="app-select decoder-param-select" data-param="mode">' +
              '<option value="refang"' + (step.params.mode === 'refang' ? ' selected' : '') + '>Refang ([.] -&gt; .)</option>' +
              '<option value="defang"' + (step.params.mode === 'defang' ? ' selected' : '') + '>Defang (. -&gt; [.])</option>' +
            '</select>' +
          '</div>'
        );
      }

      if (step.type === 'extract_regex') {
        const presetOpts = Object.entries(EXTRACT_PRESETS)
          .map(
            ([k, v]) =>
              '<option value="' + escapeHtml(k) + '"' + (step.params.preset === k ? ' selected' : '') + '>' +
                escapeHtml(v.label) +
              '</option>'
          )
          .join('');
        return (
          '<div class="decoder-param-row">' +
            '<select class="app-select decoder-param-select" data-param="preset">' + presetOpts + '</select>' +
          '</div>' +
          (step.params.preset === 'custom'
            ? '<div class="decoder-param-row">' +
                '<input type="text" class="app-input app-input-mono decoder-param-input" data-param="customPattern" value="' + escapeHtml(step.params.customPattern || '') + '" placeholder="Custom regex pattern...">' +
              '</div>'
            : '')
        );
      }

      return '';
    }

    function renderRecipe() {
      stepCountEl.textContent = String(sessionState.recipe.length);

      if (sessionState.recipe.length === 0) {
        recipeListEl.innerHTML =
          '<div class="decoder-recipe-empty">Click an operation above to build a sequential decoding recipe (e.g. From Hex &rarr; XOR).</div>';
        return;
      }

      recipeListEl.innerHTML = sessionState.recipe
        .map((step, idx) => {
          const opDef = OP_MAP.get(step.type);
          const label = opDef ? opDef.label : step.type;
          const paramsHtml = renderStepParamsHtml(step);
          return (
            '<div class="decoder-step-card" data-step-idx="' + idx + '">' +
              '<div class="decoder-step-head">' +
                '<span class="decoder-step-name"><span class="decoder-step-num">' + (idx + 1) + '.</span> ' + escapeHtml(label) + '</span>' +
                '<div class="decoder-step-ctrls">' +
                  '<button type="button" class="decoder-step-btn btn-up" title="Move Up"' + (idx === 0 ? ' disabled' : '') + '>&uarr;</button>' +
                  '<button type="button" class="decoder-step-btn btn-down" title="Move Down"' + (idx === sessionState.recipe.length - 1 ? ' disabled' : '') + '>&darr;</button>' +
                  '<button type="button" class="decoder-step-btn btn-remove" title="Remove">&times;</button>' +
                '</div>' +
              '</div>' +
              (paramsHtml ? '<div class="decoder-step-params">' + paramsHtml + '</div>' : '') +
            '</div>'
          );
        })
        .join('');

      recipeListEl.querySelectorAll('.decoder-step-card').forEach((card) => {
        const idx = Number(card.dataset.stepIdx);
        const step = sessionState.recipe[idx];

        const upBtn = card.querySelector('.btn-up');
        const downBtn = card.querySelector('.btn-down');
        const removeBtn = card.querySelector('.btn-remove');

        if (upBtn) {
          upBtn.addEventListener('click', () => {
            if (idx <= 0) return;
            const tmp = sessionState.recipe[idx - 1];
            sessionState.recipe[idx - 1] = sessionState.recipe[idx];
            sessionState.recipe[idx] = tmp;
            renderRecipe();
            bake();
          });
        }

        if (downBtn) {
          downBtn.addEventListener('click', () => {
            if (idx >= sessionState.recipe.length - 1) return;
            const tmp = sessionState.recipe[idx + 1];
            sessionState.recipe[idx + 1] = sessionState.recipe[idx];
            sessionState.recipe[idx] = tmp;
            renderRecipe();
            bake();
          });
        }

        if (removeBtn) {
          removeBtn.addEventListener('click', () => {
            sessionState.recipe.splice(idx, 1);
            renderRecipe();
            bake();
          });
        }

        card.querySelectorAll('.decoder-param-select').forEach((sel) => {
          sel.addEventListener('change', () => {
            const pKey = sel.dataset.param;
            step.params[pKey] = sel.value;
            if (step.type === 'extract_regex' && pKey === 'preset') {
              renderRecipe();
            }
            bake();
          });
        });

        card.querySelectorAll('.decoder-param-input').forEach((inp) => {
          inp.addEventListener('input', () => {
            step.params[inp.dataset.param] = inp.value;
            bake();
          });
        });
      });
    }

    inputEl.addEventListener('input', bake);

    clearInputBtn.addEventListener('click', () => {
      inputEl.value = '';
      bake();
      inputEl.focus();
    });

    clearRecipeBtn.addEventListener('click', () => {
      sessionState.recipe = [];
      renderRecipe();
      bake();
    });

    copyOutBtn.addEventListener('click', () => {
      if (outputEl.value) {
        copyText(outputEl.value, copyOutBtn);
      }
    });

    outToInBtn.addEventListener('click', () => {
      inputEl.value = outputEl.value;
      bake();
    });

    toScratchBtn.addEventListener('click', () => {
      const val = outputEl.value.trim();
      if (!val || !CTIOS.appendToScratchpad) return;
      CTIOS.appendToScratchpad(val, 'decoded');
      const prev = toScratchBtn.textContent;
      toScratchBtn.textContent = 'Added';
      setTimeout(() => {
        toScratchBtn.textContent = prev;
      }, 1300);
    });

    if (CTIOS.bus) {
      unsubDecoderInput = CTIOS.bus.on('decoder:input', (payload) => {
        if (payload && typeof payload.value === 'string') {
          CTIOS.pendingDecoderInput = null;
          inputEl.value = payload.value;
          bake();
        }
      });
    }

    if (CTIOS.pendingDecoderInput && typeof CTIOS.pendingDecoderInput.value === 'string') {
      inputEl.value = CTIOS.pendingDecoderInput.value;
      CTIOS.pendingDecoderInput = null;
    } else {
      inputEl.value = sessionState.inputText;
    }

    renderPalette();
    renderRecipe();
    bake();
  }

  const existing = CTIOS.getApp('decoder');
  if (existing) {
    CTIOS.registerApp(
      Object.assign({}, existing, {
        render: renderDecoderApp,
        onClose: cleanupDecoder
      })
    );
  }
})(window);
