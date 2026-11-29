/* ==========================================================================
   SENTINEL OS // CaseNotes & Incident Report Application (Phase 4)
   Per-Case LocalStorage Scratchpad & Drafts, Dynamic Evaluation,
   Markdown Briefing Export & Standards-Compliant STIX 2.1 JSON Bundle Export
   ========================================================================== */

(function (global) {
  'use strict';

  const CTIOS = global.CTIOS;
  if (!CTIOS) return;

  const escapeHtml = CTIOS.escapeHtml;
  const copyText = CTIOS.copyText;
  const safeStorageGet = CTIOS.safeStorageGet;
  const safeStorageSet = CTIOS.safeStorageSet;
  const safeStorageGetJson = CTIOS.safeStorageGetJson;
  const safeStorageSetJson = CTIOS.safeStorageSetJson;

  const CTI_VERDICT_OPTIONS = [
    'True Positive',
    'Benign False Positive',
    'Inconclusive'
  ];

  const CTI_CONFIDENCE_OPTIONS = [
    'Low',
    'Moderate',
    'High'
  ];

  function buildBlufClipboardText(draft, caseData) {
    const lines = [
      '=== BLUF EXECUTIVE INTELLIGENCE REPORT ===',
      'Case: ' + caseData.caseId + ' — ' + caseData.title,
      'TLP Classification: ' + (draft.tlp || 'Unspecified'),
      'Verdict: ' + (draft.ctiVerdict || 'Unspecified'),
      'Analytic Confidence: ' + (draft.ctiConfidence || 'Unspecified'),
      '',
      '--- Diamond Model Summary ---',
      'Adversary: ' + ((draft.diamondAdversary || '').trim() || 'N/A'),
      'Capability: ' + ((draft.diamondCapability || '').trim() || 'N/A'),
      'Infrastructure: ' + ((draft.diamondInfrastructure || '').trim() || 'N/A'),
      'Victim: ' + ((draft.diamondVictim || '').trim() || 'N/A'),
      '',
      '--- Bottom Line Up Front (BLUF) ---',
      (draft.blufReport || '').trim() || '(No executive summary entered)'
    ];
    return lines.join('\n');
  }

  function scratchpadKey(caseId) {
    return 'sentinel_os_' + String(caseId).toLowerCase().replace(/[^a-z0-9]/g, '_') + '_scratchpad';
  }

  function reportDraftKey(caseId) {
    return 'sentinel_os_' + String(caseId).toLowerCase().replace(/[^a-z0-9]/g, '_') + '_report_draft';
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

  function generateUuidV4() {
    if (global.crypto && typeof global.crypto.randomUUID === 'function') {
      return global.crypto.randomUUID();
    }
    return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, (c) => {
      const r = (Math.random() * 16) | 0;
      const v = c === 'x' ? r : (r & 0x3) | 0x8;
      return v.toString(16);
    });
  }

  /* ------------------------------------------------------------------------
     Detection Engineering: Deterministic Sigma (YAML) & YARA Rule Engine
     ------------------------------------------------------------------------ */
  function stripQuotes(s) {
    const t = String(s || '').trim();
    if ((t.startsWith("'") && t.endsWith("'")) || (t.startsWith('"') && t.endsWith('"'))) {
      return t.slice(1, -1);
    }
    return t;
  }

  function buildFullEventText(ev) {
    return (
      (ev.id || '') + ' ' +
      (ev.timestamp || '') + ' ' +
      (ev.host || '') + ' ' +
      (ev.eventType || '') + ' ' +
      (ev.source || '') + ' ' +
      (ev.details || '') + ' ' +
      JSON.stringify(ev.payload || {})
    );
  }

  function getLogFieldValues(ev, fieldName) {
    const p = ev.payload || {};
    const norm = String(fieldName || '').toLowerCase().replace(/[^a-z0-9]/g, '');
    const vals = [];

    if (!norm || norm === 'keywords' || norm === 'raw' || norm === 'all') {
      return [buildFullEventText(ev)];
    }
    if (norm === 'host' || norm === 'hostname' || norm === 'computer' || norm === 'endpoint') {
      vals.push(ev.host, p.host);
    } else if (norm === 'eventtype' || norm === 'category' || norm === 'type') {
      vals.push(ev.eventType);
    } else if (norm === 'source' || norm === 'image' || norm === 'process' || norm === 'processname') {
      vals.push(ev.source, p.process_name, p.image, p.service_name);
    } else if (norm === 'parentimage' || norm === 'parentprocess') {
      vals.push(p.parent_process, p.parent_image, ev.details);
    } else if (norm === 'commandline' || norm === 'cmdline' || norm === 'details' || norm === 'message') {
      vals.push(ev.details, p.command_line, p.cmdline, p.task_command);
    } else if (norm === 'destinationip' || norm === 'dstip' || norm === 'destip') {
      vals.push(p.dest_ip, p.dst_ip, p.answer);
    } else if (norm === 'sourceip' || norm === 'srcip') {
      vals.push(p.src_ip, p.host_ip);
    } else if (norm === 'ip') {
      vals.push(p.dest_ip, p.dst_ip, p.src_ip, p.host_ip, p.answer);
    } else if (norm === 'queryname' || norm === 'domain' || norm === 'destdomain' || norm === 'sni' || norm === 'url' || norm === 'hostheader') {
      vals.push(p.domain, p.dest_domain, p.query, p.url, p.sni, p.http_host, ev.details);
    } else if (norm === 'user' || norm === 'username' || norm === 'account') {
      vals.push(p.user, p.username, p.account);
    } else if (norm === 'hashes' || norm === 'sha256') {
      vals.push(p.sha256, p.hash, ev.details);
    } else if (norm === 'eventid' || norm === 'wineventid') {
      vals.push(p.win_event_id != null ? String(p.win_event_id) : '', p.event_id);
    } else {
      Object.keys(p).forEach((k) => {
        if (k.toLowerCase().replace(/[^a-z0-9]/g, '') === norm) {
          vals.push(p[k]);
        }
      });
      if (vals.length === 0) {
        vals.push(ev.details);
      }
    }

    return vals
      .filter((v) => v !== undefined && v !== null && String(v) !== '')
      .map((v) => String(v));
  }

  function matchSingleValue(candidateStr, patternRaw, modifiers) {
    const cand = String(candidateStr || '');
    const candLower = cand.toLowerCase();
    const pat = String(patternRaw || '');
    const patLower = pat.toLowerCase();

    if (modifiers.indexOf('re') !== -1) {
      try {
        return new RegExp(pat, 'i').test(cand);
      } catch (_) {
        return false;
      }
    }
    if (modifiers.indexOf('startswith') !== -1) {
      return candLower.startsWith(patLower);
    }
    if (modifiers.indexOf('endswith') !== -1) {
      return candLower.endsWith(patLower);
    }
    if (modifiers.indexOf('contains') !== -1) {
      return candLower.indexOf(patLower) !== -1;
    }
    // Wildcard support (*foo* or foo*)
    if (pat.indexOf('*') !== -1) {
      const escaped = pat.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*');
      try {
        return new RegExp('^' + escaped + '$', 'i').test(cand);
      } catch (_) {
        return false;
      }
    }
    return candLower === patLower || candLower.indexOf(patLower) !== -1;
  }

  function evalBooleanCondition(condStr, resolverFn) {
    const tokens = [];
    const re = /\(|\)|\b(?:and|or|not)\b|[^\s()]+/gi;
    let m;
    while ((m = re.exec(condStr)) !== null) {
      tokens.push(m[0]);
    }
    let pos = 0;

    function peek() {
      return tokens[pos] || null;
    }
    function consume() {
      return tokens[pos++] || null;
    }

    function parseOr() {
      let left = parseAnd();
      while (peek() && peek().toLowerCase() === 'or') {
        consume();
        const right = parseAnd();
        left = left || right;
      }
      return left;
    }

    function parseAnd() {
      let left = parseNot();
      while (peek() && peek().toLowerCase() === 'and') {
        consume();
        const right = parseNot();
        left = left && right;
      }
      return left;
    }

    function parseNot() {
      if (peek() && peek().toLowerCase() === 'not') {
        consume();
        return !parseNot();
      }
      return parsePrimary();
    }

    function parsePrimary() {
      const tok = peek();
      if (!tok) return false;
      if (tok === '(') {
        consume();
        const val = parseOr();
        if (peek() === ')') consume();
        return val;
      }
      consume();
      return Boolean(resolverFn(tok));
    }

    return parseOr();
  }

  function parseSigmaRule(ruleText) {
    const lines = String(ruleText || '').replace(/\r/g, '').split('\n');
    let title = 'Untitled Sigma Rule';
    let inDetection = false;
    let detIndent = -1;
    let currentBlock = null;
    let currentBlockIndent = -1;
    let currentField = null;
    const blocks = {};
    let condition = '';

    for (let i = 0; i < lines.length; i += 1) {
      const rawLine = lines[i];
      const trimmed = rawLine.trim();
      if (!trimmed || trimmed.startsWith('#')) continue;
      const indent = rawLine.search(/\S/);

      if (indent === 0 && /^title\s*:/i.test(trimmed)) {
        title = stripQuotes(trimmed.replace(/^title\s*:/i, ''));
        continue;
      }

      if (indent === 0 && /^detection\s*:/i.test(trimmed)) {
        inDetection = true;
        detIndent = indent;
        currentBlock = null;
        currentField = null;
        continue;
      }

      if (inDetection && indent <= detIndent) {
        inDetection = false;
        currentBlock = null;
        currentField = null;
        continue;
      }

      if (!inDetection) continue;

      if (/^condition\s*:/i.test(trimmed)) {
        condition = stripQuotes(trimmed.replace(/^condition\s*:/i, ''));
        currentBlock = null;
        currentField = null;
        continue;
      }

      // Named selection/filter block directly under detection:
      if ((currentBlock === null || indent <= currentBlockIndent) && /^[a-zA-Z0-9_-]+\s*:\s*$/.test(trimmed)) {
        const blockName = trimmed.replace(/\s*:\s*$/, '');
        blocks[blockName] = { kind: 'fields', fields: [], keywords: [] };
        currentBlock = blockName;
        currentBlockIndent = indent;
        currentField = null;
        continue;
      }

      if (!currentBlock) continue;
      const blk = blocks[currentBlock];

      // List item
      if (trimmed.startsWith('- ')) {
        const val = stripQuotes(trimmed.slice(2));
        if (currentField) {
          currentField.values.push(val);
        } else {
          blk.keywords.push(val);
        }
        continue;
      }

      // Field inside selection block
      const colonIdx = trimmed.indexOf(':');
      if (colonIdx !== -1) {
        const keyPart = trimmed.slice(0, colonIdx).trim();
        const valPart = trimmed.slice(colonIdx + 1).trim();
        const parts = keyPart.split('|').map((x) => x.trim()).filter(Boolean);
        const fieldName = parts[0];
        const modifiers = parts.slice(1).map((x) => x.toLowerCase());
        const fieldObj = {
          field: fieldName,
          modifiers: modifiers,
          values: []
        };
        if (valPart) {
          if (valPart.startsWith('[') && valPart.endsWith(']')) {
            valPart
              .slice(1, -1)
              .split(',')
              .map((x) => stripQuotes(x))
              .filter(Boolean)
              .forEach((v) => fieldObj.values.push(v));
          } else {
            fieldObj.values.push(stripQuotes(valPart));
          }
        }
        blk.fields.push(fieldObj);
        currentField = fieldObj;
      }
    }

    const blockNames = Object.keys(blocks);
    if (blockNames.length === 0) {
      return { error: 'Sigma syntax error: define at least one selection block under detection: (e.g., selection:).' };
    }
    if (!condition) {
      return { error: 'Sigma syntax error: missing detection condition (e.g., condition: selection and not filter).' };
    }

    return {
      format: 'sigma',
      title: title,
      blocks: blocks,
      blockNames: blockNames,
      condition: condition
    };
  }

  function evaluateSigmaAgainstEvent(parsed, ev) {
    const blockResults = {};
    const fullText = buildFullEventText(ev);

    parsed.blockNames.forEach((bName) => {
      const blk = parsed.blocks[bName];
      let matched = true;

      if (blk.keywords.length > 0) {
        const kwHit = blk.keywords.some((kw) => matchSingleValue(fullText, kw, ['contains']));
        if (!kwHit) matched = false;
      }

      if (matched && blk.fields.length > 0) {
        for (let i = 0; i < blk.fields.length; i += 1) {
          const f = blk.fields[i];
          if (f.values.length === 0) continue;
          const candidates = getLogFieldValues(ev, f.field);
          if (candidates.length === 0) {
            matched = false;
            break;
          }
          const requireAll = f.modifiers.indexOf('all') !== -1;
          const fieldMatched = requireAll
            ? f.values.every((val) => candidates.some((c) => matchSingleValue(c, val, f.modifiers)))
            : f.values.some((val) => candidates.some((c) => matchSingleValue(c, val, f.modifiers)));
          if (!fieldMatched) {
            matched = false;
            break;
          }
        }
      }

      if (blk.keywords.length === 0 && blk.fields.length === 0) {
        matched = false;
      }

      blockResults[bName] = matched;
    });

    // Normalize quantifiers like "1 of selection*" or "all of filter*"
    const expandedCond = parsed.condition.replace(
      /\b(all|\d+)\s+of\s+([a-zA-Z0-9_*]+)\b/gi,
      (_, quant, pattern) => {
        const qLower = quant.toLowerCase();
        const matchingNames =
          pattern.toLowerCase() === 'them'
            ? parsed.blockNames
            : parsed.blockNames.filter((n) => {
                const re = new RegExp('^' + pattern.replace(/\*/g, '.*') + '$', 'i');
                return re.test(n);
              });
        if (matchingNames.length === 0) return '__FALSE__';
        const trueCount = matchingNames.filter((n) => blockResults[n]).length;
        const ok = qLower === 'all' ? trueCount === matchingNames.length : trueCount >= Number(quant);
        return ok ? '__TRUE__' : '__FALSE__';
      }
    );

    return evalBooleanCondition(expandedCond, (tok) => {
      if (tok === '__TRUE__') return true;
      if (tok === '__FALSE__') return false;
      return Boolean(blockResults[tok]);
    });
  }

  function parseYaraRule(ruleText) {
    const src = String(ruleText || '');
    const headerMatch = /rule\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\{([\s\S]*)\}/i.exec(src);
    if (!headerMatch) {
      return { error: 'YARA syntax error: expected "rule RuleName { strings: ... condition: ... }".' };
    }
    const title = headerMatch[1];
    const body = headerMatch[2];
    const stringsMatch = /strings\s*:([\s\S]*?)condition\s*:/i.exec(body);
    const condMatch = /condition\s*:([\s\S]*)$/i.exec(body);

    if (!stringsMatch || !condMatch) {
      return { error: 'YARA syntax error: both "strings:" and "condition:" sections are required.' };
    }

    const stringsDef = {};
    const strLines = stringsMatch[1].replace(/\r/g, '').split('\n');
    strLines.forEach((line) => {
      const t = line.trim();
      if (!t || t.startsWith('//')) return;
      const mLit = /^(\$[a-zA-Z0-9_]+)\s*=\s*"([^"]+)"(.*)$/.exec(t);
      if (mLit) {
        stringsDef[mLit[1]] = {
          kind: 'literal',
          value: mLit[2],
          nocase: /\bnocase\b/i.test(mLit[3] || '')
        };
        return;
      }
      const mRe = /^(\$[a-zA-Z0-9_]+)\s*=\s*\/([^/]+)\/([a-z]*)/.exec(t);
      if (mRe) {
        stringsDef[mRe[1]] = {
          kind: 'regex',
          value: mRe[2],
          flags: mRe[3] || 'i'
        };
      }
    });

    const ids = Object.keys(stringsDef);
    if (ids.length === 0) {
      return { error: 'YARA syntax error: define at least one string identifier (e.g., $s1 = "indicator" nocase).' };
    }
    const condition = condMatch[1].trim().replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '').trim();
    if (!condition) {
      return { error: 'YARA syntax error: condition cannot be empty.' };
    }

    return {
      format: 'yara',
      title: title,
      stringsDef: stringsDef,
      stringIds: ids,
      condition: condition
    };
  }

  function evaluateYaraAgainstEvent(parsed, ev) {
    const fullText = buildFullEventText(ev);
    const fullLower = fullText.toLowerCase();
    const hits = {};

    parsed.stringIds.forEach((id) => {
      const def = parsed.stringsDef[id];
      if (def.kind === 'regex') {
        try {
          hits[id] = new RegExp(def.value, def.flags || 'i').test(fullText);
        } catch (_) {
          hits[id] = false;
        }
      } else {
        hits[id] = def.nocase
          ? fullLower.indexOf(def.value.toLowerCase()) !== -1
          : fullText.indexOf(def.value) !== -1;
      }
    });

    const expandedCond = parsed.condition.replace(
      /\b(any|all|\d+)\s+of\s+(them|\(\$[a-zA-Z0-9_*]+\))/gi,
      (_, quant, target) => {
        const qLower = quant.toLowerCase();
        let ids = parsed.stringIds;
        if (target.toLowerCase() !== 'them') {
          const pat = target.slice(1, -1);
          const re = new RegExp('^' + pat.replace(/\$/g, '\\$').replace(/\*/g, '.*') + '$', 'i');
          ids = parsed.stringIds.filter((x) => re.test(x));
        }
        if (ids.length === 0) return '__FALSE__';
        const cnt = ids.filter((x) => hits[x]).length;
        const ok =
          qLower === 'all'
            ? cnt === ids.length
            : qLower === 'any'
              ? cnt >= 1
              : cnt >= Number(quant);
        return ok ? '__TRUE__' : '__FALSE__';
      }
    );

    return evalBooleanCondition(expandedCond, (tok) => {
      if (tok === '__TRUE__') return true;
      if (tok === '__FALSE__') return false;
      return Boolean(hits[tok]);
    });
  }

  function testDetectionRule(ruleText, format, caseData) {
    const challenge = caseData && caseData.evaluation && caseData.evaluation.detectionChallenge;
    const trimmed = String(ruleText || '').trim();
    if (!trimmed) {
      return {
        valid: false,
        passed: false,
        error: 'Enter a Sigma or YARA detection rule before testing.'
      };
    }

    const effectiveFormat =
      format === 'yara' || (!format && /^\s*rule\s+/i.test(trimmed)) ? 'yara' : 'sigma';
    const parsed = effectiveFormat === 'yara' ? parseYaraRule(trimmed) : parseSigmaRule(trimmed);
    if (parsed.error) {
      return { valid: false, passed: false, format: effectiveFormat, error: parsed.error };
    }

    // Evaluate against full active case logs (including unlocked stages; if Stage 2 locked, still evaluate current corpus cleanly)
    const corpus = CTIOS.getActiveCaseLogs ? CTIOS.getActiveCaseLogs(caseData) : (caseData.logs || []);
    const targetEvents = corpus.filter((ev) => Boolean(ev.detectionTarget));
    const benignEvents = corpus.filter((ev) => !ev.detectionTarget);

    const truePositives = [];
    const falsePositives = [];
    const missedEvents = [];

    const matcher =
      effectiveFormat === 'yara'
        ? (ev) => evaluateYaraAgainstEvent(parsed, ev)
        : (ev) => evaluateSigmaAgainstEvent(parsed, ev);

    targetEvents.forEach((ev) => {
      if (matcher(ev)) {
        truePositives.push(ev);
      } else {
        missedEvents.push(ev);
      }
    });

    benignEvents.forEach((ev) => {
      if (matcher(ev)) {
        falsePositives.push(ev);
      }
    });

    const minTp = (challenge && challenge.minTruePositives) || Math.max(2, Math.ceil(targetEvents.length * 0.5));
    const passed = truePositives.length >= minTp && falsePositives.length === 0;

    return {
      valid: true,
      passed: passed,
      format: effectiveFormat,
      title: parsed.title,
      corpusSize: corpus.length,
      targetTotal: targetEvents.length,
      minTruePositives: minTp,
      truePositives: truePositives,
      falsePositives: falsePositives,
      missedEvents: missedEvents
    };
  }

  // Per-case persistent session state (activeTab + draft + lastReview)
  const caseSessionMap = new Map();

  function getCaseSession(caseData) {
    const caseId = caseData.caseId;
    if (caseSessionMap.has(caseId)) {
      return caseSessionMap.get(caseId);
    }

    const draft = {
      mitreSelected: [],
      tlp: '',
      detectionFormat: 'sigma',
      detectionRule: '',
      ctiVerdict: '',
      ctiConfidence: '',
      diamondAdversary: '',
      diamondCapability: '',
      diamondInfrastructure: '',
      diamondVictim: '',
      blufReport: ''
    };
    (caseData.evaluation.fields || []).forEach((f) => {
      draft[f.key] = '';
    });

    const parsed = safeStorageGetJson(reportDraftKey(caseId), null);
    if (parsed) {
      Object.assign(draft, parsed);
      if (!Array.isArray(draft.mitreSelected)) {
        draft.mitreSelected = [];
      }
    }

    const st = {
      activeTab: 'scratchpad',
      draft: draft,
      lastReview: null
    };
    caseSessionMap.set(caseId, st);
    return st;
  }

  function evaluateSubmission(draft, caseData, normalize) {
    const evalKey = caseData.evaluation;
    const items =
      typeof evalKey.evaluate === 'function'
        ? evalKey.evaluate(draft, normalize, normalizePayloadString)
        : [];

    // MITRE ATT&CK Evaluation (shared across all cases)
    const expectedIds = evalKey.mitreOptions.filter((m) => m.correct).map((m) => m.id);
    const selectedSet = new Set(draft.mitreSelected || []);
    const matchedCorrect = expectedIds.filter((id) => selectedSet.has(id));
    const falsePositives = (draft.mitreSelected || []).filter((id) => !expectedIds.includes(id));
    const missingCorrect = expectedIds.filter((id) => !selectedSet.has(id));

    if (missingCorrect.length === 0 && falsePositives.length === 0) {
      items.push({
        label: 'MITRE ATT&CK Mapping',
        status: 'pass',
        detail: 'Accurate. All ' + expectedIds.length + ' observed techniques selected with zero false positives.'
      });
    } else if (matchedCorrect.length > 0) {
      const notes = [];
      if (missingCorrect.length > 0) {
        notes.push(missingCorrect.length + ' observed technique(s) still missing from the attack chain.');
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
        detail: 'Select the MITRE ATT&CK techniques directly supported by evidence in the logs and mail telemetry.'
      });
    }

    // TLP Classification Evaluation (shared across all cases)
    if (draft.tlp === evalKey.recommendedTlp) {
      items.push({
        label: 'TLP Classification',
        status: 'pass',
        detail: 'Accurate. ' + evalKey.recommendedTlp + ' is the appropriate handling level for an active internal incident containing employee/host details shared on a need-to-know basis.'
      });
    } else if (draft.tlp === 'TLP:RED') {
      items.push({
        label: 'TLP Classification',
        status: 'warn',
        detail: 'TLP:RED is overly restrictive because SOC, IT, and Incident Response teams need to act on these IOCs internally. Consider the standard organizational need-to-know level.'
      });
    } else if (draft.tlp) {
      items.push({
        label: 'TLP Classification',
        status: 'miss',
        detail: draft.tlp + ' permits broader disclosure than appropriate for an active internal incident containing employee/asset identifiers.'
      });
    } else {
      items.push({
        label: 'TLP Classification',
        status: 'miss',
        detail: 'Missing. Select an appropriate Traffic Light Protocol classification before distributing the briefing.'
      });
    }

    // Optional CTI Assessment Evaluation (when explicitly configured with expected answers;
    // BLUF Executive Report is intentionally never auto-graded)
    if (evalKey.ctiAssessment && typeof evalKey.ctiAssessment === 'object') {
      const ctiCfg = evalKey.ctiAssessment;
      if (ctiCfg.expectedVerdict) {
        if (draft.ctiVerdict === ctiCfg.expectedVerdict) {
          items.push({
            label: 'CTI Assessment Verdict',
            status: 'pass',
            detail: 'Accurate. ' + ctiCfg.expectedVerdict + ' aligns with the corroborated telemetry.'
          });
        } else if (draft.ctiVerdict) {
          items.push({
            label: 'CTI Assessment Verdict',
            status: 'miss',
            detail:
              'Selected "' + draft.ctiVerdict + '". Re-evaluate the corroborating evidence before finalizing the incident verdict.'
          });
        } else {
          items.push({
            label: 'CTI Assessment Verdict',
            status: 'miss',
            detail: 'Missing. Select an analytic verdict (True Positive, Benign False Positive, or Inconclusive).'
          });
        }
      }

      if (ctiCfg.expectedConfidence) {
        const allowedConf = Array.isArray(ctiCfg.expectedConfidence)
          ? ctiCfg.expectedConfidence
          : [ctiCfg.expectedConfidence];
        if (allowedConf.includes(draft.ctiConfidence)) {
          items.push({
            label: 'Analytic Confidence Level',
            status: 'pass',
            detail: 'Well-calibrated (' + draft.ctiConfidence + ') given the quality and corroboration of available evidence.'
          });
        } else if (draft.ctiConfidence) {
          items.push({
            label: 'Analytic Confidence Level',
            status: 'warn',
            detail:
              'Selected "' + draft.ctiConfidence + '". Reassess whether independent sources fully corroborate this attribution/verdict.'
          });
        } else {
          items.push({
            label: 'Analytic Confidence Level',
            status: 'miss',
            detail: 'Missing. Assign a confidence level (Low, Moderate, or High) to your intelligence assessment.'
          });
        }
      }
    }

    // Detection Engineering (Sigma / YARA) Evaluation (when defined on scenario)
    let detectionResult = null;
    if (evalKey.detectionChallenge) {
      detectionResult = testDetectionRule(draft.detectionRule, draft.detectionFormat, caseData);
      if (detectionResult.passed) {
        items.push({
          label: 'Detection Engineering (' + detectionResult.format.toUpperCase() + ' Rule)',
          status: 'pass',
          detail:
            'Validated with 0 False Positives across ' + detectionResult.corpusSize + ' case logs (' +
            detectionResult.truePositives.length + '/' + detectionResult.targetTotal + ' malicious events caught).'
        });
      } else if (!detectionResult.valid) {
        items.push({
          label: 'Detection Engineering (Sigma / YARA Rule)',
          status: 'miss',
          detail: detectionResult.error || 'Write and test a Sigma or YARA detection rule with 0 False Positives.'
        });
      } else if (detectionResult.falsePositives.length > 0) {
        items.push({
          label: 'Detection Engineering (' + detectionResult.format.toUpperCase() + ' Rule)',
          status: 'warn',
          detail:
            'Rule triggered ' + detectionResult.falsePositives.length + ' False Positive(s) on benign noise (' +
            detectionResult.truePositives.length + '/' + detectionResult.targetTotal +
            ' True Positives). Tighten your selection or add a filter block to achieve 0 False Positives.'
        });
      } else {
        items.push({
          label: 'Detection Engineering (' + detectionResult.format.toUpperCase() + ' Rule)',
          status: 'warn',
          detail:
            'Only caught ' + detectionResult.truePositives.length + ' malicious event(s) (minimum required: ' +
            detectionResult.minTruePositives + '). Broaden your rule to cover the confirmed implant/C2/persistence indicators.'
        });
      }
    }

    const passedCount = items.filter((i) => i.status === 'pass').length;
    return {
      caseId: caseData.caseId,
      submittedAt: new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC',
      submittedIso: new Date().toISOString(),
      hardcore: Boolean(CTIOS.isHardcoreMode && CTIOS.isHardcoreMode()),
      passedCount: passedCount,
      totalCount: items.length,
      items: items,
      detectionResult: detectionResult,
      draftSnapshot: JSON.parse(JSON.stringify(draft))
    };
  }

  /* ------------------------------------------------------------------------
     Markdown Briefing Export
     ------------------------------------------------------------------------ */
  function buildMarkdownBriefing(review, caseData) {
    const d = review.draftSnapshot;
    const scratchpad = safeStorageGet(scratchpadKey(caseData.caseId), '').trim();
    const mitreMap = new Map(caseData.evaluation.mitreOptions.map((m) => [m.id, m]));

    const iocRows = (caseData.evaluation.fields || []).map((f) => {
      const rawVal = (d[f.key] || '').trim();
      const shouldKeepRaw =
        f.stixType === 'sha256' ||
        f.stixType === 'apikey' ||
        f.stixType === 'threat_actor' ||
        f.stixType === 'persistence' ||
        f.stixType === 'host' ||
        f.stixType === 'artifact';
      const displayVal = shouldKeepRaw ? (rawVal || 'N/A') : defangForBriefing(rawVal);
      return '| ' + f.label + ' | `' + displayVal + '` |';
    });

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

    const detectionSection = [];
    if (caseData.evaluation.detectionChallenge && d.detectionRule && d.detectionRule.trim()) {
      const fmt = d.detectionFormat === 'yara' ? 'yara' : 'yaml';
      const detRes = review.detectionResult;
      detectionSection.push(
        '',
        '## Detection Engineering Rule (' + (fmt === 'yara' ? 'YARA' : 'Sigma') + ')',
        '',
        detRes && detRes.valid
          ? '- **Validation Result:** ' +
            (detRes.passed ? 'PASS' : 'NEEDS TUNING') +
            ' (`True Positives`: ' + detRes.truePositives.length + '/' + detRes.targetTotal +
            ', `False Positives`: ' + detRes.falsePositives.length + ')'
          : '- **Validation Result:** Submitted',
        '',
        '```' + fmt,
        d.detectionRule.trim(),
        '```'
      );
    }

    const ctiSection = [];
    if (caseData.evaluation.ctiAssessment) {
      ctiSection.push(
        '',
        '## CTI Assessment & Diamond Model Summary',
        '',
        '- **Verdict:** ' + (d.ctiVerdict || 'Unspecified'),
        '- **Analytic Confidence:** ' + (d.ctiConfidence || 'Unspecified'),
        '',
        '| Diamond Model Vertex | Assessment |',
        '| --- | --- |',
        '| Adversary | ' + ((d.diamondAdversary || '').trim() || 'N/A') + ' |',
        '| Capability | ' + ((d.diamondCapability || '').trim() || 'N/A') + ' |',
        '| Infrastructure | ' + ((d.diamondInfrastructure || '').trim() || 'N/A') + ' |',
        '| Victim | ' + ((d.diamondVictim || '').trim() || 'N/A') + ' |'
      );
      if (d.blufReport && d.blufReport.trim()) {
        ctiSection.push(
          '',
          '## BLUF Executive Report',
          '',
          d.blufReport.trim()
        );
      }
    }

    return [
      '# CTI Incident Briefing — ' + caseData.caseId,
      '',
      '- **Incident Title:** ' + caseData.title,
      '- **Classification:** ' + (d.tlp || 'Unspecified'),
      ...(review.hardcore ? ['- **Mode:** `HARDCORE` (Mentor Hints Disabled · Unlabelled GeoIP Map)'] : []),
      '- **Submitted:** ' + review.submittedAt,
      '- **Affected Asset:** `' + (caseData.affectedAsset || 'N/A') + '`',
      '- **Peer Review Score:** ' + review.passedCount + ' / ' + review.totalCount + ' criteria verified',
      ...ctiSection,
      '',
      '## Confirmed Indicators of Compromise (Defanged)',
      '',
      '| Indicator Type | Value |',
      '| --- | --- |',
      ...iocRows,
      '',
      '## MITRE ATT&CK Mapping',
      '',
      ...selectedMitreLines,
      ...detectionSection,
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

  /* ------------------------------------------------------------------------
     Standards-Compliant STIX 2.1 JSON Bundle Export
     ------------------------------------------------------------------------ */
  const TLP_STIX_MARKINGS = {
    'TLP:CLEAR': {
      id: 'marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9',
      name: 'TLP:CLEAR',
      tlp: 'clear'
    },
    'TLP:GREEN': {
      id: 'marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da',
      name: 'TLP:GREEN',
      tlp: 'green'
    },
    'TLP:AMBER': {
      id: 'marking-definition--f88d31f6-486f-44da-b317-01333bde0b82',
      name: 'TLP:AMBER',
      tlp: 'amber'
    },
    'TLP:RED': {
      id: 'marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed',
      name: 'TLP:RED',
      tlp: 'red'
    }
  };

  function stixEscape(val) {
    return String(val).replace(/\\/g, '\\\\').replace(/'/g, "\\'");
  }

  function buildStixPatternForField(field, rawValue, normalize) {
    const trimmed = String(rawValue || '').trim();
    if (!trimmed) return null;

    const cleanHash = trimmed.toLowerCase().replace(/^sha-?256:\s*/i, '');
    if (/^[a-f0-9]{64}$/i.test(cleanHash)) {
      return {
        pattern: "[file:hashes.'SHA-256' = '" + stixEscape(cleanHash) + "']",
        indicatorTypes: ['malicious-activity'],
        cleanValue: cleanHash
      };
    }

    if (field.stixType === 'ipv4') {
      const ip = normalize(trimmed);
      if (ip) {
        return {
          pattern: "[ipv4-addr:value = '" + stixEscape(ip) + "']",
          indicatorTypes: ['malicious-activity'],
          cleanValue: ip
        };
      }
    }

    if (field.stixType === 'domain') {
      const domain = normalize(trimmed);
      if (domain) {
        return {
          pattern: "[domain-name:value = '" + stixEscape(domain) + "']",
          indicatorTypes: ['malicious-activity'],
          cleanValue: domain
        };
      }
    }

    // URL or filename artifact
    const normPayload = normalizePayloadString(trimmed);
    if (/^https?:\/\//i.test(normPayload)) {
      return {
        pattern: "[url:value = '" + stixEscape(normPayload) + "']",
        indicatorTypes: ['malicious-activity'],
        cleanValue: normPayload
      };
    }
    return {
      pattern: "[file:name = '" + stixEscape(normPayload) + "']",
      indicatorTypes: ['malicious-activity'],
      cleanValue: normPayload
    };
  }

  function buildStixBundle(review, caseData, normalize) {
    const nowIso = review.submittedIso || new Date().toISOString();
    const d = review.draftSnapshot;
    const identityId = 'identity--' + generateUuidV4();

    const tlpChoice = TLP_STIX_MARKINGS[d.tlp] || TLP_STIX_MARKINGS['TLP:AMBER'];
    const markingObj = {
      type: 'marking-definition',
      spec_version: '2.1',
      id: tlpChoice.id,
      created: '2017-01-20T00:00:00.000Z',
      name: tlpChoice.name,
      definition_type: 'tlp',
      definition: {
        tlp: tlpChoice.tlp
      }
    };

    const identityObj = {
      type: 'identity',
      spec_version: '2.1',
      id: identityId,
      created: nowIso,
      modified: nowIso,
      name: 'Meridian Logistics CTI Desk',
      identity_class: 'organization',
      sectors: ['transportation'],
      contact_information: 'cti-desk@meridian-logistics.eu'
    };

    const objects = [identityObj, markingObj];

    // Indicators & Threat Actors from submitted fields
    (caseData.evaluation.fields || []).forEach((field) => {
      const rawVal = String(d[field.key] || '').trim();
      if (!rawVal) return;

      if (field.stixType === 'threat_actor') {
        objects.push({
          type: 'threat-actor',
          spec_version: '2.1',
          id: 'threat-actor--' + generateUuidV4(),
          created_by_ref: identityId,
          created: nowIso,
          modified: nowIso,
          name: rawVal,
          description: 'Attributed threat actor handle identified during ' + caseData.caseId + ' (' + caseData.title + ').',
          threat_actor_types: ['cybercriminal'],
          object_marking_refs: [markingObj.id]
        });
        return;
      }

      if (field.stixType === 'persistence') {
        const isReg = /hkcu|hklm|software\\|currentversion\\run/i.test(rawVal);
        objects.push({
          type: 'indicator',
          spec_version: '2.1',
          id: 'indicator--' + generateUuidV4(),
          created_by_ref: identityId,
          created: nowIso,
          modified: nowIso,
          name: caseData.caseId + ' — ' + field.label,
          description: 'Persistence mechanism observed in ' + caseData.caseId + '.',
          indicator_types: ['malicious-activity'],
          pattern: isReg
            ? "[windows-registry-key:key = '" + stixEscape(rawVal) + "']"
            : "[x-sentinel-persistence:value = '" + stixEscape(rawVal) + "']",
          pattern_type: 'stix',
          valid_from: nowIso,
          object_marking_refs: [markingObj.id]
        });
        return;
      }

      if (field.stixType === 'apikey') {
        objects.push({
          type: 'indicator',
          spec_version: '2.1',
          id: 'indicator--' + generateUuidV4(),
          created_by_ref: identityId,
          created: nowIso,
          modified: nowIso,
          name: caseData.caseId + ' — ' + field.label,
          description: 'Compromised / leaked API credential observed in ' + caseData.caseId + '.',
          indicator_types: ['compromised'],
          pattern: "[x-sentinel-credential:value = '" + stixEscape(rawVal) + "']",
          pattern_type: 'stix',
          valid_from: nowIso,
          object_marking_refs: [markingObj.id]
        });
        return;
      }

      const built = buildStixPatternForField(field, rawVal, normalize);
      if (!built) return;
      objects.push({
        type: 'indicator',
        spec_version: '2.1',
        id: 'indicator--' + generateUuidV4(),
        created_by_ref: identityId,
        created: nowIso,
        modified: nowIso,
        name: caseData.caseId + ' — ' + field.label,
        description: 'Analyst-reported indicator for ' + caseData.caseId + ' (' + caseData.title + ').',
        indicator_types: built.indicatorTypes,
        pattern: built.pattern,
        pattern_type: 'stix',
        valid_from: nowIso,
        object_marking_refs: [markingObj.id]
      });
    });

    // Verified MITRE ATT&CK attack-pattern objects
    const mitreMap = new Map(caseData.evaluation.mitreOptions.map((m) => [m.id, m]));
    (d.mitreSelected || []).forEach((techId) => {
      const opt = mitreMap.get(techId);
      if (!opt || !opt.correct) return;
      const urlPath = opt.id.replace('.', '/');
      objects.push({
        type: 'attack-pattern',
        spec_version: '2.1',
        id: 'attack-pattern--' + generateUuidV4(),
        created_by_ref: identityId,
        created: nowIso,
        modified: nowIso,
        name: opt.name,
        description: opt.reason,
        kill_chain_phases: [
          {
            kill_chain_name: 'mitre-attack',
            phase_name: opt.tactic.toLowerCase().replace(/\s+/g, '-')
          }
        ],
        external_references: [
          {
            source_name: 'mitre-attack',
            external_id: opt.id,
            url: 'https://attack.mitre.org/techniques/' + urlPath + '/'
          }
        ],
        object_marking_refs: [markingObj.id]
      });
    });

    // Detection Engineering Sigma/YARA Indicator SDO
    if (caseData.evaluation.detectionChallenge && d.detectionRule && d.detectionRule.trim()) {
      const pType = d.detectionFormat === 'yara' ? 'yara' : 'sigma';
      objects.push({
        type: 'indicator',
        spec_version: '2.1',
        id: 'indicator--' + generateUuidV4(),
        created_by_ref: identityId,
        created: nowIso,
        modified: nowIso,
        name: caseData.caseId + ' — ' + pType.toUpperCase() + ' Detection Rule',
        description:
          'Analyst-authored ' + pType.toUpperCase() + ' detection rule validated against ' +
          caseData.caseId + ' telemetry.',
        indicator_types: ['malicious-activity'],
        pattern: d.detectionRule.trim(),
        pattern_type: pType,
        valid_from: nowIso,
        object_marking_refs: [markingObj.id]
      });
    }

    return {
      type: 'bundle',
      spec_version: '2.1',
      id: 'bundle--' + generateUuidV4(),
      objects: objects
    };
  }

  function downloadFile(filename, content, mimeType) {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  let unsubScratchpadAppend = null;

  function cleanupNotesListeners() {
    if (unsubScratchpadAppend) {
      unsubScratchpadAppend();
      unsubScratchpadAppend = null;
    }
  }

  /* ------------------------------------------------------------------------
     Render CaseNotes & Incident Report Window
     ------------------------------------------------------------------------ */
  function renderNotesApp(container) {
    cleanupNotesListeners();
    const caseData = CTIOS.getActiveCase ? CTIOS.getActiveCase() : null;
    const normalize = CTIOS.normalizeIndicator;

    if (!caseData || !caseData.evaluation) {
      container.innerHTML = '<div class="logs-empty">Active case evaluation dataset unavailable.</div>';
      return;
    }

    const evalKey = caseData.evaluation;
    const sessionState = getCaseSession(caseData);
    const initialScratchpad = safeStorageGet(scratchpadKey(caseData.caseId), '');

    const fieldsHtml = (evalKey.fields || [])
      .map(
        (f) =>
          '<div class="report-field">' +
            '<label class="report-label" for="rpt-' + escapeHtml(f.key) + '">' +
              escapeHtml(f.label) +
              '<span class="report-label-hint">' + escapeHtml(f.hint || '') + '</span>' +
            '</label>' +
            '<input id="rpt-' + escapeHtml(f.key) + '" data-field-key="' + escapeHtml(f.key) + '" type="text" class="app-input app-input-mono report-text-input" placeholder="' + escapeHtml(f.placeholder || '') + '">' +
          '</div>'
      )
      .join('');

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

    const tlpOptions = Array.isArray(evalKey.tlpOptions) && evalKey.tlpOptions.length
      ? evalKey.tlpOptions
      : CTIOS.DEFAULT_TLP_OPTIONS;
    const tlpOptionsHtml =
      '<option value="">Select TLP classification...</option>' +
      tlpOptions
        .map(
          (opt) =>
            '<option value="' + escapeHtml(opt.value) + '"' +
            (sessionState.draft.tlp === opt.value ? ' selected' : '') +
            '>' + escapeHtml(opt.label) + '</option>'
        )
        .join('');

    const ctiCfg = evalKey.ctiAssessment || null;
    const ctiEnabled = Boolean(ctiCfg && (ctiCfg === true || ctiCfg.enabled !== false));
    const ctiAssessmentHtml = ctiEnabled
      ? '<div class="cti-assessment-section">' +
          '<div class="cti-assessment-header">' +
            '<div>' +
              '<div class="cti-assessment-title">CTI Assessment &amp; Diamond Model</div>' +
              '<p class="cti-assessment-desc">Structured analytic judgment, Diamond Model summary, and executive Bottom Line Up Front (BLUF) briefing.</p>' +
            '</div>' +
          '</div>' +
          '<div class="cti-assessment-row">' +
            '<div class="report-field">' +
              '<label class="report-label" for="rpt-cti-verdict">Verdict<span class="report-label-hint">Analytic determination</span></label>' +
              '<select id="rpt-cti-verdict" class="app-select">' +
                '<option value="">Select incident verdict...</option>' +
                CTI_VERDICT_OPTIONS.map(
                  (v) =>
                    '<option value="' + escapeHtml(v) + '"' +
                    (sessionState.draft.ctiVerdict === v ? ' selected' : '') +
                    '>' + escapeHtml(v) + '</option>'
                ).join('') +
              '</select>' +
            '</div>' +
            '<div class="report-field">' +
              '<label class="report-label" for="rpt-cti-confidence">Confidence Level<span class="report-label-hint">Source corroboration</span></label>' +
              '<select id="rpt-cti-confidence" class="app-select">' +
                '<option value="">Select confidence level...</option>' +
                CTI_CONFIDENCE_OPTIONS.map(
                  (c) =>
                    '<option value="' + escapeHtml(c) + '"' +
                    (sessionState.draft.ctiConfidence === c ? ' selected' : '') +
                    '>' + escapeHtml(c) + '</option>'
                ).join('') +
              '</select>' +
            '</div>' +
          '</div>' +
          '<div class="report-field">' +
            '<span class="report-label">Diamond Model Summary<span class="report-label-hint">4-vertex intrusion model</span></span>' +
            '<div class="diamond-grid">' +
              '<div class="diamond-cell">' +
                '<label class="diamond-label" for="rpt-dm-adversary">Adversary</label>' +
                '<input id="rpt-dm-adversary" type="text" class="app-input app-input-mono" placeholder="Threat actor / cluster / handle...">' +
              '</div>' +
              '<div class="diamond-cell">' +
                '<label class="diamond-label" for="rpt-dm-capability">Capability</label>' +
                '<input id="rpt-dm-capability" type="text" class="app-input app-input-mono" placeholder="Malware, exploit, TTPs...">' +
              '</div>' +
              '<div class="diamond-cell">' +
                '<label class="diamond-label" for="rpt-dm-infrastructure">Infrastructure</label>' +
                '<input id="rpt-dm-infrastructure" type="text" class="app-input app-input-mono" placeholder="C2 IPs, domains, relays...">' +
              '</div>' +
              '<div class="diamond-cell">' +
                '<label class="diamond-label" for="rpt-dm-victim">Victim</label>' +
                '<input id="rpt-dm-victim" type="text" class="app-input app-input-mono" placeholder="Targeted org, asset, user...">' +
              '</div>' +
            '</div>' +
          '</div>' +
          '<div class="report-field">' +
            '<div class="bluf-header-row">' +
              '<label class="report-label" for="rpt-bluf" style="margin:0">BLUF Executive Report<span class="report-label-hint">Not auto-graded · Copy for external review</span></label>' +
              '<button type="button" class="app-btn app-btn-xs bluf-copy-btn">Copy BLUF Report</button>' +
            '</div>' +
            '<textarea id="rpt-bluf" class="bluf-textarea" spellcheck="true" placeholder="' +
              escapeHtml(
                (ctiCfg && ctiCfg.blufPlaceholder) ||
                'Bottom Line Up Front: Summarize what happened, attribution & confidence rationale, operational impact, and priority containment/hunting actions...'
              ) +
            '"></textarea>' +
          '</div>' +
        '</div>'
      : '';

    const detChallenge = evalKey.detectionChallenge || null;
    const detectionHtml = detChallenge
      ? '<div class="detection-section">' +
          '<div class="detection-header">' +
            '<div>' +
              '<div class="detection-title">Detection Engineering (Sigma / YARA Rule)</div>' +
              '<p class="detection-desc">' + escapeHtml(detChallenge.prompt || 'Author a Sigma or YARA rule that catches the confirmed malicious telemetry with 0 False Positives against benign noise.') + '</p>' +
            '</div>' +
            '<div class="detection-controls">' +
              '<select id="rpt-det-format" class="app-select" style="width:126px" aria-label="Detection Rule Format">' +
                '<option value="sigma"' + (sessionState.draft.detectionFormat !== 'yara' ? ' selected' : '') + '>Sigma (YAML)</option>' +
                '<option value="yara"' + (sessionState.draft.detectionFormat === 'yara' ? ' selected' : '') + '>YARA Rule</option>' +
              '</select>' +
              '<button type="button" class="app-btn app-btn-xs det-template-btn">Load Starter Template</button>' +
              '<button type="button" class="app-btn app-btn-primary app-btn-xs det-test-btn">Test Against Case Logs / Artifacts</button>' +
            '</div>' +
          '</div>' +
          '<textarea id="rpt-det-rule" class="detection-editor" spellcheck="false" placeholder="Write a Sigma (YAML) or YARA detection rule here, then click Test Against Case Logs / Artifacts..."></textarea>' +
          '<div class="detection-result-mount"></div>' +
        '</div>'
      : '';

    container.innerHTML =
      '<div class="notes-app">' +
        '<div class="notes-tabs" role="tablist" aria-label="CaseNotes Sections">' +
          '<div class="notes-tab-group">' +
            '<button type="button" class="notes-tab" role="tab" data-tab="scratchpad">Scratchpad</button>' +
            '<button type="button" class="notes-tab" role="tab" data-tab="report">Incident Report</button>' +
          '</div>' +
          '<span class="notes-tab-meta">CASE: ' + escapeHtml(caseData.caseId) + '</span>' +
        '</div>' +

        '<section class="notes-panel" data-panel="scratchpad">' +
          '<div class="scratchpad-toolbar">' +
            '<span class="scratchpad-status">Auto-saved locally (' + escapeHtml(caseData.caseId) + ')</span>' +
            '<button type="button" class="app-btn app-btn-xs scratchpad-clear-btn">Clear Scratchpad</button>' +
          '</div>' +
          '<textarea class="scratchpad-textarea" spellcheck="false" placeholder="# ' + escapeHtml(caseData.caseId) + ' Analyst Scratchpad&#10;# Paste SHA-256 hashes, decoded commands, domains, IPs, and timeline notes here..."></textarea>' +
        '</section>' +

        '<section class="notes-panel" data-panel="report">' +
          '<div class="report-scroll">' +
            '<div class="report-header">' +
              '<h2 class="report-title">CTI Incident Triage Report // ' + escapeHtml(caseData.caseId) + '</h2>' +
              '<p class="report-subtitle">' + escapeHtml(caseData.title) + ' (' + escapeHtml(caseData.difficulty || 'Active') + ') — Defanged IOCs (e.g. [.] or hxxp) are normalized on submission.</p>' +
            '</div>' +
            '<form class="report-form">' +
              fieldsHtml +
              '<div class="report-field">' +
                '<span class="report-label">MITRE ATT&amp;CK Techniques<span class="report-label-hint">Select all observed in ' + escapeHtml(caseData.caseId) + '</span></span>' +
                '<div class="mitre-grid">' + mitreHtml + '</div>' +
              '</div>' +
              '<div class="report-field">' +
                '<label class="report-label" for="rpt-tlp">TLP Classification<span class="report-label-hint">Handling restriction</span></label>' +
                '<select id="rpt-tlp" class="app-select">' + tlpOptionsHtml + '</select>' +
              '</div>' +
              ctiAssessmentHtml +
              detectionHtml +
              '<div class="report-actions">' +
                '<button type="submit" class="app-btn app-btn-submit report-submit-btn">Submit Report to Lead Analyst</button>' +
                '<button type="button" class="app-btn report-export-btn" disabled>Export Briefing (.md)</button>' +
                '<button type="button" class="app-btn report-stix-btn" disabled>Export STIX 2.1 (.json)</button>' +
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
    const textInputs = container.querySelectorAll('.report-text-input');
    const tlpSelect = container.querySelector('#rpt-tlp');
    const mitreCheckboxes = container.querySelectorAll('input[name="mitre"]');
    const ctiVerdictSelect = container.querySelector('#rpt-cti-verdict');
    const ctiConfidenceSelect = container.querySelector('#rpt-cti-confidence');
    const dmAdversaryInput = container.querySelector('#rpt-dm-adversary');
    const dmCapabilityInput = container.querySelector('#rpt-dm-capability');
    const dmInfrastructureInput = container.querySelector('#rpt-dm-infrastructure');
    const dmVictimInput = container.querySelector('#rpt-dm-victim');
    const blufTextarea = container.querySelector('#rpt-bluf');
    const blufCopyBtn = container.querySelector('.bluf-copy-btn');
    const detFormatSelect = container.querySelector('#rpt-det-format');
    const detRuleTextarea = container.querySelector('#rpt-det-rule');
    const detTemplateBtn = container.querySelector('.det-template-btn');
    const detTestBtn = container.querySelector('.det-test-btn');
    const detResultMount = container.querySelector('.detection-result-mount');
    const exportBtn = container.querySelector('.report-export-btn');
    const stixBtn = container.querySelector('.report-stix-btn');
    const reviewMount = container.querySelector('.report-review-mount');

    scratchpadEl.value = initialScratchpad;
    textInputs.forEach((input) => {
      const k = input.dataset.fieldKey;
      input.value = sessionState.draft[k] || '';
    });
    if (dmAdversaryInput) dmAdversaryInput.value = sessionState.draft.diamondAdversary || '';
    if (dmCapabilityInput) dmCapabilityInput.value = sessionState.draft.diamondCapability || '';
    if (dmInfrastructureInput) dmInfrastructureInput.value = sessionState.draft.diamondInfrastructure || '';
    if (dmVictimInput) dmVictimInput.value = sessionState.draft.diamondVictim || '';
    if (blufTextarea) blufTextarea.value = sessionState.draft.blufReport || '';
    if (detRuleTextarea) {
      detRuleTextarea.value = sessionState.draft.detectionRule || '';
    }

    function renderDetectionTestResult(res) {
      if (!detResultMount || !res) return;
      if (!res.valid) {
        detResultMount.innerHTML =
          '<div class="detection-result-box">' +
            '<div class="detection-result-head">' +
              '<span class="detection-result-title">Rule Validation Error</span>' +
              '<span class="verdict-badge verdict-malicious">Syntax Error</span>' +
            '</div>' +
            '<div class="detection-detail-list">' + escapeHtml(res.error) + '</div>' +
          '</div>';
        return;
      }

      const tpCount = res.truePositives.length;
      const fpCount = res.falsePositives.length;
      const missedCount = res.missedEvents.length;
      const badgeCls = res.passed ? 'verdict-clean' : 'verdict-malicious';
      const badgeTxt = res.passed ? 'PASS · 0 False Positives' : 'FAIL · Needs Tuning';

      const detailLines = [];
      detailLines.push(
        'Matched Malicious Events (' + tpCount + '/' + res.targetTotal + '): ' +
        (tpCount ? res.truePositives.map((e) => e.id + ' [' + e.host + ']').join(', ') : 'None')
      );
      if (fpCount > 0) {
        detailLines.push(
          'False Positives (' + fpCount + ' — must be 0): ' +
          res.falsePositives
            .slice(0, 4)
            .map((e) => e.id + ' [' + e.host + ' · ' + e.source + ']')
            .join(', ') +
          (fpCount > 4 ? ' (+' + (fpCount - 4) + ' more)' : '')
        );
      } else {
        detailLines.push('False Positives: 0 benign events triggered across ' + res.corpusSize + ' case logs.');
      }
      if (missedCount > 0 && !res.passed && fpCount === 0) {
        detailLines.push(
          'Coverage Tip: Minimum ' + res.minTruePositives + ' True Positives required. Uncaught target hosts: ' +
          Array.from(new Set(res.missedEvents.map((e) => e.host))).join(', ')
        );
      }

      detResultMount.innerHTML =
        '<div class="detection-result-box">' +
          '<div class="detection-result-head">' +
            '<span class="detection-result-title">Detection Test Result · ' + escapeHtml((res.format || 'sigma').toUpperCase()) + ' (' + res.corpusSize + ' logs scanned)</span>' +
            '<span class="verdict-badge ' + badgeCls + '">' + escapeHtml(badgeTxt) + '</span>' +
          '</div>' +
          '<div class="detection-metrics-grid">' +
            '<div class="detection-metric-card">' +
              '<span class="detection-metric-label">True Positives</span>' +
              '<span class="detection-metric-val ' + (tpCount >= res.minTruePositives ? 'is-ok' : 'is-warn') + '">' + tpCount + ' / ' + res.targetTotal + '</span>' +
            '</div>' +
            '<div class="detection-metric-card">' +
              '<span class="detection-metric-label">False Positives</span>' +
              '<span class="detection-metric-val ' + (fpCount === 0 ? 'is-ok' : 'is-bad') + '">' + fpCount + '</span>' +
            '</div>' +
            '<div class="detection-metric-card">' +
              '<span class="detection-metric-label">Missed Events</span>' +
              '<span class="detection-metric-val">' + missedCount + '</span>' +
            '</div>' +
          '</div>' +
          '<div class="detection-detail-list">' + escapeHtml(detailLines.join('\n')) + '</div>' +
        '</div>';
    }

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
      const nextDraft = {
        mitreSelected: Array.from(mitreCheckboxes)
          .filter((cb) => cb.checked)
          .map((cb) => cb.value),
        tlp: tlpSelect.value,
        detectionFormat: detFormatSelect ? detFormatSelect.value : 'sigma',
        detectionRule: detRuleTextarea ? detRuleTextarea.value : '',
        ctiVerdict: ctiVerdictSelect ? ctiVerdictSelect.value : '',
        ctiConfidence: ctiConfidenceSelect ? ctiConfidenceSelect.value : '',
        diamondAdversary: dmAdversaryInput ? dmAdversaryInput.value : '',
        diamondCapability: dmCapabilityInput ? dmCapabilityInput.value : '',
        diamondInfrastructure: dmInfrastructureInput ? dmInfrastructureInput.value : '',
        diamondVictim: dmVictimInput ? dmVictimInput.value : '',
        blufReport: blufTextarea ? blufTextarea.value : ''
      };
      textInputs.forEach((input) => {
        nextDraft[input.dataset.fieldKey] = input.value;
        if (CTIOS.notifyMilestone && input.value && input.value.trim().length >= 3) {
          CTIOS.notifyMilestone('notes', input.value.trim());
        }
      });
      sessionState.draft = nextDraft;
      safeStorageSetJson(reportDraftKey(caseData.caseId), sessionState.draft);
    }

    function renderReview(review) {
      if (!review) {
        reviewMount.innerHTML = '';
        exportBtn.disabled = true;
        stixBtn.disabled = true;
        return;
      }

      exportBtn.disabled = false;
      stixBtn.disabled = false;
      const allPassed = review.passedCount === review.totalCount;
      const summaryClass = allPassed ? 'verdict-clean' : 'verdict-neutral';
      const summaryText =
        review.passedCount + '/' + review.totalCount + (allPassed ? ' Verified · Approved' : ' Verified · Needs Revision');
      const hcBadge = review.hardcore ? '<span class="hardcore-review-badge">HARDCORE</span>' : '';

      reviewMount.innerHTML =
        '<div class="review-panel">' +
          '<div class="review-header">' +
            '<span class="review-title">Lead Analyst Peer Review (Marek Novák) · ' + escapeHtml(review.submittedAt) + '</span>' +
            '<div style="display:flex;align-items:center;gap:6px">' +
              hcBadge +
              '<span class="verdict-badge ' + summaryClass + '">' + escapeHtml(summaryText) + '</span>' +
            '</div>' +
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

    scratchpadEl.addEventListener('input', () => {
      const ok = safeStorageSet(scratchpadKey(caseData.caseId), scratchpadEl.value);
      const now = new Date();
      const ts =
        String(now.getHours()).padStart(2, '0') + ':' +
        String(now.getMinutes()).padStart(2, '0') + ':' +
        String(now.getSeconds()).padStart(2, '0');
      scratchpadStatusEl.textContent = ok
        ? 'Saved locally (' + caseData.caseId + ') at ' + ts
        : 'Session memory (localStorage unavailable)';
    });

    scratchpadClearBtn.addEventListener('click', () => {
      scratchpadEl.value = '';
      safeStorageSet(scratchpadKey(caseData.caseId), '');
      scratchpadStatusEl.textContent = 'Scratchpad cleared (' + caseData.caseId + ')';
      scratchpadEl.focus();
    });

    textInputs.forEach((el) => {
      el.addEventListener('input', syncDraftFromDom);
    });
    tlpSelect.addEventListener('change', syncDraftFromDom);
    mitreCheckboxes.forEach((cb) => cb.addEventListener('change', syncDraftFromDom));

    if (ctiVerdictSelect) ctiVerdictSelect.addEventListener('change', syncDraftFromDom);
    if (ctiConfidenceSelect) ctiConfidenceSelect.addEventListener('change', syncDraftFromDom);
    [dmAdversaryInput, dmCapabilityInput, dmInfrastructureInput, dmVictimInput, blufTextarea].forEach((el) => {
      if (el) el.addEventListener('input', syncDraftFromDom);
    });
    if (blufCopyBtn) {
      blufCopyBtn.addEventListener('click', () => {
        syncDraftFromDom();
        copyText(buildBlufClipboardText(sessionState.draft, caseData), blufCopyBtn);
      });
    }

    if (detFormatSelect) {
      detFormatSelect.addEventListener('change', syncDraftFromDom);
    }
    if (detRuleTextarea) {
      detRuleTextarea.addEventListener('input', syncDraftFromDom);
    }
    if (detTemplateBtn && detChallenge) {
      detTemplateBtn.addEventListener('click', () => {
        const fmt = detFormatSelect ? detFormatSelect.value : 'sigma';
        const tpl =
          fmt === 'yara'
            ? (detChallenge.yaraStarter ||
                'rule INC_Detection_Rule {\n  strings:\n    $a = "replace_with_ioc_1" nocase\n    $b = "replace_with_ioc_2" nocase\n  condition:\n    any of them\n}')
            : (detChallenge.sigmaStarter ||
                'title: ' + caseData.caseId + ' Detection Rule\ndetection:\n  selection:\n    CommandLine|contains:\n      - \'replace_with_ioc\'\n  filter_benign:\n    User|contains: \'svc-\'\n  condition: selection and not filter_benign');
        if (detRuleTextarea) {
          detRuleTextarea.value = tpl;
          syncDraftFromDom();
          detRuleTextarea.focus();
        }
      });
    }
    if (detTestBtn) {
      detTestBtn.addEventListener('click', () => {
        syncDraftFromDom();
        const res = testDetectionRule(
          sessionState.draft.detectionRule,
          sessionState.draft.detectionFormat,
          caseData
        );
        renderDetectionTestResult(res);
      });
    }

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

    exportBtn.addEventListener('click', () => {
      if (!sessionState.lastReview) return;
      const md = buildMarkdownBriefing(sessionState.lastReview, caseData);
      downloadFile(caseData.caseId + '_CTI_Briefing.md', md, 'text/markdown;charset=utf-8');
    });

    stixBtn.addEventListener('click', () => {
      if (!sessionState.lastReview) return;
      const bundle = buildStixBundle(sessionState.lastReview, caseData, normalize);
      downloadFile(
        caseData.caseId + '_STIX21.json',
        JSON.stringify(bundle, null, 2),
        'application/stix+json;charset=utf-8'
      );
    });

    if (CTIOS.bus) {
      unsubScratchpadAppend = CTIOS.bus.on('scratchpad:appended', (ev) => {
        if (!ev || ev.caseId !== caseData.caseId) return;
        scratchpadEl.value = ev.fullText;
        scratchpadStatusEl.textContent = 'Appended from pivot menu (' + caseData.caseId + ')';
      });
    }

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
        render: renderNotesApp,
        onClose: cleanupNotesListeners
      })
    );
  }
})(window);
