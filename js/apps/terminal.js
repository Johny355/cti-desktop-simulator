/* ==========================================================================
   SENTINEL OS // Linux Terminal Application (Phase 7)
   Active-Case Aware CLI: help, clear, base64 -d, whois, dig,
   grep -E "<regex>" [logs|mail], strings <artifact>, curl -I <url>
   ========================================================================== */

(function (global) {
  'use strict';

  const CTIOS = global.CTIOS;
  if (!CTIOS) return;

  const PROMPT_STR = 'analyst@sentinel-ws:~$ ';

  function escapeHtml(str) {
    return String(str == null ? '' : str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  /**
   * Tokenizes shell arguments supporting double and single quoted substrings.
   */
  function tokenizeShellArgs(line) {
    const tokens = [];
    const re = /"([^"]*)"|'([^']*)'|(\S+)/g;
    let m;
    while ((m = re.exec(line)) !== null) {
      tokens.push(m[1] !== undefined ? m[1] : m[2] !== undefined ? m[2] : m[3]);
    }
    return tokens;
  }

  function highlightRegexHtml(text, regex) {
    const str = String(text == null ? '' : text);
    try {
      const re = new RegExp(regex.source, 'gi');
      let out = '';
      let lastIdx = 0;
      let match;
      let safety = 0;
      while ((match = re.exec(str)) !== null && safety < 200) {
        safety += 1;
        if (match[0].length === 0) {
          re.lastIndex += 1;
          continue;
        }
        if (match.index > lastIdx) {
          out += escapeHtml(str.slice(lastIdx, match.index));
        }
        out += '<span class="term-grep-match">' + escapeHtml(match[0]) + '</span>';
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

  function decodeBase64Smart(b64Input) {
    const cleaned = String(b64Input || '')
      .trim()
      .replace(/^["']|["']$/g, '')
      .replace(/\s+/g, '');

    if (!cleaned) {
      throw new Error('base64: missing input string');
    }

    const binary = global.atob(cleaned);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }

    if (bytes.length >= 4 && bytes.length % 2 === 0) {
      let oddNullCount = 0;
      const pairs = bytes.length / 2;
      for (let i = 1; i < bytes.length; i += 2) {
        if (bytes[i] === 0) oddNullCount += 1;
      }
      if (oddNullCount / pairs >= 0.5) {
        if (typeof TextDecoder !== 'undefined') {
          return {
            encoding: 'UTF-16LE',
            text: new TextDecoder('utf-16le').decode(bytes)
          };
        }
        let out = '';
        for (let i = 0; i < bytes.length; i += 2) {
          out += String.fromCharCode(bytes[i] | (bytes[i + 1] << 8));
        }
        return { encoding: 'UTF-16LE', text: out };
      }
    }

    if (typeof TextDecoder !== 'undefined') {
      return {
        encoding: 'UTF-8',
        text: new TextDecoder('utf-8').decode(bytes)
      };
    }
    return { encoding: 'ASCII', text: binary };
  }

  function renderTerminalApp(container) {
    const activeCase = CTIOS.getActiveCase ? CTIOS.getActiveCase() : null;
    const caseId = activeCase ? activeCase.caseId : 'INC-2026-01';
    const normalize = CTIOS.data && CTIOS.data.normalizeIndicator
      ? CTIOS.data.normalizeIndicator
      : (v) => String(v || '').trim().toLowerCase();

    const history = [];
    let historyCursor = -1;

    container.innerHTML =
      '<div class="terminal-app">' +
        '<div class="terminal-output" aria-live="polite">' +
          '<div class="terminal-history"></div>' +
          '<div class="term-input-row">' +
            '<span class="term-prompt-label">' + PROMPT_STR + '</span>' +
            '<input type="text" class="term-input" autocomplete="off" autocapitalize="off" spellcheck="false" aria-label="Terminal command input">' +
          '</div>' +
        '</div>' +
      '</div>';

    const rootEl = container.querySelector('.terminal-app');
    const scrollEl = container.querySelector('.terminal-output');
    const historyEl = container.querySelector('.terminal-history');
    const inputEl = container.querySelector('.term-input');

    function getCaseObj() {
      return (CTIOS.getActiveCase ? CTIOS.getActiveCase() : activeCase) || null;
    }

    function getActiveOsint() {
      const c = getCaseObj();
      return c && c.osint ? c.osint : null;
    }

    function appendLine(text, className) {
      const div = document.createElement('div');
      div.className = 'term-line' + (className ? ' ' + className : '');
      div.textContent = text;
      historyEl.appendChild(div);
    }

    function appendHtmlLine(html, className) {
      const div = document.createElement('div');
      div.className = 'term-line' + (className ? ' ' + className : '');
      div.innerHTML = html;
      historyEl.appendChild(div);
    }

    function appendPromptEcho(cmdText) {
      const div = document.createElement('div');
      div.className = 'term-line';
      const promptSpan = document.createElement('span');
      promptSpan.className = 'term-prompt-label';
      promptSpan.textContent = PROMPT_STR;
      const cmdSpan = document.createElement('span');
      cmdSpan.textContent = cmdText;
      div.appendChild(promptSpan);
      div.appendChild(cmdSpan);
      historyEl.appendChild(div);
    }

    function scrollToBottom() {
      scrollEl.scrollTop = scrollEl.scrollHeight;
    }

    function printBanner() {
      appendLine('SENTINEL OS 26.04 LTS (GNU/Linux 6.8.0-sentinel x86_64)', 'term-line-muted');
      appendLine('Case Workspace: ' + caseId + ' // Isolated Analysis Shell', 'term-line-muted');
      appendLine('Type "help" to list available analyst utilities (incl. grep -E, strings, curl -I).', 'term-line-muted');
      appendLine('');
    }

    function handleWhois(targetRaw) {
      if (!targetRaw) {
        appendLine('Usage: whois <domain_or_ip>', 'term-line-error');
        return;
      }
      const key = normalize(targetRaw);
      const osint = getActiveOsint();
      const rec = osint && osint.whois ? osint.whois[key] : null;
      if (!rec) {
        appendLine('% No WHOIS/RDAP match found for "' + key + '" in ' + caseId + '.', 'term-line-muted');
        return;
      }

      appendLine('Query:              ' + rec.query, 'term-line-accent');
      appendLine('Object Type:        ' + rec.objectType);
      appendLine('Registrar / RIR:    ' + rec.registrar);
      appendLine('Creation Date:      ' + rec.created);
      appendLine('Updated Date:       ' + rec.updated);
      appendLine('Expiry Date:        ' + rec.expires);
      appendLine('Registrant Org:     ' + rec.registrantOrg);
      appendLine('Registrant Country: ' + rec.registrantCountry);
      if (rec.asn) {
        appendLine('ASN / CIDR:         ' + rec.asn + ' (' + rec.cidr + ')');
      }
      appendLine('Status:             ' + (rec.status || []).join(', '));
      (rec.nameServers || []).forEach((ns) => {
        appendLine('Name Server:        ' + ns);
      });
      appendLine('Abuse Contact:      ' + rec.abuseEmail);
    }

    function handleDig(args) {
      if (!args.length) {
        appendLine('Usage: dig <domain> [A|MX|TXT|NS|ANY]', 'term-line-error');
        return;
      }
      const domain = normalize(args[0]);
      const reqType = (args[1] || 'ANY').toUpperCase();
      const osint = getActiveOsint();
      const rec = osint && osint.dns ? osint.dns[domain] : null;

      appendLine('; <<>> DiG 9.18.28-sentinel <<>> ' + domain + (args[1] ? ' ' + reqType : ''), 'term-line-muted');
      if (!rec) {
        appendLine(';; ->>HEADER<<- opcode: QUERY, status: NXDOMAIN, id: 48291');
        appendLine(';; flags: qr rd ra; QUERY: 1, ANSWER: 0, AUTHORITY: 1, ADDITIONAL: 0');
        appendLine(';; No DNS records found for "' + domain + '".', 'term-line-muted');
        return;
      }

      const answerLines = [];
      const typesToCheck = reqType === 'ANY' ? ['A', 'MX', 'TXT', 'NS'] : [reqType];
      typesToCheck.forEach((t) => {
        const vals = rec[t] || [];
        vals.forEach((val) => {
          answerLines.push(domain + '.\t' + rec.ttl + '\tIN\t' + t + '\t' + val);
        });
      });

      appendLine(';; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 51904');
      appendLine(';; flags: qr rd ra; QUERY: 1, ANSWER: ' + answerLines.length + ', AUTHORITY: 0, ADDITIONAL: 0');
      appendLine('');
      appendLine(';; QUESTION SECTION:', 'term-line-muted');
      appendLine(';' + domain + '.\t\tIN\t' + reqType, 'term-line-muted');
      appendLine('');
      appendLine(';; ANSWER SECTION:', 'term-line-accent');
      if (answerLines.length === 0) {
        appendLine('; (no ' + reqType + ' records returned)', 'term-line-muted');
      } else {
        answerLines.forEach((line) => appendLine(line));
      }
    }

    function handleBase64(args) {
      if (args.length < 2 || (args[0] !== '-d' && args[0] !== '--decode')) {
        appendLine('Usage: base64 -d <base64_string>', 'term-line-error');
        return;
      }
      const payload = args.slice(1).join('');
      try {
        const decoded = decodeBase64Smart(payload);
        appendLine('[Decoded ' + decoded.encoding + ']', 'term-line-muted');
        appendLine(decoded.text, 'term-line-success');
      } catch (err) {
        appendLine('base64: invalid input (' + err.message + ')', 'term-line-error');
      }
    }

    /* ----------------------------------------------------------------------
       Phase 7 Commands: grep -E, strings, curl -I
       ---------------------------------------------------------------------- */
    function handleGrep(args) {
      let idx = 0;
      while (idx < args.length && /^-[a-zA-Z]+$/.test(args[idx])) {
        idx += 1;
      }
      const pattern = args[idx];
      const target = (args[idx + 1] || 'logs').toLowerCase();

      if (!pattern) {
        appendLine('Usage: grep -E "<regex>" [logs|mail]', 'term-line-error');
        return;
      }

      let regex;
      try {
        regex = new RegExp(pattern, 'i');
      } catch (err) {
        appendLine('grep: invalid regular expression (' + err.message + ')', 'term-line-error');
        return;
      }

      const c = getCaseObj();
      if (!c) return;

      if (target === 'mail' || target === 'emails') {
        const mails = CTIOS.getActiveCaseEmails ? CTIOS.getActiveCaseEmails(c) : c.emails || [];
        let hits = 0;
        mails.forEach((mail) => {
          const textBlob =
            mail.id + ' | ' + mail.date + ' | From: ' + mail.fromEmail + ' | Subject: ' + mail.subject + ' | ' + mail.body + ' ' + (mail.rawSource || '');
          if (regex.test(textBlob)) {
            hits += 1;
            const summary = '[' + mail.id + '] [' + mail.date + '] ' + mail.fromEmail + ' — ' + mail.subject;
            appendHtmlLine(highlightRegexHtml(summary, regex));
          }
        });
        appendLine('--- ' + hits + ' matching message(s) in ' + caseId + ' mail ---', 'term-line-muted');
        return;
      }

      const logs = CTIOS.getActiveCaseLogs ? CTIOS.getActiveCaseLogs(c) : c.logs || [];
      let hits = 0;
      logs.forEach((log) => {
        const hay =
          log.id + ' ' + log.timestamp + ' ' + log.host + ' ' + log.eventType + ' ' + log.source + ' ' + log.details + ' ' + JSON.stringify(log.payload || {});
        if (regex.test(hay)) {
          hits += 1;
          const line =
            '[' + log.timestamp + '] [' + log.host + '] [' + log.eventType + '] ' + log.source + ': ' + log.details;
          appendHtmlLine(highlightRegexHtml(line, regex));
        }
      });
      appendLine('--- ' + hits + ' matching event(s) in ' + caseId + ' logs ---', 'term-line-muted');
    }

    function handleStrings(args) {
      if (!args.length) {
        appendLine('Usage: strings <artifact_filename_or_sha256>', 'term-line-error');
        return;
      }
      const rawTarget = args[0].trim();
      const q = rawTarget.toLowerCase().replace(/^.*[/\\]/, '');
      const osint = getActiveOsint();

      let lines = null;
      let resolvedName = rawTarget;

      // 1. Check dedicated osint.strings map
      if (osint && osint.strings) {
        const entries = Object.entries(osint.strings);
        for (let i = 0; i < entries.length; i += 1) {
          const [k, v] = entries[i];
          if (k.toLowerCase() === q || k.toLowerCase() === rawTarget.toLowerCase()) {
            lines = Array.isArray(v) ? v : v.lines;
            resolvedName = (v && v.name) || k;
            break;
          }
        }
      }

      // 2. Fallback to sandbox extracted strings
      if (!lines && osint && osint.sandbox) {
        const samples = Object.values(osint.sandbox);
        const match = samples.find(
          (s) =>
            (s.filename && s.filename.toLowerCase() === q) ||
            (s.sha256 && s.sha256.toLowerCase() === q)
        );
        if (match && match.strings) {
          lines = match.strings;
          resolvedName = match.filename + ' (' + match.sha256.slice(0, 12) + '...)';
        }
      }

      if (!lines || lines.length === 0) {
        appendLine('strings: \'' + rawTarget + '\': No matching binary or artifact strings in ' + caseId, 'term-line-muted');
        return;
      }

      appendLine('--- Extracted ASCII/UTF-8 strings: ' + resolvedName + ' ---', 'term-line-accent');
      lines.forEach((s) => appendLine('  ' + s));
      if (CTIOS.notifyMilestone) {
        CTIOS.notifyMilestone('terminal', resolvedName);
        CTIOS.notifyMilestone('terminal', rawTarget);
      }
    }

    function handleCurl(args) {
      const cleaned = args.filter((a) => !/^-[a-zA-Z-]+$/.test(a));
      if (!cleaned.length) {
        appendLine('Usage: curl -I <url_or_domain>', 'term-line-error');
        return;
      }
      const rawUrl = cleaned[0].trim();
      const hostKey = normalize(rawUrl);
      const osint = getActiveOsint();

      let headerLines = null;
      if (osint && osint.httpHeaders) {
        // Match full normalized URL first, then hostname
        const refangedUrl = rawUrl
          .replace(/hxxps?:\/\//gi, 'https://')
          .replace(/\[\.\]/g, '.')
          .toLowerCase();
        headerLines = osint.httpHeaders[refangedUrl] || osint.httpHeaders[hostKey] || null;
      }

      // Fallback: derive realistic HTTP response headers from Shodan banner if available
      if (!headerLines && osint && osint.shodan) {
        const ipKey = (osint.shodanAliases && osint.shodanAliases[hostKey]) || hostKey;
        const shRec = osint.shodan[ipKey];
        if (shRec && shRec.services) {
          const httpSvc = shRec.services.find((s) => s.port === 443 || s.port === 80 || s.port === 8443);
          if (httpSvc && httpSvc.banner) {
            headerLines = httpSvc.banner.split('\n');
          }
        }
      }

      if (!headerLines) {
        appendLine('curl: (6) Could not resolve or connect to host: ' + hostKey + ' (isolated lab)', 'term-line-muted');
        return;
      }

      appendLine('* Connected to ' + hostKey + ' (via isolated CTI proxy)', 'term-line-muted');
      headerLines.forEach((line, idx) => {
        appendLine(line, idx === 0 ? 'term-line-accent' : '');
      });
      if (CTIOS.notifyMilestone) {
        CTIOS.notifyMilestone('terminal', hostKey);
        CTIOS.notifyMilestone('terminal', rawUrl);
      }
    }

    function executeCommand(rawCmd) {
      const trimmed = rawCmd.trim();
      appendPromptEcho(rawCmd);

      if (!trimmed) {
        scrollToBottom();
        return;
      }

      history.push(trimmed);
      historyCursor = history.length;

      const pipeMatch = trimmed.match(/^echo\s+(.+?)\s*\|\s*base64\s+(-d|--decode)\s*$/i);
      if (pipeMatch) {
        handleBase64(['-d', pipeMatch[1]]);
        appendLine('');
        scrollToBottom();
        return;
      }

      const parts = tokenizeShellArgs(trimmed);
      const cmd = (parts[0] || '').toLowerCase();
      const args = parts.slice(1);

      switch (cmd) {
        case 'help':
          appendLine('Available commands:', 'term-line-accent');
          appendLine('  help                         Show this command reference');
          appendLine('  clear                        Clear terminal output');
          appendLine('  grep -E "<regex>" [logs|mail] Search active case logs or mail with regex');
          appendLine('  strings <artifact|sha256>    Extract ASCII/UTF-8 strings from case artifacts');
          appendLine('  curl -I <url_or_domain>      Inspect simulated HTTP HEAD response headers');
          appendLine('  base64 -d <string>           Decode Base64 string (auto UTF-16LE / UTF-8)');
          appendLine('  whois <domain_or_ip>         Query WHOIS / RDAP registration records');
          appendLine('  dig <domain> [type]          Query DNS records (A, MX, TXT, NS, ANY)');
          appendLine('  whoami | date | ls           Basic workstation environment commands');
          break;

        case 'clear':
          historyEl.innerHTML = '';
          scrollToBottom();
          return;

        case 'whoami':
          appendLine('analyst');
          break;

        case 'date':
          appendLine(new Date().toUTCString());
          break;

        case 'ls': {
          const osint = getActiveOsint();
          const artifactNames = osint && osint.strings ? Object.keys(osint.strings).filter((k) => k.length < 40) : [];
          appendLine(
            'cases/   iocs_' +
            caseId.toLowerCase().replace(/-/g, '_') +
            '.txt   ' +
            (artifactNames.length ? artifactNames.join('   ') + '   ' : '') +
            'playbooks/   scripts/'
          );
          break;
        }

        case 'base64':
          handleBase64(args);
          break;

        case 'whois':
          handleWhois(args[0]);
          break;

        case 'dig':
          handleDig(args);
          break;

        case 'grep':
          handleGrep(args);
          break;

        case 'strings':
          handleStrings(args);
          break;

        case 'curl':
          handleCurl(args);
          break;

        default:
          appendLine('bash: ' + cmd + ': command not found (type "help" for available commands)', 'term-line-error');
          break;
      }

      appendLine('');
      scrollToBottom();
    }

    inputEl.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        const val = inputEl.value;
        inputEl.value = '';
        executeCommand(val);
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        if (history.length === 0) return;
        if (historyCursor > 0) {
          historyCursor -= 1;
        }
        inputEl.value = history[historyCursor] || '';
      } else if (e.key === 'ArrowDown') {
        e.preventDefault();
        if (history.length === 0) return;
        if (historyCursor < history.length - 1) {
          historyCursor += 1;
          inputEl.value = history[historyCursor] || '';
        } else {
          historyCursor = history.length;
          inputEl.value = '';
        }
      } else if (e.ctrlKey && e.key.toLowerCase() === 'l') {
        e.preventDefault();
        historyEl.innerHTML = '';
      }
    });

    rootEl.addEventListener('click', () => {
      const sel = global.getSelection ? global.getSelection().toString() : '';
      if (!sel) {
        inputEl.focus();
      }
    });

    printBanner();
    setTimeout(() => inputEl.focus(), 30);
  }

  const existing = CTIOS.getApp('terminal');
  if (existing) {
    CTIOS.registerApp(Object.assign({}, existing, { render: renderTerminalApp }));
  }
})(window);
