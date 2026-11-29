/* ==========================================================================
   SENTINEL OS // Linux Terminal Application (Phase 2)
   Interactive CLI with History, Real Base64 Decoder (UTF-16LE & UTF-8),
   WHOIS & DIG Queries backed by INC-2026-01 Data
   ========================================================================== */

(function (global) {
  'use strict';

  const CTIOS = global.CTIOS;
  if (!CTIOS) return;

  const PROMPT_STR = 'analyst@sentinel-ws:~$ ';

  /**
   * Decodes Base64 using atob(). Automatically detects PowerShell UTF-16LE
   * encoding (null bytes at odd indices) and falls back to UTF-8.
   */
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

    // Detect UTF-16LE (standard PowerShell -EncodedCommand encoding)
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

    // Standard UTF-8
    if (typeof TextDecoder !== 'undefined') {
      return {
        encoding: 'UTF-8',
        text: new TextDecoder('utf-8').decode(bytes)
      };
    }
    return { encoding: 'ASCII', text: binary };
  }

  function renderTerminalApp(container) {
    const osint = CTIOS.data && CTIOS.data.case01 ? CTIOS.data.case01.osint : null;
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

    function appendLine(text, className) {
      const div = document.createElement('div');
      div.className = 'term-line' + (className ? ' ' + className : '');
      div.textContent = text;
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
      appendLine('Case Workspace: INC-2026-01 // Isolated Analysis Shell', 'term-line-muted');
      appendLine('Type "help" to list available analyst utilities.', 'term-line-muted');
      appendLine('');
    }

    function handleWhois(targetRaw) {
      if (!targetRaw) {
        appendLine('Usage: whois <domain_or_ip>', 'term-line-error');
        return;
      }
      const key = normalize(targetRaw);
      const rec = osint && osint.whois ? osint.whois[key] : null;
      if (!rec) {
        appendLine('% No WHOIS/RDAP match found for "' + key + '".', 'term-line-muted');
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

    function executeCommand(rawCmd) {
      const trimmed = rawCmd.trim();
      appendPromptEcho(rawCmd);

      if (!trimmed) {
        scrollToBottom();
        return;
      }

      history.push(trimmed);
      historyCursor = history.length;

      // Support piped syntax: echo <b64> | base64 -d
      const pipeMatch = trimmed.match(/^echo\s+(.+?)\s*\|\s*base64\s+(-d|--decode)\s*$/i);
      if (pipeMatch) {
        handleBase64(['-d', pipeMatch[1]]);
        appendLine('');
        scrollToBottom();
        return;
      }

      const parts = trimmed.split(/\s+/);
      const cmd = parts[0].toLowerCase();
      const args = parts.slice(1);

      switch (cmd) {
        case 'help':
          appendLine('Available commands:', 'term-line-accent');
          appendLine('  help                     Show this command reference');
          appendLine('  clear                    Clear terminal output');
          appendLine('  base64 -d <string>       Decode Base64 string (auto UTF-16LE / UTF-8)');
          appendLine('  whois <domain_or_ip>     Query WHOIS / RDAP registration records');
          appendLine('  dig <domain> [type]      Query DNS records (A, MX, TXT, NS, ANY)');
          appendLine('  whoami                   Print active analyst username');
          appendLine('  date                     Print current workstation UTC & local time');
          appendLine('  ls                       List files in analyst home directory');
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

        case 'ls':
          appendLine('cases/   iocs_inc_2026_01.txt   playbooks/   scripts/   tools/');
          break;

        case 'base64':
          handleBase64(args);
          break;

        case 'whois':
          handleWhois(args[0]);
          break;

        case 'dig':
          handleDig(args);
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

    // Focus terminal input on click unless user is highlighting text to copy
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
