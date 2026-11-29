/* ==========================================================================
   SENTINEL OS // TeamChat Application — Senior Mentor (Phase 3)
   Utilitarian Slack/Teams Dark Style + Non-Spoiler Guided CTI Hint System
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

  function formatNowTime() {
    const d = new Date();
    const h = String(d.getHours()).padStart(2, '0');
    const m = String(d.getMinutes()).padStart(2, '0');
    return h + ':' + m;
  }

  /* ------------------------------------------------------------------------
     Guided Non-Spoiler Mentor Questions & Replies
     ------------------------------------------------------------------------ */
  const MENTOR_HINTS = [
    {
      id: 'start',
      question: 'Where should I start?',
      reply:
        'Start with the initial trigger: open the Mail Client and triage the escalated message in the inbox. From there, pivot to LogViewer to see what actually executed on FIN-WKSTN-04 right after the email arrived. Keep CaseNotes open as a scratchpad so you can collect artifacts as you go.'
    },
    {
      id: 'email',
      question: 'What should I look for in the phishing email?',
      reply:
        'Never trust the display "From" address alone. Click "View Raw Headers / .eml Source" to compare the visible sender against Return-Path, the originating Received IP, and Authentication-Results (SPF, DKIM, DMARC). Also check the attachment extension carefully and copy its SHA-256 hash so you can run it through VirusTotal in the OSINT Browser.'
    },
    {
      id: 'powershell',
      question: 'I found a PowerShell command in LogViewer — how do I analyze it?',
      reply:
        'Click that PowerShell row in LogViewer to open the Event Detail Inspector at the bottom. Copy the Base64 value passed to -EncodedCommand, open the Terminal, and run: base64 -d <paste_string>. Our workstation utility automatically handles PowerShell UTF-16LE encoding and will show you the cleartext script.'
    },
    {
      id: 'osint',
      question: 'How do I investigate the domain/IP I found?',
      reply:
        'Use both the OSINT Browser and the Terminal to corroborate infrastructure across sources:\n' +
        '1. VirusTotal tab: check detection ratio, tags, and contacted infrastructure for hashes, domains, and IPs.\n' +
        '2. WHOIS / RDAP tab (or `whois` in Terminal): look at the creation date, registrar, and hosting ASN — newly registered domains are a major red flag.\n' +
        '3. Shodan tab: inspect open ports and service banners on the resolved IP, and compare against normal corporate traffic (which should come back clean).'
    },
    {
      id: 'report',
      question: 'What do I need to include in the final report?',
      reply:
        'Open CaseNotes & Report and switch to the Incident Report tab. You will need:\n' +
        '- A confirmed malicious SHA-256 hash from the intrusion\n' +
        '- The confirmed Stage-2 C2 domain and its resolved C2 IP address\n' +
        '- The decoded Stage-2 payload URL (or executable filename)\n' +
        '- Accurate MITRE ATT&CK techniques backed strictly by evidence in our logs (ignore techniques not observed)\n' +
        '- An appropriate TLP classification for an active internal corporate incident containing victim details.\n' +
        'Once submitted, I will review it immediately.'
    }
  ];

  /* ------------------------------------------------------------------------
     Persistent Session Chat State (Survives Window Close / Reopen)
     ------------------------------------------------------------------------ */
  const state = {
    activeChannelId: 'dm-marek',
    channels: {
      'inc-triage': {
        id: 'inc-triage',
        type: 'channel',
        name: 'inc-2026-01-triage',
        topic: 'Active Incident Triage // FIN-WKSTN-04 (Meridian Logistics GmbH)',
        unread: 1,
        messages: [
          {
            author: 'SOC-Automation',
            initials: 'SA',
            role: 'SOAR Bot',
            kind: 'system',
            time: '08:46',
            body:
              '[ESCALATION INC-2026-01] Endpoint FIN-WKSTN-04 (10.42.14.88, user m.keller) triggered anomalous child-process & outbound network alerts shortly after receiving an external invoice email. Mail artifact and SIEM telemetry attached to workstation.'
          },
          {
            author: 'Marek Novák',
            initials: 'MN',
            role: 'Lead CTI Analyst',
            kind: 'mentor',
            time: '08:48',
            body:
              'Assigned INC-2026-01 to our junior CTI analyst on shift. Keep all unverified IOCs defanged in external channels and submit the completed triage report via CaseNotes once the attack chain is mapped.'
          }
        ]
      },
      'dm-marek': {
        id: 'dm-marek',
        type: 'dm',
        name: 'Marek Novák',
        subtitle: 'Lead CTI Analyst',
        topic: 'Direct Message · Senior CTI Mentor',
        unread: 0,
        messages: [
          {
            author: 'Marek Novák',
            initials: 'MN',
            role: 'Lead CTI Analyst',
            kind: 'mentor',
            time: '08:49',
            body:
              'Morning — I just assigned INC-2026-01 ("Finance Desk Spearphishing & InfoStealer") to you.\n\n' +
              'Accounts Payable (m.keller on FIN-WKSTN-04) received an urgent freight settlement email around 08:41 UTC and our EDR flagged follow-on activity a couple minutes later. Your objective is to reconstruct the full attack chain using Mail Client, LogViewer, Terminal, and the OSINT Browser, then submit your CTI report in CaseNotes & Report.\n\n' +
              'Take your time separating normal corporate noise from actual malicious activity. If you hit a wall at any stage, click one of the quick questions below and I will point you in the right direction.'
          }
        ]
      }
    }
  };

  let activeRenderHooks = null;
  let typingTimer = null;

  function pushMessage(channelId, msg) {
    const ch = state.channels[channelId];
    if (!ch) return;
    ch.messages.push(msg);

    const isWindowFocused = CTIOS.wm.getFocusedAppId() === 'teamchat';
    if (activeRenderHooks) {
      if (state.activeChannelId !== channelId) {
        ch.unread += 1;
      }
      activeRenderHooks.renderSidebar();
      activeRenderHooks.renderMessages();
    } else {
      ch.unread += 1;
    }

    if (!isWindowFocused) {
      CTIOS.setAppBadge('teamchat', CTIOS.getAppBadge('teamchat') + 1);
    }
  }

  // Listen for Incident Report submissions from CaseNotes & Report
  CTIOS.bus.on('report:submitted', (review) => {
    if (!review) return;

    let feedbackText = '';
    if (review.passedCount === review.totalCount) {
      feedbackText =
        'Solid work on INC-2026-01 (' + review.passedCount + '/' + review.totalCount + ' criteria verified). ' +
        'Every key indicator, the decoded Stage-2 payload, MITRE ATT&CK mapping, and TLP classification check out. ' +
        'I have signed off on your triage — go ahead and export the Markdown briefing from CaseNotes for the containment handoff.';
    } else {
      const missedLabels = review.items
        .filter((item) => item.status !== 'pass')
        .map((item) => '- ' + item.label)
        .join('\n');
      feedbackText =
        'Thanks for submitting your draft report for INC-2026-01 (' + review.passedCount + '/' + review.totalCount + ' criteria verified).\n\n' +
        'Before we hand this off to Incident Response, take another look at these sections in your Peer Review panel:\n' +
        missedLabels + '\n\n' +
        'Double-check the raw headers, SIEM inspector, and OSINT lookups, then resubmit whenever you are ready.';
    }

    pushMessage('dm-marek', {
      author: 'Marek Novák',
      initials: 'MN',
      role: 'Lead CTI Analyst',
      kind: 'mentor',
      time: formatNowTime(),
      body: feedbackText
    });
  });

  function renderTeamChatApp(container) {
    container.innerHTML =
      '<div class="chat-app">' +
        '<aside class="chat-sidebar" aria-label="TeamChat Channels">' +
          '<div class="chat-workspace-head">' +
            '<span class="chat-workspace-name">MERIDIAN SOC</span>' +
            '<span class="chat-workspace-sub">EU-Central · CTI Desk</span>' +
          '</div>' +
          '<nav class="chat-nav"></nav>' +
        '</aside>' +
        '<section class="chat-main" aria-label="Conversation">' +
          '<div class="chat-header">' +
            '<div>' +
              '<div class="chat-header-title"></div>' +
              '<div class="chat-header-topic"></div>' +
            '</div>' +
          '</div>' +
          '<div class="chat-messages" role="log" aria-live="polite"></div>' +
          '<div class="chat-typing" aria-live="polite"></div>' +
          '<div class="chat-hints-bar">' +
            '<div class="chat-hints-label">Ask Senior Mentor (Guided Non-Spoiler Hints)</div>' +
            '<div class="chat-hints-list"></div>' +
          '</div>' +
        '</section>' +
      '</div>';

    const navEl = container.querySelector('.chat-nav');
    const headerTitleEl = container.querySelector('.chat-header-title');
    const headerTopicEl = container.querySelector('.chat-header-topic');
    const messagesEl = container.querySelector('.chat-messages');
    const typingEl = container.querySelector('.chat-typing');
    const hintsListEl = container.querySelector('.chat-hints-list');

    function renderSidebar() {
      const chTriage = state.channels['inc-triage'];
      const chMarek = state.channels['dm-marek'];

      navEl.innerHTML =
        '<div>' +
          '<div class="chat-nav-section-title">Channels</div>' +
          '<button type="button" class="chat-nav-item' + (state.activeChannelId === chTriage.id ? ' is-active' : '') + '" data-channel="' + chTriage.id + '">' +
            '<span class="chat-nav-label"><span class="chat-channel-hash">#</span>' + escapeHtml(chTriage.name) + '</span>' +
            (chTriage.unread > 0 ? '<span class="chat-nav-unread">' + chTriage.unread + '</span>' : '') +
          '</button>' +
        '</div>' +
        '<div>' +
          '<div class="chat-nav-section-title">Direct Messages</div>' +
          '<button type="button" class="chat-nav-item' + (state.activeChannelId === chMarek.id ? ' is-active' : '') + '" data-channel="' + chMarek.id + '">' +
            '<span class="chat-nav-label"><span class="chat-presence-dot" aria-hidden="true"></span>' + escapeHtml(chMarek.name) + '</span>' +
            (chMarek.unread > 0 ? '<span class="chat-nav-unread">' + chMarek.unread + '</span>' : '') +
          '</button>' +
          '<span class="chat-dm-role">' + escapeHtml(chMarek.subtitle) + '</span>' +
        '</div>';

      navEl.querySelectorAll('.chat-nav-item').forEach((btn) => {
        btn.addEventListener('click', () => {
          state.activeChannelId = btn.dataset.channel;
          state.channels[state.activeChannelId].unread = 0;
          renderSidebar();
          renderMessages();
        });
      });
    }

    function renderMessages() {
      const ch = state.channels[state.activeChannelId];
      if (!ch) return;

      ch.unread = 0;
      headerTitleEl.textContent = ch.type === 'channel' ? '#' + ch.name : ch.name;
      headerTopicEl.textContent = ch.topic;

      messagesEl.innerHTML = ch.messages
        .map((m) => {
          const avatarClass =
            m.kind === 'mentor' ? ' is-mentor' : m.kind === 'self' ? ' is-self' : '';
          return (
            '<article class="chat-msg">' +
              '<div class="chat-avatar' + avatarClass + '" aria-hidden="true">' + escapeHtml(m.initials) + '</div>' +
              '<div class="chat-msg-content">' +
                '<div class="chat-msg-head">' +
                  '<span class="chat-msg-author">' + escapeHtml(m.author) + '</span>' +
                  (m.role ? '<span class="chat-msg-role">' + escapeHtml(m.role) + '</span>' : '') +
                  '<span class="chat-msg-time">' + escapeHtml(m.time) + '</span>' +
                '</div>' +
                '<div class="chat-msg-body">' + escapeHtml(m.body) + '</div>' +
              '</div>' +
            '</article>'
          );
        })
        .join('');

      messagesEl.scrollTop = messagesEl.scrollHeight;
    }

    function renderHints() {
      hintsListEl.innerHTML = MENTOR_HINTS.map(
        (h) =>
          '<button type="button" class="chat-hint-btn" data-hint-id="' + escapeHtml(h.id) + '">' +
            escapeHtml(h.question) +
          '</button>'
      ).join('');

      hintsListEl.querySelectorAll('.chat-hint-btn').forEach((btn) => {
        btn.addEventListener('click', () => {
          const hint = MENTOR_HINTS.find((h) => h.id === btn.dataset.hintId);
          if (!hint) return;

          // Ensure mentor Q&A happens in Marek's DM thread
          if (state.activeChannelId !== 'dm-marek') {
            state.activeChannelId = 'dm-marek';
            state.channels['dm-marek'].unread = 0;
            renderSidebar();
          }

          state.channels['dm-marek'].messages.push({
            author: 'You (Junior CTI Analyst)',
            initials: 'AN',
            role: 'Analyst',
            kind: 'self',
            time: formatNowTime(),
            body: hint.question
          });
          renderMessages();

          if (typingTimer) {
            clearTimeout(typingTimer);
          }
          typingEl.textContent = 'Marek Novák is typing...';

          typingTimer = setTimeout(() => {
            typingEl.textContent = '';
            state.channels['dm-marek'].messages.push({
              author: 'Marek Novák',
              initials: 'MN',
              role: 'Lead CTI Analyst',
              kind: 'mentor',
              time: formatNowTime(),
              body: hint.reply
            });
            if (activeRenderHooks) {
              activeRenderHooks.renderMessages();
            }
          }, 320);
        });
      });
    }

    activeRenderHooks = {
      renderSidebar: renderSidebar,
      renderMessages: renderMessages
    };

    renderSidebar();
    renderMessages();
    renderHints();
  }

  function onCloseTeamChat() {
    activeRenderHooks = null;
    if (typingTimer) {
      clearTimeout(typingTimer);
      typingTimer = null;
    }
  }

  const existing = CTIOS.getApp('teamchat');
  if (existing) {
    CTIOS.registerApp(
      Object.assign({}, existing, {
        defaultWidth: 680,
        defaultHeight: 490,
        minWidth: 460,
        minHeight: 340,
        render: renderTeamChatApp,
        onClose: onCloseTeamChat
      })
    );
  }

  // Auto-open TeamChat at OS startup with Marek's INC-2026-01 onboarding briefing
  CTIOS.bus.on('os:ready', () => {
    CTIOS.setAppBadge('teamchat', 1);
    CTIOS.wm.open('teamchat');
  });
})(window);
