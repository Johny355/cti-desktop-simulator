/* ==========================================================================
   SENTINEL OS // TeamChat Application — Senior Mentor (Phase 4)
   Active-Case Aware, Per-Case Persistent Threads, Resizable Vertical Split
   ========================================================================== */

(function (global) {
  'use strict';

  const CTIOS = global.CTIOS;
  if (!CTIOS) return;

  const escapeHtml = CTIOS.escapeHtml;

  function formatNowTime() {
    const d = new Date();
    const h = String(d.getHours()).padStart(2, '0');
    const m = String(d.getMinutes()).padStart(2, '0');
    return h + ':' + m;
  }

  // Per-case persistent chat state keyed by caseId
  const caseStates = new Map();
  let activeRenderHooks = null;
  let pendingReplyTimers = [];

  function getCaseChatState(caseData) {
    const caseId = caseData ? caseData.caseId : 'INC-2026-01';
    if (caseStates.has(caseId)) {
      return caseStates.get(caseId);
    }

    const tc = (caseData && caseData.teamchat) || {
      triageChannelName: caseId.toLowerCase() + '-triage',
      triageTopic: 'Active Incident Triage',
      triageMessages: [],
      dmMessages: [],
      hints: []
    };

    const st = {
      caseId: caseId,
      activeChannelId: 'dm-marek',
      hints: tc.hints || [],
      appliedStages: new Set(),
      channels: {
        'inc-triage': {
          id: 'inc-triage',
          type: 'channel',
          name: tc.triageChannelName,
          topic: tc.triageTopic,
          unread: 1,
          messages: (tc.triageMessages || []).map((m) => Object.assign({}, m))
        },
        'dm-marek': {
          id: 'dm-marek',
          type: 'dm',
          name: 'Marek Novák',
          subtitle: 'Lead CTI Analyst',
          topic: 'Direct Message · Senior CTI Mentor (' + caseId + ')',
          unread: 0,
          messages: (tc.dmMessages || []).map((m) => Object.assign({}, m))
        }
      }
    };

    // Hydrate any stages or timeline phases already unlocked in localStorage
    if (caseData && Array.isArray(caseData.stages) && CTIOS.isStageUnlocked) {
      caseData.stages.forEach((stage) => {
        if (CTIOS.isStageUnlocked(caseId, stage.id)) {
          st.appliedStages.add(stage.id);
          (stage.teamchat || []).forEach((item) => {
            const targetCh = st.channels[item.channelId || 'inc-triage'];
            if (targetCh) {
              targetCh.messages.push(Object.assign({ isStageAlert: true }, item));
            }
          });
        }
      });
    }
    if (caseData && caseData.timeline && Array.isArray(caseData.timeline.phases) && CTIOS.isStageUnlocked) {
      caseData.timeline.phases.forEach((ph, idx) => {
        if (idx > 0 && CTIOS.isStageUnlocked(caseId, ph.id)) {
          st.appliedStages.add(ph.id);
          (ph.teamchat || []).forEach((item) => {
            const targetCh = st.channels[item.channelId || 'inc-triage'];
            if (targetCh) {
              targetCh.messages.push(Object.assign({ isStageAlert: true }, item));
            }
          });
        }
      });
    }

    caseStates.set(caseId, st);
    return st;
  }

  function pushMessageForCase(caseId, channelId, msg) {
    const caseData = CTIOS.getCase ? CTIOS.getCase(caseId) : CTIOS.getActiveCase();
    const st = getCaseChatState(caseData);
    const ch = st.channels[channelId];
    if (!ch) return;
    ch.messages.push(msg);

    const isCurrentCase = CTIOS.activeCaseId === caseId;
    const isWindowFocused = CTIOS.wm.getFocusedAppId() === 'teamchat';

    if (isCurrentCase && activeRenderHooks) {
      if (st.activeChannelId !== channelId) {
        ch.unread += 1;
      }
      activeRenderHooks.renderSidebar();
      activeRenderHooks.renderMessages();
    } else {
      ch.unread += 1;
    }

    if (!isWindowFocused || !isCurrentCase) {
      CTIOS.setAppBadge('teamchat', CTIOS.getAppBadge('teamchat') + 1);
    }
  }

  // Listen for Incident Report submissions from CaseNotes & Report
  CTIOS.bus.on('report:submitted', (review) => {
    if (!review) return;
    const caseId = review.caseId || CTIOS.activeCaseId;

    let feedbackText = '';
    if (review.passedCount === review.totalCount) {
      feedbackText =
        'Solid work on ' + caseId + ' (' + review.passedCount + '/' + review.totalCount + ' criteria verified). ' +
        'Every key indicator, artifact, MITRE ATT&CK mapping, and TLP classification checks out. ' +
        'I have signed off on your triage — you can export both the Markdown briefing and the STIX 2.1 JSON bundle from CaseNotes for containment handoff.';
    } else {
      const missedLabels = review.items
        .filter((item) => item.status !== 'pass')
        .map((item) => '- ' + item.label)
        .join('\n');
      feedbackText =
        'Thanks for submitting your draft report for ' + caseId + ' (' + review.passedCount + '/' + review.totalCount + ' criteria verified).\n\n' +
        'Before we hand this off to Incident Response, take another look at these sections in your Peer Review panel:\n' +
        missedLabels + '\n\n' +
        'Cross-check Mail Client, LogViewer, Terminal, and the OSINT Browser (including GeoIP Map), then resubmit whenever you are ready.';
    }

    pushMessageForCase(caseId, 'dm-marek', {
      author: 'Marek Novák',
      initials: 'MN',
      role: 'Lead CTI Analyst',
      kind: 'mentor',
      time: formatNowTime(),
      body: feedbackText
    });
  });

  // Listen for Multi-Stage Dynamic Incident escalations
  CTIOS.bus.on('case:stageUnlocked', (ev) => {
    if (!ev || !ev.caseId || !ev.stage) return;
    const caseData = CTIOS.getCase ? CTIOS.getCase(ev.caseId) : CTIOS.getActiveCase();
    const st = getCaseChatState(caseData);
    if (st.appliedStages.has(ev.stageId)) return;
    st.appliedStages.add(ev.stageId);

    (ev.stage.teamchat || []).forEach((item) => {
      pushMessageForCase(
        ev.caseId,
        item.channelId || 'inc-triage',
        Object.assign({ isStageAlert: true, time: item.time || formatNowTime() }, item)
      );
    });

    if (activeRenderHooks && CTIOS.activeCaseId === ev.caseId && activeRenderHooks.renderStageControl) {
      activeRenderHooks.renderStageControl();
    }
  });

  CTIOS.bus.on('case:stagesReset', (ev) => {
    if (ev && ev.caseId) {
      caseStates.delete(ev.caseId);
    }
  });

  CTIOS.bus.on('hardcore:changed', () => {
    if (activeRenderHooks && activeRenderHooks.renderHints) {
      activeRenderHooks.renderHints();
    }
  });

  CTIOS.bus.on('timeline:leadFound', () => {
    if (activeRenderHooks && activeRenderHooks.renderStageControl) {
      activeRenderHooks.renderStageControl();
    }
  });

  CTIOS.bus.on('timeline:advanced', () => {
    if (activeRenderHooks && activeRenderHooks.renderStageControl) {
      activeRenderHooks.renderStageControl();
    }
  });

  function renderTeamChatApp(container) {
    const activeCase = CTIOS.getActiveCase ? CTIOS.getActiveCase() : null;
    const st = getCaseChatState(activeCase);

    container.innerHTML =
      '<div class="chat-app">' +
        '<aside class="chat-sidebar" aria-label="TeamChat Channels">' +
          '<div class="chat-workspace-head">' +
            '<span class="chat-workspace-name">MERIDIAN SOC</span>' +
            '<span class="chat-workspace-sub">' + escapeHtml(st.caseId) + ' · CTI Desk</span>' +
          '</div>' +
          '<nav class="chat-nav"></nav>' +
        '</aside>' +
        '<div class="os-splitter os-splitter-vertical chat-splitter" role="separator" aria-orientation="vertical" aria-label="Resize channels sidebar"></div>' +
        '<section class="chat-main" aria-label="Conversation">' +
          '<div class="chat-header">' +
            '<div>' +
              '<div class="chat-header-title"></div>' +
              '<div class="chat-header-topic"></div>' +
            '</div>' +
            '<div class="chat-header-actions"></div>' +
          '</div>' +
          '<div class="chat-messages" role="log" aria-live="polite"></div>' +
          '<div class="chat-typing" aria-live="polite"></div>' +
          '<div class="chat-hints-bar">' +
            '<div class="chat-hints-label">Ask Senior Mentor (Guided Non-Spoiler Hints)</div>' +
            '<div class="chat-hints-list"></div>' +
          '</div>' +
        '</section>' +
      '</div>';

    const appEl = container.querySelector('.chat-app');
    const sidebarEl = container.querySelector('.chat-sidebar');
    const splitterEl = container.querySelector('.chat-splitter');
    const navEl = container.querySelector('.chat-nav');
    const headerTitleEl = container.querySelector('.chat-header-title');
    const headerTopicEl = container.querySelector('.chat-header-topic');
    const headerActionsEl = container.querySelector('.chat-header-actions');
    const messagesEl = container.querySelector('.chat-messages');
    const typingEl = container.querySelector('.chat-typing');
    const hintsLabelEl = container.querySelector('.chat-hints-label');
    const hintsListEl = container.querySelector('.chat-hints-list');

    if (CTIOS.attachSplitter) {
      CTIOS.attachSplitter({
        handleEl: splitterEl,
        targetEl: sidebarEl,
        containerEl: appEl,
        direction: 'vertical',
        side: 'start',
        minSize: 150,
        minOppositeSize: 240
      });
    }

    function renderSidebar() {
      const chTriage = st.channels['inc-triage'];
      const chMarek = st.channels['dm-marek'];

      navEl.innerHTML =
        '<div>' +
          '<div class="chat-nav-section-title">Channels</div>' +
          '<button type="button" class="chat-nav-item' + (st.activeChannelId === chTriage.id ? ' is-active' : '') + '" data-channel="' + chTriage.id + '">' +
            '<span class="chat-nav-label"><span class="chat-channel-hash">#</span>' + escapeHtml(chTriage.name) + '</span>' +
            (chTriage.unread > 0 ? '<span class="chat-nav-unread">' + chTriage.unread + '</span>' : '') +
          '</button>' +
        '</div>' +
        '<div>' +
          '<div class="chat-nav-section-title">Direct Messages</div>' +
          '<button type="button" class="chat-nav-item' + (st.activeChannelId === chMarek.id ? ' is-active' : '') + '" data-channel="' + chMarek.id + '">' +
            '<span class="chat-nav-label"><span class="chat-presence-dot" aria-hidden="true"></span>' + escapeHtml(chMarek.name) + '</span>' +
            (chMarek.unread > 0 ? '<span class="chat-nav-unread">' + chMarek.unread + '</span>' : '') +
          '</button>' +
          '<span class="chat-dm-role">' + escapeHtml(chMarek.subtitle) + '</span>' +
        '</div>';

      navEl.querySelectorAll('.chat-nav-item').forEach((btn) => {
        btn.addEventListener('click', () => {
          st.activeChannelId = btn.dataset.channel;
          st.channels[st.activeChannelId].unread = 0;
          renderSidebar();
          renderMessages();
        });
      });
    }

    function renderMessages() {
      const ch = st.channels[st.activeChannelId];
      if (!ch) return;

      ch.unread = 0;
      headerTitleEl.textContent = ch.type === 'channel' ? '#' + ch.name : ch.name;
      headerTopicEl.textContent = ch.topic;

      messagesEl.innerHTML = ch.messages
        .map((m) => {
          const avatarClass =
            m.kind === 'mentor' ? ' is-mentor' : m.kind === 'self' ? ' is-self' : '';
          return (
            '<article class="chat-msg' + (m.isStageAlert ? ' is-stage-alert' : '') + '">' +
              '<div class="chat-avatar' + avatarClass + '" aria-hidden="true">' + escapeHtml(m.initials) + '</div>' +
              '<div class="chat-msg-content">' +
                '<div class="chat-msg-head">' +
                  '<span class="chat-msg-author">' + escapeHtml(m.author) + '</span>' +
                  (m.isStageAlert ? '<span class="chat-alert-badge">URGENT ESCALATION</span>' : '') +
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

    function renderStageControl() {
      const ts = CTIOS.getTimelineState ? CTIOS.getTimelineState(activeCase) : null;
      if (ts) {
        const cur = ts.currentPhase;
        const btnCls = ts.nextPhase && ts.allLeadsFound ? 'app-btn app-btn-primary app-btn-xs chat-tl-btn' : 'app-btn app-btn-xs chat-tl-btn';
        const btnLabel = !ts.nextPhase
          ? cur.label + ' (Final) · Monitors'
          : ts.allLeadsFound
            ? cur.label + ' Ready (' + ts.foundCount + '/' + ts.requiredCount + ') · Deploy Monitor'
            : cur.label + ' · Leads ' + ts.foundCount + '/' + ts.requiredCount;
        headerActionsEl.innerHTML =
          '<button type="button" class="' + btnCls + '" title="Open Timeline Progression & Live Monitor">' +
            escapeHtml(btnLabel) +
          '</button>';
        const tlBtn = headerActionsEl.querySelector('.chat-tl-btn');
        if (tlBtn && CTIOS.openTimelineModal) {
          tlBtn.addEventListener('click', () => CTIOS.openTimelineModal());
        }
        return;
      }

      const stages = activeCase && Array.isArray(activeCase.stages) ? activeCase.stages : [];
      if (stages.length === 0) {
        headerActionsEl.innerHTML = '';
        return;
      }
      const nextLocked = stages.find((s) => !(CTIOS.isStageUnlocked && CTIOS.isStageUnlocked(st.caseId, s.id)));
      if (nextLocked) {
        headerActionsEl.innerHTML =
          '<button type="button" class="app-btn app-btn-xs chat-stage-btn" data-stage-action="unlock" data-stage-id="' + escapeHtml(nextLocked.id) + '" title="Trigger next dynamic incident escalation stage">' +
            'Simulate Next Escalation' +
          '</button>';
      } else {
        headerActionsEl.innerHTML =
          '<span class="chat-stage-pill">Stage ' + (stages.length + 1) + ' Active</span>' +
          '<button type="button" class="app-btn app-btn-xs chat-stage-btn" data-stage-action="reset" title="Reset dynamic incident escalation stages">' +
            'Reset Stages' +
          '</button>';
      }

      headerActionsEl.querySelectorAll('.chat-stage-btn').forEach((btn) => {
        btn.addEventListener('click', () => {
          if (btn.dataset.stageAction === 'unlock' && CTIOS.unlockCaseStage) {
            CTIOS.unlockCaseStage(st.caseId, btn.dataset.stageId);
          } else if (btn.dataset.stageAction === 'reset' && CTIOS.resetCaseStages) {
            CTIOS.resetCaseStages(st.caseId);
          }
        });
      });
    }

    function renderHints() {
      const isHc = Boolean(CTIOS.isHardcoreMode && CTIOS.isHardcoreMode());
      const isLocked = Boolean(CTIOS.isHardcoreLocked && CTIOS.isHardcoreLocked());
      if (isHc) {
        hintsLabelEl.textContent = 'Senior Mentor Hints';
        hintsListEl.innerHTML = isLocked
          ? '<div class="chat-hardcore-banner">[REAL-WORLD CTI · HARDCORE LOCKED] Senior mentor hints are disabled for Real-World CTI cases.</div>'
          : '<div class="chat-hardcore-banner">[HARDCORE MODE — HINTS DISABLED] Disable HC in the top bar to re-enable mentor hints.</div>';
        return;
      }

      hintsLabelEl.textContent = 'Ask Senior Mentor (Guided Non-Spoiler Hints)';
      hintsListEl.innerHTML = (st.hints || [])
        .map(
          (h) =>
            '<button type="button" class="chat-hint-btn" data-hint-id="' + escapeHtml(h.id) + '">' +
              escapeHtml(h.question) +
            '</button>'
        )
        .join('');

      hintsListEl.querySelectorAll('.chat-hint-btn').forEach((btn) => {
        btn.addEventListener('click', () => {
          const hint = (st.hints || []).find((h) => h.id === btn.dataset.hintId);
          if (!hint) return;

          if (st.activeChannelId !== 'dm-marek') {
            st.activeChannelId = 'dm-marek';
            st.channels['dm-marek'].unread = 0;
            renderSidebar();
          }

          st.channels['dm-marek'].messages.push({
            author: 'You (Junior CTI Analyst)',
            initials: 'AN',
            role: 'Analyst',
            kind: 'self',
            time: formatNowTime(),
            body: hint.question
          });
          renderMessages();

          typingEl.textContent = 'Marek Novák is typing...';
          const timerId = setTimeout(() => {
            pendingReplyTimers = pendingReplyTimers.filter((id) => id !== timerId);
            if (pendingReplyTimers.length === 0) {
              typingEl.textContent = '';
            }
            st.channels['dm-marek'].messages.push({
              author: 'Marek Novák',
              initials: 'MN',
              role: 'Lead CTI Analyst',
              kind: 'mentor',
              time: formatNowTime(),
              body: hint.reply
            });
            if (activeRenderHooks && CTIOS.activeCaseId === st.caseId) {
              activeRenderHooks.renderMessages();
            }
          }, 300);
          pendingReplyTimers.push(timerId);
        });
      });
    }

    activeRenderHooks = {
      renderSidebar: renderSidebar,
      renderMessages: renderMessages,
      renderHints: renderHints,
      renderStageControl: renderStageControl
    };

    renderSidebar();
    renderMessages();
    renderHints();
    renderStageControl();
  }

  function onCloseTeamChat() {
    activeRenderHooks = null;
    pendingReplyTimers.forEach((id) => clearTimeout(id));
    pendingReplyTimers = [];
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

  CTIOS.bus.on('os:ready', () => {
    CTIOS.setAppBadge('teamchat', 1);
    CTIOS.wm.open('teamchat');
  });
})(window);
