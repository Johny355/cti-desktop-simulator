/* ==========================================================================
   SENTINEL OS // Mail Client Application (Phase 5)
   Active-Case Aware Triage Inbox, Raw .eml Viewer, Click-to-Pivot IOCs & Split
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
      }, 1400);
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
      // Ignore clipboard restriction errors
    }
    ta.remove();
    if (onDone) onDone();
  }

  let unsubMailStage = null;

  function cleanupMailApp() {
    if (unsubMailStage) {
      unsubMailStage();
      unsubMailStage = null;
    }
  }

  if (CTIOS.bus) {
    CTIOS.bus.on('case:stageUnlocked', (ev) => {
      if (!ev || !ev.stage || !Array.isArray(ev.stage.emails) || ev.stage.emails.length === 0) return;
      if (CTIOS.wm.getFocusedAppId() !== 'mail') {
        CTIOS.setAppBadge('mail', CTIOS.getAppBadge('mail') + ev.stage.emails.length);
      }
    });
  }

  function renderMailApp(container) {
    cleanupMailApp();
    const activeCase = CTIOS.getActiveCase ? CTIOS.getActiveCase() : null;
    const dataset = CTIOS.getActiveCaseEmails
      ? CTIOS.getActiveCaseEmails(activeCase)
      : activeCase && activeCase.emails
        ? activeCase.emails
        : [];
    let emails = dataset.map((m) => Object.assign({}, m));
    const linkify = CTIOS.linkifyIocsHtml
      ? CTIOS.linkifyIocsHtml
      : (txt) => escapeHtml(txt);

    let selectedId = emails.length > 0 ? emails[0].id : null;
    let showRawHeaders = false;

    container.innerHTML =
      '<div class="mail-app">' +
        '<aside class="mail-sidebar" aria-label="Mailbox Folders">' +
          '<div class="mail-sidebar-header">' +
            '<span>Inbox</span>' +
            '<span class="mail-count-pill">' + emails.length + '</span>' +
          '</div>' +
          '<div class="mail-list" role="listbox" aria-label="Messages"></div>' +
        '</aside>' +
        '<div class="os-splitter os-splitter-vertical mail-splitter" role="separator" aria-orientation="vertical" aria-label="Resize inbox sidebar"></div>' +
        '<section class="mail-reader" aria-label="Message Reader">' +
          '<div class="mail-reader-toolbar">' +
            '<span class="mail-toolbar-meta"></span>' +
            '<button type="button" class="app-btn mail-raw-toggle">View Raw Headers / .eml Source</button>' +
          '</div>' +
          '<div class="mail-reader-scroll"></div>' +
        '</section>' +
      '</div>';

    const appEl = container.querySelector('.mail-app');
    const sidebarEl = container.querySelector('.mail-sidebar');
    const splitterEl = container.querySelector('.mail-splitter');
    const listEl = container.querySelector('.mail-list');
    const toolbarMetaEl = container.querySelector('.mail-toolbar-meta');
    const rawToggleBtn = container.querySelector('.mail-raw-toggle');
    const readerScrollEl = container.querySelector('.mail-reader-scroll');

    if (CTIOS.bindIocPivotDelegation) {
      CTIOS.bindIocPivotDelegation(readerScrollEl);
    }

    if (CTIOS.attachSplitter) {
      CTIOS.attachSplitter({
        handleEl: splitterEl,
        targetEl: sidebarEl,
        containerEl: appEl,
        direction: 'vertical',
        side: 'start',
        minSize: 165,
        minOppositeSize: 240
      });
    }

    function getSelectedEmail() {
      return emails.find((e) => e.id === selectedId) || null;
    }

    function renderList() {
      listEl.innerHTML = emails
        .map((mail) => {
          const isSelected = mail.id === selectedId;
          const shortDate = mail.date.replace(/^2026-/, '');
          const hasAttach = mail.attachments && mail.attachments.length > 0;
          return (
            '<button type="button" class="mail-list-item' + (isSelected ? ' is-selected' : '') + '" data-mail-id="' + escapeHtml(mail.id) + '">' +
              '<div class="mail-item-top">' +
                '<span class="mail-item-sender">' + escapeHtml(mail.fromName) + '</span>' +
                '<span class="mail-item-date">' + escapeHtml(shortDate) + '</span>' +
              '</div>' +
              '<div class="mail-item-subject">' + escapeHtml(mail.subject) + '</div>' +
              '<div class="mail-item-snippet">' + escapeHtml(mail.snippet) + '</div>' +
              '<div class="mail-item-meta">' +
                (mail.isNewStage ? '<span class="mail-tag mail-tag-new">NEW</span>' : '') +
                (mail.escalated ? '<span class="mail-tag">Escalated</span>' : '') +
                (hasAttach ? '<span class="mail-tag">Attachment (' + mail.attachments.length + ')</span>' : '') +
              '</div>' +
            '</button>'
          );
        })
        .join('');

      listEl.querySelectorAll('.mail-list-item').forEach((btn) => {
        btn.addEventListener('click', () => {
          selectedId = btn.dataset.mailId;
          showRawHeaders = false;
          renderList();
          renderReader();
        });
      });
    }

    function renderReader() {
      const mail = getSelectedEmail();
      if (!mail) {
        toolbarMetaEl.textContent = 'No message selected';
        rawToggleBtn.disabled = true;
        readerScrollEl.innerHTML = '<div class="logs-empty">Select a message from the inbox to inspect.</div>';
        return;
      }

      rawToggleBtn.disabled = false;
      rawToggleBtn.classList.toggle('is-active', showRawHeaders);
      rawToggleBtn.textContent = showRawHeaders
        ? 'Back to Formatted Message'
        : 'View Raw Headers / .eml Source';

      toolbarMetaEl.textContent =
        (activeCase ? activeCase.caseId + ' // ' : '') + mail.id.toUpperCase() + ' // ' + mail.date;

      if (showRawHeaders) {
        readerScrollEl.innerHTML =
          '<h2 class="mail-subject-heading">' + escapeHtml(mail.subject) + '</h2>' +
          '<pre class="mail-raw-source">' + linkify(mail.rawSource) + '</pre>';
        return;
      }

      const attachmentsHtml =
        mail.attachments && mail.attachments.length > 0
          ? '<div class="mail-attachments">' +
            mail.attachments
              .map(
                (att, idx) =>
                  '<div class="mail-attachment-pill">' +
                    '<div class="mail-attachment-info">' +
                      '<div class="mail-attachment-name">' +
                        '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="m21.44 11.05-9.19 9.19a6 6 0 0 1-8.49-8.49l8.57-8.57A4 4 0 1 1 18 8.84l-8.59 8.57a2 2 0 0 1-2.83-2.83l8.49-8.48"/></svg>' +
                        '<span>' + escapeHtml(att.filename) + '</span>' +
                        '<span class="mail-attachment-size">(' + escapeHtml(att.size) + ')</span>' +
                      '</div>' +
                      '<div class="mail-attachment-hash">SHA-256: ' + linkify(att.sha256) + '</div>' +
                    '</div>' +
                    '<button type="button" class="app-btn app-btn-xs mail-copy-hash-btn" data-att-idx="' + idx + '">Copy SHA-256</button>' +
                  '</div>'
              )
              .join('') +
            '</div>'
          : '';

      readerScrollEl.innerHTML =
        '<h2 class="mail-subject-heading">' + escapeHtml(mail.subject) + '</h2>' +
        '<div class="mail-headers-grid">' +
          '<span class="mail-header-label">From</span>' +
          '<span class="mail-header-value">' + linkify(mail.fromName + ' <' + mail.fromEmail + '>') + '</span>' +
          '<span class="mail-header-label">To</span>' +
          '<span class="mail-header-value">' + linkify(mail.to) + '</span>' +
          (mail.cc
            ? '<span class="mail-header-label">Cc</span><span class="mail-header-value">' + linkify(mail.cc) + '</span>'
            : '') +
          '<span class="mail-header-label">Date</span>' +
          '<span class="mail-header-value">' + escapeHtml(mail.dateHeader) + '</span>' +
        '</div>' +
        attachmentsHtml +
        '<div class="mail-body-text">' + linkify(mail.body) + '</div>';

      readerScrollEl.querySelectorAll('.mail-copy-hash-btn').forEach((btn) => {
        btn.addEventListener('click', (e) => {
          e.stopPropagation();
          const idx = Number(btn.dataset.attIdx);
          const att = mail.attachments[idx];
          if (att) {
            copyText(att.sha256, btn);
          }
        });
      });
    }

    rawToggleBtn.addEventListener('click', () => {
      showRawHeaders = !showRawHeaders;
      renderReader();
    });

    if (CTIOS.bus) {
      unsubMailStage = CTIOS.bus.on('case:stageUnlocked', (ev) => {
        if (!ev || !activeCase || ev.caseId !== activeCase.caseId) return;
        const fresh = CTIOS.getActiveCaseEmails ? CTIOS.getActiveCaseEmails(activeCase) : emails;
        emails = fresh.map((m) => Object.assign({}, m));
        const pill = container.querySelector('.mail-count-pill');
        if (pill) pill.textContent = String(emails.length);
        renderList();
      });
    }

    renderList();
    renderReader();
  }

  const existing = CTIOS.getApp('mail');
  if (existing) {
    CTIOS.registerApp(Object.assign({}, existing, { render: renderMailApp, onClose: cleanupMailApp }));
  }
})(window);
