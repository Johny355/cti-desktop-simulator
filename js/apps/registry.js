/* ==========================================================================
   SENTINEL OS // Application Registry (Phase 1 Placeholders)
   Registers the 6 core CTI analyst applications with clean inline SVG icons.
   ========================================================================== */

(function (global) {
  'use strict';

  const CTIOS = global.CTIOS;
  if (!CTIOS) {
    console.error('[registry.js] window.CTIOS is not loaded.');
    return;
  }

  const APPS = [
    {
      id: 'teamchat',
      name: 'TeamChat',
      shortName: 'TeamChat',
      purpose: 'Senior Mentor & Incident Comms',
      subsystem: 'comms / soc-chat',
      defaultWidth: 640,
      defaultHeight: 460,
      minWidth: 400,
      minHeight: 300,
      icon:
        '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round">' +
          '<path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/>' +
          '<line x1="8" y1="9" x2="16" y2="9"/>' +
          '<line x1="8" y1="13" x2="13" y2="13"/>' +
        '</svg>'
    },
    {
      id: 'mail',
      name: 'Mail Client',
      shortName: 'Mail Client',
      purpose: 'Phishing & Escalated Emails',
      subsystem: 'mail / triage-inbox',
      defaultWidth: 740,
      defaultHeight: 480,
      minWidth: 440,
      minHeight: 320,
      icon:
        '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round">' +
          '<rect x="2" y="4" width="20" height="16" rx="2"/>' +
          '<path d="m22 7-8.97 5.7a1.94 1.94 0 0 1-2.06 0L2 7"/>' +
        '</svg>'
    },
    {
      id: 'logs',
      name: 'LogViewer',
      shortName: 'LogViewer',
      purpose: 'SIEM / Endpoint Telemetry',
      subsystem: 'siem / telemetry-index',
      defaultWidth: 800,
      defaultHeight: 500,
      minWidth: 480,
      minHeight: 320,
      icon:
        '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round">' +
          '<rect x="3" y="3" width="18" height="18" rx="2"/>' +
          '<path d="M7 8h10"/>' +
          '<path d="M7 12h6"/>' +
          '<path d="M7 16h8"/>' +
          '<circle cx="16.5" cy="12" r="1" fill="currentColor"/>' +
        '</svg>'
    },
    {
      id: 'browser',
      name: 'OSINT Browser',
      shortName: 'OSINT Browser',
      purpose: 'VirusTotal, WHOIS, Shodan, GeoIP, Code & Forum',
      subsystem: 'intel / sandboxed-browser',
      defaultWidth: 780,
      defaultHeight: 500,
      minWidth: 460,
      minHeight: 320,
      icon:
        '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round">' +
          '<circle cx="12" cy="12" r="9"/>' +
          '<line x1="3" y1="12" x2="21" y2="12"/>' +
          '<path d="M12 3a15.3 15.3 0 0 1 4 9 15.3 15.3 0 0 1-4 9 15.3 15.3 0 0 1-4-9 15.3 15.3 0 0 1 4-9z"/>' +
        '</svg>'
    },
    {
      id: 'terminal',
      name: 'Terminal',
      shortName: 'Terminal',
      purpose: 'Linux CLI',
      subsystem: 'shell / bash-5.2',
      defaultWidth: 680,
      defaultHeight: 420,
      minWidth: 420,
      minHeight: 280,
      icon:
        '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round">' +
          '<rect x="3" y="4" width="18" height="16" rx="2"/>' +
          '<polyline points="7 9 10 12 7 15"/>' +
          '<line x1="12" y1="15" x2="17" y2="15"/>' +
        '</svg>'
    },
    {
      id: 'decoder',
      name: 'Decoder',
      shortName: 'Decoder',
      purpose: 'CyberChef Lite · Decode & Extract',
      subsystem: 'crypto / recipe-bakery',
      defaultWidth: 780,
      defaultHeight: 500,
      minWidth: 500,
      minHeight: 340,
      icon:
        '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round">' +
          '<rect x="3" y="3" width="18" height="18" rx="2"/>' +
          '<path d="M8 8h2v8"/>' +
          '<path d="M14 8h2a2 2 0 0 1 0 4h-2v4"/>' +
          '<line x1="7" y1="16" x2="11" y2="16"/>' +
        '</svg>'
    },
    {
      id: 'graph',
      name: 'Intel Graph',
      shortName: 'Intel Graph',
      purpose: 'Link Analysis & Entity Mapping',
      subsystem: 'intel / entity-graph',
      defaultWidth: 820,
      defaultHeight: 520,
      minWidth: 520,
      minHeight: 360,
      icon:
        '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round">' +
          '<circle cx="6" cy="6" r="3"/>' +
          '<circle cx="18" cy="6" r="3"/>' +
          '<circle cx="12" cy="18" r="3"/>' +
          '<line x1="8.5" y1="7.5" x2="15.5" y2="7.5"/>' +
          '<line x1="7.2" y1="8.7" x2="10.8" y2="15.3"/>' +
          '<line x1="16.8" y1="8.7" x2="13.2" y2="15.3"/>' +
        '</svg>'
    },
    {
      id: 'notes',
      name: 'CaseNotes & Report',
      shortName: 'CaseNotes',
      purpose: 'Scratchpad & Submission',
      subsystem: 'case / report-draft',
      defaultWidth: 660,
      defaultHeight: 470,
      minWidth: 400,
      minHeight: 300,
      icon:
        '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round">' +
          '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/>' +
          '<polyline points="14 2 14 8 20 8"/>' +
          '<line x1="8" y1="13" x2="16" y2="13"/>' +
          '<line x1="8" y1="17" x2="13" y2="17"/>' +
        '</svg>'
    }
  ];

  APPS.forEach((app) => CTIOS.registerApp(app));
})(window);
