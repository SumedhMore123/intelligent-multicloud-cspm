// Shared CSPM navigation and inline SVG icon registry.
(function () {
  window.CSPM_API_BASE_URL =
    window.CSPM_API_BASE_URL ||
    (["localhost", "127.0.0.1"].includes(window.location.hostname)
      ? `${window.location.protocol}//${window.location.hostname}:8765`
      : "https://api.imcspm.spidy");
  window.cspmApiOrigin = () => new URL(window.CSPM_API_BASE_URL);
  const icon = (path) => `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${path}</svg>`;

  const icons = {
    dashboard: icon('<rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/><rect x="14" y="14" width="7" height="7"/>'),
    executive: icon('<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6M8 13h8M8 17h8"/>'),
    findings: icon('<path d="m10.3 3.9-8.6 14.9A2 2 0 0 0 3.4 22h17.1a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0Z"/><path d="M12 9v4M12 17h.01"/>'),
    inventory: icon('<rect x="2" y="3" width="20" height="14" rx="2"/><path d="M8 21h8M12 17v4"/>'),
    compliance: icon('<path d="M22 11.1V12a10 10 0 1 1-5.9-9.1"/><path d="m9 11 3 3L22 4"/>'),
    cloudSecurity: icon('<path d="M17.5 19H9a7 7 0 1 1 6.7-9h1.8a4.5 4.5 0 1 1 0 9Z"/>'),
    policies: icon('<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6M8 13h8M8 17h8"/>'),
    reports: icon('<path d="M4 19V5M4 19h17"/><path d="m7 15 4-4 3 2 6-7"/>'),
    alerts: icon('<path d="M18 8a6 6 0 0 0-12 0c0 7-3 9-3 9h18s-3-2-3-9M10 21h4"/>'),
    settings: icon('<circle cx="12" cy="12" r="3"/><path d="M19.14 12.94c.04-.31.06-.63.06-.94s-.02-.63-.07-.94l2.03-1.58c.18-.14.23-.39.12-.59l-1.92-3.32c-.12-.21-.36-.29-.58-.21l-2.39.96c-.5-.38-1.03-.69-1.62-.94L14.4 2.85c-.04-.24-.24-.41-.48-.41h-3.84c-.24 0-.44.17-.48.41L9.24 5.38c-.59.25-1.12.57-1.62.94l-2.39-.96c-.22-.08-.46 0-.58.21L2.73 8.89c-.12.21-.06.46.12.59l2.03 1.58c-.05.31-.08.63-.08.95s.03.64.08.95l-2.03 1.58c-.18.14-.23.39-.12.59l1.92 3.32c.12.21.36.29.58.21l2.39-.96c.5.38 1.03.69 1.62.94l.36 2.53c.04.24.24.41.48.41h3.84c.24 0 .44-.17.48-.41l.36-2.53c.59-.25 1.12-.57 1.62-.94l2.39.96c.22.08.46 0 .58-.21l1.92-3.32c.12-.21.06-.46-.12-.59L19.14 12.94z"/>'),
    iam: icon('<circle cx="12" cy="8" r="4"/><path d="M5 21v-2a7 7 0 0 1 14 0v2"/>'),
    network: icon('<circle cx="5" cy="12" r="2"/><circle cx="19" cy="5" r="2"/><circle cx="19" cy="19" r="2"/><path d="m7 11 10-5M7 13l10 5"/>'),
    scan: icon('<path d="M4 8V5a1 1 0 0 1 1-1h3M16 4h3a1 1 0 0 1 1 1v3M20 16v3a1 1 0 0 1-1 1h-3M8 20H5a1 1 0 0 1-1-1v-3"/><circle cx="12" cy="12" r="3"/><path d="M12 7v2M12 15v2M7 12h2M15 12h2"/>'),
    data: icon('<ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v14c0 1.7 3.6 3 8 3s8-1.3 8-3V5M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/>'),
    ai: icon('<path d="m12 3 1.8 5.2L19 10l-5.2 1.8L12 17l-1.8-5.2L5 10l5.2-1.8L12 3ZM19 16l.9 2.1L22 19l-2.1.9L19 22l-.9-2.1L16 19l2.1-.9L19 16Z"/>'),
    total: icon('<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10Z"/><path d="M8 9h8M8 12h8M8 15h5"/>'),
    critical: icon('<circle cx="12" cy="12" r="10"/><path d="M12 8v4M12 16h.01"/>'),
    high: icon('<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10Z"/><path d="M12 8v4M12 16h.01"/>'),
    resources: icon('<rect x="2" y="3" width="20" height="8" rx="2"/><rect x="2" y="14" width="20" height="8" rx="2"/><path d="M6 7h.01M6 18h.01"/>'),
    compliance: icon('<path d="M22 11.1V12a10 10 0 1 1-5.9-9.1"/><path d="m9 11 3 3L22 4"/>'),
    complianceBadge: icon('<path d="M22 11.1V12a10 10 0 1 1-5.9-9.1"/><path d="m9 11 3 3L22 4"/>'),
    cloud: icon('<path d="M17.5 19H9a7 7 0 1 1 6.7-9h1.8a4.5 4.5 0 1 1 0 9Z"/>'),
    activity: icon('<circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/>'),
    info: icon('<circle cx="12" cy="12" r="10"/><path d="M12 11v5M12 8h.01"/>'),
    chevronDown: icon('<path d="m6 9 6 6 6-6"/>'),
    moon: icon('<path d="M20.9 13A8.5 8.5 0 0 1 11 3.1 8.5 8.5 0 1 0 20.9 13Z"/>'),
    sun: icon('<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4m11.4 11.4 1.4 1.4M2 12h2m16 0h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/>'),
    reset: icon('<path d="M3 12a9 9 0 1 0 2.6-6.4L3 8"/><path d="M3 3v5h5"/>'),
    logout: icon('<path d="M10 17l5-5-5-5M15 12H3"/><path d="M12 3h6a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-6"/>'),
    upload: icon('<path d="M12 16V4m-5 5 5-5 5 5"/><path d="M4 16v4h16v-4"/>'),
    search: icon('<circle cx="11" cy="11" r="7"/><path d="m20 20-4-4"/>'),
    filter: icon('<path d="M4 5h16l-6.5 7.5V19l-3 1v-7.5L4 5Z"/>'),
    export: icon('<path d="M12 3v12m-5-5 5 5 5-5"/><path d="M5 16v4h14v-4"/>'),
    copy: icon('<rect x="8" y="8" width="13" height="13" rx="2"/><path d="M16 8V5a2 2 0 0 0-2-2H5a2 2 0 0 0-2 2v9a2 2 0 0 0 2 2h3"/>'),
    sort: icon('<path d="m8 9 4-4 4 4M16 15l-4 4-4-4"/><path d="M12 5v14"/>'),
    sortAsc: icon('<path d="m8 12 4-4 4 4M12 8v11"/>'),
    sortDesc: icon('<path d="m8 12 4 4 4-4M12 5v11"/>'),
    previous: icon('<path d="m15 18-6-6 6-6"/>'),
    next: icon('<path d="m9 18 6-6-6-6"/>'),
    menu: icon('<path d="M4 6h16M4 12h16M4 18h16"/>'),
    close: icon('<path d="m18 6-12 12M6 6l12 12"/>'),
    refresh: icon('<path d="M20 7v5h-5"/><path d="M20 12a8 8 0 1 1-2.3-5.7L20 9"/>'),
    calendar: icon('<rect x="3" y="4" width="18" height="18" rx="2"/><path d="M16 2v4M8 2v4M3 10h18"/>'),
    help: icon('<circle cx="12" cy="12" r="10"/><path d="M9.1 9a3 3 0 0 1 5.8 1c0 2-3 3-3 3M12 17h.01"/>'),
    notifications: icon('<path d="M18 8a6 6 0 0 0-12 0c0 7-3 9-3 9h18s-3-2-3-9M10 21h4"/>'),
    brandMark: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10Z"/><path d="m9 12 2 2 4-4"/></svg>',
    // Local provider marks: AWS wordmark/smile, Azure A, and segmented GCP cloud.
    aws: '<svg viewBox="0 0 36 24" aria-hidden="true"><text x="2" y="15" fill="currentColor" font-family="Arial,sans-serif" font-size="13" font-weight="700" letter-spacing="-.5">aws</text><path d="M5 19c7 4 17 4 25-1" fill="none" stroke="#F8991D" stroke-width="1.7" stroke-linecap="round"/><path d="m27 16 3 2-3 2" fill="none" stroke="#F8991D" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/></svg>',
    azure: '<svg viewBox="0 0 24 24" aria-hidden="true"><path fill="currentColor" d="M13.1 2.7 5.2 21h4.4l5.2-12 2.6 6.2H13l-1.7 3.8H21L13.1 2.7Z"/></svg>',
    gcp: '<svg viewBox="0 0 24 24" fill="none" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M7 18.5h10a4.5 4.5 0 0 0 .4-9A6 6 0 0 0 6 8.3a5.2 5.2 0 0 0 1 10.2Z" stroke="#4285F4" stroke-width="3.2"/><path d="M6.6 9.3a6 6 0 0 1 7.1-4.7" stroke="#EA4335" stroke-width="3.2"/><path d="M6 8.3a5.3 5.3 0 0 0-1.1 8" stroke="#34A853" stroke-width="3.2"/><path d="M5.4 16.3a5 5 0 0 0 1.6 1.9" stroke="#FBBC04" stroke-width="3.2"/></svg>'
  };

  window.CSPM_ICONS = Object.freeze(icons);

  // Shared, validated browser preferences. Keep the legacy theme key in sync
  // while existing pages migrate to the single namespaced settings object.
  const SETTINGS_KEY = 'cspm-settings';
  const VALID_THEMES = ['light', 'dark', 'system'];
  const VALID_PAGE_SIZES = [20, 50, 100];
  function getCSPMSettings() {
    let stored = {};
    try {
      const parsed = JSON.parse(localStorage.getItem(SETTINGS_KEY) || '{}');
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) stored = parsed;
    } catch (_) {}
    let legacyTheme = 'light';
    try { legacyTheme = localStorage.getItem('cspm-theme') || 'light'; } catch (_) {}
    return {
      theme: VALID_THEMES.includes(stored.theme) ? stored.theme : VALID_THEMES.includes(legacyTheme) ? legacyTheme : 'light',
      tablePageSize: VALID_PAGE_SIZES.includes(Number(stored.tablePageSize)) ? Number(stored.tablePageSize) : 20,
      showNotificationBadge: typeof stored.showNotificationBadge === 'boolean' ? stored.showNotificationBadge : true,
    };
  }
  function saveCSPMSettings(changes) {
    if (!changes || typeof changes !== 'object' || Array.isArray(changes)) return false;
    const current = getCSPMSettings();
    if (Object.hasOwn(changes, 'theme') && VALID_THEMES.includes(changes.theme)) current.theme = changes.theme;
    if (Object.hasOwn(changes, 'tablePageSize') && VALID_PAGE_SIZES.includes(Number(changes.tablePageSize))) current.tablePageSize = Number(changes.tablePageSize);
    if (Object.hasOwn(changes, 'showNotificationBadge') && typeof changes.showNotificationBadge === 'boolean') current.showNotificationBadge = changes.showNotificationBadge;
    try {
      localStorage.setItem(SETTINGS_KEY, JSON.stringify(current));
      if (Object.hasOwn(changes, 'theme') && VALID_THEMES.includes(changes.theme)) localStorage.setItem('cspm-theme', current.theme);
      return true;
    } catch (_) { return false; }
  }
  let systemThemeListenerInstalled = false;
  function applyCSPMTheme(mode) {
    const theme = VALID_THEMES.includes(mode) ? mode : getCSPMSettings().theme;
    const media = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;
    const dark = theme === 'dark' || (theme === 'system' && Boolean(media?.matches));
    if (document.body) document.body.classList.toggle('dark-mode', dark);
    document.documentElement.dataset.cspmTheme = theme;
    document.documentElement.style.colorScheme = dark ? 'dark' : 'light';
    document.querySelectorAll('#themeToggle').forEach((button) => {
      button.innerHTML = (dark ? icons.sun : icons.moon) + `<span>${dark ? 'Light' : 'Dark'}</span>`;
      button.setAttribute('aria-label', `Current theme ${theme}; toggle light and dark appearance`);
    });
    updateDockThemeIcon(dark);
    if (!systemThemeListenerInstalled && media) {
      const listener = () => { if (getCSPMSettings().theme === 'system') applyCSPMTheme('system'); };
      if (media.addEventListener) media.addEventListener('change', listener);
      else if (media.addListener) media.addListener(listener);
      systemThemeListenerInstalled = true;
    }
    return theme;
  }
  function updateDockThemeIcon(dark) {
    const dockThemeIcon = document.querySelector('#dockThemeBtn .nav-label > svg');
    if (dockThemeIcon) dockThemeIcon.outerHTML = dark ? icons.sun : icons.moon;
  }
  function resetCSPMSettings() {
    try {
      localStorage.removeItem(SETTINGS_KEY);
      localStorage.removeItem('cspm-theme');
      localStorage.removeItem('cspm-nav-domains');
    } catch (_) { return false; }
    const domainsButton = document.querySelector('#navGroupDomains .nav-group-header');
    const domainsChildren = document.getElementById('domainsSubnav');
    if (domainsButton && domainsChildren) {
      domainsButton.setAttribute('aria-expanded', 'false');
      domainsChildren.setAttribute('aria-hidden', 'true');
      domainsChildren.inert = true;
      domainsChildren.classList.remove('expanded');
    }
    applyCSPMTheme('light');
    return true;
  }
  window.CSPMSettings = Object.freeze({ getCSPMSettings, saveCSPMSettings, resetCSPMSettings, applyCSPMTheme });
  applyCSPMTheme(getCSPMSettings().theme);

  const comingSoon = (name, iconName) => `
    <div class="nav-item nav-soon" aria-disabled="true" title="${name} - coming soon">
      <span class="nav-label">${icons[iconName]} ${name}</span><span class="soon-badge">Soon</span>
    </div>`;

  function renderCloudDataNotice() {
    const main = document.querySelector('.main');
    if (!main || main.querySelector('.cloud-data-banner')) return;

    const dismissedKey = 'cspm-cloud-connection-banner-dismissed';
    let dismissed = false;
    try { dismissed = localStorage.getItem(dismissedKey) === 'true'; } catch (_) {}

    const banner = document.createElement('section');
    banner.className = 'cloud-data-banner';
    banner.setAttribute('role', 'status');
    banner.setAttribute('aria-live', 'polite');
    banner.dataset.state = 'loading';
    banner.hidden = dismissed;
    banner.innerHTML = `<span class="cloud-data-banner-icon">${icons.cloud}</span><div class="cloud-data-banner-copy"><strong>Checking cloud connection</strong><p>Verifying whether this workspace has live cloud data.</p></div>`;
    main.insertBefore(banner, main.firstChild);

    const renderState = (state, title, description, links) => {
      if (state === 'connected' && dismissed) {
        banner.remove();
        return;
      }
      banner.hidden = false;
      banner.dataset.state = state;
      const dismissButton = state === 'connected'
        ? `<button class="cloud-data-banner-close" type="button" aria-label="Dismiss cloud connection notice" title="Dismiss">${icons.close}</button>`
        : '';
      banner.innerHTML = `<span class="cloud-data-banner-icon">${icons[state === 'demo' ? 'info' : 'cloud']}</span><div class="cloud-data-banner-copy"><strong>${title}</strong><p>${description}</p></div><div class="cloud-data-banner-actions">${links}</div>${dismissButton}`;
      const closeButton = banner.querySelector('.cloud-data-banner-close');
      if (closeButton) {
        closeButton.addEventListener('click', () => {
          dismissed = true;
          try { localStorage.setItem(dismissedKey, 'true'); } catch (_) {}
          banner.remove();
        });
      } else if (state === 'demo') {
        try { localStorage.removeItem(dismissedKey); } catch (_) {}
      }
    };

    const apiOrigin = window.cspmApiOrigin();
    fetch(new URL('/api/auth/cloud-config', apiOrigin), {
      credentials: 'include',
      cache: 'no-store'
    }).then((response) => {
      if (!response.ok) throw new Error('Cloud connection status unavailable');
      return response.json();
    }).then((result) => {
      const configurations = result && result.configurations;
      const connected = configurations && typeof configurations === 'object' &&
        !Array.isArray(configurations) && Object.keys(configurations).length > 0;
      if (!connected) {
        renderState(
          'demo',
          'Demo mode — no cloud account connected',
          'Example findings may appear, but none are verified against your cloud until you connect and scan an environment.',
          '<a class="cloud-data-banner-primary" href="settings.html#cloud-connections">Connect a cloud account</a><a href="index.html">Explore the sample dashboard</a>'
        );
        return;
      }
      renderState(
        'connected',
        'Cloud connection configured',
        'Run scans to populate live results for each area; unscanned areas may still contain sample findings.',
        '<a class="cloud-data-banner-primary" href="network.html">Run a network scan</a><a href="settings.html#cloud-connections">Manage connections</a>'
      );
    }).catch(() => {
      renderState(
        'error',
        'Cloud connection status could not be checked',
        'Treat displayed findings as sample data until the backend can confirm your cloud setup.',
        '<a class="cloud-data-banner-primary" href="settings.html#cloud-connections">Check cloud connections</a>'
      );
    });
  }

  const sidebarMarkup = `
    <a href="index.html" class="sidebar-header" aria-label="CSPM Dashboard home">
      <div class="logo-mark" aria-hidden="true" style="background:linear-gradient(135deg,#A32B4E 0%,#9E2A4B 60%,#7B1E3A 100%);border:1px solid rgba(255,255,255,0.28);box-shadow:0 6px 20px rgba(158,42,75,0.45);border-radius:12px;"><svg viewBox="0 0 32 32" width="22" height="22" fill="none" aria-hidden="true"><path d="M16 3L5 7.5V15.2C5 22.1 9.7 27.6 16 29.5C22.3 27.6 27 22.1 27 15.2V7.5L16 3Z" fill="rgba(255,255,255,0.14)" stroke="#FFFFFF" stroke-width="2" stroke-linejoin="round"/><path d="M11.5 16.5L14.5 19.5L21 12.5" stroke="#FFFFFF" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/></svg></div>
      <div class="logo-copy"><div class="logo-title">IMCSPM</div><div class="logo-sub">Intelligent Multi-Cloud</div></div>
    </a>
    <nav class="sidebar-nav" id="sidebarNav" aria-label="Primary navigation">
      <div class="nav-section-label">Overview</div>
      <a href="index.html" class="nav-item nav-link" data-path="index.html" data-tooltip="Dashboard" title="Dashboard"><span class="nav-label">${icons.dashboard}<span class="nav-text">Dashboard</span></span></a>
      <a href="executive-summary.html" class="nav-item nav-link" data-path="executive-summary.html" data-tooltip="Executive Summary" title="Executive Summary"><span class="nav-label">${icons.executive}<span class="nav-text">Executive Summary</span></span></a>
      <div class="nav-divider" role="separator"></div>
      <div class="nav-section-label">Security</div>
      <a href="findings.html" class="nav-item nav-link" data-path="findings.html" data-tooltip="Findings" title="Findings"><span class="nav-label">${icons.findings}<span class="nav-text">Findings</span></span></a>
      <a href="inventory.html" class="nav-item nav-link" data-path="inventory.html" data-tooltip="Inventory" title="Inventory"><span class="nav-label">${icons.inventory}<span class="nav-text">Inventory</span></span></a>
      <a href="compliance.html" class="nav-item nav-link" data-path="compliance.html" data-tooltip="Compliance" title="Compliance"><span class="nav-label">${icons.compliance}<span class="nav-text">Compliance</span></span></a>
      <a href="cloud-security.html" class="nav-item nav-link" data-path="cloud-security.html" data-tooltip="Cloud Security" title="Cloud Security"><span class="nav-label">${icons.cloudSecurity}<span class="nav-text">Cloud Security</span></span></a>
      <a href="policies.html" class="nav-item nav-link" data-path="policies.html" data-tooltip="Policies" title="Policies"><span class="nav-label">${icons.policies}<span class="nav-text">Policies</span></span></a>
      <a href="reports.html" class="nav-item nav-link" data-path="reports.html" data-tooltip="Reports" title="Reports"><span class="nav-label">${icons.reports}<span class="nav-text">Reports</span></span></a>
      <a href="alerts.html" class="nav-item nav-link" data-path="alerts.html" data-tooltip="Alerts" title="Alerts"><span class="nav-label">${icons.alerts}<span class="nav-text">Alerts</span></span></a>
      <div class="nav-divider" role="separator"></div>
      <div class="nav-group" id="navGroupDomains">
        <button class="nav-group-header" type="button" aria-expanded="false" aria-controls="domainsSubnav" data-tooltip="Security Domains" title="Security Domains">
          <span class="nav-label">${icons.cloud}<span class="nav-text">Security Domains</span></span><span class="nav-group-icon">${icons.chevronDown}</span>
        </button>
        <div class="nav-group-children" id="domainsSubnav">
          <a href="iam.html" class="nav-item nav-link nav-child" data-path="iam.html" data-tooltip="IAM Security" title="IAM Security"><span class="nav-label">${icons.iam}<span class="nav-text">IAM Security</span></span></a>
          <a href="network.html" class="nav-item nav-link nav-child" data-path="network.html" data-tooltip="Network Security" title="Network Security"><span class="nav-label">${icons.network}<span class="nav-text">Network Security</span></span></a>
          <a href="counterfactual.html" class="nav-item nav-link nav-child" data-path="counterfactual.html" data-tooltip="Counterfactual Remediation Intelligence" title="Counterfactual Remediation Intelligence"><span class="nav-label">${icons.ai}<span class="nav-text">Counterfactual Remediation Intelligence</span></span></a>
          <a href="attack-path-validation.html" class="nav-item nav-link nav-child" data-path="attack-path-validation.html" data-tooltip="Attack-Path Validation Intelligence" title="Attack-Path Validation Intelligence"><span class="nav-label">${icons.ai}<span class="nav-text">Attack-Path Validation Intelligence</span></span></a>
          <a href="data.html" class="nav-item nav-link nav-child" data-path="data.html" data-tooltip="Data & Compliance" title="Data & Compliance"><span class="nav-label">${icons.data}<span class="nav-text">Data &amp; Compliance</span></span></a>
          <a href="ai.html" class="nav-item nav-link nav-child" data-path="ai.html" data-tooltip="AI Intelligence" title="AI Intelligence"><span class="nav-label">${icons.ai}<span class="nav-text">AI Intelligence</span></span></a>
          <a href="assistant.html" class="nav-item nav-link nav-child" data-path="assistant.html" data-tooltip="SPIDY AI Assistant" title="SPIDY AI Assistant"><span class="nav-label">${icons.ai}<span class="nav-text">SPIDY AI Assistant</span></span></a>
        </div>
      </div>
    </nav>
    <div class="sidebar-footer">
      <div class="sidebar-utility" role="group" aria-label="System tools">
        <button type="button" id="dockSearchBtn" class="nav-item nav-link dock-util-btn" data-tooltip="Search (/)" title="Focus search (/)"><span class="nav-label">${icons.search}<span class="nav-text">Search</span></span></button>
        <button type="button" id="dockThemeBtn" class="nav-item nav-link dock-util-btn" data-tooltip="Toggle Theme (T)" title="Toggle theme (T)"><span class="nav-label">${icons.sun}<span class="nav-text">Theme</span></span></button>
        <a href="settings.html" class="nav-item nav-link" data-path="settings.html" data-tooltip="Settings" title="Settings"><span class="nav-label">${icons.settings}<span class="nav-text">Settings</span></span></a>
      </div>
      <details class="sidebar-account" id="sidebarAccount">
        <summary class="sidebar-user" aria-label="Profile menu for Admin User" title="Profile">
          <div class="user-avatar">${icons.iam}</div>
          <div class="user-info"><div class="user-name">Admin User</div><div class="user-role">Security Ops</div></div>
        </summary>
        <div class="sidebar-profile-menu">
          <button id="logoutBtn" class="sidebar-logout" type="button"><span aria-hidden="true">${icons.logout}</span><span class="sidebar-logout-label">Log out</span></button>
          <span id="logoutStatus" class="sidebar-logout-status" role="status" aria-live="polite"></span>
        </div>
      </details>
    </div>`;

  async function logout(button, status) {
    button.disabled = true;
    status.textContent = 'Signing out...';
    status.dataset.state = 'loading';
    try {
      const apiOrigin = window.cspmApiOrigin();
      const response = await fetch(new URL('/auth/logout', apiOrigin), {
        method: 'POST',
        credentials: 'include'
      });
      const result = await response.json();
      if (!response.ok) throw new Error(result.error || 'Logout request failed.');
      window.location.replace('/code/login.html');
    } catch (error) {
      button.disabled = false;
      status.textContent = error instanceof Error ? error.message : 'Unable to log out. Please try again.';
      status.dataset.state = 'error';
    }
  }

  window.CSPMAuth = Object.freeze({ logout });

  function initializeNotificationCenter() {
    const actions = document.querySelector('.topbar-actions');
    if (!actions || actions.querySelector('#notificationCenter')) return;
    const center = document.createElement('div');
    center.id = 'notificationCenter';
    center.className = 'notification-center';
    center.innerHTML = `
      <button id="notificationBell" class="icon-btn notification-bell" type="button" aria-label="Notifications" aria-expanded="false" aria-controls="notificationPanel" title="Notifications">
        ${icons.notifications}<span class="notification-badge" id="notificationBadge" hidden></span>
      </button>
      <section id="notificationPanel" class="notification-panel" aria-label="Recent notifications" hidden>
        <div class="notification-panel-head"><strong>Notifications</strong><span id="notificationUnread"></span></div>
        <p class="notification-event-status" id="notificationEventStatus" hidden></p>
        <ul id="notificationList" class="notification-list"><li class="notification-empty">Checking for updates…</li></ul>
        <a class="notification-view-all" href="alerts.html">View Alerts</a>
      </section>`;
    actions.insertBefore(center, actions.firstChild);
    const bell = center.querySelector('#notificationBell');
    const panel = center.querySelector('#notificationPanel');
    const list = center.querySelector('#notificationList');
    let latest = [];
    let requestInFlight = false;
    const escapeHtml = (value) => String(value ?? '').replace(/[&<>"']/g, (character) => ({
      '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
    })[character]);
    const formatDate = (value) => {
      if (!value) return 'Just now';
      const date = new Date(value);
      return Number.isNaN(date.getTime()) ? '' : date.toLocaleString();
    };
    const render = (payload) => {
      window.CSPMNotificationState = payload;
      latest = Array.isArray(payload.notifications) ? payload.notifications : [];
      const unread = Number(payload.unread_count) || 0;
      const badge = center.querySelector('#notificationBadge');
      badge.hidden = unread === 0;
      badge.textContent = unread > 99 ? '99+' : String(unread);
      center.querySelector('#notificationUnread').textContent = unread ? `${unread} unread` : 'All caught up';
      const status = center.querySelector('#notificationEventStatus');
      status.hidden = !payload.event_error;
      status.textContent = payload.event_error || '';
      list.innerHTML = latest.length ? latest.slice(0, 8).map((notification) => `
        <li class="notification-item${notification.read ? '' : ' is-unread'}">
          <a href="alerts.html">
            <span class="notification-item-title">${escapeHtml(notification.title || 'Security notification')}</span>
            <span class="notification-item-meta">${escapeHtml(notification.source || 'CSPM')} · ${escapeHtml(notification.severity || '')} · ${escapeHtml(formatDate(notification.detected_at))}</span>
          </a>
        </li>`).join('') : '<li class="notification-empty">No notifications yet. New scan findings and AWS Security Hub events will appear here.</li>';
      window.dispatchEvent(new CustomEvent('cspm:notifications', { detail: payload }));
    };
    const poll = async () => {
      if (requestInFlight || document.hidden) return;
      requestInFlight = true;
      try {
        const apiOrigin = window.cspmApiOrigin();
        const response = await fetch(new URL('/api/notifications', apiOrigin), {
          credentials: 'include',
          cache: 'no-store'
        });
        if (!response.ok) throw new Error(`Notification request failed (${response.status}).`);
        render(await response.json());
        center.title = 'Notifications';
      } catch (error) {
        const status = center.querySelector('#notificationEventStatus');
        status.hidden = false;
        status.textContent = error instanceof Error ? error.message : 'Notifications could not be refreshed.';
        center.title = 'Notifications could not be refreshed.';
        console.error('Notifications could not be refreshed:', error);
      } finally {
        requestInFlight = false;
      }
    };
    const setOpen = (open) => {
      panel.hidden = !open;
      bell.setAttribute('aria-expanded', String(open));
    };
    bell.addEventListener('click', async () => {
      const opening = panel.hidden;
      setOpen(opening);
      if (opening && latest.some((item) => !item.read)) {
        try {
          const apiOrigin = window.cspmApiOrigin();
          const response = await fetch(new URL('/api/notifications/read', apiOrigin), {
            method: 'POST',
            credentials: 'include',
            headers: { 'Content-Type': 'application/json' },
            body: '{}'
          });
          if (!response.ok) throw new Error(`Could not mark notifications read (${response.status}).`);
          await poll();
        } catch (error) {
          const status = center.querySelector('#notificationEventStatus');
          status.hidden = false;
          status.textContent = error instanceof Error ? error.message : 'Notifications could not be marked as read.';
          console.error('Notifications could not be marked as read:', error);
        }
      }
    });
    document.addEventListener('click', (event) => {
      if (!center.contains(event.target)) setOpen(false);
    });
    document.addEventListener('keydown', (event) => {
      if (event.key === 'Escape' && !panel.hidden) {
        setOpen(false);
        bell.focus();
      }
    });
    poll();
    window.setInterval(poll, 30000);
  }

  function renderNavigation() {
    applyCSPMTheme(getCSPMSettings().theme);
    initializeNotificationCenter();
    const sidebar = document.getElementById('appSidebar');
    if (!sidebar || sidebar.dataset.ready) return;
    sidebar.dataset.ready = 'true';
    sidebar.innerHTML = sidebarMarkup;
    updateDockThemeIcon(document.body.classList.contains('dark-mode'));

    sidebar.classList.add('sidebar-hover-rail');
    const logoutButton = sidebar.querySelector('#logoutBtn');
    const logoutStatus = sidebar.querySelector('#logoutStatus');
    logoutButton.addEventListener('click', () => logout(logoutButton, logoutStatus));

    document.querySelectorAll('[data-cspm-icon]').forEach((target) => {
      const svg = icons[target.dataset.cspmIcon];
      if (svg) target.innerHTML = svg;
    });
    sidebar.inert = window.innerWidth <= 768;

    const topbar = document.querySelector('.topbar');
    let menuButton = document.getElementById('mobileNavToggle');
    if (!menuButton && topbar) {
      menuButton = document.createElement('button');
      menuButton.id = 'mobileNavToggle';
      menuButton.className = 'mobile-nav-toggle';
      menuButton.type = 'button';
      menuButton.setAttribute('aria-label', 'Open navigation');
      menuButton.setAttribute('aria-controls', 'appSidebar');
      menuButton.setAttribute('aria-expanded', 'false');
      menuButton.innerHTML = icons.menu;
      topbar.insertBefore(menuButton, topbar.firstChild);
    }

    let scrim = document.getElementById('sidebarScrim');
    if (!scrim) {
      scrim = document.createElement('button');
      scrim.id = 'sidebarScrim';
      scrim.className = 'sidebar-scrim';
      scrim.type = 'button';
      scrim.setAttribute('aria-label', 'Close navigation');
      scrim.tabIndex = -1;
      sidebar.insertAdjacentElement('afterend', scrim);
    }

    const currentPath = window.location.pathname.split('/').pop() || 'index.html';
    let activeChild = false;
    sidebar.querySelectorAll('a.nav-link[data-path]').forEach((link) => {
      if (link.dataset.path === currentPath) {
        link.classList.add('nav-current');
        link.setAttribute('aria-current', 'page');
        activeChild = link.classList.contains('nav-child');
      }
    });

    const groupButton = sidebar.querySelector('.nav-group-header');
    const groupChildren = sidebar.querySelector('#domainsSubnav');
    let expanded = false;
    try { expanded = localStorage.getItem('cspm-nav-domains') === 'true'; } catch (_) {}
    if (activeChild) expanded = true;

    const setExpanded = (value, persist = true) => {
      groupButton.setAttribute('aria-expanded', String(value));
      groupChildren.setAttribute('aria-hidden', String(!value));
      groupChildren.inert = !value;
      groupChildren.classList.toggle('expanded', value);
      if (persist) {
        try { localStorage.setItem('cspm-nav-domains', String(value)); } catch (_) {}
      }
    };
    setExpanded(expanded, activeChild || expanded);
    groupButton.addEventListener('click', () => setExpanded(groupButton.getAttribute('aria-expanded') !== 'true'));

    const closeDrawer = (restoreFocus = false) => {
      document.body.classList.remove('mobile-nav-open');
      sidebar.classList.remove('is-open');
      if (window.innerWidth <= 768) sidebar.inert = true;
      if (menuButton) {
        menuButton.setAttribute('aria-expanded', 'false');
        menuButton.setAttribute('aria-label', 'Open navigation');
        menuButton.innerHTML = icons.menu;
        if (restoreFocus) menuButton.focus();
      }
    };
    if (menuButton) {
      menuButton.addEventListener('click', () => {
        const open = !sidebar.classList.contains('is-open');
        sidebar.classList.toggle('is-open', open);
        sidebar.inert = !open;
        document.body.classList.toggle('mobile-nav-open', open);
        menuButton.setAttribute('aria-expanded', String(open));
        menuButton.setAttribute('aria-label', open ? 'Close navigation' : 'Open navigation');
        menuButton.innerHTML = open ? icons.close : icons.menu;
        if (open) sidebar.querySelector('a.nav-current')?.focus();
      });
    }
    scrim.addEventListener('click', () => closeDrawer(true));

    sidebar.querySelector('#dockSearchBtn').addEventListener('click', () => {
      const candidates = [
        document.getElementById('topbarSearchInput'),
        ...document.querySelectorAll('input[type="search"], input[placeholder*="search" i]')
      ];
      const searchInput = candidates.find((input) => {
        if (!input || input.disabled || input.closest('[hidden], [inert]') || input.getClientRects().length === 0) return false;
        const style = window.getComputedStyle(input);
        return style.display !== 'none' && style.visibility !== 'hidden';
      });

      closeDrawer();
      if (searchInput) searchInput.focus();
      else window.location.href = 'index.html#topbarSearchInput';
    });

    sidebar.querySelector('#dockThemeBtn').addEventListener('click', () => {
      closeDrawer();
      const theme = document.body.classList.contains('dark-mode') ? 'light' : 'dark';
      window.CSPMSettings.saveCSPMSettings({ theme });
      window.CSPMSettings.applyCSPMTheme(theme);
    });

    const reducedMotion = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    sidebar.querySelectorAll('a.nav-link').forEach((link) => {
      link.addEventListener('click', (event) => {
        closeDrawer();
        const href = link.getAttribute('href');
        if (
          reducedMotion ||
          !href ||
          href.startsWith('#') ||
          event.defaultPrevented ||
          event.button !== 0 ||
          event.metaKey ||
          event.ctrlKey ||
          event.shiftKey ||
          event.altKey ||
          link.dataset.path === currentPath
        ) {
          return;
        }
        const mainContent = document.querySelector('.main > .content');
        if (mainContent) {
          event.preventDefault();
          mainContent.classList.add('page-exiting');
          window.setTimeout(() => { window.location.href = href; }, 160);
        }
      });
    });

    document.addEventListener('keydown', (event) => {
      if (event.key === 'Escape' && sidebar.classList.contains('is-open')) closeDrawer(true);
      if (event.key === 'Tab' && sidebar.classList.contains('is-open') && window.innerWidth <= 768) {
        const focusable = Array.from(sidebar.querySelectorAll('a[href], button:not(:disabled)')).filter((node) => !node.closest('[inert]'));
        const first = focusable[0];
        const last = focusable[focusable.length - 1];
        if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus(); }
        else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus(); }
      }
    });
    window.addEventListener('resize', () => {
      if (window.innerWidth > 768) { sidebar.inert = false; closeDrawer(); }
      else if (!sidebar.classList.contains('is-open')) sidebar.inert = true;
    });
  }

  function initializeNavigation() {
    renderNavigation();
    renderCloudDataNotice();
  }
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initializeNavigation, { once: true });
  } else {
    initializeNavigation();
  }
})();


// Universal 60fps scroll-reveal choreography across all dashboard pages
(function initUniversalScrollReveal() {
  if (typeof window === "undefined" || !("IntersectionObserver" in window)) return;
  const prefersReduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (prefersReduced) return;

  const SELECTOR = [
    ".content > section",
    ".content > .panel",
    ".dash-row > .panel",
    ".data-grid-two > .panel",
    ".dashboard-kpis > .kpi-card",
    ".module-list > .module-card",
    ".ai-preview-grid > .ai-preview-card",
    ".data-metrics > .data-metric"
  ].join(", ");

  const observed = new WeakSet();
  let io = null;

  function revealElement(el, staggerIdx) {
    if (observed.has(el)) return;
    observed.add(el);

    const rect = el.getBoundingClientRect();
    // Above the fold on initial paint: stagger gently on load
    if (rect.top < window.innerHeight * 0.88 && window.scrollY < 40) {
      el.style.setProperty("--reveal-delay", `${Math.min(staggerIdx * 55, 220)}ms`);
      el.classList.add("scroll-reveal");
      requestAnimationFrame(() => {
        requestAnimationFrame(() => el.classList.add("is-visible"));
      });
    } else {
      // Below the fold: animate smoothly when scrolled into view
      el.style.setProperty("--reveal-delay", `${Math.min((staggerIdx % 4) * 65, 195)}ms`);
      el.classList.add("scroll-reveal");
      io.observe(el);
    }
  }

  function scan() {
    const els = document.querySelectorAll(SELECTOR);
    els.forEach((el, idx) => revealElement(el, idx));
  }

  function setup() {
    io = new IntersectionObserver((entries) => {
      entries.forEach((entry) => {
        if (entry.isIntersecting) {
          entry.target.classList.add("is-visible");
          io.unobserve(entry.target);
        }
      });
    }, { threshold: 0.08, rootMargin: "0px 0px -36px 0px" });

    scan();

    // Watch for dynamically rendered KPI / domain cards
    const content = document.querySelector(".content");
    if (content && "MutationObserver" in window) {
      let scheduled = false;
      const mo = new MutationObserver(() => {
        if (scheduled) return;
        scheduled = true;
        requestAnimationFrame(() => {
          scheduled = false;
          scan();
        });
      });
      mo.observe(content, { childList: true, subtree: true });
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", setup, { once: true });
  } else {
    setup();
  }
})();
