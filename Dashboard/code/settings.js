(() => {
  "use strict";
  if (!document.getElementById("settingsContent")) return;

  const $ = (id) => document.getElementById(id);
  const esc = (value) => String(value ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
  const isCloudOnboarding = new URLSearchParams(window.location.search).get("onboarding") === "1";
  const categories = [
    { id: "general", label: "General", icon: "total" },
    { id: "appearance", label: "Appearance", icon: "sun" },
    { id: "dashboard", label: "Dashboard", icon: "dashboard", badge: "Limited" },
    { id: "notifications", label: "Notifications", icon: "notifications" },
    { id: "data-display", label: "Data & Display", icon: "data" },
    { id: "reports", label: "Reports", icon: "reports", badge: "Limited" },
    { id: "security", label: "Security", icon: "high", badge: "Backend" },
    { id: "cloud-connections", label: "Cloud Connections", icon: "cloud", badge: "Backend" },
    { id: "advanced", label: "Advanced", icon: "activity" },
  ];
  let selected = "general";
  let settings = window.CSPMSettings?.getCSPMSettings?.() || { theme: "dark", tablePageSize: 20, showNotificationBadge: true };
  const labels = { light: "Light", dark: "Dark", system: "System" };
  const defaultCloudLabels = { aws: "AWS account", azure: "Azure subscription", gcp: "Google Cloud project" };
  let cloudConfigs = {};
  let cloudConfigsLoaded = false;
  let cloudConfigsLoading = false;
  let cloudLoadError = "";
  let cloudConnectionNotice = "Verify access before saving a connection. Cloud keys and passwords are never entered here.";
  let cloudConnectionError = false;
  let cloudProviderSelection = "aws";
  let azureSubscriptions = [];
  let awsCredentialsAvailable = false;

  function icon(name) { return window.CSPM_ICONS?.[name] || ""; }
  function setSaveState(message, error = false) {
    const node = $("settingsSaveState");
    node.textContent = message;
    node.dataset.state = error ? "error" : "saved";
    node.classList.remove("is-updated"); void node.offsetWidth; node.classList.add("is-updated");
  }
  function persist(changes) {
    const saved = window.CSPMSettings?.saveCSPMSettings?.(changes) === true;
    settings = window.CSPMSettings?.getCSPMSettings?.() || { ...settings, ...changes };
    setSaveState(saved ? "Saved automatically" : "Could not save in this browser", !saved);
    return saved;
  }
  function renderNavigation() {
    $("settingsNav").innerHTML = categories.map((category) => `<button class="settings-nav-item${selected === category.id ? " is-current" : ""}" type="button" data-settings-section="${category.id}"${selected === category.id ? ' aria-current="page"' : ""}><span class="settings-nav-icon" aria-hidden="true">${icon(category.icon)}</span><span>${category.label}</span>${category.badge ? `<small data-badge="${category.badge === "Backend" ? "backend" : "limited"}">${category.badge}</small>` : ""}</button>`).join("");
    $("settingsMobileNav").innerHTML = categories.map((category) => `<option value="${category.id}">${category.label}${category.badge ? ` · ${category.badge}` : ""}</option>`).join("");
    $("settingsMobileNav").value = selected;
  }
  function panelHeader(kicker, title, description, status = "") {
    return `<header class="settings-panel-head"><div><span class="settings-eyebrow">${esc(kicker)}</span><h2 id="settingsSectionTitle" tabindex="-1">${esc(title)}</h2><p>${esc(description)}</p></div>${status ? `<span class="settings-status-label" data-state="${status === "Available" ? "available" : status === "Requires Backend" ? "backend" : "limited"}">${esc(status)}</span>` : ""}</header>`;
  }
  function infoRow(title, description, status = "Coming Soon") {
    const state = status === "Requires Backend" ? "backend" : status === "Available" ? "available" : "limited";
    return `<article class="settings-info-row"><span class="settings-info-icon" aria-hidden="true">${icon("activity")}</span><div><strong>${esc(title)}</strong><p>${esc(description)}</p></div><span class="settings-status-label" data-state="${state}">${esc(status)}</span></article>`;
  }
  function themePreview(theme) {
    const active = settings.theme === theme;
    return `<button class="settings-theme-card${active ? " is-selected" : ""}" type="button" data-setting-theme="${theme}" aria-pressed="${active}" aria-label="Use ${labels[theme]} theme"><span class="theme-mini" data-theme-preview="${theme}"><span class="theme-mini-sidebar"></span><span class="theme-mini-main"><i></i><i></i><i></i><b></b></span></span><span class="settings-theme-choice"><span>${icon(theme === "dark" ? "moon" : theme === "system" ? "activity" : "sun")}</span><strong>${labels[theme]}</strong><span class="settings-theme-check" aria-hidden="true">${active ? icon("complianceBadge") : ""}</span></span></button>`;
  }
  function toggleRow(title, description, checked, id) {
    return `<div class="settings-control-row"><div><label for="${id}">${esc(title)}</label><p>${esc(description)}</p></div><button id="${id}" class="settings-switch" type="button" role="switch" aria-checked="${checked}" aria-label="${esc(title)}"><span></span></button></div>`;
  }
  function cloudProviderMark(name) {
    const key = name === "AWS" ? "aws" : name === "Azure" ? "azure" : "gcp";
    return `<span class="settings-provider-mark" data-provider="${name}" role="img" aria-label="${name} logo">${icon(key)}</span>`;
  }
  function cloudApiUrl(path) {
    const origin = new URL(window.location.origin);
    origin.port = "8765";
    return new URL(path, origin);
  }
  async function cloudApi(path, configuration) {
    const options = { method: configuration ? "POST" : "GET", credentials: "include", cache: "no-store" };
    if (configuration) {
      options.headers = { "Content-Type": "application/json" };
      options.body = JSON.stringify(configuration);
    }
    const response = await fetch(cloudApiUrl(path), options);
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || "Cloud connection request failed.");
    return result;
  }
  function cloudConnections() {
    return ["aws", "azure", "gcp"].map((provider) => {
      const config = cloudConfigs[provider];
      const label = provider === "aws" ? "AWS" : provider === "azure" ? "Azure" : "Google Cloud";
      let details = "No connection configured";
      const needsAwsCredentials = provider === "aws" &&
        config?.credential_mode === "direct" && !awsCredentialsAvailable;
      if (config) {
        let scope;
        if (provider === "aws") {
          const credentialSource = config.credential_mode === "direct"
            ? "Direct keys (memory only)"
            : `Profile: ${config.profile_name || "default SDK credentials"}`;
          scope = `${credentialSource}${config.region_name ? ` · ${config.region_name}` : ""}`;
        } else if (provider === "azure") {
          scope = `Subscription: ${config.subscription_id}`;
        } else {
          scope = `Project: ${config.project_id}`;
        }
        details = `${config.environment || "Connection"} · ${scope}`;
      }
      const state = needsAwsCredentials || !config ? "limited" : "available";
      const status = needsAwsCredentials ? "Re-enter AWS keys" : config ? "Configured" : "Not configured";
      return `<article class="settings-cloud-card">${cloudProviderMark(label)}<div class="settings-cloud-copy"><h3>${label}</h3><p>${esc(details)}</p><span class="settings-status-label" data-state="${state}"><i aria-hidden="true"></i>${status}</span></div></article>`;
    }).join("");
  }
  function cloudConnectionForm() {
    const aws = cloudConfigs.aws || {};
    const azure = cloudConfigs.azure || {};
    const gcp = cloudConfigs.gcp || {};
    const current = cloudConfigs[cloudProviderSelection] || {};
    const awsCredentialMode = aws.credential_mode || (Object.keys(aws).length ? "cli" : "direct");
    const loadingDisabled = cloudConfigsLoaded ? "" : " disabled";
    const subscriptionOptions = azureSubscriptions.slice();
    if (azure.subscription_id && !subscriptionOptions.some((item) => item.subscription_id === azure.subscription_id)) {
      subscriptionOptions.push({
        subscription_id: azure.subscription_id,
        display_name: azure.environment || azure.subscription_id,
      });
    }
    const onboardingActions = isCloudOnboarding
      ? `<div class="cloud-onboarding-actions"><a class="btn btn-outline" href="index.html">Explore sample dashboard</a>${Object.keys(cloudConfigs).length ? `<a class="btn btn-primary" href="index.html">Continue to dashboard</a>` : ""}</div>`
      : "";
    return `<form id="cloudConnectionForm" class="cloud-connection-form">
      <div class="cloud-connection-form-head"><div><h3>Connect a cloud account</h3><p>For a new AWS connection, direct key entry is selected by default and held in memory only. Use CLI or SDK credentials for SSO or temporary keys.</p></div><label class="cloud-form-field cloud-provider-picker"><span>Provider</span><select id="cloudProvider" aria-label="Cloud provider"${loadingDisabled}>${["aws", "azure", "gcp"].map((provider) => `<option value="${provider}"${cloudProviderSelection === provider ? " selected" : ""}>${provider === "aws" ? "AWS" : provider === "azure" ? "Azure" : "Google Cloud"}</option>`).join("")}</select></label></div>
      <label class="cloud-form-field"><span>Connection label <small>(auto-filled)</small></span><input id="cloudEnvironment" name="environment" required maxlength="128" placeholder="e.g. Production" value="${esc(current.environment || defaultCloudLabels[cloudProviderSelection])}"${loadingDisabled}></label>
      <fieldset data-cloud-fields="aws"${cloudProviderSelection === "aws" ? "" : " hidden"}>
        <label class="cloud-form-field"><span>AWS credential source</span><select id="cloudAwsCredentialMode"${loadingDisabled}><option value="cli"${awsCredentialMode === "cli" ? " selected" : ""}>Use AWS CLI or SDK credentials</option><option value="direct"${awsCredentialMode === "direct" ? " selected" : ""}>Enter access keys directly</option></select></label>
        <div id="awsCliDiscoveryRow" class="cloud-discovery-row"><p>Already signed in with AWS CLI? Detect the account using your existing credentials.</p><button class="btn btn-outline" data-cloud-discover="aws" type="button"${loadingDisabled}>Detect AWS CLI account</button></div>
        <div id="awsDirectCredentials"${awsCredentialMode === "direct" ? "" : " hidden"}>
          <div class="cloud-advanced-grid">
            <label class="cloud-form-field"><span>AWS Access Key ID</span><input id="cloudAwsAccessKeyId" maxlength="128" autocomplete="off" required></label>
            <label class="cloud-form-field"><span>AWS Secret Access Key</span><input id="cloudAwsSecretAccessKey" type="password" maxlength="256" autocomplete="new-password" required></label>
          </div>
          <p class="cloud-provider-instructions">Enter an active IAM Access Key ID and its matching Secret Access Key. Temporary STS, SSO, or assumed-role keys need a session token and are not supported here; use AWS CLI or SDK credentials for those. Keys are sent only to this local dashboard and held in backend memory for up to 8 hours, then cleared on logout or restart. Use a dedicated read-only IAM user; static keys are not recommended.</p>
        </div>
        <details class="cloud-advanced-settings"><summary>Advanced profile, region, or role</summary><div class="cloud-advanced-grid">
          <label id="cloudAwsProfileField" class="cloud-form-field"><span>AWS CLI profile <small>(optional)</small></span><input id="cloudAwsProfile" maxlength="128" autocomplete="off" placeholder="default credential chain" value="${esc(aws.profile_name || "")}"${loadingDisabled}></label>
          <label class="cloud-form-field"><span>Default region <small>(optional)</small></span><input id="cloudAwsRegion" maxlength="128" autocomplete="off" placeholder="us-east-1" value="${esc(aws.region_name || "")}"${loadingDisabled}></label>
          <label class="cloud-form-field"><span>Assume role ARN <small>(optional)</small></span><input id="cloudAwsRole" maxlength="128" autocomplete="off" placeholder="arn:aws:iam::123456789012:role/CSPMReadOnly" value="${esc(aws.role_arn || "")}"${loadingDisabled}></label>
          <label class="cloud-form-field"><span>Security Hub EventBridge SQS queue URL <small>(optional)</small></span><input id="cloudAwsEventQueue" type="url" maxlength="2048" autocomplete="off" placeholder="https://sqs.us-east-1.amazonaws.com/123456789012/cspm-security-events" value="${esc(aws.event_queue_url || "")}"${loadingDisabled}></label>
         </div><p class="cloud-provider-instructions">To enable AWS-native notifications, route Security Hub Findings events from EventBridge to this queue. The selected AWS identity needs sqs:GetQueueAttributes, sqs:ReceiveMessage, and sqs:DeleteMessage; the queue policy must allow EventBridge to send messages.</p></details>
      </fieldset>
      <fieldset data-cloud-fields="azure"${cloudProviderSelection === "azure" ? "" : " hidden"}>
        <div class="cloud-discovery-row"><p>Run <code>az login</code>, then let the dashboard find subscriptions available to that identity.</p><button class="btn btn-outline" data-cloud-discover="azure" type="button"${loadingDisabled}>Find subscriptions</button></div>
        <label class="cloud-form-field"><span>Azure subscription</span><select id="cloudAzureSubscription" required${loadingDisabled}><option value="">${subscriptionOptions.length ? "Select a subscription" : "Find subscriptions first"}</option>${subscriptionOptions.map((item) => `<option value="${esc(item.subscription_id)}"${azure.subscription_id === item.subscription_id ? " selected" : ""}>${esc(item.display_name)} · ${esc(item.subscription_id)}</option>`).join("")}</select></label>
      </fieldset>
      <fieldset data-cloud-fields="gcp"${cloudProviderSelection === "gcp" ? "" : " hidden"}>
        <div class="cloud-discovery-row"><p>Run <code>gcloud auth application-default login</code> and select your default project.</p><button class="btn btn-outline" data-cloud-discover="gcp" type="button"${loadingDisabled}>Detect Google Cloud project</button></div>
        <label class="cloud-form-field"><span>Google Cloud project ID</span><input id="cloudGcpProject" maxlength="128" autocomplete="off" placeholder="Set a default project with gcloud config set project" value="${esc(gcp.project_id || "")}" required${loadingDisabled}></label>
        <details class="cloud-advanced-settings"><summary>Advanced organization scope</summary><label class="cloud-form-field"><span>Organization ID <small>(optional)</small></span><input id="cloudGcpOrganization" maxlength="128" autocomplete="off" placeholder="123456789012" value="${esc(gcp.organization_id || "")}"${loadingDisabled}></label></details>
      </fieldset>
      <p id="cloudProviderInstructions" class="cloud-provider-instructions"></p>
      <p id="cloudConnectionNotice" class="cloud-connection-notice${cloudConnectionError ? " is-error" : ""}" role="status" aria-live="polite">${esc(cloudLoadError || cloudConnectionNotice)}</p>
      <button id="cloudConnectButton" class="btn btn-primary" type="submit"${loadingDisabled}>Test and save connection</button>
      ${onboardingActions}
    </form>`;
  }
  function cloudOnboardingBanner() {
    if (!isCloudOnboarding) return "";
    return `<div class="cloud-onboarding-banner"><strong>Connect a cloud before your first live scan</strong><p>Configure and verify at least one cloud account to assess your environment. You can connect additional providers later.</p><span>Want to look around first? The dashboard can be opened in demo mode with clearly labeled sample findings.</span></div>`;
  }
  function populateAzureSubscriptions(selectedValue = "") {
    const select = $("cloudAzureSubscription");
    if (!select) return;
    const saved = cloudConfigs.azure || {};
    const subscriptions = azureSubscriptions.slice();
    if (saved.subscription_id && !subscriptions.some((item) => item.subscription_id === saved.subscription_id)) {
      subscriptions.push({
        subscription_id: saved.subscription_id,
        display_name: saved.environment || saved.subscription_id,
      });
    }
    const preferred = selectedValue || select.value || saved.subscription_id || "";
    select.innerHTML = `<option value="">${subscriptions.length ? "Select a subscription" : "Find subscriptions first"}</option>${subscriptions.map((item) => `<option value="${esc(item.subscription_id)}">${esc(item.display_name)} · ${esc(item.subscription_id)}</option>`).join("")}`;
    if (subscriptions.some((item) => item.subscription_id === preferred)) select.value = preferred;
  }
  async function discoverCloud(button) {
    const provider = button.dataset.cloudDiscover;
    const request = { provider };
    const value = (id) => $(id).value.trim();
    if (provider === "aws") {
      if (value("cloudAwsProfile")) request.profile_name = value("cloudAwsProfile");
      if (value("cloudAwsRole")) request.role_arn = value("cloudAwsRole");
    }
    button.disabled = true;
    setCloudConnectionNotice(`Looking for ${provider.toUpperCase()} credentials configured on this machine...`);
    try {
      const result = await cloudApi("/api/auth/cloud-config/discover", request);
      if (provider === "aws") {
        if (!cloudConfigs.aws || !value("cloudEnvironment")) $("cloudEnvironment").value = `AWS account ${result.account_id}`;
        if (!value("cloudAwsRegion") && result.region_name) $("cloudAwsRegion").value = result.region_name;
        setCloudConnectionNotice(`Found AWS account ${result.account_id}. Confirm the connection label and save.`);
      } else if (provider === "azure") {
        azureSubscriptions = Array.isArray(result.subscriptions) ? result.subscriptions : [];
        const selected = azureSubscriptions.length === 1 ? azureSubscriptions[0].subscription_id : "";
        populateAzureSubscriptions(selected);
        const active = azureSubscriptions.find((item) => item.subscription_id === $("cloudAzureSubscription").value);
        if (active && (!cloudConfigs.azure || !value("cloudEnvironment"))) $("cloudEnvironment").value = active.display_name;
        setCloudConnectionNotice(azureSubscriptions.length
          ? `Found ${azureSubscriptions.length} Azure subscription${azureSubscriptions.length === 1 ? "" : "s"}. Select one, then save.`
          : "No Azure subscriptions were found for this identity. Check az login and subscription access.", !azureSubscriptions.length);
      } else {
        $("cloudGcpProject").value = result.project_id || "";
        if (!cloudConfigs.gcp || !value("cloudEnvironment")) $("cloudEnvironment").value = `Google Cloud project ${result.project_id}`;
        setCloudConnectionNotice(`Found and verified Google Cloud project ${result.project_id}. Save to connect it.`);
      }
    } catch (error) {
      setCloudConnectionNotice(error instanceof Error ? error.message : "Could not detect cloud credentials.", true);
    } finally {
      if (button.isConnected) button.disabled = false;
    }
  }
  function providerInstructions(provider) {
    const awsDirect = $("cloudAwsCredentialMode")?.value === "direct";
    const instructions = {
      aws: awsDirect
        ? "Enter the access key pair for a dedicated read-only IAM user. Credentials are not persisted; the dashboard keeps them in memory only."
        : "Use the same account you signed in with using AWS CLI. Detection uses the default credential chain; named profiles and role assumption are under Advanced. See the README for scanner read permissions.",
      azure: "Run az login once, then use Find subscriptions. The dashboard lists subscriptions accessible to that identity; Reader access is needed for network scans.",
      gcp: "Run gcloud auth application-default login and set a default project if needed. Detection checks the project and network read access.",
    };
    const node = $("cloudProviderInstructions");
    if (node) node.textContent = instructions[provider] || "";
  }
  function showCloudProviderFields() {
    document.querySelectorAll("[data-cloud-fields]").forEach((fieldset) => {
      const active = fieldset.dataset.cloudFields === cloudProviderSelection;
      fieldset.hidden = !active;
      fieldset.querySelectorAll("input, select, button").forEach((input) => { input.disabled = !active || !cloudConfigsLoaded; });
    });
    showAwsCredentialFields();
    providerInstructions(cloudProviderSelection);
  }
  function showAwsCredentialFields() {
    const direct = $("cloudAwsCredentialMode")?.value === "direct";
    const active = cloudProviderSelection === "aws" && cloudConfigsLoaded;
    const directFields = $("awsDirectCredentials");
    const discoveryRow = $("awsCliDiscoveryRow");
    const profileField = $("cloudAwsProfileField");
    if (directFields) {
      directFields.hidden = !direct;
      directFields.querySelectorAll("input").forEach((input) => {
        input.disabled = !active || !direct;
      });
    }
    if (discoveryRow) {
      discoveryRow.hidden = false;
      const description = discoveryRow.querySelector("p");
      if (description) {
        description.textContent = direct
          ? "Detect your account with AWS CLI/SDK credentials. This checks identity only; your direct keys below are used for scans."
          : "Already signed in with AWS CLI? Detect the account using your existing credentials.";
      }
    }
    if (profileField) profileField.hidden = false;
    const profile = $("cloudAwsProfile");
    if (profile) profile.disabled = !active;
    const profileHint = profileField?.querySelector("small");
    if (profileHint) profileHint.textContent = direct ? "for detection only" : "optional";
  }
  function setCloudConnectionNotice(message, error = false) {
    cloudConnectionNotice = message;
    cloudConnectionError = error;
    const node = $("cloudConnectionNotice");
    if (node) {
      node.textContent = message;
      node.classList.toggle("is-error", error);
    }
  }
  async function loadCloudConfigs() {
    if (cloudConfigsLoading || cloudConfigsLoaded) return;
    cloudConfigsLoading = true;
    try {
      const result = await cloudApi("/api/auth/cloud-config");
      cloudConfigs = result.configurations || {};
      awsCredentialsAvailable = result.aws_credentials_available === true;
      if (cloudConfigs.aws?.credential_mode === "direct" && !awsCredentialsAvailable) {
        cloudConnectionNotice = "Re-enter your AWS keys: direct credentials are kept in memory only and are unavailable after restart, logout, or 8 hours.";
        cloudConnectionError = false;
      }
    } catch (error) {
      cloudLoadError = error instanceof Error ? error.message : "Unable to load cloud connections.";
      cloudConnectionError = true;
    } finally {
      cloudConfigsLoaded = true;
      cloudConfigsLoading = false;
      if (selected === "cloud-connections") renderPanel();
    }
  }
  async function connectCloud(event) {
    event.preventDefault();
    const provider = cloudProviderSelection;
    const value = (id) => $(id).value.trim();
    const configuration = { provider, environment: value("cloudEnvironment") };
    let directAwsCredentials = false;
    if (provider === "aws") {
      directAwsCredentials = $("cloudAwsCredentialMode").value === "direct";
      if (directAwsCredentials) {
        configuration.credential_mode = "direct";
        configuration.aws_access_key_id = value("cloudAwsAccessKeyId");
        configuration.aws_secret_access_key = value("cloudAwsSecretAccessKey");
      } else {
        configuration.profile_name = value("cloudAwsProfile");
      }
      configuration.region_name = value("cloudAwsRegion");
      configuration.role_arn = value("cloudAwsRole");
      configuration.event_queue_url = value("cloudAwsEventQueue");
    } else if (provider === "azure") {
      configuration.subscription_id = value("cloudAzureSubscription");
    } else {
      configuration.project_id = value("cloudGcpProject");
      configuration.organization_id = value("cloudGcpOrganization");
    }
    Object.keys(configuration).forEach((key) => {
      if (configuration[key] === "") delete configuration[key];
    });
    const button = $("cloudConnectButton");
    button.disabled = true;
    setCloudConnectionNotice("Verifying read-only access with the selected cloud provider...");
    try {
      const verified = await cloudApi("/api/auth/cloud-config", configuration);
      const savedConfiguration = { ...configuration };
      delete savedConfiguration.aws_access_key_id;
      delete savedConfiguration.aws_secret_access_key;
      cloudConfigs[provider] = savedConfiguration;
      if (provider === "aws") awsCredentialsAvailable = directAwsCredentials;
      cloudLoadError = "";
      const connection = verified.connection || {};
      const identity = connection.account_id || connection.subscription_name || connection.project_id;
      const verification = provider === "aws" ? "AWS identity accepted" : provider === "azure" ? "Azure subscription access verified" : "Google Cloud network access verified";
      const credentialNotice = provider === "aws" && directAwsCredentials
        ? " Direct keys remain in memory only and will need to be re-entered after logout or restart."
        : "";
      cloudConnectionNotice = `${verification}${identity ? ` (${identity})` : ""}; connection saved.${credentialNotice} Scan-specific permissions are checked when scans run.`;
      cloudConnectionError = false;
      renderPanel();
    } catch (error) {
      setCloudConnectionNotice(error instanceof Error ? error.message : "Cloud connection verification failed.", true);
    } finally {
      if (provider === "aws" && directAwsCredentials) {
        delete configuration.aws_access_key_id;
        delete configuration.aws_secret_access_key;
        $("cloudAwsAccessKeyId").value = "";
        $("cloudAwsSecretAccessKey").value = "";
      }
      if (button.isConnected) button.disabled = false;
    }
  }
  function renderPanel() {
    const panel = $("settingsPanel");
    if (selected === "general") {
      panel.innerHTML = panelHeader("Workspace", "General", "A quick view of this browser workspace and the defaults that are currently active.", "Available") + `<div class="settings-overview-grid"><article><span class="settings-overview-icon">${icon("settings")}</span><span>Workspace</span><strong>CSPM Workspace</strong><small>Local browser session</small></article><article><span class="settings-overview-icon">${icon("dashboard")}</span><span>Entry page</span><strong>Dashboard</strong><small>Application entry is fixed to index.html</small></article><article><span class="settings-overview-icon">${icon("calendar")}</span><span>Date range</span><strong>All available findings</strong><small>Dashboard date picker is not wired to filtering</small></article></div><div class="settings-note"><span aria-hidden="true">${icon("activity")}</span><p>Workspace name, timezone, landing page, and dashboard date range are not configurable in the current application.</p></div><div class="settings-reset-card settings-account-action"><span class="settings-reset-icon" aria-hidden="true">${icon("logout")}</span><div><h3>Sign out</h3><p>End this dashboard session and return to the sign-in page.</p><span id="settingsLogoutStatus" class="settings-account-status" role="status" aria-live="polite"></span></div><button id="settingsLogoutBtn" class="btn btn-outline" type="button"><span aria-hidden="true">${icon("logout")}</span> Log out</button></div>`;
    } else if (selected === "appearance") {
      panel.innerHTML = panelHeader("Interface", "Appearance", "Choose a theme for all CSPM pages. Your choice saves in this browser immediately.", "Auto-saved") + `<section class="settings-section"><div class="settings-section-title"><div><h3>Theme</h3><p>System follows your operating system’s light or dark appearance.</p></div><span class="settings-current-value">Current: ${labels[settings.theme]}</span></div><div class="settings-theme-grid">${["light", "dark", "system"].map(themePreview).join("")}</div></section><div class="settings-note"><span aria-hidden="true">${icon("info")}</span><p>Theme selection is shared across Dashboard, Security, Reports, Alerts, and IAM Security.</p></div>`;
    } else if (selected === "dashboard") {
      panel.innerHTML = panelHeader("View preferences", "Dashboard", "Dashboard controls are shown here only when this application can apply them.", "Limited") + `<div class="settings-limitation-banner"><span aria-hidden="true">${icon("activity")}</span><div><strong>Scheduled refresh runs while the backend is active</strong><p>Connected cloud scopes are rescanned every five minutes for active authenticated sessions. The Dashboard scan action is also available on demand.</p></div></div><div class="settings-info-list">${infoRow("Automatic refresh", "Scheduled scans run every five minutes; the notification center checks for updates every 30 seconds while open.", "Backend")}${infoRow("Default date range", "The Dashboard date picker is currently a placeholder; it does not filter findings.", "Coming Soon")}${infoRow("Default cloud and severity filters", "Filters are applied interactively on the Dashboard and are not saved as defaults.", "Coming Soon")}</div>`;
    } else if (selected === "notifications") {
      const count = window.CSPMShared?.calcNotificationCount?.(window.CSPMShared.getFindings()) ?? 0;
      panel.innerHTML = panelHeader("Live in-app notifications", "Notifications", "The shared notification center shows new scheduled-scan findings and optional AWS Security Hub events.", "Backend enabled") + `<section class="settings-section settings-control-section"><div class="settings-section-title"><div><h3>Dashboard badge</h3><p>Current count from findings: <strong>${count}</strong></p></div><span class="settings-status-label" data-state="available">In-app only</span></div>${toggleRow("Show high-finding badge", "Display or hide the high-finding count on the Dashboard.", settings.showNotificationBadge, "settingsNotificationBadge")}</section><div class="settings-info-list">${infoRow("Live polling", "The notification bell checks for updates every 30 seconds while a dashboard page is open.", "Available")}${infoRow("AWS Security Hub events", "Configure an EventBridge SQS queue URL under Settings → Cloud Connections → AWS Advanced.", "Optional")}${infoRow("Email, Slack, Teams, SMS, and push delivery", "External notification delivery is not configured.", "Not enabled")}</div>`;
    } else if (selected === "data-display") {
      panel.innerHTML = panelHeader("Table behavior", "Data & Display", "Set the shared default row count for supported finding and resource tables.", "Auto-saved") + `<section class="settings-section"><div class="settings-section-title"><div><h3>Default table page size</h3><p>Applies to Findings, Inventory, Policies, Alerts, and Cloud Security. Individual table changes update this preference.</p></div><span class="settings-current-value">${settings.tablePageSize} rows</span></div><div class="settings-segmented" role="group" aria-label="Default table page size">${[20, 50, 100].map((size) => `<button type="button" data-setting-page-size="${size}" aria-pressed="${settings.tablePageSize === size}">${size}<small>rows</small></button>`).join("")}</div></section><div class="settings-note"><span aria-hidden="true">${icon("info")}</span><p>Dashboard’s compact Latest Findings panel keeps its existing 8-row layout. Timestamp rendering follows browser locale and timezone; no separate format preference is applied.</p></div>`;
    } else if (selected === "reports") {
      panel.innerHTML = panelHeader("Output & retention", "Reports", "Report output options are available on the Reports page.", "Limited") + `<div class="settings-info-list">${infoRow("JSON and CSV exports", "Both scoped export formats are available when generating a report.", "Available")}${infoRow("Print / Save PDF", "Print-to-PDF is available through the browser’s print dialog.", "Available")}${infoRow("Scheduled reports and delivery", "History, scheduling, and distribution require persistent backend support.", "Requires Backend")}</div><div class="settings-note"><span aria-hidden="true">${icon("reports")}</span><p>There is no default export format setting because report downloads are selected explicitly for each report.</p></div>`;
    } else if (selected === "security") {
      panel.innerHTML = panelHeader("Access control", "Security", "Account security controls need an authenticated backend and are not available in this browser-only workspace.", "Requires Backend") + `<div class="settings-info-list">${infoRow("Authentication and SSO", "User identity and single sign-on are not configured.", "Requires Backend")}${infoRow("Role-based access control", "There is no server-enforced user or role model.", "Requires Backend")}${infoRow("MFA and session management", "No authentication sessions or MFA enrollment are managed by this application.", "Requires Backend")}${infoRow("API access", "No user-facing API key management is available.", "Requires Backend")}</div>`;
    } else if (selected === "cloud-connections") {
      panel.innerHTML = panelHeader("Read-only access", "Cloud Connections", "Connect AWS, Azure, or Google Cloud using the local SDK credential chain. No cloud secret is collected by this page.", cloudConfigsLoaded ? "Available" : "Loading") + cloudOnboardingBanner() + `<div class="settings-cloud-list">${cloudConnections()}</div>${cloudConnectionForm()}<div class="settings-note"><span aria-hidden="true">${icon("info")}</span><p>Only provider scope metadata (labels, profiles, roles, regions, subscription IDs, and project IDs) is saved in your Google account's workspace. The backend uses credentials available to the OS account running it. For shared or hosted deployments, isolate backend identities per user before granting cloud access.</p></div>`;
    } else {
      panel.innerHTML = panelHeader("Browser preferences", "Advanced", "Reset the supported interface preferences stored by this application in this browser.", "Available") + `<div class="settings-reset-card"><span class="settings-reset-icon" aria-hidden="true">${icon("reset")}</span><div><h3>Reset preferences</h3><p>Restore the default theme, table page size, notification badge, and collapsed navigation state. CSPM data and findings are not affected.</p></div><button id="openResetDialog" class="btn btn-outline" type="button"><span data-cspm-icon="reset" aria-hidden="true">${icon("reset")}</span> Reset Preferences</button></div><div class="settings-note"><span aria-hidden="true">${icon("info")}</span><p>Only the cspm-settings preference key and its legacy theme/navigation preferences are cleared. Scanner data, findings, and source files are untouched.</p></div>`;
    }
    $("settingsContent").setAttribute("aria-busy", "false");
    if (selected === "cloud-connections") {
      showCloudProviderFields();
      loadCloudConfigs();
    }
  }
  function selectSection(id, updateHash = true) {
    if (!categories.some((category) => category.id === id)) id = "general";
    selected = id;
    renderNavigation(); renderPanel();
    if (updateHash && location.hash !== `#${id}`) history.replaceState(null, "", `#${id}`);
  }
  function init() {
    selected = location.hash.slice(1) || "general";
    renderNavigation(); renderPanel();
    $("settingsNav").addEventListener("click", (event) => { const button = event.target.closest("[data-settings-section]"); if (button) selectSection(button.dataset.settingsSection); });
    $("settingsMobileNav").addEventListener("change", (event) => selectSection(event.target.value));
    $("settingsPanel").addEventListener("click", (event) => {
      const logoutButton = event.target.closest("#settingsLogoutBtn");
      if (logoutButton) {
        window.CSPMAuth.logout(logoutButton, $("settingsLogoutStatus"));
        return;
      }
      const discoverButton = event.target.closest("[data-cloud-discover]");
      if (discoverButton) {
        discoverCloud(discoverButton);
        return;
      }
      const themeButton = event.target.closest("[data-setting-theme]");
      if (themeButton) {
        const theme = themeButton.dataset.settingTheme;
        if (!["light", "dark", "system"].includes(theme)) return;
        persist({ theme }); window.CSPMSettings?.applyCSPMTheme?.(theme); renderPanel(); return;
      }
      const sizeButton = event.target.closest("[data-setting-page-size]");
      if (sizeButton) {
        const tablePageSize = Number(sizeButton.dataset.settingPageSize);
        if (![20, 50, 100].includes(tablePageSize)) return;
        persist({ tablePageSize }); renderPanel(); return;
      }
      if (event.target.closest("#settingsNotificationBadge")) {
        persist({ showNotificationBadge: event.target.closest("#settingsNotificationBadge").getAttribute("aria-checked") !== "true" });
        renderPanel(); return;
      }
      if (event.target.closest("#openResetDialog")) $("resetDialog").showModal();
    });
    $("settingsPanel").addEventListener("change", (event) => {
      if (event.target.id === "cloudProvider") {
        cloudProviderSelection = event.target.value;
        const label = $("cloudEnvironment");
        label.value = cloudConfigs[cloudProviderSelection]?.environment || defaultCloudLabels[cloudProviderSelection];
        showCloudProviderFields();
      } else if (event.target.id === "cloudAwsCredentialMode") {
        showAwsCredentialFields();
        providerInstructions("aws");
      } else if (event.target.id === "cloudAzureSubscription") {
        const selected = azureSubscriptions.find((item) => item.subscription_id === event.target.value);
        if (selected && !cloudConfigs.azure) $("cloudEnvironment").value = selected.display_name;
      }
    });
    $("settingsPanel").addEventListener("submit", (event) => {
      if (event.target.id === "cloudConnectionForm") connectCloud(event);
    });
    $("settingsPanel").addEventListener("keydown", (event) => {
      if ((event.key === "Enter" || event.key === " ") && event.target.matches("[role='switch']")) { event.preventDefault(); event.target.click(); }
    });
    window.addEventListener("hashchange", () => selectSection(location.hash.slice(1), false));
    $("cancelReset").addEventListener("click", () => $("resetDialog").close());
    $("confirmReset").addEventListener("click", () => {
      const reset = window.CSPMSettings?.resetCSPMSettings?.() === true;
      settings = window.CSPMSettings?.getCSPMSettings?.() || { theme: "light", tablePageSize: 20, showNotificationBadge: true };
      $("resetDialog").close(); selectSection("advanced");
      setSaveState(reset ? "Preferences reset" : "Could not reset preferences", !reset);
    });
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init, { once: true }); else init();
})();
