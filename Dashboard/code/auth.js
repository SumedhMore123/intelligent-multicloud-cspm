(() => {
  const params = new URLSearchParams(window.location.search);
  const message = document.getElementById("message");
  const signInLink = document.getElementById("sign-in");
  if (!message || !signInLink) return;

  let theme = "";
  try {
    const settings = JSON.parse(localStorage.getItem("cspm-settings") || "{}");
    if (settings && ["light", "dark", "system"].includes(settings.theme)) {
      theme = settings.theme;
    }
  } catch {
    theme = "";
  }
  if (!theme) {
    try {
      const legacyTheme = localStorage.getItem("cspm-theme");
      if (["light", "dark", "system"].includes(legacyTheme)) theme = legacyTheme;
    } catch {
      theme = "";
    }
  }
  const darkMode = theme === "dark" ||
    (theme === "system" && window.matchMedia("(prefers-color-scheme: dark)").matches);
  document.body.classList.toggle("dark-mode", darkMode);
  document.documentElement.style.colorScheme = darkMode ? "dark" : "light";

  const isGitHubPages = window.location.hostname.endsWith(".github.io");
  if (isGitHubPages) {
    signInLink.href = "./index.html";
    signInLink.removeAttribute("aria-disabled");
    signInLink.querySelector("span")?.replaceChildren(document.createTextNode("Enter public demo"));
    message.hidden = true;
    return;
  }
  const apiOrigin = ["localhost", "127.0.0.1"].includes(window.location.hostname)
    ? (() => {
        const origin = new URL(window.location.origin);
        origin.port = "8765";
        return origin;
      })()
    : new URL(window.CSPM_API_BASE_URL || "https://api.imcspm.spidy");
  const loginUrl = new URL("/auth/login", apiOrigin);
  loginUrl.searchParams.set("next", "/code/index.html");
  signInLink.href = loginUrl.href;

  const error = params.get("error");
  if (error) {
    message.textContent = error;
    message.hidden = false;
  }

  if (params.get("setup") === "1") {
    message.textContent =
      "Sign-in is not configured. Add your OIDC issuer, client ID, and client secret to the project .env file, then restart the dashboard.";
    message.hidden = false;
  }

  const healthUrl = new URL("/api/health", apiOrigin);

  fetch(healthUrl, { cache: "no-store" })
    .then((response) => {
      if (!response.ok) throw new Error("Dashboard health check failed");
      return response.json();
    })
    .then((health) => {
      if (health.oidc_configured) return;
      signInLink.hidden = true;
      message.textContent =
        "Sign-in is not configured. Add OIDC_ISSUER, OIDC_CLIENT_ID, and OIDC_CLIENT_SECRET to the project .env file, then stop and restart the dashboard.";
      message.hidden = false;
    })
    .catch(() => {
      if (!message.hidden) return;
      message.textContent =
        "Unable to check sign-in configuration. Make sure the dashboard is running, then refresh this page.";
      message.hidden = false;
    });
})();
