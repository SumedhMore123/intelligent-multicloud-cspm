# SPIDY React frontend foundation

This is a separate Phase 7 React/Tailwind application. The legacy
`Dashboard/code` application remains unchanged.

## Local setup

```powershell
cd spidy_frontend
npm.cmd install
Copy-Item .env.example .env.local
npm.cmd run dev
```

`VITE_API_BASE_URL` is optional. Without it, the Overview page displays an
explicit unavailable state and does not show sample metrics. The application
does not contain API credentials or backend secrets.

## Verification

```powershell
npm.cmd run build
npm.cmd test
```

The test suite covers application/route rendering, sidebar navigation, empty
and unavailable states, and the responsive-navigation control. Browser-level
viewport inspection remains a separate manual check.

Phase 7 intentionally provides route/layout/component foundations only. It
does not connect operational workflows, run scans, invoke AIML, or execute
remediation.
