# CSPM Dashboard

The dashboard UI lives in [`code/`](./code/) and is served by the authenticated
local application. Use the root [`README.md`](../README.md) for OIDC setup,
Windows launch instructions, cloud connection configuration, and scanner
permissions. Do not serve the pages with a separate static web server; it
bypasses the application's dashboard access gate.

## Connecting scanner output

The local dashboard obtains live scan results through the backend API. The
optional `integration-config.js` / `integration-loader.js` adapter remains
available for a separately configured findings endpoint; it is not the local
application's authentication or API mechanism.
