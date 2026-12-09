# SPIDY Part 1 Live Verification Report

Date: 2026-12-08
Branch: `fix/rag-compliant-findings`

## Result

**BLOCKED** — current checks confirm that `spidy_backend/.env` does not exist and no required database, OIDC provider/client, or bridge values are present in the process environment. The scanner import adapter fixed OIDC test collection: 22 offline auth tests now pass under the root `.venv`. This does not verify live OIDC login. No authenticated MySQL query, signed dashboard-to-AIML request, or MySQL-persisted approval was performed. Offline FastAPI and proxy tests do not verify those live integrations. No configuration file was created or overwritten, no migration was applied, and no cloud action was executed.

## Follow-up verification (2026-12-08)

| Check | Current result |
|---|---|
| Worktree / branch | Preserved existing dirty files on `fix/rag-compliant-findings`; no reset, cleanup, staging, commit, or push. |
| Terminal Python | Bare `python` resolves to global `C:\Users\Asus\AppData\Local\Programs\Python\Python312\python.exe`, Python 3.12.10; this is not the project test interpreter. |
| VS Code/Pylance Python | Root `.venv\Scripts\python.exe`, Python 3.12.10, is selected for the workspace. It has `joserfc` 1.8.0 and `pytest`. |
| FastAPI Python | `spidy_backend\.venv\Scripts\python.exe`, Python 3.12.10; it has the dedicated FastAPI dependencies and does not have `joserfc`. |
| `joserfc` declaration | Present without a version constraint in repository-root `requirements.txt`; absent from `spidy_backend/requirements.txt`. |
| OIDC test collection | `.\.venv\Scripts\python.exe -m pytest --collect-only -q -p no:cacheprovider backend\tests\test_auth.py`; **22 collected**. The compatibility adapter in `data_scanner\scanner.py` now resolves the legacy backend import. |
| OIDC test execution | `.\.venv\Scripts\python.exe -m pytest -q -p no:cacheprovider backend\tests\test_auth.py`; **22 passed** in 6.12s. These are offline tests, not live provider authentication. |
| Legacy assistant proxy tests | `.\.venv\Scripts\python.exe -m pytest -q -p no:cacheprovider backend\tests\test_aiml_proxy_routes.py`; **2 passed**. |
| FastAPI backend tests | `.\spidy_backend\.venv\Scripts\python.exe -m pytest -q -p no:cacheprovider spidy_backend\tests`; **74 passed**, 1 existing Starlette/httpx deprecation warning (34.01s). These are offline tests using synthetic/test data; they are not live OIDC or MySQL verification. |
| Synthetic signed bridge check | An in-memory FastAPI `TestClient` check using an ephemeral synthetic HMAC key accepted a correctly signed request and rejected a tampered signature with **401**. The test did not use configured local credentials or contact the legacy process. |
| Actual environment files | Root `.env`, `backend/.env`, and `spidy_backend/.env` are all absent. No environment file was created or modified. |
| Database settings | `SPIDY_DATABASE_URL`, `SPIDY_DB_HOST`, `SPIDY_DB_PORT`, `SPIDY_DB_NAME`, `SPIDY_DB_USER`, and `SPIDY_DB_PASSWORD` are missing from the current process environment. The example template contains placeholders only. |
| OIDC settings | `OIDC_ISSUER`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET`, `SPIDY_OIDC_ISSUER`, and `SPIDY_OIDC_CLIENT_ID` are missing from the current process environment. |
| Bridge setting | `SPIDY_BRIDGE_SECRET` and `SPIDY_AIML_API_URL` are missing from the current process environment. No shared local bridge secret was installed. |
| Live database / approval flow | Stopped before authentication, SQL query, live API, or approval requests because no database target/user credentials are configured. |
| Cloud remediation / migrations | Not executed. |

No values of environment variables or dotenv contents were printed.

## Worktree safety

The worktree was already dirty before verification. Existing Part 1/2 changes and reports were preserved on `fix/rag-compliant-findings`; nothing was staged, committed, pushed, reset, or cleaned. No application code was changed for this report.

## MySQL and SQLAlchemy

| Check | Result | Evidence |
|---|---|---|
| MySQL service | Reachable | Windows service `MySQL80` is running (rechecked 2026-12-08). |
| Local TCP listener | Reachable | `127.0.0.1:3306` accepted a TCP reachability check (rechecked 2026-12-08). This proves only that a listener is reachable. |
| Database settings loaded | Not configured | `get_settings()` reported `database_configuration_status=not_configured`; no DSN was available. |
| Authenticated connection / `SELECT 1` | Blocked | No target database or credentials are configured. No login or query was attempted. |
| Database exists / user grants | Not verified | Cannot identify or authenticate to a target without configuration. |
| SQLAlchemy session against MySQL | Blocked | No engine/session factory can be created without a DSN. SQLite session lifecycle tests pass separately. |
| Health | Observed | `GET /api/v1/health` returned 200 with database `not_configured`; `/api/v1/health/ready` returned 503. |
| AIML route before bridge check | Blocked by DB | `GET /api/v1/aiml/status` returned 503 because `get_db` cannot create a session. This is not evidence of an OIDC/bridge authentication failure. |
| Migration head/history | Inspected offline | Head is `20261208_01`, after `20261207_01`. The database’s current revision is unknown. No migration was executed. |

### Required local database configuration

The FastAPI application loads `spidy_backend/.env` (OS environment takes precedence). Configure these values locally for an **existing local development database and existing user**:

| Variable | Required value |
|---|---|
| `SPIDY_DB_HOST` | Existing MySQL host |
| `SPIDY_DB_PORT` | MySQL port; default is `3306` |
| `SPIDY_DB_NAME` | Existing development database name |
| `SPIDY_DB_USER` | Existing database account |
| `SPIDY_DB_PASSWORD` | That account’s password; do not send it in chat |

Alternatively, set `SPIDY_DATABASE_URL` with reserved credential characters URL-encoded. The component variables use SQLAlchemy’s safe URL builder. `spidy_backend/.env` does not currently exist; `.env` files are Git-ignored. If a local file is desired, copy `spidy_backend/.env.example` only when the target file is absent, then edit it locally. Do not use the example placeholders as credentials.

Once the target is positively identified as a local development database, test the authenticated SQLAlchemy connection with the application health/readiness check (`SELECT 1`) before examining the current Alembic revision. The initial migration creates many tables directly and is not safe to apply blindly to an existing schema. Do not run `upgrade head` until the target/schema are confirmed and the migration plan is reviewed.

## OIDC authentication

The project’s existing identity provider is configured through `backend/auth.py`; no provider can be identified in this environment because its issuer and client settings are absent. The legacy backend reads process environment variables directly; it does not load a `backend/.env` file.

| Setting | Current state / behavior |
|---|---|
| Identity provider / issuer | Unknown; `OIDC_ISSUER` is missing. Must be the provider’s exact HTTPS issuer URL and match discovery metadata. |
| Client ID | Missing: `OIDC_CLIENT_ID`. The provider must have a client registered for this application. |
| Client secret | Missing: `OIDC_CLIENT_SECRET`. Configure locally only; never paste it into chat. |
| Callback | Default `OIDC_REDIRECT_URI=http://127.0.0.1:8765/auth/callback`; register this exact URI with the provider. The implementation accepts the specified loopback host/port/path only. |
| Dashboard URL | Default `CSPM_DASHBOARD_URL=http://127.0.0.1:8000`; it must use the same loopback hostname as the callback. |
| Token client authentication | `OIDC_TOKEN_AUTH_METHOD` defaults to `client_secret_basic`; use `client_secret_post` only if that is what the provider advertises. |
| Authentication checks | Existing code uses OIDC discovery, HTTPS authorization/token/JWKS endpoints, authorization-code flow with PKCE S256, state and nonce, signature verification using an allowlist of asymmetric algorithms, and issuer/audience/expiry/issued-at checks. Session identity comes from the verified `sub` claim. |
| Live login | Not tested; provider/client values are missing. |

For approval workflow access, the verified `(issuer, sub)` must also map to an active SPIDY `User` with an eligible role (`Admin`, `Security Analyst`, or `Incident Responder`). The relevant cloud account owner key and persisted finding/resource must be present. No identity or ownership check is bypassed.

The API settings declare `SPIDY_OIDC_ISSUER` and `SPIDY_OIDC_CLIENT_ID`. The signed bridge uses the API’s `SPIDY_OIDC_ISSUER` to compare the signed principal issuer; the bridge does not validate the OIDC ID token itself. The legacy OIDC service performs that validation.

## Signed service bridge

The bridge is an allowlisted server-to-server proxy from the authenticated legacy dashboard to FastAPI:

- The legacy process reads `SPIDY_BRIDGE_SECRET` and obtains the issuer from its configured `OIDC_ISSUER`.
- FastAPI reads `SPIDY_BRIDGE_SECRET` and `SPIDY_OIDC_ISSUER`.
- The same independently generated secret (minimum 32 characters) must be configured in both processes. Neither value is available in this environment.
- `SPIDY_AIML_API_URL` optionally selects the API base; default is `http://127.0.0.1:8080/api/v1`.
- The proxy signs timestamp, nonce, method, request path, SHA-256 body digest, and encoded user identity with HMAC-SHA256.
- FastAPI validates the issuer and identity shape, timestamp freshness (60-second window), nonce format and single-use cache, and signature using constant-time comparison.
- Missing bridge configuration causes the legacy proxy to return 503. Invalid/missing bridge headers are rejected by FastAPI with 401 once a database-backed route dependency is available. The observed 503 above occurred earlier because the DB session was unavailable.

No shared local bridge secret was generated or installed. The offline signature check generated an ephemeral synthetic test key in memory; it was not printed, persisted, or used by either application process. No live signed request was sent.

## Part 1 approval workflow verification

The existing offline synthetic verification remains functional:

| Test / check | Actual result |
|---|---|
| `.\.venv\Scripts\python.exe -m pytest --collect-only -q -p no:cacheprovider backend\tests\test_auth.py` | **22 collected** after adding the thin `data_scanner.scanner` compatibility adapter. |
| `.\.venv\Scripts\python.exe -m pytest -q -p no:cacheprovider backend\tests\test_auth.py` | **22 passed** in 6.12s. This is offline test coverage and not a live OIDC login. |
| `.\.venv\Scripts\python.exe -m pytest -q -p no:cacheprovider backend\tests\test_aiml_proxy_routes.py` | **2 passed**. These route-mapping tests do not establish live OIDC authentication. |
| `.\spidy_backend\.venv\Scripts\python.exe -m pytest -q -p no:cacheprovider spidy_backend\tests` | **74 passed**, 1 existing Starlette/httpx deprecation warning (34.01s). Offline FastAPI suite; uses test fixtures and does not verify a live MySQL connection. |
| Synthetic bridge signature check | PowerShell here-string piped to `.\spidy_backend\.venv\Scripts\python.exe -`; in-memory `TestClient` app and ephemeral synthetic key. A correctly signed `GET /api/v1/aiml/status` returned **200**; a tampered signature returned **401**. Existing suite also covers freshness and single-use nonce replay. No real OIDC session, shared process secret, or live proxy request was used. |
| MySQL `SELECT 1` | Not run: there is no configured DSN or existing database credential set. No database authentication was attempted. |
| Live OIDC login / authenticated Findings | Not run: provider/client configuration is absent. No user login or live Findings request was made. |
| MySQL-persisted approval | Not run: database authentication/configuration is absent. Existing approval tests use synthetic SQLite only. |
| Synthetic authenticated Findings/preview | `test_preview_is_evidence_grounded_and_execution_stays_disabled` in the FastAPI suite used a synthetic local account and SQLite; owner-scoped Findings listing and remediation preview passed. This is not live OIDC or MySQL. |
| Synthetic approval persistence | The FastAPI SQLite workflow suite passed approval, rejection, cancellation, expiry, ownership, and unauthorized-decision checks; it does not verify MySQL persistence. |
| Cloud actions | **Not executed**. |

## Part 1 auto-remediation gate

| Capability | Offline evidence / limit |
|---|---|
| View remediation steps | Available in the owner-scoped preview when synthetic provider-matched retrieval returns a recommendation. |
| Impact assessment | Preview returns evidence-limited impact categories; unsupported outcomes remain `UNKNOWN` or heuristic, not measured provider effects. |
| Safety policy evaluation | Static plan policy is applied before approval eligibility; offline tests cover compliant/unknown findings and blocked policy decisions. |
| Human approval | Request, approve/reject, cancel, expiry, ownership, and audit lifecycle pass synthetic SQLite tests. Live MySQL persistence remains unverified. |
| Execution readiness | Part 1 reports `NOT_CONNECTED_IN_PART1` and `not_executed`; this is not a provider preflight or authorization to mutate. Cloud execution remains disabled. |
| Audit records | Approval events are written and hash-linked in the SQLite test workflow. No live MySQL audit record or independently immutable audit storage was verified. |

## Fresh local re-verification (2026-12-08)

### Result

**BLOCKED**. MySQL80 is running and `127.0.0.1:3306` accepts TCP connections, but SPIDY still has no configured database target or credentials. No SPIDY Python or Node process was running during this inspection. No live database authentication, `SELECT 1`, OIDC login, signed bridge call, migration, approval, restart-persistence test, or cloud action was attempted.

### Current configuration map

| Process / concern | Verified source | Current state |
|---|---|---|
| FastAPI API | `spidy_backend/app/main.py`; `Settings` loads `spidy_backend/.env` with process environment precedence | Not running; `.env` absent |
| MySQL session | `spidy_backend/app/core/config.py` and `app/db/session.py`; supports DSN or component settings | Service/listener available; DB target, user and password absent |
| Legacy dashboard and OIDC | `backend/server.py` and `backend/auth.py`; reads process environment | Not running; issuer, client ID and secret absent |
| OIDC callback | Default `http://127.0.0.1:8765/auth/callback` in `backend/auth.py` | No provider configured |
| Signed bridge | `backend/server.py` signs proxy calls; FastAPI checks `SPIDY_BRIDGE_SECRET` and `SPIDY_OIDC_ISSUER` | Not configured; no live request sent |
| Findings / approval APIs | `spidy_backend/app/api/v1/aiml.py`, Phase 4 database layer | Offline SQLite-covered only; no MySQL-backed process |
| Dashboard UI | `Dashboard/code`, served by legacy server | Not running; authenticated UI unavailable |

### Fresh evidence

| Requirement | Status | Evidence |
|---|---|---|
| MySQL service | Configured locally | `MySQL80` is `Running`, automatic start |
| MySQL listener | Configured locally | TCP test to `127.0.0.1:3306` succeeded |
| DB configuration | Not configured | All DB process variables are absent; `spidy_backend/.env` is absent; `Settings.database_configuration_status` is `not_configured` |
| DB authentication / `SELECT 1` | Blocked | Existing development DB name/user/password unavailable; no attempt made |
| Database schema/revision | Blocked | Cannot inspect database state without authenticating |
| Alembic application head | Offline tested | `20261208_01` (after `20261207_01`); no migration applied |
| OIDC configuration and login | Not configured / Blocked | Issuer, client ID, secret, and token-auth method absent; no login simulated |
| Bridge | Not configured | Bridge secret, API URL, and API OIDC issuer absent; no secret generated/persisted |
| Findings and persisted approval | Blocked | Requires verified OIDC, bridge, MySQL session, and owner-scoped development data |
| Cloud execution | Disabled | No provider operation, remediation, rollback, or write-capable connector invoked |

### Regression results

| Command | Result | Scope |
|---|---|---|
| `.\\.venv\\Scripts\\python.exe -m pytest -q -p no:cacheprovider backend\\tests\\test_auth.py` | 22 passed in 6.28s | Offline OIDC/auth only |
| `.\\.venv\\Scripts\\python.exe -m pytest -q -p no:cacheprovider backend\\tests\\test_aiml_proxy_routes.py` | 2 passed in 0.01s | Offline proxy mapping only |
| `.\\.venv\\Scripts\\python.exe -m pytest -q -p no:cacheprovider backend\\tests\\test_data_service.py` | 3 passed in 0.27s | Legacy data service only |
| `.\\spidy_backend\\.venv\\Scripts\\python.exe -m pytest -q -p no:cacheprovider spidy_backend\\tests` | 94 passed in 38.59s; 1 existing TestClient deprecation warning | Offline FastAPI/SQLite/fake clients |
| `.\\.venv\\Scripts\\python.exe -m pytest -q -p no:cacheprovider data_scanner\\tests` | No tests ran | No discoverable tests in that location |

### Exact next actions

1. Configure an **existing local development** MySQL target in ignored `spidy_backend/.env` using either `SPIDY_DATABASE_URL` or all component values: host, database name, user, and password. Keep credentials local.
2. Start FastAPI with that configuration, verify the application `SELECT 1`, inspect tables/current DB revision, and review the migration plan before any upgrade.
3. Obtain the real OIDC issuer, registered client ID/secret, callback registration, and supported token-auth method. Configure the legacy process and perform interactive browser login.
4. After verifying issuer configuration, generate one local strong bridge secret and install it in both processes; test valid, tampered, expired, replayed, and missing signatures.
5. With an authenticated eligible user and a safe owner-scoped development finding, verify request, review, approval, reload/restart persistence, and negative authorization paths while keeping execution disabled.

## Remaining blockers

1. Configure an existing local MySQL database and user in `spidy_backend/.env` or process environment. Keep the password local. Then verify `SELECT 1`, required tables, current Alembic revision, and session creation without applying unreviewed migrations.
2. Obtain the project’s actual OIDC issuer, client ID, and client secret from its owner/identity-provider administrator. Register `http://127.0.0.1:8765/auth/callback`; configure the dashboard URL and supported token-auth method as needed.
3. After the actual OIDC issuer is configured, generate a shared `SPIDY_BRIDGE_SECRET` locally and inject it into both processes (the legacy backend reads process environment; FastAPI reads its settings environment). Set `SPIDY_OIDC_ISSUER` to match `OIDC_ISSUER`, then test the live signed request. The synthetic valid/invalid-signature test does not satisfy this live check.
4. Ensure the verified OIDC `(issuer, sub)` has an active SPIDY user/eligible role and matching owner-scoped persisted synthetic finding/resource in the controlled local database.
5. Only then run the requested signed-in workflow through request, approval, rejection, unauthorized access, ownership, expiry, and cancellation. Keep cloud execution disabled.

**Final status: BLOCKED** — the MySQL target credentials, OIDC provider/client settings, and shared signed bridge configuration remain unavailable. The live MySQL `SELECT 1`, OIDC login, signed inter-process bridge request, authenticated Findings access, and MySQL-persisted approval lifecycle were not verified. Offline test success is not live integration evidence. No database or OIDC secrets were requested in chat, no environment file was overwritten, no migration was applied, and no cloud action was performed.
