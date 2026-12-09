# SPIDY Part 2 – MySQL Connectivity Report

Date: 2026-12-07  
Branch: `fix/rag-compliant-findings` (based on `origin/main`, `4003955`)

## Summary

The local MySQL service is running and its loopback TCP port is reachable. SPIDY did not have database configuration: no backend `.env` existed and no `SPIDY_*` database variables were set. The previous `get_settings()` did not load a dotenv file. The code now loads the ignored backend-local `.env`, safely distinguishes missing and incomplete configuration, and reports database readiness without exposing credentials.

The actual MySQL login, database existence, and user permissions remain **unverified** because no connection credentials or database name are configured. No migration or database write was attempted.

## Existing architecture inspected

- Entry point: `spidy_backend/run.py`; runtime app factory: `spidy_backend/app/main.py`.
- Settings: `spidy_backend/app/core/config.py`; process environment takes precedence over `spidy_backend/.env`.
- Engine and sessions: `spidy_backend/app/db/session.py`; request-scoped sessions are provided by `spidy_backend/app/api/deps.py`.
- Models: `spidy_backend/app/db/models/domain.py`.
- Health checks: `spidy_backend/app/api/v1/health.py`.
- Database-backed AI Assistant and finding APIs use the shared authenticated database dependencies.
- Alembic: `spidy_backend/alembic.ini`, `spidy_backend/alembic/env.py`, and two revisions described below.
- `.gitignore` already excludes `.env`, including `spidy_backend/.env`.
- The existing MySQL driver, PyMySQL, is installed and declared in backend requirements.

## Root cause and changes

The runtime settings were environment-only in practice: `get_settings()` called `Settings()` without an env-file path, despite a backend `.env.example` containing database settings. The effective database configuration was missing. A partial set of DB fields could also be classified as configured before `database_dsn` raised, risking startup failure.

Changes made:

- `spidy_backend/app/core/config.py`
  - `get_settings()` loads `spidy_backend/.env` using a path anchored to the source file, independent of the startup working directory. OS environment variables override dotenv values.
  - Database configuration now distinguishes `not_configured`, `misconfigured`, and `configured`; incomplete field sets no longer count as configured.
  - SQLAlchemy URL construction continues to use `URL.create`, which safely handles reserved characters in component-based credentials.
- `spidy_backend/app/db/session.py`
  - Incomplete settings fail safely without crashing app startup.
  - Initialization and connection failures set generic error details and log only sanitized error types, not DSNs, passwords, or exception text.
  - Existing `pool_pre_ping`, pool sizing, timeout, `SELECT 1`, and session factory behavior remain.
- `spidy_backend/app/api/v1/health.py`
  - Health distinguishes `not_configured`, `misconfigured`, `unavailable`, and `ready`.
  - Readiness returns HTTP 503 unless the configured database answers `SELECT 1`.
- `spidy_backend/.env.example`
  - Documents a local MySQL placeholder configuration and the backend `.env` location.
- `spidy_backend/requirements.txt`
  - Declares `python-dotenv==1.2.4`, required for Pydantic Settings dotenv loading. Version 1.2.4 was already installed in the active backend environment; no package installation or upgrade was performed.
- `spidy_backend/tests/test_database.py` and `spidy_backend/tests/test_foundation.py`
  - Cover dotenv loading and OS-environment precedence, URL-encoded credentials, missing/partial config, sanitized connection failures, health/readiness states, and request-session closure.

The Part 1 AIML/RAG changes and pre-existing untracked verification report were preserved. No OIDC, bridge, model, RAG, Gemini, frontend, cloud, or database-schema files were changed for this task.

## Required local configuration

The backend expects these variables, either in `spidy_backend/.env` or the process environment:

| Variable | Required value |
|---|---|
| `SPIDY_DB_HOST` | Host of the existing local MySQL server; use `127.0.0.1` for the verified local listener |
| `SPIDY_DB_PORT` | MySQL port; defaults to `3306` |
| `SPIDY_DB_NAME` | Name of an existing local development database |
| `SPIDY_DB_USER` | Existing database user |
| `SPIDY_DB_PASSWORD` | That user's local password; do not send it in chat |

Alternatively, `SPIDY_DATABASE_URL` may be used. URL-encode reserved characters in credentials in that form; component-based settings are preferred because SQLAlchemy constructs the URL safely.

Safe setup:

```powershell
Copy-Item spidy_backend\.env.example spidy_backend\.env
```

Edit the copied file locally with the actual existing database and user values; do not commit it. The example uses placeholders and does not create a database or user. If either does not already exist, stop and request approval before any creation or grants.

## MySQL and SQLAlchemy verification

| Check | Result | Evidence |
|---|---|---|
| Windows MySQL service | PASS | `MySQL80` reported `Running`. |
| Local TCP listener | PASS | `127.0.0.1:3306` was reachable. |
| Backend `.env` | NOT CONFIGURED | `spidy_backend/.env` is absent; the example file is present and `.env` is Git-ignored. |
| Effective DB settings | NOT CONFIGURED | `database_configuration_status=not_configured`; no database URL or component variables were present. |
| PyMySQL driver | PASS | Driver is installed and listed in `spidy_backend/requirements.txt`. |
| Authenticated MySQL `SELECT 1` | BLOCKED | No configured username/password or target database was available, so no login was attempted. |
| Database existence and grants | NOT TESTED | Cannot safely identify the target without configuration and authentication. |
| SQLAlchemy `SELECT 1` | PASS IN TEST DB; LIVE BLOCKED | SQLite test connections pass. No authenticated MySQL query was performed. |
| Session lifecycle | PASS IN TESTS | Request-scoped session close is explicitly verified. |
| Pool configuration | PASS BY INSPECTION | `pool_pre_ping=True`, configured pool sizing/overflow/timeout, and connection timeout remain in place. |

The default settings check reported `backend_env_file_exists=false`, `database_configuration_status=not_configured`, and `database_configured=false`. No connection URL or secret was printed.

## Health and API verification

Using the normal app factory and an in-process FastAPI test client with the current missing configuration:

- `GET /api/v1/health` → HTTP 200; application `ok`, database `not_configured`.
- `GET /api/v1/health/ready` → HTTP 503; database `not_configured`.
- The readiness response contains no credentials.

The AI Assistant and finding-analysis persistence paths pass the existing FastAPI tests with isolated SQLite databases. Live MySQL-backed chat, conversation persistence, and analysis remain blocked until an existing local database/user is configured. No authentication was bypassed; no live AI request was represented as a successful database test.

## Alembic status

Offline Alembic graph inspection reports head `20261208_01`:

- `20261207_01`: initial normalized schema.
- `20261208_01`: assistant conversations and messages.

The database's current revision cannot be queried without a configured authenticated connection. The initial migration creates tables directly and does not guard against existing tables. Therefore, no migration was run; applying either revision to an unidentified database would be unsafe. After configuring the confirmed local development database, inspect its current revision and schema before requesting approval for any migration.

## Tests and commands

Database configuration and health tests:

```powershell
.\spidy_backend\.venv\Scripts\python.exe -m pytest -q -p no:cacheprovider spidy_backend\tests\test_database.py spidy_backend\tests\test_foundation.py
```

Result: **25 passed**, one existing Starlette `httpx` TestClient deprecation warning.

Full FastAPI suite:

```powershell
.\spidy_backend\.venv\Scripts\python.exe -m pytest -q -p no:cacheprovider spidy_backend\tests
```

Final result: **66 passed**, one existing Starlette `httpx` TestClient deprecation warning.

Migration graph, without connecting to a database:

```powershell
.\spidy_backend\.venv\Scripts\python.exe -m alembic -c spidy_backend\alembic.ini heads
.\spidy_backend\.venv\Scripts\python.exe -m alembic -c spidy_backend\alembic.ini history
```

Result: head `20261208_01`; database current revision not queried.

## Editor diagnostic note

Pylance currently reports `reportMissingImports` for FastAPI, SQLAlchemy, and `pydantic-settings` in the selected editor environment. The backend virtual-environment test command imports these dependencies successfully and all 66 tests pass. Select `spidy_backend\.venv\Scripts\python.exe` as the VS Code Python interpreter if editor diagnostics should use the backend environment.

## Remaining blocker and status

The local server is reachable, but SPIDY still cannot make an authenticated MySQL connection until the local `.env` contains valid values for an existing database and user. Database existence, authentication, privileges, MySQL `SELECT 1`, MySQL-backed API persistence, and the live Alembic revision remain unverified. No database or user was created and no migration was run.

**BLOCKED** — safe dotenv loading, configuration validation, sanitized health reporting, and offline database regressions are implemented and verified; end-to-end MySQL connectivity cannot be verified without the local database identity and credentials.
