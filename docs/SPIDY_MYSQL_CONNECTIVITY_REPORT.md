# SPIDY MySQL Connectivity Report

Date: 2026-12-08  
Branch: `fix/rag-compliant-findings`

## Result

**BLOCKED** — the Windows MySQL service is running and its loopback TCP port is reachable, but SPIDY has no database configuration in the process environment and `spidy_backend/.env` is absent. No database name, user, or password was available to identify a local development target. No authenticated connection or SQL query was attempted.

## Latest connectivity recheck (2026-12-08)

| Check | Actual result |
|---|---|
| `MySQL80` service | Running |
| `127.0.0.1:3306` | TCP reachable |
| `spidy_backend/.env` | Absent |
| Process DB settings | `SPIDY_DATABASE_URL`, `SPIDY_DB_HOST`, `SPIDY_DB_PORT`, `SPIDY_DB_NAME`, `SPIDY_DB_USER`, and `SPIDY_DB_PASSWORD` are all missing. |
| Application settings | `SPIDY_ENVIRONMENT` resolves to `development`; `database_configuration_status=not_configured`; no DSN is available. |
| Authenticated connection and `SELECT 1` | Not attempted; there are no configured credentials or target database. |

No values or connection strings were printed. The database name/user are not known and were not guessed.

## Expected configuration

The FastAPI settings loader reads `spidy_backend/.env`, anchored relative to the application source. Process environment values take precedence. `SPIDY_ENVIRONMENT` defaults to `development` when not configured.

`spidy_backend/.env.example` exists and documents the component variables and optional URL form. Its sample database/user/password values are placeholders, not evidence that those credentials or a database exist; they were not used.

Configure either the URL form:

| Variable | Required value |
|---|---|
| `SPIDY_DATABASE_URL` | SQLAlchemy URL for an existing local development database, using the `mysql+pymysql` driver. |

Or the component form:

| Variable | Required value |
|---|---|
| `SPIDY_DB_HOST` | Host of the existing local MySQL instance. The listener was confirmed reachable at `127.0.0.1`. |
| `SPIDY_DB_PORT` | MySQL port; default is `3306`. |
| `SPIDY_DB_NAME` | Name of the existing SPIDY development database. It was not discoverable from current configuration. |
| `SPIDY_DB_USER` | Existing database account. It was not discoverable from current configuration. |
| `SPIDY_DB_PASSWORD` | Password for that existing account; configure locally and do not send it in chat. |

Expected URL shape:

```text
mysql+pymysql://<existing-user>:<URL-encoded-password>@<local-host>:<port>/<existing-database>?charset=utf8mb4
```

The component form is preferable because the application uses SQLAlchemy `URL.create` to construct the connection URL. Reserved characters in URL credentials must be encoded. Never print or log the full credential-bearing URL.

For isolated tests only, `SPIDY_ENVIRONMENT=test` can use `SPIDY_TEST_DATABASE_URL`; it takes precedence over runtime DB settings. It is not a substitute for configuring the existing local development database.

## MySQL service and configuration checks

| Check | Result |
|---|---|
| Windows service `MySQL80` | **Running** |
| TCP reachability `127.0.0.1:3306` | **Reachable** |
| MySQL command-line client | Available |
| `spidy_backend/.env` | **Absent**; no file was created or modified. |
| Process `SPIDY_DATABASE_URL` | Missing |
| Process component values (`SPIDY_DB_HOST`, `SPIDY_DB_PORT`, `SPIDY_DB_NAME`, `SPIDY_DB_USER`, `SPIDY_DB_PASSWORD`) | All missing |
| Authenticated connection / `SELECT 1` | **Not attempted** because no configured target or credentials were available. |
| Database existence and schema | **Unknown / unverified**. TCP reachability does not establish that a database exists. No database inspection query was run. |

Configuration was checked by presence only. No secret values or connection strings were printed.

## SQLAlchemy behavior

- Driver: `mysql+pymysql`.
- The existing `DatabaseManager` creates a SQLAlchemy engine and session factory only when a configured DSN is available.
- MySQL engine options include `pool_pre_ping=True`, configured pool sizing/overflow/timeout, and connection timeout from `SPIDY_REQUEST_TIMEOUT_SECONDS`.
- `check_connection()` executes only `SELECT 1` and reports a boolean result. It was not called against MySQL because configuration is absent.
- The health/readiness code can report the database as not configured; it does not prove that the local MySQL listener accepts authentication.

## Alembic and schema status

Alembic is configured in `spidy_backend/alembic.ini`; runtime database URLs come from the application settings rather than the placeholder URL in the ini file. `spidy_backend/alembic/env.py` loads application settings and refuses to run migrations without a configured DSN.

Offline migration graph inspection:

| Check | Result |
|---|---|
| `.\spidy_backend\.venv\Scripts\python.exe -m alembic -c spidy_backend\alembic.ini heads` | Head: `20261208_01` |
| `.\spidy_backend\.venv\Scripts\python.exe -m alembic -c spidy_backend\alembic.ini history` | `20261207_01` (initial schema) → `20261208_01` (assistant conversation tables) |
| Current revision in MySQL | **Unknown**; no database connection was available. |
| Whether expected tables exist | **Unknown**; no schema inspection query was run. |
| Migration execution | **None**. No migration or schema change was performed. |

The initial migration creates the normalized SPIDY schema, and its downgrade drops those tables. Do not apply or downgrade either revision against an unidentified or existing database. Review the target and current revision before any future migration.

## Local information needed to unblock

Obtain locally from the MySQL administrator or existing Workbench profile:

1. The name of the existing SPIDY development database.
2. The existing SPIDY application user and its password.
3. Confirmation that the target is local development and accessible at the MySQL listener (loopback `127.0.0.1`, port `3306`, was reachable).
4. Configure either `SPIDY_DATABASE_URL` or all four required component values `SPIDY_DB_HOST`, `SPIDY_DB_NAME`, `SPIDY_DB_USER`, and `SPIDY_DB_PASSWORD`; `SPIDY_DB_PORT` may be left unset for its `3306` default.

Keep all credentials in the local ignored environment or process environment. Do not paste them into chat. After configuration, verify through the existing SQLAlchemy readiness check, which executes only `SELECT 1`. Until then, database existence, authentication, user grants, schema, current Alembic revision, and database-backed approval persistence remain unverified.

## Safety and worktree

Existing dirty worktree changes on `fix/rag-compliant-findings` were preserved. No `.env` file was modified, no database/user was created, no schema query or migration was run, no cloud action was performed, and nothing was committed or pushed.

**Final status: BLOCKED** — MySQL is listening, but SPIDY database configuration and authenticated SQL connectivity are unavailable.
