# SPIDY Part 1 Local Configuration Guide

This guide prepares the existing local development setup only. No credentials were provided or generated, no real `.env` file was modified, no package was installed, no migration was run, and no cloud action was performed.

## Current observed state

- Branch: `fix/rag-compliant-findings`. The worktree already contains unrelated dirty Part 1/2 changes; they were preserved.
- Local Windows service `MySQL80` is running and `127.0.0.1:3306` is TCP reachable. This does **not** prove a database exists or that credentials work.
- No actual `.env` files were found in the repository. The tracked examples are `.env.example`, `spidy_backend/.env.example`, and `spidy_frontend/.env.example`; `backend/.env.example` is absent.
- `spidy_backend/.env` is the FastAPI dotenv location. FastAPI settings load it from a source-relative path, with process environment taking precedence.
- The legacy OIDC backend (`backend/auth.py`) reads process environment variables directly; it does not load a dotenv file.
- Current shell `python` is global Python **3.12.10** at `C:\Users\Asus\AppData\Local\Programs\Python\Python312\python.exe`; neither `VIRTUAL_ENV` nor `CONDA_PREFIX` is set. The separate FastAPI environment exists at `spidy_backend\.venv\Scripts\python.exe`.
- The existing API/database configuration report is [SPIDY_PART2_MYSQL_CONNECTIVITY_REPORT.md](./SPIDY_PART2_MYSQL_CONNECTIVITY_REPORT.md). The live workflow remains blocked until local values are supplied.

## Dotenv and Git ignore behavior

The repository `.gitignore` contains:

```gitignore
.env
.env.*
!.env.example
!.spidy-env.example
```

No actual `.env` files were found. `git check-ignore --no-index` confirmed the likely future locations `.env`, `backend/.env`, `spidy_backend/.env`, and `spidy_frontend/.env` match the ignore rule. The `.env.example` templates remain trackable.

The root `.env.example` is primarily a Docker Compose template. It is not automatically loaded by the legacy backend. The frontend example only defines `VITE_API_BASE_URL`. The FastAPI template is `spidy_backend/.env.example`. Do not copy Docker Compose MySQL placeholders into an existing Windows MySQL setup without first establishing which database/user are intended.

## Existing MySQL database and user

The FastAPI application supports either component variables or a SQLAlchemy URL.

| Variable | Expected value |
|---|---|
| `SPIDY_DB_HOST` | Host for the existing MySQL server; the verified local listener is on loopback. |
| `SPIDY_DB_PORT` | MySQL TCP port; defaults to `3306`. |
| `SPIDY_DB_NAME` | Name of an already-existing local development database. |
| `SPIDY_DB_USER` | Existing database account, not a new account. |
| `SPIDY_DB_PASSWORD` | That account’s password. Keep it local; do not paste it in chat. |

Use the component form where possible. If using `SPIDY_DATABASE_URL`, the expected driver/shape is:

```text
mysql+pymysql://<existing-user>:<URL-encoded-password>@<host>:3306/<existing-database>?charset=utf8mb4
```

Reserved characters in URL credentials must be percent-encoded. The component form is safer because SQLAlchemy constructs the URL. In `SPIDY_ENVIRONMENT=test`, a configured `SPIDY_TEST_DATABASE_URL` takes precedence for isolated test runs.

### Safe identification steps

1. Use the existing MySQL administration notes or MySQL Workbench connection profile to identify the intended **local development** database and account. Do not guess the account or try production credentials.
2. The service and TCP listener have already been checked. After obtaining valid local credentials, connect using a password prompt (`-p` without putting a password on the command line), for example:

   ```powershell
   mysql --protocol=TCP --host=127.0.0.1 --port=3306 --user=<existing-user> --database=<existing-database> -p
   ```

3. Use only read-only checks to identify the selected database and grants:

   ```sql
   SELECT 1;
   SELECT DATABASE(), USER(), CURRENT_USER();
   SHOW DATABASES;
   SHOW GRANTS;
   ```

   `SHOW DATABASES` may only list databases the account can see. Do not create a database/user or grant privileges as a workaround.
4. With the target selected, inspect its existing schema read-only:

   ```sql
   SHOW TABLES;
   SELECT version_num FROM alembic_version;
   ```

   The last query is expected to fail if the Alembic version table does not exist; that failure is informational and must not be “fixed” by applying a migration before reviewing the schema.
5. Configure the local values in `spidy_backend/.env` only after identifying the existing target. That file is currently absent. Do not overwrite any file if it appears later; inspect it first. Never commit it.
6. Start the existing FastAPI service and check `/api/v1/health` and `/api/v1/health/ready`. Readiness performs `SELECT 1`; only `ready` confirms an authenticated SQL connection. Then verify a normal request-scoped session and inspect migration state. No migration is run by this guide.

The repository’s `docker-compose.yml` defines a separate MySQL container whose `MYSQL_DATABASE`, `MYSQL_USER`, and passwords initialize that container’s persistent volume. Starting that service can create a new database/user on an empty volume. It is **not** a way to identify or configure the already-running Windows `MySQL80` instance; do not start Compose as part of this preparation.

The Alembic graph has head `20261208_01` (initial schema `20261207_01`, followed by assistant tables). The actual database revision remains unknown. The initial migration creates tables directly, so do not run it against an unidentified or existing schema.

## OIDC provider and callback

No identity provider can be named from the current configuration: the required issuer/client values are absent. Obtain the actual settings from the project owner or the organization’s identity-provider administrator.

| Legacy OIDC setting | Required information / default |
|---|---|
| `OIDC_ISSUER` | Exact HTTPS issuer URL published by the existing provider. The discovery document must return the same issuer and HTTPS authorization, token, and JWKS endpoints. |
| `OIDC_CLIENT_ID` | Client ID for the registered SPIDY confidential OIDC application. |
| `OIDC_CLIENT_SECRET` | Secret for that client. Configure locally only. |
| `OIDC_REDIRECT_URI` | Default is `http://127.0.0.1:8765/auth/callback`. Register this exact callback URI with the provider. |
| `CSPM_DASHBOARD_URL` | Default is `http://127.0.0.1:8000`. It must use the same `localhost` or `127.0.0.1` hostname as the callback. |
| `OIDC_TOKEN_AUTH_METHOD` | Optional; defaults to `client_secret_basic`. Use `client_secret_post` only if the existing provider advertises/requires it. |

The implementation uses authorization-code flow with PKCE S256, state and nonce, validates the ID-token signature from provider JWKS (asymmetric algorithm allowlist), and verifies issuer, client audience, nonce, expiry and issue time. Do not change these checks or substitute a new login system.

For approval actions, the verified `(issuer, sub)` must map to an active SPIDY `User` with an eligible role (`Admin`, `Security Analyst`, or `Incident Responder`), and the cloud account/finding owner mapping must match. The existing API setting `SPIDY_OIDC_ISSUER` must match `OIDC_ISSUER` for bridge identity validation. `SPIDY_OIDC_CLIENT_ID` is declared in FastAPI settings, but client/audience validation occurs in the legacy OIDC service.

## Signed service bridge secret

The legacy dashboard and FastAPI must receive the **same** randomly generated `SPIDY_BRIDGE_SECRET` (at least 32 characters):

- Legacy process: reads `SPIDY_BRIDGE_SECRET` and `OIDC_ISSUER`.
- FastAPI process: reads `SPIDY_BRIDGE_SECRET` and `SPIDY_OIDC_ISSUER`.
- `SPIDY_OIDC_ISSUER` must exactly match the OIDC issuer configured in the legacy process.
- `SPIDY_AIML_API_URL` is optional; the default is `http://127.0.0.1:8080/api/v1`.

The bridge uses HMAC-SHA256 over a canonical timestamp, nonce, method, path, body digest and encoded user identity. The API checks issuer, signature, request freshness, nonce format and single-use replay state. Do not weaken or bypass these checks.

If approved to configure a secret, generate one once in a trusted local shell/secret manager; do not print it or put it in command arguments. This **example is not executed** here and leaves the value process-scoped:

```powershell
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$bytes = New-Object byte[] 32
$rng.GetBytes($bytes)
$env:SPIDY_BRIDGE_SECRET = [Convert]::ToBase64String($bytes)
[Array]::Clear($bytes, 0, $bytes.Length)
$rng.Dispose()
```

Launch both backend processes as child processes of that same PowerShell session so they inherit the same value. If they must run in separate sessions, use an approved local secret manager to inject the same value into both; do not copy it through chat, logs, command-line arguments, or a committed file. Configure `SPIDY_OIDC_ISSUER` in the FastAPI process to the exact issuer set in `OIDC_ISSUER`.

## `joserfc` and Python environments

- `joserfc` is declared in the repository-root `requirements.txt`.
- It is not declared in `spidy_backend/requirements.txt`, which is the separate FastAPI environment.
- Neither the active global Python 3.12.10 nor `spidy_backend\.venv` currently imports `joserfc`.
- OIDC test collection was rerun with the active Python and failed before collection with `ModuleNotFoundError: No module named 'joserfc'`.
- No installation was performed because explicit approval to alter an environment was not provided. The correct target is the isolated environment used to run the legacy `backend/` server and its tests—not the FastAPI-only environment by default. If installation is approved, establish/use an isolated legacy-backend venv and install the repository-root requirements there rather than modifying the global Python installation.

## Local configuration checklist

- [ ] Obtain the name and host/port of the **existing local** MySQL database and the existing application user from the local administrator.
- [ ] Privately obtain that user’s password; do not share it in chat.
- [ ] Identify the organization’s existing OIDC issuer and registered client ID/secret; confirm its token client-auth method.
- [ ] Register `http://127.0.0.1:8765/auth/callback` and use dashboard URL `http://127.0.0.1:8000` (or the matching localhost pair).
- [ ] Ask for approval before installing `joserfc`; if approved, install requirements in an isolated environment for the legacy backend.
- [ ] After inspecting the absent path, create `spidy_backend/.env` locally from its example and replace placeholders with the confirmed existing DB settings. Do not modify the example or commit the real file.
- [ ] Generate one bridge secret locally and inject the identical value into both backend process environments; set matching `OIDC_ISSUER` and `SPIDY_OIDC_ISSUER`.
- [ ] Start services only after local values/dependencies are configured; verify health readiness (`SELECT 1`), then inspect the database schema and current Alembic revision read-only.
- [ ] Run OIDC test collection and signed-in approval workflow tests. Do not run migrations until the database is confirmed local and the schema/revision are reviewed.
- [ ] Keep cloud execution disabled throughout Part 1 verification.

## Verification performed for this guide

- Found no actual `.env` files; confirmed ignore rules for root and application `.env` locations. No environment file was created or changed.
- Confirmed root requirements declares `joserfc`; active Python is global 3.12.10 and both checked interpreters lack the module.
- Re-ran OIDC test collection; it is blocked at import because `joserfc` is missing. No installation was performed pending approval.
- Confirmed the OIDC issuer/client and bridge variables are absent without displaying any environment values.
- Confirmed `MySQL80` is running and port 3306 is reachable, but did not attempt authentication or `SELECT 1` because no target DB/user credentials are configured.

**Status: configuration guide prepared; live database/OIDC/bridge verification remains blocked until the listed local information is configured.**
