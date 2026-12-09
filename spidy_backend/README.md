# SPIDY FastAPI backend and AIML integration

This service coexists with the existing OIDC dashboard in `backend/`. It loads
the selected IntentGuard models and remediation knowledge base from
`app/aiml/handoff/`, serves authenticated analysis and assistant endpoints, and
uses the configured SPIDY database for assistant conversations and workflow
records. Cloud execution remains disabled.

## Install

From the repository root, create and populate an isolated backend environment:

```powershell
python -m venv spidy_backend\.venv
.\spidy_backend\.venv\Scripts\python.exe -m pip install -r spidy_backend\requirements.txt
```

## Configure

Set environment variables from `spidy_backend/.env.example`. The FastAPI
application loads `spidy_backend/.env` (anchored to the application source
directory); process environment variables take precedence. The legacy OIDC
dashboard reads its configuration from process environment variables and does
not load that file. Configure a newly generated `GEMINI_API_KEY` only in the
backend environment. To let the existing OIDC dashboard call FastAPI, set the
same random `SPIDY_BRIDGE_SECRET` (at least 32 characters) in both backend
processes and set `SPIDY_OIDC_ISSUER` to the same issuer used by the dashboard.
The legacy server can point at a non-local FastAPI address with
`SPIDY_AIML_API_URL`.

For local development, `start-dashboard.bat` creates a random bridge secret
under the ignored `.dashboard-data/` directory, initializes a local SQLite
conversation database when no database is configured, and starts the SPIDY
API. Install the isolated environment first using the commands above. Set
`GEMINI_API_KEY` or `SPIDY_GEMINI_API_KEY` in the process environment or the
root `.env` file to enable generated assistant responses; without it, the API
returns an explicit configuration error rather than a fabricated answer.
The default model is `gemini-3.5-flash-lite`, Google's recommended replacement
for the deprecated `gemini-2.5-flash`; override it with `SPIDY_GEMINI_MODEL` if
needed.

The authenticated `/api/v1/aiml/status` response reports model-loader and
per-artifact readiness, knowledge-base/index readiness, prompt-builder
readiness, and ML/RAG bridge readiness under `components`. Existing status
fields remain available. Gemini is reported as not configured when its key is
missing, or configured-but-unverified until a real successful response occurs;
its key is never included in the response. No provider request is made when
the key is missing.

```powershell
$env:SPIDY_ENVIRONMENT = "development"
$env:SPIDY_DEBUG = "false"
$env:SPIDY_PORT = "8080"
```

Production requires an explicit non-wildcard `SPIDY_CORS_ORIGINS` value and a
non-default `SPIDY_SECRET_KEY` of at least 32 characters. Do not commit secrets.

## Run

```powershell
.\start-dashboard.bat
```

To run the SPIDY API directly for development:

```powershell
.\spidy_backend\.venv\Scripts\python.exe -m spidy_backend.run
```

Development documentation is available at `http://127.0.0.1:8080/docs`.
The AIML endpoints include `/api/v1/aiml/status`, `/api/v1/aiml/analyze`,
`/api/v1/aiml/retrieve-remediation`, `/api/v1/aiml/remediation/propose`, and
the `/api/v1/aiml/assistant/` conversation routes. Finding-level Phase 4 routes
include `POST /api/v1/aiml/findings/{finding_id}/explain`,
`GET /api/v1/aiml/findings/{finding_id}/explanation`,
and `POST /api/v1/aiml/findings/{finding_id}/follow-up`. They accept the existing
FastAPI bearer authentication or the signed OIDC bridge from the legacy
dashboard. Model and recommendation outputs are advisory; the API does not
perform scans or cloud changes.

The dashboard assistant and AI Intelligence surfaces remain under
`Dashboard/code/`. The OIDC server proxies only the allowlisted assistant and
AIML calls to FastAPI.

## Database migration

Phase 4 provides a versioned Alembic initial schema. Review generated SQL and
run it only against a newly created disposable local database. The following
revision adds the assistant conversation tables; `upgrade head` applies both
revisions in order:

```powershell
python -m alembic -c spidy_backend/alembic.ini upgrade --sql head
python -m alembic -c spidy_backend/alembic.ini upgrade head
```

Configure `SPIDY_DB_HOST`, `SPIDY_DB_NAME`, `SPIDY_DB_USER`, and
`SPIDY_DB_PASSWORD` first. The initial downgrade drops its tables and is only
safe for a disposable development/test database. No migration was run here.

## Test

```powershell
.\spidy_backend\.venv\Scripts\python.exe -m pytest spidy_backend\tests -q
```
