# SPIDY FastAPI foundation (Phase 3)

This isolated service coexists with the repository's legacy `backend/` server.
It does not start scanners, connect to a database, load AIML artifacts, or make
cloud calls.

## Install

From the repository root, install the foundation dependencies into the intended
virtual environment:

```powershell
python -m pip install -r spidy_backend/requirements.txt
```

## Configure

Set environment variables from `spidy_backend/.env.example`. The application
reads environment variables only; it does not automatically read a `.env` file.
For local PowerShell development:

```powershell
$env:SPIDY_ENVIRONMENT = "development"
$env:SPIDY_DEBUG = "false"
$env:SPIDY_PORT = "8080"
```

Production requires an explicit non-wildcard `SPIDY_CORS_ORIGINS` value and a
non-default `SPIDY_SECRET_KEY` of at least 32 characters. Do not commit secrets.

## Run

```powershell
python -m spidy_backend.run
```

Development documentation is available at `http://127.0.0.1:8080/docs`.
The implemented health endpoints are `/api/v1/health`, `/api/v1/health/live`,
and `/api/v1/health/ready`.

## Database migration

Phase 4 provides a versioned Alembic initial schema. Review generated SQL and
run it only against a newly created disposable local database:

```powershell
python -m alembic -c spidy_backend/alembic.ini upgrade --sql head
python -m alembic -c spidy_backend/alembic.ini upgrade head
```

Configure `SPIDY_DB_HOST`, `SPIDY_DB_NAME`, `SPIDY_DB_USER`, and
`SPIDY_DB_PASSWORD` first. The initial downgrade drops its tables and is only
safe for a disposable development/test database. No migration was run here.

## Test

```powershell
python -m pytest spidy_backend/tests -q
```
