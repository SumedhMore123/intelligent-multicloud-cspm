# SPIDY Deployment Guide

## Architecture

The recommended staging architecture is:

- React/Vite frontend behind Nginx
- FastAPI/Uvicorn backend
- MySQL 8.4
- AIML loaded in-process only after a verified compatible runtime
- Optional external Gemini calls exclusively from the backend
- Scanner worker: not deployed because no worker implementation is verified

The frontend must be built with `VITE_API_BASE_URL` set to the public backend URL. `VITE_*` values are browser-visible.

## Prerequisites

- Docker Engine with Docker Compose
- A dedicated MySQL application user
- A 32-character or longer `SPIDY_SECRET_KEY`
- A public HTTPS frontend/backend setup for production

## Staging Compose

1. Copy the root `.env.example` values into a local secret environment file outside Git.
2. Set unique disposable `MYSQL_PASSWORD`, `MYSQL_ROOT_PASSWORD`, `SPIDY_DATABASE_URL`, and `SPIDY_SECRET_KEY`.
3. Set `VITE_API_BASE_URL`.
4. Confirm MySQL targets a disposable staging volume.
5. Run `docker compose config`.
6. Run migrations explicitly:
   `docker compose run --rm backend python -m alembic -c alembic.ini upgrade head`
7. Run `docker compose up -d`.
8. Verify:
   - `http://127.0.0.1:8080/api/v1/health/live`
   - `http://127.0.0.1:8080/api/v1/health/ready`
   - `http://127.0.0.1:5173`

## Database operations

- Never run migrations against an unknown database.
- Use a dedicated application account, not MySQL root.
- Create a database backup before upgrading:
  `mysqldump -h HOST -u USER -p DATABASE > backup.sql`
- Restore only into an explicitly confirmed disposable database:
  `mysql -h HOST -u USER -p DATABASE < backup.sql`
- The initial downgrade in Alembic is destructive and is only for disposable databases.

## Secrets

Set backend secrets through the platform environment or secret manager:

- `SPIDY_DATABASE_URL`
- `SPIDY_SECRET_KEY`
- `SPIDY_GEMINI_API_KEY`
- `SPIDY_DB_PASSWORD` only if individual database fields are used

Do not put any secret in `VITE_*` variables or committed files.

## Rollback

1. Stop the new frontend/backend containers.
2. Restore the previous container tags.
3. Restore database backup only if the migration changed schema.
4. Verify health endpoints and authentication before traffic is restored.

## Remaining blockers

- AIML compatibility and artifact loading
- Gemini backend configuration and live test
- Tenant/account scoping
- Scanner worker and provider credentials
