# Phase 9 Testing Strategy

## Testing environment

- Branch: `rutik/spidy-integration`
- Backend: isolated FastAPI `TestClient` with SQLite in-memory databases
- Frontend: jsdom with Vitest and mocked API responses
- Local performance probe: FastAPI/Uvicorn on loopback with SQLite and AIML disabled
- Cloud providers: not contacted; no production credentials used

## Test layers

1. Backend unit and route tests
2. SQLAlchemy model and repository tests
3. Frontend component and route tests
4. Production frontend build
5. Local health and concurrency probes
6. Source secret and security-header review

## Safety boundaries

- No real cloud mutation or remediation execution
- No production database migration
- No Gemini key or cloud credential is required
- AIML tests must report unavailable state if artifacts cannot load
