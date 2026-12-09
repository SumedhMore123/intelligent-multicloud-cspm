# SPIDY Part 2 Final Gap-Closure Report

## Final status

**PARTIALLY_IMPLEMENTED_OFFLINE**

This report covers isolated offline evidence only. Part 1 is still blocked; no
MySQL migration, credential load, provider API call, or cloud mutation occurred.

## Scanner dependency verification (final check)

| Check | Result |
| --- | --- |
| Root `requirements.txt` | `boto3` is declared. |
| `spidy_backend/requirements.txt` | `boto3` is not declared. |
| Root interpreter | `.venv/Scripts/python.exe` has `boto3` and `botocore`; `import data_scanner.scanner` succeeds and resolves to `CDM Scanner.scanner`. |
| Backend interpreter | `spidy_backend/.venv/Scripts/python.exe` has neither package. Canonical import fails at `CDM Scanner/aws_client.py:1` with `ModuleNotFoundError: No module named 'boto3'`. |
| Correct interpreter for existing scanner | Root `.venv/Scripts/python.exe`. |
| Canonical scanner offline tests | `backend/tests/test_scanner.py` and `backend/tests/test_scanner_errors.py`: **3 passed** using root `.venv`. |
| Legacy CDM test collection | Blocked independently by stale `data_scanner.rules.s3` import; that package path does not exist. No scanner code was modified to mask it. |

The scanner genuinely imports `boto3` at module import time through
`CDM Scanner/aws_client.py`; an optional-import boundary would not make the
actual scanner runnable. The FastAPI rescan adapter safely delays this import
and reports a non-success scanner state when unavailable, but native scanner
execution inside the backend still requires the dependency in the backend
environment.

**Installation needed for backend-native scanner integration:**
`boto3` (which supplies `botocore`) into
`spidy_backend/.venv` using that environment's Python. Installation was not
performed because explicit approval is required.

## Acceptance criteria

| Criterion | Result | Evidence |
| --- | --- | --- |
| Authenticated execution API and closed live gate | PASS | Existing owner-scoped dispatch route validates approval, plan/action, safety, and eligibility. With no injected test double it persists only `BLOCKED` dry-run work. |
| AWS/Azure/GCP fake-client dispatch | PASS | `test_offline_execution_dispatch.py` exercises AWS, Azure, and GCP fake actions; real execution remains a fixed disabled gate. |
| Server-side approval and authorization enforcement | PASS | Regression tests cover approval status, expiry, binding, self/outsider rejection, compliant findings, and resource ownership. |
| Database idempotency and duplicate protection | PASS (SQLite) | Unique `ExecutionJob.idempotency_key`, nested-transaction duplicate handling, and duplicate dispatch persistence are covered. |
| Concurrent claim protection | PASS for offline dispatcher; PARTIAL for database engine | Fake dispatcher concurrent test executes once. The database path relies on the unique key/savepoint but has not been load-tested against a live MySQL server. |
| Restart/repository recreation persistence | PASS (SQLite) | New file-backed SQLite test recreates `DatabaseManager` and verifies the claimed job and hash-linked audit chain remain available. |
| Safe retry and uncertain-outcome handling | PASS | Fake timeout remains `REQUIRES_MANUAL_REVIEW`; failed fake jobs become safely retryable only when explicitly marked ready. Stale executing claims are not retried. |
| Persistent execution audit and integrity validation | PASS (SQLite) | Database `AuditEvent` records safe execution context and application hash chain; focused and restart tests verify the chain. This is not immutable external audit storage. |
| Scanner/rescan adapter | PARTIAL | The canonical scanner and its compatible offline tests work in root `.venv`; the backend adapter remains unable to natively import it because `spidy_backend/.venv` lacks `boto3`. It safely reports pending/unavailable status rather than fabricating results. |
| Scanner failures and timeouts | PASS | API tests verify timeout and failure become `REQUIRES_MANUAL_REVIEW`. |
| Finding resolution only from evidence | PASS | Resolution requires exact finding/resource association, confirmed provider state, scanner evidence, and absence of the finding. A still-present finding remains open. |
| MySQL durability and migration verification | BLOCKED | No controlled MySQL DSN/credentials are configured. Migration `20261208_02_execution_claims` was created but not applied. |
| Live provider validation, mutation, rollback, and rescan | BLOCKED | No credentials or provider operations are authorized; provider connectors remain read-only. |

## New final-gap test evidence

| Command | Result |
| --- | --- |
| `spidy_backend/.venv/Scripts/python.exe -m pytest -q -p no:cacheprovider --basetemp .pytest-spidy-final spidy_backend/tests/test_execution_persistence.py spidy_backend/tests/test_remediation_workflow_api.py spidy_backend/tests/test_offline_execution_dispatch.py` | **36 passed**, one existing Starlette/httpx deprecation warning |
| `spidy_backend/.venv/Scripts/python.exe -m pytest -q -p no:cacheprovider --basetemp .pytest-spidy-final-full spidy_backend/tests` | **102 passed**, one existing Starlette/httpx deprecation warning |
| `.venv/Scripts/python.exe -m pytest -q -p no:cacheprovider backend/tests/test_scanner.py backend/tests/test_scanner_errors.py` | **3 passed** |
| `spidy_backend/.venv/Scripts/python.exe -m pytest -q -p no:cacheprovider --basetemp .pytest-spidy-scanner-remediation spidy_backend/tests/test_execution_persistence.py spidy_backend/tests/test_remediation_workflow_api.py spidy_backend/tests/test_offline_execution_dispatch.py` | **36 passed**, one existing Starlette/httpx deprecation warning |

The persistence test uses a temporary file-backed SQLite database, recreates the
database manager, then retrieves the same blocked idempotent job and validates
its audit chain. This is useful offline evidence, not MySQL verification.

## Remaining work before offline status can be promoted

1. With explicit approval, install the already-declared `boto3` dependency in
   `spidy_backend/.venv`, then execute the existing canonical scanner with an
   injected fake/read-only S3 client to verify its native backend import
   boundary. Do not use cloud credentials for this test.
2. Run a controlled multi-session database contention test after a disposable
   MySQL target is configured; apply the reviewed additive migration only then.
3. Complete Part 1 live prerequisites separately before any provider identity
   validation or pilot planning.

## Safety and repository state

- Real cloud execution remains disabled; fake providers are test-only.
- No credentials, secrets, access tokens, or provider responses were stored.
- No migration was applied; no commit, push, reset, clean, merge, stash, or
  branch switch occurred.
- `.pytest-spidy-backend`, `.pytest-spidy-final`, and
  `.pytest-spidy-final-full` are disposable pytest directories created by
  isolated tests. The first was inspected before cleanup was considered; no
  user data was removed.
