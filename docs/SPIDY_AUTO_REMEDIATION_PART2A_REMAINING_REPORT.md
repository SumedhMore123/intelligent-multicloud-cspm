# SPIDY Part 2A Remaining Implementation Report

## Final status

**PARTIALLY_IMPLEMENTED_OFFLINE**

The remaining database-backed offline execution work is implemented and covered
with isolated SQLite tests. Part 1 remains blocked, no MySQL migration has been
applied, and no real cloud credential, provider API, or remediation action was
used.

## Implementation completed

### Durable idempotency and recovery

- `ExecutionJob.idempotency_key` remains the unique, database-enforced
  cross-process deduplication key.
- Claim creation now uses a nested transaction/savepoint. A uniqueness race
  reloads the winning durable job without rolling back unrelated request work.
- Added durable claim metadata: `claimed_at`, `claim_token`, and
  `attempt_count`.
- `recover_stale_execution_claims` marks stale `EXECUTING` work as
  `REQUIRES_MANUAL_REVIEW`; it never retries an uncertain provider mutation.
- Failed outcomes stay distinct from timeout/uncertain outcomes. There is no
  automatic execution or retry path.

### Durable audit trail

- Existing database-backed `AuditEvent` records now receive safe execution
  context: execution/finding/approval/user/provider/resource/action references,
  idempotency key, lifecycle and verification state, rescan reference, and safe
  failure reason.
- Existing hash chaining is retained and verified by tests. It is application
  tamper-evidence only, not immutable external audit storage.
- No credential, token, raw provider response, or secret is written to audit
  metadata.

### Scanner and finding verification

- Added `CanonicalScannerRescanAdapter`, connected at app startup without any
  configured client or credential.
- It invokes the existing `data_scanner.scan_buckets` only for an injected
  read-only S3 client and an S3 ARN. Unsupported resources and unconfigured
  scanner dependencies report `VERIFICATION_PENDING` or `SCANNER_UNAVAILABLE`;
  they do not fabricate results.
- A finding is marked `RESOLVED` only when a completed rescan is associated to
  the exact finding and resource and explicitly confirms provider state,
  evidence, and absence of the finding. Otherwise the execution requires
  manual review and the finding remains open.
- Timeout and scanner exceptions become non-success terminal/manual-review
  states. Dedicated API tests also verify that a completed scan which still
  reports the finding never resolves it.

### Execution API

The existing authenticated, owner-scoped dispatch route was retained. It checks
the persisted approval, exact plan/action, current validation, ownership, and
eligibility before claiming a job. In normal application state it creates only
a `BLOCKED`, dry-run execution record. A fake provider can be injected solely
by isolated tests; no client input or environment setting enables live writes.

## Models and migration

- Reused `ExecutionJob`, `AuditEvent`, `ScannerRun`, `FindingHistory`,
  `SecurityFinding`, `ApprovalRequest`, and remediation models.
- Added, but did **not** apply,
  `alembic/versions/20261208_02_execution_claims.py`. It adds the three
  execution-claim fields and indexes to `execution_jobs`.

## Tests executed

| Command | Result |
| --- | --- |
| `spidy_backend/.venv/Scripts/python.exe -m pytest -q -p no:cacheprovider spidy_backend/tests/test_execution_persistence.py spidy_backend/tests/test_remediation_workflow_api.py spidy_backend/tests/test_offline_execution_dispatch.py` | **35 passed**, one existing Starlette/httpx deprecation warning |
| `spidy_backend/.venv/Scripts/python.exe -m pytest -q -p no:cacheprovider --basetemp .pytest-spidy-backend spidy_backend/tests` | **101 passed**, one existing Starlette/httpx deprecation warning |

The first full-suite invocation encountered host-temp-directory access denial;
the isolated workspace `--basetemp` run passed. All results are SQLite/offline
test evidence, not MySQL or cloud verification.

## Remaining limitations and external prerequisites

- Part 1 is still blocked: live MySQL authentication/`SELECT 1`, OIDC login,
  signed bridge, authenticated findings access, and MySQL-persisted approval
  remain unverified.
- MySQL migration application and relationship/transaction verification remain
  required after controlled credentials are configured. No database was created
  or altered during this work.
- The canonical scanner currently provides S3 scanning only; this environment
  lacks `boto3`, so actual scanner execution was not attempted. The adapter is
  tested through an injected scanner function. Network, IAM, Azure, and GCP
  resource-targeted rescans need a supported canonical scanner interface.
- AWS/Azure/GCP connectors remain read-only. Provider action mapping, mutation
  permissions, provider-side rollback, real provider verification, and real
  rescan are not implemented or authorized.

## Files added or modified by this continuation

- `spidy_backend/app/aiml/execution_service.py`
- `spidy_backend/app/aiml/scanner_rescan_adapter.py` (new)
- `spidy_backend/app/api/v1/business.py`
- `spidy_backend/app/db/models/domain.py`
- `spidy_backend/app/main.py`
- `spidy_backend/alembic/versions/20261208_02_execution_claims.py` (new)
- `spidy_backend/tests/test_execution_persistence.py` (new)
- `spidy_backend/tests/test_remediation_workflow_api.py`
- this report
