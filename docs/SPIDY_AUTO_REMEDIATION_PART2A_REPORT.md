# SPIDY Auto-Remediation Part 2A Report

Assessment date: 2026-12-08
Branch: `fix/rag-compliant-findings`

## Final status

**PARTIALLY_IMPLEMENTED_OFFLINE** — the offline execution dispatch adapter, server-side approval/action checks, idempotency protection, lifecycle records, verification interface, BLOCKED API dispatch gate, and Findings status UI are implemented and tested with fake providers. Live OIDC, MySQL-backed approval, provider credentials, real provider verification, and real cloud execution remain unverified and disabled.

This work does not claim production readiness.

## Fresh verification (2026-12-08)

The working tree already contained the Part 2A implementation described in this report. It was audited rather than replaced. The canonical offline dispatcher is `spidy_backend/app/aiml/handoff/spidy_offline_execution_dispatch.py`; it is exercised only by deterministic fakes and is not registered as a live provider-write route.

| Check | Command | Actual result |
|---|---|---|
| Python compilation | `.\\spidy_backend\\.venv\\Scripts\\python.exe -m compileall -q spidy_backend\\app` | Passed (no output) |
| Offline dispatcher | `.\\spidy_backend\\.venv\\Scripts\\python.exe -m pytest -q -p no:cacheprovider spidy_backend\\tests\\test_offline_execution_dispatch.py` | 20 passed in 0.05s |
| FastAPI regression | `.\\spidy_backend\\.venv\\Scripts\\python.exe -m pytest -q -p no:cacheprovider spidy_backend\\tests` | 94 passed in 33.18s; 1 existing TestClient deprecation warning |
| Legacy auth/proxy/data regression | `.\\.venv\\Scripts\\python.exe -m pytest -q -p no:cacheprovider backend\\tests\\test_auth.py backend\\tests\\test_aiml_proxy_routes.py backend\\tests\\test_data_service.py` | 27 passed in 6.08s |
| Findings JavaScript syntax | `node --check Dashboard\\code\\findings.js` | Passed (no output) |
| Git whitespace validation | `git diff --check` | Passed; pre-existing CRLF conversion notices only |

The dispatcher tests cover AWS, Azure and GCP fake action paths; approved/pending/rejected/revoked/expired approvals; changed action, resource, remediation and fingerprint rejection; ownership and authorization rejection; compliant-finding rejection; duplicate and concurrent duplicate handling; fake timeout, failure, partial outcome and uncertain outcome; verification success/failure; and the live-execution gate.

### Current implementation boundary

- The FastAPI dispatch endpoint persists only a `dry_run=True`, `BLOCKED` `ExecutionJob`; it never invokes the fake dispatcher or a provider connector.
- `OfflineExecutionDispatcher` accepts an explicitly injected `FakeProviderClient` only for tests. With no fake it returns `BLOCKED/live_execution_disabled`; its constant `LIVE_EXECUTION_ENABLED` is `False` and cannot be changed through request input, UI state, or environment configuration.
- Provider verification compares fake read-state to the allowlisted expected state. No scan/rescan adapter is currently available to invoke, so live and fake rescans remain `VERIFICATION_PENDING`/manual-review concerns rather than fabricated resolution.
- Idempotency locking and the hash-linked audit chain are process-local test mechanisms. `ExecutionJob` reuse in the API is database-backed when database infrastructure exists, but MySQL persistence remains unverified because Part 1 is blocked.

## 1. Existing architecture reused

- Owner-scoped finding preview and approval routes in `spidy_backend/app/api/v1/aiml.py`.
- Existing `ApprovalRequest`, `ApprovalDecision`, `RemediationValidation`, `ExecutionJob`, `RecoverySnapshot`, and `AuditEvent` domain models.
- Existing static safety policy in `spidy_backend/app/aiml/handoff/spidy_safety_policy.py`.
- Existing provider-neutral connector architecture and `ConnectorRegistry` in `spidy_backend/app/aiml/handoff/spidy_cloud_connector_architecture.py`.
- Existing read-only AWS, Azure, and GCP connector classes.
- Existing dry-run orchestrator and recovery/audit components.
- Existing Findings drawer in `Dashboard/code/findings.js`.

No duplicate authentication system, approval engine, scanner, or remediation engine was created.

## 2. Integration gaps addressed

- Added an action allowlist and action inference for the existing finding/provider/resource shapes.
- Added a server-side dispatch route that validates the approval request and plan before creating a blocked execution record.
- Added an execution-status route that reports lifecycle and verification state without mutation capability.
- Added an offline dispatcher that can dispatch only to explicitly injected fake clients.
- Added idempotency and duplicate-protection behavior with a process-local lock.
- Added execution/audit records and verification state to the offline dispatcher.
- Added a non-mutating execution-status control to the existing Findings drawer.

The real provider mutation methods remain `PermissionError` implementations and are not called by this work.

## 3. Files created and modified

Created:

- `spidy_backend/app/aiml/handoff/spidy_offline_execution_dispatch.py`
- `spidy_backend/tests/test_offline_execution_dispatch.py`
- `docs/SPIDY_AUTO_REMEDIATION_PART2A_REPORT.md`

Modified:

- `spidy_backend/app/api/v1/aiml.py`
- `Dashboard/code/findings.js`

The existing dirty worktree was not reset, cleaned, stashed, committed, or pushed.

## 4. AWS/Azure/GCP dispatch implementation

The offline dispatcher defines provider-specific allowlisted action IDs:

| Provider | Action IDs | Supported fake resource types |
|---|---|---|
| AWS | `aws.restrict_security_group_ingress`, `aws.disable_s3_public_access`, `aws.remove_wildcard_iam_trust` | EC2 security group, S3 bucket, IAM role |
| Azure | `azure.restrict_nsg_inbound`, `azure.disable_storage_public_access` | Network security group, storage account |
| GCP | `gcp.restrict_firewall_ingress`, `gcp.disable_storage_public_access` | Firewall, Cloud Storage bucket |

Unsupported actions, provider/action mismatches, and resource/action mismatches are rejected.

The existing read-only connector interface is used for health and exact-resource preflight when a connector is supplied to the dispatcher. The fake client is a separate deterministic interface and never receives credentials or real provider SDK objects.

## 5. Approval enforcement

The dispatcher and API gate enforce:

- Approval request existence and exact remediation/finding binding.
- `APPROVED` status.
- Approved versus requested action equality.
- Approved versus target resource equality.
- Remediation plan fingerprint equality.
- Current safety eligibility.
- Expiry and revoked state.
- Authenticated, active workflow authorization.
- Owner/user and cloud-account ownership checks.
- Compliant-finding protection.
- Unsupported and unknown provider actions.

The API dispatch route creates or reuses an `ExecutionJob` with `dry_run=True`, `status="BLOCKED"`, and safe job metadata. It cannot call a provider mutation.

Frontend state is not treated as proof of approval.

## 6. Idempotency implementation

The offline dispatcher uses a unique SHA-256 idempotency key derived from finding, remediation, approval, action, and resource identity when a key is not supplied. It:

- Reuses an existing completed or active record for duplicate requests.
- Uses a reentrant process lock around lookup and execution.
- Serializes concurrent dispatch attempts for the same key.
- Returns the original record instead of executing again.
- Blocks retries after uncertain provider outcomes or verification failures.
- Marks a normal failed fake execution as `READY` for a bounded safe retry; it does not execute automatically.

The database `ExecutionJob.idempotency_key` is reused by the API dispatch gate.

## 7. Execution tracking

The implementation uses lifecycle values including:

- `PENDING_APPROVAL`
- `APPROVED`
- `BLOCKED`
- `READY`
- `EXECUTING`
- `SUCCEEDED`
- `FAILED`
- `PARTIALLY_SUCCEEDED`
- `VERIFICATION_PENDING`
- `VERIFIED`
- `REQUIRES_MANUAL_REVIEW`

Execution records retain request, finding, remediation, provider, resource, approved action, idempotency key, actor, cloud account, timestamps, safe provider references, verification state, partial steps, and audit events. Credentials and access tokens are not stored.

## 8. Verification and audit implementation

After a fake execution reports success, the fake provider state is queried and compared against an expected action state. Verification can result in `VERIFIED`, `FAILED`, or `REQUIRES_MANUAL_REVIEW`.

The fake dispatcher creates a hash-linked in-memory audit event chain. The API dispatch gate creates normal database audit events through the existing `event()` helper and an `ExecutionJob`.

These logs are tamper-evident or application records, not claimed immutable audit storage.

The existing recovery/audit component remains available for snapshots and external outcomes, but no production rollback or rescan was added. A failed or unavailable verification leaves the finding in `REQUIRES_MANUAL_REVIEW`, `VERIFICATION_PENDING`, or `NOT_RUN`; fake success never marks a finding resolved.

## 9. Findings UI changes

The existing remediation drawer now has:

- `View Remediation Steps`
- `Auto Remediate Status`

The status control calls `/api/aiml/findings/{finding_id}/remediation/execution-status`. It displays lifecycle, verification status, live-execution-disabled status, and no-cloud-changes-made messaging.

The UI contains no provider mutation call and no frontend flag that enables execution.

## 10. Offline test results

Executed with `spidy_backend/.venv\Scripts\python.exe`; no real provider or credential was used.

| Check | Result |
|---|---|
| New offline dispatcher suite | 20 passed |
| Complete FastAPI suite | 94 passed, 1 existing Starlette/httpx deprecation warning |
| JavaScript syntax | `node --check .\Dashboard\code\findings.js` passed |
| Git whitespace check | `git diff --check` passed |

The dispatcher suite covers fake successful execution, missing/rejected/expired/revoked approval, modified action/resource/fingerprint, unauthorized user, ownership mismatch, compliant findings, unsupported actions, duplicate and concurrent duplicate dispatch, timeout uncertainty, provider failure, partial failure, verification success/failure, the live gate, AWS fake dispatch, Azure fake dispatch, and GCP fake dispatch.

## 11. Remaining limitations

- Live MySQL configuration, live OIDC, bridge configuration, and MySQL-persisted approval remain unverified.
- The fake provider interface is not a real provider SDK and should not be mistaken for provider support.
- Real provider action IDs, API calls, write permissions, dependencies, rollback procedures, and post-change verification need independent implementation and approval.
- The process-local dispatcher lock is not a distributed database lock.
- The in-memory audit chain is not independently immutable.
- The recovery snapshot remains a normalized resource snapshot, not a provider-native backup.
- No real rescan interface was connected to fake execution.
- No migration was run.

## 12. Real cloud execution gate

Real mutation remains disabled by every layer:

- Provider `execute_remediation()` methods raise `PermissionError`.
- `SpidyExecutionOrchestrator.execute()` raises `PermissionError`.
- Recovery rollback execution raises `PermissionError`.
- `OfflineExecutionDispatcher.LIVE_EXECUTION_ENABLED` is a permanent `False` constant.
- The API dispatch route only creates `BLOCKED` execution jobs.
- No API request, environment setting, or frontend parameter can enable live execution.
- AWS, Azure, and GCP were not contacted.
- No real cloud changes or cloud credentials were used.

**Final status: PARTIALLY_IMPLEMENTED_OFFLINE**
