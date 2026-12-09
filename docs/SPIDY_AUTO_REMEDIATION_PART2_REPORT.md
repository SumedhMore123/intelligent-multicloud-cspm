# SPIDY Auto-Remediation Part 2 Implementation Report

Assessment date: 2026-12-08
Branch: `fix/rag-compliant-findings`

## Final outcome

**BLOCKED_BY_PART1** — the Part 1 live prerequisites remain unverified, so real multi-cloud execution must not be enabled. An architecture audit and offline-only validation were completed using the existing dry-run orchestrator and its in-memory mock connector. No production execution code, provider write permissions, migration, or cloud action was added or invoked.

The current implementation already contains useful Part 2 building blocks, but they are intentionally disconnected and non-executing. The safest course is to integrate those existing components after Part 1 is live-verified, rather than create a second approval, authentication, connector, or recovery system.

## Part 1 prerequisite gate

| Prerequisite | Evidence | Result |
|---|---|---|
| MySQL configuration and authenticated database session | `spidy_backend/.env` is absent; the documented database URL/component variables are unset. MySQL's loopback listener was reachable, but there is no configured database/user/password, so no authenticated connection or `SELECT 1` was attempted. | **BLOCKED** |
| OIDC provider setup | Issuer/client configuration and client secret are absent. Root `.venv` OIDC tests pass offline; no live provider login was performed. | **BLOCKED for live authentication** |
| Signed dashboard-to-AIML bridge | `SPIDY_BRIDGE_SECRET` is absent in both processes; no signed request was sent. | **BLOCKED** |
| Database-backed Part 1 approval | MySQL persistence and the authenticated browser workflow have not been verified. SQLite tests do not establish this. | **BLOCKED** |

The latest [Part 1 live verification report](SPIDY_PART1_LIVE_VERIFICATION_REPORT.md) was corrected during this task: the old scanner-import failure is fixed and OIDC test collection now succeeds. This changes the offline test result, not the live-configuration gate.

## Existing architecture and integration map

| Layer | Existing implementation | Part 2 integration status |
|---|---|---|
| Findings UI | `Dashboard/code/findings.js` renders the owner-scoped remediation preview, impact, and approval state. The “Auto Remediate” control currently calls the preview endpoint; the UI states that cloud changes are disabled. | No execution request, progress polling, cancellation, or final verification UI exists. |
| Identity and ownership | `spidy_backend/app/api/v1/aiml.py` resolves the signed principal to an active SPIDY user and scopes findings to the owner, with existing Admin behavior. | Reuse this identity/ownership path. No execution route currently applies it to a job. |
| Approval lifecycle | The same API provides preview, approval request, status, approve/reject, and cancel operations. It checks eligibility, expiry, requester/approver separation, ownership, and current plan fingerprint. | Existing approvals are not consumed by an executor. The API stores `APPROVED`; the handoff orchestrator expects a different `APPROVED_FOR_EXECUTION` contract and separate validation/reviewer fields. An adapter must load and verify the persisted approval server-side; never trust a client-supplied approval object. |
| Safety policy | `spidy_backend/app/aiml/handoff/spidy_safety_policy.py` performs static checks for provider, explicit target, steps, secrets, broad scope, destructive terms, availability, rollback metadata, and human approval. | It does not establish provider state, map an action identifier to a reviewed provider API call, or prove that a recommendation is executable. |
| Provider registry/connectors | `spidy_backend/app/aiml/handoff/spidy_cloud_connector_architecture.py` provides a registry and synthetic `MockCloudConnector`. AWS, Azure, and GCP connector classes expose read-only inventory, exact-resource lookup, and finding methods. | There are no provider-specific remediation action handlers. Each connector's `execute_remediation` raises `PermissionError`. |
| Dry-run orchestration | `spidy_backend/app/aiml/handoff/spidy_execution_orchestrator.py` checks validation, approval metadata, expiry, matching plan fingerprint, connector health, and exact target identity before producing an in-memory dry-run job. `execute()` always raises `PermissionError`. | It is not called by the FastAPI workflow and its `jobs`/audit events are in memory, not persisted as execution jobs. |
| Job and recovery models | `ExecutionJob` has an idempotency key and a `status` string; `RecoverySnapshot` stores a hash and redacted JSON. Both are defined in `spidy_backend/app/db/models/domain.py`. | The Part 1 endpoints create no `ExecutionJob`; there is no execution state enum or durable execution lifecycle wired to these models. MySQL schema availability is also unverified. |
| Recovery/audit | `spidy_backend/app/aiml/handoff/spidy_recovery_audit.py` can capture a redacted normalized-resource snapshot, record an external executor's outcome, and prepare a human rollback-review package. Its rollback executor is disabled. The database audit helper hash-links Part 1 approval events. | Not integrated with an execution service. The snapshot is explicitly not a full provider backup; recovery records are local files, and hash chaining is tamper-evident rather than immutable storage. No provider rollback or post-change verification is performed. |

The only connected flow remains:

`owner-scoped finding -> advisory recommendation -> static validation -> preview -> persisted approval lifecycle -> not executed`

There is no connected path from approval to a provider mutation or from a mutation to verification/rescan.

## Provider capability matrix

“Read support” below reflects the existing connector implementation; it is not evidence that credentials, permissions, or live provider connectivity are configured. Finding types do not imply that a corresponding remediation action is supported.

| Provider | Existing read-only resource/finding scope | Supported execution action IDs | Execution permissions | Preconditions / snapshot | Rollback / post-change verification |
|---|---|---|---|---|---|
| AWS | EC2 instances and security groups; S3 bucket metadata/public-access controls; IAM roles/trust policies. Read calls include STS identity check, EC2 describe operations, S3 list/get operations, and IAM list/get operations. | **None.** `execute_remediation` raises `PermissionError`. | No write permissions or mutation API calls are defined. Exact least-privilege write permissions cannot be specified until an action allowlist and API calls are reviewed. | Dry-run can health-check and look up an exact resource. Recovery snapshot is a normalized connector response, not an action-specific complete configuration backup. | No rollback action or post-write verifier exists. Recovery component only records external outcomes and prepares human review. |
| Azure | Virtual machines, network security groups/rules, and storage accounts/network/encryption settings through read/list/get operations. | **None.** `execute_remediation` raises `PermissionError`. | No write permissions or mutation API calls are defined. | Dry-run can check connector health and read the selected VM, NSG, or storage account. Snapshot remains normalized/read-only, not a complete restore point. | No rollback action or post-write verifier exists. |
| GCP | Compute instances, firewall rules, Cloud Storage buckets, and project/bucket IAM findings through list/get operations. | **None.** `execute_remediation` raises `PermissionError`. | No write permissions or mutation API calls are defined. | Dry-run can check connector health and exact resource identity. Snapshot remains normalized/read-only, not a complete restore point. | No rollback action or post-write verifier exists. |

No action-to-provider mapping can safely be claimed from current code. In particular, recommendations such as restricting ingress, changing bucket access, or tightening IAM are advisory text only; they are not executable action contracts.

## Execution and data-model gaps

1. **Approval handoff:** the approval API's persisted status is `APPROVED`, while the existing orchestrator's input validator requires `APPROVED_FOR_EXECUTION`, a validation ID, reviewer identity/role, reason, expiry, and an exact plan. There is no server-side adapter or execution endpoint that loads and rechecks the database rows immediately before a job.
2. **Action allowlist:** no stable action IDs, provider-specific parameter schemas, supported resource types, or exact provider API mappings are implemented. Static policy validation is not a substitute for an allowlist.
3. **Preflight:** the dry-run checks connector health and exact resource identity, but there is no action-specific check of current configuration, dependencies, permissions, concurrent drift, or impact.
4. **Snapshots and rollback:** available snapshots are redacted normalized read responses, not provider-native backups or guaranteed reversibility. Rollback guidance is reviewed manually; `execute_rollback()` is disabled.
5. **Durable jobs/idempotency:** the database model has a unique `idempotency_key`, but no job creation service, deduplication/replay handling, transaction boundary, worker, or restart recovery uses it. The orchestrator's jobs are process-local.
6. **Status and partial outcomes:** `ExecutionJob.status` is an unconstrained string. There is no transition validation for `PENDING`, `PRECHECKING`, `READY`, `EXECUTING`, terminal success/failure, partial success, rollback, or cancellation. The current pipeline has no per-action result state.
7. **Timeouts/retries:** no provider mutation exists to test. No policy for uncertain write outcomes, bounded retries, duplicate prevention after timeout, or partial multi-step failure is implemented.
8. **Verification/rescan:** no post-change provider readback, policy re-evaluation, rescan, or link from a rescan result to a job exists.
9. **Audit:** Part 1 approval events are hash-linked, and dry-run orchestration has an in-memory hash chain. Neither provides an independently controlled immutable execution ledger or persisted action-level before/after evidence.
10. **UI:** the current CTA enters preview only. There is no execution confirmation, status feed, safe cancellation, partial-failure explanation, rollback-review screen, or verified-resolved state.

## Verification completed

All tests below are offline. No database credentials, live OIDC provider, bridge secret, or cloud credentials were used.

| Check | Command / evidence | Result |
|---|---|---|
| FastAPI backend and SQLite workflow suite | `.\spidy_backend\.venv\Scripts\python.exe -m pytest -q -p no:cacheprovider spidy_backend\tests` | **74 passed**, 1 existing Starlette/httpx deprecation warning. |
| OIDC/auth tests | `.\.venv\Scripts\python.exe -m pytest -q -p no:cacheprovider backend\tests\test_auth.py` | **22 passed** in 6.08s. Offline only; no provider login. |
| Legacy assistant proxy tests | `.\.venv\Scripts\python.exe -m pytest -q -p no:cacheprovider backend\tests\test_aiml_proxy_routes.py` | **2 passed**. |
| Mock-only orchestration smoke | In-memory `create_mock_registry()` with synthetic plan/validation/approval; prepared dry-run, checked audit chain, and called `execute()`. | Dry-run returned `DRY_RUN_READY`; audit chain valid; `execute()` raised `PermissionError`; `cloud_changes_performed=false`. No real connector was instantiated. |
| Migrations / provider calls | Not run. | No migration, MySQL login, real cloud API call, remediation, or rollback was performed. |

### Requested scenario coverage

| Scenario | Current evidence | Part 2 result |
|---|---|---|
| Eligible preview and compliant finding gating | Synthetic SQLite API tests cover eligible preview and compliant/unknown findings not receiving remediation actions. | Offline Part 1 behavior verified; not live MySQL/OIDC. |
| Approval, rejection, cancellation, expiry, unauthorized decision, ownership, duplicate pending request | Synthetic SQLite workflow tests exercise these cases. Requester self-approval and outsider finding access are rejected. | Offline Part 1 behavior verified. |
| Changed plan | The API and orchestrator contain fingerprint checks. Current workflow tests inspected do not include a dedicated changed-plan regression case. | Guard exists; end-to-end execution behavior unverified. |
| Idempotent execution/retry | No execution endpoint or job service consumes the database idempotency key. | Not implemented or tested. |
| Provider precondition failure, write timeout, uncertain result, partial failure | No write path exists. | Not applicable to current dry-run; not implemented or tested. |
| Pre-change snapshot, rollback, post-change verification, rescan | Recovery code supports normalized read-only snapshots and human review/external-outcome recording, but no execution integration or corresponding tests are present in the current backend test suite. | Not end-to-end tested; no rollback or rescan executed. |
| Signed-in UI and MySQL-persisted approval | Local MySQL/OIDC/bridge settings are missing. | Blocked; not verified. |

## Safe work that can proceed while Part 1 is blocked

The following work can be developed and tested offline with SQLite and fake clients, while all real-provider writes remain impossible:

- Define versioned, provider-specific action IDs and strict request/response schemas; reject unknown actions and parameters.
- Build an adapter that loads persisted approval/validation rows, checks owner, independent reviewer, expiry, current status, and exact plan fingerprint server-side.
- Implement durable job/state-transition and idempotency behavior against SQLite test fixtures, including duplicate submissions, concurrent attempts, restart recovery, and audit events.
- Add fake-client tests for action handlers, preconditions, timeout/uncertain outcomes, partial multi-step failures, verification, and rollback-review transitions.
- Add status-only UI scaffolding that cannot submit a real provider mutation.

These are not complete in this report. Actual provider write handlers, write-capable credentials, execution feature activation, live destructive testing, and production readiness remain gated on Part 1 verification plus a reviewed least-privilege action matrix and operational rollback/verification plan.

## Files changed for this assessment

- Added this report.
- Corrected stale OIDC test-result statements in `docs/SPIDY_PART1_LIVE_VERIFICATION_REPORT.md` to reflect the fixed import adapter and current offline test results.
- No application source, provider connector, environment file, database schema, or migration was changed.
- Existing dirty worktree changes were preserved. Nothing was staged, committed, pushed, reset, or cleaned.

**Final status: BLOCKED_BY_PART1** — Part 1's database-backed authenticated workflow and live OIDC/bridge configuration are still unverified, and every provider execution method is deliberately disabled.
