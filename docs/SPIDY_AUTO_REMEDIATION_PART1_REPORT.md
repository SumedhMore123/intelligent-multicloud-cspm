# SPIDY Auto-remediation Part 1 Report

## Result

**PARTIALLY COMPLETED** — the owner-scoped remediation preview, safety validation, impact disclosure, approval lifecycle, audit recording, and non-execution controls are implemented and covered by offline tests. The Findings page and authenticated proxy are connected to those APIs. A signed-in, database-backed browser walkthrough could not be completed because the existing local database/OIDC configuration remains unavailable; no cloud connector was invoked.

## Architecture audit and dependency map

| Component | Existing implementation and connection | Status / verification |
|---|---|---|
| Findings tab | `Dashboard/code/findings.js` renders shared scanner findings and a details drawer. | Previously shared/static data only. It now loads owner-scoped persisted findings from `/aiml/findings`; shared findings remain a fallback and are explicitly unavailable for remediation when they lack a persisted identity. |
| Finding persistence and ownership | `SecurityFinding`, `CloudAccount`, and `CloudResource` in `spidy_backend/app/db/models/domain.py`; owner keys are checked by `finding_owner_key`. | Existing models reused; no schema changes. The workflow resolves signed OIDC identities to active SPIDY users for workflow operations and scopes normal users to their own resources. Admin access follows the existing Admin role. |
| ML analysis | `run_finding_analysis` in `spidy_backend/app/aiml/finding_analysis_service.py`. | Existing analysis service reused; no model training/artifact change. Synthetic tests stub inference to stay offline. |
| RAG retrieval | `registry.rag.retrieve_for_finding`. | Existing local RAG reused. The workflow requires a provider-matched record with a non-empty recommendation; compliant/unknown classification and missing evidence return no recommendation. |
| Remediation comparison | `compare_remediation_options` in `spidy_backend/app/aiml/remediation_service.py`. | Existing comparison engine reused. Its estimates are treated as template heuristics, not measured provider outcomes. |
| Safety policy | `validate_remediation_plan` in `spidy_backend/app/aiml/handoff/spidy_safety_policy.py`. | Existing policy is called before approval eligibility is reported; a non-eligible decision blocks approval requests. |
| Impact assessment | Generated in `_build_remediation_preview` in `spidy_backend/app/api/v1/aiml.py`. | Implemented as evidence-limited impact categories with a reason for each. Unsupported availability, downtime, risk reduction, dependencies, IAM/network diffs, cost, data integrity, and rollback claims remain `UNKNOWN` or explicitly heuristic. Human review is required. |
| Approval workflow | Existing `ApprovalRequest`, `ApprovalDecision`, `RemediationValidation`, and `AuditEvent` models plus the business workflow helpers in `spidy_backend/app/api/v1/business.py`. | Reused through owner-scoped preview/request/status/decision/cancel endpoints. Duplicate pending requests, self-approval, unauthorized decisions, rejection without a reason, stale plans, expiry, cancellation, and audit events are handled. |
| Provider connectors | Existing AWS, Azure, and GCP connector modules under `spidy_backend/app/aiml/handoff/`. | Present, but Part 1 does not perform provider actions or claim live provider connectivity. Connector preflight is deferred. |
| Execution orchestrator | `SpidyExecutionOrchestrator` in `spidy_backend/app/aiml/handoff/spidy_execution_orchestrator.py`. | Existing orchestrator is dry-run-only; its `execute` path refuses live execution. It is not invoked by this Part 1 preview. Approved items are labeled ready for the next stage, not remediated. |
| Recovery and verification | Existing recovery/audit components under `spidy_backend/app/aiml/handoff/`. | Not connected to Part 1 previews; provider-side recovery and post-change verification remain Part 2 work. Approval/audit history is recorded through the existing database audit helper. |

Flow now implemented:

`Persisted finding → ML classification → provider-filtered RAG record → remediation comparison → safety validation → impact preview → approval request/decision → execution readiness (not executed)`

## Implementation

- Added owner-scoped persisted finding listing and remediation preview/approval routes in `spidy_backend/app/api/v1/aiml.py`.
- Resolved signed OIDC bridge identities to existing active SPIDY users only for persisted workflow operations; existing general bridge authentication behavior remains unchanged.
- Compliant, unknown, or unclassified findings do not receive remediation records or approval eligibility. No matching provider-backed recommendation returns an explicit unavailable state.
- Impact fields carry reasons and disclose heuristic or unknown values instead of fabricated savings, downtime, or risk reduction.
- Reused the existing remediation, validation, approval, decision, and audit records. No schema or knowledge-base change was made.
- Added authenticated dashboard proxy path mappings in `backend/aiml_proxy.py` and `backend/server.py`.
- Added Findings drawer remediation controls, preview/impact display, approval request/status/decision controls, and unavailable/loading/error messaging in `Dashboard/code/findings.js` and `Dashboard/code/findings.css`.
- Approval responses always report `execution_status: not_executed` and `cloud_changes_performed: false`. No execution route is called.

## Synthetic verification scenarios

All data below is synthetic and served by offline test doubles; it is not a real cloud finding or provider change.

| Scenario | Input / classification | Retrieval and response evidence |
|---|---|---|
| Compliant | Synthetic persisted AWS finding; classifier status `compliant`. | Retrieval calls: `0`; API workflow status: `NOT_REQUIRED`; recommendation: `null`; results: `[]`; approval eligibility: `false`; execution: `not_executed`. |
| Misconfigured | Synthetic persisted AWS public-SSH finding; classifier status `misconfigured`. | RAG returned `SYNTHETIC-KB-AWS-001`; API includes the retrieved reference, recommendation, safety validation, and impact assessment; approval may be requested only when the policy returns `ELIGIBLE_FOR_APPROVAL`; execution remains `not_executed`. |
| Unknown / missing | Synthetic persisted finding; classifier status missing or unsupported. | RAG calls: `0`; recommendation: `null`; workflow status: `RECOMMENDATION_UNAVAILABLE`; approval eligibility: `false`. |

Approval lifecycle tests verified pending, approved, rejected (with reason), cancelled, and expired states; requester self-approval and outsider resource access were rejected. The tests confirmed zero execution jobs throughout.

## Files changed for this part

- `spidy_backend/app/api/v1/aiml.py`
- `backend/aiml_proxy.py`
- `backend/server.py`
- `Dashboard/code/findings.js`
- `Dashboard/code/findings.css`
- `spidy_backend/tests/test_remediation_workflow_api.py`
- `backend/tests/test_aiml_proxy_routes.py`

The worktree also contains the earlier RAG compliance and MySQL connectivity changes and their reports. Those prior changes were preserved; no files were staged, committed, or pushed.

## Validation executed

- `.\spidy_backend\.venv\Scripts\python.exe -m pytest -q -p no:cacheprovider spidy_backend\tests` — **74 passed**, 1 existing Starlette/httpx deprecation warning.
- `python -m pytest -q -p no:cacheprovider backend\tests\test_aiml_proxy_routes.py` — **2 passed**.
- `node --check .\Dashboard\code\findings.js` — **passed**.
- Pylance Python syntax checks for the changed API and workflow test — **no syntax errors**. Pylance’s selected environment could not resolve FastAPI/SQLAlchemy imports; runtime tests used the project virtual environment.
- `git diff --check` — **passed** (Git reported existing LF-to-CRLF conversion notices in earlier Part 1/2 files).
- Browser smoke check opened the Findings page and confirmed the 59-record shared dataset renders, including the 20-row page and details drawer. Because it was opened as a local `file:` page without the authenticated dashboard/API service, the owner-scoped API was unavailable; the UI correctly showed the explicit unavailable message and offered no remediation actions for unlinked static findings.
- No authenticated live MySQL workflow, OIDC-backed browser approval walkthrough, or cloud-provider operation was performed.

## Remaining limitations / Part 2 blockers

- Configure the existing local MySQL database and valid OIDC/bridge environment, then validate the browser flow against the signed-in dashboard and owner-scoped API.
- Persisted findings need to exist and have exact provider/resource identity; unlinked shared scanner findings intentionally do not get invented database IDs or workflow actions.
- Live connector availability, permissions, dependency state, operational impact, rollback, execution, and post-remediation verification are not established here. They remain deferred and must be independently checked in Part 2.
