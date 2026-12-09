# SPIDY Part 1 – RAG Compliance Fix Report

Date: 2026-12-07  
Branch: `fix/rag-compliant-findings` (based on `origin/main`, `4003955`)

## Summary

The stateless `POST /api/v1/aiml/analyze` path failed to pass the classifier's status to RAG. As a result, a compliant classification could retrieve remediation records. The API now normalizes classification status, passes it through to RAG for misconfigured findings, and skips retrieval and recommendations for compliant or unknown classifications.

## Root cause

`spidy_backend/app/api/v1/aiml.py::_analyze_finding` passed `predicted_category` to `retrieve_for_finding` but omitted `classification.status`. The RAG engine's existing compliant guard checks `status == "compliant"` (or a `"COMPLIANT"` category), so it could not recognize the compliant result. In addition, the comparison service could generate heuristic alternatives even when retrieval returned no evidence.

## Changes

- `spidy_backend/app/api/v1/aiml.py`
  - Normalize supported statuses to `compliant` or `misconfigured`; normalize non-compliant aliases to `misconfigured`.
  - Represent missing, null, unsupported, or unavailable status as `unknown` with an explanatory notice.
  - Skip retrieval for compliant and unknown classifications. Pass the normalized status into RAG for misconfigured findings.
  - Return explicit retrieval states: `not_needed` for compliant and `not_run` with `classification_unavailable` for unknown.
- `spidy_backend/app/aiml/remediation_service.py`
  - Return the existing comparison response shape with no alternatives for compliant or non-actionable classifications.
  - Keep the existing comparison and retrieval behavior for misconfigured findings.
- `spidy_backend/tests/test_aiml_integration.py`
  - Add API regression tests for compliant, misconfigured, non-compliant alias, missing/null/unknown/invalid status, and unavailable classification.
  - Verify authentication, the response structure, RAG call inputs, retrieved records, and absence of actionable alternatives.

No model artifacts, knowledge-base records, database schemas, Gemini settings, or cloud resources were changed. Tests use synthetic inputs, an authenticated in-memory SQLite test app, and the local RAG index.

## Regression test results

Before the fix, the new API regressions reproduced the defect:

```powershell
python -m pytest spidy_backend\tests\test_aiml_integration.py -k "stateless_analyze_compliant_finding_skips_retrieval_and_actions or stateless_analyze_passes_noncompliant_status_to_rag or stateless_analyze_unknown_classification_skips_retrieval_and_actions" -q
```

Result: **6 failed**. The compliant and unknown cases called RAG; the misconfigured case omitted status from the RAG input; non-compliant aliases were not normalized.

After the fix:

```powershell
.\spidy_backend\.venv\Scripts\python.exe -m pytest -q -p no:cacheprovider spidy_backend\tests\test_aiml_integration.py -k "stateless_analyze_compliant_finding_skips_retrieval_and_actions or stateless_analyze_passes_noncompliant_status_to_rag or stateless_analyze_unknown_classification_skips_retrieval_and_actions"
```

Result: **8 passed, 12 deselected**.

Full FastAPI backend suite:

```powershell
.\spidy_backend\.venv\Scripts\python.exe -m pytest -q -p no:cacheprovider spidy_backend\tests
```

Result: **60 passed**, with one existing Starlette `httpx` TestClient deprecation warning. The prior baseline was 52 passed; the total is now 60, including eight new parameterized regression cases. Finding-analysis, ML integration, AI Assistant backend, authentication, and ownership tests in this suite passed.

Legacy assistant proxy suite:

```powershell
.\.venv\Scripts\python.exe -m pytest -q -p no:cacheprovider backend\tests\test_ai_assistant.py
```

Result: **blocked during collection; no tests ran**. `backend/data_service.py:11` imports `data_scanner.scanner`, but that module is absent from the current checkout. Retrying with `backend` added to `PYTHONPATH` produced the same error. This legacy scanner issue is outside this fix and was left untouched. The earlier baseline reported three passes for this suite.

## API scenario evidence

Both scenarios used the synthetic finding: AWS EC2 security group “Public SSH,” ingress allows `0.0.0.0/0`. Requests were sent through the authenticated `/api/v1/aiml/analyze` endpoint. Results below were captured from the API response using the local RAG index.

| Scenario | Classification | RAG input / retrieval | API comparison |
|---|---|---|---|
| Compliant | `compliant` | HTTP 200; zero RAG calls; `retrieval.status=not_needed`; zero results and KB IDs | `not_needed`; zero alternatives |
| Misconfigured | `misconfigured` | HTTP 200; one RAG call with `status=misconfigured`; five records: `IGKB-0011`, `IGKB-0016`, `IGKB-0012`, `IGKB-0020`, `IGKB-0017` | `comparison_complete`; three advisory alternatives |

Retrieved KB entries are local curated templates, not verified official provider guidance. No cloud changes were performed.

## Before and after

| Case | Before | After |
|---|---|---|
| Compliant | RAG was called and returned remediation records | Retrieval is skipped; no records or alternatives are returned |
| Misconfigured | RAG input omitted classifier status | Normalized status is passed; local retrieval and comparison remain functional |
| Missing, null, unknown, invalid, or unavailable classification | Could retrieve records and generate alternatives | Status is explicitly `unknown`; retrieval is skipped and alternatives are empty |

## Remaining limitations

- The separate legacy proxy suite remains unverified because its missing `data_scanner.scanner` import prevents collection.
- This verification uses synthetic model output and local curated RAG fixtures; it does not demonstrate production accuracy or authoritative remediation.
- Gemini, live MySQL, and real cloud operations were not used or tested.

## Final status

**PARTIALLY FIXED** — the compliant-finding defect and requested status cases are fixed and verified by the focused tests and all 60 FastAPI backend tests. The legacy proxy suite is blocked by an unrelated missing scanner module.
