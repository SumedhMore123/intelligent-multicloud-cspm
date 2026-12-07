# SPIDY Part 6.4 — Failure Handling and Reliability Testing

This package extends the Part 6.3 bundle and reuses the actual Part 3, Part 4 and
Part 5 implementation modules, trained model artifacts and sample datasets.

## Test coverage
- LLM settings validation, secret-safe configuration summaries.
- Bounded exponential retry behavior: transient success, exhaustion, permanent errors.
- LLM bridge timeout, connection failure, empty and malformed response handling.
- Empty RAG retrieval and RAG backend outage behavior.
- Missing model files and missing/corrupt JSONL data.
- Cloud connector outage, connector timeout and missing target resource.
- Expired approval and approval state reload.
- Repeated identical orchestration request behavior.
- Recovery snapshot reload, secret redaction, external failure record, audit corruption detection.

## Run in Colab without restarting the active kernel
Open `SPIDY_Part6_4_Failure_Handling_Reliability.ipynb`. Upload exactly
`Spidy_Part6_4_Failure_Handling_Reliability.zip` when requested, then run cells
in order. The notebook runs the suite in a fresh child Python process and expects
scikit-learn 1.8.0 for the serialized model environment; it does not restart the
active notebook kernel.

## Expected limitations/gaps
The tests deliberately report two known design gaps in the current components:
1. RAG backend exceptions propagate to the caller; there is no structured degraded-mode response.
2. Duplicate dry-run requests currently create separate jobs; there is no idempotency-key guard.
These are recorded explicitly in the JSON report rather than hidden as passing resilience controls.

## Safety boundary
All failures use synthetic fixtures and local mocks. No live LLM API or cloud provider
is contacted. No cloud changes or rollback actions are executed.
