# SPIDY Part 6.2 — Scenario-Based Functional, Adversarial and Failure-Mode Testing

## Package
This ZIP reuses the exact Part 6.1 package's Part 3/4/5 modules, model artifacts,
sample inputs and remediation KB, then adds:
- `spidy_part6_2_scenarios.py` — scenario test suite
- `run_part6_2_isolated.py` — fresh-process runner to avoid the notebook kernel's
  already-imported scikit-learn version
- `tests/` and `data/` inherited from the tested Part 6.1 package

## Scenarios
The runner tests CSPM/IAM schema handling, non-compliant and compliant cases,
RAG retrieval and compliant suppression, prompt-injection boundary, missing
network CIDR, unresolved clarification, production exclusion, safety validation,
approval/rejection, unauthorized reviewer, missing approval, read-only
execution guards, and snapshot/secret/audit behavior.

## Colab
Open `SPIDY_Part6_2_Scenario_Based_Testing.ipynb` and run the six cells in order.
Upload exactly `Spidy_Part6_2_Scenario_Based_Testing.zip` if prompted.

The notebook launches the scenario suite in a child Python process. It does not
restart the active Colab kernel. Child processes use scikit-learn 1.8.0, matching
the serialized model artifacts.

## Important boundaries
All scenarios use synthetic fixtures, mock connectors and a deterministic fake
LLM. No live provider account or live LLM API is called. No cloud changes or
rollbacks are executed. Model outputs are advisory and not proof of detection
accuracy against independently labelled real-world incidents.
