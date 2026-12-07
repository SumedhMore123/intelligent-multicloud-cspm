# Spidy Part 5.5 — Multi-cloud Execution Orchestration (Dry-run only)

## Scope
- Route plans to the AWS/Azure/GCP connector registered via Part 5.1.
- Require Part 4.5 validation eligibility.
- Require Part 4.6 approval status and reviewer metadata.
- Verify exact approved-plan SHA-256 fingerprint.
- Verify the Part 4.4 recommended alternative is eligible.
- Re-read the exact target resource through the provider connector.
- Create a dry-run job with preflight statuses and a hash-linked audit trail.

## Safety boundary
This module does not make cloud changes. `execute()` always raises PermissionError.
The approval module records reviewer identity/role fields but those fields alone
are not authentication. A deployed app must derive reviewer identity from a trusted
identity provider. Any live execution belongs to a separately authorized future
implementation and must repeat preflight checks immediately before a change.

## Colab
Upload `Spidy_Part5_5_Execution_Orchestration.zip`, then run:

```python
from pathlib import Path
from zipfile import ZipFile
from google.colab import files
import sys

ZIP_NAME = "Spidy_Part5_5_Execution_Orchestration.zip"
uploaded = files.upload()
if ZIP_NAME not in uploaded:
    raise FileNotFoundError(f"Upload exactly {ZIP_NAME}")

DEST = Path("/content/Spidy_Part5_5")
DEST.mkdir(parents=True, exist_ok=True)
with ZipFile(Path("/content") / ZIP_NAME) as zf:
    zf.extractall(DEST)
CODE_DIR = DEST / "Spidy_Part5_5_Execution_Orchestration"
sys.path.insert(0, str(CODE_DIR))

from spidy_execution_orchestrator import SpidyExecutionOrchestrator
from spidy_cloud_connector_architecture import ConnectorPolicy, ConnectorRegistry
print("Part 5.5 module imported.")
```

Run offline test:
```python
import runpy
runpy.run_path(str(CODE_DIR / "test_part5_5.py"), run_name="__main__")
```

## Connecting real Part 4 objects
Pass the actual dictionaries produced by Part 4.3, Part 4.5, Part 4.4 and Part 4.6
to `prepare_dry_run(plan, validation_result, approval_request, comparison_result)`.
Expected Part 4.6 record: `status=APPROVED_FOR_EXECUTION`, `decision=approve`,
matching `validation_id`, the unchanged approved `plan`, `reviewed_by`,
`reviewer_role`, and `execution_allowed=False`, `execution_performed=False`.

The plan must contain provider, exact resource ID, and at least one step. The
registered connector must support `get_resource(resource_id)` and return that
exact resource. The current AWS/Azure/GCP connectors are read-only.
