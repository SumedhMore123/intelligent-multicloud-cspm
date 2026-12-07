# Spidy Part 5.6 — Rollback and Audit Logging

## What this part does
- Captures a sanitized pre-change snapshot from the provider's read-only `get_resource`.
- Binds the snapshot to the Part 5.5 dry-run job and exact plan SHA-256 fingerprint.
- Redacts likely secret fields before persisting snapshots or audit details.
- Persists recovery records as JSON and hash-linked audit events as JSONL.
- Records success/failure results supplied by a separate authorized executor.
- Prepares a human-review rollback package using the stored snapshot and explicit rollback plan.

## Safety boundary
This module does not execute remediation or rollback. It only prepares records and
tracks externally supplied outcomes. A claimed external outcome must be verified
against trusted logs/evidence by the production backend. Hash chaining is tamper-evident,
not immutable; export audit events to WORM/immutable storage for production.

## Google Colab
Upload `Spidy_Part5_6_Rollback_Audit.zip`, then run:

```python
from pathlib import Path
from zipfile import ZipFile
from google.colab import files
import sys, json

ZIP_NAME = "Spidy_Part5_6_Rollback_Audit.zip"
uploaded = files.upload()
if ZIP_NAME not in uploaded:
    raise FileNotFoundError(f"Upload exactly {ZIP_NAME}")

DEST = Path("/content/Spidy_Part5_6")
DEST.mkdir(parents=True, exist_ok=True)
with ZipFile(Path("/content") / ZIP_NAME) as zf:
    zf.extractall(DEST)
CODE_DIR = DEST / "Spidy_Part5_6_Rollback_Audit"
sys.path.insert(0, str(CODE_DIR))

from spidy_recovery_audit import SpidyRecoveryAuditManager
from spidy_cloud_connector_architecture import ConnectorPolicy, ConnectorRegistry
print("Part 5.6 imported.")
```

Run offline tests:
```python
import runpy
runpy.run_path(str(CODE_DIR / "test_part5_6.py"), run_name="__main__")
```

## Real Part 5.5 hand-off
Pass:
- `dry_run_job`: output from Part 5.5 `prepare_dry_run`
- `plan`: exact same dictionary used when preparing/approving that job
- `connector`: registered provider connector implementing `connect()` and `get_resource()`

Then:
```python
manager = SpidyRecoveryAuditManager("/content/spidy_part5_6_state")
record = manager.prepare_recovery_record(dry_run_job, plan, connector)
print(record)
```

Only a Part 5.5 `DRY_RUN_READY` job with unchanged plan fingerprint is accepted.
The connector must report healthy and return the exact resource.

`record_external_execution_result` and `record_external_rollback_result` are
bookkeeping methods. They do not perform the action; production caller must
authenticate the operator and independently verify the evidence reference.
