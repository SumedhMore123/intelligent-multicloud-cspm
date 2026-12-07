# Spidy — Remaining Part 4 code (4.5 and 4.6)

This package contains ONLY the remaining Part 4 components:
- `spidy_safety_policy.py`: static remediation safety and policy validation (Part 4.5)
- `spidy_approval_workflow.py`: persistent human approval workflow and audit chain (Part 4.6)
- `data/`: offline sample plan and comparison
- `test_part4_5_4_6.py`: offline tests

## Google Colab setup

Upload `Spidy_Part4_Remaining_4_5_4_6.zip` when prompted, then run:

```python
from pathlib import Path
from zipfile import ZipFile
from google.colab import files
import sys

ZIP_NAME = "Spidy_Part4_Remaining_4_5_4_6.zip"
uploaded = files.upload()
if ZIP_NAME not in uploaded:
    raise FileNotFoundError(f"Please upload {ZIP_NAME}")

DEST = Path("/content/Spidy_Part4_Remaining")
DEST.mkdir(parents=True, exist_ok=True)
with ZipFile(Path("/content") / ZIP_NAME) as zf:
    zf.extractall(DEST)

CODE_DIR = DEST / "Spidy_Part4_Remaining"
if not (CODE_DIR / "spidy_safety_policy.py").exists():
    CODE_DIR = DEST
sys.path.insert(0, str(CODE_DIR))

from spidy_safety_policy import validate_remediation_plan
from spidy_approval_workflow import SpidyApprovalWorkflow
print("Part 4.5 and 4.6 modules imported.")
```

## Run sample validation

```python
import json
from pathlib import Path

plan = json.loads((CODE_DIR / "data/sample_plan.json").read_text())
comparison = json.loads((CODE_DIR / "data/sample_comparison.json").read_text())

validation = validate_remediation_plan(
    plan, comparison,
    policy={"approval_required": True, "max_availability_impact": 3},
    context={"preserve_availability": True}
)
print(json.dumps(validation, indent=2))
```

## Important integration note

To validate your live Part 4.3/4.4 outputs, pass the actual plan and comparison dictionaries to `validate_remediation_plan(plan, comparison, policy, context)`. The sample is only for an offline test. Review the upstream field names and map them explicitly.

An `ELIGIBLE_FOR_APPROVAL` validation result is NOT approval. Part 4.6 records a human reviewer decision. Even an `APPROVED_FOR_EXECUTION` status does not execute anything or turn `execution_allowed` to true. Part 5 must independently authenticate the operator, revalidate the plan and target state, and request execution authorization.

The workflow's `reviewer_id` and `reviewer_role` are recorded inputs, not authentication. In a deployed application, derive them from a trusted authenticated identity provider; do not trust values submitted directly by a client.
