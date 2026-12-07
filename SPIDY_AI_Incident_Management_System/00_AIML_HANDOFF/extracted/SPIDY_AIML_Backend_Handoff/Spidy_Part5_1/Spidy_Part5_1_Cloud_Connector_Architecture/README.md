# Spidy Part 5.1 — Cloud Connector Architecture

## Scope
Common connector contracts for AWS, Azure and GCP, normalized resources/findings,
provider registry, read-only orchestration, mock adapters and a hash-linked audit log.

The included mock adapters are synthetic and do not contact cloud accounts.
No cloud SDKs or credentials are needed in Part 5.1. Provider SDK integration
is implemented in Parts 5.2–5.4.

## Colab
Upload `Spidy_Part5_1_Cloud_Connector_Architecture.zip`, then run:

```python
from pathlib import Path
from zipfile import ZipFile
from google.colab import files
import sys

ZIP_NAME = "Spidy_Part5_1_Cloud_Connector_Architecture.zip"
uploaded = files.upload()
if ZIP_NAME not in uploaded:
    raise FileNotFoundError(f"Upload exactly {ZIP_NAME}")

DEST = Path("/content/Spidy_Part5_1")
DEST.mkdir(parents=True, exist_ok=True)
with ZipFile(Path("/content") / ZIP_NAME) as zf:
    zf.extractall(DEST)

CODE_DIR = DEST / "Spidy_Part5_1_Cloud_Connector_Architecture"
sys.path.insert(0, str(CODE_DIR))

from spidy_cloud_connector_architecture import *
print("Part 5.1 loaded.")
```

Run offline tests:
```python
%run "$CODE_DIR/test_part5_1.py"
```

Part 5.1 is read-only. `execute_remediation` always raises PermissionError.
Part 5.1 does not authenticate or perform cloud modifications.
