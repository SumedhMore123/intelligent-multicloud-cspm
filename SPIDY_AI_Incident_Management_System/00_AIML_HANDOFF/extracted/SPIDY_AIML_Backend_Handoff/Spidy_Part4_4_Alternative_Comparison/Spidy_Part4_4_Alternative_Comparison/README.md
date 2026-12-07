# Spidy Part 4.4 – Alternative Remediation Comparison

This package contains `spidy_remediation_comparison.py` and offline sample data.

## Colab setup
Upload `Spidy_Part4_4_Alternative_Comparison.zip`, then run:

```python
from pathlib import Path
from zipfile import ZipFile
from google.colab import files
import sys

uploaded = files.upload()
zip_name = "Spidy_Part4_4_Alternative_Comparison.zip"
if zip_name not in uploaded:
    raise FileNotFoundError(f"Upload exactly {zip_name}")

target = Path("/content/Spidy_Part4_4_Alternative_Comparison")
target.mkdir(parents=True, exist_ok=True)
with ZipFile(Path("/content") / zip_name) as zf:
    zf.extractall(target)
module_dir = target / "Spidy_Part4_4_Alternative_Comparison"
if not (module_dir / "spidy_remediation_comparison.py").exists():
    module_dir = target
sys.path.insert(0, str(module_dir))
from spidy_remediation_comparison import compare_remediation_alternatives
print("Part 4.4 module imported successfully")
```

Scores are estimates supplied by the caller. This package does not connect to cloud accounts,
inspect live resources, or execute remediation. Human review and explicit authorization remain required.
