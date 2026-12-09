# SPIDY – boto3 Installation Preflight (No Changes)

**Repository:** `C:\Users\Asus\intelligent-multicloud-cspm`  
**Branch:** `fix/rag-compliant-findings`  
**Mode:** Preflight / read-only only. `pip install --dry-run` was used; **no packages were installed, upgraded, or downgraded**. No source, requirements, or environment files modified. No AWS/Azure/GCP API calls. No migrations.

---

## 1. Verified Package Metadata (backend `.venv`)

Inspected `spidy_backend\.venv\Lib\site-packages\python_dateutil-4.0.0.dist-info\METADATA` (read-only).

| Field | Value |
|-------|-------|
| Name | python-dateutil |
| Version | 4.0.0 |
| Metadata-Version | 2.5 |
| Requires-Python | >= 3.11 |
| Requires-Dist | tzdata |
| License-Expression | BSD-3-Clause |
| Summary | Extensions to the standard Python datetime module |
| Backend Python | 3.12.10 (from `pyvenv.cfg`) |

### Distribution authenticity

The distribution directory contains the full standard pip-installed layout:
- `METADATA`, `INSTALLER`, `RECORD`, `WHEEL`, `licenses/`

**`INSTALLER` contents:** `pip` — confirms this is a genuine package installed via pip, not a manually dropped folder.

**Assessment:** python-dateutil 4.0.0 is a *genuine pip-installed distribution* (has METADATA/INSTALLER/RECORD/WHEEL and a hash-verified RECORD), but it is **unusual**: the public PyPI release stream's latest python-dateutil is `2.9.0.post0`. Version `4.0.0` with `Requires-Python >= 3.11` and classifiers up to Python 3.15 does not match the public PyPI release history. It is treated as an observed installed fact; its provenance (custom/internal build vs. public release) was not independently verified beyond the pip installer marker.

## 2. Exact pip Dry-Run Command and Result

**Command executed (read-only, `--dry-run` — nothing installed):**

```powershell
'C:\Users\Asus\intelligent-multicloud-cspm\spidy_backend\.venv\Scripts\python.exe' -m pip install boto3==1.44.19 --dry-run
```

**Dry-run result (verbatim summary):**

```
Collecting boto3==1.44.19
  Using cached boto3-1.44.19-py3-none-any.whl.metadata
Collecting botocore<1.45.0,>=1.44.19 (from boto3==1.44.19)
  Downloading botocore-1.44.20-py3-none-any.whl.metadata
Collecting jmespath<2.0.0,>=0.7.1 (from boto3==1.44.19)
  Using cached jmespath-1.1.0-py3-none-any.whl.metadata
Collecting s3transfer<0.20.0,>=0.19.0 (from boto3==1.44.19)
  Using cached s3transfer-0.19.3-py3-none-any.whl.metadata
Collecting python-dateutil<3.0.0,>=2.1 (from botocore<1.45.0,>=1.44.19->boto3==1.44.19)
  Using cached python_dateutil-2.9.0.post0-py2.py3-none-any.whl.metadata
Requirement already satisfied: urllib3!=2.2.0,<3,>=1.25.4 in ...spidy_backend\.venv\lib\site-packages (from botocore...) (2.8.0)
Collecting six>=1.5 (from python-dateutil<3.0.0,>=2.1->botocore...->boto3==1.44.19)
  Using cached six-1.17.0-py2.py3-none-any.whl.metadata
Using cached boto3-1.44.19-py3-none-any.whl
Downloading botocore-1.44.20-py3-none-any.whl (17.5 MB)
Using cached jmespath-1.1.0-py2.py3-none-any.whl
Using cached s3transfer-0.19.3-py2.py3-none-any.whl
Using cached python_dateutil-2.9.0.post0-py2.py3-none-any.whl
Using cached six-1.17.0-py2.py3-none-any.whl
Would install boto3-1.44.19 botocore-1.44.20 jmespath-1.1.0 python-dateutil-2.9.0.post0 s3transfer-0.19.3 six-1.17.0
```

Note: pip resolved `botocore` to `1.44.20` (the latest within boto3's `<1.45.0,>=1.44.19` constraint), not `1.44.19`. This is a minor deviation from pinning the root's exact botocore `1.44.19`.

## 3. Proposed Package Changes

| Package | Action | From → To | Reason |
|---------|--------|-----------|--------|
| boto3 | Install (new) | (absent) → 1.44.19 | Direct target |
| botocore | Install (new) | (absent) → 1.44.20 | boto3 requires `<1.45.0,>=1.44.19` |
| jmespath | Install (new) | (absent) → 1.1.0 | boto3 requires `<2.0.0,>=0.7.1` |
| s3transfer | Install (new) | (absent) → 0.19.3 | boto3 requires `<0.20.0,>=0.19.0` |
| six | Install (new) | (absent) → 1.17.0 | python-dateutil 2.9.0.post0 requires `>=1.5` |
| python-dateutil | **Downgrade** | 4.0.0 → 2.9.0.post0 | botocore requires `<3.0.0,>=2.1`; 4.0.0 violates `<3.0.0` |
| urllib3 | No change | 2.8.0 → 2.8.0 | Already satisfies botocore's `(!=2.2.0,<3,>=1.25.4)` |

**Summary:** 5 new installs (boto3, botocore, jmespath, s3transfer, six) + **1 downgrade** (python-dateutil 4.0.0 → 2.9.0.post0). No upgrades.

## 4. Effect on Existing Backend Dependencies

The dry-run dependency chain touches only:
`boto3 → botocore → {jmespath, python-dateutil, urllib3}` and `python-dateutil → six`.

The following existing backend packages were **not** mentioned in the resolution and are **not affected**:
- fastapi 0.141.1, starlette 1.10.0
- pydantic 2.13.5 / pydantic-core 2.46.5, pydantic-settings 2.16.2
- SQLAlchemy 2.1.6, alembic 1.18.4, PyMySQL 1.1.2
- pandas 2.3.3, numpy 2.5.5, scikit-learn 1.8.0
- uvicorn 0.54.0, httpx 0.28.1, google-genai 2.34.0, google-auth 2.63.3
- cryptography 51.0.1, pytest 9.0.2

### pandas cross-check
`pandas 2.3.3` requires `python-dateutil>=2.8.2` (no upper bound, from its METADATA). The proposed downgrade to `python-dateutil 2.9.0.post0` satisfies `>=2.8.2`, so pandas remains declared-compatible. Runtime impact (date parsing/tz handling) of the 4.0.0 → 2.9.0.post0 change was **not** tested.

## 5. Compatibility Risks

1. **Forced downgrade of python-dateutil (4.0.0 → 2.9.0.post0).** botocore requires `<3.0.0`; the installed 4.0.0 violates it. This is a behavioral change to an existing package. Runtime impact on pandas/other dateutil consumers was not tested.
2. **python-dateutil 4.0.0 is unusual.** Though genuinely pip-installed (`INSTALLER = pip`), version 4.0.0 does not match the public PyPI release stream (latest public is 2.9.0.post0). Its provenance was not independently verified beyond the pip marker.
3. **botocore resolves to 1.44.20, not 1.44.19.** boto3 1.44.19 allows `<1.45.0,>=1.44.19`, so pip picks the latest (1.44.20). This differs slightly from the root `.venv`'s pinned botocore 1.44.19. If exact parity with root is desired, pin `botocore==1.44.19` too.
4. **No unsatisfiable conflict.** The range `[2.8.2, 3.0.0)` satisfies both botocore (`<3.0.0`) and pandas (`>=2.8.2`).
5. **Dry-run contacted PyPI metadata** (to resolve botocore 1.44.20) but installed nothing. No AWS/Azure/GCP calls were made.

## 6. Recommended Next Action

### Safest installation command (backend `.venv`, NOT yet executed)

To match the root `.venv` exactly (boto3 1.44.19 + botocore 1.44.19), pin both:

```powershell
'C:\Users\Asus\intelligent-multicloud-cspm\spidy_backend\.venv\Scripts\python.exe' -m pip install boto3==1.44.19 botocore==1.44.19
```

If exact root parity is not required and the simpler single-pin is acceptable:

```powershell
'C:\Users\Asus\intelligent-multicloud-cspm\spidy_backend\.venv\Scripts\python.exe' -m pip install boto3==1.44.19
```

**This command has NOT been executed.** Execute only after reviewing the risks above, and be prepared for the python-dateutil downgrade (4.0.0 → 2.9.0.post0) and five new package installs. Consider a post-install import check (`import boto3; import botocore`) without running any scanner that could contact AWS.

## Final Verification (read-only)

Finish with `git status --short` and `git diff --check` (no changes made by this preflight).
