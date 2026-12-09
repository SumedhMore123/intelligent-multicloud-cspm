# SPIDY – boto3 Dependency Compatibility Inspection Report

**Repository:** `C:\Users\Asus\intelligent-multicloud-cspm`  
**Branch:** `fix/rag-compliant-findings`  
**Inspection mode:** Read-only only. No packages installed, uninstalled, upgraded, or downgraded. No source code, requirements, or environment files modified. No cloud API calls performed. No scanner operations executed.

---

## 1. Inspection Summary

This report inspects the `boto3` dependency to determine the safest way to make the canonical AWS scanner importable in the `spidy_backend/.venv` virtual environment.

The canonical scanner consists of:
- `data_scanner/scanner.py` — thin wrapper that does `import_module("CDM Scanner.scanner").scan_buckets`
- `CDM Scanner/scanner.py` — imports `boto3` (via `CDM Scanner/aws_client.py:1`) and `from botocore.exceptions import ClientError, NoCredentialsError, ProfileNotFound`
- `spidy_backend/app/aiml/handoff/spidy_aws_connector.py:140` — backend AWS connector that does `import boto3` and `from botocore.config import Config` lazily inside `_get_session()`

Finding: **boto3 is not installed in `spidy_backend/.venv`**, so `import boto3` (and `from botocore.config import Config`) currently fails with `ModuleNotFoundError`. Installing `boto3` into the backend venv is required, but it is **not** a "missing packages only" operation: it also forces a downgrade of an existing package (`python-dateutil`), as detailed in Sections 5 and 6.

## 2. Root Environment

Source: read-only inspection of `C:\Users\Asus\intelligent-multicloud-cspm\.venv` (pyvenv.cfg and `pip list`).

- **Python version:** 3.12.10 (`pyvenv.cfg` `version = 3.12.10`; executable `C:\Users\Asus\AppData\Local\Programs\Python\Python312\python.exe`)
- **Virtual environment:** `.venv` at repo root, `include-system-site-packages = false`
- **Installed boto3 version:** `boto3 1.44.19` (verified via `pip list` and `boto3-1.44.19.dist-info/METADATA`)

### Relevant AWS dependency versions (root `.venv`)

| Package | Version | Source |
|---------|---------|--------|
| boto3 | 1.44.19 | pip list / dist-info METADATA |
| botocore | 1.44.19 | pip list / dist-info METADATA |
| s3transfer | 0.19.3 | pip list |
| jmespath | 1.1.0 | pip list |
| python-dateutil | 2.9.0.post0 | pip list |
| urllib3 | 2.8.0 | pip list |
| azure-identity | 1.27.1 | pip list |
| azure-mgmt-compute | 39.0.0 | pip list |
| azure-mgmt-network | 33.2.0 | pip list |
| google-cloud-compute | 1.59.0 | pip list |
| google-genai | 2.34.0 | pip list |
| google-auth | 2.63.3 | pip list |

boto3/botocore `Requires-Python: >= 3.10` (from METADATA), so Python 3.12.10 is supported.

## 3. Backend Environment

Source: read-only inspection of `C:\Users\Asus\intelligent-multicloud-cspm\spidy_backend\.venv` (pyvenv.cfg and `pip list`).

- **Python version:** 3.12.10 (`pyvenv.cfg` `version = 3.12.10`; same base Python as root)
- **Virtual environment:** `spidy_backend/.venv`, `include-system-site-packages = false`
- **Current boto3 status:** **NOT INSTALLED**. `boto3`, `botocore`, `s3transfer`, and `jmespath` are all absent from `pip list` and from `site-packages`.

### Relevant installed package versions (backend `.venv`)

| Package | Version | Notes |
|---------|---------|-------|
| boto3 | (not installed) | Absent |
| botocore | (not installed) | Absent |
| s3transfer | (not installed) | Absent |
| jmespath | (not installed) | Absent |
| python-dateutil | 4.0.0 | **Conflicts with botocore's `<3.0.0` requirement** (see Section 5) |
| urllib3 | 2.8.0 | Satisfies botocore's `(!=2.2.0,<3,>=1.25.4)` |
| fastapi | 0.141.1 | |
| starlette | 1.10.0 | |
| pydantic | 2.13.5 | |
| pydantic-settings | 2.16.2 | |
| python-dotenv | 1.2.4 | |
| uvicorn | 0.54.0 | |
| pytest | 9.0.2 | |
| httpx | 0.28.1 | |
| SQLAlchemy | 2.1.6 | |
| PyMySQL | 1.1.2 | |
| alembic | 1.18.4 | |
| scikit-learn | 1.8.0 | |
| pandas | 2.3.3 | Requires `python-dateutil>=2.8.2` (no upper bound) |
| numpy | 2.5.5 | |
| joblib | 1.6.0 | |
| google-genai | 2.34.0 | |
| google-auth | 2.63.3 | |
| cryptography | 51.0.1 | |

## 4. Project Dependency Constraints

### Files inspected

| File | Present? | boto3 declared? |
|------|----------|-----------------|
| `requirements.txt` (root) | Yes | Yes |
| `spidy_backend/requirements.txt` | Yes | No |
| `pyproject.toml` | No (not present anywhere in repo) | N/A |
| `setup.py` | No | N/A |
| `setup.cfg` | No | N/A |

Confirmed absent: no `pyproject.toml`, `setup.py`, or `setup.cfg` exists at repo root or under `spidy_backend/` (read-only path checks all returned `False`).

### Exact boto3 declarations and constraints

**Root `requirements.txt`** (full contents):
```
boto3
azure-identity
azure-mgmt-compute
azure-mgmt-network
google-cloud-compute
pytest
joserfc
```
- `boto3` is declared **unpinned** (no version specifier). No constraint beyond whatever pip resolves.

**`spidy_backend/requirements.txt`** (relevant lines):
- Does **not** declare `boto3`, `botocore`, `s3transfer`, or `jmespath` anywhere. (Full file inspected: fastapi, starlette, pydantic, pydantic-settings, python-dotenv, uvicorn, pytest, httpx, SQLAlchemy, PyMySQL, alembic, scikit-learn, pandas, numpy, joblib, google-genai.)

**Declared constraints from installed package metadata (root `.venv`, read-only):**

`boto3 1.44.19` (`boto3-1.44.19.dist-info/METADATA`):
- `Requires-Python: >= 3.10`
- `Requires-Dist: botocore (<1.45.0,>=1.44.19)`
- `Requires-Dist: jmespath (<2.0.0,>=0.7.1)`
- `Requires-Dist: s3transfer (<0.20.0,>=0.19.0)`

`botocore 1.44.19` (`botocore-1.44.19.dist-info/METADATA`):
- `Requires-Python: >= 3.10`
- Classifiers list Python 3.10, 3.11, 3.12, 3.13, 3.14
- `Requires-Dist: jmespath (<2.0.0,>=0.7.1)`
- `Requires-Dist: python-dateutil (<3.0.0,>=2.1)`
- `Requires-Dist: urllib3 (!=2.2.0,<3,>=1.25.4)`

## 5. Compatibility Analysis

### Python compatibility

- Root Python: 3.12.10. Backend Python: 3.12.10. (Both verified from `pyvenv.cfg`.)
- boto3 1.44.19 and botocore 1.44.19 both declare `Requires-Python: >= 3.10` and include a `Programming Language :: Python :: 3.12` classifier.
- **Conclusion (verified):** Python 3.12.10 is compatible with boto3 1.44.19 / botocore 1.44.19 in both environments.

### Dependency compatibility

Installing `boto3==1.44.19` into `spidy_backend/.venv` would transitively require:
- `botocore` in `[1.44.19, 1.45.0)` → resolves to `1.44.19` (matches root)
- `jmespath` in `[0.7.1, 2.0.0)` → not currently installed; would be a **new install**
- `s3transfer` in `[0.19.0, 0.20.0)` → not currently installed; would be a **new install**
- `python-dateutil` in `[2.1, 3.0.0)` via botocore → **conflicts with installed `python-dateutil 4.0.0`** (4.0.0 is not `< 3.0.0`)
- `urllib3` in `[1.25.4, 3) != 2.2.0` via botocore → installed `urllib3 2.8.0` satisfies this (no change needed)

Cross-check with backend dependents of python-dateutil:
- `pandas 2.3.3` requires `python-dateutil>=2.8.2` (no upper bound, from `pandas-2.3.3.dist-info/METADATA`). A downgrade to `2.9.0.post0` (the root's version, and the latest `<3.0.0`) still satisfies `>=2.8.2`. So pandas would remain compatible.
- No other installed backend package was found to declare a conflicting python-dateutil upper bound.

### Expected upgrades, downgrades, or conflicts

| Action | Package | From → To | Basis |
|--------|---------|-----------|-------|
| New install | boto3 | (absent) → 1.44.19 | Direct target |
| New install | botocore | (absent) → 1.44.19 | boto3 requires `[1.44.19, 1.45.0)` |
| New install | jmespath | (absent) → latest in `[0.7.1, 2.0.0)` | boto3/botocore require it |
| New install | s3transfer | (absent) → latest in `[0.19.0, 0.20.0)` | boto3 requires it |
| Downgrade | python-dateutil | 4.0.0 → latest in `[2.1, 3.0.0)` (e.g. 2.9.0.post0) | botocore requires `<3.0.0`; installed 4.0.0 violates it |
| No change | urllib3 | 2.8.0 (unchanged) | Already satisfies `(!=2.2.0,<3,>=1.25.4)` |
| No change | pandas | 2.3.3 (unchanged) | Requires `python-dateutil>=2.8.2`; satisfied by `<3.0.0` downgrade |

**Conclusion (verified):** Installing boto3 into the backend would **not** be "missing packages only." It would install four new packages (boto3, botocore, jmespath, s3transfer) **and downgrade** `python-dateutil` from 4.0.0 to a `<3.0.0` version. It would **not** require upgrades. Based on the declared metadata, there is **no unsatisfiable dependency conflict** (the range `[2.8.2, 3.0.0)` satisfies both botocore and pandas), but the forced downgrade of `python-dateutil` is a behavioral change to an existing package that should be acknowledged as a risk (Section 7).

Runtime behavioral impact of the python-dateutil downgrade (e.g., on pandas date parsing) was **not** tested and is marked unverified in Section 7.

## 6. Recommended Installation Command

### Exact command targeting `spidy_backend/.venv`

This command was **NOT executed** (read-only inspection only; confirmed in Section 6 and Final Status).

```powershell
& 'C:\Users\Asus\intelligent-multicloud-cspm\spidy_backend\.venv\Scripts\python.exe' -m pip install boto3==1.44.19
```

Equivalent, if the backend venv is already activated:
```powershell
python -m pip install boto3==1.44.19
```

### Explanation of the selected version

- **Pin `boto3==1.44.19`** (exact; unpinned is avoided).
- Reason 1 — reproducibility: `1.44.19` is the exact `boto3` version already installed and validated in the root `.venv` (the environment where the scanner runs). Pinning to it makes the backend match the root.
- Reason 2 — deterministic transitive resolution: `boto3` 1.44.19 requires `botocore <1.45.0,>=1.44.19`, so pinning boto3 to 1.44.19 deterministically pulls `botocore 1.44.19` (same as root), avoiding a newer botocore with potentially different requirements.
- Reason 3 — Python compatibility: boto3/botocore 1.44.19 require `>=3.10`; backend Python is 3.12.10.
- Reason 4 — minimal surprise: an unpinned `pip install boto3` would resolve to the latest published version, which could pull a newer botocore/s3transfer and change the upgrade/downgrade profile. Pinning keeps the change smallest and most predictable.

The command will install the missing `boto3`, `botocore`, `jmespath`, and `s3transfer` packages and downgrade `python-dateutil` from 4.0.0 to a `<3.0.0` version (e.g. 2.9.0.post0), per Section 5.

### Confirmation

**This command was NOT executed.** No installation, upgrade, or downgrade was performed. This report is a read-only recommendation only.

## 7. Risks and Limitations

- **Forced downgrade of `python-dateutil`:** botocore 1.44.19 requires `python-dateutil <3.0.0`; the backend has 4.0.0. Installing boto3 will downgrade it. While `pandas 2.3.3` (requires `python-dateutil>=2.8.2`, no upper bound) is declared-compatible with a `<3.0.0` version, runtime behavior (date parsing, tz handling) was **not** tested. Marked **unverified**.
- **`python-dateutil 4.0.0` provenance:** `python-dateutil 4.0.0` is installed in the backend (`python_dateutil-4.0.0.dist-info/METADATA`, `Requires-Python >=3.11`, requires `tzdata`). Whether this is a published PyPI release or a locally produced artifact was **not** independently verified; it is treated as an observed installed fact.
- **No pip dry-run performed:** The upgrade/downgrade/conflict conclusions are derived from installed package METADATA (`Requires-Dist`), not from an actual `pip install --dry-run` or resolver run. Marked **unverified** until executed by the operator.
- **Scanner execution not tested:** `import data_scanner.scanner` / `CDM Scanner.scanner` and `spidy_aws_connector.AwsReadOnlyConnector` were not imported or executed in the backend venv (would require boto3 and could trigger AWS credential resolution). Marked **unverified**.
- **No cloud operations:** No AWS/Azure/GCP API calls were made and none are recommended as part of this task. Credentials were not inspected or created.
- **Root `requirements.txt` is unpinned:** The root declares bare `boto3` with no version constraint, so there is no declared upper bound to enforce; the pin to 1.44.19 is a recommendation based on the installed root version, not a declared project constraint.
- **Other backend packages not exhaustively checked** for python-dateutil upper bounds beyond pandas; only pandas was confirmed (no upper bound). A full reverse-dependency scan was not performed.

## 8. Final Status

- Report created: `docs/SPIDY_BOTO3_COMPATIBILITY_REPORT.md` (this file).
- No packages were installed, uninstalled, upgraded, or downgraded in either `.venv`.
- No source code, tests, requirements files, dependency manifests, or environment files were modified.
- No cloud configuration, credentials, or API calls were involved.
- No scanner operations were executed.
- No git operations (commit/push/stash/reset/switch/clean/discard) were performed.
- Pre-existing worktree changes and untracked files were preserved untouched.

**Bottom line:** The safest read-only recommendation is to pin `boto3==1.44.19` (matching the root `.venv`) when installing into `spidy_backend/.venv`, understanding that this will also downgrade `python-dateutil` from 4.0.0 to a `<3.0.0` version. Execute the Section 6 command only after reviewing the Section 7 risks.
