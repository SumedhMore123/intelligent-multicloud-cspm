# SPIDY Isolated Python Environment Preparation Report

Date: 2026-12-07  
Branch: `fix/rag-compliant-findings`

## Result

**READY_FOR_ENVIRONMENT_CREATION** — the repository already has two isolated Python 3.12.10 environments. VS Code/Pylance selects the repository-root `.venv`, which has `joserfc` 1.8.0 installed. The FastAPI backend has its documented separate `spidy_backend/.venv`, which does not include `joserfc`. No environment was created or modified and no package was installed or upgraded during this inspection.

The recent OIDC test-collection failure used the global `python` command, not the existing root `.venv`. Collection was not rerun as part of this inspection.

## Current Python environment findings

| Environment | Observed state | Intended use |
|---|---|---|
| Terminal `python` | `C:\Users\Asus\AppData\Local\Programs\Python\Python312\python.exe`, Python 3.12.10; no virtual environment active in this terminal. | Not the recommended interpreter for project tests. |
| VS Code/Pylance selection | `C:\Users\Asus\intelligent-multicloud-cspm\.venv\Scripts\python.exe`, Python 3.12.10. It contains `joserfc` 1.8.0 and `pytest`. | Root `backend/` OIDC tests and the legacy dashboard/backend environment. |
| FastAPI environment | `spidy_backend\.venv\Scripts\python.exe`, Python 3.12.10. It contains the declared FastAPI/SQLAlchemy stack and `pytest`; it does not contain `joserfc`. | FastAPI service and `spidy_backend/tests`, as documented in `spidy_backend/README.md`. |

Both project environments have `include-system-site-packages = false`. Other checked conventional locations (`backend/.venv`, root `venv`, `backend/venv`, `spidy_backend/venv`) do not exist. A system-level Python 3.14 and an external Anaconda interpreter are discoverable, but neither is selected for this workspace. The repository CI workflow specifies Python **3.12**.

## Dependency file inventory

### Active project dependency files

| File | Scope / observations |
|---|---|
| `requirements.txt` | Root scanners and legacy backend ecosystem. Declares AWS, Azure and Google provider SDKs, `pytest`, and `joserfc`. |
| `spidy_backend/requirements.txt` | Dedicated FastAPI backend. Pins FastAPI, Starlette, Pydantic, SQLAlchemy, MySQL driver, Alembic, test/runtime dependencies and model libraries. It does not declare `joserfc`. |

No `pyproject.toml`, `setup.cfg`, `setup.py`, `Pipfile`, Poetry/uv lockfile, `environment.yml`, or `environment.yaml` was found in the repository. No `backend/requirements.txt` exists.

The other discovered requirements files are archived handoff deliverables, not the active root or FastAPI manifests:

- `SPIDY_AI_Incident_Management_System/00_AIML_HANDOFF/extracted/SPIDY_AIML_Backend_Handoff/spidy_part3_3/requirements_part3_3.txt`
- `SPIDY_AI_Incident_Management_System/00_AIML_HANDOFF/extracted/SPIDY_AIML_Backend_Handoff/spidy_part3_complete/requirements_part3_completion.txt`
- `SPIDY_AI_Incident_Management_System/00_AIML_HANDOFF/extracted/SPIDY_AIML_Backend_Handoff/Spidy_Part5_4/Spidy_Part5_4_GCP_Connector/requirements_part5_4.txt`
- `SPIDY_AI_Incident_Management_System/00_AIML_HANDOFF/extracted/SPIDY_AIML_Backend_Handoff/Spidy_Part6_6/Spidy_Part6_6_Final_System_Validation/requirements_part6_1.txt`
- `SPIDY_AI_Incident_Management_System/00_AIML_HANDOFF/extracted/SPIDY_AIML_Backend_Handoff/Spidy_Part6_1_No_Restart/Spidy_Part6_1_End_to_End_Integration/requirements_part6_1.txt`
- `SPIDY_AI_Incident_Management_System/00_AIML_HANDOFF/extracted/SPIDY_AIML_Backend_Handoff/Spidy_Part6_2_Extracted/Spidy_Part6_2_Scenario_Based_Testing_Package/Spidy_Part6_1_End_to_End_Integration/requirements_part6_1.txt`
- `SPIDY_AI_Incident_Management_System/00_AIML_HANDOFF/extracted/SPIDY_AIML_Backend_Handoff/Spidy_Part6_3/Spidy_Part6_3_Adversarial_Security_Testing/requirements_part6_1.txt`
- `SPIDY_AI_Incident_Management_System/00_AIML_HANDOFF/extracted/SPIDY_AIML_Backend_Handoff/Spidy_Part6_4/Spidy_Part6_4_Reliability_Testing/requirements_part6_1.txt`
- `SPIDY_AI_Incident_Management_System/00_AIML_HANDOFF/extracted/SPIDY_AIML_Backend_Handoff/Spidy_Part6_2/Spidy_Part6_2_Scenario_Based_Testing_Package/Spidy_Part6_1_End_to_End_Integration/requirements_part6_1.txt`
- `SPIDY_AI_Incident_Management_System/00_AIML_HANDOFF/extracted/SPIDY_AIML_Backend_Handoff/Spidy_Part6_5/Spidy_Part6_5_Performance_Evaluation/requirements_part6_1.txt`

### `joserfc`

- Exact active declaration: `joserfc` on line 7 of the root `requirements.txt`.
- Version constraint: **none**; pip will resolve an available version rather than a repository-pinned version.
- `backend/auth.py` and `backend/tests/test_auth.py` import `joserfc`.
- The existing root `.venv` reports `joserfc` **1.8.0**. This was inspected, not installed during this task.
- `spidy_backend/requirements.txt` does not declare `joserfc`; the FastAPI service uses a separate bridge verifier and its documented environment does not need the legacy OIDC library for its own tests.

## Backend environment mapping and duplication

- The existing legacy dashboard/backend and OIDC test code live under root `backend/`. Their dependency is declared in the root `requirements.txt`, and the repository-root `.venv` is the VS Code-selected environment. Use that interpreter explicitly for OIDC tests rather than bare `python`.
- The FastAPI backend is explicitly documented to use `spidy_backend/.venv` plus `spidy_backend/requirements.txt` for running the service and its tests.
- `pytest` is declared in both active files: unpinned in root requirements and pinned as `pytest==9.0.2` for FastAPI. This is a duplicate declaration with different pinning policy, not a direct version conflict when the two environments stay separate.
- `joserfc` exists only in the root requirements. Installing the root requirements into the FastAPI venv would mix the two dependency scopes without solving a FastAPI requirement. Do not combine the manifests into one environment.
- There is no dedicated `backend/requirements.txt` or OIDC-test requirements file. No dependency manifest was changed or proposed as an applied change.

## Environment configuration inventory

Present example files:

- `.env.example` — root/Docker and legacy OIDC example values.
- `spidy_backend/.env.example` — FastAPI configuration example.
- `spidy_frontend/.env.example` — frontend API base URL example.

No actual `.env`, `backend/.env`, `spidy_backend/.env`, or `spidy_frontend/.env` file was present during inspection. Do not copy placeholder credentials into a real configuration file.

## Git ignore verification

`.gitignore` excludes virtual environments using `.venv/` and `venv/`, and excludes local configuration with `.env` and `.env.*` while allowing the example templates. `git check-ignore --no-index` matched both root and nested virtual-environment metadata files and the root/FastAPI `.env` paths to those ignore rules. Existing and future local environments/configuration files should therefore remain untracked under these patterns.

## Recommended location and commands

**Do not create another environment for the current checkout:** both intended environments already exist.

- Use the existing root `.venv` for `backend/` OIDC tests and legacy backend dependencies. It already has the required `joserfc` and `pytest`.
- Use the existing `spidy_backend/.venv` for the FastAPI application and its tests. Its README specifies that environment and requirements file.
- Avoid using global `python`; it resolves to Python 3.12.10 and does not have `joserfc`.

For a fresh checkout only, the repository’s documented Python 3.12 environment layout can be recreated with the following PowerShell commands. These are recommendations only and **were not run**:

```powershell
# Root legacy backend / scanner environment
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r .\requirements.txt

# Separate FastAPI environment
py -3.12 -m venv .\spidy_backend\.venv
.\spidy_backend\.venv\Scripts\python.exe -m pip install -r .\spidy_backend\requirements.txt
```

Use the **complete root requirements file only in the root environment** when setting up the root backend/scanner project, since it includes provider SDKs in addition to the OIDC/test dependencies. Use the dedicated FastAPI requirements file only in `spidy_backend/.venv`. Do not install either manifest in the other environment.

For OIDC test collection in the current checkout, the appropriate explicit interpreter command is:

```powershell
.\.venv\Scripts\python.exe -m pytest --collect-only -q -p no:cacheprovider backend\tests\test_auth.py
```

That command is provided for later use; it was **not run** in this inspection. No package installation is required merely to make `joserfc` available to this root environment based on current inspection, but dependency changes remain outside this task.

## Risks and caveats

1. Running bare `python` or `pip` uses the global interpreter in the current terminal, which differs from the VS Code-selected root `.venv`; this caused the earlier `joserfc` import failure.
2. The root `joserfc` declaration is unpinned. The existing root venv currently has version 1.8.0, but a fresh install could resolve a different compatible release.
3. Keep the two backend environments separate. The FastAPI manifest pins a distinct ASGI/SQLAlchemy stack, while the root manifest describes scanner/cloud-provider dependencies.
4. No OIDC collection, FastAPI test suite, dependency installation, environment creation, database operation, migration, or cloud action was performed for this report.

## Final status

**READY_FOR_ENVIRONMENT_CREATION** — Python 3.12 is the repository CI target, ignore rules cover local environments, and the environment split is clear. In this checkout, both isolated environments already exist, so use them rather than creating replacements.
