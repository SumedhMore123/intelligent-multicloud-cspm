# SPIDY AI/ML Functional Verification Report

**Verification date:** 2026-12-08  
**Scope:** Repository source, archived handoff assets, active backend model artifacts, offline inference, and API/test integration.  
**Safety boundary:** No dependency installation, model training, artifact changes, cloud calls, or external LLM/API calls were performed.

## Executive result

The active backend loads four serialized scikit-learn models and returns real CSPM, category, risk, and IAM predictions. Offline TF-IDF retrieval also returns real results from the 360-record remediation corpus. Focused API/workflow tests passed.

This verifies execution, **not production effectiveness**: the model metadata states that the classifier labels and risk target are synthetic/scenario-defined. The supervised-model training source is not present in the repository, so the reported training metrics and data-generation process could not be independently reproduced.

The repository also contains an older duplicate set of four model artifacts. All four fail to load in the project virtual environment with `AttributeError: Can't get attribute '_RemainderColsList'`. They are not the artifacts loaded by the active backend registry.

## Component status

| Component | Algorithm | Model loads | Inference | API integration | Status |
|---|---|---|---|---|---|
| CSPM binary classification | `LogisticRegression` in a scikit-learn pipeline; numeric/categorical/text preprocessing | Active artifact loads with scikit-learn 1.8.0. Older archived duplicate fails; see artifact findings. | **Passed.** Synthetic public S3 bucket → `misconfigured`, probability `1.0`, threshold `0.05`. | `POST /api/v1/aiml/predict/cspm`, `/analyze`, and persisted finding analysis. | **WORKING** |
| CSPM category classification | `LogisticRegression` in a pipeline sharing the CSPM feature frame | Active artifact loads with scikit-learn 1.8.0. Older archived duplicate fails. | **Passed.** Same input → `STORAGE`, confidence `0.8509`; probability vector shape `(1, 13)`. | Returned by CSPM analyze endpoints and persisted finding analysis. | **WORKING** |
| Contextual risk scoring | `RandomForestRegressor` in a numeric/categorical preprocessing pipeline | Active artifact loads with scikit-learn 1.8.0. Older archived duplicate fails. | **Passed.** Same input → synthetic score `87.61` on the `0–100` benchmark scale; no probability output. | `POST /api/v1/aiml/assess-risk`, `/analyze`, persisted finding analysis, and incident analysis of a linked finding. | **WORKING** |
| IAM misconfiguration classification | `LogisticRegression` in a numeric/categorical preprocessing pipeline | Active artifact loads with scikit-learn 1.8.0. Older archived duplicate fails. | **Passed** with 21 engineered IAM features → `misconfigured`, probability `1.0`, threshold approximately `0.33`. | `POST /api/v1/aiml/predict/iam`; persisted finding analysis can also invoke it when a validated IAM profile is supplied. | **WORKING** |
| Remediation retrieval (RAG) | Offline `TfidfVectorizer` + cosine similarity; not a generative model | Active runtime builds an in-memory index from 360 records. Archived TF-IDF index artifacts also load (one has only 1 record; another has 360). | **Passed.** Public S3 sample retrieved `IGKB-0026`, `IGKB-0021`, and `IGKB-0024`; top similarity `0.1965`. Similarity is not probability. | `POST /api/v1/aiml/retrieve-remediation`, `/analyze`, remediation preview, explain/assistant workflows (where enabled). | **WORKING** |
| Intent/NLP classification | Deterministic ordered regular-expression rules and conversation-context mapping; **not ML/NLP model inference** | No model artifact; Python implementation runs. | **Passed.** Built-in offline checks reported 8 passed groups (including 9 intent examples); never authorizes execution. | Used by assistant chat and remediation comparison logic. | **WORKING** |
| Remediation recommendation intelligence | Hand-authored category templates and heuristic comparison/scoring; not a trained recommender | No model artifact. | **Partially works.** The offline proposal path returns alternatives; the integration test verifies alternatives and approval gates. Recommendations are curated/heuristic, not learned. | `POST /api/v1/aiml/remediation/propose`, analyze, and persisted remediation-preview workflows. | **PARTIALLY WORKING** |
| Incident classification | No incident-specific classifier or incident-level aggregation model found | Not applicable. | No incident classification inference. The current incident analyze route analyzes only the first linked finding using the ordinary finding models. | `/incidents/{incident_id}/analyze` exists, but it does not classify an incident as a whole. | **NOT IMPLEMENTED** |
| Anomaly detection | No anomaly detector/model found (no Isolation Forest, LOF, One-Class SVM, or equivalent implementation found) | Not applicable. | Not implemented. | No anomaly-specific inference endpoint/workflow found. | **NOT IMPLEMENTED** |
| Threat detection model | No dedicated ML threat detector found. Scanner/rule findings are not an ML threat model. | Not applicable. | Not implemented as an AI/ML component. | No threat-model inference endpoint/workflow found. | **NOT IMPLEMENTED** |
| LLM generation / explanation | Gemini client and generation bridge; not a local model. OpenAI adapter code exists in handoff modules, but the active registry only configures Gemini. | `google-genai 2.34.0` is installed. No provider request was made. OpenAI SDK is not installed. | **Blocked from live verification by the no-external-call requirement.** Tests use a fake generation client; they do not prove live provider generation. | Assistant chat and finding-explanation routes use the bridge when configured. Without a configured key, no generated answer is claimed. | **BLOCKED** |

### Totals

Counts are unique functional components, not duplicate copies of model files:

- **Total components discovered:** 11
- **Working:** 6
- **Partially working:** 1
- **Not working:** 0
- **Blocked:** 1
- **Not implemented:** 3

## Model files, algorithms, and input contracts

Active model directory: `spidy_backend/app/aiml/handoff/trained_models/`. It contains all four model files plus `model_metadata.json`; the active metadata declares scikit-learn `1.8.0`, matching the project virtual environment and `spidy_backend/requirements.txt`.

The active model pipeline schemas below are the actual `feature_names_in_` order read from the deserialized estimators. Input JSON field order is not relied on; the wrapper constructs data frames in this saved order.

### CSPM binary and category classifiers

Both use the same 15-column model frame, in order:

1. `provider`
2. `service`
3. `resource_type`
4. `public_access`
5. `internet_accessible`
6. `encryption_enabled`
7. `logging_enabled`
8. `mfa_enforced`
9. `least_privilege_enforced`
10. `sensitive_data_present`
11. `production_environment`
12. `exploitability_1_to_5`
13. `asset_criticality_1_to_5`
14. `attack_path_reachable`
15. `text_blob`

`text_blob` is assembled in this order from `finding_title`, `finding_description`, and `observed_pattern`. The fitted preprocessing contains median-imputed and scaled numeric fields, most-frequent-imputed and one-hot-encoded categoricals (`handle_unknown="ignore"`), and a fitted `TfidfVectorizer`. The binary classifier uses positive-class threshold `0.05`; the category model has 13 classes and uses its maximum-probability class.

### Contextual risk regressor

The 16 ordered features are:

`provider`, `service`, `resource_type`, `finding_category`, `internet_facing`, `public_access`, `exploitability_1_to_5`, `privilege_level`, `data_sensitivity_1_to_5`, `asset_criticality_1_to_5`, `attack_path_reachable`, `production_environment`, `encryption_enabled`, `logging_enabled`, `mfa_enforced`, `backup_enabled`.

The fitted pipeline median-imputes and scales numeric inputs, and most-frequent-imputes/one-hot-encodes categorical inputs. `predict()` returns a scalar score, clipped by the wrapper to `[0, 100]`. It does **not** implement `predict_proba`; the score is explicitly a synthetic benchmark target, not a probability of compromise.

### IAM classifier

The 21 ordered features are:

`entity_type`, `environment`, `num_statements`, `num_allow`, `num_deny`, `has_wildcard_action`, `has_wildcard_resource`, `has_full_admin`, `has_public_principal`, `has_passrole_wildcard`, `priv_esc_action_count`, `has_mfa_condition`, `has_ip_condition`, `has_encryption_condition`, `num_conditions`, `uses_notaction`, `total_action_count`, `cross_account_trust`, `mfa_enabled`, `access_key_age_days`, `is_prod`.

Numeric values are median-imputed/scaled; `entity_type` and `environment` are most-frequent-imputed/one-hot-encoded. The wrapper requires `entity_type` and `environment`, and at least 15 of the 21 profile features before inference. The API accepts **pre-engineered features**; it does not convert an arbitrary raw IAM policy into this profile.

### Training and preprocessing source availability

`model_metadata.json` identifies the selected estimators, thresholds, input feature lists, and synthetic-data notice. Serialized pipelines provide inspectable fitted preprocessing and estimator details. The archived Part 6.5 file `spidy_part6_5_evaluation.py` evaluates saved models and held-out data; it is not the supervised-model trainer. Repository-wide searches found no source that constructs/fits these four supervised pipelines. Therefore:

- The algorithms and deployed preprocessing were verified from metadata and serialized pipeline contents.
- The original supervised training implementation, full preprocessing/training procedure, and metric reproduction are **not independently verifiable from checked-in source**.
- Metadata-reported metrics (including perfect CSPM test metrics) were not treated as independently reproduced evidence.
- Metadata itself states that classification labels and the risk target are synthetic/scenario-defined.

## Actual model load and inference evidence

### Runtime and installed dependencies

Executed using `spidy_backend/.venv/Scripts/python.exe`:

| Package/runtime | Observed |
|---|---|
| Python | 3.12.10 |
| scikit-learn | 1.8.0 |
| joblib | 1.6.0 |
| numpy | 2.5.5 |
| pandas | 2.3.3 |
| google-genai | 2.34.0 |
| sentence-transformers / faiss-cpu / OpenAI SDK | Not installed |

The missing semantic-embedding libraries do not prevent active retrieval: the registry explicitly builds the offline TF-IDF backend (`prefer_semantic=False`, `allow_tfidf_fallback=True`). The OpenAI SDK absence is relevant only to the optional OpenAI bridge; the active registry currently supports Gemini only.

### Valid synthetic inputs and outputs

Inputs were derived from the committed model metadata and actual pipeline schemas; no inferred or guessed feature names were added.

**CSPM/risk sample** (summary): provider `AWS`, service `S3`, resource type `AWS::S3::Bucket`; title “Public bucket without encryption”; description says public and unencrypted; `public_access=true`, `internet_accessible=true`, `encryption_enabled=false`, `sensitive_data_present=true`, `production_environment=true`, `exploitability_1_to_5=4`, `asset_criticality_1_to_5=4`, `attack_path_reachable=true`. Remaining supported optional risk/CSPM values were supplied as `null` or from the documented schema.

**IAM sample:** `entity_type=role`, `environment=production`; supplied all 21 ordered features, including `has_wildcard_action=true`, `has_wildcard_resource=true`, `has_full_admin=true`, `has_passrole_wildcard=true`, `mfa_enabled=false`, and `is_prod=true`.

Observed wrapper outputs:

```text
CSPM: status=misconfigured, is_misconfiguration=1,
      misconfiguration_probability=1.0, threshold=0.05,
      predicted_category=STORAGE, category_confidence=0.8509
Risk: synthetic_risk_score=87.61, scale="0-100 synthetic benchmark scale"
IAM:  status=misconfigured, is_misconfiguration=1,
      misconfiguration_probability=1.0, threshold=0.32999999999999996
```

Observed direct estimator output shapes/dtypes on one input row:

| Estimator | `predict` shape / dtype | `predict_proba` shape / dtype |
|---|---|---|
| CSPM binary | `(1,)` / `int64`, value `[1]` | `(1, 2)` / `float64`, `[1.053973e-06, 0.999998946]` |
| CSPM category | `(1,)` / object, value `["STORAGE"]` | `(1, 13)` / `float64`, maximum `0.8508986` |
| Risk regressor | `(1,)` / `float64`, value `[87.611726...]` | Not supported |
| IAM classifier | `(1,)` / `int64`, value `[1]` | `(1, 2)` / `float64`, `[5.790035e-12, 0.999999999994]` |

### Invalid/missing input checks

The wrapper produced these explicit failures:

| Input | Observed result |
|---|---|
| Empty CSPM mapping `{}` | `ValueError: CSPM finding requires these fields: ['provider', 'service', 'resource_type']` |
| CSPM without `service` | `ValueError: CSPM finding requires these fields: ['service']` |
| Empty risk mapping `{}` | `ValueError: Risk prediction requires these fields: ['provider', 'service', 'resource_type']` |
| Empty IAM mapping `{}` | `ValueError: IAM profile prediction requires these fields: ['entity_type', 'environment']` |
| IAM profile with only 3 of 21 features | `ValueError: IAM prediction needs at least 15 of 21 model features; received 3...` |
| `None` or string instead of a mapping/Series/DataFrame | `TypeError: Input must be a dictionary, pandas Series, or one-row DataFrame.` |
| Two-row DataFrame | `ValueError: Pass exactly one row when using a DataFrame input.` |
| Empty retrieval query | `ValueError: query must be a non-empty string.` |

**Input-validation defect:** a nonnumeric value such as `"not-a-number"` in `exploitability_1_to_5` is coerced to `NaN` by `_clean_value()` and inference succeeds using the fitted imputer. The API Pydantic schema rejects out-of-range numeric values and unknown fields, but malformed values supplied directly to the wrapper can silently become missing data. Validate/reject malformed present values rather than silently coercing them.

### API/workflow integration

Executed API tests verified the active registry reports all four artifacts loaded, RAG is available with 360 records, and the no-key LLM status is reported honestly. Tests exercised the CSPM prediction, risk, IAM, analyze, retrieval, and proposal routes, including invalid feature and extra-field rejection. Persisted finding analysis calls the binary/category and risk models; IAM inference is conditional on a supplied engineered profile. The incident analyze route calls that same finding-analysis path for only the first linked finding.

## Archived artifact inventory and failures

A repository-wide artifact inventory found **42 serialized `.joblib` files and 10 unique content hashes**: two byte-distinct generations of the four supervised models (four active/current hashes plus four legacy hashes), and two archived TF-IDF index artifacts. Multiple handoff folders contain exact duplicate copies; those copies were grouped by SHA-256 rather than counted as separate model implementations.

The active model directory contains the current four artifacts. A distinct older set appears under `spidy_part3_3/trained_models/` and `spidy_part3_4/trained_models/` (same legacy hashes across the copies). Each of the four legacy files was loaded individually using the existing virtual environment; **all four failed**:

```text
AttributeError: Can't get attribute '_RemainderColsList'
on sklearn.compose._column_transformer
```

During attempted loading, scikit-learn also warned that serialized preprocessing estimators were created with scikit-learn `1.6.1`. The legacy `spidy_part3_3/trained_models/model_metadata.json` nevertheless declares `1.8.0`, so that metadata does not accurately describe the serialized objects. The active runtime uses the later artifact set, whose metadata and installed scikit-learn version match.

Both distinct archived TF-IDF indices loaded through `IntentGuardRAG.load()` and returned a result. The `spidy_part3_4/rag_index` copy contains only one indexed record; `spidy_part3_complete/rag_index` contains 360. Neither archived index is used by the active registry, which builds its index from the active knowledge-base JSONL.

The filename `contextual_risk_scorer.joblib` was **not found**. The actual artifact is `contextual_risk_regressor.joblib`.

## Commands executed

All commands below use the existing Windows virtual environment; no packages were installed.

```powershell
.\spidy_backend\.venv\Scripts\python.exe -m pytest `
  spidy_backend\tests\test_aiml_integration.py `
  spidy_backend\tests\test_phase3_finding_analysis.py `
  -q --disable-warnings --maxfail=1
# 29 passed, 2 warnings

.\spidy_backend\.venv\Scripts\python.exe -m pytest `
  spidy_backend\tests\test_phase4_llm_explanation.py `
  -q --disable-warnings --maxfail=1
# 4 passed, 2 warnings; generation uses a fake client, no provider request
```

The direct active-model execution used this PowerShell pattern:

```powershell
$python = '.\spidy_backend\.venv\Scripts\python.exe'
@'
import sys
from pathlib import Path
sys.path.insert(0, str(Path(r"spidy_backend").resolve()))
from app.aiml.handoff.intentguard_ml_engine import IntentGuardPredictor

p = IntentGuardPredictor(Path(r"spidy_backend\app\aiml\handoff\trained_models"))
finding = {
    "provider": "AWS", "service": "S3", "resource_type": "AWS::S3::Bucket",
    "finding_title": "Public bucket without encryption",
    "finding_description": "Bucket is publicly accessible and unencrypted",
    "observed_pattern": "public access enabled; encryption disabled",
    "public_access": True, "internet_accessible": True,
    "encryption_enabled": False, "sensitive_data_present": True,
    "production_environment": True, "exploitability_1_to_5": 4,
    "asset_criticality_1_to_5": 4, "attack_path_reachable": True,
    "finding_category": "DATA", "internet_facing": True,
    "privilege_level": "unknown", "data_sensitivity_1_to_5": 4,
}
print(p.predict_cspm_finding(finding))
print(p.predict_contextual_risk(finding, fallback_category="STORAGE"))
'@ | & $python -
```

Additional executed checks loaded each legacy model separately, loaded and queried both archived TF-IDF indexes, introspected all active pipeline feature names/preprocessing steps, queried the active 360-record RAG index, and executed `run_offline_checks()` for intent rules (`passed=8`, `failed=0`, `network_calls=0`).

## Exact fixes needed

1. **Remove or quarantine the stale archived model generation from any deployable model search path.** If it must remain loadable, re-export/rebuild it with the intended pinned scikit-learn version and ensure metadata records the actual serialization version. Do not rely on the current legacy `1.8.0` metadata: its estimators report `1.6.1` and fail loading under 1.8.0.
2. **Reject malformed numeric feature values in the wrapper.** `_clean_value()` currently turns invalid numeric strings into missing values. Add strict type/range validation before calling estimators, with tests for malformed numeric and boolean fields.
3. **Check in or otherwise version the supervised training source and data provenance.** This is necessary to reproduce feature engineering, train/validation splits, thresholds, and reported metrics. Validate the models on independent scanner findings and expert-reviewed IAM outcomes before claiming real-world detection quality.
4. **Clarify the IAM workflow contract.** Either build and validate the 21-feature IAM profile from raw policy/scanner data, or explicitly document that callers must supply already engineered features; normal finding analysis does not infer a profile automatically.
5. **Clarify recommendation behavior.** Label recommendation outputs as heuristic/template-based rather than ML-generated, or implement and evaluate an actual learned recommendation model. The current routes return candidates, but they are not model predictions.
6. **Implement incident-level classification/aggregation, anomaly detection, or ML threat detection only if those capabilities are required.** None is present today; the incident route is per-finding analysis, not an incident classifier.
7. **For live LLM verification, use a separately authorized environment with a configured provider.** No external generation was attempted here per instruction; mocked test success is not evidence of live provider behavior.

