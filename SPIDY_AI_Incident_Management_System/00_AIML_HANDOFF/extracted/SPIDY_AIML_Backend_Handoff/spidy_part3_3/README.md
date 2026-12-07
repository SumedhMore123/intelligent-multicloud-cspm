# Spidy Part 3.3 — ML Model Integration with the LLM

## Objective
Connect the four trained IntentGuard models to Spidy's Part 3.1 provider configuration and Part 3.2 prompt builder.

## Included files
- `spidy_ml_llm_bridge.py`: provider adapter + ML-to-LLM orchestration.
- `intentguard_ml_engine.py`: trained model loader and predictors.
- `spidy_prompt_engine.py`: system prompt and strict response contract.
- `spidy_llm_config.py`: Gemini/OpenAI API configuration from Part 3.1.
- `trained_models/`: four trained `.joblib` pipelines plus metadata and metrics.
- `Part_3_3_SPIDY_ML_Model_Integration.ipynb`: Colab notebook.

## Colab quick start
1. Download and open the notebook.
2. Run the dependency-install cell.
3. When prompted, upload `Spidy_Part3_3_ML_LLM_Package.zip`.
4. Run the package extraction and offline test cells.
5. Configure a Gemini or OpenAI key using Colab Secrets (recommended) or hidden `getpass` input.
6. Set `RUN_LIVE_LLM_TEST = True` in the optional live-test cell and execute it when ready.

Colab Secrets names:
- Gemini: `GEMINI_API_KEY`
- OpenAI: `OPENAI_API_KEY`

## Local usage
Keep this package extracted so the sibling `.py` files and `trained_models/` directory stay together.

```python
from intentguard_ml_engine import IntentGuardPredictor
from spidy_llm_config import set_provider_environment
from spidy_ml_llm_bridge import SpidyGenerationClient, SpidyMLLLMBridge

MODEL_DIR = "trained_models"
predictor = IntentGuardPredictor(MODEL_DIR)
# Configure provider credentials with environment variables first.
llm = SpidyGenerationClient.from_env()
spidy = SpidyMLLLMBridge(predictor, llm)

result = spidy.analyze_finding(
    user_message="Explain this issue and suggest a cautious next step.",
    finding={
        "provider": "AWS", "service": "EC2 / VPC",
        "resource_type": "Security Group",
        "finding_title": "SSH open to the internet",
        "finding_description": "Inbound TCP port 22 is allowed from 0.0.0.0/0.",
        "observed_pattern": "public SSH ingress",
        "public_access": 1, "internet_accessible": 1,
        "encryption_enabled": 1, "logging_enabled": 1,
        "mfa_enforced": 1, "least_privilege_enforced": 0,
        "sensitive_data_present": 0, "production_environment": 0,
        "exploitability_1_to_5": 4, "asset_criticality_1_to_5": 3,
        "attack_path_reachable": 0, "internet_facing": 1,
        "privilege_level": "standard", "data_sensitivity_1_to_5": 2,
        "backup_enabled": 1,
    },
)
```

## Important interface notes
- The CSPM classification + category models and risk regressor run through `IntentGuardPredictor.analyze_cloud_finding()`.
- The IAM model runs separately through `predict_iam_profile()` and expects a *pre-engineered IAM feature mapping* (at least 15 of 21 fields). Raw IAM JSON policy parsing is not included in this sub-part.
- Part 3.3 deliberately passes an empty retrieved-knowledge list. RAG-to-LLM context integration is Part 3.4.
- ML outputs remain in a separate `ml_predictions` object. The LLM cannot overwrite or relabel the actual model outputs.
- `synthetic_risk_score` is explicitly a score learned from the synthetic benchmark, not a calibrated real-world compromise probability.
- Every response is validated by the Part 3.2 response contract. The output always states `execution_status: not_executed`.
- No cloud SDK, cloud credential, or remediation executor is imported or called.

## Model compatibility
The supplied model metadata records scikit-learn version 1.8.0. The notebook pins that version before loading the serialized models. Do not casually upgrade scikit-learn after loading these artifacts.

## Dependencies
See `requirements_part3_3.txt`.
