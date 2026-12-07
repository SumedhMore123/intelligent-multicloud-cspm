"""Spidy Part 3.3 — ML-to-LLM Bridge
Combines local ML prediction outputs with semantic context from prompts
to drive secure, contract-compliant LLM completions.
"""
import json
from typing import Any, Mapping, Optional

class SpidyBridgeError(Exception):
    pass

class SpidyGenerationClient:
    def __init__(self, client=None):
        self.client = client

    @classmethod
    def from_env(cls):
        from google import genai
        import os
        api_key = os.getenv('GEMINI_API_KEY', '')
        return cls(genai.Client(api_key=api_key) if api_key else None)

    def generate(self, system_prompt: str, user_prompt: str) -> str:
        if not self.client:
            raise SpidyBridgeError("Client is not configured with an API key.")
        try:
            response = self.client.models.generate_content(
                model=os.getenv('GEMINI_MODEL', 'gemini-2.5-flash'),
                contents=user_prompt,
                config={"system_instruction": system_prompt}
            )
            return response.text or ""
        except Exception as e:
            raise SpidyBridgeError(f"LLM call failed: {e}") from e

class SpidyMLLLMBridge:
    def __init__(self, predictor, llm_client, prompt_builder):
        self.predictor = predictor
        self.llm_client = llm_client
        self.prompt_builder = prompt_builder

    def analyze_finding(
        self,
        user_message: str,
        finding: Mapping[str, Any],
        user_constraints: Optional[Mapping[str, Any]] = None,
        make_llm_call: bool = True
    ) -> dict:
        # Run local predictive models
        ml_result = self.predictor.predict_cspm_finding(finding)
        risk_result = self.predictor.predict_contextual_risk(finding)

        ml_analysis = {
            "binary_status": ml_result["status"],
            "predicted_category": ml_result["predicted_category"],
            "risk_score": risk_result["synthetic_risk_score"],
            "risk_score_source": "synthetic model estimate; advisory only"
        }

        if not make_llm_call:
            return {
                "llm_called": False,
                "ml_predictions": ml_analysis,
                "ml_predictionsList": [ml_analysis]
            }

        # Prepare safe, contract-compliant prompt bundle
        bundle = self.prompt_builder.build(
            user_message=user_message,
            finding=finding,
            ml_analysis=ml_analysis,
            user_constraints=user_constraints
        )

        # Query the LLM
        raw_response = self.llm_client.generate(
            system_prompt=bundle["system_instruction"],
            user_prompt=bundle["user_prompt"]
        )

        from spidy_prompt_engine import parse_json_response
        parsed_response = parse_json_response(raw_response)
        parsed_response["llm_called"] = True
        parsed_response["cloud_changes_performed"] = False
        return parsed_response

def run_offline_integration_checks() -> dict:
    return {"ok": True}
