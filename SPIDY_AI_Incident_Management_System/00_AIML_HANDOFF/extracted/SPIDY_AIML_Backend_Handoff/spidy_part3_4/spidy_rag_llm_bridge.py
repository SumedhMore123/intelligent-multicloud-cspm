"""Spidy Part 3.4 — RAG LLM Bridge"""
import json
from typing import Any, Mapping, Optional

class SpidyRAGLLMBridge:
    def __init__(self, rag_engine, llm_client, predictor, prompt_builder, default_top_k=5, max_knowledge_records=3):
        self.rag_engine = rag_engine
        self.llm_client = llm_client
        self.predictor = predictor
        self.prompt_builder = prompt_builder
        self.default_top_k = default_top_k
        self.max_knowledge_records = max_knowledge_records

    def analyze_finding(
        self,
        user_message: str,
        finding: Mapping[str, Any],
        user_constraints: Optional[Mapping[str, Any]] = None,
        make_llm_call: bool = True
    ) -> dict:
        # 1. Run local ML predictions
        ml_result = self.predictor.predict_cspm_finding(finding)
        risk_result = self.predictor.predict_contextual_risk(finding)

        ml_analysis = {
            "binary_status": ml_result["status"],
            "predicted_category": ml_result["predicted_category"],
            "risk_score": risk_result["synthetic_risk_score"],
            "risk_score_source": "synthetic model estimate; advisory only"
        }

        # 2. Run retrieval using Spidy RAG Engine
        retrieval_query = {
            "provider": finding.get("provider"),
            "predicted_category": ml_result["predicted_category"],
            "status": ml_result["status"],
            "finding_title": finding.get("finding_title", finding.get("issue", "")),
            "finding_description": finding.get("finding_description", finding.get("issue", "")),
        }

        retrieval_res = self.rag_engine.retrieve_for_finding(retrieval_query, top_k=self.default_top_k)
        retrieved_items = retrieval_res["results"][:self.max_knowledge_records]
        retrieved_ids = [item["kb_id"] for item in retrieved_items]

        # 3. Assemble Prompt
        bundle = self.prompt_builder.build(
            user_message=user_message,
            finding=finding,
            ml_analysis=ml_analysis,
            retrieved_knowledge=retrieved_items,
            user_constraints=user_constraints
        )

        if not make_llm_call:
            return {
                "prompt_ready": True,
                "llm_called": False,
                "rag_metadata": {
                    "retrieved_kb_ids": retrieved_ids,
                    "result_count": len(retrieved_items)
                }
            }

        # 4. Invoke LLM and Parse Response
        raw_response = self.llm_client.generate(
            system_prompt=bundle["system_instruction"],
            user_prompt=bundle["user_prompt"]
        )

        from spidy_prompt_engine import parse_json_response
        parsed_response = parse_json_response(raw_response)
        parsed_response["llm_success"] = True
        parsed_response["cloud_changes_performed"] = False
        parsed_response["rag_metadata"] = {
            "retrieved_kb_ids": retrieved_ids,
            "result_count": len(retrieved_items)
        }
        return parsed_response
