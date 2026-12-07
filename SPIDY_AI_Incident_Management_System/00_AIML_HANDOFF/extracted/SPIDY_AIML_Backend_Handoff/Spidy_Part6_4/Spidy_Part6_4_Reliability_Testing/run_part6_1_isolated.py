from __future__ import annotations
import argparse, json, sys
from pathlib import Path

EXPECTED_SKLEARN = "1.8.0"

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--package-dir", required=True)
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--skip-provider-fake-tests", action="store_true")
    args = parser.parse_args()

    package_dir = Path(args.package_dir).resolve()
    output_dir = Path(args.output_dir).resolve()
    if not package_dir.is_dir():
        raise FileNotFoundError(f"Package directory not found: {package_dir}")

    # Fresh interpreter: this is not the notebook kernel's already-imported sklearn.
    import sklearn
    print("Fresh subprocess scikit-learn:", sklearn.__version__, flush=True)
    if sklearn.__version__ != EXPECTED_SKLEARN:
        raise RuntimeError(
            f"Fresh subprocess loaded scikit-learn {sklearn.__version__}, "
            f"expected {EXPECTED_SKLEARN}. Install it into this runtime and rerun."
        )

    required = [
        "spidy_part6_1_integration.py", "spidy_llm_config.py",
        "intentguard_ml_engine.py", "intentguard_rag_engine.py",
        "spidy_prompt_engine.py", "spidy_ml_llm_bridge.py",
        "spidy_rag_llm_bridge.py", "spidy_remediation_comparison.py",
        "spidy_safety_policy.py", "spidy_approval_workflow.py",
        "spidy_cloud_connector_architecture.py", "spidy_aws_connector.py",
        "spidy_azure_connector.py", "spidy_gcp_connector.py",
        "spidy_execution_orchestrator.py", "spidy_recovery_audit.py",
        "trained_models/cspm_binary_classifier.joblib",
        "trained_models/cspm_category_classifier.joblib",
        "trained_models/contextual_risk_regressor.joblib",
        "trained_models/iam_misconfiguration_classifier.joblib",
        "trained_models/model_metadata.json",
        "data/03_remediation_knowledge_base.jsonl",
        "tests/test_part5_2_aws.py", "tests/test_part5_3_azure.py",
        "tests/test_part5_4_gcp.py",
    ]
    missing = [item for item in required if not (package_dir / item).is_file()]
    if missing:
        raise FileNotFoundError(f"Part 6.1 package incomplete: {missing}")

    sys.path.insert(0, str(package_dir))
    from spidy_part6_1_integration import run_part6_1_suite
    report = run_part6_1_suite(
        package_dir=package_dir,
        output_dir=output_dir,
        run_provider_fake_tests=not args.skip_provider_fake_tests,
    )
    output_dir.mkdir(parents=True, exist_ok=True)
    report_path = output_dir / "SPIDY_Part6_1_Integration_Report.json"
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print("\n========== SPIDY PART 6.1 REPORT ==========", flush=True)
    print(json.dumps(report, indent=2, ensure_ascii=False), flush=True)
    print("\nREPORT_PATH=" + str(report_path), flush=True)
    if report.get("overall_status") != "PASS" or report.get("checks_failed") != 0:
        raise SystemExit(2)
    print("PASS: Part 6.1 offline integration suite completed.", flush=True)

if __name__ == "__main__":
    main()
