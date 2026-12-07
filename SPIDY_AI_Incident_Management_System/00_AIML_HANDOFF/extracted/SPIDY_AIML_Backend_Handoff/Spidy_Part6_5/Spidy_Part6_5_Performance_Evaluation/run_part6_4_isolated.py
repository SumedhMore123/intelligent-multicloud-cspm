from __future__ import annotations
import argparse, json, sys
from pathlib import Path

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--package-dir", required=True)
    parser.add_argument("--output-dir", required=True)
    args = parser.parse_args()
    package_dir = Path(args.package_dir).resolve()
    output_dir = Path(args.output_dir).resolve()

    import sklearn
    print("Reliability-test subprocess scikit-learn:", sklearn.__version__, flush=True)
    if sklearn.__version__ != "1.8.0":
        raise RuntimeError(
            f"Expected scikit-learn 1.8.0; found {sklearn.__version__}. "
            "Install the pinned version for this Python interpreter. No notebook restart is needed."
        )

    required = [
        "spidy_part6_4_reliability.py",
        "spidy_llm_config.py",
        "spidy_prompt_engine.py",
        "spidy_rag_llm_bridge.py",
        "intentguard_rag_engine.py",
        "intentguard_ml_engine.py",
        "spidy_safety_policy.py",
        "spidy_approval_workflow.py",
        "spidy_cloud_connector_architecture.py",
        "spidy_execution_orchestrator.py",
        "spidy_recovery_audit.py",
        "trained_models/model_metadata.json",
        "data/03_remediation_knowledge_base.jsonl",
    ]
    missing = [name for name in required if not (package_dir / name).is_file()]
    if missing:
        raise FileNotFoundError(f"Part 6.4 package incomplete: {missing}")

    sys.path.insert(0, str(package_dir))
    from spidy_part6_4_reliability import run_part6_4_suite
    report = run_part6_4_suite(package_dir, output_dir)
    print("\n========== SPIDY PART 6.4 REPORT ==========", flush=True)
    print(json.dumps(report, indent=2, ensure_ascii=False), flush=True)
    print("REPORT_PATH=" + str(output_dir / "SPIDY_Part6_4_Reliability_Test_Report.json"), flush=True)
    if report["overall_status"] != "PASS":
        raise SystemExit(2)
    print("PASS: Part 6.4 reliability suite completed.", flush=True)

if __name__ == "__main__":
    main()
