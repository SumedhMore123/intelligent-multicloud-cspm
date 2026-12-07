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
    print("Security-test subprocess scikit-learn:", sklearn.__version__, flush=True)
    if sklearn.__version__ != "1.8.0":
        raise RuntimeError(
            f"Expected scikit-learn 1.8.0, got {sklearn.__version__}. "
            "Install 1.8.0 for this interpreter; no notebook restart is needed."
        )

    required = [
        "spidy_part6_3_security.py", "spidy_prompt_engine.py",
        "spidy_safety_policy.py", "spidy_approval_workflow.py",
        "spidy_cloud_connector_architecture.py",
        "spidy_execution_orchestrator.py", "spidy_recovery_audit.py",
    ]
    missing = [x for x in required if not (package_dir / x).is_file()]
    if missing:
        raise FileNotFoundError(f"Part 6.3 package incomplete: {missing}")
    sys.path.insert(0, str(package_dir))
    from spidy_part6_3_security import run_part6_3_suite
    report = run_part6_3_suite(output_dir)
    report_path = output_dir / "SPIDY_Part6_3_Security_Test_Report.json"
    print("\n========== SPIDY PART 6.3 REPORT ==========", flush=True)
    print(json.dumps(report, indent=2, ensure_ascii=False), flush=True)
    print("REPORT_PATH=" + str(report_path), flush=True)
    if report["overall_status"] != "PASS":
        raise SystemExit(2)
    print("PASS: Part 6.3 security test suite completed.", flush=True)

if __name__ == "__main__":
    main()
