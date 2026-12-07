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
    print("Scenario subprocess scikit-learn:", sklearn.__version__, flush=True)
    if sklearn.__version__ != "1.8.0":
        raise RuntimeError(
            f"Expected scikit-learn 1.8.0, found {sklearn.__version__}. "
            "Install 1.8.0 in the current runtime and rerun this cell; no notebook restart is required."
        )

    required = [
        "spidy_part6_2_scenarios.py",
        "spidy_llm_config.py",
        "trained_models/cspm_binary_classifier.joblib",
        "trained_models/cspm_category_classifier.joblib",
        "trained_models/contextual_risk_regressor.joblib",
        "trained_models/iam_misconfiguration_classifier.joblib",
        "data/sample_finding_noncompliant.json",
        "data/sample_finding_compliant.json",
        "data/sample_iam_profile.json",
        "data/03_remediation_knowledge_base.jsonl",
    ]
    missing = [f for f in required if not (package_dir / f).is_file()]
    if missing:
        raise FileNotFoundError(f"Part 6.2 scenario package incomplete: {missing}")

    sys.path.insert(0, str(package_dir))
    from spidy_part6_2_scenarios import run_part6_2_suite
    report = run_part6_2_suite(package_dir, output_dir)

    path = output_dir / "SPIDY_Part6_2_Scenario_Test_Report.json"
    print("\n========== SPIDY PART 6.2 REPORT ==========", flush=True)
    print(json.dumps(report, indent=2, ensure_ascii=False), flush=True)
    print("REPORT_PATH=" + str(path), flush=True)

    if report["overall_status"] != "PASS":
        raise SystemExit(2)
    print("PASS: Part 6.2 scenario suite completed.", flush=True)

if __name__ == "__main__":
    main()
