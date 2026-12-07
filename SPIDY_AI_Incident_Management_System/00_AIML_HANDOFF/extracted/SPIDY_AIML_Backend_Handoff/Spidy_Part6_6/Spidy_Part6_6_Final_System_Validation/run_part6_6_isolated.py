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
    print("Final validation subprocess scikit-learn:", sklearn.__version__, flush=True)
    if sklearn.__version__ != "1.8.0":
        raise RuntimeError(
            f"Expected scikit-learn 1.8.0, found {sklearn.__version__}. "
            "Install the pinned version for this interpreter. The active notebook kernel need not be restarted."
        )

    sys.path.insert(0, str(package_dir))
    from spidy_part6_6_acceptance import run_part6_6_suite
    report = run_part6_6_suite(package_dir, output_dir)

    path = output_dir / "SPIDY_Part6_6_Final_Acceptance_Report.json"
    print("\n========== SPIDY PART 6.6 FINAL ACCEPTANCE ==========", flush=True)
    print("Status:", report["acceptance_status"], flush=True)
    print("Acceptance checks:", report["acceptance_checks_passed"], "passed;",
          report["acceptance_checks_failed"], "failed;", flush=True)
    for item in report["acceptance_checks"]:
        print(f"[{item['status']}] {item['check']} — {item['detail']}", flush=True)

    print("\nPART SUMMARY:", json.dumps(report["prior_part_summary"], indent=2), flush=True)
    print("\nOPEN PRODUCTION GAPS:", json.dumps(report["open_production_gaps"], indent=2), flush=True)
    print("\nREPORT_PATH=" + str(path), flush=True)

    if report["overall_status"] != "PASS":
        raise SystemExit(2)
    print("PASS: Part 6.6 offline final acceptance completed.", flush=True)

if __name__ == "__main__":
    main()
