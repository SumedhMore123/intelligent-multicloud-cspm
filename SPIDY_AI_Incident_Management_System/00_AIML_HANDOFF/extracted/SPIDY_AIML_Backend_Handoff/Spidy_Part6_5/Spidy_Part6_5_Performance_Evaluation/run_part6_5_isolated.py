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
    print("Performance evaluation subprocess scikit-learn:", sklearn.__version__, flush=True)
    if sklearn.__version__ != "1.8.0":
        raise RuntimeError(
            f"Model artifacts expect scikit-learn 1.8.0; fresh process loaded {sklearn.__version__}."
        )

    sys.path.insert(0, str(package_dir))
    from spidy_part6_5_evaluation import run_part6_5_suite
    report = run_part6_5_suite(package_dir, output_dir)
    report_path = output_dir / "SPIDY_Part6_5_Performance_Evaluation_Report.json"
    print("\n========== SPIDY PART 6.5 PERFORMANCE REPORT ==========", flush=True)
    print("Evaluation status:", report["evaluation_status"], flush=True)
    print("\nSUPERVISED MODELS", flush=True)
    for key, metrics in report["supervised_models"].items():
        if key == "contextual_risk_regression":
            print(key, "MAE=", metrics["mae"], "RMSE=", metrics["rmse"], "R2=", metrics["r2"], flush=True)
        else:
            print(key, "n_test=", metrics["n_test"], "accuracy=", metrics["accuracy"], "macro_f1=", metrics["macro_f1"], flush=True)
    print("\nRAG RETRIEVAL", json.dumps(report["rag_retrieval"], indent=2), flush=True)
    print("\nRUNTIME PERFORMANCE", json.dumps(report["runtime_performance"], indent=2), flush=True)
    print("\nREPORT_PATH=" + str(report_path), flush=True)

if __name__ == "__main__":
    main()
