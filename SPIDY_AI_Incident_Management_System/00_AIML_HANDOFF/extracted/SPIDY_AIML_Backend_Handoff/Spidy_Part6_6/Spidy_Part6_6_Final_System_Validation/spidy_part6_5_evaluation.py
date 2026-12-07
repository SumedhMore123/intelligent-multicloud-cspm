"""
SPIDY Part 6.5 — Performance and Evaluation Testing.

Evaluates the saved pipelines on the exact held-out test partitions used by
the training workflow:
- CSPM binary + category: recommended_split == "test"
- Contextual synthetic risk: recommended_split == "test"
- IAM: reproducible stratified 70/15/15 split, seed 42, matching the trainer.

RAG uses a provider/category-stratified 80/20 knowledge-base split. Relevance
is a weak metadata proxy (same provider/category/resource_type), not human
judgments. Prompt construction latency is measured locally; no LLM API call is
made. All datasets are synthetic/scenario-defined.
"""
from __future__ import annotations

from collections import defaultdict
from pathlib import Path
from typing import Any
import json
import math
import random
import time
import traceback

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    balanced_accuracy_score,
    brier_score_loss,
    classification_report,
    confusion_matrix,
    f1_score,
    matthews_corrcoef,
    mean_absolute_error,
    mean_squared_error,
    precision_score,
    recall_score,
    r2_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split

from intentguard_rag_engine import IntentGuardRAG, load_jsonl
from spidy_prompt_engine import SpidyPromptBuilder


SEED = 42
MODEL_FILENAMES = {
    "cspm_binary": "cspm_binary_classifier.joblib",
    "cspm_category": "cspm_category_classifier.joblib",
    "risk_regressor": "contextual_risk_regressor.joblib",
    "iam_classifier": "iam_misconfiguration_classifier.joblib",
}


def _json_safe(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(k): _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(v) for v in value]
    if isinstance(value, (np.integer,)):
        return int(value)
    if isinstance(value, (np.floating,)):
        return float(value)
    if isinstance(value, np.ndarray):
        return value.tolist()
    if isinstance(value, (np.bool_,)):
        return bool(value)
    if pd.isna(value) if not isinstance(value, (dict, list, tuple)) else False:
        return None
    return value


def _percentile(values: list[float], q: float) -> float | None:
    if not values:
        return None
    return float(np.percentile(np.asarray(values, dtype=float), q))


def _latency_summary(values: list[float]) -> dict[str, Any]:
    return {
        "samples": len(values),
        "mean_ms": float(np.mean(values)) if values else None,
        "median_p50_ms": _percentile(values, 50),
        "p95_ms": _percentile(values, 95),
        "max_ms": float(np.max(values)) if values else None,
    }


def _load_models(model_dir: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    metadata_path = model_dir / "model_metadata.json"
    if not metadata_path.is_file():
        raise FileNotFoundError(f"Missing model metadata: {metadata_path}")
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    missing = [f for f in MODEL_FILENAMES.values() if not (model_dir / f).is_file()]
    if missing:
        raise FileNotFoundError(f"Missing trained model files: {missing}")
    models = {
        key: joblib.load(model_dir / filename)
        for key, filename in MODEL_FILENAMES.items()
    }
    for key, model in models.items():
        if not hasattr(model, "predict") or not hasattr(model, "feature_names_in_"):
            raise TypeError(f"{key} is not a fitted feature-aware sklearn estimator.")
    return models, metadata


def _build_cspm_frame(frame: pd.DataFrame, expected_columns: list[str]) -> pd.DataFrame:
    raw = frame.copy()
    text_cols = ["finding_title", "finding_description", "observed_pattern"]
    for col in text_cols:
        if col not in raw:
            raw[col] = ""
        raw[col] = raw[col].fillna("").astype(str)
    raw["text_blob"] = raw[text_cols].agg(" ".join, axis=1)
    # The fitted pipelines use the 14 structured columns plus text_blob.
    result = raw.reindex(columns=expected_columns).copy()
    if "text_blob" not in result:
        raise ValueError("CSPM pipeline expects text_blob but it was not prepared.")
    return result


def _binary_metrics(y_true: np.ndarray, probability: np.ndarray,
                    threshold: float, class_names: tuple[str, str]) -> dict[str, Any]:
    y_true = np.asarray(y_true, dtype=int)
    probability = np.asarray(probability, dtype=float)
    pred = (probability >= float(threshold)).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, pred, labels=[0, 1]).ravel()
    specificity = float(tn / (tn + fp)) if (tn + fp) else 0.0
    return {
        "threshold": float(threshold),
        "n_test": int(len(y_true)),
        "accuracy": float(accuracy_score(y_true, pred)),
        "balanced_accuracy": float(balanced_accuracy_score(y_true, pred)),
        "precision_positive_misconfigured": float(precision_score(y_true, pred, zero_division=0)),
        "recall_positive_misconfigured": float(recall_score(y_true, pred, zero_division=0)),
        "specificity_compliant": specificity,
        "macro_f1": float(f1_score(y_true, pred, average="macro", zero_division=0)),
        "matthews_correlation": float(matthews_corrcoef(y_true, pred)),
        "roc_auc": float(roc_auc_score(y_true, probability)) if len(np.unique(y_true)) == 2 else None,
        "average_precision": float(average_precision_score(y_true, probability)) if len(np.unique(y_true)) == 2 else None,
        "brier_score": float(brier_score_loss(y_true, probability)),
        "confusion_matrix_labels_0_1": [[int(tn), int(fp)], [int(fn), int(tp)]],
        "classification_report": classification_report(
            y_true, pred, labels=[0, 1], target_names=list(class_names),
            output_dict=True, zero_division=0
        ),
    }


def _measure_row_latency(model, X: pd.DataFrame, operation: str,
                         max_rows: int = 100) -> dict[str, Any]:
    sample = X.iloc[: min(max_rows, len(X))]
    if len(sample) == 0:
        return {"samples": 0, "error": "No test rows available."}

    # Warm-up outside the recorded samples.
    one = sample.iloc[[0]]
    if operation == "predict_proba":
        model.predict_proba(one)
    else:
        model.predict(one)

    timings = []
    for idx in range(len(sample)):
        row = sample.iloc[[idx]]
        start = time.perf_counter()
        if operation == "predict_proba":
            model.predict_proba(row)
        else:
            model.predict(row)
        timings.append((time.perf_counter() - start) * 1000.0)
    return _latency_summary(timings)


def _measure_batch(model, X: pd.DataFrame, operation: str) -> dict[str, Any]:
    start = time.perf_counter()
    if operation == "predict_proba":
        model.predict_proba(X)
    else:
        model.predict(X)
    elapsed = max(time.perf_counter() - start, 1e-9)
    return {
        "rows": int(len(X)),
        "elapsed_seconds": float(elapsed),
        "rows_per_second": float(len(X) / elapsed),
    }


def _evaluate_cspm(models: dict[str, Any], metadata: dict[str, Any],
                   frame: pd.DataFrame) -> tuple[dict[str, Any], dict[str, pd.DataFrame]]:
    required = {"recommended_split", "is_misconfiguration", "misconfiguration_category"}
    missing = required - set(frame.columns)
    if missing:
        raise ValueError(f"CSPM dataset missing columns: {sorted(missing)}")
    split = frame["recommended_split"].astype(str).str.strip().str.lower()
    test = frame.loc[split.eq("test")].copy()
    if test.empty:
        raise ValueError("CSPM predefined test partition is empty.")

    groups = frame.groupby("scenario_group_id")["recommended_split"].nunique()
    group_leaks = int((groups > 1).sum())

    X_binary = _build_cspm_frame(test, list(models["cspm_binary"].feature_names_in_))
    X_category = _build_cspm_frame(test, list(models["cspm_category"].feature_names_in_))
    y_binary = pd.to_numeric(test["is_misconfiguration"], errors="raise").astype(int).to_numpy()
    y_category = test["misconfiguration_category"].astype(str).to_numpy()

    binary_model = models["cspm_binary"]
    class_list = list(binary_model.classes_)
    positive_index = class_list.index(1) if 1 in class_list else int(np.argmax(class_list))
    probabilities = binary_model.predict_proba(X_binary)[:, positive_index]
    threshold = float(metadata.get("thresholds", {}).get("cspm_binary", 0.5))
    binary_result = _binary_metrics(
        y_binary, probabilities, threshold,
        ("Compliant", "Misconfigured")
    )

    category_model = models["cspm_category"]
    category_pred = category_model.predict(X_category)
    category_labels = [str(x) for x in category_model.classes_]
    category_result = {
        "n_test": int(len(y_category)),
        "accuracy": float(accuracy_score(y_category, category_pred)),
        "balanced_accuracy": float(balanced_accuracy_score(y_category, category_pred)),
        "macro_f1": float(f1_score(y_category, category_pred, average="macro", zero_division=0)),
        "weighted_f1": float(f1_score(y_category, category_pred, average="weighted", zero_division=0)),
        "labels": category_labels,
        "confusion_matrix": confusion_matrix(
            y_category, category_pred, labels=category_labels
        ).tolist(),
        "classification_report": classification_report(
            y_category, category_pred, labels=category_labels,
            output_dict=True, zero_division=0
        ),
    }

    # Report a comparison with majority-class accuracy: accuracy alone can hide
    # poor minority-class detection.
    counts = np.bincount(y_binary, minlength=2)
    binary_result["majority_class_baseline_accuracy"] = float(counts.max() / counts.sum())
    binary_result["group_split_leaks"] = group_leaks
    if group_leaks:
        raise ValueError(f"CSPM scenario groups cross splits: {group_leaks}")

    return {
        "binary": binary_result,
        "category": category_result,
        "test_split": "recommended_split == 'test'",
        "test_rows": int(len(test)),
        "data_origin_counts": test["data_origin"].value_counts(dropna=False).to_dict() if "data_origin" in test else {},
    }, {"cspm_binary": X_binary, "cspm_category": X_category}


def _evaluate_risk(models: dict[str, Any], frame: pd.DataFrame) -> tuple[dict[str, Any], pd.DataFrame]:
    target = "synthetic_risk_score_0_100"
    if target not in frame or "recommended_split" not in frame:
        raise ValueError(f"Risk dataset must contain {target} and recommended_split.")
    split = frame["recommended_split"].astype(str).str.strip().str.lower()
    test = frame.loc[split.eq("test")].copy()
    if test.empty:
        raise ValueError("Risk predefined test partition is empty.")

    groups = frame.groupby("scenario_group_id")["recommended_split"].nunique()
    group_leaks = int((groups > 1).sum())
    model = models["risk_regressor"]
    X = test.reindex(columns=list(model.feature_names_in_)).copy()
    y_true = pd.to_numeric(test[target], errors="raise").astype(float).to_numpy()
    y_pred = np.clip(model.predict(X), 0.0, 100.0)
    residual = y_true - y_pred
    rmse = float(np.sqrt(mean_squared_error(y_true, y_pred)))
    result = {
        "n_test": int(len(y_true)),
        "mae": float(mean_absolute_error(y_true, y_pred)),
        "rmse": rmse,
        "r2": float(r2_score(y_true, y_pred)),
        "median_absolute_error": float(np.median(np.abs(residual))),
        "mean_residual": float(np.mean(residual)),
        "residual_std": float(np.std(residual)),
        "within_5_points": float(np.mean(np.abs(residual) <= 5.0)),
        "within_10_points": float(np.mean(np.abs(residual) <= 10.0)),
        "group_split_leaks": group_leaks,
        "target_notice": (
            "Target is a synthetic score generated by recipe IG-risk-v1; "
            "low error does not establish real-world compromise probability or business risk."
        ),
    }
    if group_leaks:
        raise ValueError(f"Risk scenario groups cross splits: {group_leaks}")
    return result, X


def _evaluate_iam(models: dict[str, Any], metadata: dict[str, Any],
                  frame: pd.DataFrame) -> tuple[dict[str, Any], pd.DataFrame]:
    target = "label"
    if target not in frame:
        raise ValueError("IAM dataset lacks label column.")
    excluded = {
        "profile_id", "entity_name", "policy_name", "created_at", "AccountId",
        "policy_document", "vulnerabilities", "label", "label_text",
    }
    feature_columns = [col for col in frame.columns if col not in excluded]
    X_all = frame[feature_columns].copy()
    y_all = pd.to_numeric(frame[target], errors="raise").astype(int)
    # Exactly reproduce the training workflow's random_state=42, stratified 70/15/15 split.
    X_train, X_temp, y_train, y_temp = train_test_split(
        X_all, y_all, test_size=0.30, stratify=y_all, random_state=SEED
    )
    X_val, X_test, y_val, y_test = train_test_split(
        X_temp, y_temp, test_size=0.50, stratify=y_temp, random_state=SEED
    )
    model = models["iam_classifier"]
    X_test = X_test.reindex(columns=list(model.feature_names_in_))
    classes = list(model.classes_)
    positive_index = classes.index(1) if 1 in classes else int(np.argmax(classes))
    probabilities = model.predict_proba(X_test)[:, positive_index]
    threshold = float(metadata.get("thresholds", {}).get("iam_binary", 0.5))
    result = _binary_metrics(
        y_test.to_numpy(), probabilities, threshold,
        ("Compliant", "Misconfigured")
    )
    result.update({
        "split": "reproduced stratified 70/15/15, random_state=42",
        "train_rows": int(len(X_train)),
        "validation_rows": int(len(X_val)),
        "test_rows": int(len(X_test)),
        "excluded_label_metadata": ["vulnerabilities"],
        "majority_class_baseline_accuracy": float(max(y_test.value_counts(normalize=True))),
    })
    return result, X_test


def _evaluate_rag(kb_path: Path, seed: int = SEED, top_k: int = 5) -> dict[str, Any]:
    records = load_jsonl(kb_path)
    grouped: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in records:
        grouped[(str(row["provider"]).upper(), str(row["category"]).upper())].append(row)

    rng = random.Random(seed)
    index_records: list[dict[str, Any]] = []
    query_records: list[dict[str, Any]] = []
    for _, group_rows in sorted(grouped.items()):
        group_rows = list(group_rows)
        rng.shuffle(group_rows)
        n_query = max(1, int(round(len(group_rows) * 0.20)))
        query_records.extend(group_rows[:n_query])
        index_records.extend(group_rows[n_query:])

    if not index_records or not query_records:
        raise ValueError("RAG train/query split produced an empty partition.")

    rag = IntentGuardRAG(
        prefer_semantic=False,
        allow_tfidf_fallback=True,
    ).build(index_records, show_progress=False)

    p_values, r_values, reciprocal_ranks, latencies = [], [], [], []
    no_ground_truth_groups = 0
    for query_row in query_records:
        query = " ".join(str(query_row.get(key, "")) for key in [
            "provider", "category", "service", "resource_type",
            "finding_title_pattern", "finding_evidence_pattern",
        ])
        relevant_ids = {
            str(row["kb_id"]) for row in index_records
            if str(row["provider"]).upper() == str(query_row["provider"]).upper()
            and str(row["category"]).upper() == str(query_row["category"]).upper()
            and str(row["resource_type"]).casefold() == str(query_row["resource_type"]).casefold()
        }
        if not relevant_ids:
            no_ground_truth_groups += 1
            continue

        start = time.perf_counter()
        results = rag.search(
            query=query,
            top_k=top_k,
            provider=str(query_row["provider"]),
            category=str(query_row["category"]),
        )
        latencies.append((time.perf_counter() - start) * 1000.0)

        returned_ids = [str(item["kb_id"]) for item in results]
        relevant_flags = [item_id in relevant_ids for item_id in returned_ids]
        hits = int(sum(relevant_flags))
        denominator = min(top_k, len(results)) if results else top_k
        p_values.append(float(hits / denominator) if denominator else 0.0)
        r_values.append(float(hits / len(relevant_ids)))
        first_relevant_rank = next(
            (index + 1 for index, is_relevant in enumerate(relevant_flags) if is_relevant),
            None,
        )
        reciprocal_ranks.append(1.0 / first_relevant_rank if first_relevant_rank else 0.0)

    return {
        "backend": rag.backend,
        "index_records": int(len(index_records)),
        "heldout_query_records": int(len(query_records)),
        "evaluated_queries": int(len(p_values)),
        "skipped_queries_without_proxy_relevant_index_record": int(no_ground_truth_groups),
        f"precision_at_{top_k}_proxy": float(np.mean(p_values)) if p_values else None,
        f"recall_at_{top_k}_proxy": float(np.mean(r_values)) if r_values else None,
        "mrr_proxy": float(np.mean(reciprocal_ranks)) if reciprocal_ranks else None,
        "query_latency": _latency_summary(latencies),
        "relevance_definition": (
            "Weak metadata proxy: same provider + category + resource_type. "
            "This is not expert relevance judgment and not a benchmark of semantic answer quality."
        ),
        "notice": (
            "Synthetic curated KB. RAG retrieval metrics are diagnostic only; "
            "a human-labeled relevance set is required for defensible production Recall@K/Precision@K."
        ),
    }


def _evaluate_latency(
    models: dict[str, Any],
    matrices: dict[str, pd.DataFrame],
    risk_X: pd.DataFrame,
    iam_X: pd.DataFrame,
    model_dir: Path,
    kb_path: Path,
) -> dict[str, Any]:
    timings = {}
    specs = [
        ("cspm_binary", matrices["cspm_binary"], "predict_proba"),
        ("cspm_category", matrices["cspm_category"], "predict"),
        ("contextual_risk", risk_X, "predict"),
        ("iam_binary", iam_X, "predict_proba"),
    ]
    batch_rates = {}
    for name, X, op in specs:
        model_key = {"contextual_risk": "risk_regressor", "iam_binary": "iam_classifier"}.get(name, name)
        model = models[model_key]
        timings[name] = _measure_row_latency(model, X, op, max_rows=100)
        batch_rates[name] = _measure_batch(model, X, op)

    model_sizes = {
        filename: int((model_dir / filename).stat().st_size)
        for filename in MODEL_FILENAMES.values()
    }
    builder = SpidyPromptBuilder()
    prompt_samples = []
    prompt_finding = {
        "finding_id": "PERF-LOCAL-001",
        "provider": "AWS",
        "service": "IAM",
        "resource_type": "IAM Role",
        "finding_title": "Synthetic least-privilege benchmark",
        "description": "Synthetic prompt-construction benchmark only.",
    }
    for _ in range(50):
        start = time.perf_counter()
        builder.build(
            user_message="Explain the finding and suggest cautious next steps. Do not execute anything.",
            finding=prompt_finding,
            ml_analysis={"status": "misconfigured", "synthetic_risk_score": 50},
            retrieved_knowledge=[{
                "kb_id": "PERF-KB-001",
                "recommended_remediation": "Review and narrow permissions."
            }],
            user_constraints={"approval_required": True},
        )
        prompt_samples.append((time.perf_counter() - start) * 1000.0)

    total_model_bytes = sum(model_sizes.values())
    return {
        "per_row_inference_latency": timings,
        "batch_inference_throughput": batch_rates,
        "model_artifact_sizes_bytes": model_sizes,
        "total_model_artifact_size_bytes": int(total_model_bytes),
        "prompt_construction_latency_local_only": _latency_summary(prompt_samples),
        "actual_llm_provider_latency": {
            "status": "NOT_MEASURED",
            "reason": "No live LLM API call was made in this offline evaluation.",
        },
        "live_cloud_connector_latency": {
            "status": "NOT_MEASURED",
            "reason": "No live cloud account was contacted.",
        },
    }


def run_part6_5_suite(package_dir: str | Path, output_dir: str | Path) -> dict[str, Any]:
    package_dir = Path(package_dir).resolve()
    output_dir = Path(output_dir).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    model_dir = package_dir / "trained_models"
    data_dir = package_dir / "data"

    # Verify inputs before importing large artefacts.
    required = [
        model_dir / "model_metadata.json",
        model_dir / "cspm_binary_classifier.joblib",
        model_dir / "cspm_category_classifier.joblib",
        model_dir / "contextual_risk_regressor.joblib",
        model_dir / "iam_misconfiguration_classifier.joblib",
        data_dir / "01_misconfiguration_classification.csv",
        data_dir / "02_contextual_risk_scoring.csv",
        data_dir / "02_iam_dataset.csv",
        data_dir / "03_remediation_knowledge_base.jsonl",
    ]
    missing = [str(path.relative_to(package_dir)) for path in required if not path.is_file()]
    if missing:
        raise FileNotFoundError(f"Part 6.5 evaluation package incomplete: {missing}")

    models, metadata = _load_models(model_dir)
    classification_df = pd.read_csv(data_dir / "01_misconfiguration_classification.csv")
    risk_df = pd.read_csv(data_dir / "02_contextual_risk_scoring.csv")
    iam_df = pd.read_csv(data_dir / "02_iam_dataset.csv")

    cspm_results, cspm_matrices = _evaluate_cspm(models, metadata, classification_df)
    risk_results, risk_X = _evaluate_risk(models, risk_df)
    iam_results, iam_X = _evaluate_iam(models, metadata, iam_df)
    rag_results = _evaluate_rag(data_dir / "03_remediation_knowledge_base.jsonl")
    latency_results = _evaluate_latency(
        models, cspm_matrices, risk_X, iam_X, model_dir,
        data_dir / "03_remediation_knowledge_base.jsonl"
    )

    # Compare reproduced results to the metrics recorded during Part 2 training.
    saved = metadata.get("test_metrics", {})
    reproduced = {
        "cspm_binary": {
            "accuracy": cspm_results["binary"]["accuracy"],
            "macro_f1": cspm_results["binary"]["macro_f1"],
            "roc_auc": cspm_results["binary"]["roc_auc"],
            "average_precision": cspm_results["binary"]["average_precision"],
        },
        "cspm_category": {
            "accuracy": cspm_results["category"]["accuracy"],
            "macro_f1": cspm_results["category"]["macro_f1"],
        },
        "contextual_risk_regression": {
            "MAE": risk_results["mae"],
            "RMSE": risk_results["rmse"],
            "R2": risk_results["r2"],
        },
        "iam_binary": {
            "accuracy": iam_results["accuracy"],
            "macro_f1": iam_results["macro_f1"],
            "roc_auc": iam_results["roc_auc"],
            "average_precision": iam_results["average_precision"],
        },
    }
    comparison = {}
    for model_key, values in reproduced.items():
        saved_block = saved.get(model_key, {})
        comparison[model_key] = {}
        for metric_name, current_value in values.items():
            saved_value = saved_block.get(metric_name)
            comparison[model_key][metric_name] = {
                "saved_training_report_value": saved_value,
                "reproduced_value": current_value,
                "absolute_difference": (
                    abs(float(current_value) - float(saved_value))
                    if saved_value is not None and current_value is not None else None
                ),
            }

    report = {
        "assistant": "Spidy",
        "part": "6.5 Performance and Evaluation Testing",
        "created_utc": pd.Timestamp.utcnow().isoformat(),
        "sklearn_runtime": sklearn.__version__,
        "evaluation_status": "COMPLETED",
        "supervised_models": {
            "cspm_binary": cspm_results["binary"],
            "cspm_category": cspm_results["category"],
            "contextual_risk_regression": risk_results,
            "iam_binary": iam_results,
        },
        "rag_retrieval": rag_results,
        "runtime_performance": latency_results,
        "reproduction_vs_training_metadata": comparison,
        "data_and_metric_limitations": [
            "CSPM and contextual-risk test partitions use the datasets' predefined recommended_split='test' values.",
            "The IAM split reproduces the trainer's stratified 70/15/15 split with random_state=42.",
            "All supervised labels are synthetic or scenario-defined; these metrics are not evidence of production detection accuracy.",
            "The contextual risk target is generated by synthetic recipe IG-risk-v1, not observed compromise outcomes.",
            "The IAM labels are synthetic benchmark labels; real IAM policy semantics require separate expert review.",
            "RAG relevance uses same-provider/category/resource-type metadata as a weak proxy, not human relevance judgments.",
            "Prompt-construction latency is measured locally; no actual LLM API latency or answer quality is measured.",
            "No live cloud account is contacted; no cloud changes or rollback actions are performed.",
            "Hardware and runtime conditions affect latency; repeat on the intended deployment environment before setting service-level objectives.",
        ],
        "live_llm_api_called": False,
        "live_provider_accounts_contacted": False,
        "cloud_changes_performed": False,
        "rollback_executed": False,
    }

    report_path = output_dir / "SPIDY_Part6_5_Performance_Evaluation_Report.json"
    report_path.write_text(
        json.dumps(report, indent=2, ensure_ascii=False, default=_json_safe),
        encoding="utf-8",
    )
    return report
