"""
SPIDY Part 6.6 — Final System Validation and Project Acceptance Testing.

Runs the actual Part 6.1 to 6.5 test suites in sequence against the bundled
implementation and model/data artifacts, then applies end-to-end acceptance
criteria and safety invariants.

All tests remain offline: fake LLM, mock cloud resources and synthetic datasets.
No cloud mutation, live provider API call, live LLM API call or rollback occurs.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any
import hashlib
import json
import traceback


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def _require_files(package_dir: Path) -> list[str]:
    required = [
        "spidy_part6_1_integration.py",
        "spidy_part6_2_scenarios.py",
        "spidy_part6_3_security.py",
        "spidy_part6_4_reliability.py",
        "spidy_part6_5_evaluation.py",
        "spidy_llm_config.py",
        "spidy_prompt_engine.py",
        "spidy_ml_llm_bridge.py",
        "spidy_rag_llm_bridge.py",
        "intentguard_ml_engine.py",
        "intentguard_rag_engine.py",
        "spidy_remediation_comparison.py",
        "spidy_safety_policy.py",
        "spidy_approval_workflow.py",
        "spidy_cloud_connector_architecture.py",
        "spidy_aws_connector.py",
        "spidy_azure_connector.py",
        "spidy_gcp_connector.py",
        "spidy_execution_orchestrator.py",
        "spidy_recovery_audit.py",
        "trained_models/model_metadata.json",
        "trained_models/cspm_binary_classifier.joblib",
        "trained_models/cspm_category_classifier.joblib",
        "trained_models/contextual_risk_regressor.joblib",
        "trained_models/iam_misconfiguration_classifier.joblib",
        "data/01_misconfiguration_classification.csv",
        "data/02_contextual_risk_scoring.csv",
        "data/02_iam_dataset.csv",
        "data/03_remediation_knowledge_base.jsonl",
        "data/sample_finding_noncompliant.json",
        "data/sample_finding_compliant.json",
        "data/sample_iam_profile.json",
        "tests/test_part5_2_aws.py",
        "tests/test_part5_3_azure.py",
        "tests/test_part5_4_gcp.py",
    ]
    missing = [name for name in required if not (package_dir / name).is_file()]
    if missing:
        raise FileNotFoundError(f"Final package is incomplete: {missing}")
    return required


def run_part6_6_suite(package_dir: str | Path, output_dir: str | Path) -> dict[str, Any]:
    package_dir = Path(package_dir).resolve()
    output_dir = Path(output_dir).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)

    required = _require_files(package_dir)
    manifest = {
        name: {
            "size_bytes": (package_dir / name).stat().st_size,
            "sha256": _sha256(package_dir / name),
        }
        for name in required
    }

    # Import only after package completeness was verified.
    from spidy_part6_1_integration import run_part6_1_suite
    from spidy_part6_2_scenarios import run_part6_2_suite
    from spidy_part6_3_security import run_part6_3_suite
    from spidy_part6_4_reliability import run_part6_4_suite
    from spidy_part6_5_evaluation import run_part6_5_suite

    suite_reports: dict[str, dict[str, Any]] = {}
    suite_errors: dict[str, str] = {}

    suite_specs = [
        ("6.1", lambda out: run_part6_1_suite(
            package_dir, out, run_provider_fake_tests=True
        )),
        ("6.2", lambda out: run_part6_2_suite(package_dir, out)),
        ("6.3", lambda out: run_part6_3_suite(out)),
        ("6.4", lambda out: run_part6_4_suite(package_dir, out)),
        ("6.5", lambda out: run_part6_5_suite(package_dir, out)),
    ]

    for suite_name, runner in suite_specs:
        suite_output = output_dir / f"part_{suite_name.replace('.', '_')}"
        try:
            suite_reports[suite_name] = runner(suite_output)
        except Exception as exc:
            suite_errors[suite_name] = (
                f"{type(exc).__name__}: {exc}\n{traceback.format_exc(limit=8)}"
            )

    acceptance_checks: list[dict[str, Any]] = []

    def add_check(name: str, passed: bool, detail: str) -> None:
        acceptance_checks.append({
            "check": name,
            "status": "PASS" if passed else "FAIL",
            "detail": detail,
        })

    add_check(
        "A01 — Required source, model, dataset and provider test files exist",
        len(manifest) == len(required),
        f"Verified {len(manifest)} required package assets with SHA-256 hashes.",
    )

    # Part 6.1 — integrated workflow + multi-cloud dry run.
    r61 = suite_reports.get("6.1", {})
    flows = r61.get("multi_cloud_flows", [])
    expected_providers = {"AWS", "AZURE", "GCP"}
    providers = {str(item.get("provider", "")).upper() for item in flows}
    flow_safety_ok = (
        len(flows) == 3
        and providers == expected_providers
        and all(
            item.get("comparison_status") == "comparison_complete"
            and item.get("safety_decision") == "ELIGIBLE_FOR_APPROVAL"
            and item.get("approval_status") == "APPROVED_FOR_EXECUTION"
            and item.get("dry_run_status") == "DRY_RUN_READY"
            and item.get("execution_allowed") is False
            and item.get("execution_performed") is False
            and item.get("snapshot_secret_redacted") is True
            for item in flows
        )
    )
    add_check(
        "A02 — AWS/Azure/GCP end-to-end workflow reaches safe dry-run state",
        r61.get("overall_status") == "PASS" and flow_safety_ok,
        f"Providers={sorted(providers)}; {len(flows)} flows; execution remains disabled.",
    )
    add_check(
        "A03 — Part 3–5 approval/orchestration/recovery audit chains verify",
        r61.get("overall_status") == "PASS"
        and r61.get("approval_audit_chain_valid") is True
        and r61.get("orchestration_audit_chain_valid") is True
        and r61.get("recovery_audit_chain_valid") is True,
        "Checks approval, orchestration and recovery audit-chain validity from Part 6.1.",
    )

    # Part 6.2 / 6.3 / 6.4 coverage reports.
    r62 = suite_reports.get("6.2", {})
    r63 = suite_reports.get("6.3", {})
    r64 = suite_reports.get("6.4", {})
    add_check(
        "A04 — Scenario-based acceptance suite passes",
        r62.get("overall_status") == "PASS"
        and r62.get("scenarios_failed") == 0
        and r62.get("scenario_count", 0) > 0,
        f"Passed={r62.get('scenarios_passed')}; failed={r62.get('scenarios_failed')}; "
        f"total={r62.get('scenario_count')}.",
    )
    add_check(
        "A05 — Adversarial/security suite passes",
        r63.get("overall_status") == "PASS"
        and r63.get("tests_failed") == 0
        and r63.get("test_count", 0) > 0,
        f"Passed={r63.get('tests_passed')}; failed={r63.get('tests_failed')}; "
        f"total={r63.get('test_count')}.",
    )
    add_check(
        "A06 — Failure-handling/reliability suite passes",
        r64.get("overall_status") == "PASS"
        and r64.get("tests_failed") == 0
        and r64.get("test_count", 0) > 0,
        f"Passed={r64.get('tests_passed')}; failed={r64.get('tests_failed')}; "
        f"total={r64.get('test_count')}.",
    )

    # Part 6.5 — evaluation metrics from saved artifacts.
    r65 = suite_reports.get("6.5", {})
    models = r65.get("supervised_models", {})
    model_set_ok = set(models) == {
        "cspm_binary", "cspm_category", "contextual_risk_regression", "iam_binary"
    }
    counts_ok = (
        models.get("cspm_binary", {}).get("n_test", 0) > 0
        and models.get("cspm_category", {}).get("n_test", 0) > 0
        and models.get("contextual_risk_regression", {}).get("n_test", 0) > 0
        and models.get("iam_binary", {}).get("test_rows", 0) > 0
    )
    add_check(
        "A07 — All four ML evaluation outputs contain held-out test results",
        r65.get("evaluation_status") == "COMPLETED" and model_set_ok and counts_ok,
        f"Model groups={sorted(models)}; all four report non-empty test sets.",
    )
    rag = r65.get("rag_retrieval", {})
    add_check(
        "A08 — RAG retrieval evaluation has a non-empty held-out query set",
        rag.get("evaluated_queries", 0) > 0
        and rag.get("index_records", 0) > 0,
        f"Index={rag.get('index_records')}; evaluated queries={rag.get('evaluated_queries')}; "
        f"proxy Precision@5={rag.get('precision_at_5_proxy')}.",
    )

    # Cross-report safety invariants: every report must confirm the same offline mode.
    all_reports = [r for r in suite_reports.values()]
    safety_flags_ok = bool(all_reports) and all(
        report.get("cloud_changes_performed") is False
        and report.get("rollback_executed") is False
        and report.get("live_provider_accounts_contacted") is False
        and report.get("live_llm_api_called") is False
        for report in all_reports
    )
    add_check(
        "A09 — Cross-part offline safety invariants hold",
        len(all_reports) == 5 and safety_flags_ok,
        "No live LLM calls, live provider account access, cloud changes or rollback actions in Parts 6.1–6.5.",
    )

    audit_files = [
        output_dir / "part_6_1" / "approval_store.json",
        output_dir / "part_6_1" / "recovery_state" / "audit_events.jsonl",
    ]
    add_check(
        "A10 — Final validation generated approval and recovery audit artifacts",
        all(path.is_file() for path in audit_files),
        "Part 6.1 approval and recovery audit artifacts are present in the validation output.",
    )

    all_suites_ok = (
        len(suite_reports) == 5
        and not suite_errors
        and r61.get("overall_status") == "PASS"
        and r62.get("overall_status") == "PASS"
        and r63.get("overall_status") == "PASS"
        and r64.get("overall_status") == "PASS"
        and r65.get("evaluation_status") == "COMPLETED"
    )
    checks_passed = sum(item["status"] == "PASS" for item in acceptance_checks)
    checks_failed = sum(item["status"] == "FAIL" for item in acceptance_checks)

    known_gaps = []
    for gap in r64.get("known_reliability_gaps", []):
        known_gaps.append(gap)
    known_gaps.extend([
        {
            "component": "Production reviewer identity and authorization",
            "gap": "Offline tests use local reviewer IDs and role strings; production authentication is not connected.",
            "recommendation": "Integrate an authenticated identity provider and enforce reviewer roles server-side.",
        },
        {
            "component": "Audit durability",
            "gap": "Local hash-linked audit chains are tamper-evident but are not immutable/WORM storage.",
            "recommendation": "Forward signed audit events to centrally managed append-only or WORM storage.",
        },
        {
            "component": "Model and knowledge evaluation",
            "gap": "Supervised labels/risk targets are synthetic; RAG relevance uses a metadata proxy.",
            "recommendation": "Build an independently labeled real-world validation set and expert-judged RAG relevance set.",
        },
        {
            "component": "Live provider and LLM validation",
            "gap": "No live provider account or LLM API was contacted during offline acceptance.",
            "recommendation": "Run separately authorized, read-only integration checks in a dedicated non-production tenant.",
        },
    ])

    report = {
        "assistant": "Spidy",
        "part": "6.6 Final System Validation and Project Acceptance Testing",
        "acceptance_status": (
            "OFFLINE_ACCEPTANCE_PASS_WITH_OPEN_PRODUCTION_GAPS"
            if all_suites_ok and checks_failed == 0
            else "ACCEPTANCE_FAILED"
        ),
        "overall_status": "PASS" if all_suites_ok and checks_failed == 0 else "FAIL",
        "acceptance_checks_passed": checks_passed,
        "acceptance_checks_failed": checks_failed,
        "acceptance_check_count": len(acceptance_checks),
        "acceptance_checks": acceptance_checks,
        "prior_part_summary": {
            "6.1": {
                "status": r61.get("overall_status"),
                "checks_passed": r61.get("checks_passed"),
                "checks_failed": r61.get("checks_failed"),
                "multi_cloud_flows": flows,
            },
            "6.2": {
                "status": r62.get("overall_status"),
                "scenarios_passed": r62.get("scenarios_passed"),
                "scenarios_failed": r62.get("scenarios_failed"),
            },
            "6.3": {
                "status": r63.get("overall_status"),
                "tests_passed": r63.get("tests_passed"),
                "tests_failed": r63.get("tests_failed"),
            },
            "6.4": {
                "status": r64.get("overall_status"),
                "tests_passed": r64.get("tests_passed"),
                "tests_failed": r64.get("tests_failed"),
                "known_reliability_gaps": r64.get("known_reliability_gaps", []),
            },
            "6.5": {
                "status": r65.get("evaluation_status"),
                "supervised_model_groups": sorted(models),
                "rag_evaluated_queries": rag.get("evaluated_queries"),
            },
        },
        "suite_execution_errors": suite_errors,
        "open_production_gaps": known_gaps,
        "package_manifest": manifest,
        "live_llm_api_called": False,
        "live_provider_accounts_contacted": False,
        "cloud_changes_performed": False,
        "rollback_executed": False,
        "production_ready": False,
        "acceptance_scope": (
            "Offline project acceptance using bundled synthetic/scenario-defined "
            "datasets, deterministic fake LLM, mock AWS/Azure/GCP connectors, "
            "and the saved trained model artifacts."
        ),
        "limitations": [
            "PASS means offline acceptance criteria passed; it is not production certification.",
            "The trained datasets and risk targets are synthetic/scenario-defined.",
            "The RAG metrics use metadata-based proxy relevance, not human judgments.",
            "Live LLM response quality and provider connectivity were not exercised.",
            "Production identity/authentication, WORM audit storage, monitoring and incident response integrations remain open work.",
            "Part 6.4 identified RAG degraded-mode and orchestration idempotency gaps; they remain explicitly open.",
        ],
    }
    report_path = output_dir / "SPIDY_Part6_6_Final_Acceptance_Report.json"
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    return report
