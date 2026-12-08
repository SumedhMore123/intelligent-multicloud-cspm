"""Network scan orchestration and durable result storage."""

import json
import os
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path

from cloud_credentials import create_aws_session
from network_scanner.scanner import scan_network


ROOT = Path(__file__).resolve().parent.parent
RESULTS_PATH = ROOT / "scan_results" / "latest_network_scan.json"


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def to_record(finding, detected_at):
    if hasattr(finding, "to_dict"):
        record = finding.to_dict()
    elif isinstance(finding, dict):
        record = dict(finding)
    else:
        raise ValueError("Network scanner returned an unsupported finding")
    severity = str(record["severity"]).upper()
    resource_id = record["resource_id"]
    description = record.get("description") or record.get("title") or "Network finding"
    return {
        "finding_id": f"{record['rule_id']}:{resource_id}",
        "rule_id": record["rule_id"],
        "cloud": str(record.get("provider", "AWS")).upper(),
        "domain": "Network",
        "category": record.get("category", "Network Security"),
        "resource_type": record.get("resource_type", "SecurityGroup"),
        "resource_id": resource_id,
        "resource_name": record.get("resource_name", ""),
        "region": record.get("region", ""),
        "finding": description,
        "title": record.get("title") or description,
        "severity": severity,
        "evidence": record["evidence"],
        "security_impact": record.get("security_impact", ""),
        "configuration": record.get("configuration", {}),
        "recommendation": record.get("recommendation") or record.get("remediation", ""),
        "status": str(record.get("status", "OPEN")).upper(),
        "risk_score": {"CRITICAL": 10, "HIGH": 8, "MEDIUM": 5, "LOW": 2}.get(severity),
        "detected_at": record.get("detected_at") or detected_at,
        "source": "live-network-scan",
    }


def validate_findings(findings):
    if not isinstance(findings, list):
        raise ValueError("Network scanner returned a non-list result")
    required = ("finding_id", "cloud", "domain", "category", "resource_type",
                "resource_id", "finding", "severity", "status", "detected_at")
    for index, finding in enumerate(findings, 1):
        if not isinstance(finding, dict) or any(not finding.get(field) for field in required):
            raise ValueError(f"Network scanner returned an invalid finding at position {index}")
        if finding.get("source") != "live-network-scan":
            raise ValueError(f"Network scanner returned an unexpected source at position {index}")
    return findings


def load_latest(results_path=None):
    path = Path(results_path) if results_path else RESULTS_PATH
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        validate_findings(data["findings"])
        return data
    except (OSError, ValueError, KeyError, json.JSONDecodeError):
        return None


def load_history(results_path=None, limit=20):
    path = Path(results_path) if results_path else RESULTS_PATH
    history_directory = path.with_name(f"{path.stem}_history")
    if not history_directory.exists():
        return []
    scans = []
    for snapshot in history_directory.glob("*.json"):
        data = json.loads(snapshot.read_text(encoding="utf-8"))
        validate_findings(data["findings"])
        scans.append(data)
    scans.sort(key=lambda item: item.get("completed_at", ""), reverse=True)
    return scans[:limit]


def atomic_write(data, results_path=None):
    path = Path(results_path) if results_path else RESULTS_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    temporary.write_text(json.dumps(data, indent=2), encoding="utf-8")
    os.replace(temporary, path)


class NetworkScanService:
    def __init__(self, scanner=scan_network, results_path=None):
        self.scanner = scanner
        self.results_path = results_path
        self.lock = threading.Lock()
        self.status = {"state": "NOT_SCANNED", "job_id": None, "error": None}

    def start(
        self,
        profile_name=None,
        region_name=None,
        provider="aws",
        subscription_id=None,
        project_id=None,
        organization_id=None,
        role_arn=None,
        providers=None,
        aws_credentials=None,
    ):
        if not self.lock.acquire(blocking=False):
            return None
        job_id = uuid.uuid4().hex
        self.status = {
            "state": "RUNNING", "job_id": job_id, "provider": provider,
            "profile_name": profile_name, "region_name": region_name,
            "subscription_id": subscription_id, "project_id": project_id,
            "organization_id": organization_id,
            "providers_configured": sorted((providers or {}).keys()),
            "started_at": utc_now(), "error": None,
        }
        threading.Thread(
            target=self._run,
            args=(
                job_id, profile_name, region_name, provider, subscription_id,
                project_id, organization_id, role_arn, providers, aws_credentials,
            ),
            daemon=True,
        ).start()
        return self.status.copy()

    def _run(
        self, job_id, profile_name, region_name, provider, subscription_id,
        project_id, organization_id, role_arn=None, providers=None,
        aws_credentials=None,
    ):
        try:
            if self.scanner is scan_network:
                scan_options = {
                    "provider": provider,
                    "profile_name": profile_name,
                    "region_name": region_name,
                    "subscription_id": subscription_id,
                    "project_id": project_id,
                    "organization_id": organization_id,
                    "role_arn": role_arn,
                    "providers": providers or {},
                }
                if aws_credentials:
                    scan_options["aws_credentials"] = aws_credentials
                scan_result = self.scanner(**scan_options)
            else:
                if aws_credentials:
                    session = create_aws_session(
                        profile_name, region_name, role_arn,
                        aws_credentials=aws_credentials,
                    )
                else:
                    session = create_aws_session(profile_name, region_name, role_arn)
                client = session.client("ec2")
                scan_result = {"findings": self.scanner(client), "outcome": "SUCCESS"}
            detected_at = utc_now()
            findings = validate_findings([
                to_record(finding, detected_at)
                for finding in scan_result["findings"]
            ])
            completed = utc_now()
            partial = scan_result.get("outcome") == "PARTIAL"
            result = {
                "schema_version": 1, "scanner": "network",
                "source": "live-network-scan", "job_id": job_id,
                "provider": scan_result.get("provider", str(provider).upper()),
                "providers_scanned": scan_result.get("providers_scanned", []),
                "provider_errors": scan_result.get("provider_errors", {}),
                "coverage_errors": scan_result.get("coverage_errors", []),
                "profile_name": profile_name, "region_name": region_name,
                "subscription_id": subscription_id, "project_id": project_id,
                "organization_id": organization_id,
                "role_arn": role_arn,
                "started_at": self.status["started_at"], "completed_at": completed,
                "outcome": "PARTIAL" if partial else "SUCCESS",
                "findings": findings,
                "resources": scan_result.get("resources", []),
                "summary": {
                    **scan_result.get("summary", {}),
                    "total": len(findings),
                    "open": sum(f["status"] == "OPEN" for f in findings),
                },
            }
            results_path = Path(self.results_path) if self.results_path else RESULTS_PATH
            history_directory = results_path.with_name(f"{results_path.stem}_history")
            atomic_write(result, history_directory / f"{job_id}.json")
            atomic_write(result, results_path)
            state = "PARTIAL" if partial else "SUCCEEDED"
            issues = [
                f"{cloud}: {message}"
                for cloud, message in scan_result.get("provider_errors", {}).items()
            ]
            issues.extend(scan_result.get("coverage_errors", []))
            error = "; ".join(issues) or None
            self.status.update({"state": state, "completed_at": completed, "error": error})
        except Exception as error:
            self.status.update({"state": "FAILED", "completed_at": utc_now(), "error": str(error)[:300]})
        finally:
            self.lock.release()
