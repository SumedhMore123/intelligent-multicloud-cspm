"""Persist and collect per-user scan and AWS Security Hub notifications."""

import hashlib
import json
import threading
import uuid
from pathlib import Path
from urllib.parse import urlsplit

from botocore.exceptions import BotoCoreError, ClientError

from cloud_credentials import create_aws_session


ALERT_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM"}
MAX_NOTIFICATIONS = 500


class NotificationStoreError(RuntimeError):
    """A notification state error safe to report to the dashboard."""


class NotificationService:
    def __init__(self):
        self._locks = {}
        self._locks_lock = threading.Lock()

    def _lock_for(self, subject):
        with self._locks_lock:
            return self._locks.setdefault(subject, threading.Lock())

    @staticmethod
    def _state_path(directory):
        return Path(directory) / "notifications.json"

    @staticmethod
    def _read_state(path):
        if not path.exists():
            return {
                "initialized": False,
                "scan_jobs": {},
                "scan_fingerprints": {},
                "notifications": [],
            }
        try:
            state = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            raise NotificationStoreError(
                "Saved notification state could not be read."
            ) from None
        if (
            not isinstance(state, dict)
            or not isinstance(state.get("notifications"), list)
            or not all(isinstance(item, dict) for item in state["notifications"])
        ):
            raise NotificationStoreError("Saved notification state is invalid.")
        state.setdefault("initialized", True)
        state.setdefault("scan_jobs", {})
        state.setdefault("scan_fingerprints", {})
        if (
            not isinstance(state["scan_jobs"], dict)
            or not isinstance(state["scan_fingerprints"], dict)
            or not all(
                isinstance(signatures, list)
                and all(isinstance(signature, str) for signature in signatures)
                for signatures in state["scan_fingerprints"].values()
            )
        ):
            raise NotificationStoreError("Saved notification state is invalid.")
        return state

    @staticmethod
    def _write_state(path, state):
        temporary = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            temporary.write_text(json.dumps(state, indent=2), encoding="utf-8")
            temporary.replace(path)
        except OSError as error:
            try:
                temporary.unlink(missing_ok=True)
            except OSError as cleanup_error:
                raise NotificationStoreError(
                    "Notification state could not be saved or cleaned up."
                ) from cleanup_error
            raise NotificationStoreError(
                "Notification state could not be saved."
            ) from error

    @staticmethod
    def _eligible(finding):
        severity = str(finding.get("severity", "")).upper()
        status = str(finding.get("status", "")).upper()
        return severity in ALERT_SEVERITIES and status == "OPEN"

    @staticmethod
    def _finding_signature(finding):
        stable_id = finding.get("finding_id") or "|".join(
            str(finding.get(key, ""))
            for key in ("cloud", "domain", "resource_type", "resource_id", "finding")
        )
        raw = f"{stable_id}|{str(finding.get('severity', '')).upper()}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    @classmethod
    def _scan_notification(cls, kind, job_id, finding):
        signature = cls._finding_signature(finding)
        notification_id = f"scan:{kind}:{job_id}:{signature}"
        return {
            "id": notification_id,
            "source": "Scheduled scan",
            "title": str(finding.get("finding") or "New security finding")[:240],
            "severity": str(finding.get("severity", "MEDIUM")).upper(),
            "cloud": str(finding.get("cloud", "Unknown")),
            "domain": str(finding.get("domain") or finding.get("category") or kind.title()),
            "resource_id": str(finding.get("resource_id", ""))[:512],
            "detected_at": str(finding.get("detected_at") or ""),
            "finding": finding,
            "read": False,
        }

    @staticmethod
    def _security_hub_notifications(event):
        detail = event.get("detail", {}) if isinstance(event, dict) else {}
        findings = detail.get("findings", []) if isinstance(detail, dict) else []
        if not isinstance(findings, list):
            return []
        notifications = []
        for item in findings:
            if not isinstance(item, dict):
                continue
            severity_value = item.get("Severity")
            severity = str(
                severity_value.get("Label", "")
                if isinstance(severity_value, dict)
                else ""
            ).upper()
            workflow_value = item.get("Workflow")
            workflow = (
                workflow_value.get("Status", "NEW")
                if isinstance(workflow_value, dict)
                else "NEW"
            )
            workflow = str(workflow).upper()
            record_state = str(item.get("RecordState", "ACTIVE")).upper()
            if (
                severity not in ALERT_SEVERITIES
                or workflow == "RESOLVED"
                or record_state != "ACTIVE"
            ):
                continue
            resources = item.get("Resources")
            if not isinstance(resources, list):
                resources = []
            resource = resources[0] if resources and isinstance(resources[0], dict) else {}
            finding_id = str(item.get("Id") or event.get("id") or "")
            timestamp = str(
                item.get("UpdatedAt")
                or item.get("FirstObservedAt")
                or event.get("time")
                or ""
            )
            finding = {
                "finding_id": finding_id,
                "rule_id": finding_id,
                "cloud": "AWS",
                "domain": "Cloud Security",
                "category": str(
                    item.get("Types", ["Security Hub"])[0]
                    if isinstance(item.get("Types"), list) and item["Types"]
                    else "Security Hub"
                ),
                "finding": str(item.get("Title") or "AWS Security Hub finding")[:240],
                "description": str(item.get("Description") or "")[:2000],
                "severity": severity,
                "status": "OPEN",
                "resource_type": str(resource.get("Type") or ""),
                "resource_id": str(resource.get("Id") or ""),
                "evidence": (
                    item.get("ProductFields")
                    if isinstance(item.get("ProductFields"), dict)
                    else {}
                ),
                "recommendation": str(
                    (
                        item.get("Remediation", {}).get("Recommendation", {}).get("Text", "")
                        if isinstance(item.get("Remediation"), dict)
                        and isinstance(item["Remediation"].get("Recommendation"), dict)
                        else ""
                    )
                )[:2000],
                "detected_at": timestamp,
                "source": "aws-security-hub",
            }
            notifications.append({
                "id": f"security-hub:{finding_id}:{timestamp}",
                "source": "AWS Security Hub",
                "title": finding["finding"],
                "severity": severity,
                "cloud": "AWS",
                "domain": "Cloud Security",
                "resource_id": finding["resource_id"][:512],
                "detected_at": timestamp,
                "finding": finding,
                "read": False,
            })
        return notifications

    @classmethod
    def _parse_sqs_body(cls, body):
        payload = json.loads(body)
        if isinstance(payload, dict) and isinstance(payload.get("Message"), str):
            payload = json.loads(payload["Message"])
        if not isinstance(payload, dict):
            return []
        return cls._security_hub_notifications(payload)

    @staticmethod
    def _aws_session(config, credentials, queue_url):
        host = urlsplit(queue_url).hostname or ""
        queue_region = host.split(".")[1] if host.startswith("sqs.") else None
        return create_aws_session(
            profile_name=config.get("profile_name") or None,
            region_name=queue_region or config.get("region_name") or None,
            role_arn=config.get("role_arn") or None,
            aws_credentials=credentials,
        )

    def _poll_sqs(self, config, credentials):
        queue_url = config.get("event_queue_url")
        if not queue_url:
            return [], [], None
        if config.get("credential_mode") == "direct" and not credentials:
            return [], [], "Re-enter direct AWS credentials to read the Security Hub event queue."
        client = None
        notifications = []
        receipt_handles = []
        try:
            client = self._aws_session(config, credentials, queue_url).client("sqs")
            response = client.receive_message(
                QueueUrl=queue_url,
                MaxNumberOfMessages=10,
                WaitTimeSeconds=0,
                MessageAttributeNames=["All"],
            )
            for message in response.get("Messages", []):
                notifications.extend(self._parse_sqs_body(message.get("Body", "")))
                receipt_handles.append(message["ReceiptHandle"])
        except (
            AttributeError,
            ClientError,
            BotoCoreError,
            KeyError,
            TypeError,
            ValueError,
        ) as error:
            if isinstance(error, ClientError):
                code = error.response.get("Error", {}).get("Code", "AWS error")
                return notifications, receipt_handles, (
                    f"Could not read the Security Hub event queue ({code}). "
                    "Check SQS permissions and the EventBridge queue configuration."
                )
            return notifications, receipt_handles, "Could not read or parse the Security Hub event queue."
        finally:
            if client:
                client.close()
        return notifications, receipt_handles, None

    def _delete_sqs_messages(self, config, credentials, receipt_handles):
        if not receipt_handles:
            return None
        queue_url = config["event_queue_url"]
        client = None
        try:
            client = self._aws_session(config, credentials, queue_url).client("sqs")
            for receipt_handle in receipt_handles:
                client.delete_message(
                    QueueUrl=queue_url,
                    ReceiptHandle=receipt_handle,
                )
        except (ClientError, BotoCoreError) as error:
            if isinstance(error, ClientError):
                code = error.response.get("Error", {}).get("Code", "AWS error")
                return (
                    f"Could not acknowledge a Security Hub queue message ({code}). "
                    "It will be retried on the next notification check."
                )
            return "Could not acknowledge Security Hub queue messages; they will be retried."
        finally:
            if client:
                client.close()
        return None

    def poll(self, subject, directory, scan_results, aws_config=None, aws_credentials=None):
        path = self._state_path(directory)
        with self._lock_for(subject):
            is_new_state = not path.exists()
            state = self._read_state(path)
            notifications = state["notifications"]
            known_ids = {item.get("id") for item in notifications if isinstance(item, dict)}
            event_notifications = []
            event_receipts = []
            event_error = None
            if aws_config:
                event_notifications, event_receipts, event_error = self._poll_sqs(
                    aws_config, aws_credentials
                )
            for notification in event_notifications:
                if notification["id"] not in known_ids:
                    notifications.append(notification)
                    known_ids.add(notification["id"])

            for kind, result in scan_results.items():
                if not isinstance(result, dict):
                    continue
                job_id = result.get("job_id")
                if not job_id or state["scan_jobs"].get(kind) == job_id:
                    continue
                current = {}
                previous_signatures = set(state["scan_fingerprints"].get(kind, []))
                for finding in result.get("findings", []):
                    if not isinstance(finding, dict) or not self._eligible(finding):
                        continue
                    signature = self._finding_signature(finding)
                    current[signature] = finding
                    if (
                        not (is_new_state and not state["initialized"])
                        and signature not in previous_signatures
                    ):
                        notification = self._scan_notification(kind, job_id, finding)
                        if notification["id"] not in known_ids:
                            notifications.append(notification)
                            known_ids.add(notification["id"])
                signatures = set(current)
                if result.get("outcome") == "PARTIAL":
                    signatures.update(previous_signatures)
                state["scan_fingerprints"][kind] = sorted(signatures)
                state["scan_jobs"][kind] = job_id
            state["initialized"] = True
            state["notifications"] = notifications[-MAX_NOTIFICATIONS:]
            self._write_state(path, state)
            if aws_config and event_receipts:
                delete_error = self._delete_sqs_messages(
                    aws_config, aws_credentials, event_receipts
                )
                if delete_error:
                    event_error = f"{event_error} {delete_error}" if event_error else delete_error
            ordered = sorted(
                state["notifications"],
                key=lambda item: str(item.get("detected_at") or ""),
                reverse=True,
            )
            return {
                "notifications": ordered,
                "unread_count": sum(not item.get("read", False) for item in ordered),
                "event_queue_configured": bool(
                    aws_config and aws_config.get("event_queue_url")
                ),
                "event_error": event_error,
            }

    def mark_all_read(self, subject, directory):
        path = self._state_path(directory)
        with self._lock_for(subject):
            state = self._read_state(path)
            for notification in state["notifications"]:
                if isinstance(notification, dict):
                    notification["read"] = True
            self._write_state(path, state)
            return {"unread_count": 0}
