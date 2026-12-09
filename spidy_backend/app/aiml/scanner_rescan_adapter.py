"""Adapter for the canonical data scanner; it never invents a resolution."""
from __future__ import annotations

from typing import Any

class CanonicalScannerRescanAdapter:
    """Use only the existing S3 data scanner when an injected read-only client exists.

    Other resources deliberately remain pending: the canonical scanner currently
    has no resource-targeted API for them.
    """
    def __init__(self, s3_client: Any | None = None, scan_buckets_fn: Any | None = None):
        self.s3_client = s3_client
        self.scan_buckets_fn = scan_buckets_fn

    def rescan(self, *, provider: str, account_id: str, resource_id: str, finding: Any) -> dict[str, Any]:
        if provider != "AWS" or not resource_id.startswith("arn:aws:s3:::"):
            return {"status": "VERIFICATION_PENDING", "reference": None}
        if self.s3_client is None:
            return {"status": "VERIFICATION_PENDING", "reference": None}
        if self.scan_buckets_fn is None:
            try:
                from data_scanner.scanner import scan_buckets
            except ImportError:
                return {"status": "SCANNER_UNAVAILABLE", "reference": None}
        else:
            scan_buckets = self.scan_buckets_fn
        rows = scan_buckets(self.s3_client)
        # The canonical data scanner reports S3 bucket names rather than ARNs.
        # Keep the comparison narrow instead of attempting to transform results
        # into a different scanner contract.
        bucket_name = resource_id.rsplit(":::", 1)[-1]
        matching = [row for row in rows if getattr(row, "resource_id", None) == bucket_name and getattr(row, "rule_id", None) == finding.rule_id]
        return {
            "status": "COMPLETED", "finding_id": finding.id, "resource_id": resource_id,
            "finding_present": bool(matching), "evidence_confirmed": True,
            "provider_state_verified": True, "reference": "canonical-data-scanner",
        }
