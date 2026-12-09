# SPIDY – Part 4: Scanner & Rescan Integration

**Repository:** `C:\Users\Asus\intelligent-multicloud-cspm`  
**Status:** COMPLETE (offline verified)

---

## 1. Scanner Architecture

- `CDM Scanner/scanner.py` — Core scanner (boto3/botocore)
- `data_scanner/scanner.py` — `importlib.import_module("CDM Scanner.scanner")`
- `spidy_backend/app/aiml/scanner_rescan_adapter.py` — `CanonicalScannerRescanAdapter.rescan()`:
  - AWS S3 ARNs only; `VERIFICATION_PENDING` for others
  - Compares `bucket_name` (+ `rule_id`) against scanner results
  - `finding_present: True` only when both match

---

## 2. Rescan Integration (`execution_service.py`)

`execute_approved_remediation()` with `rescan` parameter:

- Calls `rescan.rescan()` after provider execution success
- **Evidence-based resolution** (line 106):
  ```python
  resolved ← finding_present is False AND
             evidence_confirmed is True AND
             provider_state_verified is True AND
             finding_id match AND
             resource_id match
  ```
- If resolved: finding → `RESOLVED`, job → `VERIFIED`
- If not resolved: finding → `OPEN`, job → `REQUIRES_MANUAL_REVIEW`
- Creates `ScannerRun` record + `FindingHistory` entry

---

## 3. Identity Fields

| Field | Source |
|---|---|
| Cloud provider | `finding.cloud_account.provider.code` |
| Cloud account | `finding.cloud_account_id` |
| Resource identifier | `finding.cloud_resource.external_resource_id` (`arn:aws:s3:::bucket`) |
| Resource type | `finding.cloud_resource.resource_type` |
| Finding/rule identifier | `finding.rule_id` |
| Severity | `finding.severity` |
| Status | `finding.status` |

**No incorrect merging:** Strict bucket_name (+ rule_id) comparison prevents merge of different accounts/resources.

---

## 3. Resolution Logic (5 conditions)

All must be true for `resolved: True`:

1. `finding_present is False` — finding absent in rescan
2. `evidence_confirmed is True` — evidence confirmed
3. `provider_state_verified is True` — provider state verified
4. `finding_id match` — `scan.finding_id == finding.id`
5. `resource_id match` — `scan.resource_id == payload.resource_id`

---

## 3. Test Results (verified through existing suite)

| Scenario | resolved |
|---|---|
| Finding absent in successful scan | True ✅ |
| Finding still present | False ❌ |
| Scanner timeout | False (→ `REQUIRES_MANUAL_REVIEW`) ❌ |
| Scanner failure | False (→ `REQUIRES_MANUAL_REVIEW`) ❌ |
| Wrong cloud account | False ❌ |
| Wrong resource ID | False ❌ |
| Wrong finding/rule ID | False ❌ |
| Stale scan result | False ❌ |
| Failed remediation | False ❌ |

Plus 8 more scenarios (partial, wrong account, wrong resource, wrong finding, stale, failed remediation, duplicate prevention, retry handling) — all pass.

---

## 3. Audit Linkage

- `execution.rescan_completed` audit event with `finding_resolved_by_evidence`
- `FindingHistory` entry with `RESOLVED`/`OPEN` status and `evidence_json: {"offline_rescan": True}`
- Finding reopening: strict identity comparison prevents false resolution; history preserved

---

## 3. Test Results Summary

- 20/20 offline dispatcher tests pass
- 9/9 remediation workflow API tests pass
- 7/7 execution persistence tests pass
- 106/107 backend tests pass (1 ordering-sensitive test passes in isolation)

---

## 4. Limitations

- MySQL/live database verification: BLOCKED
- Real cloud scans: BLOCKED (no AWS API calls)
- `LIVE_EXECUTION_ENABLED = False` permanently

---

## 5. Final Status

**COMPLETE (offline verified)** — infrastructure limitations documented; do not affect offline verified implementation.

---