# Spidy Part 5.4 — GCP Read-only Connector

## Scope
Implements `GCPReadOnlyConnector` using Google Cloud Python clients.

Read-only coverage:
- Compute Engine VM inventory across zones (`InstancesClient.aggregated_list`)
- VPC firewall rule inventory and public ingress checks
- Cloud Storage bucket configuration, IAM public principals, Public Access Prevention (PAP), Uniform Bucket-Level Access (UBLA)
- Project-level IAM public principals using Resource Manager v3

## Package contents
- `spidy_gcp_connector.py`
- `spidy_cloud_connector_architecture.py` (matching Part 5.1 contract)
- `test_part5_4.py` (offline fake-client tests)
- `requirements_part5_4.txt`

## Google Colab
Upload `Spidy_Part5_4_GCP_Connector.zip`, then run:

```python
import sys, subprocess
from pathlib import Path
from zipfile import ZipFile
from google.colab import files

subprocess.check_call([sys.executable, "-m", "pip", "install", "-q",
    "google-auth", "google-cloud-compute", "google-cloud-storage",
    "google-cloud-resource-manager"])

ZIP_NAME = "Spidy_Part5_4_GCP_Connector.zip"
uploaded = files.upload()
if ZIP_NAME not in uploaded:
    raise FileNotFoundError(f"Upload exactly {ZIP_NAME}")

DEST = Path("/content/Spidy_Part5_4")
DEST.mkdir(parents=True, exist_ok=True)
with ZipFile(Path("/content") / ZIP_NAME) as zf:
    zf.extractall(DEST)
CODE_DIR = DEST / "Spidy_Part5_4_GCP_Connector"
sys.path.insert(0, str(CODE_DIR))

from spidy_gcp_connector import GCPReadOnlyConnector
from spidy_cloud_connector_architecture import ConnectorPolicy
print("Part 5.4 connector imported.")
```

## Run offline tests (no credentials/network)
```python
import runpy
runpy.run_path(str(CODE_DIR / "test_part5_4.py"), run_name="__main__")
```

## Optional live GCP test
Set `GOOGLE_CLOUD_PROJECT` to your project ID and configure Application Default
Credentials. In Colab, use the Cloud SDK's user authentication flow if appropriate,
or mount a service-account credential through Colab Secrets securely. Do not paste
private key JSON into notebook cells, print it, or upload it into this ZIP.

The principal should have only the permissions required to list Compute Engine VMs,
list VPC firewall rules, list/get Cloud Storage buckets and get the project IAM
policy. Verify exact permissions in IAM before scanning. Enable the relevant APIs:
Compute Engine API, Cloud Storage API and Cloud Resource Manager API.

```python
import os
from spidy_gcp_connector import GCPReadOnlyConnector
from spidy_cloud_connector_architecture import ConnectorPolicy

gcp = GCPReadOnlyConnector(
    project_id=os.environ["GOOGLE_CLOUD_PROJECT"],
    policy=ConnectorPolicy(dry_run=True, allow_write_operations=False)
)
health = gcp.connect()
print(health)
if health.connected:
    resources = gcp.list_resources()
    print("Resources:", len(resources), gcp.last_scan_summary)
    findings = gcp.list_findings()
    print("Findings:", len(findings), gcp.last_scan_summary)
else:
    print("Connection warnings:", gcp.last_warnings)
gcp.close()
```

## Interpretation and limitations
- A `allUsers` or `allAuthenticatedUsers` bucket IAM grant is reported as a potential exposure when bucket PAP is not explicitly `enforced`. An ancestor organization policy can still enforce PAP; this connector does not inspect ancestor policy, so verify effective policy.
- Existing public bucket IAM bindings may remain visible even when PAP is enforced; PAP overrides public access. The connector therefore does not report those bindings as an effective public-exposure finding when PAP is enforced.
- Disabled UBLA is a configuration observation, not proof of public access. ACLs are not enumerated in this Part 5.4 scan.
- Project-level IAM and bucket-level IAM are evaluated separately. Project IAM bindings may also affect bucket access; the connector does not fully compute inherited effective permissions.
- Firewall scan flags source ranges `0.0.0.0/0` and `::/0`, then ranks exposed ports/protocols. It does not compute effective network reachability across routes, hierarchical firewall policies, or target tags.
- Permission/API errors appear in `last_warnings`. A scan with warnings is incomplete; an empty findings list must not be treated as proof of security.
- No GCP write operation or remediation is implemented.
