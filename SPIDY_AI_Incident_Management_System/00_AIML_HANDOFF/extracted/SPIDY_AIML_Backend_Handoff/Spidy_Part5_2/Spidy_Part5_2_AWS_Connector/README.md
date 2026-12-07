# Spidy Part 5.2 — AWS Read-only Connector

## Scope
Implements `AwsReadOnlyConnector`, compatible with the Part 5.1 `CloudConnector`
contract. Discovers EC2 instances/security groups, S3 buckets and selected bucket
public-access controls, and IAM role trust policies. All API operations are read-only.

## Files
- `spidy_aws_connector.py`: Boto3 connector.
- `spidy_cloud_connector_architecture.py`: matching Part 5.1 contract.
- `data/spidy_aws_readonly_iam_policy.json`: minimal read-only policy guidance.
- `test_part5_2.py`: offline mock-client tests.

## Google Colab setup
Upload `Spidy_Part5_2_AWS_Connector.zip`, then run:

```python
%pip install -q boto3
from pathlib import Path
from zipfile import ZipFile
from google.colab import files
import sys

ZIP_NAME = "Spidy_Part5_2_AWS_Connector.zip"
uploaded = files.upload()
if ZIP_NAME not in uploaded:
    raise FileNotFoundError(f"Upload exactly {ZIP_NAME}")

DEST = Path("/content/Spidy_Part5_2")
DEST.mkdir(parents=True, exist_ok=True)
with ZipFile(Path("/content") / ZIP_NAME) as zf:
    zf.extractall(DEST)

CODE_DIR = DEST / "Spidy_Part5_2_AWS_Connector"
sys.path.insert(0, str(CODE_DIR))

from spidy_aws_connector import AwsReadOnlyConnector
from spidy_cloud_connector_architecture import ConnectorPolicy, ConnectorRegistry, SpidyCloudConnectorArchitecture
print("AWS connector modules imported.")
```

## Offline test
```python
%run "$CODE_DIR/test_part5_2.py"
```

## Optional live read-only AWS test
Configure AWS credentials through an existing AWS profile, environment-based
credential provider, or an attached IAM role. Do not paste keys into code or upload
them into the ZIP. Then:

```python
import os
from spidy_aws_connector import AwsReadOnlyConnector
from spidy_cloud_connector_architecture import ConnectorPolicy, ConnectorRegistry, SpidyCloudConnectorArchitecture

AWS_REGION = os.getenv("AWS_DEFAULT_REGION", "ap-south-1")
aws = AwsReadOnlyConnector(region_name=AWS_REGION, profile_name=None, policy=ConnectorPolicy())
health = aws.connect()
print(health)

if not health.connected:
    print("Connection failed; see safe warning codes:", aws.last_warnings)
else:
    print("Resources:", len(aws.list_resources()))
    print("Scan summary:", aws.last_scan_summary)
    findings = aws.list_findings()
    print("Findings:", len(findings))
    print("Scan summary:", aws.last_scan_summary)
```

The connector only calls read/list/describe/get APIs. It never runs remediation.
Missing permission warnings mean the scan is incomplete; do not interpret an empty
finding list as proof that the account is secure. Some bucket-level checks do not
replace account-level, organization-level, or full AWS Security Hub/Config coverage.

## Suggested narrowly scoped permissions
See `data/spidy_aws_readonly_iam_policy.json`. Review the policy in your AWS account
and adapt resource ARNs and region scope to your environment. IAM ListRoles and EC2
Describe actions may require `Resource: "*"`. Do not attach AdministratorAccess.
