# Intelligent Multi-Cloud Security Posture Management Platform

An undergraduate cybersecurity project for building a practical Cloud Security Posture Management (CSPM) platform that discovers cloud resources, detects security misconfigurations, stores findings, and uses AI/ML to analyze and prioritize security issues.

## Project Overview

The platform is designed to monitor cloud environments such as:

- AWS
- Microsoft Azure
- Google Cloud Platform (GCP) — planned/extensible

The system follows this high-level flow:

Cloud Providers → API Connectors → Resource Discovery → Asset Inventory → CSPM Security Scanning → Security Findings → AI/ML Analysis → CSPM Dashboard → Reports & Alerts

## Core Security Areas

### IAM & Access Security
- Excessive permissions
- MFA-related checks
- IAM policy security
- Least-privilege checks
- Credential-related checks

### Infrastructure & Network Security
- Public exposure
- Open ports
- Security Group / NSG misconfigurations
- Network security checks
- Internet-exposed resources

### Data, Monitoring & Compliance
- Public storage
- Encryption configuration
- Logging and monitoring
- CIS-related checks
- Compliance gaps

## AI/ML Intelligence Layer

The AI/ML layer operates on findings produced by the CSPM scanners. Planned capabilities include:

- Finding prioritization
- Finding correlation
- Context-aware remediation recommendations
- Natural-language security summaries

The initial security detection remains rule-based; AI/ML is used to analyze and interpret the resulting findings.

## Current Development Status

The first development milestone is the AWS Infrastructure & Network Security scanner.

Current capabilities:

- Connect to AWS using Boto3
- Discover AWS Security Groups
- Read inbound Security Group rules
- Generate standardized security findings
- Detect `NET-001: SSH exposed to the Internet`
- Identify the affected Security Group by name and ID
- Scan S3 bucket ACLs for public access with `DATA-001`
- Check S3 default server-side encryption with `DATA-002`

## Current Project Structure

```text
intelligent-multicloud-cspm/
├── backend/                 # API, authentication, cloud connections, and tests
├── network_scanner/         # Multi-provider network inventory and analysis
├── data_scanner/            # Data-security scanner and rules
├── iam-scanner/             # IAM scanner
├── Dashboard/
│   ├── code/                # Dashboard pages, styles, and client-side scripts
│   └── README.md
├── cloud_credentials.py     # Shared AWS session creation
├── start-dashboard.*        # Windows dashboard launchers
├── stop-dashboard.*         # Windows dashboard shutdown launchers
├── requirements.txt
├── .env.example             # OIDC settings template; copy to ignored .env
└── README.md
```

The root also contains the ML notebooks, their sample dataset/package, and a
project handoff PDF. Dashboard logs, scan results, Python environments,
dependency caches, and local `.env` files are generated/local-only and excluded
by `.gitignore`.

## Finding Structure

Security findings are represented using a common structure so that findings from different scanners can later be stored in the same database and consumed by the AI/ML layer.

Example fields:

```text
rule_id
resource_name
resource_id
category
severity
description
evidence
recommendation
status
```

Example:

```text
Rule ID: NET-001
Resource Name: cspm-test-public-ssh
Resource ID: sg-xxxxxxxx
Category: Network Security
Severity: HIGH
Description: SSH exposed to the Internet
Evidence: TCP port 22 allows 0.0.0.0/0
Recommendation: Restrict SSH access to trusted IP ranges.
Status: OPEN
```

## Technology Stack

- Python
- Boto3
- AWS APIs
- Git & GitHub
- Pytest
- AI/ML components — planned
- Static dashboard available under `Dashboard/code`
- Scanner-to-dashboard serialization adapter available under `network_scanner/integrations`

## Security Principles

The project follows basic cloud-security engineering principles:

- Least privilege
- Read-only access for scanning where possible
- No hard-coded credentials
- Modular security rules
- Standardized findings
- Test environments for intentionally insecure configurations

## Development Roadmap

1. Complete AWS network-security checks
2. Add EC2/VPC security checks
3. Add IAM security scanner
4. Add data, monitoring, and compliance scanner
5. Expose scanner results through a centralized findings API
6. Integrate a centralized findings database
7. Develop AI/ML analysis
8. Build the centralized CSPM dashboard
9. Add reporting and notifications
10. Extend the platform toward multi-cloud support

## Dashboard integration contract

`network_scanner.integrations.dashboard.to_dashboard_finding()` converts the
canonical scanner finding into the dashboard record shape. The dashboard
normally uses its bundled sample data, but
`Dashboard/code/integration-config.js` can opt into an endpoint that returns
either a JSON array or `{ "findings": [...] }`. This keeps scanner, API, and
UI responsibilities separate while the findings API is being developed.

## Running a live IAM scan

## Quick-start dashboard

The dashboard uses OIDC Authorization Code flow with PKCE. Configure an OIDC
application with this callback URL:

```text
http://127.0.0.1:8765/auth/callback
```

Set the issuer, client ID, and client secret in the process environment before
starting the app. For example, in PowerShell:

```powershell
$env:OIDC_ISSUER = "https://your-provider.example/"
$env:OIDC_CLIENT_ID = "your-client-id"
$env:OIDC_CLIENT_SECRET = "your-client-secret"
$env:OIDC_REDIRECT_URI = "http://127.0.0.1:8765/auth/callback"
$env:CSPM_DASHBOARD_URL = "http://127.0.0.1:8000"
```

For a double-click launch from Windows Explorer, copy `.env.example` to `.env`
in the project root and replace the placeholder values. The launcher reads only
the OIDC/dashboard settings from this file; process environment variables take
precedence. `.env` is ignored by Git and must not be committed. Stop and restart
the dashboard after changing the file.

For an identity provider that requires client credentials in the token request
body, set `OIDC_TOKEN_AUTH_METHOD` to `client_secret_post`; the default is
`client_secret_basic`. Never commit the client secret. The backend verifies
the OIDC issuer, audience, nonce, expiration, and signature, and keeps session
tokens in HttpOnly cookies and server memory.

On Windows, double-click [`start-dashboard.bat`](./start-dashboard.bat). It
starts the authenticated dashboard and API together, then opens the sign-in
page at `http://127.0.0.1:8000/code/login.html`. Do not start a separate
`http.server`; it cannot enforce the dashboard access gate. Double-click
[`stop-dashboard.bat`](./stop-dashboard.bat) when you are finished.

Each OIDC identity has separate cloud-scope configuration, scan status, and
result files under a directory named by a hash of the issuer and subject. AWS
can use the server's SDK profile/credential chain or direct access-key entry;
Azure uses `DefaultAzureCredential`, and GCP uses Application Default
Credentials. OIDC sign-in does not exchange an identity-provider token for
cloud credentials. In a shared deployment, restrict backend identities and
permissions accordingly.

After signing in, open **Settings → Cloud Connections**:

- **AWS:** sign in with AWS CLI/SSO (`aws sso login` for an SSO profile), then
  choose **Detect AWS account**. The default SDK credential chain is used unless
  a profile or role is specified under **Advanced**. You can also save directly;
  the save action verifies the account. Alternatively, select **Enter access
  keys directly** and enter an active, matching access-key pair for a dedicated
  read-only IAM user. This form does not support temporary credentials that
  require a session token; use AWS CLI or SDK credentials for those.
  Direct keys are held in backend process memory for up to eight hours, and are
  cleared on logout or backend restart; only non-secret scope metadata is saved.
  Static IAM keys are not recommended for shared or hosted deployments.
- **Azure:** run `az login`, choose **Find subscriptions**, and select the
  subscription to scan.
- **Google Cloud:** run `gcloud auth application-default login`, set the
  intended project with `gcloud config set project <project-id>` if needed, and
  choose **Detect Google Cloud project**.

If AWS reports `InvalidClientTokenId` for direct entry, confirm the Access Key
ID and Secret Access Key are an active matching IAM key pair. Do not enter an
AWS console password, Google sign-in credentials, or temporary STS/SSO keys
(which also require a session token). For CLI/SDK credentials, verify the same
identity with `aws sts get-caller-identity` (add `--profile <profile>` for a
named profile). Refresh an AWS SSO session with `aws sso login --profile
<profile>`, or update the local profile credentials. When using the default
credential chain, check that stale AWS credential environment variables are
not overriding the profile.
Never paste cloud keys into the dashboard or chat.

Confirm the auto-filled connection label and choose **Test and save connection**.
The app saves the scope only after the provider check succeeds. AWS checks the
caller identity and, if configured, access to the Security Hub event queue;
Azure checks subscription access; Google Cloud checks network-list access.
Individual scans can still require additional read permissions, listed below.
Direct AWS keys are sent only to the loopback API, never returned to the page or
written to disk. Do not paste credentials into chat, source files, or logs.

For live notifications, optionally add a **Security Hub EventBridge SQS queue
URL** under AWS **Advanced**. In AWS, enable Security Hub, create an EventBridge
rule for Security Hub Findings events, and target that SQS queue. Its queue
policy must allow `events.amazonaws.com` to send messages from your rule.
The configured AWS identity needs `sqs:GetQueueAttributes`,
`sqs:ReceiveMessage`, and `sqs:DeleteMessage` on the queue. The dashboard reads
and deletes received messages after processing them.

On sign-in, users without a saved cloud connection land on the Cloud
Connections setup. They can connect a provider first or choose **Explore sample
dashboard**. Demo mode is clearly labeled; its bundled findings are not from
the user's cloud. After a connection is saved, the dashboard explains that live
results appear only after scans run and unscanned areas may still contain
sample findings.

Start the local API from the repository root:

```powershell
& .venv\Scripts\python.exe -m backend.server
```

After signing in, connect AWS in **Settings → Cloud Connections**, then select
**Run IAM scan**. The backend binds to `127.0.0.1:8765` and uses the saved CLI
profile or in-memory direct AWS credentials. The IAM scan requires only the
read operations used by the scanner: `iam:ListUsers`,
`iam:ListMFADevices`, `iam:ListAccessKeys`, `iam:GetAccessKeyLastUsed`, and
`iam:ListAttachedUserPolicies`.

Attach a read-only policy containing these actions to the identity used by
the scanner, for example:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "iam:ListUsers",
        "iam:ListMFADevices",
        "iam:ListAccessKeys",
        "iam:GetAccessKeyLastUsed",
        "iam:ListAttachedUserPolicies"
      ],
      "Resource": "*"
    }
  ]
}
```

The scanner does not create or modify IAM resources. The policy must be
attached by an AWS administrator; the scanner cannot grant itself access.

The Network Security page uses the same backend. Connect the selected provider
in **Settings → Cloud Connections**, then choose AWS, Azure, GCP, or all
connected providers and select **Run network scan**. An organization ID can also be supplied to include
organization-level hierarchical firewall policies. The provider SDKs are
listed in `requirements.txt`. Use read-only cloud identities.

The Dashboard's **Scan all resources** action runs AWS IAM and data scans when
AWS is connected, plus a network scan across all configured providers. It
refreshes the Dashboard with successful scan results; network access or
coverage errors are reported without discarding previous results.

The Findings Trend chart displays a rolling 30-day or 12-week view. If the
current findings contain fewer than two dated periods, it shows a clearly
labeled illustrative sample curve; those synthetic counts are for visualization
only and are not cloud findings or scan history.

While the backend is running, authenticated users with active sessions are
rescanned every five minutes. The shared notification bell polls every 30
seconds while a dashboard page is open; the Alerts page shows recent scheduled
scan notifications and configured AWS Security Hub events. Browser/dashboard
notifications require the local dashboard to remain open, and scheduled scans
stop when the backend process stops.

The scanner inventories compute, virtual networks, subnets, routes, gateways,
public IPs, firewall rules, and supported load-balancer entry points. It
calculates exposure from cloud configuration only and never sends traffic to
scanned addresses. AWS needs EC2 describe permissions for VPCs, subnets,
route tables, security groups, network ACLs, instances, interfaces, addresses,
internet/NAT gateways, and peerings; ELBv2 `DescribeLoadBalancers` enables
load-balancer inventory. Azure needs read access to Compute VMs and the
Network interfaces, public IPs, VNets, route tables, NSGs, firewalls, load
balancers, application gateways, and virtual network gateways it scans. GCP
needs read access to Compute instances, networks, subnets, routes, firewall
rules, addresses, forwarding rules, and routers. Scans with some unavailable
providers or services are marked partial and preserve the error/coverage
details instead of treating missing data as a clean assessment.

Results and aggregate resource/exposure/severity metrics are stored in
`scan_results/latest_network_scan.json` and replace only live Network records
in the shared dashboard collection. The displayed CIS-aligned score covers
only the network checks implemented by this scanner; it is not a full CIS
AWS, Azure, or GCP benchmark assessment.

The Data & Compliance page uses the saved AWS connection. Select **Run data
scan** to scan S3 bucket ACL and bucket-policy exposure, Public
Access Block context, and default encryption. The data scanner requires these
read-only permissions:
`s3:ListAllMyBuckets`, `s3:GetBucketAcl`, `s3:GetBucketPolicyStatus`,
`s3:GetBucketPublicAccessBlock`, `s3:ListBucket`, `s3:GetObjectAcl`, and
`s3:GetEncryptionConfiguration`. A bucket without a policy or Public Access
Block configuration is treated as a normal empty configuration; other
permission errors fail the scan instead of being reported as a clean result.
Object ACL scanning enumerates objects in each bucket, so scan duration and
required API calls increase with bucket size.
Results are stored in
`scan_results/latest_data_scan.json` and replace only live Data records in
the shared dashboard collection. An empty successful result is valid and
means no matching S3 findings were detected.

Successful results are atomically written to the generated
`scan_results/latest_iam_scan.json`; failed scans leave the previous success
untouched. The browser stores the latest successful live result in local
storage so the IAM page and main dashboard use the same live collection after
navigation or refresh. Before a live scan, the existing sample fixture
remains active.

## Scanner sources

The IAM scanner was copied from the repository's `iam-scanner` branch and the
S3/data scanner was copied from `feature/data-compliance`. These scanners are
kept in separate folders so they can be integrated into the common findings
pipeline without changing the existing network scanner.

## AI intelligence source

The repository's current AI intelligence deliverable is the read-only Google
Colab notebook [Security_Intelligence_Copilot_Fridat_Enhanced.ipynb](./Security_Intelligence_Copilot_Fridat_Enhanced.ipynb).
It uses the common scanner findings and related CSV exports as grounded
context for Gemini explanations, validates citations against retrieved
records, and does not connect to or modify AWS, Azure, or GCP environments.
The notebook installs `google-genai` and `ipywidgets` inside its Colab
environment; those packages are intentionally not added to the local scanner
runtime requirements.

The dashboard's [AI Intelligence page](./Dashboard/code/ai.html) remains a
safe, grounded review surface until a provider, credential-management flow,
and backend boundary are approved. It now consumes the same persisted live
IAM, Network, and Data findings as the dashboard, allows analysts to select
findings, and shows their recorded evidence and context. It does not make
provider calls or enable analysis. No API key is stored in this repository or
browser storage.

## Team

The project is developed by a four-member undergraduate team with responsibilities across:

- Cloud Infrastructure & Network Security
- Cloud IAM Security
- Cloud Data, Monitoring & Compliance
- AI/ML Security Intelligence

## Important

This project is an academic prototype intended to demonstrate CSPM concepts and cloud-security engineering practices. It is not intended to replace commercial CSPM platforms.
