# Intelligent Multi-Cloud Security Posture Management Platform

SPIDY is an undergraduate cybersecurity project that demonstrates an intelligent
Cloud Security Posture Management (CSPM) platform for AWS, Microsoft Azure,
and Google Cloud Platform (GCP). It discovers cloud configuration, evaluates
that configuration against security rules, organizes results as normalized
findings, provides contextual AI/ML analysis, and supports incident and
remediation workflows.

The project is centered on the CSPM objective:

```text
Cloud providers
  -> read-only API collectors
  -> resource inventory
  -> configuration and exposure checks
  -> standardized security findings
  -> AI/ML classification and risk analysis
  -> dashboard, incidents, remediation, and audit reporting
```

This repository combines a legacy OIDC-authenticated CSPM dashboard and live
Python scanners with a newer FastAPI/React SPIDY application foundation. The
two implementations must be understood separately when assessing feature
status.

## Core Security Areas

### IAM and access security

- Excessive or overly permissive IAM access
- Missing MFA
- Long-lived or unused access keys
- Account security configuration
- Read-only AWS IAM data collection

### Network security

- Publicly exposed SSH and RDP ports
- Broad ingress and egress rules
- Public IP and load-balancer exposure
- Firewall and network security group configuration
- Route and effective-path analysis
- Unattached network interfaces and unused public IPs
- Cross-environment and lateral network risk

### Data, monitoring, and compliance

- Public S3 buckets, policies, and objects
- Missing S3 default encryption
- S3 Public Access Block configuration
- Implemented network CIS-aligned checks
- Compliance evidence and standardized findings
- Future monitoring and compliance collectors

## Current implementation

### Implemented CSPM capabilities

| Area | Implemented capability |
| --- | --- |
| AWS IAM | Live IAM discovery and rule-based findings through the legacy dashboard backend |
| AWS data | S3 ACL, policy, object, Public Access Block, and encryption checks |
| AWS network | EC2, VPC, route, security group, NACL, gateway, interface, IP, and load-balancer inventory |
| Azure network | VM, VNet, route, NSG, public IP, firewall, load-balancer, application-gateway, and gateway collection |
| GCP network | Instance, network, subnet, route, firewall, address, forwarding-rule, and router collection |
| Finding model | Standardized severity, category, resource, evidence, recommendation, and status fields |
| Dashboard | OIDC-authenticated legacy dashboard and React SPIDY interface |
| Incident workflow | Incident, finding-link, comment, status, assignment, and audit model/API |
| AIML | Finding classification, contextual risk assessment, RAG retrieval, remediation comparison, explanations, and assistant foundations |
| Remediation safety | Proposal validation, alternative comparison, approval lifecycle, and audit hashing |
| Deployment | Dockerfiles and Docker Compose configuration for MySQL, FastAPI, and the React frontend |

### CSPM status and boundaries

| Feature | Status |
| --- | --- |
| Live IAM and network scans | Available in the legacy OIDC dashboard and Python scanner modules |
| Live AWS data/S3 scan | Available in the legacy dashboard |
| Azure and GCP network scans | Implemented at the collector/rule level; live credentials and coverage must be verified |
| Database-backed FastAPI workflow | Implemented in the isolated `spidy_backend` application |
| React frontend | Implemented route/layout foundation with real API integration surfaces |
| AIML models | Advisory artifacts and endpoints exist; runtime/model readiness must be verified for the deployment environment |
| Gemini | Integration is prepared but live configuration and a successful provider response are not guaranteed |
| Scanner worker | Queue and lifecycle APIs exist, but the new FastAPI queue has no verified production worker |
| Cloud remediation | Remediation is proposal, validation, approval, and audit only; real cloud execution is disabled |
| Tenant scoping | Unresolved for a shared production deployment |
| Public deployment | Not authorized; controlled staging is the current target |

The AI/ML layer must not be described as a replacement for scanner findings.
Detection remains rule- and configuration-based. AI/ML provides classification,
risk assessment, explanation, retrieval, and prioritization around those
findings.

## System architecture

```text
AWS / Azure / GCP
        |
        v
Read-only cloud collectors and credential handling
        |
        v
Resource inventory and CSPM security rules
        |
        v
Standardized findings and evidence
        |
        v
+----------------------------+
| AI/ML analysis             |
| classification             |
| contextual risk            |
| RAG remediation retrieval  |
| finding explanations       |
+----------------------------+
        |
        v
Dashboard / FastAPI API / incident and remediation workflows
        |
        v
MySQL database and audit records
```

## Repository structure

```text
intelligent-multicloud-cspm/
├── backend/                 # Legacy OIDC CSPM API and live scanner integration
├── network_scanner/         # AWS, Azure, and GCP network inventory and analysis
├── data_scanner/            # AWS S3 public-access and encryption checks
├── iam-scanner/             # IAM scanner source
├── Dashboard/
│   └── code/                # Legacy authenticated browser dashboard
├── spidy_backend/           # Isolated FastAPI, SQLAlchemy, AIML, and API foundation
├── spidy_frontend/          # React/Vite/Tailwind SPIDY frontend
├── docs/                    # Deployment, readiness, testing, and phase reports
├── synthetic_cspm_fdataset.csv
├── .github/workflows/       # Backend and frontend CI
├── docker-compose.yml       # MySQL, backend, and frontend services
├── start-dashboard.*        # Windows legacy dashboard launchers
├── stop-dashboard.*         # Windows legacy dashboard stop scripts
└── requirements.txt
```

## Finding structure

Findings use a common normalized structure:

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
provider
region
service
detected_at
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
Recommendation: Restrict SSH access to trusted IP ranges
Status: OPEN
```

The dashboard integration adapter converts canonical scanner findings into the
dashboard record shape. This separates scanner, API, persistence, and UI
responsibilities.

## AI/ML intelligence

The AI/ML layer operates on scanner findings and includes:

- Finding classification
- Contextual risk scoring
- Finding category prediction
- RAG retrieval from remediation knowledge
- Remediation alternative comparison
- Finding explanations and follow-up conversations
- Gemini-based response generation where configured

The included model artifacts and knowledge base are advisory. The system must
report unavailable or degraded components rather than fabricate predictions.
The model, RAG, and LLM outputs do not perform provider actions or cloud
changes.

The read-only Google Colab deliverable is
[Security_Intelligence_Copilot_Fridat_Enhanced.ipynb](./Security_Intelligence_Copilot_Fridat_Enhanced.ipynb).
It consumes grounded CSPM findings and CSV exports for Gemini explanations,
validates citations against retrieved records, and does not modify cloud
environments.

## Database-backed SPIDY backend

The isolated FastAPI service is implemented in `spidy_backend`. It uses
FastAPI, SQLAlchemy, Uvicorn, MySQL-compatible migrations, and Pydantic.

Its domain model includes:

- Users, roles, permissions, and authentication
- Cloud providers and accounts
- Cloud resources
- Scanner runs
- Security findings and finding history
- AIML analysis runs and predictions
- Risk assessments
- Incidents, comments, findings, and events
- Remediation recommendations and alternatives
- Approval and validation records
- Assistant conversations and messages
- Hash-chained audit events

The API exposes health, authentication, account, resource, finding, scan,
incident, dashboard, AIML, remediation, approval, and audit routes.

## React frontend

The React/Vite frontend is maintained in `spidy_frontend`. It provides:

- Dashboard overview
- Cloud account management
- Findings and filtering
- Resource inventory
- Scan lifecycle
- Incidents
- AI intelligence status and advisory analysis
- Remediation and approval workflows
- Audit logs
- Settings

The frontend is an implementation foundation. It does not execute provider
scans or perform cloud mutations by itself.

## Legacy OIDC dashboard quick start

The legacy dashboard uses OIDC Authorization Code flow with PKCE. Configure an
OIDC application with this callback URL:

```text
http://127.0.0.1:8765/auth/callback
```

Set the issuer, client ID, client secret, and redirect URI in the process
environment:

```powershell
$env:OIDC_ISSUER = "https://your-provider.example/"
$env:OIDC_CLIENT_ID = "your-client-id"
$env:OIDC_CLIENT_SECRET = "your-client-secret"
$env:OIDC_REDIRECT_URI = "http://127.0.0.1:8765/auth/callback"
$env:CSPM_DASHBOARD_URL = "http://127.0.0.1:8000"
```

For a local `.env` file, copy `.env.example` to `.env` and replace the
placeholder values. `.env` is ignored by Git and must never be committed.
Process environment variables take precedence over the file.

Start and stop the legacy dashboard on Windows:

```powershell
.\start-dashboard.bat
.\stop-dashboard.bat
```

The application is intended to be reached through
`http://127.0.0.1:8000/code/login.html`. Do not use a standalone
`http.server`, because it cannot enforce the dashboard access gate.

OIDC identities have separate cloud scope and scan-result data. OIDC sign-in
does not exchange provider identity tokens for AWS, Azure, or GCP credentials.

## Cloud connections

### AWS

- AWS CLI or SSO credentials
- Named AWS SDK profiles
- Assume-role configuration
- Direct read-only access-key entry
- Standard AWS SDK credential chain

Direct access keys are held in backend memory for a limited session and are
never returned to the browser or written to disk. Temporary credentials require
the session-token workflow or AWS CLI/SDK credential-chain configuration.

Verify credentials before saving:

```powershell
aws sts get-caller-identity
aws sts get-caller-identity --profile <profile>
aws sso login --profile <profile>
```

Never paste console passwords or cloud credentials into source code, chat,
logs, or browser storage.

### Azure

Run `az login`, select a subscription, or configure
`DefaultAzureCredential` for supported SDK authentication.

### Google Cloud

Run:

```powershell
gcloud auth application-default login
gcloud config set project <project-id>
```

Choose the intended GCP project in the dashboard and provide the required
read-only API permissions.

## Live IAM scan

Start the legacy API from the repository root:

```powershell
& .venv\Scripts\python.exe -m backend.server
```

After signing in, connect AWS and select **Run IAM scan**. The IAM scanner
uses:

```text
iam:ListUsers
iam:ListMFADevices
iam:ListAccessKeys
iam:GetAccessKeyLastUsed
iam:ListAttachedUserPolicies
```

The IAM scanner only reads AWS configuration. It does not create, modify, or
delete IAM resources.

## Live network scan

Connect the selected provider under Cloud Connections, then run AWS, Azure,
GCP, or all-provider network assessment.

The scanner inventory includes:

- Virtual networks and subnets
- Route tables and gateways
- Firewall rules and network security groups
- Public IP addresses
- Instances or virtual machines
- Network interfaces
- Load balancers and listeners
- Peering or cross-network relationships

The scanner evaluates cloud configuration and effective network paths. It does
not send traffic to workload IP addresses or prove that an application process
is listening. Configuration-permitted routes do not prove runtime reachability.

Scans with unavailable providers or services are marked partial and preserve
coverage errors rather than treating missing evidence as a clean assessment.

### AWS network permissions

The AWS network collector requires read access including:

```text
ec2:DescribeRegions
ec2:DescribeVpcs
ec2:DescribeSubnets
ec2:DescribeRouteTables
ec2:DescribeSecurityGroups
ec2:DescribeNetworkAcls
ec2:DescribeInstances
ec2:DescribeNetworkInterfaces
ec2:DescribeAddresses
ec2:DescribeInternetGateways
ec2:DescribeNatGateways
ec2:DescribeVpcPeeringConnections
elasticloadbalancing:DescribeLoadBalancers
elasticloadbalancing:DescribeListeners
```

Additional AWS inventory and rule coverage requires corresponding read-only
permissions.

### Azure network permissions

Azure requires read access for virtual machines, network interfaces, public IPs,
virtual networks, route tables, network security groups, Azure Firewall,
load balancers, application gateways, virtual network gateways, and relevant
ExpressRoute or policy resources.

### GCP network permissions

GCP requires read access for compute instances, networks, subnetworks, routes,
firewall rules, addresses, forwarding rules, routers, and optional organization
firewall policies.

## Live data and compliance scan

The AWS data scanner evaluates S3 for:

- Public bucket ACLs
- Public bucket policies
- Public Access Block configuration
- Public objects
- Missing default server-side encryption

Required read-only permissions include:

```text
s3:ListAllMyBuckets
s3:GetBucketAcl
s3:GetBucketPolicyStatus
s3:GetBucketPublicAccessBlock
s3:ListBucket
s3:GetObjectAcl
s3:GetEncryptionConfiguration
```

An empty successful result means no matching S3 finding was detected. Missing
bucket policy or Public Access Block configuration is handled as empty
configuration; unrelated AWS permission failures do not become a clean result.
Object ACL enumeration can increase scan duration for buckets containing many
objects.

## Network scanner implementation map

| Provider | Inventory and API families | Implemented analysis |
| --- | --- | --- |
| AWS | EC2 and ELB/ELBv2 describe APIs | Effective public paths, risky ports, broad ingress/egress, lateral access, peering, unattached interfaces, and unused public IPs |
| Azure | Compute and Network resource APIs | VM/load-balancer exposure through routes and NSGs, risky ports, broad rules, peering, unattached interfaces, and unused public IPs |
| GCP | Compute instance, network, firewall, route, address, forwarding-rule, and router APIs | Public instance/forwarding-rule paths, risky ports, broad rules, peering, and reserved public IP exposure |

Coverage gaps include controls not collected by the current provider evidence,
including AWS Transit Gateway, endpoints, EKS and RDS; Azure Flow Logs, AKS,
private endpoints and Network Watcher; and GCP Flow Logs, GKE, Cloud SQL,
private services and network reachability controls.

The remaining implementation sequence is to add missing resource and control
collectors, monitoring and logging evidence, TLS/WAF/DDoS checks, public
database and DNS checks, and cross-cloud attack-path analysis. Each new
collector must preserve partial coverage reporting and avoid unsupported
reachability claims.

## Technology stack

- Python
- FastAPI and Uvicorn
- SQLAlchemy and Alembic
- Pydantic
- MySQL
- React, Vite, Tailwind CSS
- Boto3 and AWS APIs
- Azure SDK
- Google Cloud Compute SDK
- scikit-learn, pandas, NumPy, and joblib
- Google Gemini interface
- Pytest and Vitest
- Docker and Docker Compose
- GitHub Actions
- Git and GitHub

## Security principles

- Least-privilege, read-only cloud identities
- No hard-coded cloud credentials
- No cloud secrets in browser storage or logs
- OIDC/PKCE or bearer-token authentication
- Role-based authorization
- Explicit CSPM finding evidence
- Modular provider-specific and rule-specific implementation
- Partial-scan reporting
- Human approval for remediation
- Hash-linked audit events
- No provider mutation during advisory analysis
- Safe unavailable states for missing models or provider evidence

## FastAPI backend setup

Create an isolated environment:

```powershell
python -m venv spidy_backend\.venv
.\spidy_backend\.venv\Scripts\python.exe -m pip install -r spidy_backend\requirements.txt
```

Configure variables from `spidy_backend/.env.example`. The FastAPI application
reads process environment variables and does not automatically read a `.env`
file.

Development settings:

```powershell
$env:SPIDY_ENVIRONMENT = "development"
$env:SPIDY_DEBUG = "false"
$env:SPIDY_PORT = "8080"
```

Run the service:

```powershell
.\spidy_backend\.venv\Scripts\python.exe -m spidy_backend.run
```

Open API documentation at:

```text
http://127.0.0.1:8080/docs
```

Public registration is disabled by default. Production requires a non-wildcard
CORS configuration, a strong secret key, and explicit database configuration.
Gemini keys and OIDC secrets must remain server-side.

## React frontend setup

```powershell
cd spidy_frontend
npm.cmd install
Copy-Item .env.example .env.local
npm.cmd run dev
```

`VITE_API_BASE_URL` is optional. When the backend is unavailable, the frontend
shows an unavailable state rather than fabricated CSPM metrics.

Build and test:

```powershell
npm.cmd run build
npm.cmd test
```

## Database migrations

Alembic migration revisions exist for the new SPIDY schema. Review generated
SQL before applying it to a database:

```powershell
python -m alembic -c spidy_backend/alembic.ini upgrade --sql head
python -m alembic -c spidy_backend/alembic.ini upgrade head
```

Run migrations only against an explicitly confirmed disposable development
database or a controlled MySQL environment. A final MySQL migration is not yet
part of a verified public deployment.

## Docker

The Docker Compose stack provides MySQL, the FastAPI backend, and the React
frontend:

```powershell
docker compose up --build
```

Required Compose secrets and database settings must be supplied through the
environment. Docker Compose validation requires Docker Engine and a suitable
host environment.

## Testing

Backend tests:

```powershell
.\spidy_backend\.venv\Scripts\python.exe -m pytest spidy_backend\tests -q
```

Frontend tests:

```powershell
npm.cmd test --prefix spidy_frontend -- --reporter=dot
npm.cmd run build --prefix spidy_frontend
```

CI is configured in `.github/workflows/ci.yml` for backend compilation/tests
and frontend tests/builds. Current report records and limitations should be
reviewed before citing test results as a production validation.

## Testing status

- Backend unit and integration test modules exist
- Frontend route and responsive-navigation tests exist
- Legacy scanner and service tests exist
- A backend test run has passed locally for the known-safe suite
- AIML availability tests require a compatible and fully loaded runtime
- Live MySQL migration is not performed
- Docker Engine validation is pending on the host
- GitHub Actions results require actual workflow execution
- Production benchmark, penetration test, and disaster-recovery restoration
  evidence are not completed

## Deployment readiness

The project is suitable for controlled staging only. Production deployment is
blocked until:

1. Tenant and account scoping is implemented in the database and every
   security-sensitive API route.
2. AIML model artifacts are verified with a compatible runtime.
3. Gemini is configured server-side and verified with a successful live call.
4. A scanner worker and live provider credential lifecycle are implemented and
   tested.
5. Read-only AWS, Azure, and GCP connectors are verified in sandbox accounts.
6. Alembic migrations are executed against a confirmed MySQL environment.
7. Docker, Compose, and CI validation are completed.
8. Security review and monitoring requirements are approved.

No public cloud deployment, paid infrastructure, or live cloud mutation should
be implied by this repository.

## Project team

The project is developed by a four-member undergraduate team with responsibilities
across:

- Cloud Infrastructure and Network Security
- Cloud IAM Security
- Cloud Data, Monitoring, and Compliance
- AI/ML Security Intelligence

Add individual team names and their specific deliverables before final academic
submission.

## Academic scope

This project is an academic prototype for demonstrating multi-cloud CSPM
concepts and cloud-security engineering practices. It is not intended to
replace commercial CSPM platforms and must not be presented as a fully
operational production service.
