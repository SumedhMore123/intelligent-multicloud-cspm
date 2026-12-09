"""OIDC-protected dashboard and read-only scanner API."""

import json
import base64
import csv
import io
import hashlib
import hmac
import logging
import os
import secrets
import socket
import threading
import time
from copy import deepcopy
from http.server import BaseHTTPRequestHandler, SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, urlsplit
from urllib.error import HTTPError, URLError
from urllib.request import Request as URLRequest, urlopen

from . import aws_credential_store
from .aiml_proxy import aiml_proxy_target
from .auth import (
    AuthenticationError,
    OIDCAuthenticator,
    SESSION_COOKIE,
    SESSION_TTL,
    TRANSACTION_COOKIE,
    TRANSACTION_TTL,
)
from .cloud_connections import (
    CloudConnectionError,
    discover_cloud_connection,
    verify_cloud_connection,
)
from .data_service import DataScanService, load_latest as load_latest_data
from .iam_service import IAMScanService, load_latest as load_latest_iam
from .network_service import (
    NetworkScanService,
    load_history as load_network_history,
    load_latest as load_latest_network,
)
from .notifications import NotificationService, NotificationStoreError
from .counterfactual import build_assessment, build_attack_graph, find_attack_paths, simulate_remediation
from .attack_path_validation import (
    ATTACKER_PROFILES,
    build_validation_assessment,
    get_attacker_profiles,
    validate_finding,
)


ROOT = Path(__file__).resolve().parent.parent
DASHBOARD_ROOT = ROOT / "Dashboard"
authenticator = OIDCAuthenticator()
notification_service = NotificationService()
_services = {}
_services_lock = threading.Lock()
_validation_history = {}
_validation_history_lock = threading.Lock()
logger = logging.getLogger(__name__)
SCHEDULED_SCAN_INTERVAL = 5 * 60
ALLOWED_ORIGINS = {"http://localhost:8000", "http://127.0.0.1:8000"}
for _configured_origin in (
    os.getenv("CSPM_DASHBOARD_URL", ""),
    os.getenv("CSPM_ALLOWED_ORIGINS", ""),
):
    for _origin in _configured_origin.replace(",", " ").split():
        try:
            _parsed = urlsplit(_origin.strip().rstrip("/"))
            if _parsed.scheme in {"http", "https"} and _parsed.hostname:
                ALLOWED_ORIGINS.add(
                    f"{_parsed.scheme}://{_parsed.netloc}"
                )
        except ValueError:
            continue
SCAN_FIELDS = {
    "provider",
}
CLOUD_ONBOARDING_PATH = "/code/settings.html?onboarding=1#cloud-connections"
AIML_PROXY_ROUTES = {
    "/api/assistant/chat": ("POST", "/aiml/assistant/chat"),
    "/api/assistant/clear": ("POST", "/aiml/assistant/clear"),
    "/api/assistant/history": ("POST", "/aiml/assistant/history"),
    "/api/aiml/analyze": ("POST", "/aiml/analyze"),
    "/api/aiml/remediation/propose": ("POST", "/aiml/remediation/propose"),
    "/api/aiml/retrieve-remediation": ("POST", "/aiml/retrieve-remediation"),
}


def _report_findings_for_user(user_services):
    findings = []
    for kind in ("iam", "network", "data"):
        if kind == "iam":
            result = load_latest_iam(user_services["iam"].results_path)
        elif kind == "network":
            result = load_latest_network(user_services["network"].results_path)
        else:
            result = load_latest_data(user_services["data"].results_path)
        for finding in (result or {}).get("findings", []) if isinstance(result, dict) else []:
            if isinstance(finding, dict):
                findings.append(finding)
    return findings


def _report_domain(finding):
    value = str(finding.get("domain") or finding.get("category") or "").upper()
    if "IAM" in value or "IDENTITY" in value:
        return "IAM"
    if "NETWORK" in value:
        return "Network"
    if "DATA" in value:
        return "Data"
    if "COMPLIANCE" in value:
        return "Compliance"
    return "Unspecified"


def _build_backend_report(report_type, findings, filters):
    report_type = str(report_type or "executive").lower()
    allowed_types = {"executive", "findings", "cloud", "compliance", "inventory", "policies"}
    if report_type not in allowed_types:
        raise ValueError("Unsupported report type")
    filtered = []
    for finding in findings:
        cloud = str(finding.get("cloud") or finding.get("cloud_provider") or "").upper()
        if "AZURE" in cloud:
            cloud = "AZURE"
        elif "AWS" in cloud or "AMAZON" in cloud:
            cloud = "AWS"
        elif "GCP" in cloud or "GOOGLE" in cloud:
            cloud = "GCP"
        cloud_filter = str(filters.get("cloud") or "all").upper()
        if cloud_filter not in ("ALL", "") and cloud_filter not in (cloud, "OTHER" if cloud not in ("AWS", "AZURE", "GCP") else ""):
            continue
        if filters.get("domain") not in (None, "", "all") and _report_domain(finding) != filters["domain"]:
            continue
        if report_type in {"findings", "cloud", "inventory", "policies"}:
            severity = str(finding.get("severity") or "").upper()
            if filters.get("severity") not in (None, "", "all") and severity != str(filters["severity"]).upper():
                continue
        if report_type in {"findings", "inventory", "policies"}:
            status = str(finding.get("status") or "").upper()
            if filters.get("status") not in (None, "", "all") and status != str(filters["status"]).upper():
                continue
        date_range = str(filters.get("dateRange") or "all")
        if date_range in {"7", "30"}:
            detected = finding.get("detected_at")
            try:
                detected_timestamp = time.strptime(str(detected), "%Y-%m-%dT%H:%M:%SZ")
                detected_epoch = time.mktime(detected_timestamp)
                if detected_epoch < time.time() - int(date_range) * 86400:
                    continue
            except (TypeError, ValueError, OverflowError):
                continue
        filtered.append(finding)
    title_map = {
        "executive": "Executive Security Summary",
        "findings": "Security Findings Report",
        "cloud": "Cloud Security Posture",
        "compliance": "Compliance Summary",
        "inventory": "Inventory Report",
        "policies": "Policy Evaluation Report",
    }
    severity_distribution = {name: 0 for name in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
    for finding in filtered:
        severity = str(finding.get("severity") or "").upper()
        if severity in severity_distribution:
            severity_distribution[severity] += 1
    affected_resources = sorted({
        str(finding.get("resource_id") or finding.get("resource_name") or "")
        for finding in filtered
        if finding.get("resource_id") or finding.get("resource_name")
    })
    domain_distribution = {}
    for finding in filtered:
        domain = _report_domain(finding)
        domain_distribution[domain] = domain_distribution.get(domain, 0) + 1
    return {
        "title": title_map[report_type],
        "report_type": report_type,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "data_source": "Authenticated CSPM live scan data",
        "scope": filters,
        "executive_summary": f"{len(filtered)} scoped findings were available for this assessment.",
        "assessment_overview": {
            "finding_count": len(filtered),
            "affected_resource_count": len(affected_resources),
            "severity_distribution": severity_distribution,
            "domain_distribution": domain_distribution,
        },
        "affected_resources": affected_resources,
        "security_findings": filtered,
        "recommended_actions": [
            "Review and remediate all CRITICAL and HIGH findings.",
            "Verify affected resource configuration against the latest provider guidance.",
            "Re-run the relevant scanner after approved remediation.",
        ],
        "limitations": [
            "Framework certification mappings are unavailable unless explicitly provided by scanner data.",
            "No cloud change or remediation is performed by report generation.",
        ],
    }


def login_landing_path(subject, requested_path):
    if urlsplit(requested_path).path != "/code/index.html":
        return requested_path
    try:
        configurations = authenticator.load_cloud_configs(subject)
    except AuthenticationError:
        configurations = {}
    return requested_path if configurations else CLOUD_ONBOARDING_PATH


def services_for_user(subject):
    with _services_lock:
        services = _services.get(subject)
        if services is not None:
            return services
        directory = authenticator.user_directory(subject)
        directory.mkdir(parents=True, exist_ok=True)
        services = {
            "iam": IAMScanService(results_path=directory / "latest_iam_scan.json"),
            "network": NetworkScanService(results_path=directory / "latest_network_scan.json"),
            "data": DataScanService(results_path=directory / "latest_data_scan.json"),
        }
        _services[subject] = services
        return services


def schedule_scans_for_user(subject):
    configurations = authenticator.load_cloud_configs(subject)
    if not configurations:
        return
    services = services_for_user(subject)
    aws_config = configurations.get("aws")
    aws_credentials = None
    if aws_config:
        if aws_config.get("credential_mode") == "direct":
            aws_credentials = aws_credential_store.get(subject)
        if aws_config.get("credential_mode") != "direct" or aws_credentials:
            options = {
                "profile_name": aws_config.get("profile_name") or None,
                "region_name": aws_config.get("region_name") or None,
                "role_arn": aws_config.get("role_arn") or None,
            }
            if aws_credentials:
                options["aws_credentials"] = aws_credentials
            services["iam"].start(**options)
            services["data"].start(**options)

    network_configs = dict(configurations)
    if aws_config and aws_config.get("credential_mode") == "direct" and not aws_credentials:
        network_configs.pop("aws", None)
    if network_configs:
        network_options = {
            "provider": "all",
            "providers": network_configs,
        }
        if aws_credentials and "aws" in network_configs:
            network_options["aws_credentials"] = aws_credentials
        services["network"].start(**network_options)


def scheduled_scan_loop(stop_event, interval=SCHEDULED_SCAN_INTERVAL):
    while not stop_event.wait(interval):
        for subject in authenticator.active_subjects():
            try:
                schedule_scans_for_user(subject)
            except (AuthenticationError, OSError, ValueError):
                logger.exception("Scheduled cloud scans could not start for an active session.")


def _extract_aws_credentials(body):
    if body.get("provider") != "aws" or body.get("credential_mode") != "direct":
        return body, None

    access_key_id = body.pop("aws_access_key_id", None)
    secret_access_key = body.pop("aws_secret_access_key", None)
    if not isinstance(access_key_id, str) or not access_key_id.strip() or len(access_key_id) > 128:
        raise AuthenticationError("AWS access key ID is required and must be at most 128 characters.")
    if not isinstance(secret_access_key, str) or not secret_access_key.strip() or len(secret_access_key) > 256:
        raise AuthenticationError("AWS secret access key is required and must be at most 256 characters.")

    credentials = {
        "access_key_id": access_key_id.strip(),
        "secret_access_key": secret_access_key.strip(),
    }
    return body, credentials


def _aws_credentials_for_scan(subject, configuration):
    if configuration.get("credential_mode") != "direct":
        return None
    credentials = aws_credential_store.get(subject)
    if credentials is None:
        raise CloudConnectionError(
            "Direct AWS credentials are not available in memory. Re-enter them in Settings."
        )
    return credentials


class Handler(BaseHTTPRequestHandler):
    def _send(self, status, payload, headers=None):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        origin = self.headers.get("Origin")
        if origin in ALLOWED_ORIGINS:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
            self.send_header("Vary", "Origin")
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _redirect(self, location, cookies=()):
        self.send_response(302)
        self.send_header("Location", location)
        self.send_header("Cache-Control", "no-store")
        for cookie in cookies:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()

    def _cookie(self, name, value, max_age, http_only=True, path="/"):
        public_cookie = (
            os.getenv("CSPM_COOKIE_SECURE", "").lower() in {"1", "true", "yes"}
            or urlsplit(os.getenv("CSPM_DASHBOARD_URL", "")).scheme == "https"
        )
        parts = [
            f"{name}={value}",
            f"Path={path}",
            f"Max-Age={max_age}",
            "SameSite=None" if public_cookie else "SameSite=Lax",
        ]
        if public_cookie:
            parts.append("Secure")
        if http_only:
            parts.append("HttpOnly")
        return "; ".join(parts)

    def _session(self):
        session_id = authenticator.session_id_from_cookie(self.headers.get("Cookie"))
        user = authenticator.get_session(session_id)
        if not user:
            return None, None
        return session_id, user

    def _origin_is_valid(self):
        origin = self.headers.get("Origin")
        return not origin or origin in ALLOWED_ORIGINS

    def _proxy_aiml(self, method, route, body, user):
        secret = os.getenv("SPIDY_BRIDGE_SECRET", "").strip()
        issuer = getattr(authenticator, "issuer", "").rstrip("/")
        if len(secret) < 32 or not issuer:
            return self._send(503, {
                "error": "The SPIDY AI service bridge is not configured."
            })

        identity = {
            "issuer": issuer,
            "subject": user.get("sub", ""),
            "email": user.get("email", ""),
            "name": user.get("name", ""),
        }
        identity_json = json.dumps(identity, sort_keys=True, separators=(",", ":")).encode("utf-8")
        identity_header = base64.urlsafe_b64encode(identity_json).decode("ascii").rstrip("=")
        timestamp = str(int(time.time()))
        nonce = secrets.token_urlsafe(16)
        base_url = os.getenv("SPIDY_AIML_API_URL", "http://127.0.0.1:8080/api/v1").rstrip("/")
        target_url = f"{base_url}{route}"
        target = urlsplit(target_url)
        if target.scheme not in {"http", "https"} or not target.netloc or target.username or target.password:
            return self._send(503, {"error": "The SPIDY AI service URL is invalid."})

        canonical = "\n".join((
            timestamp,
            nonce,
            method,
            target.path,
            hashlib.sha256(body).hexdigest(),
            identity_header,
        )).encode("utf-8")
        signature = hmac.new(secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
        headers = {
            "Accept": "application/json",
            "Content-Type": "application/json",
            "X-SPIDY-Bridge-User": identity_header,
            "X-SPIDY-Bridge-Timestamp": timestamp,
            "X-SPIDY-Bridge-Nonce": nonce,
            "X-SPIDY-Bridge-Signature": signature,
        }
        request = URLRequest(target_url, data=body if method == "POST" else None, headers=headers, method=method)
        try:
            timeout = min(max(int(os.getenv("SPIDY_AIML_PROXY_TIMEOUT_SECONDS", "35")), 5), 300)
        except ValueError:
            timeout = 35
        try:
            with urlopen(request, timeout=timeout) as response:
                status = response.status
                raw = response.read(1024 * 1024)
        except HTTPError as error:
            status = error.code
            raw = error.read(1024 * 1024)
        except (socket.timeout, TimeoutError):
            return self._send(504, {"error": "The SPIDY AI service timed out."})
        except URLError as error:
            if isinstance(error.reason, (socket.timeout, TimeoutError)):
                return self._send(504, {"error": "The SPIDY AI service timed out."})
            return self._send(503, {"error": "The SPIDY AI service is unavailable."})
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return self._send(502, {"error": "The SPIDY AI service returned an invalid response."})
        if not isinstance(payload, dict):
            return self._send(502, {"error": "The SPIDY AI service returned an invalid response."})
        return self._send(status, payload)

    def do_OPTIONS(self):
        path = urlsplit(self.path).path
        origin = self.headers.get("Origin")
        if path.startswith("/api/") and origin in ALLOWED_ORIGINS:
            self.send_response(204)
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")
            self.send_header("Vary", "Origin")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            return
        self._send(404, {"error": "Not found"})

    def do_GET(self):
        parsed = urlsplit(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)

        if path == "/api/health":
            return self._send(
                200,
                {
                    "status": "ok",
                    "auth_enabled": True,
                    "oidc_configured": authenticator.configured,
                    "cloud_discovery": True,
                    "ai_bridge_configured": (
                        len(os.getenv("SPIDY_BRIDGE_SECRET", "").strip()) >= 32
                        and bool(authenticator.issuer)
                    ),
                },
            )
        if path == "/auth/login":
            try:
                location, state = authenticator.begin_login((query.get("next") or [""])[0])
            except AuthenticationError as error:
                target = f"{authenticator.dashboard_url}/code/login.html?error={quote(str(error))}"
                return self._redirect(target)
            transaction_cookie = self._cookie(
                TRANSACTION_COOKIE, state, TRANSACTION_TTL, path="/auth/callback"
            )
            return self._redirect(location, (transaction_cookie,))
        if path == "/auth/callback":
            try:
                session_id, user, next_path = authenticator.complete_login(
                    query, authenticator.transaction_from_cookie(self.headers.get("Cookie"))
                )
            except AuthenticationError as error:
                clear_transaction = self._cookie(
                    TRANSACTION_COOKIE, "", 0, path="/auth/callback"
                )
                target = f"{authenticator.dashboard_url}/code/login.html?error={quote(str(error))}"
                return self._redirect(target, (clear_transaction,))
            next_path = login_landing_path(user["sub"], next_path)
            session_cookie = self._cookie(SESSION_COOKIE, session_id, SESSION_TTL)
            clear_transaction = self._cookie(TRANSACTION_COOKIE, "", 0, path="/auth/callback")
            return self._redirect(
                f"{authenticator.dashboard_url}{next_path}",
                (session_cookie, clear_transaction),
            )
        if path == "/api/auth/status":
            _, user = self._session()
            return self._send(
                200,
                {
                    "authenticated": bool(user),
                    "user": {key: value for key, value in user.items() if key != "sub"} if user else None,
                    "workspace_id": authenticator.workspace_id(user["sub"]) if user else None,
                },
            )

        _, user = self._session()
        if user is None:
            return self._send(401, {"error": "Authentication required"})
        if path == "/api/reports/download":
            report_type = (query.get("type") or ["executive"])[0]
            report_format = (query.get("format") or ["json"])[0].lower()
            filters = {
                "cloud": (query.get("cloud") or ["all"])[0],
                "domain": (query.get("domain") or ["all"])[0],
                "severity": (query.get("severity") or ["all"])[0],
                "status": (query.get("status") or ["all"])[0],
            }
            user_services = services_for_user(user["sub"])
            findings = _report_findings_for_user(user_services)
            try:
                report = _build_backend_report(report_type, findings, filters)
            except ValueError as error:
                return self._send(400, {"error": str(error)})
            if report_format == "json":
                body = json.dumps(report, indent=2, ensure_ascii=False).encode("utf-8")
                content_type = "application/json"
                extension = "json"
            elif report_format == "csv":
                stream = io.StringIO(newline="")
                writer = csv.writer(stream)
                writer.writerow(["finding_id", "finding", "severity", "status", "cloud", "domain", "category", "resource_type", "resource_id", "evidence"])
                for finding in report["security_findings"]:
                    writer.writerow([
                        finding.get("finding_id", ""),
                        finding.get("finding", ""),
                        finding.get("severity", ""),
                        finding.get("status", ""),
                        finding.get("cloud", finding.get("cloud_provider", "")),
                        _report_domain(finding),
                        finding.get("category", ""),
                        finding.get("resource_type", ""),
                        finding.get("resource_id", ""),
                        json.dumps(finding.get("evidence", ""), ensure_ascii=False),
                    ])
                body = stream.getvalue().encode("utf-8-sig")
                content_type = "text/csv"
                extension = "csv"
            else:
                return self._send(400, {"error": "format must be json or csv"})
            filename = f"cspm-{report_type}-report-{time.strftime('%Y-%m-%d', time.gmtime())}.{extension}"
            self.send_response(200)
            self.send_header("Content-Type", f"{content_type}; charset=utf-8")
            self.send_header("Content-Disposition", f"attachment; filename=\"{filename}\"")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
            return
        if path == "/api/aiml/status":
            return self._proxy_aiml("GET", "/aiml/status", b"", user)
        proxy_route = aiml_proxy_target("GET", path)
        if proxy_route:
            route = proxy_route + (f"?{parsed.query}" if parsed.query else "")
            return self._proxy_aiml("GET", route, b"", user)
        if path == "/api/auth/cloud-config":
            try:
                configurations = authenticator.load_cloud_configs(user["sub"])
            except AuthenticationError as error:
                return self._send(500, {"error": str(error)})
            return self._send(200, {
                "configurations": configurations,
                "aws_credentials_available": aws_credential_store.has(user["sub"]),
            })
        if path == "/api/notifications":
            try:
                cloud_configs = authenticator.load_cloud_configs(user["sub"])
                services = services_for_user(user["sub"])
                scan_results = {
                    "iam": load_latest_iam(services["iam"].results_path),
                    "network": load_latest_network(services["network"].results_path),
                    "data": load_latest_data(services["data"].results_path),
                }
                result = notification_service.poll(
                    user["sub"],
                    authenticator.user_directory(user["sub"]),
                    scan_results,
                    cloud_configs.get("aws"),
                    aws_credential_store.get(user["sub"]),
                )
            except (AuthenticationError, NotificationStoreError) as error:
                return self._send(500, {"error": str(error)})
            result["live_findings"] = [
                finding
                for scan in scan_results.values()
                if scan
                for finding in scan.get("findings", [])
            ]
            return self._send(200, result)
        user_services = services_for_user(user["sub"])
        routes = {
            "/api/iam/status": lambda: {
                "status": user_services["iam"].status,
                "latest": load_latest_iam(user_services["iam"].results_path),
            },
            "/api/iam/results": lambda: load_latest_iam(
                user_services["iam"].results_path
            ) or {"outcome": "NOT_SCANNED", "findings": []},
            "/api/network/status": lambda: {
                "status": user_services["network"].status,
                "latest": load_latest_network(
                    user_services["network"].results_path
                ),
            },
            "/api/network/results": lambda: {
                **(
                    load_latest_network(user_services["network"].results_path)
                    or {"outcome": "NOT_SCANNED", "findings": []}
                ),
                "history": load_network_history(
                    user_services["network"].results_path
                ),
            },
            "/api/data/status": lambda: {
                "status": user_services["data"].status,
                "latest": load_latest_data(
                    user_services["data"].results_path
                ),
            },
            "/api/data/results": lambda: load_latest_data(
                user_services["data"].results_path
            ) or {"outcome": "NOT_SCANNED", "findings": []},
        }
        if path == "/api/cri/assessment":
            network_result = load_latest_network(user_services["network"].results_path)
            data_result = load_latest_data(user_services["data"].results_path)
            iam_result = load_latest_iam(user_services["iam"].results_path)
            return self._send(200, build_assessment(
                network_result=network_result,
                data_result=data_result,
                iam_result=iam_result,
            ))
        if path == "/api/cri/validation/profiles":
            return self._send(200, {"profiles": get_attacker_profiles()})
        if path == "/api/cri/validation/assessment":
            profile_id = (query.get("attacker_profile") or ["external-unauthenticated"])[0]
            if profile_id not in ATTACKER_PROFILES:
                return self._send(400, {"error": "Unsupported attacker profile"})
            user_services = services_for_user(user["sub"])
            assessment = build_validation_assessment(
                network_result=load_latest_network(user_services["network"].results_path),
                data_result=load_latest_data(user_services["data"].results_path),
                iam_result=load_latest_iam(user_services["iam"].results_path),
                profile_id=profile_id,
            )
            return self._send(200, assessment)
        if path == "/api/cri/validation/results":
            with _validation_history_lock:
                history = deepcopy(_validation_history.get(user["sub"], []))
            return self._send(200, {"items": history})
        if path.startswith("/api/cri/validation/results/"):
            validation_id = path.rsplit("/", 1)[-1]
            with _validation_history_lock:
                result = next(
                    (
                        deepcopy(item)
                        for item in _validation_history.get(user["sub"], [])
                        if item["validation_id"] == validation_id
                    ),
                    None,
                )
            if result is None:
                return self._send(404, {"error": "Validation record not found"})
            return self._send(200, result)
        if path in routes:
            return self._send(200, routes[path]())
        self._send(404, {"error": "Not found"})

    def do_POST(self):
        path = urlsplit(self.path).path
        if not self._origin_is_valid():
            return self._send(403, {"error": "Request origin is not allowed"})
        if path == "/auth/logout":
            session_id = authenticator.session_id_from_cookie(self.headers.get("Cookie"))
            user = authenticator.get_session(session_id)
            if user:
                aws_credential_store.clear(user["sub"])
            authenticator.logout(session_id)
            clear_cookie = self._cookie(SESSION_COOKIE, "", 0)
            return self._send(200, {"status": "signed_out"}, {"Set-Cookie": clear_cookie})

        _, user = self._session()
        if user is None:
            return self._send(401, {"error": "Authentication required"})
        length = self.headers.get("Content-Length", "0")
        try:
            length = int(length)
        except ValueError:
            return self._send(400, {"error": "Invalid Content-Length"})
        if length < 0:
            return self._send(400, {"error": "Invalid Content-Length"})
        if length > 32768:
            return self._send(413, {"error": "Request body is too large"})
        try:
            body = json.loads(self.rfile.read(length) or b"{}") if length else {}
        except (UnicodeDecodeError, json.JSONDecodeError):
            return self._send(400, {"error": "Request body must be valid JSON"})
        if not isinstance(body, dict):
            return self._send(400, {"error": "Request body must be an object"})

        proxy = AIML_PROXY_ROUTES.get(path)
        if proxy:
            method, route = proxy
            if method != "POST":
                return self._send(405, {"error": "Method not allowed"})
            return self._proxy_aiml(method, route, json.dumps(body, separators=(",", ":")).encode("utf-8"), user)
        proxy_route = aiml_proxy_target("POST", path)
        if proxy_route:
            return self._proxy_aiml(
                "POST",
                proxy_route,
                json.dumps(body, separators=(",", ":")).encode("utf-8"),
                user,
            )

        if path == "/api/reports/generate":
            report_type = body.get("type", "executive")
            user_services = services_for_user(user["sub"])
            findings = _report_findings_for_user(user_services)
            try:
                report = _build_backend_report(report_type, findings, {
                    "cloud": body.get("cloud", "all"),
                    "domain": body.get("domain", "all"),
                    "severity": body.get("severity", "all"),
                    "status": body.get("status", "all"),
                    "dateRange": body.get("dateRange", "all"),
                })
            except ValueError as error:
                return self._send(400, {"error": str(error)})
            return self._send(200, report)

        if path == "/api/notifications/read":
            if body:
                return self._send(400, {"error": "Request body must be empty"})
            try:
                result = notification_service.mark_all_read(
                    user["sub"], authenticator.user_directory(user["sub"])
                )
            except NotificationStoreError as error:
                return self._send(500, {"error": str(error)})
            return self._send(200, result)

        if path == "/api/auth/cloud-config/discover":
            provider = body.get("provider")
            if not isinstance(provider, str) or provider not in {"aws", "azure", "gcp"}:
                return self._send(400, {"error": "provider must be aws, azure, or gcp"})
            if provider == "aws":
                if set(body) - {"provider", "profile_name", "role_arn"}:
                    return self._send(400, {"error": "Discovery contains unsupported AWS fields"})
                try:
                    options = authenticator.validate_cloud_config({
                        "provider": "aws",
                        "environment": "CLI discovery",
                        **{key: value for key, value in body.items() if key != "provider"},
                    })
                except AuthenticationError as error:
                    return self._send(400, {"error": str(error)})
            elif set(body) != {"provider"}:
                return self._send(400, {"error": "Discovery accepts only the provider"})
            else:
                options = {}
            try:
                discovered = discover_cloud_connection(provider, options)
            except CloudConnectionError as error:
                return self._send(502, {"error": str(error)})
            return self._send(200, discovered)
        if path == "/api/auth/cloud-config/test":
            try:
                config_body, aws_credentials = _extract_aws_credentials(body)
                configuration = authenticator.validate_cloud_config(config_body)
            except AuthenticationError as error:
                return self._send(400, {"error": str(error)})
            try:
                if aws_credentials:
                    connection = verify_cloud_connection(
                        configuration, aws_credentials=aws_credentials
                    )
                else:
                    connection = verify_cloud_connection(configuration)
            except CloudConnectionError as error:
                return self._send(502, {"error": str(error)})
            return self._send(200, {"connection": connection})
        if path == "/api/auth/cloud-config":
            try:
                config_body, aws_credentials = _extract_aws_credentials(body)
                configuration = authenticator.validate_cloud_config(config_body)
            except AuthenticationError as error:
                return self._send(400, {"error": str(error)})
            try:
                if aws_credentials:
                    connection = verify_cloud_connection(
                        configuration, aws_credentials=aws_credentials
                    )
                else:
                    connection = verify_cloud_connection(configuration)
            except CloudConnectionError as error:
                return self._send(502, {"error": str(error)})
            try:
                saved = authenticator.save_cloud_config(user["sub"], configuration)
            except AuthenticationError as error:
                return self._send(400, {"error": str(error)})
            if configuration["provider"] == "aws":
                if aws_credentials:
                    aws_credential_store.store(user["sub"], aws_credentials)
                else:
                    aws_credential_store.clear(user["sub"])
            return self._send(200, {"configuration": saved, "connection": connection})

        if path == "/api/cri/validation/run":
            profile_id = body.get("attacker_profile", "external-unauthenticated")
            finding_id = body.get("finding_id")
            attack_path_id = body.get("attack_path_id")
            if profile_id not in ATTACKER_PROFILES:
                return self._send(400, {"error": "Unsupported attacker profile"})
            user_services = services_for_user(user["sub"])
            network_result = load_latest_network(user_services["network"].results_path)
            data_result = load_latest_data(user_services["data"].results_path)
            iam_result = load_latest_iam(user_services["iam"].results_path)
            assessment = build_validation_assessment(
                network_result=network_result,
                data_result=data_result,
                iam_result=iam_result,
                profile_id=profile_id,
                finding_id=finding_id,
            )
            results = deepcopy(assessment["validation_results"])
            if attack_path_id:
                for result in results:
                    if not result["attack_path_id"]:
                        result["attack_path_id"] = attack_path_id
            with _validation_history_lock:
                history = _validation_history.setdefault(user["sub"], [])
                for result in results:
                    timestamped = deepcopy(result)
                    timestamped["recorded_at"] = utc_now()
                    history.insert(0, timestamped)
                history[:] = history[:100]
            return self._send(200, {
                "items": results,
                "summary": assessment["summary"],
                "graph": assessment["graph"],
                "attack_paths": assessment["attack_paths"],
            })

        if path == "/api/cri/simulate":
            candidate_id = body.get("candidate_id")
            if not isinstance(candidate_id, str) or not candidate_id:
                return self._send(400, {"error": "candidate_id is required"})
            user_services = services_for_user(user["sub"])
            network_result = load_latest_network(user_services["network"].results_path)
            data_result = load_latest_data(user_services["data"].results_path)
            iam_result = load_latest_iam(user_services["iam"].results_path)
            assessment = build_assessment(
                network_result=network_result,
                data_result=data_result,
                iam_result=iam_result,
            )
            candidate = next(
                (
                    item for item in assessment["remediation_candidates"]
                    if item["id"] == candidate_id
                ),
                None,
            )
            if candidate is None:
                return self._send(404, {"error": "Remediation candidate not found"})
            graph = build_attack_graph(network_result, data_result, iam_result)
            original_paths = find_attack_paths(graph)
            result = simulate_remediation(graph, candidate)
            return self._send(200, {
                "candidate": candidate,
                "original_paths": original_paths,
                "eliminated_paths": result["eliminated_paths"],
                "remaining_paths": result["remaining_paths"],
                "before_graph": {"nodes": list(result["original_graph"]["nodes"].values()), "edges": result["original_graph"]["edges"]},
                "after_graph": {"nodes": list(result["simulated_graph"]["nodes"].values()), "edges": result["simulated_graph"]["edges"]},
                "removed_edges": result["removed_edges"],
                "non_destructive": True,
            })

        if path not in {"/api/iam/scans", "/api/network/scans", "/api/data/scans"}:
            return self._send(404, {"error": "Not found"})
        user_services = services_for_user(user["sub"])
        allowed_fields = {"provider"} if path == "/api/network/scans" else set()
        invalid_fields = set(body) - allowed_fields
        if invalid_fields:
            return self._send(400, {"error": "Request contains unsupported scan fields"})

        try:
            cloud_configs = authenticator.load_cloud_configs(user["sub"])
        except AuthenticationError as error:
            return self._send(500, {"error": str(error)})
        if path == "/api/iam/scans":
            saved_config = cloud_configs.get("aws")
            if not saved_config:
                return self._send(
                    409,
                    {"error": "Connect and verify an AWS account in Settings > Cloud Connections before scanning."},
                )
            try:
                aws_credentials = _aws_credentials_for_scan(user["sub"], saved_config)
            except CloudConnectionError as error:
                return self._send(409, {"error": str(error)})
            value = lambda key: saved_config.get(key) or None
            if aws_credentials:
                result = user_services["iam"].start(
                    value("profile_name"), value("region_name"), value("role_arn"),
                    aws_credentials=aws_credentials,
                )
            else:
                result = user_services["iam"].start(
                    value("profile_name"), value("region_name"), value("role_arn")
                )
        elif path == "/api/data/scans":
            saved_config = cloud_configs.get("aws")
            if not saved_config:
                return self._send(
                    409,
                    {"error": "Connect and verify an AWS account in Settings > Cloud Connections before scanning."},
                )
            try:
                aws_credentials = _aws_credentials_for_scan(user["sub"], saved_config)
            except CloudConnectionError as error:
                return self._send(409, {"error": str(error)})
            value = lambda key: saved_config.get(key) or None
            if aws_credentials:
                result = user_services["data"].start(
                    value("profile_name"), value("region_name"), value("role_arn"),
                    aws_credentials=aws_credentials,
                )
            else:
                result = user_services["data"].start(
                    value("profile_name"), value("region_name"), value("role_arn")
                )
        else:
            provider = body.get("provider", "aws")
            if not isinstance(provider, str) or provider not in {"aws", "azure", "gcp", "all"}:
                return self._send(400, {"error": "provider must be aws, azure, gcp, or all"})
            if provider == "all":
                if not cloud_configs:
                    return self._send(
                        409,
                        {"error": "Connect and verify at least one cloud provider before scanning."},
                    )
                providers = cloud_configs
            else:
                if provider not in cloud_configs:
                    return self._send(
                        409,
                        {"error": f"Connect and verify {provider.upper()} in Settings > Cloud Connections before scanning."},
                    )
                providers = {provider: cloud_configs[provider]}
            aws_credentials = None
            if "aws" in providers:
                try:
                    aws_credentials = _aws_credentials_for_scan(
                        user["sub"], providers["aws"]
                    )
                except CloudConnectionError as error:
                    return self._send(409, {"error": str(error)})
            scan_options = {"provider": provider, "providers": providers}
            if aws_credentials:
                scan_options["aws_credentials"] = aws_credentials
            result = user_services["network"].start(**scan_options)
        if result is None:
            return self._send(409, {"error": "A scan is already running"})
        self._send(202, {"status": result})

    def log_message(self, *_):
        return


class DashboardHandler(SimpleHTTPRequestHandler):
    PUBLIC_PATHS = {"/code/login.html", "/code/auth.js", "/code/nav.js", "/code/styles.css"}

    def __init__(self, *args, **kwargs):
        kwargs["directory"] = str(DASHBOARD_ROOT)
        super().__init__(*args, **kwargs)

    def _is_authenticated(self):
        session_id = authenticator.session_id_from_cookie(self.headers.get("Cookie"))
        return authenticator.get_session(session_id) is not None

    def _serve_or_gate(self):
        path = urlsplit(self.path).path
        if path == "/":
            self.send_response(302)
            self.send_header("Location", "/code/login.html")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            return
        if not self._is_authenticated() and path not in self.PUBLIC_PATHS:
            self.send_response(302)
            self.send_header("Location", "/code/login.html")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            return
        super().do_GET()

    def do_GET(self):
        if urlsplit(self.path).path == "/__dashboard_health":
            body = b'{"status":"ok","auth_enabled":true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
            return
        self._serve_or_gate()

    def do_HEAD(self):
        path = urlsplit(self.path).path
        if path == "/" or (
            not self._is_authenticated() and path not in self.PUBLIC_PATHS
        ):
            self.send_response(302)
            self.send_header("Location", "/code/login.html")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            return
        super().do_HEAD()

    def end_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        if urlsplit(self.path).path.lower().endswith(".html"):
            self.send_header("Cache-Control", "no-store")
        super().end_headers()

    def log_message(self, *_):
        return


def run(host="127.0.0.1", port=8765, dashboard_host="127.0.0.1", dashboard_port=8000):
    host = os.getenv("CSPM_API_HOST", host)
    port = int(os.getenv("PORT", os.getenv("CSPM_API_PORT", str(port))))
    api_only = os.getenv("CSPM_API_ONLY", "").lower() in {"1", "true", "yes"}
    api_server = ThreadingHTTPServer((host, port), Handler)
    scheduler_stop = threading.Event()
    scheduler_thread = threading.Thread(
        target=scheduled_scan_loop,
        args=(scheduler_stop,),
        daemon=True,
    )
    scheduler_thread.start()
    api_thread = threading.Thread(target=api_server.serve_forever, daemon=True)
    api_thread.start()
    if api_only:
        try:
            while True:
                time.sleep(3600)
        finally:
            scheduler_stop.set()
            api_server.shutdown()
            api_server.server_close()
        return
    dashboard_server = ThreadingHTTPServer(
        (dashboard_host, dashboard_port), DashboardHandler
    )
    try:
        dashboard_server.serve_forever()
    finally:
        scheduler_stop.set()
        dashboard_server.shutdown()
        api_server.shutdown()
        api_server.server_close()
        dashboard_server.server_close()


if __name__ == "__main__":
    run()
