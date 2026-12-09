"""OIDC authentication and per-user, non-secret cloud configuration."""

import base64
import hashlib
import json
import os
import re
import secrets
import threading
import time
from http.cookies import CookieError, SimpleCookie
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote_plus, urlencode, urlsplit, urlunsplit
from urllib.request import Request, urlopen

from joserfc import jwk, jwt
from joserfc.errors import JoseError


ROOT = Path(__file__).resolve().parent.parent
USER_DATA_ROOT = ROOT / "scan_results" / "users"
SESSION_COOKIE = "cspm_session"
TRANSACTION_COOKIE = "cspm_oidc_tx"
SESSION_TTL = 8 * 60 * 60
TRANSACTION_TTL = 10 * 60
ALLOWED_ALGORITHMS = {
    "RS256", "RS384", "RS512", "PS256", "PS384", "PS512",
    "ES256", "ES384", "ES512",
}
CONFIG_FIELDS = {
    "provider",
    "environment",
    "region_name",
    "profile_name",
    "role_arn",
    "credential_mode",
    "subscription_id",
    "project_id",
    "organization_id",
    "event_queue_url",
}


class AuthenticationError(RuntimeError):
    """A safe, user-facing authentication or configuration error."""


class OIDCAuthenticator:
    def __init__(
        self,
        issuer=None,
        client_id=None,
        client_secret=None,
        redirect_uri=None,
        dashboard_url=None,
        data_root=None,
        token_auth_method=None,
    ):
        self.issuer = issuer or os.getenv("OIDC_ISSUER", "").strip()
        self.client_id = client_id or os.getenv("OIDC_CLIENT_ID", "").strip()
        self.client_secret = client_secret or os.getenv("OIDC_CLIENT_SECRET", "")
        self.redirect_uri = redirect_uri or os.getenv(
            "OIDC_REDIRECT_URI", "http://127.0.0.1:8765/auth/callback"
        )
        self.dashboard_url = (dashboard_url or os.getenv(
            "CSPM_DASHBOARD_URL", "http://127.0.0.1:8000"
        )).rstrip("/")
        self.token_auth_method = token_auth_method or os.getenv(
            "OIDC_TOKEN_AUTH_METHOD", "client_secret_basic"
        )
        configured_data_root = data_root or os.getenv("CSPM_DATA_ROOT")
        self.data_root = Path(configured_data_root) if configured_data_root else USER_DATA_ROOT
        self._pending = {}
        self._sessions = {}
        self._lock = threading.RLock()
        self._metadata = None
        self._metadata_expires = 0

    @property
    def configured(self):
        return bool(self.issuer and self.client_id and self.client_secret)

    def _require_configuration(self):
        if not self.configured:
            raise AuthenticationError(
                "OIDC is not configured. Set OIDC_ISSUER, OIDC_CLIENT_ID, and "
                "OIDC_CLIENT_SECRET before signing in."
            )

    def _fetch_json(self, url, data=None, headers=None):
        request = Request(url, data=data, headers=headers or {})
        try:
            with urlopen(request, timeout=10) as response:
                body = response.read(1_048_577)
                if len(body) > 1_048_576:
                    raise ValueError("OIDC response is too large")
                return json.loads(body.decode("utf-8"))
        except (HTTPError, URLError, TimeoutError, OSError, UnicodeDecodeError, ValueError):
            raise AuthenticationError("The identity provider could not be reached.") from None

    @staticmethod
    def _https_endpoint(value):
        if not isinstance(value, str) or "\r" in value or "\n" in value:
            return False
        try:
            endpoint = urlsplit(value)
        except ValueError:
            return False
        return (
            endpoint.scheme == "https"
            and bool(endpoint.hostname)
            and endpoint.username is None
            and endpoint.password is None
        )

    @staticmethod
    def _safe_loopback_url(value, expected_port, expected_path):
        if not isinstance(value, str) or "\r" in value or "\n" in value:
            return False
        try:
            parsed = urlsplit(value)
            port = parsed.port
        except ValueError:
            return False
        return (
            parsed.scheme == "http"
            and parsed.hostname in {"localhost", "127.0.0.1"}
            and port == expected_port
            and parsed.path in expected_path
            and not parsed.query
            and not parsed.fragment
            and parsed.username is None
            and parsed.password is None
        )

    @staticmethod
    def _safe_public_url(value, allowed_paths=None):
        if not isinstance(value, str) or "\r" in value or "\n" in value:
            return False
        try:
            parsed = urlsplit(value)
            parsed.port
        except ValueError:
            return False
        if allowed_paths is not None and parsed.path not in allowed_paths:
            return False
        return (
            parsed.scheme == "https"
            and bool(parsed.hostname)
            and parsed.username is None
            and parsed.password is None
            and not parsed.query
            and not parsed.fragment
        )

    def _get_metadata(self):
        self._require_configuration()
        with self._lock:
            if self._metadata is not None and time.time() < self._metadata_expires:
                return self._metadata
        if not self._https_endpoint(self.issuer):
            raise AuthenticationError("OIDC_ISSUER must use HTTPS.")
        if self.token_auth_method not in {"client_secret_basic", "client_secret_post"}:
            raise AuthenticationError(
                "OIDC_TOKEN_AUTH_METHOD must be client_secret_basic or client_secret_post."
            )
        local_redirect = self._safe_loopback_url(
            self.redirect_uri, 8765, {"/auth/callback"}
        )
        public_redirect = self._safe_public_url(
            self.redirect_uri, {"/auth/callback"}
        )
        if not (local_redirect or public_redirect):
            raise AuthenticationError(
                "OIDC_REDIRECT_URI must be an HTTPS callback or the local "
                "/auth/callback URL on port 8765."
            )
        local_dashboard = self._safe_loopback_url(
            self.dashboard_url, 8000, {"", "/"}
        )
        public_dashboard = self._safe_public_url(
            self.dashboard_url, {"", "/"}
        )
        if not (local_dashboard or public_dashboard):
            raise AuthenticationError(
                "CSPM_DASHBOARD_URL must be an HTTPS dashboard origin or "
                "http://localhost:8000 or http://127.0.0.1:8000."
            )
        metadata = self._fetch_json(
            f"{self.issuer.rstrip('/')}/.well-known/openid-configuration"
        )
        if not isinstance(metadata, dict):
            raise AuthenticationError("The identity provider returned invalid configuration.")
        if metadata.get("issuer") != self.issuer:
            raise AuthenticationError("The identity provider returned an unexpected issuer.")
        for endpoint in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
            if not self._https_endpoint(metadata.get(endpoint)):
                raise AuthenticationError("The identity provider returned an invalid endpoint.")
        methods = metadata.get("token_endpoint_auth_methods_supported")
        if isinstance(methods, list) and self.token_auth_method not in methods:
            raise AuthenticationError(
                "OIDC_TOKEN_AUTH_METHOD is not supported by the identity provider."
            )
        with self._lock:
            self._metadata = metadata
            self._metadata_expires = time.time() + 300
        return metadata

    @staticmethod
    def _safe_next(value):
        if isinstance(value, str) and value.startswith("/code/") and not value.startswith("//"):
            return value
        return "/code/login.html?setup=1"

    def begin_login(self, next_path):
        metadata = self._get_metadata()
        state = secrets.token_urlsafe(32)
        nonce = secrets.token_urlsafe(32)
        verifier = secrets.token_urlsafe(64)
        challenge = base64.urlsafe_b64encode(
            hashlib.sha256(verifier.encode("ascii")).digest()
        ).rstrip(b"=").decode("ascii")
        with self._lock:
            self._pending[state] = {
                "nonce": nonce,
                "verifier": verifier,
                "next": self._safe_next(next_path),
                "expires": time.time() + TRANSACTION_TTL,
            }
            self._pending = {
                key: value for key, value in self._pending.items()
                if value["expires"] > time.time()
            }
        query = urlencode({
            "response_type": "code",
            "client_id": self.client_id,
            "redirect_uri": self.redirect_uri,
            "scope": "openid profile email",
            "state": state,
            "nonce": nonce,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        })
        endpoint = urlsplit(metadata["authorization_endpoint"])
        authorization_url = urlunsplit((
            endpoint.scheme,
            endpoint.netloc,
            endpoint.path,
            "&".join(part for part in (endpoint.query, query) if part),
            endpoint.fragment,
        ))
        return authorization_url, state

    @staticmethod
    def _token_algorithm(token):
        try:
            header = token.split(".", 1)[0]
            header += "=" * (-len(header) % 4)
            algorithm = json.loads(base64.urlsafe_b64decode(header))["alg"]
        except (ValueError, KeyError, TypeError, json.JSONDecodeError):
            raise AuthenticationError("The identity provider returned an invalid ID token.") from None
        if algorithm not in ALLOWED_ALGORITHMS:
            raise AuthenticationError("The identity provider used an unsupported ID-token algorithm.")
        return algorithm

    def _exchange_code(self, code, verifier, metadata):
        values = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": self.redirect_uri,
            "code_verifier": verifier,
        }
        headers = {"Content-Type": "application/x-www-form-urlencoded"}
        if self.token_auth_method == "client_secret_post":
            values["client_id"] = self.client_id
            values["client_secret"] = self.client_secret
        else:
            credentials = base64.b64encode(
                f"{quote_plus(self.client_id)}:{quote_plus(self.client_secret)}".encode("utf-8")
            ).decode("ascii")
            headers["Authorization"] = f"Basic {credentials}"
        form = urlencode(values).encode("ascii")
        tokens = self._fetch_json(
            metadata["token_endpoint"],
            data=form,
            headers=headers,
        )
        if not isinstance(tokens, dict) or not isinstance(tokens.get("id_token"), str):
            raise AuthenticationError("The identity provider did not return an ID token.")
        return tokens

    def _verify_id_token(self, token, nonce, metadata):
        self._token_algorithm(token)
        key_data = self._fetch_json(metadata["jwks_uri"])
        try:
            if not isinstance(key_data, dict) or not isinstance(key_data.get("keys"), list):
                raise ValueError("Invalid JWK set")
            key_set = jwk.KeySet([jwk.import_key(key) for key in key_data["keys"]])
            claims = jwt.decode(token, key_set, algorithms=ALLOWED_ALGORITHMS).claims
        except (JoseError, ValueError, TypeError, KeyError):
            raise AuthenticationError("The identity provider returned an invalid ID token.") from None
        now = time.time()
        audience = claims.get("aud")
        audiences = audience if isinstance(audience, list) else [audience]
        if (
            claims.get("iss") != self.issuer
            or not all(isinstance(item, str) for item in audiences)
            or self.client_id not in audiences
            or (len(audiences) > 1 and claims.get("azp") != self.client_id)
            or claims.get("nonce") != nonce
            or not isinstance(claims.get("sub"), str)
            or not claims["sub"]
            or not isinstance(claims.get("exp"), (int, float))
            or isinstance(claims.get("exp"), bool)
            or claims["exp"] <= now - 60
            or not isinstance(claims.get("iat"), (int, float))
            or isinstance(claims.get("iat"), bool)
            or claims["iat"] > now + 60
            or (
                "nbf" in claims
                and (
                    not isinstance(claims["nbf"], (int, float))
                    or isinstance(claims["nbf"], bool)
                    or claims["nbf"] > now + 60
                )
            )
        ):
            raise AuthenticationError("The identity provider returned an invalid ID token.")
        name = claims.get("name")
        email = claims.get("email")
        return {
            "sub": claims["sub"],
            "name": name[:200] if isinstance(name, str) and name else (
                email[:200] if isinstance(email, str) and email else "Authenticated user"
            ),
            "email": email[:254] if isinstance(email, str) else "",
        }

    def complete_login(self, query, transaction_cookie):
        state = (query.get("state") or [""])[0]
        if not state or state != transaction_cookie:
            raise AuthenticationError("The sign-in request expired or could not be verified.")
        with self._lock:
            transaction = self._pending.pop(state, None)
        if transaction is None:
            raise AuthenticationError("The sign-in request expired or could not be verified.")
        if transaction["expires"] <= time.time():
            raise AuthenticationError("The sign-in request expired. Please try again.")
        if (query.get("error") or [""])[0]:
            raise AuthenticationError("Sign-in was cancelled or rejected by the identity provider.")
        code = (query.get("code") or [""])[0]
        if not code:
            raise AuthenticationError("The identity provider did not return an authorization code.")
        metadata = self._get_metadata()
        tokens = self._exchange_code(code, transaction["verifier"], metadata)
        user = self._verify_id_token(tokens["id_token"], transaction["nonce"], metadata)
        session_id = secrets.token_urlsafe(32)
        with self._lock:
            self._sessions[session_id] = {
                "user": user,
                "expires": time.time() + SESSION_TTL,
            }
        return session_id, user, transaction["next"]

    @staticmethod
    def _cookie_value(cookie_header, name):
        cookie = SimpleCookie()
        try:
            cookie.load(cookie_header or "")
        except (CookieError, TypeError):
            return ""
        morsel = cookie.get(name)
        return morsel.value if morsel else ""

    def session_id_from_cookie(self, cookie_header):
        return self._cookie_value(cookie_header, SESSION_COOKIE)

    def transaction_from_cookie(self, cookie_header):
        return self._cookie_value(cookie_header, TRANSACTION_COOKIE)

    def get_session(self, session_id):
        if not session_id:
            return None
        with self._lock:
            session = self._sessions.get(session_id)
            if session is None:
                return None
            if session["expires"] <= time.time():
                self._sessions.pop(session_id, None)
                return None
            return dict(session["user"])

    def active_subjects(self):
        now = time.time()
        with self._lock:
            expired = [
                session_id for session_id, session in self._sessions.items()
                if session["expires"] <= now
            ]
            for session_id in expired:
                self._sessions.pop(session_id, None)
            return sorted({
                session["user"]["sub"] for session in self._sessions.values()
            })

    def logout(self, session_id):
        if session_id:
            with self._lock:
                self._sessions.pop(session_id, None)

    def _identity_key(self, subject):
        identity = f"{self.issuer}\0{subject}"
        return hashlib.sha256(identity.encode("utf-8")).hexdigest()

    def user_directory(self, subject):
        key = self._identity_key(subject)
        return self.data_root / key

    def workspace_id(self, subject):
        return self._identity_key(subject)[:24]

    def load_cloud_config(self, subject):
        configurations = self.load_cloud_configs(subject)
        return configurations.get("aws") or next(iter(configurations.values()), {})

    def load_cloud_configs(self, subject):
        directory = self.user_directory(subject)
        path = directory / "cloud_connections.json"
        configurations = {}
        if path.exists():
            try:
                saved = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                raise AuthenticationError("The saved cloud configurations could not be read.") from None
            if not isinstance(saved, dict):
                raise AuthenticationError("The saved cloud configurations are invalid.")
            for provider, config in saved.items():
                validated = self.validate_cloud_config(config)
                if validated["provider"] != provider:
                    raise AuthenticationError("A saved cloud configuration has an invalid provider.")
                configurations[provider] = validated

        legacy_path = directory / "cloud_environment.json"
        if legacy_path.exists():
            try:
                legacy = json.loads(legacy_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                raise AuthenticationError("The saved cloud configuration could not be read.") from None
            validated = self.validate_cloud_config(legacy)
            configurations.setdefault(validated["provider"], validated)
        return configurations

    def validate_cloud_config(self, config):
        if not isinstance(config, dict):
            raise AuthenticationError("The cloud configuration must be an object.")
        if set(config) - CONFIG_FIELDS:
            raise AuthenticationError("The cloud configuration contains unsupported fields.")
        provider = config.get("provider")
        allowed_by_provider = {
            "aws": {
                "provider", "environment", "region_name", "profile_name",
                "role_arn", "credential_mode", "event_queue_url",
            },
            "azure": {"provider", "environment", "region_name", "subscription_id"},
            "gcp": {"provider", "environment", "region_name", "project_id", "organization_id"},
        }
        if not isinstance(provider, str) or provider not in allowed_by_provider:
            raise AuthenticationError("provider must be aws, azure, or gcp.")
        if set(config) - allowed_by_provider[provider]:
            raise AuthenticationError("The cloud configuration contains fields for another provider.")
        for key, value in config.items():
            maximum_length = 2048 if key == "event_queue_url" else 128
            if not isinstance(value, str) or len(value) > maximum_length:
                raise AuthenticationError(f"{key} must be a short text value.")
        if not config.get("environment", "").strip():
            raise AuthenticationError("An environment label is required.")
        if provider == "aws":
            credential_mode = config.get("credential_mode", "cli")
            if credential_mode not in {"cli", "direct"}:
                raise AuthenticationError("credential_mode must be cli or direct.")
            if credential_mode == "direct" and config.get("profile_name"):
                raise AuthenticationError(
                    "profile_name cannot be combined with direct AWS credentials."
                )
            role_arn = config.get("role_arn", "")
            if role_arn and not re.fullmatch(r"arn:aws:iam::\d{12}:role/[A-Za-z0-9+=,.@_/-]+", role_arn):
                raise AuthenticationError("role_arn must be a valid AWS IAM role ARN.")
            queue_url = config.get("event_queue_url", "")
            if queue_url and not re.fullmatch(
                r"https://sqs(?:\.[a-z0-9-]+)?\.amazonaws\.com(?:\.cn)?/\d{12}/[A-Za-z0-9_-]+(?:\.fifo)?",
                queue_url,
            ):
                raise AuthenticationError(
                    "event_queue_url must be an HTTPS AWS SQS queue URL."
                )
        elif provider == "azure":
            subscription_id = config.get("subscription_id", "")
            if not re.fullmatch(
                r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",
                subscription_id,
            ):
                raise AuthenticationError("subscription_id must be a valid Azure subscription ID.")
        else:
            project_id = config.get("project_id", "")
            if not re.fullmatch(r"[a-z][a-z0-9-]{4,28}[a-z0-9]", project_id):
                raise AuthenticationError("project_id must be a valid Google Cloud project ID.")
            organization_id = config.get("organization_id", "")
            if organization_id and not organization_id.isdigit():
                raise AuthenticationError("organization_id must contain digits only.")
        return dict(config)

    def save_cloud_config(self, subject, config):
        config = self.validate_cloud_config(config)
        provider = config["provider"]
        directory = self.user_directory(subject)
        directory.mkdir(parents=True, exist_ok=True)
        configurations = self.load_cloud_configs(subject)
        configurations[provider] = config
        path = directory / "cloud_connections.json"
        temporary = path.with_suffix(f".{secrets.token_hex(8)}.tmp")
        temporary.write_text(json.dumps(configurations, indent=2), encoding="utf-8")
        os.replace(temporary, path)
        return dict(config)
