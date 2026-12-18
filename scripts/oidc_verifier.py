"""Strict GitHub Actions OIDC verification using pinned PyJWT/JWKS handling."""
from __future__ import annotations

import base64
import json
import threading
import time
import urllib.error
import urllib.request
from http import HTTPStatus
from typing import Any, Callable
from urllib.request import HTTPRedirectHandler

import jwt
from jwt import PyJWKClient

EXPECTED_ISSUER = "https://token.actions.githubusercontent.com"
EXPECTED_AUDIENCE = "urn:forgeblue:worker-vault-ingest:v1"
DISCOVERY_URL = f"{EXPECTED_ISSUER}/.well-known/openid-configuration"
JWKS_URL = f"{EXPECTED_ISSUER}/.well-known/jwks"

MAX_TOKEN_BYTES = 16 * 1024
MAX_DISCOVERY_BYTES = 64 * 1024
MAX_JWKS_BYTES = 256 * 1024
MAX_KID_LENGTH = 256
JWKS_CACHE_SECONDS = 300
JWKS_FETCH_TIMEOUT_SECONDS = 3
UNKNOWN_KID_COOLDOWN_SECONDS = 30

REQUIRED_CLAIMS = (
    "iss", "aud", "sub", "exp", "iat", "nbf", "jti",
    "repository", "repository_id", "repository_owner_id",
    "repository_visibility", "ref", "event_name", "runner_environment",
    "run_id", "run_attempt", "sha", "workflow_ref", "workflow_sha",
)


class OIDCVerificationError(ValueError):
    """Generic authentication failure with a fixed, non-sensitive failure stage."""

    def __init__(self, stage: str = "verification") -> None:
        super().__init__("OIDC verification failed")
        self.stage = stage


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


def fetch_json_no_redirect(
    url: str,
    *,
    max_bytes: int = MAX_DISCOVERY_BYTES,
    timeout: float = JWKS_FETCH_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Fetch a bounded JSON object without following redirects."""
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/json",
            "User-Agent": "ForgeBlue-Worker-Vault-Relay/0.1",
        },
        method="GET",
    )
    opener = urllib.request.build_opener(_NoRedirectHandler())
    try:
        with opener.open(request, timeout=timeout) as response:
            content_length = response.headers.get("Content-Length")
            if getattr(response, "status", None) != HTTPStatus.OK:
                raise OIDCVerificationError()
            if content_length is not None:
                try:
                    declared_length = int(content_length)
                except ValueError as exc:
                    raise OIDCVerificationError() from exc
                if declared_length < 0 or declared_length > max_bytes:
                    raise OIDCVerificationError()
            raw = response.read(max_bytes + 1)
    except OIDCVerificationError:
        raise
    except urllib.error.HTTPError as exc:
        exc.close()
        raise OIDCVerificationError() from exc
    except Exception as exc:
        raise OIDCVerificationError() from exc

    if len(raw) > max_bytes:
        raise OIDCVerificationError()
    def reject_duplicate_members(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise OIDCVerificationError()
            result[key] = value
        return result

    try:
        payload = json.loads(raw, object_pairs_hook=reject_duplicate_members)
    except OIDCVerificationError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise OIDCVerificationError() from exc
    if not isinstance(payload, dict):
        raise OIDCVerificationError()
    return payload


class _BoundedGitHubPyJWKClient(PyJWKClient):
    """PyJWT JWK parser/cache with bounded response reads and no redirects."""

    def fetch_data(self) -> dict[str, Any]:
        payload = fetch_json_no_redirect(
            self.uri,
            max_bytes=MAX_JWKS_BYTES,
            timeout=self.timeout,
        )
        self._last_successful_fetch = time.monotonic()
        return payload


class GitHubOIDCVerifier:
    """Verify GitHub Actions JWT signatures and standard claims.

    Application-specific repository/workflow policy remains in the second
    validation stage. Dependency injection is intended for loopback tests;
    production defaults are fixed to GitHub's published discovery and JWKS.
    """

    def __init__(
        self,
        *,
        issuer: str = EXPECTED_ISSUER,
        audience: str = EXPECTED_AUDIENCE,
        discovery_fetcher: Callable[[str], dict[str, Any]] | None = None,
        jwks_client: PyJWKClient | None = None,
    ) -> None:
        if issuer != EXPECTED_ISSUER or audience != EXPECTED_AUDIENCE:
            raise ValueError("OIDC trust configuration is fixed")
        self.issuer = EXPECTED_ISSUER
        self.audience = EXPECTED_AUDIENCE
        self._discovery_fetcher = discovery_fetcher or (
            lambda url: fetch_json_no_redirect(url, max_bytes=MAX_DISCOVERY_BYTES)
        )
        self._jwks_client = jwks_client
        self._discovery_loaded = False
        self._metadata_lock = threading.Lock()
        self._jwks_lock = threading.Lock()

    def _ensure_trust_metadata(self) -> None:
        with self._metadata_lock:
            if self._discovery_loaded:
                return
            try:
                discovery = self._discovery_fetcher(DISCOVERY_URL)
                if not isinstance(discovery, dict):
                    raise OIDCVerificationError()
                if discovery.get("issuer") != EXPECTED_ISSUER:
                    raise OIDCVerificationError()
                if discovery.get("jwks_uri") != JWKS_URL:
                    raise OIDCVerificationError()
                algorithms = discovery.get("id_token_signing_alg_values_supported")
                if not isinstance(algorithms, list) or "RS256" not in algorithms:
                    raise OIDCVerificationError()
                if self._jwks_client is None:
                    self._jwks_client = _BoundedGitHubPyJWKClient(
                        JWKS_URL,
                        cache_keys=False,
                        cache_jwk_set=True,
                        lifespan=JWKS_CACHE_SECONDS,
                        timeout=JWKS_FETCH_TIMEOUT_SECONDS,
                        max_cached_keys=16,
                        cooldown_duration=UNKNOWN_KID_COOLDOWN_SECONDS,
                    )
                if getattr(self._jwks_client, "uri", None) != JWKS_URL:
                    raise OIDCVerificationError()
                if hasattr(self._jwks_client.get_signing_key, "cache_info"):
                    raise OIDCVerificationError()
                if getattr(self._jwks_client, "jwk_set_cache", None) is None:
                    raise OIDCVerificationError()
                self._discovery_loaded = True
            except OIDCVerificationError:
                raise
            except Exception as exc:
                raise OIDCVerificationError() from exc

    @staticmethod
    def _validate_compact_header(token: str) -> None:
        if not isinstance(token, str):
            raise OIDCVerificationError("token_format")
        try:
            encoded = token.encode("ascii")
        except UnicodeEncodeError as exc:
            raise OIDCVerificationError("token_format") from exc
        if not encoded or len(encoded) > MAX_TOKEN_BYTES or token.count(".") != 2:
            raise OIDCVerificationError("token_format")
        try:
            encoded_header = token.split(".", 1)[0]
            raw_header = base64.urlsafe_b64decode(
                encoded_header + "=" * (-len(encoded_header) % 4)
            )
            pairs_seen: set[str] = set()

            def reject_duplicate_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
                result: dict[str, Any] = {}
                for key, value in pairs:
                    if key in pairs_seen:
                        raise OIDCVerificationError("jose_header_fields")
                    pairs_seen.add(key)
                    result[key] = value
                return result

            header = json.loads(raw_header, object_pairs_hook=reject_duplicate_pairs)
        except OIDCVerificationError:
            raise
        except Exception as exc:
            raise OIDCVerificationError() from exc
        if not isinstance(header, dict):
            raise OIDCVerificationError("jose_header_fields")
        # GitHub's documented JOSE header also includes the x5t certificate
        # thumbprint. It is metadata only here: signing keys still come solely
        # from the pinned GitHub JWKS endpoint and are selected by `kid`.
        if set(header) - {"alg", "kid", "typ", "x5t"}:
            raise OIDCVerificationError("jose_header_fields")
        if header.get("alg") != "RS256":
            raise OIDCVerificationError("jose_algorithm")
        kid = header.get("kid")
        if (
            not isinstance(kid, str)
            or not kid
            or len(kid) > MAX_KID_LENGTH
            or any(ord(char) < 0x21 or ord(char) > 0x7E for char in kid)
        ):
            raise OIDCVerificationError("jose_key_id")
        if header.get("typ", "JWT") != "JWT":
            raise OIDCVerificationError("jose_type")
        x5t = header.get("x5t")
        if x5t is not None and (
            not isinstance(x5t, str)
            or not x5t
            or len(x5t) > MAX_KID_LENGTH
            or any(ord(char) < 0x21 or ord(char) > 0x7E for char in x5t)
        ):
            raise OIDCVerificationError("jose_header_fields")

    def verify(self, token: str) -> dict[str, Any]:
        """Verify RS256/JWKS and required claims; expose only a fixed failure stage."""
        try:
            self._validate_compact_header(token)
        except OIDCVerificationError as exc:
            stage = exc.stage if exc.stage != "verification" else "compact_header"
            raise OIDCVerificationError(stage) from None

        try:
            self._ensure_trust_metadata()
        except OIDCVerificationError:
            raise OIDCVerificationError("discovery_metadata") from None

        assert self._jwks_client is not None
        try:
            with self._jwks_lock:
                signing_key = self._jwks_client.get_signing_key_from_jwt(token)
        except Exception:
            raise OIDCVerificationError("jwks_lookup") from None

        try:
            payload = jwt.decode(
                token,
                signing_key.key,
                algorithms=["RS256"],
                audience=EXPECTED_AUDIENCE,
                issuer=EXPECTED_ISSUER,
                options={
                    "require": list(REQUIRED_CLAIMS),
                    "verify_iat": False,
                },
                leeway=0,
            )
        except Exception:
            raise OIDCVerificationError("jwt_signature_or_claims") from None
        if not isinstance(payload, dict):
            raise OIDCVerificationError("jwt_signature_or_claims")
        return payload
