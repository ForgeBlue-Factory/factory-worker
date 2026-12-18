"""Verify the public Worker repository's GitHub Actions OIDC identity only.

This smoke probe never uploads data, contacts the Relay/Vault, or receives a
Vault credential. It verifies the real JWT against GitHub's fixed RS256/JWKS
trust and checks the exact Worker repository/workflow identity. The reported
workflow_sha must be separately reviewed and allowlisted by the private Relay
before any future ingestion authorization.
"""
from __future__ import annotations

import json
import math
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from http import HTTPStatus
from typing import Any, Mapping
from urllib.request import HTTPRedirectHandler

from oidc_verifier import (
    EXPECTED_AUDIENCE,
    EXPECTED_ISSUER,
    GitHubOIDCVerifier,
    OIDCVerificationError,
)

# GitHub documents the OIDC runtime endpoint under *.actions.githubusercontent.com.
# Accept DNS-valid subdomains only; do not use a loose substring/suffix match.
GITHUB_ACTIONS_RUNTIME_HOST = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+actions\.githubusercontent\.com$"
)
MAX_RESPONSE_BYTES = 64 * 1024
MAX_TOKEN_BYTES = 16 * 1024
MAX_RUNTIME_BEARER_BYTES = 16 * 1024
REQUEST_TIMEOUT_SECONDS = 5.0

EXPECTED_REPOSITORY = "ForgeBlue-Factory/factory-worker"
EXPECTED_REPOSITORY_ID = "1501405810"
EXPECTED_OWNER = "ForgeBlue-Factory"
EXPECTED_OWNER_ID = "370514539"
EXPECTED_VISIBILITY = "public"
EXPECTED_REF = "refs/heads/main"
EXPECTED_EVENTS = frozenset({"push", "workflow_dispatch"})
EXPECTED_RUNNER = "github-hosted"
EXPECTED_WORKFLOW_REF = (
    "ForgeBlue-Factory/factory-worker/"
    ".github/workflows/vault-archive.yml@refs/heads/main"
)
EXPECTED_IMMUTABLE_SUBJECT = (
    "repo:ForgeBlue-Factory@370514539/"
    "factory-worker@1501405810:ref:refs/heads/main"
)
SAFE_SHA = re.compile(r"^[0-9a-f]{40}$")
SAFE_RUN_ID = re.compile(r"^[0-9]{1,24}$")


class OIDCProbeError(ValueError):
    """Raised with a safe diagnostic code; never stores response or URL data."""

    def __init__(
        self,
        message: str,
        *,
        diagnostic_code: str = "request_rejected",
        http_status: int | None = None,
        transport_class: str | None = None,
    ) -> None:
        super().__init__(message)
        self.diagnostic_code = diagnostic_code
        self.http_status = http_status
        self.transport_class = transport_class


def _is_github_actions_runtime_host(hostname: str | None) -> bool:
    return isinstance(hostname, str) and bool(
        GITHUB_ACTIONS_RUNTIME_HOST.fullmatch(hostname)
    )


def safe_runtime_environment_summary(
    environ: Mapping[str, str] | None = None,
) -> dict[str, bool | str]:
    """Return only booleans and fixed labels, never endpoint or bearer values."""
    env = os.environ if environ is None else environ
    request_url = env.get("ACTIONS_ID_TOKEN_REQUEST_URL")
    request_bearer = env.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
    summary: dict[str, bool | str] = {
        "request_url_present": isinstance(request_url, str) and bool(request_url),
        "request_bearer_present": (
            isinstance(request_bearer, str) and bool(request_bearer)
        ),
        "request_url_within_limit": (
            isinstance(request_url, str) and 0 < len(request_url) <= 4096
        ),
        "request_bearer_within_limit": (
            isinstance(request_bearer, str)
            and 0 < len(request_bearer.encode("utf-8")) <= MAX_RUNTIME_BEARER_BYTES
        ),
        "endpoint_scheme_https": False,
        "endpoint_host_allowed": False,
        "endpoint_port_allowed": False,
        "audience_parameter_present": False,
    }
    if (
        not isinstance(request_url, str)
        or not request_url
        or len(request_url) > 4096
    ):
        return summary
    try:
        parsed = urllib.parse.urlsplit(request_url)
        summary["endpoint_scheme_https"] = parsed.scheme == "https"
        summary["endpoint_host_allowed"] = _is_github_actions_runtime_host(parsed.hostname)
        summary["endpoint_port_allowed"] = parsed.port in (None, 443)
        query = urllib.parse.parse_qsl(
            parsed.query,
            keep_blank_values=True,
            max_num_fields=50,
        )
        summary["audience_parameter_present"] = any(
            key == "audience" for key, _ in query
        )
    except Exception:
        # Parsing diagnostics intentionally expose no exception or input data.
        pass
    return summary


def _safe_transport_class(reason: object) -> str:
    """Classify transport failures without serializing exception text."""
    if isinstance(reason, ssl.SSLError):
        return "tls_error"
    if isinstance(reason, TimeoutError):
        return "timeout"
    if isinstance(reason, ConnectionError):
        return "connection_error"
    if isinstance(reason, OSError):
        return "os_error"
    if isinstance(reason, urllib.error.URLError):
        return "url_error"
    return "other_transport_error"


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(
        self,
        req: Any,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> None:
        # Never forward the Actions runtime bearer token to a redirect target.
        return None


def _reject_duplicate_members(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise OIDCProbeError("duplicate JSON member")
        result[key] = value
    return result


def fetch_runtime_id_token(
    environ: Mapping[str, str] | None = None,
    *,
    opener: Any | None = None,
) -> str:
    """Request a GitHub ID token without logging or persisting either bearer."""
    env = os.environ if environ is None else environ
    request_url = env.get("ACTIONS_ID_TOKEN_REQUEST_URL")
    request_bearer = env.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
    if (
        not isinstance(request_url, str)
        or not request_url
        or not isinstance(request_bearer, str)
        or not request_bearer
    ):
        raise OIDCProbeError(
            "GitHub Actions OIDC runtime endpoint is unavailable",
            diagnostic_code="runtime_environment_missing",
        )
    if (
        len(request_url) > 4096
        or len(request_bearer.encode("utf-8")) > MAX_RUNTIME_BEARER_BYTES
    ):
        raise OIDCProbeError(
            "GitHub Actions OIDC runtime input exceeds the configured bound",
            diagnostic_code="runtime_environment_value_too_large",
        )

    try:
        parsed = urllib.parse.urlsplit(request_url)
        if (
            parsed.scheme != "https"
            or not _is_github_actions_runtime_host(parsed.hostname)
            or parsed.username is not None
            or parsed.password is not None
            or parsed.port not in (None, 443)
            or parsed.fragment
        ):
            raise OIDCProbeError(
                "unexpected GitHub OIDC runtime endpoint",
                diagnostic_code="runtime_endpoint_policy_rejected",
            )
        query = urllib.parse.parse_qsl(
            parsed.query,
            keep_blank_values=True,
            max_num_fields=50,
        )
        if any(key == "audience" for key, _ in query):
            raise OIDCProbeError(
                "OIDC runtime endpoint already contains an audience",
                diagnostic_code="audience_parameter_already_present",
            )
        query.append(("audience", EXPECTED_AUDIENCE))
        url = urllib.parse.urlunsplit(
            (parsed.scheme, parsed.netloc, parsed.path, urllib.parse.urlencode(query), "")
        )
    except OIDCProbeError:
        raise
    except Exception as exc:
        raise OIDCProbeError(
            "invalid GitHub OIDC runtime endpoint",
            diagnostic_code="runtime_endpoint_invalid",
        ) from None

    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/json",
            "Authorization": f"Bearer {request_bearer}",
        },
        method="GET",
    )
    client = opener or urllib.request.build_opener(_NoRedirectHandler())
    try:
        with client.open(request, timeout=REQUEST_TIMEOUT_SECONDS) as response:
            status = getattr(response, "status", None)
            if status != HTTPStatus.OK:
                safe_status = (
                    status
                    if isinstance(status, int) and 100 <= status <= 599
                    else None
                )
                raise OIDCProbeError(
                    "GitHub OIDC token request failed",
                    diagnostic_code="http_unexpected_status",
                    http_status=safe_status,
                )
            raw = response.read(MAX_RESPONSE_BYTES + 1)
    except OIDCProbeError:
        raise
    except urllib.error.HTTPError as exc:
        # HTTPError may retain the request URL and response body; neither is exposed.
        raise OIDCProbeError(
            "GitHub OIDC token request failed",
            diagnostic_code="http_error",
            http_status=(
                exc.code
                if isinstance(exc.code, int) and 100 <= exc.code <= 599
                else None
            ),
        ) from None
    except urllib.error.URLError as exc:
        raise OIDCProbeError(
            "GitHub OIDC token request failed",
            diagnostic_code=_safe_transport_class(exc.reason),
            transport_class=_safe_transport_class(exc.reason),
        ) from None
    except Exception as exc:
        category = _safe_transport_class(exc)
        raise OIDCProbeError(
            "GitHub OIDC token request failed",
            diagnostic_code=category,
            transport_class=category,
        ) from None

    if not isinstance(raw, bytes) or len(raw) > MAX_RESPONSE_BYTES:
        raise OIDCProbeError(
            "GitHub OIDC token response is invalid",
            diagnostic_code="response_size_invalid",
        )
    try:
        payload = json.loads(raw, object_pairs_hook=_reject_duplicate_members)
    except Exception:
        raise OIDCProbeError(
            "GitHub OIDC token response is invalid",
            diagnostic_code="response_json_invalid",
        ) from None
    if not isinstance(payload, dict):
        raise OIDCProbeError(
            "GitHub OIDC token response is invalid",
            diagnostic_code="response_shape_invalid",
        )

    token = payload.get("value")
    if (
        not isinstance(token, str)
        or not token
        or len(token.encode("utf-8")) > MAX_TOKEN_BYTES
        or token.count(".") != 2
    ):
        raise OIDCProbeError(
            "GitHub OIDC token response is invalid",
            diagnostic_code="token_value_invalid",
        )
    return token


def _numeric_date(claims: dict[str, Any], key: str) -> float:
    value = claims.get(key)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise OIDCProbeError(f"invalid claim: {key}")
    try:
        result = float(value)
    except (OverflowError, ValueError):
        raise OIDCProbeError(f"invalid claim: {key}") from None
    if not math.isfinite(result):
        raise OIDCProbeError(f"invalid claim: {key}")
    return result


def classify_subject(subject: Any) -> str:
    # This repository was created after GitHub's immutable-subject rollout.
    # Do not silently downgrade to the legacy name-only subject format.
    return "immutable" if subject == EXPECTED_IMMUTABLE_SUBJECT else "custom-or-unrecognized"


def validate_probe_claims(
    claims: dict[str, Any],
    *,
    now: int | None = None,
) -> str:
    """Check that the token belongs only to the public Worker smoke workflow."""
    expected = {
        "iss": EXPECTED_ISSUER,
        "aud": EXPECTED_AUDIENCE,
        "repository": EXPECTED_REPOSITORY,
        "repository_id": EXPECTED_REPOSITORY_ID,
        "repository_owner": EXPECTED_OWNER,
        "repository_owner_id": EXPECTED_OWNER_ID,
        "repository_visibility": EXPECTED_VISIBILITY,
        "ref": EXPECTED_REF,
        "ref_type": "branch",
        "runner_environment": EXPECTED_RUNNER,
        "workflow_ref": EXPECTED_WORKFLOW_REF,
    }
    for key, value in expected.items():
        if claims.get(key) != value:
            raise OIDCProbeError(f"claim mismatch: {key}")
    if claims.get("event_name") not in EXPECTED_EVENTS:
        raise OIDCProbeError("claim mismatch: event_name")

    subject_profile = classify_subject(claims.get("sub"))
    if subject_profile == "custom-or-unrecognized":
        raise OIDCProbeError("claim mismatch: sub")

    for key in ("sha", "workflow_sha"):
        value = claims.get(key)
        if not isinstance(value, str) or not SAFE_SHA.fullmatch(value):
            raise OIDCProbeError(f"invalid claim: {key}")
    for key in ("run_id", "run_attempt"):
        value = claims.get(key)
        if not isinstance(value, str) or not SAFE_RUN_ID.fullmatch(value):
            raise OIDCProbeError(f"invalid claim: {key}")
    jti = claims.get("jti")
    if not isinstance(jti, str) or not jti or len(jti) > 256:
        raise OIDCProbeError("invalid claim: jti")

    issued_at = _numeric_date(claims, "iat")
    expires_at = _numeric_date(claims, "exp")
    not_before = _numeric_date(claims, "nbf")
    current = time.time() if now is None else float(now)
    if (
        expires_at <= current
        or issued_at > current + 60
        or not_before > current
        or expires_at - issued_at > 600
        or current - issued_at > 600
    ):
        raise OIDCProbeError("invalid token time window")
    return subject_profile


def _bounded_text(claims: dict[str, Any], key: str, limit: int = 512) -> str:
    value = claims.get(key)
    if not isinstance(value, str) or not value or len(value) > limit:
        return "[invalid-or-missing]"
    return value


def safe_claims_summary(claims: dict[str, Any]) -> dict[str, Any]:
    """Return a fixed allowlist; never include token material or the jti value."""
    aud = claims.get("aud")
    if isinstance(aud, str) and len(aud) <= 512:
        safe_aud: str | list[str] = aud
    elif (
        isinstance(aud, list)
        and all(isinstance(item, str) and len(item) <= 512 for item in aud)
    ):
        safe_aud = list(aud)
    else:
        safe_aud = "[invalid-or-missing]"

    times: dict[str, int | float | str] = {}
    for key in ("iat", "nbf", "exp"):
        value = claims.get(key)
        if (
            isinstance(value, (int, float))
            and not isinstance(value, bool)
            and math.isfinite(float(value))
        ):
            times[key] = value
        else:
            times[key] = "[invalid-or-missing]"

    return {
        "issuer": _bounded_text(claims, "iss"),
        "audience": safe_aud,
        "subject": _bounded_text(claims, "sub"),
        "subject_profile": classify_subject(claims.get("sub")),
        "repository": _bounded_text(claims, "repository"),
        "repository_id": _bounded_text(claims, "repository_id", 64),
        "repository_owner": _bounded_text(claims, "repository_owner"),
        "repository_owner_id": _bounded_text(claims, "repository_owner_id", 64),
        "repository_visibility": _bounded_text(claims, "repository_visibility", 32),
        "ref": _bounded_text(claims, "ref"),
        "ref_type": _bounded_text(claims, "ref_type", 32),
        "event_name": _bounded_text(claims, "event_name", 64),
        "runner_environment": _bounded_text(claims, "runner_environment", 32),
        "run_id": _bounded_text(claims, "run_id", 64),
        "run_attempt": _bounded_text(claims, "run_attempt", 32),
        "sha": _bounded_text(claims, "sha", 64),
        "workflow_ref": _bounded_text(claims, "workflow_ref"),
        "workflow_sha": _bounded_text(claims, "workflow_sha", 64),
        "jti_present": isinstance(claims.get("jti"), str) and bool(claims["jti"]),
        "token_times": times,
    }


def main() -> int:
    try:
        token = fetch_runtime_id_token()
    except OIDCProbeError as exc:
        diagnostic: dict[str, Any] = {
            "result": "FAIL",
            "stage": "token_request",
            "reason": exc.diagnostic_code,
            "runtime_environment": safe_runtime_environment_summary(),
        }
        if exc.http_status is not None:
            diagnostic["http_status"] = exc.http_status
        if exc.transport_class is not None:
            diagnostic["transport_class"] = exc.transport_class
        print(json.dumps(diagnostic, sort_keys=True))
        return 1

    try:
        claims = GitHubOIDCVerifier().verify(token)
    except OIDCVerificationError as exc:
        print(
            json.dumps(
                {"result": "FAIL", "stage": exc.stage},
                sort_keys=True,
            )
        )
        return 1
    finally:
        # Python strings cannot be reliably zeroized; the bearer is never logged
        # or written to disk and remains scoped to this short-lived process.
        token = ""

    print(
        json.dumps(
            {
                "result": "SIGNATURE_ISSUER_AUDIENCE_VERIFIED",
                "claims": safe_claims_summary(claims),
            },
            sort_keys=True,
            indent=2,
        )
    )
    try:
        subject_profile = validate_probe_claims(claims)
    except OIDCProbeError as exc:
        print(
            json.dumps(
                {"result": "FAIL", "stage": "private_probe_claim_policy", "reason": str(exc)},
                sort_keys=True,
            )
        )
        return 1

    print(
        json.dumps(
            {
                "result": "PASS",
                "subject_profile": subject_profile,
                "authorization": "NOT_TESTED",
                "workflow_sha_review": "REQUIRED_BEFORE_RELAY_AUTHORIZATION",
                "note": (
                    "Provider signature and Worker identity only; no Relay or Vault call was made. "
                    "Review workflow_sha and add it to the private Relay allowlist before authorization."
                ),
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
