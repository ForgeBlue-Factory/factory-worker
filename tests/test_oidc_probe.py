"""Offline tests for the real GitHub Actions OIDC probe boundary."""
from __future__ import annotations

import json
import time
import unittest
import urllib.error
from urllib.parse import parse_qs, urlsplit

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from oidc_probe import (
    EXPECTED_AUDIENCE,
    EXPECTED_IMMUTABLE_SUBJECT,
    MAX_RUNTIME_BEARER_BYTES,
    OIDCProbeError,
    fetch_runtime_id_token,
    safe_claims_summary,
    safe_runtime_environment_summary,
    validate_probe_claims,
)


class _FakeResponse:
    status = 200

    def __init__(self, body: bytes) -> None:
        self.body = body

    def __enter__(self) -> "_FakeResponse":
        return self

    def __exit__(self, *args: object) -> None:
        return None

    def read(self, size: int = -1) -> bytes:
        return self.body[:size]


class _FakeOpener:
    def __init__(self, body: bytes) -> None:
        self.body = body
        self.request = None
        self.timeout = None

    def open(self, request: object, timeout: float) -> _FakeResponse:
        self.request = request
        self.timeout = timeout
        return _FakeResponse(self.body)


def valid_claims(now: int | None = None) -> dict[str, object]:
    current = int(time.time()) if now is None else now
    return {
        "iss": "https://token.actions.githubusercontent.com",
        "aud": EXPECTED_AUDIENCE,
        "sub": EXPECTED_IMMUTABLE_SUBJECT,
        "iat": current - 5,
        "nbf": current - 5,
        "exp": current + 295,
        "jti": "synthetic-test-jti",
        "repository": "ForgeBlue-Factory/factory-worker",
        "repository_id": "1501405810",
        "repository_owner": "ForgeBlue-Factory",
        "repository_owner_id": "370514539",
        "repository_visibility": "public",
        "ref": "refs/heads/main",
        "ref_type": "branch",
        "event_name": "push",
        "runner_environment": "github-hosted",
        "run_id": "123456789",
        "run_attempt": "1",
        "sha": "a" * 40,
        "workflow_ref": "ForgeBlue-Factory/factory-worker/.github/workflows/vault-archive.yml@refs/heads/main",
        "workflow_sha": "b" * 40,
    }


class OIDCProbeTests(unittest.TestCase):
    def test_accepts_workflow_dispatch_event(self) -> None:
        claims = valid_claims()
        claims["event_name"] = "workflow_dispatch"
        self.assertEqual(validate_probe_claims(claims), "immutable")

    def test_rejects_pull_request_event(self) -> None:
        claims = valid_claims()
        claims["event_name"] = "pull_request"
        with self.assertRaisesRegex(OIDCProbeError, "event_name"):
            validate_probe_claims(claims)

    def test_rejects_wrong_workflow_path(self) -> None:
        claims = valid_claims()
        claims["workflow_ref"] = "ForgeBlue-Factory/factory-worker/.github/workflows/other.yml@refs/heads/main"
        with self.assertRaisesRegex(OIDCProbeError, "workflow_ref"):
            validate_probe_claims(claims)

    def test_requests_only_expected_audience_and_never_returns_runtime_secret(self) -> None:
        token = "header.payload.signature"
        opener = _FakeOpener(json.dumps({"value": token}).encode())
        env = {
            "ACTIONS_ID_TOKEN_REQUEST_URL": (
                "https://pipelines.actions.githubusercontent.com/runtime?api-version=2.0"
            ),
            "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "synthetic-runtime-bearer",
        }

        result = fetch_runtime_id_token(env, opener=opener)

        self.assertEqual(result, token)
        self.assertIsNotNone(opener.request)
        request = opener.request
        self.assertEqual(request.get_header("Authorization"), "Bearer synthetic-runtime-bearer")
        self.assertEqual(
            parse_qs(urlsplit(request.full_url).query)["audience"],
            [EXPECTED_AUDIENCE],
        )
        self.assertEqual(opener.timeout, 5.0)

    def test_rejects_non_github_or_http_runtime_endpoints(self) -> None:
        for url in (
            "http://pipelines.actions.githubusercontent.com/runtime",
            "https://attacker.example/runtime",
            "https://user@pipelines.actions.githubusercontent.com/runtime",
        ):
            with self.subTest(url=url):
                with self.assertRaises(OIDCProbeError):
                    fetch_runtime_id_token(
                        {
                            "ACTIONS_ID_TOKEN_REQUEST_URL": url,
                            "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "synthetic",
                        },
                        opener=_FakeOpener(b'{"value":"x.y.z"}'),
                    )

    def test_accepts_github_documented_runtime_wildcard_subdomain(self) -> None:
        runtime_url = (
            "https://runner-123.actions.githubusercontent.com/runtime"
            "?api-version=2.0"
        )
        token = "header.payload.signature"
        env = {
            "ACTIONS_ID_TOKEN_REQUEST_URL": runtime_url,
            "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "synthetic-runtime-bearer",
        }
        opener = _FakeOpener(json.dumps({"value": token}).encode())

        self.assertEqual(fetch_runtime_id_token(env, opener=opener), token)
        self.assertTrue(
            safe_runtime_environment_summary(env)["endpoint_host_allowed"]
        )

    def test_rejects_deceptive_hosts_outside_github_actions_wildcard(self) -> None:
        for host in (
            "evilactions.githubusercontent.com",
            "actions.githubusercontent.com.attacker.example",
            "githubusercontent.com",
            "attacker.example",
            "bad_label!.actions.githubusercontent.com",
        ):
            with self.subTest(host=host):
                env = {
                    "ACTIONS_ID_TOKEN_REQUEST_URL": f"https://{host}/runtime",
                    "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "synthetic-runtime-bearer",
                }
                summary = safe_runtime_environment_summary(env)
                self.assertFalse(summary["endpoint_host_allowed"])
                with self.assertRaises(OIDCProbeError):
                    fetch_runtime_id_token(env, opener=_FakeOpener(b'{"value":"x.y.z"}'))

    def test_rejects_duplicate_audience_parameter(self) -> None:
        with self.assertRaises(OIDCProbeError):
            fetch_runtime_id_token(
                {
                    "ACTIONS_ID_TOKEN_REQUEST_URL": (
                        "https://pipelines.actions.githubusercontent.com/runtime"
                        "?audience=other"
                    ),
                    "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "synthetic",
                },
                opener=_FakeOpener(b'{"value":"x.y.z"}'),
            )

    def test_rejects_duplicate_json_members_in_token_response(self) -> None:
        with self.assertRaises(OIDCProbeError):
            fetch_runtime_id_token(
                {
                    "ACTIONS_ID_TOKEN_REQUEST_URL": (
                        "https://pipelines.actions.githubusercontent.com/runtime"
                    ),
                    "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "synthetic",
                },
                opener=_FakeOpener(b'{"value":"x.y.z","value":"a.b.c"}'),
            )

    def test_rejects_oversized_token_response(self) -> None:
        with self.assertRaises(OIDCProbeError):
            fetch_runtime_id_token(
                {
                    "ACTIONS_ID_TOKEN_REQUEST_URL": (
                        "https://pipelines.actions.githubusercontent.com/runtime"
                    ),
                    "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "synthetic",
                },
                opener=_FakeOpener(b" " * (64 * 1024 + 1)),
            )


    def test_missing_runtime_environment_has_safe_diagnostic_code(self) -> None:
        with self.assertRaises(OIDCProbeError) as caught:
            fetch_runtime_id_token({}, opener=_FakeOpener(b'{"value":"x.y.z"}'))
        self.assertEqual(caught.exception.diagnostic_code, "runtime_environment_missing")
        self.assertIsNone(caught.exception.http_status)
        self.assertIsNone(caught.exception.transport_class)

    def test_oversized_runtime_url_has_safe_diagnostic_code(self) -> None:
        env = {
            "ACTIONS_ID_TOKEN_REQUEST_URL": (
                "https://pipelines.actions.githubusercontent.com/"
                + "a" * 4097
            ),
            "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "synthetic-runtime-bearer",
        }
        with self.assertRaises(OIDCProbeError) as caught:
            fetch_runtime_id_token(env, opener=_FakeOpener(b'{"value":"x.y.z"}'))
        self.assertEqual(
            caught.exception.diagnostic_code,
            "runtime_environment_value_too_large",
        )
        summary = safe_runtime_environment_summary(env)
        self.assertTrue(summary["request_url_present"])
        self.assertFalse(summary["request_url_within_limit"])
        self.assertTrue(summary["request_bearer_within_limit"])
        self.assertNotIn("a" * 64, json.dumps(summary, sort_keys=True))

    def test_oversized_runtime_bearer_has_safe_diagnostic_code(self) -> None:
        env = {
            "ACTIONS_ID_TOKEN_REQUEST_URL": (
                "https://pipelines.actions.githubusercontent.com/runtime"
            ),
            "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "b" * (MAX_RUNTIME_BEARER_BYTES + 1),
        }
        with self.assertRaises(OIDCProbeError) as caught:
            fetch_runtime_id_token(env, opener=_FakeOpener(b'{"value":"x.y.z"}'))
        self.assertEqual(
            caught.exception.diagnostic_code,
            "runtime_environment_value_too_large",
        )
        summary = safe_runtime_environment_summary(env)
        self.assertTrue(summary["request_bearer_present"])
        self.assertFalse(summary["request_bearer_within_limit"])
        self.assertNotIn("b" * 64, json.dumps(summary, sort_keys=True))

    def test_runtime_environment_summary_contains_only_safe_booleans(self) -> None:
        secret_url = (
            "https://pipelines.actions.githubusercontent.com/private-path-secret"
            "?api-version=2.0&audience=secret-audience-value"
        )
        summary = safe_runtime_environment_summary(
            {
                "ACTIONS_ID_TOKEN_REQUEST_URL": secret_url,
                "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "synthetic-runtime-bearer-secret",
            }
        )
        serialized = json.dumps(summary, sort_keys=True)
        self.assertTrue(summary["request_url_present"])
        self.assertTrue(summary["request_bearer_present"])
        self.assertTrue(summary["endpoint_scheme_https"])
        self.assertTrue(summary["endpoint_host_allowed"])
        self.assertTrue(summary["audience_parameter_present"])
        secrets = (
            secret_url,
            "private-path-secret",
            "secret-audience-value",
            "synthetic-runtime-bearer-secret",
        )
        for secret in secrets:
            self.assertNotIn(secret, serialized)

    def test_http_error_reports_only_status_and_safe_category(self) -> None:
        secret_url = (
            "https://pipelines.actions.githubusercontent.com/"
            "private-path-secret?token=url-secret"
        )
        class _HttpErrorOpener:
            def open(self, request: object, timeout: float) -> object:
                raise urllib.error.HTTPError(secret_url, 403, "Forbidden", {}, None)

        env = {
            "ACTIONS_ID_TOKEN_REQUEST_URL": (
                "https://pipelines.actions.githubusercontent.com/runtime"
                "?api-version=2.0"
            ),
            "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "synthetic-runtime-bearer-secret",
        }
        with self.assertRaises(OIDCProbeError) as caught:
            fetch_runtime_id_token(env, opener=_HttpErrorOpener())
        self.assertEqual(caught.exception.diagnostic_code, "http_error")
        self.assertEqual(caught.exception.http_status, 403)
        self.assertIsNone(caught.exception.transport_class)
        serialized = json.dumps(
            {
                "reason": caught.exception.diagnostic_code,
                "http_status": caught.exception.http_status,
                "environment": safe_runtime_environment_summary(env),
            },
            sort_keys=True,
        )
        self.assertNotIn(secret_url, serialized)
        self.assertNotIn("url-secret", serialized)
        self.assertNotIn("synthetic-runtime-bearer-secret", serialized)

    def test_transport_error_never_exposes_url_or_exception_text(self) -> None:
        secret = "https://secret.example/path?bearer=transport-secret"
        class _TransportErrorOpener:
            def open(self, request: object, timeout: float) -> object:
                raise urllib.error.URLError(secret)

        env = {
            "ACTIONS_ID_TOKEN_REQUEST_URL": "https://pipelines.actions.githubusercontent.com/runtime",
            "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "synthetic-runtime-bearer-secret",
        }
        with self.assertRaises(OIDCProbeError) as caught:
            fetch_runtime_id_token(env, opener=_TransportErrorOpener())
        self.assertEqual(caught.exception.diagnostic_code, "other_transport_error")
        self.assertEqual(caught.exception.transport_class, "other_transport_error")
        serialized = json.dumps(
            {
                "reason": caught.exception.diagnostic_code,
                "transport_class": caught.exception.transport_class,
                "environment": safe_runtime_environment_summary(env),
            },
            sort_keys=True,
        )
        self.assertNotIn(secret, serialized)
        self.assertNotIn("transport-secret", serialized)
        self.assertNotIn("synthetic-runtime-bearer-secret", serialized)

    def test_accepts_exact_private_probe_claims_and_immutable_subject(self) -> None:
        self.assertEqual(validate_probe_claims(valid_claims()), "immutable")

    def test_accepts_runtime_bearer_above_legacy_4k_limit(self) -> None:
        bearer = "r" * 8192
        token = "header.payload.signature"
        env = {
            "ACTIONS_ID_TOKEN_REQUEST_URL": (
                "https://runner-123.actions.githubusercontent.com/runtime"
            ),
            "ACTIONS_ID_TOKEN_REQUEST_TOKEN": bearer,
        }
        opener = _FakeOpener(json.dumps({"value": token}).encode())

        self.assertEqual(fetch_runtime_id_token(env, opener=opener), token)
        self.assertEqual(opener.request.get_header("Authorization"), f"Bearer {bearer}")
        summary = safe_runtime_environment_summary(env)
        self.assertTrue(summary["request_bearer_within_limit"])
        serialized = json.dumps(summary, sort_keys=True)
        self.assertNotIn(bearer, serialized)

    def test_recognizes_exact_legacy_default_subject(self) -> None:
        claims = valid_claims()
        claims["sub"] = "repo:ForgeBlue-Factory/factory-worker:ref:refs/heads/main"
        with self.assertRaisesRegex(OIDCProbeError, "sub"):
            validate_probe_claims(claims)

    def test_rejects_custom_or_wrong_subject(self) -> None:
        claims = valid_claims()
        claims["sub"] = "repo:ForgeBlue-Factory/factory-governance:environment:prod"
        with self.assertRaisesRegex(OIDCProbeError, "sub"):
            validate_probe_claims(claims)

    def test_rejects_wrong_repository_identity(self) -> None:
        claims = valid_claims()
        claims["repository_id"] = "1501418018"
        with self.assertRaisesRegex(OIDCProbeError, "repository_id"):
            validate_probe_claims(claims)

    def test_rejects_expired_or_excessive_token_window(self) -> None:
        now = int(time.time())
        claims = valid_claims(now)
        claims["exp"] = now - 1
        with self.assertRaisesRegex(OIDCProbeError, "time window"):
            validate_probe_claims(claims, now=now)
        claims = valid_claims(now)
        claims["exp"] = now + 900
        with self.assertRaisesRegex(OIDCProbeError, "time window"):
            validate_probe_claims(claims, now=now)

    def test_safe_summary_redacts_jti_and_contains_only_allowlisted_claims(self) -> None:
        claims = valid_claims()
        claims["unexpected_private_claim"] = "must-not-appear"
        summary = safe_claims_summary(claims)
        serialized = json.dumps(summary, sort_keys=True)
        self.assertTrue(summary["jti_present"])
        self.assertNotIn("synthetic-test-jti", serialized)
        self.assertNotIn("unexpected_private_claim", serialized)
        self.assertNotIn("must-not-appear", serialized)
        self.assertNotIn("synthetic-runtime-bearer", serialized)
        self.assertNotIn("header.payload.signature", serialized)


if __name__ == "__main__":
    unittest.main()
