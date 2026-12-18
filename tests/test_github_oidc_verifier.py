"""Offline GitHub OIDC tests using ephemeral RSA keys and loopback HTTP."""
from __future__ import annotations

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import base64
import json
import subprocess
import threading
import time
import unittest
from unittest import mock
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import jwt
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from oidc_verifier import (
    DISCOVERY_URL,
    EXPECTED_AUDIENCE,
    EXPECTED_ISSUER,
    JWKS_URL,
    MAX_JWKS_KEYS,
    JWKS_CACHE_SECONDS,
    JWKS_FETCH_TIMEOUT_SECONDS,
    UNKNOWN_KID_COOLDOWN_SECONDS,
    MAX_JWKS_BYTES,
    DEFAULT_OPENSSL_PATH,
    GitHubOIDCVerifier,
    OIDCVerificationError,
    fetch_json_no_redirect,
)

NOW = int(time.time())
WORKFLOW_SHA = "b" * 40
WORKFLOW_REF = (
    "ForgeBlue-Factory/factory-worker/"
    ".github/workflows/vault-archive.yml@refs/heads/main"
)
SUBJECT = (
    "repo:ForgeBlue-Factory@370514539/"
    "factory-worker@1501405810:ref:refs/heads/main"
)


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def rsa_jwk(private_key: Any, kid: str) -> dict[str, str]:
    numbers = private_key.public_key().public_numbers()
    return {
        "kty": "RSA",
        "use": "sig",
        "key_ops": ["verify"],
        "alg": "RS256",
        "kid": kid,
        "n": b64url(numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, "big")),
        "e": b64url(numbers.e.to_bytes((numbers.e.bit_length() + 7) // 8, "big")),
    }


def claims(overrides: dict[str, Any] | None = None) -> dict[str, Any]:
    result: dict[str, Any] = {
        "iss": EXPECTED_ISSUER,
        "aud": EXPECTED_AUDIENCE,
        "sub": SUBJECT,
        "repository": "ForgeBlue-Factory/factory-worker",
        "repository_id": "1501405810",
        "repository_owner_id": "370514539",
        "repository_visibility": "public",
        "ref": "refs/heads/main",
        "event_name": "workflow_dispatch",
        "runner_environment": "github-hosted",
        "run_id": "123456789",
        "run_attempt": "1",
        "sha": "a" * 40,
        "workflow_ref": WORKFLOW_REF,
        "workflow_sha": WORKFLOW_SHA,
        "jti": "oidc-test-jti",
        "iat": NOW,
        "nbf": NOW,
        "exp": NOW + 300,
    }
    if overrides:
        result.update(overrides)
    return result


class JWKSServer:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.requests = 0
        self.keys: list[dict[str, Any]] = []
        self.redirect = False
        self.status = 200

        owner = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                if self.path != "/jwks":
                    self.send_error(404)
                    return
                with owner.lock:
                    owner.requests += 1
                    status = owner.status
                    redirect = owner.redirect
                    payload = {"keys": list(owner.keys)}
                if redirect:
                    self.send_response(302)
                    self.send_header("Location", "/elsewhere")
                    self.end_headers()
                    return
                body = json.dumps(payload, separators=(",", ":")).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, fmt: str, *args: Any) -> None:
                return

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.server.server_port}/jwks"

    def set_keys(self, *keys: dict[str, Any]) -> None:
        with self.lock:
            self.keys = list(keys)

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)


class GitHubOIDCVerifierTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.key_one = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.key_two = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.jwk_one = rsa_jwk(cls.key_one, "key-one")
        cls.jwk_two = rsa_jwk(cls.key_two, "key-two")
        cls.other_jwk = rsa_jwk(cls.other_key, "other-key")

    def setUp(self) -> None:
        self.jwks = JWKSServer()
        self.jwks.set_keys(self.jwk_one)
        self.jwks_fetcher = lambda url: fetch_json_no_redirect(
            self.jwks.url, max_bytes=MAX_JWKS_BYTES, timeout=3
        )
        self.discovery = {
            "issuer": EXPECTED_ISSUER,
            "jwks_uri": JWKS_URL,
            "id_token_signing_alg_values_supported": ["RS256"],
            "claims_supported": [
                "iss", "aud", "sub", "exp", "iat", "nbf", "jti",
                "repository_id", "repository_owner_id", "repository",
                "repository_visibility", "ref", "event_name",
                "runner_environment", "run_id", "run_attempt", "sha",
                "workflow_ref", "workflow_sha",
            ],
        }
        self.verifier = GitHubOIDCVerifier(
            discovery_fetcher=lambda url: dict(self.discovery),
            jwks_fetcher=self.jwks_fetcher,
        )

    def tearDown(self) -> None:
        self.jwks.close()

    def token(
        self,
        *,
        key: Any | None = None,
        kid: str = "key-one",
        algorithm: str = "RS256",
        payload: dict[str, Any] | None = None,
        headers: dict[str, Any] | None = None,
    ) -> str:
        private_key = self.key_one if key is None else key
        signing_key = (
            "a-test-only-hmac-key-that-is-at-least-32-bytes-long"
            if algorithm == "HS256"
            else private_key
        )
        token_headers = {"kid": kid, "typ": "JWT"}
        if headers:
            token_headers.update(headers)
        return jwt.encode(
            claims() if payload is None else payload,
            signing_key,
            algorithm=algorithm,
            headers=token_headers,
        )

    def test_signing_input_is_sent_via_stdin_and_never_written_to_disk(self) -> None:
        signing_input = b"synthetic.jwt-signing-input"
        signature = self.key_one.sign(
            signing_input,
            padding.PKCS1v15(),
            hashes.SHA256(),
        )
        observed: dict[str, Any] = {}
        real_run = subprocess.run

        def inspect_then_run(command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            key_path = Path(command[command.index("-verify") + 1])
            observed["command"] = command
            observed["input"] = kwargs.get("input")
            observed["explicit_stdin"] = "stdin" in kwargs
            observed["env"] = kwargs.get("env")
            observed["files"] = {
                path.name: path.read_bytes()
                for path in key_path.parent.iterdir()
            }
            return real_run(command, **kwargs)

        with mock.patch.dict("os.environ", {"PATH": "/tmp/attacker-bin"}):
            with mock.patch.object(sys.modules["oidc_verifier"].subprocess, "run", side_effect=inspect_then_run) as run_mock:
                self.verifier._verify_rs256(signing_input, signature, self.jwk_one)
                run_mock.assert_called_once()

        self.assertEqual(observed["input"], signing_input)
        self.assertEqual(observed["command"][0], DEFAULT_OPENSSL_PATH)
        self.assertEqual(observed["env"], {"LC_ALL": "C"})
        self.assertFalse(observed["explicit_stdin"])
        self.assertEqual(
            set(observed["files"]),
            {"github-oidc-public.pem", "jwt-signature.bin"},
        )
        self.assertEqual(observed["files"]["jwt-signature.bin"], signature)
        self.assertNotIn(signing_input, observed["files"].values())
        self.assertFalse(
            any("jwt-signing-input.bin" in argument for argument in observed["command"])
        )


    def test_relative_openssl_path_is_rejected_at_configuration(self) -> None:
        with self.assertRaisesRegex(ValueError, "absolute"):
            GitHubOIDCVerifier(openssl_path="openssl")

    def test_openssl_path_must_be_an_existing_executable(self) -> None:
        verifier = GitHubOIDCVerifier(openssl_path="/opt/forgeblue/openssl")
        signing_input = b"synthetic.jwt-signing-input"
        signature = b"\x00" * 256
        for is_file, executable in ((False, False), (True, False)):
            with self.subTest(is_file=is_file, executable=executable):
                with mock.patch.object(Path, "is_file", return_value=is_file):
                    with mock.patch.object(
                        sys.modules["oidc_verifier"].os,
                        "access",
                        return_value=executable,
                    ):
                        with mock.patch.object(
                            sys.modules["oidc_verifier"].subprocess, "run"
                        ) as run_mock:
                            with self.assertRaises(OIDCVerificationError) as caught:
                                verifier._verify_rs256(
                                    signing_input, signature, self.jwk_one
                                )
                            self.assertEqual(
                                caught.exception.stage, "openssl_unavailable"
                            )
                            run_mock.assert_not_called()

    def test_explicit_absolute_openssl_path_is_used_without_path_lookup(self) -> None:
        custom_path = "/opt/forgeblue/openssl"
        verifier = GitHubOIDCVerifier(openssl_path=custom_path)
        signing_input = b"synthetic.jwt-signing-input"
        signature = b"\x00" * 256
        completed = subprocess.CompletedProcess([custom_path], 0)
        with mock.patch.object(Path, "is_file", return_value=True):
            with mock.patch.object(
                sys.modules["oidc_verifier"].os, "access", return_value=True
            ):
                with mock.patch.object(
                    sys.modules["oidc_verifier"].subprocess,
                    "run",
                    return_value=completed,
                ) as run_mock:
                    verifier._verify_rs256(signing_input, signature, self.jwk_one)
        command = run_mock.call_args.args[0]
        self.assertEqual(command[0], custom_path)
        self.assertEqual(run_mock.call_args.kwargs["env"], {"LC_ALL": "C"})

    def test_valid_rs256_token_returns_verified_claims(self) -> None:
        self.assertEqual(self.verifier.verify(self.token())["repository_id"], "1501405810")
        self.assertEqual(self.jwks.requests, 1)

    def test_github_documented_x5t_header_parameter_is_accepted(self) -> None:
        token = self.token(headers={"x5t": "example-thumbprint"})
        self.assertEqual(self.verifier.verify(token)["repository_id"], "1501405810")
        self.assertEqual(self.jwks.requests, 1)

    def test_invalid_x5t_header_parameter_is_rejected(self) -> None:
        token = self.token(headers={"x5t": ""})
        with self.assertRaises(OIDCVerificationError) as caught:
            self.verifier.verify(token)
        self.assertEqual(caught.exception.stage, "jose_header_fields")
        self.assertEqual(self.jwks.requests, 0)

    def test_altered_signature_is_rejected(self) -> None:
        token = self.token()
        head, body, signature = token.split(".")
        raw_signature = bytearray(
            base64.urlsafe_b64decode(signature + "=" * (-len(signature) % 4))
        )
        raw_signature[0] ^= 0x01
        altered_signature = b64url(bytes(raw_signature))
        with self.assertRaises(OIDCVerificationError) as caught:
            self.verifier.verify(f"{head}.{body}.{altered_signature}")
        self.assertEqual(caught.exception.stage, "jwt_signature_or_claims")

    def test_token_signed_by_wrong_key_is_rejected(self) -> None:
        token = self.token(key=self.other_key)
        with self.assertRaises(OIDCVerificationError):
            self.verifier.verify(token)

    def test_hs256_algorithm_is_rejected_before_key_lookup(self) -> None:
        token = self.token(algorithm="HS256", key="not-a-secret")
        with self.assertRaises(OIDCVerificationError) as caught:
            self.verifier.verify(token)
        self.assertEqual(caught.exception.stage, "jose_algorithm")
        self.assertEqual(self.jwks.requests, 0)

    def test_missing_kid_is_rejected(self) -> None:
        token = jwt.encode(
            claims(),
            self.key_one,
            algorithm="RS256",
            headers={"typ": "JWT"},
        )
        with self.assertRaises(OIDCVerificationError) as caught:
            self.verifier.verify(token)
        self.assertEqual(caught.exception.stage, "jose_key_id")
        self.assertEqual(self.jwks.requests, 0)

    def test_unknown_kid_is_rejected(self) -> None:
        token = self.token(kid="unknown-key")
        with self.assertRaises(OIDCVerificationError) as caught:
            self.verifier.verify(token)
        self.assertEqual(caught.exception.stage, "jwks_lookup")

    def test_duplicate_jose_header_fields_are_rejected(self) -> None:
        raw_header = b'{"alg":"RS256","alg":"HS256","kid":"key-one","typ":"JWT"}'
        encoded = b64url(raw_header)
        payload = b64url(json.dumps(claims(), separators=(",", ":")).encode())
        signing_input = f"{encoded}.{payload}".encode("ascii")
        signature = self.key_one.sign(
            signing_input,
            padding.PKCS1v15(),
            hashes.SHA256(),
        )
        token = f"{encoded}.{payload}.{b64url(signature)}"
        with self.assertRaises(OIDCVerificationError) as caught:
            self.verifier.verify(token)
        self.assertEqual(caught.exception.stage, "jose_header_fields")
        self.assertEqual(self.jwks.requests, 0)

    def test_unsafe_key_source_header_is_rejected(self) -> None:
        token = self.token(headers={"jku": "https://attacker.invalid/keys"})
        with self.assertRaises(OIDCVerificationError) as caught:
            self.verifier.verify(token)
        self.assertEqual(caught.exception.stage, "jose_header_fields")
        self.assertEqual(self.jwks.requests, 0)

    def test_unsupported_critical_header_is_rejected(self) -> None:
        token = self.token(headers={"crit": ["b64"], "b64": False})
        with self.assertRaises(OIDCVerificationError) as caught:
            self.verifier.verify(token)
        self.assertEqual(caught.exception.stage, "jose_header_fields")
        self.assertEqual(self.jwks.requests, 0)

    def test_wrong_issuer_is_rejected(self) -> None:
        token = self.token(payload=claims({"iss": "https://attacker.invalid"}))
        with self.assertRaises(OIDCVerificationError) as caught:
            self.verifier.verify(token)
        self.assertEqual(caught.exception.stage, "jwt_signature_or_claims")

    def test_wrong_audience_is_rejected(self) -> None:
        token = self.token(payload=claims({"aud": "urn:wrong"}))
        with self.assertRaises(OIDCVerificationError):
            self.verifier.verify(token)

    def test_missing_required_claim_is_rejected(self) -> None:
        payload = claims()
        del payload["jti"]
        token = self.token(payload=payload)
        with self.assertRaises(OIDCVerificationError):
            self.verifier.verify(token)

    def test_oversized_token_is_rejected_before_network(self) -> None:
        token = "A" * (16 * 1024 + 1)
        with self.assertRaises(OIDCVerificationError):
            self.verifier.verify(token)
        self.assertEqual(self.jwks.requests, 0)

    def test_wrong_discovery_issuer_is_rejected_before_jwks(self) -> None:
        self.discovery["issuer"] = "https://attacker.invalid"
        with self.assertRaises(OIDCVerificationError) as caught:
            self.verifier.verify(self.token())
        self.assertEqual(caught.exception.stage, "discovery_metadata")
        self.assertEqual(self.jwks.requests, 0)

    def test_wrong_discovery_jwks_uri_is_rejected_before_jwks(self) -> None:
        self.discovery["jwks_uri"] = "https://attacker.invalid/jwks"
        with self.assertRaises(OIDCVerificationError):
            self.verifier.verify(self.token())
        self.assertEqual(self.jwks.requests, 0)

    def test_discovery_must_advertise_rs256(self) -> None:
        self.discovery["id_token_signing_alg_values_supported"] = ["HS256"]
        with self.assertRaises(OIDCVerificationError):
            self.verifier.verify(self.token())
        self.assertEqual(self.jwks.requests, 0)

    def test_verifier_imports_without_third_party_site_packages(self) -> None:
        scripts_dir = str(Path(__file__).resolve().parents[1] / "scripts")
        subprocess.run(
            [
                sys.executable,
                "-S",
                "-c",
                f"import sys; sys.path.insert(0, {scripts_dir!r}); import oidc_verifier, oidc_probe",
            ],
            check=True,
            capture_output=True,
            timeout=5,
        )

    def test_jwks_rejects_duplicate_key_ids(self) -> None:
        self.jwks.set_keys(self.jwk_one, self.jwk_one)
        with self.assertRaises(OIDCVerificationError) as caught:
            self.verifier.verify(self.token())
        self.assertEqual(caught.exception.stage, "jwks_key_id")
        self.assertEqual(self.jwks.requests, 1)

    def test_jwks_rejects_even_rsa_exponent(self) -> None:
        invalid_jwk = dict(self.jwk_one)
        invalid_jwk["e"] = b64url(bytes([2]))
        self.jwks.set_keys(invalid_jwk)
        with self.assertRaises(OIDCVerificationError) as caught:
            self.verifier.verify(self.token())
        self.assertEqual(caught.exception.stage, "jwks_exponent")

    def test_iat_after_exp_is_rejected(self) -> None:
        token = self.token(
            payload=claims({"iat": NOW + 50, "nbf": NOW, "exp": NOW + 40})
        )
        with self.assertRaises(OIDCVerificationError) as caught:
            self.verifier.verify(token)
        self.assertEqual(caught.exception.stage, "jwt_signature_or_claims")

    def test_jwks_rejects_private_rsa_parameters(self) -> None:
        for parameter in ("d", "p", "q", "dp", "dq", "qi", "oth"):
            with self.subTest(parameter=parameter):
                invalid_jwk = dict(self.jwk_one)
                invalid_jwk[parameter] = b64url(b"synthetic-private-value")
                self.jwks.set_keys(invalid_jwk)
                with self.assertRaises(OIDCVerificationError) as caught:
                    self.verifier.verify(self.token())
                self.assertEqual(caught.exception.stage, "jwks_private_parameters")

    def test_jwks_rejects_non_verify_or_ambiguous_key_ops(self) -> None:
        for operations in ([], ["verify", "sign"], ["verify", "verify"], ["verify", 7], "verify"):
            with self.subTest(operations=operations):
                invalid_jwk = dict(self.jwk_one)
                invalid_jwk["key_ops"] = operations
                self.jwks.set_keys(invalid_jwk)
                with self.assertRaises(OIDCVerificationError) as caught:
                    self.verifier.verify(self.token())
                self.assertEqual(caught.exception.stage, "jwks_key_operations")

    def test_jwks_accepts_omitted_optional_key_ops(self) -> None:
        public_jwk = dict(self.jwk_one)
        public_jwk.pop("key_ops")
        self.jwks.set_keys(public_jwk)
        self.assertEqual(self.verifier.verify(self.token())["repository_id"], "1501405810")

    def test_jwks_rejects_leading_zero_in_base64url_uint(self) -> None:
        for field, stage in (
            ("n", "jwks_modulus_encoding"),
            ("e", "jwks_exponent_encoding"),
        ):
            with self.subTest(field=field):
                invalid_jwk = dict(self.jwk_one)
                encoded = invalid_jwk[field]
                raw = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
                invalid_jwk[field] = b64url(bytes([0]) + raw)
                self.jwks.set_keys(invalid_jwk)
                with self.assertRaises(OIDCVerificationError) as caught:
                    self.verifier.verify(self.token())
                self.assertEqual(caught.exception.stage, stage)

    def test_numeric_date_overflow_is_rejected(self) -> None:
        token = self.token(payload=claims({"iat": 10**1000}))
        with self.assertRaises(OIDCVerificationError) as caught:
            self.verifier.verify(token)
        self.assertEqual(caught.exception.stage, "jwt_signature_or_claims")

    def test_jwks_cache_and_refresh_limits_are_explicit(self) -> None:
        self.verifier.verify(self.token())
        self.assertEqual(JWKS_FETCH_TIMEOUT_SECONDS, 3)
        self.assertEqual(UNKNOWN_KID_COOLDOWN_SECONDS, 30)
        self.assertEqual(JWKS_CACHE_SECONDS, 300)
        self.assertLessEqual(MAX_JWKS_KEYS, 16)

    def test_jwks_cache_avoids_second_fetch(self) -> None:
        self.verifier.verify(self.token())
        self.verifier.verify(self.token(payload=claims({"jti": "second"})))
        self.assertEqual(self.jwks.requests, 1)

    def test_jwks_unknown_kid_cannot_force_repeated_refresh(self) -> None:
        self.verifier.verify(self.token())
        for index in range(3):
            token = self.token(kid=f"missing-{index}")
            with self.assertRaises(OIDCVerificationError):
                self.verifier.verify(token)
        self.assertLessEqual(self.jwks.requests, 2)

    def test_rotated_key_can_be_used_after_unknown_kid_refresh_cooldown(self) -> None:
        self.verifier.verify(self.token())
        self.jwks.set_keys(self.jwk_one, self.jwk_two)
        self.verifier._last_successful_fetch = time.monotonic() - 31
        token = self.token(key=self.key_two, kid="key-two")
        self.verifier.verify(token)
        self.assertGreaterEqual(self.jwks.requests, 2)

    def test_concurrent_verification_fetches_discovery_and_jwks_once(self) -> None:
        discovery_count = [0]
        discovery_lock = threading.Lock()

        def fetcher(url: str) -> dict[str, Any]:
            with discovery_lock:
                discovery_count[0] += 1
            time.sleep(0.01)
            return dict(self.discovery)

        verifier = GitHubOIDCVerifier(
            discovery_fetcher=fetcher,
            jwks_fetcher=self.jwks_fetcher,
        )
        barrier = threading.Barrier(8)
        errors: list[Exception] = []
        error_lock = threading.Lock()

        def verify(index: int) -> None:
            barrier.wait(timeout=2)
            try:
                verifier.verify(
                    self.token(payload=claims({"jti": f"parallel-{index}"}))
                )
            except Exception as exc:
                with error_lock:
                    errors.append(exc)

        threads = [threading.Thread(target=verify, args=(index,)) for index in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=3)
        self.assertEqual(errors, [])
        self.assertEqual(discovery_count[0], 1)
        self.assertEqual(self.jwks.requests, 1)

    def test_discovery_metadata_is_loaded_once(self) -> None:
        fetch_count = [0]

        def fetcher(url: str) -> dict[str, Any]:
            fetch_count[0] += 1
            return dict(self.discovery)

        verifier = GitHubOIDCVerifier(discovery_fetcher=fetcher, jwks_fetcher=self.jwks_fetcher)
        verifier.verify(self.token())
        verifier.verify(self.token(payload=claims({"jti": "next"})))
        self.assertEqual(fetch_count[0], 1)


class NoRedirectTests(unittest.TestCase):
    def test_fetch_json_rejects_duplicate_json_members(self) -> None:
        class JsonHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                body = b'{"keys":[],"keys":[]}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, fmt: str, *args: Any) -> None:
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), JsonHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with self.assertRaises(OIDCVerificationError):
                fetch_json_no_redirect(f"http://127.0.0.1:{server.server_port}/duplicate")
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_fetch_json_rejects_http_redirect(self) -> None:
        class RedirectHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                if self.path == "/duplicate":
                    body = b'{"keys":[],"keys":[]}'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(302)
                self.send_header("Location", "/target")
                self.end_headers()

            def log_message(self, fmt: str, *args: Any) -> None:
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), RedirectHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with self.assertRaises(OIDCVerificationError):
                fetch_json_no_redirect(f"http://127.0.0.1:{server.server_port}/redirect")
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
