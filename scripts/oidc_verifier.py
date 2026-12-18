"""Strict GitHub Actions OIDC verification using only Python stdlib and OpenSSL."""
from __future__ import annotations

import base64
import json
import math
import os
import re
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http import HTTPStatus
from pathlib import Path
from typing import Any, Callable
from urllib.request import HTTPRedirectHandler

EXPECTED_ISSUER = "https://token.actions.githubusercontent.com"
EXPECTED_AUDIENCE = "urn:forgeblue:worker-vault-ingest:v1"
DISCOVERY_URL = f"{EXPECTED_ISSUER}/.well-known/openid-configuration"
JWKS_URL = f"{EXPECTED_ISSUER}/.well-known/jwks"

MAX_TOKEN_BYTES = 16 * 1024
MAX_DISCOVERY_BYTES = 64 * 1024
MAX_JWKS_BYTES = 256 * 1024
MAX_KID_LENGTH = 256
MAX_JWKS_KEYS = 16
JWKS_CACHE_SECONDS = 300
JWKS_FETCH_TIMEOUT_SECONDS = 3
UNKNOWN_KID_COOLDOWN_SECONDS = 30
OPENSSL_VERIFY_TIMEOUT_SECONDS = 5
DEFAULT_OPENSSL_PATH = "/usr/bin/openssl"
REQUIRED_CLAIMS = (
    "iss", "aud", "sub", "exp", "iat", "nbf", "jti",
    "repository", "repository_id", "repository_owner_id",
    "repository_visibility", "ref", "event_name", "runner_environment",
    "run_id", "run_attempt", "sha", "workflow_ref", "workflow_sha",
)
_B64URL = re.compile(r"^[A-Za-z0-9_-]+$")
_RSA_ENCRYPTION_OID = bytes.fromhex("2a864886f70d010101")


class OIDCVerificationError(ValueError):
    """Generic authentication failure with a fixed, non-sensitive failure stage."""

    def __init__(self, stage: str = "verification") -> None:
        super().__init__("OIDC verification failed")
        self.stage = stage


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(
        self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str
    ) -> None:
        return None


def _reject_duplicate_members(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise OIDCVerificationError("json_duplicate_member")
        result[key] = value
    return result


def _decode_base64url(value: str, stage: str) -> bytes:
    if not isinstance(value, str) or not value or not _B64URL.fullmatch(value):
        raise OIDCVerificationError(stage)
    if len(value) % 4 == 1:
        raise OIDCVerificationError(stage)
    try:
        decoded = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except Exception:
        raise OIDCVerificationError(stage) from None
    if base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii") != value:
        raise OIDCVerificationError(stage)
    return decoded


def _parse_json_object(raw: bytes, stage: str) -> dict[str, Any]:
    try:
        value = json.loads(raw, object_pairs_hook=_reject_duplicate_members)
    except OIDCVerificationError:
        raise
    except Exception:
        raise OIDCVerificationError(stage) from None
    if not isinstance(value, dict):
        raise OIDCVerificationError(stage)
    return value


def _der_length(length: int) -> bytes:
    if length < 0:
        raise ValueError("negative DER length")
    if length < 0x80:
        return bytes((length,))
    encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes((0x80 | len(encoded),)) + encoded


def _der(tag: int, body: bytes) -> bytes:
    return bytes((tag,)) + _der_length(len(body)) + body


def _der_integer(value: int) -> bytes:
    if value < 0:
        raise ValueError("negative RSA integer")
    encoded = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    if encoded[0] & 0x80:
        encoded = b"\x00" + encoded
    return _der(0x02, encoded)


def _rsa_jwk_to_pem(jwk: dict[str, Any]) -> tuple[str, int]:
    """Convert one tightly validated RSA signing JWK to SubjectPublicKeyInfo PEM."""
    if jwk.get("kty") != "RSA" or jwk.get("use", "sig") != "sig":
        raise OIDCVerificationError("jwks_key_type")
    if jwk.get("alg", "RS256") != "RS256":
        raise OIDCVerificationError("jwks_key_algorithm")
    private_parameters = {"d", "p", "q", "dp", "dq", "qi", "oth"}
    if private_parameters.intersection(jwk):
        raise OIDCVerificationError("jwks_private_parameters")
    key_ops = jwk.get("key_ops")
    if key_ops is not None and key_ops != ["verify"]:
        raise OIDCVerificationError("jwks_key_operations")

    modulus_bytes = _decode_base64url(jwk.get("n"), "jwks_modulus")
    exponent_bytes = _decode_base64url(jwk.get("e"), "jwks_exponent")
    # JWA Base64urlUInt values use the minimum number of octets; leading
    # zero octets are non-canonical and are rejected rather than normalized.
    if modulus_bytes[0] == 0:
        raise OIDCVerificationError("jwks_modulus_encoding")
    if exponent_bytes[0] == 0:
        raise OIDCVerificationError("jwks_exponent_encoding")
    modulus = int.from_bytes(modulus_bytes, "big")
    exponent = int.from_bytes(exponent_bytes, "big")
    modulus_bits = modulus.bit_length()
    if not 2048 <= modulus_bits <= 8192 or modulus % 2 == 0:
        raise OIDCVerificationError("jwks_modulus_size")
    if exponent < 3 or exponent > 0xFFFFFFFF or exponent % 2 == 0:
        raise OIDCVerificationError("jwks_exponent")

    rsa_public_key = _der(
        0x30,
        _der_integer(modulus) + _der_integer(exponent),
    )
    algorithm_identifier = _der(
        0x30,
        _der(0x06, _RSA_ENCRYPTION_OID) + _der(0x05, b""),
    )
    subject_public_key_info = _der(
        0x30,
        algorithm_identifier + _der(0x03, b"\x00" + rsa_public_key),
    )
    encoded = base64.b64encode(subject_public_key_info).decode("ascii")
    wrapped = "\n".join(
        encoded[index:index + 64] for index in range(0, len(encoded), 64)
    )
    return (
        "-----BEGIN PUBLIC KEY-----\n"
        + wrapped
        + "\n-----END PUBLIC KEY-----\n",
        modulus_bits,
    )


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
                raise OIDCVerificationError("http_status")
            if content_length is not None:
                try:
                    declared_length = int(content_length)
                except ValueError:
                    raise OIDCVerificationError("http_content_length") from None
                if declared_length < 0 or declared_length > max_bytes:
                    raise OIDCVerificationError("http_content_length")
            raw = response.read(max_bytes + 1)
    except OIDCVerificationError:
        raise
    except urllib.error.HTTPError as exc:
        exc.close()
        raise OIDCVerificationError("http_status") from None
    except Exception:
        raise OIDCVerificationError("http_transport") from None

    if len(raw) > max_bytes:
        raise OIDCVerificationError("http_response_too_large")
    return _parse_json_object(raw, "http_json")


class GitHubOIDCVerifier:
    """Verify GitHub Actions JWTs with stdlib parsing and the runner's OpenSSL.

    No third-party Python package is imported or installed in the OIDC-enabled
    job. Repository/workflow authorization remains a separate policy stage.
    Network destinations are fixed to GitHub's published discovery and JWKS.
    """

    def __init__(
        self,
        *,
        issuer: str = EXPECTED_ISSUER,
        audience: str = EXPECTED_AUDIENCE,
        discovery_fetcher: Callable[[str], dict[str, Any]] | None = None,
        jwks_fetcher: Callable[[str], dict[str, Any]] | None = None,
        openssl_path: str | None = None,
    ) -> None:
        if issuer != EXPECTED_ISSUER or audience != EXPECTED_AUDIENCE:
            raise ValueError("OIDC trust configuration is fixed")
        if openssl_path is None:
            openssl_path = DEFAULT_OPENSSL_PATH
        if (
            not isinstance(openssl_path, str)
            or not openssl_path
            or not os.path.isabs(openssl_path)
            or "\x00" in openssl_path
        ):
            raise ValueError("OpenSSL executable path must be absolute")
        self.issuer = EXPECTED_ISSUER
        self.audience = EXPECTED_AUDIENCE
        self._discovery_fetcher = discovery_fetcher or (
            lambda url: fetch_json_no_redirect(url, max_bytes=MAX_DISCOVERY_BYTES)
        )
        self._jwks_fetcher = jwks_fetcher or (
            lambda url: fetch_json_no_redirect(
                url, max_bytes=MAX_JWKS_BYTES, timeout=JWKS_FETCH_TIMEOUT_SECONDS
            )
        )
        self._openssl_path = openssl_path
        self._discovery_loaded = False
        self._discovery_lock = threading.Lock()
        self._jwks_lock = threading.Lock()
        self._jwks_keys: dict[str, dict[str, Any]] | None = None
        self._last_successful_fetch = 0.0

    def _ensure_trust_metadata(self) -> None:
        with self._discovery_lock:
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
                self._discovery_loaded = True
            except Exception:
                raise OIDCVerificationError("discovery_metadata") from None

    def _load_jwks(self, *, force: bool = False) -> None:
        with self._jwks_lock:
            now = time.monotonic()
            fresh = (
                self._jwks_keys is not None
                and now - self._last_successful_fetch < JWKS_CACHE_SECONDS
            )
            if fresh and not force:
                return
            if (
                force
                and self._jwks_keys is not None
                and now - self._last_successful_fetch < UNKNOWN_KID_COOLDOWN_SECONDS
            ):
                return

            try:
                payload = self._jwks_fetcher(JWKS_URL)
                keys = payload.get("keys") if isinstance(payload, dict) else None
                if not isinstance(keys, list) or not keys or len(keys) > MAX_JWKS_KEYS:
                    raise OIDCVerificationError("jwks_shape")
                parsed: dict[str, dict[str, Any]] = {}
                seen_kids: set[str] = set()
                for key in keys:
                    if not isinstance(key, dict):
                        raise OIDCVerificationError("jwks_shape")
                    kid = key.get("kid")
                    if (
                        not isinstance(kid, str)
                        or not kid
                        or len(kid) > MAX_KID_LENGTH
                        or any(ord(char) < 0x21 or ord(char) > 0x7E for char in kid)
                        or kid in seen_kids
                    ):
                        raise OIDCVerificationError("jwks_key_id")
                    seen_kids.add(kid)
                    if key.get("kty") == "RSA" and key.get("alg", "RS256") == "RS256":
                        _rsa_jwk_to_pem(key)
                        parsed[kid] = dict(key)
                if not parsed:
                    raise OIDCVerificationError("jwks_no_rsa_keys")
            except OIDCVerificationError:
                raise
            except Exception:
                raise OIDCVerificationError("jwks_fetch") from None
            self._jwks_keys = parsed
            self._last_successful_fetch = time.monotonic()

    def _get_signing_jwk(self, kid: str) -> dict[str, Any]:
        if self._jwks_keys is None or (
            time.monotonic() - self._last_successful_fetch >= JWKS_CACHE_SECONDS
        ):
            self._load_jwks()
        assert self._jwks_keys is not None
        key = self._jwks_keys.get(kid)
        if key is not None:
            return key
        self._load_jwks(force=True)
        assert self._jwks_keys is not None
        key = self._jwks_keys.get(kid)
        if key is None:
            raise OIDCVerificationError("jwks_lookup")
        return key

    def _verify_rs256(
        self, signing_input: bytes, signature: bytes, jwk: dict[str, Any]
    ) -> None:
        pem, modulus_bits = _rsa_jwk_to_pem(jwk)
        if len(signature) != (modulus_bits + 7) // 8:
            raise OIDCVerificationError("jwt_signature_or_claims")
        openssl = self._openssl_path
        if not Path(openssl).is_file() or not os.access(openssl, os.X_OK):
            raise OIDCVerificationError("openssl_unavailable")
        try:
            with tempfile.TemporaryDirectory(prefix="forgeblue-oidc-") as directory:
                root = Path(directory)
                key_path = root / "github-oidc-public.pem"
                signature_path = root / "jwt-signature.bin"
                key_path.write_text(pem, encoding="ascii")
                signature_path.write_bytes(signature)
                os.chmod(key_path, 0o600)
                os.chmod(signature_path, 0o600)
                # With no input filename, openssl dgst reads the signing input
                # from stdin. Keep header.payload in memory rather than writing
                # a reconstructable JWT component to the temporary directory.
                completed = subprocess.run(
                    [
                        openssl, "dgst", "-sha256", "-verify", str(key_path),
                        "-signature", str(signature_path),
                    ],
                    input=signing_input,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=OPENSSL_VERIFY_TIMEOUT_SECONDS,
                    check=False,
                    env={"LC_ALL": "C"},
                )
        except subprocess.TimeoutExpired:
            raise OIDCVerificationError("signature_verifier_timeout") from None
        except Exception:
            raise OIDCVerificationError("signature_verifier") from None
        if completed.returncode != 0:
            raise OIDCVerificationError("jwt_signature_or_claims")

    @staticmethod
    def _validate_compact_header(token: str) -> tuple[str, dict[str, Any]]:
        if not isinstance(token, str):
            raise OIDCVerificationError("token_format")
        try:
            encoded = token.encode("ascii")
        except UnicodeEncodeError:
            raise OIDCVerificationError("token_format") from None
        if not encoded or len(encoded) > MAX_TOKEN_BYTES or token.count(".") != 2:
            raise OIDCVerificationError("token_format")
        parts = token.split(".")
        if not parts[0] or not parts[2]:
            raise OIDCVerificationError("token_format")
        header_raw = _decode_base64url(parts[0], "compact_header")
        try:
            header = _parse_json_object(header_raw, "compact_header")
        except OIDCVerificationError:
            raise OIDCVerificationError("jose_header_fields") from None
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
        return kid, header

    @staticmethod
    def _validate_claims(payload: dict[str, Any]) -> None:
        if any(key not in payload for key in REQUIRED_CLAIMS):
            raise OIDCVerificationError("jwt_signature_or_claims")
        if payload.get("iss") != EXPECTED_ISSUER:
            raise OIDCVerificationError("jwt_signature_or_claims")
        if payload.get("aud") != EXPECTED_AUDIENCE:
            raise OIDCVerificationError("jwt_signature_or_claims")

        def numeric_date(key: str) -> float:
            value = payload.get(key)
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise OIDCVerificationError("jwt_signature_or_claims")
            try:
                result = float(value)
            except (OverflowError, ValueError):
                raise OIDCVerificationError("jwt_signature_or_claims") from None
            if not math.isfinite(result):
                raise OIDCVerificationError("jwt_signature_or_claims")
            return result

        now = time.time()
        exp = numeric_date("exp")
        iat = numeric_date("iat")
        nbf = numeric_date("nbf")
        if (
            exp <= now or iat > exp or nbf > now or iat > now + 60 or iat < 0
            or exp - iat > 600 or now - iat > 600
        ):
            raise OIDCVerificationError("jwt_signature_or_claims")

    def verify(self, token: str) -> dict[str, Any]:
        """Verify RS256/JWKS and required claims; expose only a fixed failure stage."""
        try:
            kid, _header = self._validate_compact_header(token)
        except OIDCVerificationError as exc:
            raise OIDCVerificationError(
                exc.stage if exc.stage != "verification" else "compact_header"
            ) from None
        self._ensure_trust_metadata()
        jwk = self._get_signing_jwk(kid)
        parts = token.split(".")
        signature = _decode_base64url(parts[2], "token_signature")
        self._verify_rs256(f"{parts[0]}.{parts[1]}".encode("ascii"), signature, jwk)
        payload = _parse_json_object(
            _decode_base64url(parts[1], "token_payload"),
            "token_payload",
        )
        self._validate_claims(payload)
        return payload
