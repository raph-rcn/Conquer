"""Independent, bounded proof of one local JSON cookie/CSRF acquisition.

This parser consumes authenticated raw artifacts after the store has checked
their content hashes and producing leases. It recognizes one explicit cookie
recipe; it makes no claim about SSO, MFA, browser cookies, or token rotation.
"""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass, field
import hashlib
import hmac
import json
from typing import Mapping

from .brokered_http import CookieLoginRecipe


class CookieProofError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class CookieSessionProof:
    fingerprint: str
    cookie_header: str = field(repr=False)


def _headers(capture: Mapping[str, object], key: str) -> list[tuple[str, str]]:
    value = capture.get(key)
    if not isinstance(value, list) or len(value) > 64:
        raise CookieProofError("capture headers are malformed")
    headers: list[tuple[str, str]] = []
    for pair in value:
        if (not isinstance(pair, list) or len(pair) != 2
                or not all(isinstance(item, str) for item in pair)):
            raise CookieProofError("capture header pair is malformed")
        name, item = pair
        if not name or len(name) > 128 or len(item) > 8192:
            raise CookieProofError("capture header exceeds bound")
        headers.append((name.lower(), item))
    return headers


def _one(headers: list[tuple[str, str]], name: str) -> str:
    values = [value for key, value in headers if key == name]
    if len(values) != 1:
        raise CookieProofError(f"capture requires one {name} header")
    return values[0]


def _none(headers: list[tuple[str, str]], *names: str) -> None:
    if any(key in names for key, _value in headers):
        raise CookieProofError("unexpected authentication or cookie rotation header")


def _body(capture: Mapping[str, object], key: str) -> dict:
    raw = capture.get(key)
    if not isinstance(raw, str) or len(raw) > 2 * 1024 * 1024:
        raise CookieProofError("capture body is missing or oversized")
    try:
        decoded = base64.b64decode(raw, validate=True)
        if len(decoded) > 1024 * 1024:
            raise ValueError("decoded body exceeds limit")
        value = json.loads(decoded)
    except (ValueError, UnicodeDecodeError, binascii.Error) as exc:
        raise CookieProofError("capture JSON body is malformed") from exc
    if not isinstance(value, dict):
        raise CookieProofError("capture JSON body is not an object")
    return value


def _credential(value: object) -> str:
    if (not isinstance(value, str) or not value or len(value) > 8192
            or any(ord(char) < 33 or ord(char) > 126 for char in value)
            or ";" in value):
        raise CookieProofError("cookie or CSRF value is invalid")
    return value


def prove_cookie_session(
    login: Mapping[str, object], identity: Mapping[str, object], *,
    persona: str, tenant: str, login_url: str, identity_url: str,
    recipe: CookieLoginRecipe,
) -> CookieSessionProof:
    """Return a nonreversible fingerprint only after exact cookie read-back."""

    if not isinstance(recipe, CookieLoginRecipe):
        raise CookieProofError("explicit cookie recipe is required")
    if (login.get("method"), login.get("url"), login.get("status")) != (
        "POST", login_url, 200,
    ) or (identity.get("method"), identity.get("url"), identity.get("status")) != (
        "GET", identity_url, 200,
    ):
        raise CookieProofError("cookie login or identity route/status disagreed")
    request_headers = _headers(login, "request_headers")
    response_headers = _headers(login, "response_headers")
    identity_headers = _headers(identity, "request_headers")
    identity_response_headers = _headers(identity, "response_headers")
    _none(request_headers, "cookie", "authorization")
    _none(identity_headers, "authorization")
    _none(identity_response_headers, "set-cookie")
    request = _body(login, "request_body_b64")
    response = _body(login, "response_body_b64")
    readback = _body(identity, "response_body_b64")
    if (set(request) != {"username", "password"} or request.get("username") != persona
            or not isinstance(request.get("password"), str) or not request["password"]
            or (response.get("user"), response.get("tenant")) != (persona, tenant)
            or (readback.get("user"), readback.get("tenant")) != (persona, tenant)):
        raise CookieProofError("cookie login or identity persona/tenant disagreed")
    _credential(response.get(recipe.csrf_json_field))
    cookie = _one(response_headers, "set-cookie")
    parts = [part.strip() for part in cookie.split(";")]
    name, separator, value = parts[0].partition("=")
    if (name != recipe.cookie_name or separator != "="
            or set(part.lower() for part in parts[1:])
            != {"httponly", "samesite=lax", "path=/"}):
        raise CookieProofError("cookie name or flags disagree with recipe")
    token = _credential(value)
    expected_header = f"{recipe.cookie_name}={token}"
    if not hmac.compare_digest(_one(identity_headers, "cookie"), expected_header):
        raise CookieProofError("identity cookie differs from captured login")
    if identity.get("request_body_b64") not in {"", None}:
        raise CookieProofError("identity GET unexpectedly carried a body")
    return CookieSessionProof(hashlib.sha256(token.encode()).hexdigest(), expected_header)


def require_cookie_request(
    capture: Mapping[str, object], session: CookieSessionProof, *,
    method: str, url: str, status: int,
) -> None:
    """Bind an exact raw proof/control request to the proven session cookie."""

    if (capture.get("method"), capture.get("url"), capture.get("status")) != (
        method, url, status,
    ):
        raise CookieProofError("proof/control method, route or status disagreed")
    headers = _headers(capture, "request_headers")
    response_headers = _headers(capture, "response_headers")
    _none(headers, "authorization")
    _none(response_headers, "set-cookie")
    if not hmac.compare_digest(_one(headers, "cookie"), session.cookie_header):
        raise CookieProofError("proof/control cookie differs from identity session")


def require_unauthenticated_request(
    capture: Mapping[str, object], *, method: str, url: str, status: int,
) -> None:
    if (capture.get("method"), capture.get("url"), capture.get("status")) != (
        method, url, status,
    ):
        raise CookieProofError("unauthenticated control route/status disagreed")
    _none(_headers(capture, "request_headers"), "cookie", "authorization")
