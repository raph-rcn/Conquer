"""Pure checks for one explicitly configured local approval proof sequence.

Storage authenticates every capture's bytes and producing lease first. This
module checks the credential and exact request/state semantics without ever
persisting raw Bearer, cookie, password, or CSRF values in an event.
"""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass, field
import hashlib
import json
from typing import Mapping

from .brokered_http import CookieLoginRecipe
from .cookie_freshness import CookieProofError, prove_cookie_session


class ApprovalProofError(ValueError):
    """An authenticated approval capture or falsifying control disagreed."""


@dataclass(frozen=True, slots=True)
class ApprovalSessionProof:
    fingerprint: str
    auth_name: str
    auth_value: str = field(repr=False)
    role: str
    csrf_header: str | None = None
    csrf_token: str | None = field(default=None, repr=False)


def headers(raw: Mapping[str, object], key: str = "request_headers") -> list[tuple[str, str]]:
    value = raw.get(key)
    if not isinstance(value, list) or len(value) > 64:
        raise ApprovalProofError("approval capture headers are malformed")
    result: list[tuple[str, str]] = []
    for pair in value:
        if (not isinstance(pair, list) or len(pair) != 2
                or not all(isinstance(item, str) for item in pair)
                or not pair[0] or len(pair[0]) > 128 or len(pair[1]) > 8192):
            raise ApprovalProofError("approval capture header pair is malformed")
        result.append((pair[0].lower(), pair[1]))
    return result


def body(raw: Mapping[str, object], key: str = "response_body_b64") -> dict:
    value = raw.get(key)
    if not isinstance(value, str) or len(value) > 2 * 1024 * 1024:
        raise ApprovalProofError("approval capture body is missing or oversized")
    try:
        decoded = base64.b64decode(value, validate=True)
        if len(decoded) > 1024 * 1024:
            raise ValueError("decoded body exceeds limit")
        parsed = json.loads(decoded)
    except (ValueError, UnicodeDecodeError, binascii.Error) as exc:
        raise ApprovalProofError("approval capture body is malformed") from exc
    if not isinstance(parsed, dict):
        raise ApprovalProofError("approval capture body is not an object")
    return parsed


def _one(values: list[tuple[str, str]], name: str) -> str:
    matches = [value for key, value in values if key == name]
    if len(matches) != 1 or not matches[0]:
        raise ApprovalProofError(f"approval capture needs one {name} header")
    return matches[0]


def _no_auth(values: list[tuple[str, str]]) -> None:
    if any(key in {"authorization", "cookie"} for key, _value in values):
        raise ApprovalProofError("approval capture unexpectedly carried authentication")


def prove_session(
    login: Mapping[str, object], identity: Mapping[str, object], *,
    persona: str, tenant: str, login_url: str, identity_url: str,
    mode: str, recipe: CookieLoginRecipe | None,
) -> ApprovalSessionProof:
    """Bind a captured login to an identity response and return a private key."""

    if mode == "cookie_json":
        if not isinstance(recipe, CookieLoginRecipe):
            raise ApprovalProofError("cookie approval proof lacks explicit recipe")
        try:
            proof = prove_cookie_session(
                login, identity, persona=persona, tenant=tenant,
                login_url=login_url, identity_url=identity_url, recipe=recipe,
            )
        except CookieProofError as exc:
            raise ApprovalProofError(str(exc)) from exc
        login_response = body(login)
        token = login_response.get(recipe.csrf_json_field)
        if not isinstance(token, str) or not token or len(token) > 8192:
            raise ApprovalProofError("cookie login lacks a bounded CSRF token")
        auth_name, auth_value = "cookie", proof.cookie_header
        csrf_header = recipe.csrf_header.lower()
        csrf_token = token
        fingerprint = proof.fingerprint
    elif mode == "bearer_json" and recipe is None:
        if ((login.get("method"), login.get("url"), login.get("status")) !=
                ("POST", login_url, 200)
                or (identity.get("method"), identity.get("url"), identity.get("status")) !=
                ("GET", identity_url, 200)):
            raise ApprovalProofError("Bearer login or identity route/status disagreed")
        _no_auth(headers(login))
        request = body(login, "request_body_b64")
        response = body(login)
        if (set(request) != {"username", "password"}
                or request.get("username") != persona
                or not isinstance(request.get("password"), str)
                or not request["password"]
                or (response.get("user"), response.get("tenant"),
                    response.get("token_type")) != (persona, tenant, "Bearer")):
            raise ApprovalProofError("Bearer login persona or tenant disagreed")
        token = response.get("access_token")
        if not isinstance(token, str) or not token or len(token) > 8192:
            raise ApprovalProofError("Bearer login lacks a bounded token")
        authorization = f"Bearer {token}"
        identity_headers = headers(identity)
        if (_one(identity_headers, "authorization") != authorization
                or any(key == "cookie" for key, _value in identity_headers)):
            raise ApprovalProofError("Bearer identity used a mixed or different credential")
        auth_name, auth_value = "authorization", authorization
        csrf_header = csrf_token = None
        fingerprint = hashlib.sha256(token.encode()).hexdigest()
    else:
        raise ApprovalProofError("unsupported explicit approval login mode")
    readback = body(identity)
    role = readback.get("role")
    if ((readback.get("user"), readback.get("tenant")) != (persona, tenant)
            or not isinstance(role, str) or not role):
        raise ApprovalProofError("approval identity read-back disagreed")
    return ApprovalSessionProof(
        fingerprint, auth_name, auth_value, role, csrf_header, csrf_token,
    )


def require_request(
    raw: Mapping[str, object], *, session: ApprovalSessionProof | None,
    method: str, url: str, status: int, request_body: dict | None = None,
) -> dict:
    """Check one exact authenticated or unauthenticated proof/control request."""

    if (raw.get("method"), raw.get("url"), raw.get("status")) != (method, url, status):
        raise ApprovalProofError("approval proof/control method, route or status disagreed")
    supplied = headers(raw)
    auth = [(key, value) for key, value in supplied
            if key in {"authorization", "cookie"}]
    if session is None:
        if auth:
            raise ApprovalProofError("unauthenticated approval control carried credentials")
    elif auth != [(session.auth_name, session.auth_value)]:
        raise ApprovalProofError("approval proof/control used a different session")
    csrf_names = {"x-csrf-token", "x-flow-token"}
    if session is not None and session.csrf_header is not None and method == "POST":
        if _one(supplied, session.csrf_header) != session.csrf_token:
            raise ApprovalProofError("approval POST used a different CSRF challenge")
        if any(key in csrf_names and key != session.csrf_header
               for key, _value in supplied):
            raise ApprovalProofError("approval POST mixed CSRF headers")
    elif any(key in csrf_names for key, _value in supplied):
        raise ApprovalProofError("approval control carried an unexpected CSRF header")
    if request_body is None:
        if raw.get("request_body_b64") not in {"", None}:
            raise ApprovalProofError("approval GET carried an unexpected request body")
    elif body(raw, "request_body_b64") != request_body:
        raise ApprovalProofError("approval decision request body disagreed")
    return body(raw)


def require_state(
    payload: Mapping[str, object], *, approval_id: str, owner: str,
    tenant: str, state: str, version: int, released_units: int,
    approved_by: str | None, approved_by_tenant: str | None,
) -> None:
    if (payload.get("id") != approval_id
            or payload.get("kind") != "controlled_approval"
            or payload.get("owner") != owner or payload.get("tenant") != tenant
            or payload.get("state") != state
            or type(payload.get("version")) is not int or payload["version"] != version
            or type(payload.get("released_units")) is not int
            or payload["released_units"] != released_units
            or payload.get("approved_by") != approved_by
            or payload.get("approved_by_tenant") != approved_by_tenant):
        raise ApprovalProofError("authoritative approval state disagreed")
