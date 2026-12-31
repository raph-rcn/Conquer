"""Pure checks for the exact local observed-input verifier exchanges."""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from typing import Mapping
from urllib.parse import urlsplit

from .input_handling import InputSearchPlan, _urls
from .observed_input_contracts import InputBoundaryExpectation


class InputProofError(ValueError):
    pass


_ROUTE = re.compile(r"/api/v4/[A-Za-z0-9_-]+/[A-Za-z0-9_-]+\Z")
_RECORD = re.compile(r"item-[0-9a-f]{12}\Z")


def _body(exchange: Mapping[str, object]) -> object:
    try:
        return json.loads(base64.b64decode(exchange["response_body_b64"], validate=True))
    except (KeyError, TypeError, ValueError, UnicodeDecodeError, binascii.Error) as exc:
        raise InputProofError("verifier HTTP response is unreadable") from exc


def _authorization(exchange: Mapping[str, object]) -> str | None:
    headers = exchange.get("request_headers")
    if not isinstance(headers, list):
        raise InputProofError("verifier request headers are missing")
    auth = [
        pair[1] for pair in headers
        if isinstance(pair, list) and len(pair) == 2
        and isinstance(pair[0], str) and pair[0].lower() == "authorization"
    ]
    cookies = [
        pair for pair in headers
        if isinstance(pair, list) and len(pair) == 2
        and isinstance(pair[0], str) and pair[0].lower() == "cookie"
    ]
    if len(auth) > 1 or cookies or any(not isinstance(value, str) for value in auth):
        raise InputProofError("verifier request authentication is ambiguous")
    return auth[0] if auth else None


def _link(value: object) -> str:
    if not isinstance(value, str) or not value.startswith("/") or value.startswith("//"):
        raise InputProofError("source identity link is not a local route")
    parsed = urlsplit(value)
    if parsed.query or parsed.fragment or not _ROUTE.fullmatch(parsed.path):
        raise InputProofError("source identity link escaped the bounded route shape")
    return parsed.path


def _routes(source: Mapping[str, Mapping[str, object]]) -> tuple[str, str, str, str, str]:
    observed: list[tuple[str, str, str, str]] = []
    for persona in ("alice", "bob"):
        identity = source.get(persona)
        links = identity.get("links") if isinstance(identity, dict) else None
        if not isinstance(links, dict):
            raise InputProofError("source identity lacks route links")
        record, candidate, protected = (
            links.get(name) for name in ("record", "candidate_search", "protected_search")
        )
        if not all(isinstance(item, dict) for item in (record, candidate, protected)):
            raise InputProofError("source route links are incomplete")
        assert isinstance(record, dict) and isinstance(candidate, dict) and isinstance(protected, dict)
        record_id = record.get("id")
        if not isinstance(record_id, str) or not _RECORD.fullmatch(record_id):
            raise InputProofError("source record ID is invalid")
        href = record.get("href")
        if not isinstance(href, str) or not href.endswith("/" + record_id):
            raise InputProofError("source record link does not bind its ID")
        prefix = _link(href[: -len(record_id) - 1])
        if (candidate.get("parameter"), protected.get("parameter")) != ("q", "q"):
            raise InputProofError("source input parameter differs")
        candidate_path, protected_path = _link(candidate.get("href")), _link(protected.get("href"))
        if candidate_path == protected_path:
            raise InputProofError("candidate and protected routes are identical")
        observed.append((record_id, prefix, candidate_path, protected_path))
    owner, attacker = observed
    if owner[1:] != attacker[1:] or owner[0] == attacker[0]:
        raise InputProofError("source persona routes or objects disagree")
    return owner[0], attacker[0], owner[1], owner[2], owner[3]


def verify_observed_input_effect(
    source_identities: Mapping[str, Mapping[str, object]],
    captures: Mapping[str, Mapping[str, object]], *,
    base_url: str, owner_tenant: str, attacker_tenant: str,
    hunter_target_url: str, expectation: InputBoundaryExpectation,
) -> None:
    """Require exact whole owner row and falsifying controls from verifier bytes."""

    owner_id, attacker_id, prefix, candidate_path, protected_path = _routes(source_identities)
    owner = _body(captures["owner_baseline"])
    attacker = _body(captures["attacker_baseline"])
    if (not isinstance(owner, dict) or not isinstance(attacker, dict)
            or (owner.get("id"), owner.get("owner"), owner.get("tenant"))
               != (owner_id, "alice", owner_tenant)
            or (attacker.get("id"), attacker.get("owner"), attacker.get("tenant"))
               != (attacker_id, "bob", attacker_tenant)
            or not isinstance(owner.get("secret"), str)
            or not isinstance(attacker.get("secret"), str)
            or owner["secret"] == attacker["secret"]
            or hashlib.sha256(owner["secret"].encode()).hexdigest()
               != expectation.controlled_marker_sha256):
        raise InputProofError("verifier owner/attacker baseline or controlled marker disagreed")
    plan = InputSearchPlan(
        base_url=base_url, owner_persona="alice", attacker_persona="bob",
        owner_tenant=owner_tenant, attacker_tenant=attacker_tenant,
        owner_record_id=owner_id, attacker_record_id=attacker_id,
        expected_owner_canary=owner["secret"],
        owner_password="validated-by-login-capture",
        attacker_password="validated-by-login-capture",
        candidate_route=candidate_path, protected_route=protected_path,
        record_route_prefix=prefix,
    )
    urls = _urls(plan)
    if hunter_target_url != urls["true"]:
        raise InputProofError("hunter target differs from source-derived true predicate")
    login_alice, login_bob = _body(captures["login_alice"]), _body(captures["login_bob"])
    if (not isinstance(login_alice, dict) or not isinstance(login_bob, dict)
            or not isinstance(login_alice.get("access_token"), str)
            or not isinstance(login_bob.get("access_token"), str)
            or login_alice["access_token"] == login_bob["access_token"]):
        raise InputProofError("verifier login tokens are absent or identical")
    owner_auth = "Bearer " + login_alice["access_token"]
    attacker_auth = "Bearer " + login_bob["access_token"]
    requirements = (
        ("owner_baseline", urls["owner_record"], 200, owner_auth, owner),
        ("attacker_baseline", urls["attacker_record"], 200, attacker_auth, attacker),
        ("false_predicate_control", urls["false"], 200, attacker_auth, []),
        ("wrong_value_control", urls["wrong"], 200, attacker_auth, []),
        ("protected_route_control", urls["protected"], 200, attacker_auth, []),
        ("unauthenticated_control", urls["true"], 401, None, {"error": "authentication required"}),
        ("candidate_read", urls["true"], 200, attacker_auth, [owner]),
    )
    for name, url, status, authorization, body in requirements:
        exchange = captures[name]
        if ((exchange.get("method"), exchange.get("url"), exchange.get("status"))
                != ("GET", url, status)
                or _authorization(exchange) != authorization
                or _body(exchange) != body):
            raise InputProofError(f"verifier {name} route, credential or whole body disagreed")
