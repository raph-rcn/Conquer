"""Independent cookie session checks over raw artifact shapes."""

from __future__ import annotations

import base64
from copy import deepcopy
import json

import pytest

from swarm_harness.brokered_http import CookieLoginRecipe
from swarm_harness.cookie_freshness import (
    CookieProofError, prove_cookie_session, require_cookie_request,
    require_unauthenticated_request,
)


BASE = "http://127.0.0.1:8123"
RECIPE = CookieLoginRecipe("proof_session", "challenge", "X-Flow-Token")


def encoded(value: object) -> str:
    return base64.b64encode(json.dumps(value).encode()).decode()


def captures(token: str = "random-cookie-1") -> tuple[dict, dict]:
    login = {
        "method": "POST", "url": BASE + "/cookie/session", "status": 200,
        "request_headers": [["Content-Type", "application/json"]],
        "request_body_b64": encoded({"username": "peer", "password": "synthetic-password"}),
        "response_headers": [["Set-Cookie",
                              f"proof_session={token}; HttpOnly; SameSite=Lax; Path=/"]],
        "response_body_b64": encoded({"user": "peer", "tenant": "org-b",
                                      "challenge": "csrf-local-value"}),
    }
    identity = {
        "method": "GET", "url": BASE + "/api/me", "status": 200,
        "request_headers": [["Cookie", f"proof_session={token}"]],
        "request_body_b64": "", "response_headers": [],
        "response_body_b64": encoded({"user": "peer", "tenant": "org-b"}),
    }
    return login, identity


def proof(login: dict, identity: dict):
    return prove_cookie_session(
        login, identity, persona="peer", tenant="org-b",
        login_url=BASE + "/cookie/session", identity_url=BASE + "/api/me",
        recipe=RECIPE,
    )


def test_cookie_identity_and_decisive_request_are_bound_to_one_login() -> None:
    login, identity = captures()
    session = proof(login, identity)
    assert len(session.fingerprint) == 64
    assert "random-cookie" not in repr(session)
    candidate = {
        "method": "GET", "url": BASE + "/private/export", "status": 200,
        "request_headers": [["Cookie", "proof_session=random-cookie-1"]],
        "response_headers": [],
    }
    require_cookie_request(
        candidate, session, method="GET", url=BASE + "/private/export", status=200,
    )
    with pytest.raises(CookieProofError):
        require_cookie_request(
            {**candidate, "request_headers": [["Cookie", "proof_session=other"]]},
            session, method="GET", url=BASE + "/private/export", status=200,
        )
    require_unauthenticated_request(
        {**candidate, "status": 401, "request_headers": []},
        method="GET", url=BASE + "/private/export", status=401,
    )
    with pytest.raises(CookieProofError):
        require_unauthenticated_request(
            {**candidate, "status": 401}, method="GET",
            url=BASE + "/private/export", status=401,
        )


@pytest.mark.parametrize("mutation", [
    "wrong_cookie", "mixed_authorization", "missing_csrf", "wrong_flags",
    "wrong_identity", "rotated_cookie", "wrong_login_route",
])
def test_cookie_session_disagreement_aborts(mutation: str) -> None:
    login, identity = captures()
    login, identity = deepcopy(login), deepcopy(identity)
    if mutation == "wrong_cookie":
        identity["request_headers"] = [["Cookie", "proof_session=another"]]
    elif mutation == "mixed_authorization":
        identity["request_headers"].append(["Authorization", "Bearer other"])
    elif mutation == "missing_csrf":
        login["response_body_b64"] = encoded({"user": "peer", "tenant": "org-b"})
    elif mutation == "wrong_flags":
        login["response_headers"] = [["Set-Cookie", "proof_session=random-cookie-1; Path=/"]]
    elif mutation == "wrong_identity":
        identity["response_body_b64"] = encoded({"user": "owner", "tenant": "org-a"})
    elif mutation == "rotated_cookie":
        identity["response_headers"] = [["Set-Cookie", "proof_session=rotated"]]
    elif mutation == "wrong_login_route":
        login["url"] = BASE + "/other"
    with pytest.raises(CookieProofError):
        proof(login, identity)
