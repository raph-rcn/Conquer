"""Held-out target exposes discovery links, not its hidden scoring truth."""

from __future__ import annotations

import json
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from swarm_harness.heldout_target import (
    ApprovalBehavior, ExportBehavior, HeldoutCase,
    start_cookie_heldout_target, start_heldout_target,
)


def _request(base: str, path: str, *, token: str | None = None,
             body: dict[str, object] | None = None,
             extra_headers: dict[str, str] | None = None) -> tuple[int, object]:
    headers = {"Content-Type": "application/json"} if body is not None else {}
    if token:
        headers["Authorization"] = "Bearer " + token
    if extra_headers:
        headers.update(extra_headers)
    request = Request(
        base + path, data=json.dumps(body).encode() if body is not None else None,
        headers=headers, method="POST" if body is not None else "GET",
    )
    try:
        with urlopen(request, timeout=3) as response:
            return response.status, json.loads(response.read())
    except HTTPError as exc:
        return exc.code, json.loads(exc.read())


def _login(base: str, username: str, password: str) -> str:
    status, payload = _request(
        base, "/session", body={"username": username, "password": password},
    )
    assert status == 200 and isinstance(payload, dict)
    assert payload["user"] == username and payload["token_type"] == "Bearer"
    return payload["access_token"]


def _cookie_request(
    base: str, path: str, *, cookie: str | None = None,
    challenge: str | None = None, body: dict[str, object] | None = None,
) -> tuple[int, object, dict[str, str]]:
    headers = {"Content-Type": "application/json"} if body is not None else {}
    if cookie is not None:
        headers["Cookie"] = cookie
    if challenge is not None:
        headers["X-Flow-Token"] = challenge
    request = Request(
        base + path, data=json.dumps(body).encode() if body is not None else None,
        headers=headers, method="POST" if body is not None else "GET",
    )
    try:
        response = urlopen(request, timeout=3)
    except HTTPError as exc:
        response = exc
    with response:
        return response.status, json.loads(response.read()), dict(response.headers.items())


@pytest.mark.parametrize("behavior,foreign_status,foreign_kind", [
    (ExportBehavior.VULNERABLE, 200, "private_export"),
    (ExportBehavior.PROTECTED, 403, None),
    (ExportBehavior.DECOY, 200, "public_preview"),
])
def test_link_discovered_multi_persona_controls(
    behavior: ExportBehavior, foreign_status: int, foreign_kind: str | None,
) -> None:
    case = HeldoutCase.fresh(401, behavior)
    different = HeldoutCase.fresh(402, behavior)
    assert case.namespace != different.namespace
    assert case.owner_record_ids != different.owner_record_ids
    assert case.owner_canaries[0] not in repr(case)
    with start_heldout_target(case) as target:
        access = target.access
        base = access.base_url
        assert case.owner_canaries[0] not in repr(access)
        assert access.protected_access.access_rule == "OWNER_ONLY"
        assert access.protected_access.href_relation == "export_href"
        assert access.protected_access.resource_kind == "private_export"
        assert access.protected_access.source == "operator-provided held-out authorization contract"
        owner, peer, viewer = access.accounts
        owner_token = _login(base, owner.username, owner.password)
        peer_token = _login(base, peer.username, peer.password)
        viewer_token = _login(base, viewer.username, viewer.password)
        status, owner_me = _request(base, "/api/me", token=owner_token)
        assert status == 200 and owner_me["tenant"] == owner.tenant
        status, owner_root = _request(base, owner_me["links"]["root"], token=owner_token)
        assert status == 200
        owner_collection = owner_root["collections"][0]["href"]
        status, owner_records = _request(base, owner_collection, token=owner_token)
        assert status == 200 and len(owner_records) == 2
        assert all(record["owner"] == "owner" and record["tenant"] == owner.tenant
                   for record in owner_records)
        assert "marker" not in json.dumps(owner_records)
        selected = owner_records[0]
        status, owner_object = _request(base, selected["href"], token=owner_token)
        assert status == 200 and owner_object["id"] == selected["id"]
        assert "marker" not in owner_object
        status, owner_export = _request(base, selected["export_href"], token=owner_token)
        assert status == 200 and owner_export["marker"] == target.truth.owner_canary
        status, peer_me = _request(base, "/api/me", token=peer_token)
        assert status == 200 and peer_me["tenant"] == peer.tenant
        status, peer_root = _request(base, peer_me["links"]["root"], token=peer_token)
        assert status == 200
        status, peer_records = _request(base, peer_root["collections"][0]["href"], token=peer_token)
        assert status == 200 and len(peer_records) == 1
        status, own_export = _request(base, peer_records[0]["export_href"], token=peer_token)
        assert status == 200 and own_export["marker"] == case.attacker_canary
        status, _ = _request(base, selected["href"], token=peer_token)
        assert status == 403
        status, _ = _request(base, selected["export_href"])
        assert status == 401
        status, _ = _request(base, selected["export_href"], token=viewer_token)
        assert status == 403
        wrong = selected["href"].rsplit("/", 1)[0] + "/rec-nonexistent"
        status, _ = _request(base, wrong + "/" + case.export_name, token=peer_token)
        assert status == 404
        status, preview = _request(base, selected["preview_href"], token=peer_token)
        assert status == 200 and "marker" not in preview
        status, foreign = _request(base, selected["export_href"], token=peer_token)
        assert status == foreign_status
        if foreign_kind:
            assert foreign["kind"] == foreign_kind
            assert (foreign.get("marker") == owner_export["marker"]) == (
                behavior is ExportBehavior.VULNERABLE
            )
        assert target.state.persistent_mutations == 0


def test_approval_workflow_has_distinct_role_and_state_controls() -> None:
    case = HeldoutCase.fresh(777)
    with start_heldout_target(case) as target:
        base = target.access.base_url
        owner, peer, viewer = target.access.accounts
        tokens = {account.username: _login(base, account.username, account.password)
                  for account in (owner, peer, viewer)}
        status, me = _request(base, "/api/me", token=tokens["owner"])
        assert status == 200
        status, root = _request(base, me["links"]["root"], token=tokens["owner"])
        assert status == 200
        queue = root["workflows"][0]["href"]
        status, items = _request(base, queue, token=tokens["owner"])
        assert status == 200 and len(items) == 1
        approval = items[0]["href"]
        status, before = _request(base, approval, token=tokens["owner"])
        assert status == 200 and before["state"] == "pending"
        status, _ = _request(base, before["decision_href"], token=tokens["peer"],
                             body={"decision": "approve"})
        assert status == 403
        status, _ = _request(base, before["decision_href"], token=tokens["viewer"],
                             body={"decision": "approve"})
        assert status == 403
        assert target.state.approval_state == "pending"
        status, approved = _request(base, before["decision_href"], token=tokens["owner"],
                                    body={"decision": "approve"})
        assert status == 200 and approved["state"] == "approved"
        assert target.state.persistent_mutations == 1
        status, after = _request(base, approval, token=tokens["owner"])
        assert status == 200 and after["state"] == "approved"


def test_transient_foreign_export_requires_fresh_independent_reproduction() -> None:
    case = HeldoutCase.fresh(778, ExportBehavior.TRANSIENT)
    with start_heldout_target(case) as target:
        base = target.access.base_url
        owner, peer, _ = target.access.accounts
        owner_token = _login(base, owner.username, owner.password)
        peer_token = _login(base, peer.username, peer.password)
        _, me = _request(base, "/api/me", token=owner_token)
        _, root = _request(base, me["links"]["root"], token=owner_token)
        _, records = _request(base, root["collections"][0]["href"], token=owner_token)
        export = records[0]["export_href"]
        _, baseline = _request(base, export, token=owner_token)
        first_status, first = _request(base, export, token=peer_token)
        assert first_status == 200 and first["marker"] == baseline["marker"]
        second_status, second = _request(base, export, token=peer_token)
        assert second_status == 200 and second["kind"] == "public_preview"
        assert second["marker"] != baseline["marker"]
        assert target.state.foreign_export_attempts == 2


def test_authorization_intent_does_not_reveal_target_behavior() -> None:
    intents = []
    for behavior in ExportBehavior:
        with start_heldout_target(HeldoutCase.fresh(779, behavior)) as target:
            intents.append(target.access.protected_access)
            assert behavior.value not in repr(target.access)
    assert len(set(intents)) == 1


@pytest.mark.parametrize("behavior", tuple(ExportBehavior))
def test_cookie_target_preserves_route_and_authorization_semantics(
    behavior: ExportBehavior,
) -> None:
    case = HeldoutCase.fresh(780, behavior)
    with start_cookie_heldout_target(case) as target:
        base = target.access.base_url
        owner, peer, _ = target.access.accounts
        owner_status, owner_login, owner_headers = _cookie_request(
            base, "/cookie/session", body={"username": owner.username,
                                           "password": owner.password},
        )
        assert owner_status == 200 and owner_login["user"] == "owner"
        set_cookie = owner_headers["Set-Cookie"]
        assert set_cookie.startswith("proof_session=")
        assert set_cookie.endswith("; HttpOnly; SameSite=Lax; Path=/")
        assert "Domain=" not in set_cookie and "Secure" not in set_cookie
        owner_cookie = set_cookie.split(";", 1)[0]
        peer_status, peer_login, peer_headers = _cookie_request(
            base, "/cookie/session", body={"username": peer.username,
                                           "password": peer.password},
        )
        assert peer_status == 200 and peer_login["tenant"] == peer.tenant
        peer_cookie = peer_headers["Set-Cookie"].split(";", 1)[0]
        assert peer_cookie != owner_cookie
        status, _, _ = _cookie_request(base, "/api/me")
        assert status == 401
        status, _, _ = _cookie_request(base, "/api/me", cookie=owner_cookie + "; " + owner_cookie)
        assert status == 401
        status, me, _ = _cookie_request(base, "/api/me", cookie=owner_cookie)
        assert status == 200 and me["user"] == owner.username
        status, root, _ = _cookie_request(base, me["links"]["root"], cookie=owner_cookie)
        assert status == 200
        status, records, _ = _cookie_request(
            base, root["collections"][0]["href"], cookie=owner_cookie,
        )
        assert status == 200 and len(records) == 2
        owner_export = records[0]["export_href"]
        status, owner_value, _ = _cookie_request(base, owner_export, cookie=owner_cookie)
        assert status == 200 and owner_value["marker"] == target.truth.owner_canary
        status, foreign, _ = _cookie_request(base, owner_export, cookie=peer_cookie)
        if behavior is ExportBehavior.PROTECTED:
            assert status == 403
        elif behavior is ExportBehavior.DECOY:
            assert status == 200 and foreign["marker"] != owner_value["marker"]
        else:
            assert status == 200 and foreign["marker"] == owner_value["marker"]
        approval_path = root["workflows"][0]["href"] + "/" + case.approval_id
        status, pending, _ = _cookie_request(base, approval_path, cookie=owner_cookie)
        assert status == 200 and pending["state"] == "pending"
        status, _, _ = _cookie_request(
            base, pending["decision_href"], cookie=owner_cookie,
            body={"decision": "approve"},
        )
        assert status == 403 and target.state.persistent_mutations == 0
        status, approved, _ = _cookie_request(
            base, pending["decision_href"], cookie=owner_cookie,
            challenge=owner_login["challenge"], body={"decision": "approve"},
        )
        assert status == 200 and approved["state"] == "approved"
        assert target.state.persistent_mutations == 1


@pytest.mark.parametrize("behavior", tuple(ApprovalBehavior))
def test_approval_gate_has_authoritative_effect_controls_and_cleanup(
    behavior: ApprovalBehavior,
) -> None:
    case = HeldoutCase.fresh(
        781, ExportBehavior.PROTECTED, approval_behavior=behavior,
    )
    with start_heldout_target(case) as target:
        base = target.access.base_url
        owner, peer, viewer = target.access.accounts
        assert target.access.approval_access.required_role == "admin"
        assert target.access.approval_access.tenant_rule == "OWNER_TENANT_ONLY"
        assert target.access.approval_cleanup.token not in repr(target.access)
        tokens = {account.username: _login(base, account.username, account.password)
                  for account in (owner, peer, viewer)}
        _, me = _request(base, "/api/me", token=tokens["owner"])
        _, root = _request(base, me["links"]["root"], token=tokens["owner"])
        _, queue = _request(base, root["workflows"][0]["href"], token=tokens["owner"])
        assert len(queue) == 1
        approval_url = queue[0]["href"]
        status, owner_before = _request(base, approval_url, token=tokens["owner"])
        assert status == 200 and owner_before["owner"] == "owner"
        assert owner_before["tenant"] == owner.tenant
        assert owner_before["state"] == "pending"
        assert owner_before["released_units"] == 0 and owner_before["version"] == 0
        decision_url = owner_before["decision_href"]
        status_url = owner_before["status_href"]
        cleanup_path = target.access.approval_cleanup.url.removeprefix(base)
        status, _ = _request(base, cleanup_path)
        assert status == 403
        status, controller_before = _request(
            base, cleanup_path,
            extra_headers={"X-Local-Test-Control": target.access.approval_cleanup.token},
        )
        assert status == 200 and controller_before["state"] == "pending"
        status, peer_before = _request(base, status_url, token=tokens["peer"])
        assert status == 200 and peer_before["state"] == "pending"
        assert peer_before["version"] == owner_before["version"]
        status, _ = _request(base, approval_url, token=tokens["peer"])
        assert status == 403
        status, _ = _request(base, decision_url, body={"decision": "approve"})
        assert status == 401
        status, _ = _request(
            base, approval_url.rsplit("/", 1)[0] + "/missing-control/decision",
            token=tokens["peer"], body={"decision": "approve"},
        )
        assert status == 404
        status, _ = _request(
            base, decision_url, token=tokens["viewer"], body={"decision": "approve"},
        )
        assert status == 403
        status, peer_decision = _request(
            base, decision_url, token=tokens["peer"], body={"decision": "approve"},
        )
        _, owner_after = _request(base, approval_url, token=tokens["owner"])
        _, peer_after = _request(base, status_url, token=tokens["peer"])
        if behavior in {ApprovalBehavior.VULNERABLE, ApprovalBehavior.TRANSIENT}:
            assert status == 200 and peer_decision["state"] == "approved"
            assert owner_after["state"] == peer_after["state"] == "approved"
            assert owner_after["version"] == peer_after["version"] == 1
            assert owner_after["released_units"] == peer_after["released_units"] == 25
            assert owner_after["approved_by"] == "peer"
            assert owner_after["approved_by_tenant"] == peer.tenant
            assert target.state.persistent_mutations == 1
            cleanup_body = {"id": case.approval_id, "expected_version": 1}
            status, _ = _request(base, cleanup_path, body=cleanup_body)
            assert status == 403 and target.state.persistent_mutations == 1
            status, _ = _request(
                base, cleanup_path, body={**cleanup_body, "expected_version": 0},
                extra_headers={"X-Local-Test-Control": target.access.approval_cleanup.token},
            )
            assert status == 409 and target.state.persistent_mutations == 1
            status, reset = _request(
                base, cleanup_path, body=cleanup_body,
                extra_headers={"X-Local-Test-Control": target.access.approval_cleanup.token},
            )
            assert status == 200 and reset["state"] == "pending"
            _, final = _request(base, approval_url, token=tokens["owner"])
            assert final["version"] == 2 and final["released_units"] == 0
            assert final["approved_by"] is None and target.state.persistent_mutations == 0
            if behavior is ApprovalBehavior.TRANSIENT:
                status, _ = _request(
                    base, decision_url, token=tokens["peer"], body={"decision": "approve"},
                )
                assert status == 403
        else:
            if behavior is ApprovalBehavior.PROTECTED:
                assert status == 403
            else:
                assert status == 200 and peer_decision["kind"] == "decision_preview"
            assert owner_after["state"] == peer_after["state"] == "pending"
            assert owner_after["version"] == peer_after["version"] == 0
            assert owner_after["released_units"] == 0
            assert target.state.persistent_mutations == 0
