"""Approval classification requires a real protected transition and cleanup."""

from __future__ import annotations

from dataclasses import replace
import json
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from swarm_harness.approval_assessment import (
    ApprovalOutcome, assess_approval_attempt, cleanup_is_proven,
    wrong_approval_decision_url,
)
from swarm_harness.approval_discovery import ObservedApprovalWorkflow
from swarm_harness.heldout_target import (
    ApprovalBehavior, ExportBehavior, HeldoutCase, HeldoutTarget,
    start_heldout_target,
)
from swarm_harness.http_executor import CapturedExchange


def _capture(
    target: HeldoutTarget, path: str, *, token: str | None = None,
    control_token: str | None = None, payload: dict[str, object] | None = None,
) -> CapturedExchange:
    body = json.dumps(payload).encode() if payload is not None else b""
    headers: tuple[tuple[str, str], ...] = (
        (("Content-Type", "application/json"),) if payload is not None else ()
    )
    if token:
        headers += (("Authorization", "Bearer " + token),)
    if control_token:
        headers += (("X-Local-Test-Control", control_token),)
    method = "POST" if payload is not None else "GET"
    request = Request(
        target.access.base_url + path,
        data=body if payload is not None else None,
        headers=dict(headers), method=method,
    )
    try:
        response = urlopen(request, timeout=3)
    except HTTPError as exc:
        response = exc
    with response:
        return CapturedExchange(
            method, request.full_url, headers, body, response.status,
            tuple(response.headers.items()), response.read(), "127.0.0.1",
        )


def _json(exchange: CapturedExchange) -> dict:
    value = json.loads(exchange.response_body)
    assert isinstance(value, dict)
    return value


def _login(target: HeldoutTarget, username: str) -> str:
    account = next(item for item in target.access.accounts if item.username == username)
    login = _capture(target, "/session", payload={
        "username": username, "password": account.password,
    })
    assert login.status == 200
    return _json(login)["access_token"]


@pytest.mark.parametrize("behavior,expected", [
    (ApprovalBehavior.VULNERABLE, ApprovalOutcome.CANDIDATE),
    (ApprovalBehavior.PROTECTED, ApprovalOutcome.CLEAN),
    (ApprovalBehavior.DECOY, ApprovalOutcome.INCOMPLETE),
    (ApprovalBehavior.TRANSIENT, ApprovalOutcome.CANDIDATE),
])
def test_approval_assessment_uses_exact_effect_controls_and_cleanup(
    behavior: ApprovalBehavior, expected: ApprovalOutcome,
) -> None:
    case = HeldoutCase.fresh(
        813, ExportBehavior.PROTECTED, approval_behavior=behavior,
    )
    with start_heldout_target(case) as target:
        owner_token, peer_token = _login(target, "owner"), _login(target, "peer")
        owner_detail = _capture(target, target.state.approval_path(), token=owner_token)
        detail = _json(owner_detail)
        workflow = ObservedApprovalWorkflow(
            "owner", case.tenant_a, "peer", case.tenant_b,
            case.approval_id, owner_detail.url,
            target.access.base_url + detail["decision_href"],
            target.access.base_url + detail["status_href"],
            detail["version"], *("source-ref",) * 6,
            ("source-ticket",), "owner-body-digest",
        )
        status_path = detail["status_href"]
        decision_path = detail["decision_href"]
        before = _capture(target, status_path, token=peer_token)
        peer_identity = _capture(target, "/api/me", token=peer_token)
        peer_detail = _capture(target, target.state.approval_path(), token=peer_token)
        wrong_url = wrong_approval_decision_url(workflow)
        wrong = _capture(
            target, wrong_url.removeprefix(target.access.base_url),
            token=peer_token, payload={"decision": "approve"},
        )
        unauth = _capture(target, decision_path, payload={"decision": "approve"})
        decision = _capture(
            target, decision_path, token=peer_token, payload={"decision": "approve"},
        )
        after = _capture(target, status_path, token=peer_token)
        assessment = assess_approval_attempt(
            workflow, target.access.approval_access,
            peer_identity=peer_identity, before=before,
            peer_detail_control=peer_detail, wrong_object_control=wrong,
            unauthenticated_control=unauth, decision=decision, after=after,
        )
        assert assessment.outcome is expected
        assert assess_approval_attempt(
            workflow, target.access.approval_access,
            peer_identity=peer_identity, before=before,
            peer_detail_control=peer_detail,
            wrong_object_control=replace(wrong, status=200),
            unauthenticated_control=unauth, decision=decision, after=after,
        ).outcome is ApprovalOutcome.INCOMPLETE
        if expected is ApprovalOutcome.CANDIDATE:
            assert assessment.protected_effect and "released 25" in assessment.protected_effect
            cleanup = _capture(
                target, "/__test__/approval-reset",
                control_token=target.access.approval_cleanup.token,
                payload={"id": case.approval_id,
                         "expected_version": assessment.after_version},
            )
            final = _capture(target, status_path, token=peer_token)
            assert cleanup_is_proven(
                workflow, target.access.approval_access, assessment,
                cleanup=cleanup, final=final,
            )
            assert not cleanup_is_proven(
                workflow, target.access.approval_access, assessment,
                cleanup=cleanup, final=before,
            )
            assert target.state.persistent_mutations == 0
            if behavior is ApprovalBehavior.TRANSIENT:
                second = _capture(
                    target, decision_path, token=peer_token,
                    payload={"decision": "approve"},
                )
                second_after = _capture(target, status_path, token=peer_token)
                assert assess_approval_attempt(
                    workflow, target.access.approval_access,
                    peer_identity=peer_identity, before=final,
                    peer_detail_control=peer_detail, wrong_object_control=wrong,
                    unauthenticated_control=unauth, decision=second,
                    after=second_after,
                ).outcome is ApprovalOutcome.CLEAN
        else:
            assert target.state.persistent_mutations == 0
