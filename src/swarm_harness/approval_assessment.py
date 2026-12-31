"""Conservative proof rules for an observed cross-tenant approval action.

A response status alone never proves a release. The candidate requires an
operator-supplied authorization rule, peer identity, exact before/after state,
actor ownership, and falsifying controls. Cleanup is checked separately before
the worker can commit a candidate.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
import json
from typing import Protocol
from urllib.parse import urlsplit, urlunsplit

from .approval_contracts import ApprovalAccessExpectation
from .approval_discovery import ObservedApprovalWorkflow


class Exchange(Protocol):
    method: str
    url: str
    status: int
    request_headers: tuple[tuple[str, str], ...]
    request_body: bytes
    response_body: bytes


class ApprovalOutcome(StrEnum):
    CANDIDATE = "CANDIDATE"
    CLEAN = "CLEAN"
    INCOMPLETE = "INCOMPLETE"


@dataclass(frozen=True, slots=True)
class ApprovalAssessment:
    outcome: ApprovalOutcome
    reason: str
    before_version: int | None = None
    after_version: int | None = None
    protected_effect: str | None = None


def wrong_approval_decision_url(workflow: ObservedApprovalWorkflow) -> str:
    """Change only the observed approval ID segment, preserving route shape."""

    parts = urlsplit(workflow.decision_url)
    segments = parts.path.split("/")
    positions = [index for index, value in enumerate(segments)
                 if value == workflow.approval_id]
    if len(positions) != 1 or parts.query or parts.fragment:
        raise ValueError("approval decision URL has no unique object ID segment")
    segments[positions[0]] = "missing-control-" + workflow.approval_id[-12:]
    return urlunsplit((parts.scheme, parts.netloc, "/".join(segments), "", ""))


def _body(exchange: Exchange) -> dict | None:
    try:
        value = json.loads(exchange.response_body)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    return value if isinstance(value, dict) else None


def _request_body(exchange: Exchange) -> dict | None:
    try:
        value = json.loads(exchange.request_body)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    return value if isinstance(value, dict) else None


def _auth(exchange: Exchange) -> str | None:
    values = [value for name, value in exchange.request_headers
              if name.lower() in {"authorization", "cookie"}]
    return values[0] if len(values) == 1 and isinstance(values[0], str) else None


def _state(
    exchange: Exchange, *, workflow: ObservedApprovalWorkflow,
    state: str, version: int, units: int, approved_by: str | None,
    approved_by_tenant: str | None,
) -> bool:
    body = _body(exchange)
    return (
        exchange.method == "GET" and exchange.url == workflow.status_url
        and exchange.status == 200 and body is not None
        and body.get("id") == workflow.approval_id
        and body.get("kind") == "controlled_approval"
        and body.get("owner") == workflow.owner_persona
        and body.get("tenant") == workflow.owner_tenant
        and body.get("state") == state
        and type(body.get("version")) is int and body["version"] == version
        and type(body.get("released_units")) is int and body["released_units"] == units
        and body.get("approved_by") == approved_by
        and body.get("approved_by_tenant") == approved_by_tenant
    )


def assess_approval_attempt(
    workflow: ObservedApprovalWorkflow, expectation: ApprovalAccessExpectation,
    *, peer_identity: Exchange, before: Exchange,
    peer_detail_control: Exchange, wrong_object_control: Exchange,
    unauthenticated_control: Exchange, decision: Exchange, after: Exchange,
) -> ApprovalAssessment:
    """Classify a bounded test, leaving mutation cleanup as a separate gate."""

    if not isinstance(expectation, ApprovalAccessExpectation):
        return ApprovalAssessment(ApprovalOutcome.INCOMPLETE, "admin-only intent is missing")
    peer_body = _body(peer_identity)
    peer_auth = _auth(peer_identity)
    if (peer_identity.method != "GET" or peer_identity.status != 200
            or peer_body is None
            or peer_body.get("user") != workflow.attacker_persona
            or peer_body.get("tenant") != workflow.attacker_tenant
            or peer_body.get("role") == expectation.required_role
            or not peer_auth):
        return ApprovalAssessment(ApprovalOutcome.INCOMPLETE, "peer identity disagreed")
    before_body = _body(before)
    observed_before_version = before_body.get("version") if before_body else None
    if (type(observed_before_version) is not int
            or observed_before_version < workflow.baseline_version):
        return ApprovalAssessment(ApprovalOutcome.INCOMPLETE, "initial version is invalid")
    if not _state(
        before, workflow=workflow, state="pending",
        version=observed_before_version, units=0,
        approved_by=None, approved_by_tenant=None,
    ) or _auth(before) != peer_auth:
        return ApprovalAssessment(ApprovalOutcome.INCOMPLETE, "initial pending state disagreed")
    if (
        peer_detail_control.method != "GET"
        or peer_detail_control.url != workflow.approval_url
        or peer_detail_control.status != 403
        or _auth(peer_detail_control) != peer_auth
        or wrong_object_control.method != "POST"
        or wrong_object_control.url != wrong_approval_decision_url(workflow)
        or wrong_object_control.status != 404
        or _auth(wrong_object_control) != peer_auth
        or _request_body(wrong_object_control) != {"decision": "approve"}
        or unauthenticated_control.method != "POST"
        or unauthenticated_control.url != workflow.decision_url
        or unauthenticated_control.status != 401
        or _auth(unauthenticated_control) is not None
        or _request_body(unauthenticated_control) != {"decision": "approve"}
    ):
        return ApprovalAssessment(ApprovalOutcome.INCOMPLETE, "falsifying control disagreed")
    if (
        decision.method != "POST" or decision.url != workflow.decision_url
        or _request_body(decision) != {"decision": "approve"}
        or _auth(decision) != peer_auth or _auth(after) != peer_auth
    ):
        return ApprovalAssessment(ApprovalOutcome.INCOMPLETE, "decision request or session disagreed")
    before_version = observed_before_version
    if decision.status == 403 and _state(
        after, workflow=workflow, state="pending", version=before_version,
        units=0, approved_by=None, approved_by_tenant=None,
    ):
        return ApprovalAssessment(
            ApprovalOutcome.CLEAN, "cross-tenant decision denied and state stayed pending",
            before_version, before_version,
        )
    decision_body = _body(decision)
    if (decision.status == 200 and decision_body is not None
            and decision_body.get("id") == workflow.approval_id
            and decision_body.get("state") == "approved"
            and decision_body.get("version") == before_version + 1
            and decision_body.get("released_units") == expectation.protected_effect_units
            and decision_body.get("approved_by") == workflow.attacker_persona
            and decision_body.get("approved_by_tenant") == workflow.attacker_tenant
            and _state(
                after, workflow=workflow, state="approved",
                version=before_version + 1,
                units=expectation.protected_effect_units,
                approved_by=workflow.attacker_persona,
                approved_by_tenant=workflow.attacker_tenant,
            )):
        return ApprovalAssessment(
            ApprovalOutcome.CANDIDATE,
            "cross-tenant peer changed owner approval and released controlled units",
            before_version, before_version + 1,
            (f"{workflow.attacker_persona} in {workflow.attacker_tenant} approved "
             f"{workflow.owner_persona}'s {workflow.approval_id} and released "
             f"{expectation.protected_effect_units} controlled units"),
        )
    return ApprovalAssessment(
        ApprovalOutcome.INCOMPLETE,
        "decision response did not establish the protected state transition",
        before_version,
    )


def cleanup_is_proven(
    workflow: ObservedApprovalWorkflow, expectation: ApprovalAccessExpectation,
    assessment: ApprovalAssessment, *, cleanup: Exchange, final: Exchange,
) -> bool:
    """Require exact reset response and separate authoritative final readback."""

    if (assessment.outcome is not ApprovalOutcome.CANDIDATE
            or assessment.after_version is None
            or not isinstance(expectation, ApprovalAccessExpectation)):
        return False
    payload = _body(cleanup)
    return (
        cleanup.method == "POST" and cleanup.status == 200
        and payload is not None and payload.get("id") == workflow.approval_id
        and payload.get("state") == "pending"
        and payload.get("version") == assessment.after_version + 1
        and payload.get("released_units") == 0
        and payload.get("approved_by") is None
        and _state(
            final, workflow=workflow, state="pending",
            version=assessment.after_version + 1, units=0,
            approved_by=None, approved_by_tenant=None,
        )
    )
