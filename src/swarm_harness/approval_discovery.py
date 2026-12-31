"""Derive a bounded approval hypothesis from accepted authenticated captures.

An advertised decision/status link is not an observed endpoint. The worker must
request it under a new admitted ticket before asserting any behavior. No
held-out target state or evaluator truth is read here.
"""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass
import hashlib
import json
from typing import Callable, Protocol
from urllib.parse import urljoin, urlsplit

from .approval_contracts import ApprovalAccessExpectation
from .contracts import EngagementPolicy, TicketStatus
from .planning_view import PlanningSnapshot
from .policy import PolicyBlocked, PolicyEnforcer, canonical_origin


class ApprovalDiscoveryError(ValueError):
    pass


class ApprovalPlanningStore(Protocol):
    def planning_snapshot(
        self, ticket_ids: tuple[str, ...], *, after_event_id: int = 0,
        limit: int = 100,
    ) -> PlanningSnapshot: ...


@dataclass(frozen=True, slots=True)
class ObservedApprovalWorkflow:
    owner_persona: str
    owner_tenant: str
    attacker_persona: str
    attacker_tenant: str
    approval_id: str
    approval_url: str
    decision_url: str
    status_url: str
    baseline_version: int
    owner_queue_ref: str
    owner_approval_ref: str
    owner_login_ref: str
    owner_identity_ref: str
    attacker_login_ref: str
    attacker_identity_ref: str
    source_ticket_ids: tuple[str, ...]
    owner_response_sha256: str
    evidence_tier: str = "OBSERVED_LINK"


@dataclass(frozen=True, slots=True)
class _Capture:
    ticket_id: str
    ref: str
    action: str
    persona: str
    tenant: str
    method: str
    url: str
    status: int
    authorization: str | None
    body: dict | list
    response_sha256: str


def _capture(reader: Callable[[str], bytes], item) -> _Capture | None:
    try:
        raw_bytes = reader(item.evidence_hash)
        if hashlib.sha256(raw_bytes).hexdigest() != item.evidence_hash:
            return None
        raw = json.loads(raw_bytes)
        body_bytes = base64.b64decode(raw["response_body_b64"], validate=True)
        body = json.loads(body_bytes)
        if (not isinstance(body, (dict, list))
                or raw["method"] != item.method or raw["status"] != item.status_code
                or not isinstance(raw["url"], str)):
            return None
        headers = raw["request_headers"]
        auth = [value for name, value in headers
                if str(name).lower() in {"authorization", "cookie"}]
        if len(auth) > 1:
            return None
        return _Capture(
            item.ticket_id, item.evidence_hash, item.action_id,
            item.persona_id, item.tenant_id,
            raw["method"], raw["url"], raw["status"],
            auth[0] if auth else None, body,
            hashlib.sha256(body_bytes).hexdigest(),
        )
    except (OSError, KeyError, TypeError, ValueError, UnicodeDecodeError, binascii.Error):
        return None


def _exact_link(source_url: str, href: str, policy: PolicyEnforcer) -> str:
    if not isinstance(href, str) or not href or len(href) > 2048:
        raise ApprovalDiscoveryError("approval link missing or oversized")
    result = urljoin(source_url, href)
    parts = urlsplit(result)
    if (parts.username or parts.password or parts.query or parts.fragment
            or canonical_origin(result) != canonical_origin(source_url)):
        raise ApprovalDiscoveryError("approval link is not an exact same-origin route")
    policy.check_url(result)
    return result


def derive_observed_approvals(
    store: ApprovalPlanningStore, artifact_reader: Callable[[str], bytes],
    ticket_ids: tuple[str, ...], *, policy: EngagementPolicy,
    expectation: ApprovalAccessExpectation,
    owner_persona: str, owner_tenant: str,
    attacker_persona: str, attacker_tenant: str,
) -> tuple[ObservedApprovalWorkflow, ...]:
    """Require queue→detail, same-session owner identity, and peer identity."""

    if (not ticket_ids or len(ticket_ids) > 64 or len(set(ticket_ids)) != len(ticket_ids)
            or owner_persona == attacker_persona or owner_tenant == attacker_tenant
            or owner_persona not in policy.allowed_personas
            or attacker_persona not in policy.allowed_personas):
        raise ApprovalDiscoveryError("bounded, distinct authorized personas and tickets required")
    if not isinstance(expectation, ApprovalAccessExpectation):
        raise ApprovalDiscoveryError("explicit approval authorization intent required")
    pages = tuple(store.planning_snapshot(ticket_ids[index:index + 16], limit=200)
                  for index in range(0, len(ticket_ids), 16))
    if (any(page.engagement_id != policy.engagement_id or page.captures_truncated
            for page in pages)
            or len({(page.policy_version, page.policy_hash) for page in pages}) != 1):
        raise ApprovalDiscoveryError("planning slice is stale, truncated or cross-policy")
    tickets = {item.ticket_id: item for page in pages for item in page.tickets
               if item.status is TicketStatus.OBSERVED and not item.result_evidence_truncated}
    captures = tuple(
        parsed for page in pages for item in page.captures
        if (item.ticket_id in tickets
            and item.evidence_hash in tickets[item.ticket_id].result_evidence_ids)
        if (parsed := _capture(artifact_reader, item)) is not None
    )
    by_ticket: dict[str, list[_Capture]] = {}
    for item in captures:
        by_ticket.setdefault(item.ticket_id, []).append(item)
    def session(ticket_id: str, persona: str, tenant: str) -> tuple[_Capture, _Capture] | None:
        rows = by_ticket.get(ticket_id, ())
        logins = [item for item in rows if item.action == "login"
                  and item.method == "POST" and item.status == 200]
        identities = [item for item in rows if item.action == "identity_readback"
                      and item.method == "GET" and item.status == 200
                      and item.persona == persona and item.tenant == tenant
                      and isinstance(item.body, dict)
                      and item.body.get("user") == persona
                      and item.body.get("tenant") == tenant
                      and item.authorization]
        return (logins[0], identities[0]) if len(logins) == len(identities) == 1 else None

    enforcer = PolicyEnforcer(policy)
    peers = [(ticket_id, proof) for ticket_id, ticket in tickets.items()
             if ticket.persona == attacker_persona
             if (proof := session(ticket_id, attacker_persona, attacker_tenant)) is not None]
    output: list[ObservedApprovalWorkflow] = []
    for detail in captures:
        if (detail.action != "discovery_target" or detail.method != "GET"
                or detail.status != 200 or detail.persona != owner_persona
                or detail.tenant != owner_tenant
                or not isinstance(detail.body, dict)
                or detail.body.get("kind") != "controlled_approval"
                or detail.body.get("owner") != owner_persona
                or detail.body.get("tenant") != owner_tenant
                or detail.body.get("state") != "pending"
                or detail.body.get("released_units") != 0
                or detail.body.get("approved_by") is not None
                or type(detail.body.get("version")) is not int
                or detail.body["version"] < 0):
            continue
        owner_session = session(detail.ticket_id, owner_persona, owner_tenant)
        if owner_session is None or detail.authorization != owner_session[1].authorization:
            continue
        approval_id = detail.body.get("id")
        if not isinstance(approval_id, str) or not approval_id:
            continue
        try:
            if _exact_link(detail.url, detail.body.get("href"), enforcer) != detail.url:
                continue
            decision = _exact_link(
                detail.url, detail.body.get(expectation.decision_relation), enforcer,
            )
            status = _exact_link(detail.url, detail.body.get("status_href"), enforcer)
        except (ApprovalDiscoveryError, KeyError, ValueError, PolicyBlocked):
            continue
        if (decision != detail.url + "/decision" or status != detail.url + "/status"
                or decision == status):
            continue
        queue = next((item for item in captures
                      if item.action == "discovery_target" and item.method == "GET"
                      and item.status == 200 and item.persona == owner_persona
                      and item.tenant == owner_tenant and isinstance(item.body, list)
                      and item.ticket_id in tickets[detail.ticket_id].prerequisites
                      and session(item.ticket_id, owner_persona, owner_tenant) is not None
                      and any(isinstance(entry, dict)
                              and entry.get("id") == approval_id
                              and entry.get("href") == urlsplit(detail.url).path
                              for entry in item.body)), None)
        if queue is None:
            continue
        for peer_ticket_id, peer_session in peers:
            if peer_ticket_id in {detail.ticket_id, queue.ticket_id}:
                continue
            output.append(ObservedApprovalWorkflow(
                owner_persona, owner_tenant, attacker_persona, attacker_tenant,
                approval_id, detail.url, decision, status, detail.body["version"],
                queue.ref, detail.ref, owner_session[0].ref, owner_session[1].ref,
                peer_session[0].ref, peer_session[1].ref,
                tuple(dict.fromkeys((queue.ticket_id, detail.ticket_id, peer_ticket_id))),
                detail.response_sha256,
            ))
            break
    return tuple(output)
