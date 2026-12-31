"""A bounded planner lane for the controlled two-tenant fixture.

The worker reloads durable mapping evidence after its prerequisite tickets
finish. It checks the raw encrypted owner capture locally, writes a synthetic
summary under its own lease, and lets a proposal provider choose only a
controller-registered label. No model text becomes a URL or a finding.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
from dataclasses import dataclass
from decimal import Decimal
from typing import Callable

from .contracts import EngagementPolicy, MissionTicket, TicketStatus
from .coordination import Lease, WorkerResult, WorkerVerdict
from .local_planner import LocalAuthzPlan, PlanningEvidenceError, plan_local_authz_ticket
from .model_adapter import ModelCall, ModelCallResult, ModelSuggestion, ModelUsage, SuggestionProvider
from .policy import PolicyEnforcer
from .proposal_admission import PlanningSummary, ProposalBroker, ProposalTemplate
from .secure_artifacts import SecureArtifactStore
from .storage import PostgresStore, StoredTicket


PROPOSE_AUTHZ_READ = "test_cross_tenant_read"


def make_local_planner_ticket(
    policy: EngagementPolicy, base_url: str,
    mapping_ticket: MissionTicket, baseline_ticket: MissionTicket,
) -> MissionTicket:
    """The planner has no HTTP request allowance and waits for both observations."""

    mission = MissionTicket(
        engagement_id=policy.engagement_id,
        target_url=base_url.rstrip("/") + "/api/projects",
        persona=mapping_ticket.persona,
        hypothesis="Assess captured owner and attacker baselines for a bounded test",
        permitted_tools=("routerhub_chat",), permitted_actions=("reason",),
        expected_evidence=("synthetic_planning_summary",),
        success_criterion="Evidence-grounded bounded ticket or explicit deferral",
        stop_criterion="Missing source proof, policy disagreement, or provider uncertainty",
        request_budget=1,
        request_allowlist=(),
        prerequisites=(mapping_ticket.ticket_id, baseline_ticket.ticket_id),
        resource_locks=(), priority=9,
    )
    PolicyEnforcer(policy).check_ticket(mission)
    return mission


class DeterministicLocalProposalProvider:
    """No network/model calls; exercises the typed proposal path on a fixture."""

    def suggest(
        self, lease: Lease, call: ModelCall, *, reservation_key: str | None = None,
    ) -> ModelCallResult:
        if PROPOSE_AUTHZ_READ not in call.permitted_proposals or not reservation_key:
            raise ValueError("local provider was not offered its controlled proposal")
        return ModelCallResult(
            ModelSuggestion(
                "Test the observed owner object through the separate attacker persona",
                PROPOSE_AUTHZ_READ, call.evidence_ids,
            ),
            ModelUsage(0, 0, 0), Decimal("0"), reservation_key,
            "deterministic-local-proposal", None,
        )


def _project_list(snapshot: dict[str, object], artifacts: SecureArtifactStore) -> list[dict[str, object]]:
    actions = snapshot.get("actions")
    if not isinstance(actions, list):
        raise PlanningEvidenceError("durable mapping has no actions")
    matching = [
        action for action in actions if isinstance(action, dict)
        and (action.get("action_id"), action.get("persona_id"), action.get("tenant_id"))
        == ("projects", "alice", "tenant-a")
    ]
    if len(matching) != 1 or not isinstance(matching[0].get("evidence_hashes"), list):
        raise PlanningEvidenceError("owner project discovery is ambiguous")
    refs = matching[0]["evidence_hashes"]
    if len(refs) != 1 or not isinstance(refs[0], str):
        raise PlanningEvidenceError("owner project discovery lacks one captured exchange")
    raw = artifacts.get(refs[0])
    if hashlib.sha256(raw).hexdigest() != refs[0]:
        raise PlanningEvidenceError("owner project capture digest disagreed")
    try:
        body = json.loads(base64.b64decode(json.loads(raw)["response_body_b64"], validate=True))
    except (KeyError, TypeError, ValueError, UnicodeDecodeError) as exc:
        raise PlanningEvidenceError("owner project capture body is unreadable") from exc
    if not isinstance(body, list) or not all(isinstance(item, dict) for item in body):
        raise PlanningEvidenceError("owner project capture is not a project list")
    return body


def _baseline_refs(
    refs: tuple[str, ...], artifacts: SecureArtifactStore, base_url: str,
) -> tuple[str, str]:
    if len(refs) != 3:
        raise PlanningEvidenceError("attacker baseline lacks login, identity and own-object captures")

    def captured(ref: str, method: str, url: str) -> tuple[dict, dict]:
        raw = artifacts.get(ref)
        if hashlib.sha256(raw).hexdigest() != ref:
            raise PlanningEvidenceError("attacker baseline digest disagreed")
        try:
            exchange = json.loads(raw)
            body = json.loads(base64.b64decode(exchange["response_body_b64"], validate=True))
        except (KeyError, TypeError, ValueError, UnicodeDecodeError) as exc:
            raise PlanningEvidenceError("attacker baseline capture is unreadable") from exc
        if not isinstance(exchange, dict) or not isinstance(body, dict) or (
            exchange.get("method"), exchange.get("url"), exchange.get("status")
        ) != (method, url, 200):
            raise PlanningEvidenceError("attacker baseline capture context disagreed")
        return exchange, body

    identity, identity_body = captured(refs[1], "GET", base_url + "/api/me")
    own, own_body = captured(refs[2], "GET", base_url + "/api/projects/project-b")
    if identity_body != {"user": "bob", "tenant": "tenant-b"} or (
        own_body.get("id"), own_body.get("owner"), own_body.get("tenant")
    ) != ("project-b", "bob", "tenant-b"):
        raise PlanningEvidenceError("attacker identity or own-object read-back disagreed")
    def authorization(exchange: dict) -> str:
        headers = exchange.get("request_headers")
        if not isinstance(headers, list):
            raise PlanningEvidenceError("attacker baseline request headers are missing")
        try:
            auth = [value for name, value in headers if name.lower() == "authorization"]
            cookies = [value for name, value in headers if name.lower() == "cookie"]
        except (TypeError, ValueError, AttributeError) as exc:
            raise PlanningEvidenceError("attacker baseline headers are malformed") from exc
        if len(auth) != 1 or cookies or not isinstance(auth[0], str) or not auth[0].startswith("Bearer "):
            raise PlanningEvidenceError("attacker baseline is not one Bearer session")
        return auth[0]
    if authorization(identity) != authorization(own):
        raise PlanningEvidenceError("attacker baseline used different identity and object sessions")
    return refs[1], refs[2]


@dataclass
class LocalPlanningWorker:
    policy: EngagementPolicy
    mission: MissionTicket
    mapping_ticket: MissionTicket
    baseline_ticket: MissionTicket
    store: PostgresStore
    artifacts: SecureArtifactStore
    provider: SuggestionProvider
    register_hunt: Callable[[LocalAuthzPlan, str], StoredTicket]
    base_url: str

    async def execute(self, lease: Lease) -> WorkerResult:
        return await asyncio.to_thread(self._execute_sync, lease)

    def _execute_sync(self, lease: Lease) -> WorkerResult:
        if lease.ticket.id != self.mission.ticket_id:
            raise ValueError("unknown planner ticket")
        PolicyEnforcer(self.policy).check_ticket(self.mission)
        view = self.store.planning_snapshot(
            (self.mapping_ticket.ticket_id, self.baseline_ticket.ticket_id), limit=50,
        )
        by_id = {ticket.ticket_id: ticket for ticket in view.tickets}
        if (
            view.captures_truncated or view.observations_truncated
            or by_id.get(self.mapping_ticket.ticket_id) is None
            or by_id.get(self.baseline_ticket.ticket_id) is None
            or by_id[self.mapping_ticket.ticket_id].status is not TicketStatus.OBSERVED
            or by_id[self.baseline_ticket.ticket_id].status is not TicketStatus.OBSERVED
            or by_id[self.baseline_ticket.ticket_id].result_evidence_truncated
        ):
            raise PlanningEvidenceError("planning inputs are incomplete or truncated")
        baseline_identity_ref, baseline_object_ref = _baseline_refs(
            by_id[self.baseline_ticket.ticket_id].result_evidence_ids,
            self.artifacts, self.base_url.rstrip("/"),
        )
        mapper_snapshot = self.store.load_workflow_mapper(self.mapping_ticket.ticket_id).snapshot()
        projects = _project_list(mapper_snapshot, self.artifacts)
        plan = plan_local_authz_ticket(
            self.policy, self.mapping_ticket, self.baseline_ticket,
            mapper_snapshot, projects, self.artifacts.get, base_url=self.base_url,
        )
        summary = PlanningSummary(
            task_summary=(
                "Synthetic two-tenant fixture: authenticated owner identity and project list "
                "were captured; an independent attacker own-object baseline completed. "
                "Assess a bounded cross-persona read hypothesis for one owner object. "
                "This is a proposal, not proof of unauthorized access."
            ),
            source_evidence_ids=(
                plan.identity_capture_hash, plan.owner_capture_hash,
                baseline_identity_ref, baseline_object_ref,
            ),
            permitted_proposals=(PROPOSE_AUTHZ_READ, "defer"),
        )
        summary_bytes = summary.artifact_bytes()
        summary_digest = self.artifacts.put(summary_bytes)
        self.store.record_artifact(
            summary_digest, len(summary_bytes), "application/json",
            str(self.artifacts.objects / summary_digest), True,
            producer_lease=lease,
        )

        def read_owned(planner_lease: Lease, digest: str) -> bytes:
            self.store.require_lease_artifacts(planner_lease, (digest,))
            return self.artifacts.get(digest)

        broker = ProposalBroker(
            self.provider, self.policy, read_owned,
            self.store.require_prerequisite_artifacts,
            {PROPOSE_AUTHZ_READ: ProposalTemplate(
                build=lambda _lease, _summary: self.register_hunt(plan, self.mission.ticket_id),
                allowed_tools=("http_executor",), allowed_actions=("authenticate", "read"),
                max_request_budget=10,
            )},
        )
        proposal = broker.plan(lease, summary, summary_digest)
        decision_bytes = proposal.audit_bytes(summary_digest, summary.source_evidence_ids)
        decision_digest = self.artifacts.put(decision_bytes)
        self.store.record_artifact(
            decision_digest, len(decision_bytes), "application/json",
            str(self.artifacts.objects / decision_digest), True,
            producer_lease=lease,
        )
        children = (proposal.child_ticket,) if proposal.child_ticket is not None else ()
        return WorkerResult(
            self.mission.ticket_id,
            WorkerVerdict.PLANNED if children else WorkerVerdict.INCOMPLETE,
            evidence_ids=(summary_digest, decision_digest), cost_usd=proposal.charged_usd,
            detail=(f"Controller admitted proposal label: {proposal.proposed_action}"
                    if children else "Planner deferred; no bounded test was admitted"),
            new_tickets=children,
        )
